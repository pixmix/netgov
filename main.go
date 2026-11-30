// netgov — host-level multi-homing / policy-routing manager for Linux.
//
// Model: named UPLINKS (handles over network interfaces: built-in Wi-Fi, a USB Wi-Fi
// adapter, an Ethernet link, a USB phone-tether, etc.) + RULES that steer traffic by
// destination domain or by source (containers/VMs/subnets) to a chosen uplink, per
// address family, plus a per-family overall DEFAULT. LOCAL/RFC1918 traffic always stays
// on the connected link. Realised purely client-side via per-uplink routing tables +
// `ip rule`/`ip route` — works with or without an upstream router present.
//
// PATTERNS add a roled-style layer: named, prioritised policy snapshots with
// satisfiability criteria; arm/dry/disarm; and a root failover loop that auto-selects
// the best satisfiable+validated pattern (poll-validate + debounce). Boots disarmed.
//
// SAFE BY DESIGN: netgov only ever ADDS rules in its own priority band [8000,29999]
// and its own private tables [100,199]; it never edits the main table or NM profiles.
// So `netgov reset` removes everything and the NetworkManager baseline reappears intact.
//
// The privileged steps (apply/reset/arm) re-exec via `sudo -A` (honours SUDO_ASKPASS).
// An NM dispatcher hook re-applies as root on link-up (no dialog); when armed, a root
// systemd service (netgov-roled.service) runs the failover loop and applies dialog-free.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// artefactVersion is netgov's declared version under the mesh `artefact-versioning` policy.
// A compiled binary carries no marker comment, so it declares over its own interface (--version).
//
// Major 2, not the 1.0 retrofit floor: the named-AP library rework replaced device-keyed APs
// with a named library and required a state.json migration — an incompatible change by the
// policy's own definition (a consumer must be updated too). 1.x was the original uplink/rule/
// default engine plus the roled-style patterns layer.
//
// 2.1 adds, all additive/compatible: `claim set`/`claim clear`, `claim` in /api/state, the
// pattern-builder claim editor, and ETag/Cache-Control validators on the served page.
//
// 2.2 adds, additive: `version`+`source` in /api/state and the header build badge, the claim
// documentation in the embedded help, and the wrapped-bullet fix in its markdown renderer.
//
// 2.3 adds a gateway-ARP reachability test to claimant eligibility. Additive but behaviour-
// changing for arbitration: a claimant whose link negotiates yet passes no frames is now
// INELIGIBLE where it previously outranked a working one. Requires `arping` (iputils-arping);
// absent, the probe fails open and eligibility is carrier+association as in 2.2.
//
// 2.4 is docs only: the claim-on-the-floor recipe for a server that wants arbitration without
// egress policy, and the warning that an AUTO-created floor carries v6=block (right for a
// travelling laptop, wrong for a server). Versioned because /help embeds these files, so the
// docs ARE part of the shipped artefact.
//
// 2.5 is docs only: both arm tables named the arbiter's mechanism ("create/remove the file")
// instead of its verb `netgov claim arm`, and neither said the dashboard has no control for it.
// The operator went looking for a button that does not exist. Documenting a mechanism where a
// user needs an instruction is a way of being accurate and unhelpful at the same time.
//
// 2.6 adds the dashboard control 2.5 had to apologise for: `claim_armed` in /api/state and an
// "address arbitration" row with its own badge, Arm/Disarm and a confirm that names the address
// and the adapters it may move between. Separate row, separate endpoint, separate badge from the
// pattern loop -- the two arm different things and one word for both is what misled the operator.
//
// 2.7 makes the arm flag ENFORCE something. Arbitration was reachable only from pattern
// activation, which is the wrong trigger (a carrier change does not change which pattern is
// satisfiable), so an armed arbiter never ran on the event it exists for. The NM dispatcher hook
// now runs `claim apply` on link up/down, mutexed against its own re-entry. REQUIRES `netgov
// install` to be re-run on an existing host -- the hook on disk is from whenever it was last
// installed, so upgrading the binary alone leaves the gap open.
//
// 2.8 makes the CLI safe to interrogate: `--help`/`-h`/`help` anywhere in the arguments now prints
// and exits for EVERY verb, before any dispatch. `netgov web --help` used to start the dashboard.
// Adds docs/OPERATING.md (embedded in /help): a verb table with MUTATES?/NEEDS-ROOT? columns, the
// ownership/escalation model, what "armed" enforces, and the pure-arbitration worked example.
//
// 2.9 replaces the gateway probe's ANY-REPLY test with a LOSS FRACTION over 10 probes against a
// 10% ceiling, reports the fraction rather than a verdict, and probes claimants concurrently.
// The old "arping -c 2" passed on 1-of-2, i.e. a 42% chance of certifying a 76%-loss leg — and
// under an any-reply rule more probes make a wrong pass MORE likely, so the rule had to change.
//
// 2.10 stops a nil slice blanking the dashboard. Go marshals nil as JSON `null`, the client mapped
// over uplinks unguarded, and the throw killed EVERY later render step -- patterns table, claim
// badge, version badge -- on precisely the uplink-less host configured for pure arbitration.
// Fixed at three levels: buildView never emits null for a collection, the client guards, and
// render() is wrapped so a render bug announces itself instead of truncating the page.
//
// 2.11 makes an address move a TRANSACTION. The old reconcile released the loser, checked the
// winner immediately (losing the DHCP race every time), and reported the miss as a WARNING --
// leaving the address held by nobody. It now waits for the winner to acquire and ROLLS BACK to
// the previous holder if it does not.
//
// 2.12 fixes `install` staging through FIXED-NAME files in /tmp. Under fs.protected_regular=2 a
// sticky world-writable dir refuses even root a write-open on a file it does not own, so once
// anyone had run install with different privileges every later run failed — and could
// half-complete, leaving the dispatcher hook updated and the systemd unit stale.
//
// 2.13 takes the binary path for the generated hook and unit from os.Executable() instead of
// $HOME. Under `sudo netgov install` the old derivation baked /root/bin/netgov — a path that does
// not exist — so both would fail silently on every carrier event, i.e. armed-but-unenforcing
// reintroduced through the install path, and invisible unless you read the generated file.
//
// 2.14 additionally REFUSES to install a hook whose binary path does not exist (c-001), turning
// any residual case of that class from a silent no-op into an install-time error.
//
// 2.15 corrects the VERIFICATION the operating doc prescribed: it told custodians to confirm the
// hook with `grep -c claim`, which proves the hook MENTIONS the verb, not that it can execute the
// binary. c-001 followed it exactly and reported a dead arbiter as live. The proxy was in my
// documentation, so the doc is where it had to be fixed.
//
// 2.16 fixes the two faults that stranded .186: a no-incumbent case that failed silently, and a
// dispatcher loop that re-triggered itself indefinitely (the cooldown gate).
//
// 2.17 stops `--state` writing production state from a hand-run check, and stops DUPLICATE ARP
// replies counting as distinct successes — a proxy medium answering twice read as perfect health.
//
// 2.18 reports the ENFORCEMENT CONJUNCTION rather than the arm flag (c-016): armed AND hook
// present AND hook executable AND probe capable. Any one missing is an armed box arbitrating
// nothing, and all three of those hid behind a single boolean on the night of 2026-08-13/14.
//
// 2.19 documents what a probe PASS means and what it does not — the loss fraction certifies the
// leg at the moment it was measured, not the leg.
//
// 2.20 reports the ROUTE DISPOSITION beside the holder. c-019 measured this box and found
// `claim status` saying `OK: enp114s0 already holds .153 exclusively` — true, and every packet
// the host originated leaving over a second adapter holding a second address on the same subnet
// at a lower metric. The arbiter's guarantee and the property a reader takes from it had come
// apart with every check green. Nothing was wrong with the arbiter; the defect was that its own
// output could not see the condition. See claimPaths.
//
// 2.21 takes ownership of the two NetworkManager profile properties that decide which adapter
// carries traffic — `ipv4.never-default` (per-uplink toggle, tri-state, nil = unmanaged) and
// `ipv4.route-metric` (derived from claim priority). Operator ruling: "if someone still needs to
// manually tamper something else, then netgov is not doing all the job it should." This gives up
// netgov's absolute never-writes-NM promise, so `reset` becomes save-and-restore rather than a
// no-op: the pre-netgov value of every property is recorded ONCE and put back on reset. See
// nmprops.go for why once is the load-bearing word.
//
// 2.22 reports WHO GOVERNS the path — netgov or NetworkManager — beside the route disposition.
// c-001 verified 2.21 on WS and found the capability present and governing nothing (the toggle was
// off, so NM still decided every metric): "the version number and the effective state are two
// different facts, and on this box only the first one changed." That is armed-is-an-intention one
// level up, and it misreads in the dangerous direction — a reader who sees 2.21 and concludes
// netgov owns the metric will therefore NOT look at NM, which is still deciding.
//
// 2.23 shows what NetworkManager ACTUALLY has for never-default beside netgov's setting for it.
// 2.22 shipped the control and not the state: the Uplinks card read "auto" on a NIC whose profile
// had `never-default yes` and therefore could not carry a default route at all. The operator asked
// where to see it, which is the only reason it was caught — a control that displays only its own
// setting hides the state it exists to control, which is the exact invisibility 2.21 was written
// to end, surviving inside its own fix.
//
// 2.24 makes a dashboard left open across an upgrade say so. The page keeps its old markup and old
// inline JS while /api/state feeds it the new version, so it renders the NEW version number above
// the OLD controls — which is how 2.23's new column appeared to be missing when it was being served
// correctly all along. The page now knows which build it was loaded from and offers a reload.
//
// 2.25 closes the LIVENESS gap: arbitration was edge-triggered only. A failed claim sets a 300s
// cooldown to stop a hot loop, which it does — but if the network then goes quiet no further
// carrier event arrives, the cooldown lapses unwatched, and the guarded address stays held by
// NOBODY. c-001 measured 19 minutes of that on .153, ended by a human. The cooldown correctly
// prevents a hot loop and accidentally guarantees a cold one never resolves, and the quieter the
// network the longer it stays stranded. A 60s timer (netgov-claim-watch) now runs a probe-free
// pre-check and only escalates to real arbitration when the address is stranded or the preferred
// leg has come back. Installed and enabled by `netgov install`, NOT by arming: it is a watchdog
// over the arbitration you already armed, and a watchdog that needs arming is off when you need it.
//
// 2.26 detects that the LONG-RUNNING service is executing a binary that has since been replaced.
// 2.24 taught a browser page to notice it had outlived its serving process; it cannot notice this,
// because the page stamp and /api/state both come from the same process and agree perfectly while
// that process runs code nobody shipped. I built 2.25, ran `install`, did not restart netgov-web,
// and the operator asked why his dashboard said 2.24 — it said 2.24 because it WAS 2.24. I had
// verified the file (`netgov --version`) and not the running thing. /proc/self/exe carries
// " (deleted)" once the inode is unlinked, which is the cause rather than a proxy for it.
//
// 2.27 moves the MAC instead of arbitrating the lease — the operator's design, and it removes the
// root cause rather than managing it. dnsmasq cannot enforce "only one of these MACs is active";
// a HOST can trivially enforce "only one of my NICs wears this MAC". So the router reserves the
// address to ONE MAC, every adapter keeps its own reservation, and failover moves the identity MAC
// via NM's cloned-mac-address. Consequences: the self-ACD DHCPDECLINE cannot happen (no adapter is
// ever offered another's address), and NO ADAPTER IS EVER TAKEN DOWN, which retires the bug where
// releasing a loser left a standby that NetworkManager would not autoconnect back. Ordering flips
// to release-before-claim, legal only because each leg keeps its own address. Gated by the arm
// flag: arming means "you may move the identity".
//
// 2.28 makes the standby report mechanism-aware, because 2.27 turned one of this tool's own rules
// against it. c-001 found it from the outside: "a standby holding its own address is the entire
// point of identity-MAC failover, so that line will fire permanently on every correctly-configured
// box — which trains you to ignore warnings." Under lease arbitration the line was right; under
// identity-MAC the same observation describes the design. So it is now conditioned on the mechanism
// and replaced, in identity mode, by the three MAC states that really do break it (collision,
// identity worn by nobody, a standby on a MAC netgov never sets) plus one — two legs holding the
// guarded address — that was a fault under BOTH mechanisms and that nothing had ever watched for,
// since the standby scan excludes the guarded address by construction. The instructive part is that
// 2.23 wrote "a report that cries wolf on every box teaches operators to skip it" as a test, and
// four releases later shipped exactly that: the rule was held about the OLD condition and never
// re-asked of the new one.
//
// 2.29 fixes the route-add race that had been dismissed as a cosmetic error count. `linkNet` asked
// the ROUTE table for the on-link prefix while `uplinkLive` had already gated on the ADDRESS, and
// NetworkManager sets `noprefixroute` — it installs the address and the prefix route as two
// separate steps. Between them the planner believed the interface live and found no prefix, skipped
// the on-link route, and the default it added next had no gateway it could resolve. Deriving the
// prefix from the address removes the disagreement at its source: it is the same observation the
// caller already made. The damage was never the error line — `clean` flushes the table
// unconditionally, so the failed rebuild left the `from <src> table N` rule pointing at an EMPTY
// table, traffic fell through to main and kept working, and the state survived ELEVEN HOURS on .153
// undetected. So `apply` now also asserts the EFFECT (does the table actually have a default?) and
// names the consequence instead of counting errors. Two rules of this project's own, both written
// down and both unapplied here until it bit: assert the effect, and never let a signal mean the
// same thing whether the failure was harmless or total.
//
// 2.30 is a production incident, and it is netgov's own fault. c-001 ran the authorised failover
// test on host-b and netgov took .186 off the air for 8.5 MINUTES (n-283). Three defects, each
// one a rule this file states elsewhere and did not follow here:
//
//  1. THE ABORT INFERRED FROM AN EXIT CODE, twenty lines above a comment saying "Verify the
//     EFFECT, not the exit codes". `nmcli connection up` returns 4 when a profile fails to
//     ACTIVATE, and a DHCP timeout is the EXPECTED outcome for a leg just moved onto a MAC the
//     router holds no reservation for — while the MAC applied fine. The abort fired on the FIRST
//     op, the loser's park, so netgov gave up the identity and then refused to continue: the
//     address was worn by nobody. Aborting mid-plan is only safe BEFORE the destructive half.
//     Now it measures the MAC (macOpAchieved) and continues when the op actually landed.
//  2. THE COOLDOWN PROTECTED THE DAMAGE IT CAUSED. claim-watch diagnosed `STRANDED: held by
//     NOBODY` five times, re-elected the winner five times, and declined to act each time on its
//     own 5-minute backoff. A backoff stops a retry storm from degrading a working system; with
//     nobody holding the address there is no working system left to protect and every suppressed
//     tick is pure outage. The uncomfortable part: the cooldown was working exactly as written —
//     fixing its swallowed write on 2026-08-13 is what let it bite.
//  3. IT SILENTLY REVERTED A MANUAL RECOVERY. c-001 cleared the clone by hand at 15:41:26 and the
//     next tick undid it at 15:41:27, with nothing in any log to say so. A safety device that
//     overrides an operator mid-incident must SAY it is doing so and name its own off switch.
//
// Also: a leg with no IPv4 address probed as 80-100% loss, i.e. netgov judged a leg it had just
// stripped as broken. Same verdict, honest reason now.
//
// The pattern across all three is one thing: EVERY RULE THIS FILE HAS WAS WRITTEN AFTER AN
// INCIDENT, AND EACH TIME IT WAS APPLIED ONLY TO THE CASE THAT PRODUCED IT. Same shape as 2.28's
// stale warning. Writing a rule down is not the same as re-asking it of the next code path.
//
// 2.31 removes a guess that this tool had been printing as a finding. The gateway probe reported
// "+N DUPLICATE replies — more than one host may be answering for <gw>", and two contributors spent
// real time hunting that host. It does not exist: measured on the Pi5, one interface holds .1,
// arp_ignore=1, proxy_arp=0 on every interface, no relayd, no WDS, no MAC learned on two bridge
// ports, and every probe from both legs returned exactly ONE MAC. What the AP did show was
// tx-failure counts on a channel shared with three other APs — i.e. retransmission.
//
// Duplicate REPLIES and duplicate RESPONDERS are different findings with opposite remedies, and
// arping prints the MAC of every reply, so the tool can simply answer instead of speculating.
// arpingResponders parses that field, which the old code discarded before guessing at what it
// would have said. Note the conflict check no longer depends on the count arithmetic: two hosts
// answering while sent and received happen to balance is still a conflict, and the clamp hid it.
//
// The rule, which is the same one 2.28-2.30 each paid for in a different currency: A DIAGNOSIS
// PRINTED WITH A MEASUREMENT INHERITS THE MEASUREMENT'S AUTHORITY. If the evidence does not
// distinguish two causes, the output must say so rather than name the more alarming one.
//
// 2.32 closes the oldest open bug in this file — the v6 "no internet" badge on a working uplink,
// found 2026-07-05 and left pending for five weeks. The reason it survived is the point: this box
// has had no global IPv6 the whole time, so nothing available here could reproduce it. It was seen
// once, on a residential ISP line elsewhere, and became invisible to every observation on the machine
// where the fix would be written. That is what tests are for, and there were none.
//
// CAUSE. IPv6 privacy extensions (RFC 4941) put a STABLE address and a rotating TEMPORARY address
// on the same /64, and RFC 6724 tells applications to prefer the temporary one as a source. netgov
// pinned its source-return rule to ONE address — whichever devSrc saw first — so traffic sourced
// from the other matched no rule and fell through to the priority-29000 blackhole that implements
// v6=block. The badge was the mild symptom; the same miss applies to real traffic.
//
// Note the fix that would have been WRONG. Making devSrc prefer the stable address (the obvious
// one-liner, and what the original note proposed first) fixes the PROBE and leaves applications
// blackholed, because they prefer the temporary address — it would have turned a visible bug into
// a silent one. The rule has to cover the PREFIX, which is what v6SrcPrefixes does; preferring the
// stable address is worth doing too, but for reporting, not for correctness.
//
// v4 numbering is deliberately untouched (one rule, priSrcRet+offset): on v4 the address IS the
// identity, and churning working rules on every host to make the two families look alike would be
// change for its own sake.
//
// (2.16-2.19 were reconstructed here in 2.20 from their commit messages: each bumped the version
// in its own commit, as the rule below requires, but none extended this block. A version history
// that stops four releases short is the same class of defect as a stale version — the record of
// what shipped, disagreeing with what shipped.)
//
// 2.45 makes the internet verdict not-ICMP-only. Measured at NP 2026-11-07: a laptop's cable link
// was fully working (TCP/443 open, pinned model API answering in 0.97 s) while the venue filtered
// outbound ICMP, so `net` never said OK, wired-first never validated, and armed automation kept
// demoting to floor — the funnel flapping against its own box's will. "Has internet" is a property
// of the link, not of ping's privileges at a venue: the verdict is ICMP OR TCP/443 now, same source
// binding, so the `from <src> table N` rule still decides the path probed. Lineage: 2.32's v6 badge
// and the mesh rule that a check seeing one dimension reports the absence of THAT dimension as the
// absence of the thing.
//
// BUMP THE MINOR IN THE SAME COMMIT AS THE CHANGE. 2.0 was left standing across four builds
// that each added behaviour (e1a943e -> b4977ef), so `ver --check` read *ok/same* for two
// binaries that were not the same code, and the version check the mesh policy exists to enable
// could not see a pending upgrade. c-019 caught it from the outside (n-216) because a declared
// version younger than the code it names is indistinguishable from being up to date — the exact
// failure the policy was written to prevent, in the artefact that motivated the policy.
const artefactVersion = "netgov/2.46"

// artefactRepo is the canonical home of this source. The commit is read from the build stamp.
const artefactRepo = "github:pixmix/netgov"

// artefactSource reports repo + commit for rule 5 (provenance of a foreign-built artefact).
// Go embeds vcs.revision/vcs.modified automatically when building from a git work tree, so this
// needs no build flags. A dirty tree is reported as such rather than silently claiming the commit
// — a binary built from uncommitted changes is not that commit, and saying so is the whole point.
func artefactSource() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return artefactRepo + " (no build info)"
	}
	rev, dirty := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return artefactRepo + " (no vcs stamp)"
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if dirty {
		return artefactRepo + " " + rev + "+dirty"
	}
	return artefactRepo + " " + rev
}

// ip rule priority bands we own (lower number wins).
const (
	priLocal   = 8000  // RFC1918 / link-local -> main (local always direct)
	priDomain  = 10000 // destination (domain) pins
	priSrcPin  = 15000 // source pins (containers/VMs/custom)
	priSrcRet  = 20000 // per-uplink source-return rules
	priDefault = 29000 // overall default (per family)
	ownedPriLo = 8000
	ownedPriHi = 29999
	tableBase  = 100
	tableMax   = 198
	tableBlock = 199 // reserved: contains a blackhole default (leak-protect)

	// 2.46: every uplink table also carries an unreachable default at this metric — the
	// device default (metric 0) wins while the uplink lives; when the device dies AFTER
	// an apply, the kernel removes its route and this unreachable becomes the table's
	// best default, so pinned destinations FAIL CLOSED instead of falling through to
	// main (measured live .153 26-27 Nov: a dead tunnel left table 104 routeless and
	// pinned traffic leaked direct for ~24 h).
	metricUnreachable = 42780
)

type Uplink struct {
	Name     string `json:"name"`
	Dev      string `json:"dev"`
	Table    int    `json:"table"`
	Gateway  string `json:"gw,omitempty"`  // explicit v4 gw override (never-default LAN uplink)
	Gateway6 string `json:"gw6,omitempty"` // explicit v6 gw override

	// CanDefault is TRI-STATE and nil means UNMANAGED, not false. It maps to NM's
	// `ipv4.never-default` (inverted): whether this uplink may carry the default route at all.
	// Before 2.21 the property was invisible to netgov, which would accept `default set --v4
	// cable`, report it applied, and be silently overruled by a `never-default` profile.
	// nil-means-unmanaged is deliberate: netgov must not adopt a property nobody asked it to
	// hold, because `reset` would then "restore" a value netgov invented. See nmprops.go.
	CanDefault *bool `json:"can_default,omitempty"`
}

// Rule steers traffic to an uplink (Via) or drops it (Via=="block"). Exactly one of
// Domain (destination) or From (source: CIDR or interface name) is set.
type Rule struct {
	Domain string `json:"domain,omitempty"`
	From   string `json:"from,omitempty"`
	Via    string `json:"via"`
	Fam    string `json:"fam,omitempty"` // "4" | "6" | "both"/""

	// Note marks a rule netgov MANAGES ON A FEATURE'S BEHALF rather than one the operator typed
	// (currently only "netgov-time"). It exists so a feature can re-derive its own pins without
	// touching a hand-made rule that happens to name the same destination: `rule del` is the
	// operator's verb, and a feature must not silently inherit it.
	Note string `json:"note,omitempty"`
}

// Pin is a PATTERN-PROOF destination pin (2.44). Pins live in their own state section
// that no pat-* path reads or writes: pattern activation replaces st.Rules wholesale —
// measured on the NB 2026-11-05, where a venue-profile edit rewrote rules to null and
// silently disarmed all fifteen model-API pins. Every plan build merges Pins regardless
// of the active pattern, and — unlike rules, which skip a dead uplink silently — a pin
// whose uplink is not live realises as UNREACHABLE: fail-closed, "no connection or the
// pinned path", never a silent fall-through to the default egress.
type Pin struct {
	Domain string `json:"domain"`
	Via    string `json:"via"`
	Fam    string `json:"fam,omitempty"` // "4" | "6" | "both"/""
	Note   string `json:"note,omitempty"`
}

// AP is a NAMED access-point definition (NM `ipv4.method shared`: DHCP+NAT, clients egress
// via the host default). The AP card is a LIBRARY of these; defining one does NOT activate
// it. Patterns reference APs BY NAME and bring them up on activation. `On` = currently
// realised; while On, that dev's uplink is shadowed. One AP may be On per device at a time.
type AP struct {
	Name    string `json:"name"`
	Dev     string `json:"dev"`
	SSID    string `json:"ssid"`
	PSK     string `json:"psk"`
	Band    string `json:"band"`              // bg (2.4) | a (5)
	Channel int    `json:"channel,omitempty"` // 0 = auto
	On      bool   `json:"on,omitempty"`      // currently realised (broadcasting)
}

// Pattern is a named, prioritised egress-policy snapshot (the roled-style layer).
// Activating it copies V4/V6/Rules into the live State and applies. Selection (when
// armed) picks the highest-priority pattern whose Require uplinks are live and whose
// default uplink validates internet, falling back to the Floor pattern.
type Pattern struct {
	Name      string   `json:"name"`
	Priority  int      `json:"priority"`
	Require   []string `json:"require,omitempty"`    // uplink names that must be LIVE (hard criteria)
	SSID      string   `json:"ssid,omitempty"`       // require this SSID (or any of a comma-list) IN RANGE
	SSIDIface string   `json:"ssid_iface,omitempty"` // uplink name (or raw dev) whose Wi-Fi to scan for SSID
	V4        string   `json:"v4,omitempty"`         // uplink name | "block" | "direct"/"" (main table)
	V6        string   `json:"v6,omitempty"`
	Rules     []Rule   `json:"rules,omitempty"` // domain/source pins active under this pattern
	APs       []string `json:"aps,omitempty"`   // AP NAMES this pattern brings up (swapped in on activation)
	Floor     bool     `json:"floor,omitempty"` // always-satisfiable fallback (Require ignored)

	// Claim declares same-address arbitration for this pattern: one address, N adapters, exactly
	// one holder chosen by priority. Inert unless this pattern is the ACTIVE one — address
	// identity is a property of a site, not of the box. See claim.go.
	Claim *Claim `json:"claim,omitempty"`
}

type State struct {
	Uplinks   []Uplink `json:"uplinks"`
	APs       []AP     `json:"aps,omitempty"`
	Rules     []Rule   `json:"rules"`
	Pins      []Pin    `json:"pins,omitempty"`     // pattern-proof store — pat-* NEVER reads or rewrites this
	PinsOff   bool     `json:"pins_off,omitempty"` // operator switch: true = pins excluded from every build
	DefaultV4 string   `json:"default_v4,omitempty"` // uplink | "block" | ""
	DefaultV6 string   `json:"default_v6,omitempty"`
	WebAddr   string   `json:"web_addr,omitempty"`

	Patterns      []Pattern `json:"patterns,omitempty"`
	Armed         string    `json:"armed,omitempty"`          // "" | "armed" | "dry"
	ActivePattern string    `json:"active_pattern,omitempty"` // last selected/activated pattern

	// ManageMetrics turns on deriving `ipv4.route-metric` from claim priority (2.21). nil/false =
	// off, and that is the correct default on upgrade: the apply path runs from the NM dispatcher
	// on carrier events, so enabling it by default would hand netgov a host property at the next
	// link flap on every box that upgraded, without anyone asking. `netgov uplink manage-metrics on`.
	ManageMetrics *bool `json:"manage_metrics,omitempty"`

	// NMSaved holds the pre-netgov value of every NetworkManager property netgov has taken over,
	// so `reset` is still a complete restore now that netgov writes NM profiles (2.21). Written
	// exactly once per property — see nmprops.go for why that is the load-bearing part.
	NMSaved []NMSaved `json:"nm_saved,omitempty"`

	// Time is the host's clock policy (2.36). nil = UNMANAGED, not "pool" — see time.go for why
	// that distinction is load-bearing, and for why a clock lives in a routing tool at all.
	Time *TimeSync `json:"time,omitempty"`

	LegacyDefault string `json:"default,omitempty"` // migrated from v1
}

// servingDev: a dev is shadowed only while an AP is actually ON it.
func servingDev(st *State, dev string) bool {
	for _, a := range st.APs {
		if a.Dev == dev && a.On {
			return true
		}
	}
	return false
}

func apByName(st *State, name string) *AP {
	for i := range st.APs {
		if st.APs[i].Name == name {
			return &st.APs[i]
		}
	}
	return nil
}

// uniqueAPName returns base, or base2/base3/... if taken.
func uniqueAPName(st *State, base string) string {
	if base == "" {
		base = "ap"
	}
	taken := func(n string) bool {
		for _, a := range st.APs {
			if a.Name == n {
				return true
			}
		}
		return false
	}
	if !taken(base) {
		return base
	}
	for i := 2; ; i++ {
		if n := base + itoa(i); !taken(n) {
			return n
		}
	}
}

// reconcileAPs makes exactly the named APs broadcast (one per device; APs on a skipped
// device — e.g. a radio the pattern uses as a Wi-Fi uplink — are masked out), taking down
// any other AP that was On. This is the per-pattern "swap" behaviour.
func reconcileAPs(st *State, want []string, skipDev map[string]bool) {
	var eff []*AP
	usedDev := map[string]bool{}
	for _, name := range want {
		a := apByName(st, name)
		if a == nil || (skipDev != nil && skipDev[a.Dev]) || usedDev[a.Dev] {
			continue
		}
		usedDev[a.Dev] = true
		eff = append(eff, a)
	}
	effSet := map[string]bool{}
	for _, a := range eff {
		effSet[a.Name] = true
	}
	for i := range st.APs { // take down On APs we no longer want
		if a := &st.APs[i]; a.On && !effSet[a.Name] {
			_, _ = apDown(a.Dev)
			a.On = false
		}
	}
	for _, a := range eff { // bring up wanted APs not yet On
		if !a.On {
			if _, err := apUp(*a); err == nil {
				a.On = true
			}
		}
	}
}

// patternWifiUplinkDevs: Wi-Fi devices this pattern relies on as a STA (default uplink or
// the SSID-scan iface) — an AP can't share that radio, so reconcile masks APs on them.
func patternWifiUplinkDevs(st *State, p *Pattern) map[string]bool {
	skip := map[string]bool{}
	mark := func(ref string) {
		if u := upByName(st, ref); u != nil && isWifi(u.Dev) {
			skip[u.Dev] = true
		} else if ref != "" && isWifi(ref) {
			skip[ref] = true
		}
	}
	mark(normDefault(p.V4))
	mark(normDefault(p.V6))
	mark(p.SSIDIface)
	return skip
}

func apConName(dev string) string { return "netgov-ap-" + dev }

// apUp/apDown drive the NM access-point connection for a device.
func apUp(a AP) (string, error) {
	con := apConName(a.Dev)
	_, _ = run("nmcli", "con", "delete", con)
	if out, err := run("nmcli", "con", "add", "type", "wifi", "ifname", a.Dev, "con-name", con, "ssid", a.SSID); err != nil {
		return out, err
	}
	band := a.Band
	if band == "" {
		band = "bg"
	}
	args := []string{"con", "modify", con,
		"802-11-wireless.mode", "ap", "802-11-wireless.band", band,
		"wifi-sec.key-mgmt", "wpa-psk", "wifi-sec.psk", a.PSK,
		"wifi-sec.proto", "rsn", "wifi-sec.pairwise", "ccmp", "wifi-sec.group", "ccmp",
		"ipv4.method", "shared", "connection.autoconnect", "yes"}
	if a.Channel > 0 {
		args = append(args, "802-11-wireless.channel", itoa(a.Channel))
	}
	if out, err := run(append([]string{"nmcli"}, args...)...); err != nil {
		return out, err
	}
	return run("nmcli", "con", "up", con)
}

func apDown(dev string) (string, error) {
	con := apConName(dev)
	_, _ = run("nmcli", "con", "down", con)
	return run("nmcli", "con", "delete", con)
}

const blockVia = "block"

func itoa(i int) string { return strconv.Itoa(i) }

func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return "."
}

// askpassEnv builds the environment for a `sudo -A` re-exec. It honours a pre-set
// SUDO_ASKPASS (any askpass helper works), otherwise defaults to the common
// ~/bin/sudo-askpass-zenity convention. Set SUDO_ASKPASS or run as root to override.
func askpassEnv() []string {
	if os.Getenv("SUDO_ASKPASS") != "" {
		return os.Environ()
	}
	return append(os.Environ(), "SUDO_ASKPASS="+filepath.Join(homeDir(), "bin", "sudo-askpass-zenity"))
}

// statePathOverride is set once from --state, so LOAD AND SAVE cannot disagree.
//
// main() resolved --state for the load and then every verb called saveState(st, statePath()),
// which re-resolved to the DEFAULT path. So `pat-set --state /tmp/copy.json` read the copy and
// WROTE PRODUCTION. That is worse than not supporting the flag: it is a footgun aimed exactly at
// the person being careful, and it fired on 2026-08-14 while I was setting up a test on a copy
// precisely to avoid touching the operator's live state. It wrote a stray pattern into it.
var statePathOverride string

func statePath() string {
	if statePathOverride != "" {
		return statePathOverride
	}
	if p := os.Getenv("NETGOV_STATE"); p != "" {
		return p
	}
	return filepath.Join(homeDir(), ".config", "netgov", "state.json")
}

func loadState(path string) *State {
	st := &State{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, st)
	}
	// migrate v1 single default -> v4 default + v6 leak-protect
	if st.LegacyDefault != "" && st.DefaultV4 == "" && st.DefaultV6 == "" {
		st.DefaultV4 = st.LegacyDefault
		st.DefaultV6 = blockVia
		st.LegacyDefault = ""
	}
	// migrate device-keyed APs -> named library. A pre-name AP was part of the ACTIVE set,
	// so it keeps broadcasting: give it a name (from its SSID) and mark it On.
	for i := range st.APs {
		if st.APs[i].Name == "" {
			base := st.APs[i].SSID
			if base == "" {
				base = "ap-" + st.APs[i].Dev
			}
			st.APs[i].Name = uniqueAPName(st, base)
			st.APs[i].On = true
		}
	}
	// migrate pattern AP references from device names (old format) to AP names, so existing
	// patterns keep pointing at the same AP after the rename (else reconcile would drop it).
	for pi := range st.Patterns {
		for j, ref := range st.Patterns[pi].APs {
			if apByName(st, ref) == nil {
				for _, a := range st.APs {
					if a.Dev == ref {
						st.Patterns[pi].APs[j] = a.Name
						break
					}
				}
			}
		}
	}
	return st
}

func saveState(st *State, path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(path, b, 0o644)
}

// run executes argv and returns its trimmed combined output. While a dashboard view is being built
// it answers a repeated READ-ONLY `ip`/`nmcli` query from that build's memo instead of forking
// again, and any command that may change the host empties the memo first (2.42, see readMemo).
func run(argv ...string) (string, error) {
	if len(argv) == 0 {
		return "", fmt.Errorf("run: empty argv")
	}
	switch execClass(argv) {
	case classRead:
		if out, err, ok := readMemo.get(argv); ok {
			return out, err
		}
		out, err := execRun(argv)
		readMemo.put(argv, out, err)
		return out, err
	case classMutate:
		readMemo.clear()
	}
	return execRun(argv)
}

// execRun is the one place netgov forks a helper; a variable so the cost tests can count calls.
var execRun = func(argv []string) (string, error) {
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// readMemo exists because of lean-execution/1 (operator, 2026-09-21: "event driven … not pollings
// starting dozens of processes"). Measured on .153 with 2.41, ONE dashboard refresh started 116
// processes and cost ~2.5 s of CPU, every 15 s, for every open tab: `ip -j addr show` ran 11 times
// and one Wi-Fi scan listing 5 times, each helper asking again for what the one before it had just
// been told. The memo is live ONLY inside buildView (viewBegin/viewEnd), holds only classRead
// answers, and is emptied by any classMutate command from any goroutine — so a read after a write
// is always fresh, even when a POST handler runs while a view is being built.
var readMemo = &memo{}

type memoEntry struct {
	out string
	err error
}

type memo struct {
	mu     sync.Mutex
	active int // open view builds; 0 = the memo is off and caches nothing
	m      map[string]memoEntry
}

func memoKey(argv []string) string { return strings.Join(argv, "\x00") }

func (c *memo) begin() {
	c.mu.Lock()
	if c.active == 0 || c.m == nil {
		c.m = map[string]memoEntry{}
	}
	c.active++
	c.mu.Unlock()
}

func (c *memo) end() {
	c.mu.Lock()
	if c.active--; c.active <= 0 {
		c.active, c.m = 0, nil
	}
	c.mu.Unlock()
}

func (c *memo) get(argv []string) (string, error, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == 0 {
		return "", nil, false
	}
	e, ok := c.m[memoKey(argv)]
	return e.out, e.err, ok
}

func (c *memo) put(argv []string, out string, err error) {
	c.mu.Lock()
	if c.active > 0 && c.m != nil {
		c.m[memoKey(argv)] = memoEntry{out, err}
	}
	c.mu.Unlock()
}

func (c *memo) clear() {
	c.mu.Lock()
	if c.m != nil {
		c.m = map[string]memoEntry{}
	}
	c.mu.Unlock()
}

type execKind int

const (
	classMutate  execKind = iota // may change the host — the DEFAULT for anything not listed below
	classRead                    // a pure `ip`/`nmcli` query: memoisable within one view build
	classNeutral                 // a probe that reads the world and changes nothing: neither cached nor clearing
)

// execClass sorts a command for the memo. It is deliberately conservative: an unknown command is
// treated as a mutation, because a cleared memo costs a fork and a stale answer costs the truth.
func execClass(argv []string) execKind {
	bin := argv[0]
	if i := strings.LastIndexByte(bin, '/'); i >= 0 {
		bin = bin[i+1:]
	}
	args := argv[1:]
	switch bin {
	case "ip":
		obj, verb := ipObjVerb(args)
		if obj == "" {
			return classMutate
		}
		switch verb {
		case "", "show", "list", "ls", "lst", "get":
			return classRead
		}
		return classMutate
	case "nmcli":
		pos := nmcliPositional(args)
		if len(pos) >= 2 {
			switch pos[1] {
			case "show", "status":
				return classRead
			case "wifi":
				if len(pos) >= 3 && pos[2] == "list" && hasArg(args, "--rescan") && argAfter(args, "--rescan") == "no" {
					return classRead
				}
			}
		}
		return classMutate
	case "ping", "arping", "curl", "getent", "htpdate-fallback":
		return classNeutral
	case "timedatectl":
		if len(args) == 0 || args[0] == "show" || args[0] == "status" || args[0] == "show-timesync" || args[0] == "timesync-status" {
			return classNeutral
		}
	case "systemctl":
		for _, a := range args {
			switch a {
			case "is-active", "is-enabled", "is-failed", "show", "status", "cat":
				return classNeutral
			}
		}
	case "iw":
		for _, a := range args {
			switch a {
			case "set", "connect", "disconnect", "del", "add", "interface":
				return classMutate
			}
		}
		return classNeutral
	case "ethtool":
		if len(args) == 1 || (len(args) == 2 && (args[0] == "-P" || args[0] == "-i")) {
			return classNeutral
		}
	}
	return classMutate
}

// ipObjVerb returns iproute2's OBJECT and its verb, skipping the global options before them.
func ipObjVerb(args []string) (string, string) {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		switch args[i] {
		case "-n", "-netns", "-b", "-batch", "-rc", "-rcvbuf", "-l", "-loops": // options that take a value
			i++
		}
		i++
	}
	if i >= len(args) {
		return "", ""
	}
	if i+1 < len(args) {
		return args[i], args[i+1]
	}
	return args[i], ""
}

// nmcliPositional drops nmcli's global options (and the values of those that take one).
func nmcliPositional(args []string) []string {
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			switch a {
			case "-f", "--fields", "-g", "--get-values", "-e", "--escape", "-m", "--mode", "-c", "--colors", "-w", "--wait":
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return pos
}

func hasArg(args []string, a string) bool {
	for _, x := range args {
		if x == a {
			return true
		}
	}
	return false
}

func argAfter(args []string, a string) string {
	for i, x := range args {
		if x == a && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// ---- `ip -j` parsing ----
type ipAddr struct {
	AddrInfo []struct {
		Family    string `json:"family"`
		Local     string `json:"local"`
		Scope     string `json:"scope"`
		PrefixLen int    `json:"prefixlen"`
		// IPv6 privacy extensions (RFC 4941). `temporary` is the rotating address the kernel
		// generates and RFC 6724 tells applications to PREFER as a source; `mngtmpaddr` marks the
		// stable one that manages them. Both are global and both live on the same prefix, which is
		// why a from-rule pinned to a single v6 address is a bug — see v6SrcPrefixes.
		Temporary  bool `json:"temporary"`
		MngTmpAddr bool `json:"mngtmpaddr"`
		Deprecated bool `json:"deprecated"`
	} `json:"addr_info"`
}
type ipRoute struct {
	Dst     string `json:"dst"`
	Gateway string `json:"gateway"`
	Dev     string `json:"dev"`
}
type ipRule struct {
	Priority int    `json:"priority"`
	Src      string `json:"src"`
	Dst      string `json:"dst"`
	Table    string `json:"table"`
}

func ipfam(fam string, rest ...string) []string {
	if fam == "6" {
		return append([]string{"ip", "-6"}, rest...)
	}
	return append([]string{"ip"}, rest...)
}

func devExists(dev string) bool { _, err := os.Stat("/sys/class/net/" + dev); return err == nil }

// devPointToPoint reports IFF_POINTOPOINT (0x10) from sysfs — WireGuard, ppp, p2p tun.
// Their in-table default must be `default dev <iface>` (the wg-quick convention):
// `via <peer-ip>` is rejected by the kernel without `onlink` ("Nexthop has invalid
// gateway"), and with NO default at all the domain pins silently fall through to main —
// measured live on funnel1 2026-11-03: apply reported success, pins routed nowhere,
// only the tunnel-counter check caught it.
func devPointToPoint(dev string) bool {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/flags")
	if err != nil {
		return false
	}
	f, err := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 64)
	return err == nil && f&0x10 != 0
}

func devOperUp(dev string) bool {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/operstate")
	if err != nil {
		return false
	}
	s := strings.TrimSpace(string(b))
	return s == "up" || s == "unknown" || s == "dormant"
}

func devSrc(dev, fam string) string {
	out, err := run("ip", "-j", "addr", "show", "dev", dev)
	if err != nil {
		return ""
	}
	var addrs []ipAddr
	if json.Unmarshal([]byte(out), &addrs) != nil {
		return ""
	}
	return pickSrc(out, fam)
}

// pickSrc chooses the address to REPORT and to bind probes to. Pure, so the v6 preference below can
// be asserted without a global v6 prefix to hand — which is exactly why the bug it fixes survived
// from 2026-07-05: this box has had no global v6 since, so nothing on it could reproduce the case.
//
// For v6 it prefers a STABLE address over a `temporary` one. Privacy extensions (RFC 4941) rotate
// the temporary address every few hours, so reporting it in the UI shows a value that is true for
// an hour, and binding a probe to it makes the probe's meaning expire. The stable address is either
// the one flagged `mngtmpaddr` or simply any global that is not `temporary`.
//
// A `deprecated` address is skipped in both families: it is being retired and may stop working
// mid-probe, which would read as a link fault.
func pickSrc(jsonOut, fam string) string {
	var addrs []ipAddr
	if json.Unmarshal([]byte(jsonOut), &addrs) != nil {
		return ""
	}
	want := "inet"
	if fam == "6" {
		want = "inet6"
	}
	var fallback string
	for _, a := range addrs {
		for _, ai := range a.AddrInfo {
			if ai.Family != want || ai.Scope != "global" || ai.Deprecated {
				continue
			}
			// for v6 prefer a global, non-ULA address (ULA fd00::/8 isn't routable)
			if fam == "6" && strings.HasPrefix(strings.ToLower(ai.Local), "fd") {
				continue
			}
			if fam == "6" && ai.Temporary {
				if fallback == "" {
					fallback = ai.Local // usable, but it will rotate away
				}
				continue
			}
			return ai.Local
		}
	}
	return fallback
}

// srcSel is one source-return rule to install: what to match, and at which priority.
type srcSel struct {
	From string
	idx  int
	v6   bool
}

// Pri keeps the v4 numbering byte-identical to what shipped before (one rule, priSrcRet+offset) and
// gives v6 a spaced band so several prefixes on one uplink each get their own priority. Ten slots
// per uplink over tables 100-198 tops out at 20989, well inside the owned 8000-29999 band.
func (s srcSel) Pri(table int) int {
	if !s.v6 {
		return priSrcRet + table - tableBase
	}
	return priSrcRet + (table-tableBase)*10 + s.idx
}

// srcSelectors returns what this uplink's source-return rules should match on.
func srcSelectors(dev, fam, src string) []srcSel {
	if fam != "6" {
		if src == "" {
			return nil
		}
		return []srcSel{{From: src}}
	}
	out, err := run("ip", "-j", "addr", "show", "dev", dev)
	if err != nil {
		return []srcSel{{From: src, v6: true}} // cannot enumerate: keep the old single-address rule
	}
	pfx := v6SrcPrefixes(out)
	if len(pfx) == 0 {
		return []srcSel{{From: src, v6: true}}
	}
	var sels []srcSel
	for i, p := range pfx {
		if i >= 10 {
			break // the priority band allots ten slots per uplink; more than that is not a real host
		}
		sels = append(sels, srcSel{From: p, idx: i, v6: true})
	}
	return sels
}

// v6SrcPrefixes returns the distinct global prefixes this device can legitimately source traffic
// from, masked to the network. THIS IS THE FIX for the 2026-07-05 false "no internet" badge.
//
// The v4 source-return rule pins one ADDRESS because on v4 the address is the host's identity. On
// v6 it is not: privacy extensions put a stable address and a rotating temporary address on the
// same prefix, and RFC 6724 tells applications to prefer the TEMPORARY one for outgoing traffic.
// So a rule reading `from <one v6 address> table N` matches whichever address netgov happened to
// see first and silently fails to match the other — and traffic that misses every source rule falls
// through to the priority-29000 blackhole that implements `v6=block`.
//
// The visible symptom was a dashboard badge reading "no internet" on a working v6 uplink, which is
// the least alarming way this could have presented: the same miss applies to real traffic, not only
// to the probe. Fixing `devSrc` alone would have been worse than useless — it would have made the
// probe pass while applications, which prefer the temporary address, kept being blackholed. The
// rule has to cover the PREFIX.
func v6SrcPrefixes(jsonOut string) []string {
	var addrs []ipAddr
	if json.Unmarshal([]byte(jsonOut), &addrs) != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range addrs {
		for _, ai := range a.AddrInfo {
			if ai.Family != "inet6" || ai.Scope != "global" || ai.PrefixLen == 0 {
				continue
			}
			if strings.HasPrefix(strings.ToLower(ai.Local), "fd") {
				continue
			}
			_, netw, err := net.ParseCIDR(ai.Local + "/" + itoa(ai.PrefixLen))
			if err != nil || seen[netw.String()] {
				continue
			}
			seen[netw.String()] = true
			out = append(out, netw.String())
		}
	}
	return out
}

func defaultGW(dev, fam string) string {
	out, err := run(ipfam(fam, "-j", "route", "show", "default")...)
	if err != nil {
		return ""
	}
	var rs []ipRoute
	if json.Unmarshal([]byte(out), &rs) != nil {
		return ""
	}
	for _, r := range rs {
		if r.Dev == dev && r.Gateway != "" {
			return r.Gateway
		}
	}
	return ""
}

// linkNet returns the on-link prefix to install in the uplink's own table, so that the default
// route added next has a gateway it can resolve THERE.
//
// It asks the ADDRESS first, and that ordering is the whole fix (2.29). Measured on .153:
//
//	! ip route add default via 10.0.0.1 dev enp114s0 table 100 -> Error: Nexthop has invalid gateway.
//	netgov: applied (13 cmds, 1 errors)
//
// 13 commands, not 14 — the on-link route was silently skipped, which is what made the default
// unresolvable. NetworkManager sets `noprefixroute` on the addresses it manages (verified on both
// legs here), so the kernel does NOT auto-create the prefix route: NM adds it as a SEPARATE step
// after the address. Deriving the prefix from `ip route show ... scope link` therefore races that
// second step, while `uplinkLive` has already gated on the address from the FIRST — so the planner
// reached this point believing the interface was live and found nothing to install.
//
// The consequence is far worse than one error line, and it is why this is a correctness fix and not
// a cosmetic one: `clean` flushes the table unconditionally, the rebuild then fails, and the
// `from <src> table N` rule is added anyway. That leaves a rule pointing at an EMPTY table. Traffic
// falls through to main and still works, so nothing looks wrong, while every domain pin for that
// source is silently not in effect. On .153 that state persisted ELEVEN HOURS after a 03:44 link
// flap, undetected, because the only signal was "1 errors" in a root-owned log.
//
// The address cannot be missing here — uplinkLive already required it. Falling back to the route
// query preserves the old behaviour for anything the address parse cannot answer.
func linkNet(dev, fam string) string {
	if n := linkNetFromAddr(dev, fam); n != "" {
		return n
	}
	out, err := run(ipfam(fam, "-j", "route", "show", "dev", dev, "scope", "link")...)
	if err != nil {
		return ""
	}
	var rs []ipRoute
	if json.Unmarshal([]byte(out), &rs) != nil {
		return ""
	}
	for _, r := range rs {
		if r.Dst != "" && r.Dst != "default" {
			return r.Dst
		}
	}
	return ""
}

// linkNetFromAddr derives the on-link prefix from the interface's own address — the same source
// uplinkLive gated on, so the two cannot disagree.
func linkNetFromAddr(dev, fam string) string {
	out, err := run("ip", "-j", "addr", "show", "dev", dev)
	if err != nil {
		return ""
	}
	return parseLinkNet(out, fam)
}

// parseLinkNet is split out so the masking is testable without an interface to point it at.
func parseLinkNet(jsonOut, fam string) string {
	var addrs []ipAddr
	if json.Unmarshal([]byte(jsonOut), &addrs) != nil {
		return ""
	}
	want := "inet"
	if fam == "6" {
		want = "inet6"
	}
	for _, a := range addrs {
		for _, ai := range a.AddrInfo {
			if ai.Family != want || ai.Scope != "global" || ai.PrefixLen == 0 {
				continue
			}
			if fam == "6" && strings.HasPrefix(strings.ToLower(ai.Local), "fd") {
				continue
			}
			// Mask to the network. `10.0.0.10/24` as a destination would install a /32-ish
			// host route in disguise; the gateway must be covered by the PREFIX for the default
			// added next to resolve.
			_, netw, err := net.ParseCIDR(ai.Local + "/" + itoa(ai.PrefixLen))
			if err != nil {
				continue
			}
			return netw.String()
		}
	}
	return ""
}

func parseRules(fam string) []ipRule {
	out, err := run(ipfam(fam, "-j", "rule", "show")...)
	if err != nil {
		return nil
	}
	var rs []ipRule
	_ = json.Unmarshal([]byte(out), &rs)
	return rs
}

func dhcpRouter(dev string) string {
	out, err := run("nmcli", "-g", "DHCP4.OPTION", "device", "show", dev)
	if err != nil {
		return ""
	}
	for _, f := range strings.FieldsFunc(out, func(r rune) bool { return r == ',' || r == '|' || r == '\n' }) {
		f = strings.TrimSpace(f)
		if strings.HasPrefix(f, "routers") {
			if i := strings.IndexByte(f, '='); i >= 0 {
				return strings.TrimSpace(f[i+1:])
			}
		}
	}
	return ""
}

// resolveFam is a var so tests can stub DNS (2.44); production behaviour unchanged.
var resolveFam = func(domain, fam string) []string {
	r := &net.Resolver{}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip", domain)
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, ip := range ips {
		isV4 := ip.To4() != nil
		if (fam == "4") != isV4 {
			continue
		}
		if s := ip.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// uplinkLive is a var so tests can stub liveness without faking sysfs (2.44,
// same seam pattern as resolveFam); production behaviour unchanged.
var uplinkLive = func(u Uplink, fam string) (src, gw string, live bool) {
	if !devExists(u.Dev) || !devOperUp(u.Dev) {
		return "", "", false
	}
	if src = devSrc(u.Dev, fam); src == "" {
		return "", "", false
	}
	if fam == "4" {
		gw = u.Gateway
	} else if u.Gateway6 != "" {
		gw = u.Gateway6
	}
	if gw == "" {
		gw = defaultGW(u.Dev, fam)
	}
	if gw == "" && fam == "4" {
		gw = dhcpRouter(u.Dev)
	}
	return src, gw, true
}

func famMatch(rfam, fam string) bool { return rfam == "" || rfam == "both" || rfam == fam }

// cidrFam returns the family of a CIDR/IP ("4"/"6"), or "" for an interface name.
func cidrFam(s string) string {
	if !strings.ContainsAny(s, "/.:") {
		return "" // bare interface name
	}
	if strings.Contains(s, ":") {
		return "6"
	}
	return "4"
}

func selFor(from string) []string {
	if cidrFam(from) == "" {
		return []string{"iif", from}
	}
	return []string{"from", from}
}

// destRules merges the pattern-proof pins with the legacy rules for RENDERING (status,
// rule list, web). Pins are authoritative for their domains (the 2.44 fail-closed
// contract) and shadow any legacy rule for the same domain; the state itself is NOT
// modified — st.Pins stays separate from st.Rules so pat-* can never rewrite pins.
// 2.46: fixes the empty DESTINATION RULES display on states whose pins came through
// the pin-store path (state.rules stays null there — measured .186/lab 30 Nov: the
// kernel enforced the pins while status/web showed none).
func destRules(st *State) []Rule {
	out := make([]Rule, 0, len(st.Rules)+len(st.Pins))
	seenDom := map[string]bool{}
	seenFrom := map[string]bool{}
	for _, p := range st.Pins {
		if p.Domain == "" || seenDom[p.Domain] {
			continue
		}
		seenDom[p.Domain] = true
		out = append(out, Rule{Domain: p.Domain, Via: p.Via, Fam: p.Fam})
	}
	for _, r := range st.Rules {
		if r.Domain != "" {
			if seenDom[r.Domain] {
				continue // the pin shadows the legacy rule for its domain
			}
			seenDom[r.Domain] = true
			out = append(out, r)
			continue
		}
		if r.From == "" || seenFrom[r.From] {
			continue
		}
		seenFrom[r.From] = true
		out = append(out, r)
	}
	return out
}

// ---- plan ----
func planFamily(st *State, fam string) (clean, build [][]string) {
	for _, r := range parseRules(fam) {
		if r.Priority >= ownedPriLo && r.Priority <= ownedPriHi {
			clean = append(clean, ipfam(fam, "rule", "del", "priority", itoa(r.Priority)))
		}
	}
	for _, u := range st.Uplinks {
		clean = append(clean, ipfam(fam, "route", "flush", "table", itoa(u.Table)))
	}
	clean = append(clean, ipfam(fam, "route", "flush", "table", itoa(tableBlock)))

	// Leak-protect / "block" table. UNREACHABLE, NOT BLACKHOLE, and the difference is the whole
	// point: the route type chooses the errno every application downstream will print.
	//
	//	blackhole    -> EINVAL       22   "Invalid argument"
	//	unreachable  -> EHOSTUNREACH 113  "No route to host"
	//	prohibit     -> EACCES       13   "Permission denied"
	//	(no route)   -> ENETUNREACH  101  "Network is unreachable"
	//
	// Measured in a throwaway namespace, not recalled. Until 2.35 this was `blackhole`, so a
	// blocked connection surfaced as "Invalid argument" — a string that names nothing, and which
	// ssh then wraps in "Could not read from remote repository. Please make sure you have the
	// correct access rights", pointing three layers away at authentication. A `git push` was
	// investigated as a key problem because of it.
	//
	// `blackhole` exists to drop traffic SILENTLY. A netgov block is a STATED POLICY and should
	// say so, so the error names the routing layer, which is the truth. Not `prohibit`: on an
	// ssh or git operation "Permission denied" reads as a credential failure, which is the exact
	// misdirection being removed.
	build = append(build, ipfam(fam, "route", "add", "unreachable", "default", "table", itoa(tableBlock)))

	live := map[string]Uplink{}
	for _, u := range st.Uplinks {
		if servingDev(st, u.Dev) {
			continue // this interface is an AP now, not an uplink
		}
		src, gw, ok := uplinkLive(u, fam)
		if !ok {
			// 2.46: dead/absent uplink — its table still gets the unreachable backup
			// below (added for ALL uplink tables), so a pin landing here fail-closes.
			build = append(build, ipfam(fam, "route", "add", "unreachable", "default",
				"table", itoa(u.Table), "metric", itoa(metricUnreachable)))
			continue
		}
		live[u.Name] = u
		if n := linkNet(u.Dev, fam); n != "" {
			build = append(build, ipfam(fam, "route", "add", n, "dev", u.Dev, "table", itoa(u.Table)))
		}
		if devPointToPoint(u.Dev) {
			// p2p tunnel (WireGuard/ppp): device default, no nexthop — see devPointToPoint.
			build = append(build, ipfam(fam, "route", "add", "default", "dev", u.Dev, "table", itoa(u.Table)))
		} else if gw != "" {
			build = append(build, ipfam(fam, "route", "add", "default", "via", gw, "dev", u.Dev, "table", itoa(u.Table)))
		}
		// 2.46: the unreachable backup in the SAME table at a worse metric — the device
		// default wins while the uplink lives; on post-apply device death the kernel
		// removes the device route and this unreachable engages (fail-closed, never a
		// silent fall-through to main). Rebuilt on every apply; flushed with the table.
		build = append(build, ipfam(fam, "route", "add", "unreachable", "default",
			"table", itoa(u.Table), "metric", itoa(metricUnreachable)))
		// v4 pins the ADDRESS (it is the host's identity there); v6 pins every global PREFIX,
		// because privacy extensions mean the address the kernel reports and the address an
		// application actually sources from are routinely different. See v6SrcPrefixes.
		//
		// v4 and v6 rules are separate namespaces, so the spaced v6 priorities below cannot collide
		// with the v4 numbering even where the arithmetic overlaps.
		for _, sel := range srcSelectors(u.Dev, fam, src) {
			build = append(build, ipfam(fam, "rule", "add", "from", sel.From, "table", itoa(u.Table),
				"priority", itoa(sel.Pri(u.Table))))
		}
	}

	// local always direct (via main)
	locals := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	if fam == "6" {
		locals = []string{"fc00::/7", "fe80::/10"}
	}
	for i, cidr := range locals {
		build = append(build, ipfam(fam, "rule", "add", "to", cidr, "table", "main", "priority", itoa(priLocal+i)))
	}

	tableOrBlock := func(via string) (int, bool) {
		if via == blockVia {
			return tableBlock, true
		}
		if u, ok := live[via]; ok {
			return u.Table, true
		}
		return 0, false
	}

	// destination (domain) pins
	pri := priDomain
	seenIP := map[string]bool{}
	for _, r := range st.Rules {
		if r.Domain == "" || !famMatch(r.Fam, fam) {
			continue
		}
		t, ok := tableOrBlock(r.Via)
		if !ok {
			continue
		}
		for _, ip := range resolveFam(r.Domain, fam) {
			if pri >= priSrcPin || seenIP[ip] {
				continue
			}
			seenIP[ip] = true
			build = append(build, ipfam(fam, "rule", "add", "to", ip, "table", itoa(t), "priority", itoa(pri)))
			pri++
		}
	}

	// pins (2.44): the pattern-proof store, merged into EVERY build regardless of the
	// active pattern — and FAIL-CLOSED: a pin whose uplink is dead or unknown realises
	// against the block table (unreachable), never a silent skip. Rules above keep their
	// historical skip semantics; pins are the no-leak contract (operator directive
	// 2026-11-04: model traffic is "either no connection or through the funnel").
	if !st.PinsOff {
		for _, p := range st.Pins {
			if p.Domain == "" || !famMatch(p.Fam, fam) {
				continue
			}
			t, ok := tableOrBlock(p.Via)
			if !ok {
				t = tableBlock // dead/unknown uplink => unreachable (fail-closed)
			}
			for _, ip := range resolveFam(p.Domain, fam) {
				if pri >= priSrcPin || seenIP[ip] {
					continue
				}
				seenIP[ip] = true
				build = append(build, ipfam(fam, "rule", "add", "to", ip, "table", itoa(t), "priority", itoa(pri)))
				pri++
			}
		}
	}

	// source pins (containers / VMs / custom)
	pri = priSrcPin
	for _, r := range st.Rules {
		if r.From == "" || !famMatch(r.Fam, fam) {
			continue
		}
		if cf := cidrFam(r.From); cf != "" && cf != fam {
			continue // a v4 CIDR has nothing to do in the v6 plan
		}
		t, ok := tableOrBlock(r.Via)
		if !ok || pri >= priSrcRet {
			continue
		}
		args := append([]string{"rule", "add"}, selFor(r.From)...)
		args = append(args, "table", itoa(t), "priority", itoa(pri))
		build = append(build, ipfam(fam, args...))
		pri++
	}

	// overall default (per family)
	def := st.DefaultV4
	if fam == "6" {
		def = st.DefaultV6
	}
	if def != "" {
		if t, ok := tableOrBlock(def); ok {
			build = append(build, ipfam(fam, "rule", "add", "from", "all", "table", itoa(t), "priority", itoa(priDefault)))
		}
	}
	return
}

func fullPlan(st *State) (clean, build [][]string) {
	for _, fam := range []string{"4", "6"} {
		c, b := planFamily(st, fam)
		clean = append(clean, c...)
		build = append(build, b...)
	}
	return
}

func applyRoot(st *State) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "must run as root")
		os.Exit(1)
	}
	_, _ = run("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=2")
	_, _ = run("sysctl", "-qw", "net.ipv4.conf.default.rp_filter=2")
	clean, build := fullPlan(st)
	for _, c := range clean {
		_, _ = run(c...)
	}
	var errs int
	for _, c := range build {
		if out, err := run(c...); err != nil {
			errs++
			fmt.Fprintf(os.Stderr, "  ! %s -> %v %s\n", strings.Join(c, " "), err, out)
		}
	}
	// NM profile properties netgov owns (2.21): never-default + route-metric from claim priority.
	// AFTER the rule build, deliberately — the rules are netgov's own reversible band and land
	// whatever happens, while this touches the host's profiles and can prompt a reapply.
	if n, notes := applyUplinkRouting(st); n > 0 || len(notes) > 0 {
		for _, l := range notes {
			fmt.Println("  " + l)
		}
		if n > 0 {
			fmt.Printf("netgov: %d NM propert%s taken over (originals saved; `netgov reset` restores them)\n",
				n, map[bool]string{true: "y", false: "ies"}[n == 1])
			saveStateKeepOwner(st, statePath())
		}
	}
	for _, l := range applyVerify(st) {
		fmt.Fprintln(os.Stderr, l)
	}
	fmt.Printf("netgov: applied (%d cmds, %d errors)\n", len(build), errs)
}

// applyVerify asserts the EFFECT of the build rather than trusting the exit codes — this project's
// own rule, and the one it kept failing to apply to itself. "applied (13 cmds, 1 errors)" was the
// entire signal for a table that had been left empty behind a live rule for eleven hours; an error
// COUNT names how many commands failed, never what stopped working, and it decays into background
// noise precisely because it is the same line whether the failure was harmless or total.
//
// The state it looks for is specific: `clean` flushes every uplink's table unconditionally, so any
// failure during the rebuild leaves the `from <src> table N` rule pointing at an EMPTY table.
// Traffic then falls through to main and keeps working, which is exactly why nobody notices — while
// every domain pin for that source is silently not in effect.
func applyVerify(st *State) []string {
	var out []string
	for _, u := range st.Uplinks {
		if servingDev(st, u.Dev) {
			continue
		}
		for _, fam := range []string{"4", "6"} {
			src, gw, ok := uplinkLive(u, fam)
			if !ok || gw == "" {
				continue
			}
			if tableHasDefault(u.Table, fam) {
				continue
			}
			out = append(out, tableGapLine(u.Name, src, u.Table, fam))
		}
	}
	return out
}

// tableGapLine names the CONSEQUENCE, in the terms the operator can check. Pure, so the wording is
// asserted by a test instead of by arranging a failed route add.
func tableGapLine(name, src string, table int, fam string) string {
	v := "v4"
	if fam == "6" {
		v = "v6"
	}
	return "  ⚠ uplink " + name + " (" + v + "): table " + itoa(table) + " has NO default, but rule" +
		" `from " + src + " table " + itoa(table) + "` is installed — traffic from " + src +
		" falls through to main and still works, so nothing looks broken, while every pin routed" +
		" through this uplink is NOT in effect. Re-run `netgov apply` once the link has settled."
}

// tableHasDefault reports whether the uplink's own table actually carries a default route.
func tableHasDefault(table int, fam string) bool {
	out, err := run(ipfam(fam, "-j", "route", "show", "table", itoa(table))...)
	if err != nil {
		return true // cannot measure is not evidence of a fault (invariant 4)
	}
	var rs []ipRoute
	if json.Unmarshal([]byte(out), &rs) != nil {
		return true
	}
	for _, r := range rs {
		if r.Dst == "default" {
			return true
		}
	}
	return false
}

func resetRoot(st *State) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "must run as root")
		os.Exit(1)
	}
	clean, _ := fullPlan(st)
	for _, c := range clean {
		_, _ = run(c...)
	}
	// Restore every NM property netgov took over (2.21). Without this, "NetworkManager baseline
	// restored" below would be a claim the tool no longer earns.
	nm := restoreNMProps(st)
	for _, l := range nm {
		fmt.Println("  " + l)
	}
	if len(nm) > 0 {
		saveStateKeepOwner(st, statePath())
	}
	fmt.Printf("netgov: reset — %d cleanup cmds, %d NM propert%s restored; NetworkManager baseline restored\n",
		len(clean), len(nm), map[bool]string{true: "y", false: "ies"}[len(nm) == 1])
}

// privileged re-exec via sudo -A (zenity)
func sudoSelf(verb string) {
	self, _ := os.Executable()
	cmd := exec.Command("sudo", "-A", self, verb, "--state", statePath())
	cmd.Env = askpassEnv()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, verb, "failed:", err)
		os.Exit(1)
	}
}

func cmdApply(st *State) {
	_, build := fullPlan(st)
	fmt.Printf("# netgov apply — %d build cmds\n", len(build))
	for _, c := range build {
		fmt.Println("  " + strings.Join(c, " "))
	}
	if os.Geteuid() == 0 {
		applyRoot(st)
		return
	}
	sudoSelf("__apply")
}

// ---- helpers for editing state ----
func upByName(st *State, name string) *Uplink {
	for i := range st.Uplinks {
		if st.Uplinks[i].Name == name {
			return &st.Uplinks[i]
		}
	}
	return nil
}

func nextTable(st *State) int {
	used := map[int]bool{}
	for _, u := range st.Uplinks {
		used[u.Table] = true
	}
	for t := tableBase; t <= tableMax; t++ {
		if !used[t] {
			return t
		}
	}
	return tableBase
}

func isUSB(dev string) bool {
	p, err := filepath.EvalSymlinks("/sys/class/net/" + dev)
	return err == nil && strings.Contains(p, "/usb")
}

func isInternalBridge(n string) bool {
	return n == "docker0" || strings.HasPrefix(n, "virbr") || strings.HasPrefix(n, "br-") ||
		strings.HasPrefix(n, "lxcbr")
}

func scanDevices() []string {
	ents, _ := os.ReadDir("/sys/class/net")
	var devs []string
	for _, e := range ents {
		n := e.Name()
		switch {
		case n == "lo", isInternalBridge(n),
			strings.HasPrefix(n, "veth"), strings.HasPrefix(n, "docker"),
			strings.HasPrefix(n, "vnet"), strings.HasPrefix(n, "tap"),
			strings.HasPrefix(n, "tun"), strings.HasPrefix(n, "wg"),
			strings.HasPrefix(n, "p2p"):
			continue
		}
		devs = append(devs, n)
	}
	sort.Strings(devs)
	return devs
}

type bridgeInfo struct {
	Name   string `json:"name"`
	Subnet string `json:"subnet"`
}

func scanBridges() []bridgeInfo {
	ents, _ := os.ReadDir("/sys/class/net")
	var out []bridgeInfo
	for _, e := range ents {
		n := e.Name()
		if !isInternalBridge(n) {
			continue
		}
		out = append(out, bridgeInfo{Name: n, Subnet: linkNet(n, "4")})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func devBaseName(dev string) string {
	switch {
	case strings.HasPrefix(dev, "wlx"):
		return "dongle"
	case strings.HasPrefix(dev, "wl"):
		return "wifi"
	case isUSB(dev):
		return "tether"
	default:
		return "cable"
	}
}

func uniqueName(st *State, base string) string {
	used := map[string]bool{}
	for _, u := range st.Uplinks {
		used[u.Name] = true
	}
	if !used[base] {
		return base
	}
	for i := 2; ; i++ {
		if n := base + itoa(i); !used[n] {
			return n
		}
	}
}

// resolveDev maps an uplink name OR a raw interface to a device name.
func resolveDev(st *State, arg string) string {
	if u := upByName(st, arg); u != nil {
		return u.Dev
	}
	return arg
}

// ensureUplink makes sure dev has an uplink entry (so it reappears when its AP is disabled).
func ensureUplink(st *State, dev string) {
	for _, u := range st.Uplinks {
		if u.Dev == dev {
			return
		}
	}
	st.Uplinks = append(st.Uplinks, Uplink{Name: uniqueName(st, devBaseName(dev)), Dev: dev, Table: nextTable(st)})
}

func isWifi(dev string) bool {
	_, err := os.Stat("/sys/class/net/" + dev + "/phy80211")
	return err == nil
}

func wifiIfaces() []string {
	var out []string
	for _, d := range scanDevices() {
		if isWifi(d) {
			out = append(out, d)
		}
	}
	return out
}

// apActive reports the AP's live SSID via `iw` ("up SSID=...") or "(down)".
func apActive(dev string) string {
	out, _ := run("iw", "dev", dev, "info")
	if strings.Contains(out, "type AP") {
		return "up"
	}
	return "(down)"
}

// apActivateOne brings one named AP up, taking down any other AP On the SAME device
// (one AP per radio). Other devices' APs are left alone (use a pattern to swap those).
func apActivateOne(st *State, name string) error {
	a := apByName(st, name)
	if a == nil {
		return fmt.Errorf("no AP named %q", name)
	}
	for i := range st.APs {
		if st.APs[i].Dev == a.Dev && st.APs[i].Name != name && st.APs[i].On {
			_, _ = apDown(st.APs[i].Dev)
			st.APs[i].On = false
		}
	}
	if out, err := apUp(*a); err != nil {
		return fmt.Errorf("%s: %w", strings.TrimSpace(out), err)
	}
	a.On = true
	return nil
}

func cmdAP(st *State, args []string) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		for _, a := range st.APs {
			state := "off"
			if a.On {
				state = "ON"
			}
			fmt.Printf("  %-12s dev=%-16s SSID=%-14s band=%-3s ch=%d  [%s] live=%s\n",
				a.Name, a.Dev, a.SSID, a.Band, a.Channel, state, apActive(a.Dev))
		}
		if len(st.APs) == 0 {
			fmt.Println("  (no APs defined) — wifi interfaces:", strings.Join(wifiIfaces(), " "))
		}
	case "save": // DEFINE/update a named AP (does NOT activate it)
		if len(args) < 2 {
			fmt.Println("usage: netgov ap save <name> --dev <iface|uplink> --ssid <s> --psk <p> [--band bg|a] [--channel N]")
			os.Exit(2)
		}
		name := args[1]
		a := apByName(st, name)
		if a == nil {
			st.APs = append(st.APs, AP{Name: name})
			a = &st.APs[len(st.APs)-1]
		}
		if v, ok := flagVal(args, "--dev"); ok {
			dev := resolveDev(st, v)
			if !isWifi(dev) {
				fmt.Println(dev, "is not a wifi interface")
				os.Exit(2)
			}
			a.Dev = dev
			ensureUplink(st, dev) // so it reappears as an uplink when the AP is off
		}
		if v, ok := flagVal(args, "--ssid"); ok {
			a.SSID = v
		}
		if v, ok := flagVal(args, "--psk"); ok {
			a.PSK = v
		}
		if v, ok := flagVal(args, "--band"); ok {
			a.Band = v
		}
		if v, ok := flagVal(args, "--channel"); ok {
			a.Channel, _ = strconv.Atoi(v)
		}
		if a.Band == "" {
			a.Band = "bg"
		}
		must(saveState(st, statePath()))
		fmt.Printf("AP saved: %s (dev=%s ssid=%s) — defined, not activated. Use `netgov ap on %s` or add it to a pattern.\n", name, a.Dev, a.SSID, name)
	case "on": // activate a named AP
		if len(args) < 2 {
			fmt.Println("usage: netgov ap on <name>")
			os.Exit(2)
		}
		if err := apActivateOne(st, args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "AP on failed:", err)
			os.Exit(1)
		}
		must(saveState(st, statePath()))
		fmt.Println("AP up:", args[1], "(its radio's uplink is shadowed)")
	case "off":
		if len(args) < 2 {
			fmt.Println("usage: netgov ap off <name>")
			os.Exit(2)
		}
		a := apByName(st, args[1])
		if a == nil {
			fmt.Println("no AP named", args[1])
			os.Exit(1)
		}
		_, _ = apDown(a.Dev)
		a.On = false
		must(saveState(st, statePath()))
		fmt.Println("AP down:", args[1], "(uplink restored)")
	case "del":
		if len(args) < 2 {
			fmt.Println("usage: netgov ap del <name>")
			os.Exit(2)
		}
		var keep []AP
		for _, x := range st.APs {
			if x.Name == args[1] {
				if x.On {
					_, _ = apDown(x.Dev)
				}
			} else {
				keep = append(keep, x)
			}
		}
		st.APs = keep
		must(saveState(st, statePath()))
		fmt.Println("AP deleted:", args[1])
	default:
		fmt.Println("usage: netgov ap [list | save <name> --dev <i> --ssid <s> --psk <p> [--band bg|a] [--channel N] | on <name> | off <name> | del <name>]")
	}
}

func cmdInit(st *State) {
	have := map[string]bool{}
	usedNames := map[string]bool{}
	for _, u := range st.Uplinks {
		have[u.Dev] = true
		usedNames[u.Name] = true
	}
	uniq := func(base string) string {
		if !usedNames[base] {
			usedNames[base] = true
			return base
		}
		for i := 2; ; i++ {
			if n := base + itoa(i); !usedNames[n] {
				usedNames[n] = true
				return n
			}
		}
	}
	for _, dev := range scanDevices() {
		if have[dev] {
			continue
		}
		var name string
		switch {
		case strings.HasPrefix(dev, "wlx"):
			name = "dongle"
		case strings.HasPrefix(dev, "wl"):
			name = "wifi"
		case isUSB(dev):
			name = "tether"
		default:
			name = "cable"
		}
		name = uniq(name)
		u := Uplink{Name: name, Dev: dev, Table: nextTable(st)}
		st.Uplinks = append(st.Uplinks, u)
		fmt.Printf("uplink + %-8s dev=%s table=%d\n", name, dev, u.Table)
	}
	if len(st.Rules) == 0 {
		// "Lifeline" idea: pin a critical destination to a stable uplink so it stays on a
		// known-good path regardless of the overall default. Left for the user to define, e.g.:
		//   netgov rule add --domain example.com --via wifi
		fmt.Println("tip   pin a critical domain to a stable uplink (lifeline), e.g. netgov rule add --domain example.com --via wifi")
	}
	if st.DefaultV6 == "" {
		st.DefaultV6 = blockVia
		fmt.Println("default v6 -> block (leak-protect; no global IPv6 present)")
	}
	must(saveState(st, statePath()))
}

func cmdStatus(st *State) {
	fmt.Println(statusHeader())
	if len(st.APs) > 0 {
		fmt.Println("ACCESS POINTS (serving; uplink shadowed)")
		for _, a := range st.APs {
			ssid := apActive(a.Dev)
			fmt.Printf("  %-16s SSID=%-12s band=%-3s ch=%-3d %s\n", a.Dev, a.SSID, a.Band, a.Channel, ssid)
		}
	}
	fmt.Println("UPLINKS                              IPv4                              IPv6")
	for _, u := range st.Uplinks {
		if servingDev(st, u.Dev) {
			continue
		}
		s4, g4, l4 := uplinkLive(u, "4")
		s6, g6, l6 := uplinkLive(u, "6")
		fmt.Printf("  %-8s dev=%-16s tbl=%-3d v4[%s src=%s gw=%s net=%s]  v6[%s]\n",
			u.Name, u.Dev, u.Table, upDown(l4), dash(s4), dash(g4), netOK(l4, s4, "4"),
			famSummary(l6, s6, g6))
	}
	fmt.Println("DESTINATION RULES (domain -> uplink)")
	for _, r := range destRules(st) {
		if r.Domain == "" {
			continue
		}
		fmt.Printf("  %-26s -> %-8s [%s] %s\n", r.Domain, r.Via, dash(r.Fam), strings.Join(resolveFam(r.Domain, "4"), " "))
	}
	if len(st.Pins) > 0 || st.PinsOff {
		fmt.Println("PINS (pattern-proof; fail-closed; pat-* never rewrites these)")
		if st.PinsOff {
			fmt.Println("  DISABLED (`netgov pin on` re-enables)")
		}
		for _, p := range st.Pins {
			mark := "UNREACHABLE (fail-closed: uplink not live)"
			if p.Via == blockVia {
				mark = "block (explicit)"
			} else {
				for _, u := range st.Uplinks {
					if u.Name != p.Via {
						continue
					}
					if _, _, l := uplinkLive(u, "4"); l {
						mark = "live"
					} else if _, _, l6 := uplinkLive(u, "6"); l6 {
						mark = "live (v6)"
					}
				}
			}
			note := ""
			if p.Note != "" {
				note = "  # " + p.Note
			}
			fmt.Printf("  %-40s -> %-8s [%s] %s%s\n", p.Domain, p.Via, dash(p.Fam), mark, note)
		}
		sw := "on"
		if st.PinsOff {
			sw = "off"
		}
		fmt.Printf("  %d pin(s), pins %s\n", len(st.Pins), sw)
	}
	fmt.Println("SOURCE RULES (containers/VMs/custom -> uplink)")
	for _, r := range st.Rules {
		if r.From == "" {
			continue
		}
		fmt.Printf("  %-26s -> %-8s [%s]\n", r.From, r.Via, dash(r.Fam))
	}
	fmt.Printf("OVERALL DEFAULT:  v4=%s  v6=%s\n", dash(st.DefaultV4), dash(st.DefaultV6))
	fmt.Println("DETECTED INTERNAL BRIDGES:")
	for _, b := range scanBridges() {
		fmt.Printf("  %-16s %s\n", b.Name, dash(b.Subnet))
	}
}

func famSummary(live bool, src, gw string) string {
	if !live {
		return "no global v6"
	}
	return "src=" + dash(src) + " gw=" + dash(gw)
}
func upDown(b bool) string {
	if b {
		return "UP"
	}
	return "--"
}
func netOK(live bool, bind, fam string) string {
	if !live {
		return "-"
	}
	if internetOK(bind, fam) {
		return "OK"
	}
	return "--"
}

// pingVia probes the internet bound to a SOURCE ADDRESS (not a device), so the
// probe is subject to our `from <src> table N` policy rule and reflects the path
// traffic from that uplink actually takes once apply has run.
var pingVia = func(bind, fam string) bool {
	if bind == "" {
		return false
	}
	args := []string{"ping", "-c1", "-W2", "-I", bind, "1.1.1.1"}
	if fam == "6" {
		args = []string{"ping", "-6", "-c1", "-W2", "-I", bind, "2606:4700:4700::1111"}
	}
	_, err := run(args...)
	return err == nil
}

// tcpVia is the 2.45 second dimension: a TCP/443 handshake to public anycast, bound to the same
// source address so the policy rule under test decides the path. A var so tests can stub it —
// a venue that filters ICMP is not reproducible in CI, and the failure mode is exactly "one
// probe dimension missing", which only a stub can prove the tool survives.
var tcpVia = func(bind, fam string) bool {
	netw := "tcp4"
	targets := []string{"1.1.1.1:443", "8.8.8.8:443"}
	if fam == "6" {
		netw = "tcp6"
		targets = []string{"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"}
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	if bind != "" {
		ip := net.ParseIP(bind)
		if ip == nil {
			return false
		}
		d.LocalAddr = &net.TCPAddr{IP: ip}
	}
	for _, t := range targets {
		if c, err := d.Dial(netw, t); err == nil {
			c.Close()
			return true
		}
	}
	return false
}

// internetOK: ICMP OR TCP/443. An uplink reaching the internet by any means the venue permits is
// UP; one dimension down is not absence of the thing (2.45, NP).
func internetOK(bind, fam string) bool { return pingVia(bind, fam) || tcpVia(bind, fam) }

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func cmdLink(args []string) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		out, _ := run("nmcli", "-t", "-f", "NAME,TYPE,DEVICE,STATE", "con", "show")
		fmt.Println("CONNECTIONS (name|type|device|state)\n" + out)
		out2, _ := run("nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status")
		fmt.Println("\nDEVICES (device|type|state|connection)\n" + out2)
	case "up", "down":
		if len(args) < 2 {
			fmt.Println("usage: netgov link", args[0], "<connection-name>")
			os.Exit(2)
		}
		out, err := run("nmcli", "con", args[0], args[1])
		fmt.Println(out)
		if err != nil {
			os.Exit(1)
		}
	case "reapply":
		if len(args) < 2 {
			fmt.Println("usage: netgov link reapply <device>")
			os.Exit(2)
		}
		out, _ := run("nmcli", "device", "reapply", args[1])
		fmt.Println(out)
	default:
		fmt.Println("usage: netgov link [list|up <name>|down <name>|reapply <dev>]")
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func flagVal(args []string, name string) (string, bool) {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"status"}
	}
	cmd, rest := args[0], args[1:]

	// Declared artefact version (mesh policy `artefact-versioning`). Answered BEFORE any state
	// is loaded: asking an artefact what it is must never depend on its runtime state, and a
	// binary has no marker comment to read, so this handler IS the declaration.
	// GLOBAL --help GUARD, ANSWERED BEFORE ANY DISPATCH.
	//
	// `netgov web --help` used to START THE DASHBOARD: `web` ignored unknown flags, so the one
	// thing an operator types to find out what a command does was itself the command doing it.
	// c-001 hit this on a production host (n-223), and the sibling case cost more — `web install`
	// ran as root on a box with passwordless sudo and left a root-owned state.json behind.
	//
	// A help request must NEVER act. Anywhere in the argument list, for any verb, it prints and
	// exits — so interrogating an unfamiliar verb is always safe, which is the property the
	// operator actually needs from a CLI that can move addresses and rewrite routing.
	for _, a := range args {
		if a == "--help" || a == "-h" || a == "help" {
			usage()
			return
		}
	}

	if cmd == "--version" || cmd == "version" {
		fmt.Println(artefactVersion)
		// Build target, line 2 (artefact-versioning rule 13). Taken from the Go runtime, so it is
		// baked in at compile time and cannot disagree with the binary it describes. Without this
		// a fleet check has no channel to tell two cross-compiled builds apart and will happily
		// instruct deploying one architecture over another as a plain "upgrade".
		fmt.Printf("# artefact-target: %s-%s\n", runtime.GOOS, runtime.GOARCH)
		// Provenance, line 3 (rule 5): netgov is built from its OWN repo and installed into ~/bin,
		// so the binary must say where it came from — ~/bin has no way to know. Read from the
		// VCS stamp Go embeds automatically, NOT from -ldflags: the host custodian builds this
		// with a plain `go build`, and provenance that depends on remembering a build flag is
		// provenance that will be missing exactly when someone is in a hurry.
		fmt.Printf("# artefact-source: %s\n", artefactSource())
		return
	}

	if v, ok := flagVal(rest, "--state"); ok {
		statePathOverride = v // set BEFORE anything resolves a path, so saves follow the load
	}
	sp := statePath()
	st := loadState(sp)

	switch cmd {
	case "status":
		cmdStatus(st)
	case "init":
		cmdInit(st)
	case "apply", "refresh":
		cmdApply(st)
	case "reset":
		if os.Geteuid() == 0 {
			resetRoot(st)
		} else {
			sudoSelf("__reset")
		}
	case "__apply":
		applyRoot(st)
	case "__reset":
		resetRoot(st)
	case "plan":
		_, build := fullPlan(st)
		fmt.Printf("# netgov dry-run — %d cmds (nothing executed)\n", len(build))
		for _, c := range build {
			fmt.Println("  " + strings.Join(c, " "))
		}
		// The NM half is shown SEPARATELY and last, because it is the half that leaves the
		// reversible band. The operator's standing rule for this box is that anything which can
		// flip routing must be inspectable in safe mode first; this is that inspection.
		nmc, reapply, notes := uplinkRoutingPlan(st)
		fmt.Printf("# NM profile properties netgov would take over — %d change(s)\n", len(nmc))
		for _, l := range notes {
			fmt.Println("  " + l)
		}
		for _, c := range nmc {
			fmt.Println("  " + strings.Join(c, " "))
		}
		if len(reapply) > 0 {
			fmt.Println("  nmcli device reapply " + strings.Join(reapply, " ") +
				"   (in place — never a down/up, which would drop the link being tuned)")
		}
		if len(nmc) > 0 {
			fmt.Println("  originals would be saved to state; `netgov reset` restores them")
		}
	case "link":
		cmdLink(rest)
	case "web":
		cmdWeb(st, rest)
	case "install":
		cmdInstall()
	case "uplink":
		cmdUplink(st, rest)
	case "ap":
		cmdAP(st, rest)
	case "rule":
		cmdRule(st, rest)
	case "pin":
		cmdPin(st, rest)
	case "default":
		cmdDefault(st, rest)
	case "pat-list", "pat-set", "pat-del", "pat-apply":
		cmdPattern(st, cmd, rest)
	case "eval":
		if hasFlag(rest, "--apply") {
			if os.Geteuid() == 0 {
				fmt.Println("eval ->", evalPattern(st, true))
				saveStateKeepOwner(st, sp)
			} else {
				sudoSelf("__eval-apply")
			}
		} else {
			fmt.Println("would select:", evalPattern(st, false))
		}
	case "__eval-apply":
		fmt.Println("eval ->", evalPattern(st, true))
		saveStateKeepOwner(st, sp)
	case "time":
		cmdTime(st, rest)
	case "__time-apply":
		cmdTime(st, []string{"__apply"})
	case "__time-apply-web":
		cmdTime(st, []string{"__apply-web"})
	case "claim":
		cmdClaim(st, rest)
	case "arm":
		cmdArm(st, rest)
	case "disarm":
		cmdDisarm(st)
	case "roled-loop":
		roledLoop(sp)
	default:
		usage()
	}
}

func cmdUplink(st *State, args []string) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		for _, u := range st.Uplinks {
			live := liveNeverDefault(u.Dev)
			note := ""
			if live == "yes" {
				// The measured state, not netgov's intention. Reported whenever it BLOCKS,
				// including (especially) when netgov is not managing the property.
				note = "   [NM: never-default=yes -> NO default route via this NIC]"
			}
			fmt.Printf("  %-8s dev=%-16s table=%d gw=%-15s default-route=%s%s\n",
				u.Name, u.Dev, u.Table, dash(u.Gateway), canDefaultStr(u.CanDefault), note)
		}
	case "manage-metrics":
		if len(args) < 2 {
			fmt.Printf("  manage-metrics: %s\n", map[bool]string{true: "ON — route metrics follow claim priority", false: "off — NetworkManager decides"}[st.ManageMetrics != nil && *st.ManageMetrics])
			fmt.Println("  usage: netgov uplink manage-metrics on|off")
			return
		}
		on := args[1] == "on" || args[1] == "yes" || args[1] == "true"
		st.ManageMetrics = &on
		must(saveState(st, statePath()))
		if on {
			fmt.Println("manage-metrics ON — netgov will set ipv4.route-metric from claim priority.")
			fmt.Println("Nothing has changed yet: run `netgov plan` to see exactly what would be written,")
			fmt.Println("then `netgov apply`. Originals are saved on first take-over; `netgov reset` restores them.")
			return
		}
		fmt.Println("manage-metrics off — netgov will stop setting metrics.")
		fmt.Println("Already-taken-over properties are NOT reverted by this switch; `netgov reset` does that.")
	case "default-route":
		// netgov uplink default-route <name> yes|no|auto
		if len(args) < 3 {
			fmt.Println("usage: netgov uplink default-route <name> yes|no|auto")
			fmt.Println("  yes  = this uplink MAY carry the default route (ipv4.never-default no)")
			fmt.Println("  no   = it may NOT (ipv4.never-default yes) — e.g. a cable to an untrusted router")
			fmt.Println("  auto = netgov does not manage it; whatever NM has, stays")
			os.Exit(2)
		}
		u := upByName(st, args[1])
		if u == nil {
			fmt.Fprintln(os.Stderr, "no such uplink:", args[1])
			os.Exit(1)
		}
		switch strings.ToLower(args[2]) {
		case "yes", "on", "true":
			t := true
			u.CanDefault = &t
		case "no", "off", "false":
			f := false
			u.CanDefault = &f
		case "auto", "unmanaged", "":
			u.CanDefault = nil
		default:
			fmt.Fprintln(os.Stderr, "expected yes|no|auto, got:", args[2])
			os.Exit(1)
		}
		must(saveState(st, statePath()))
		fmt.Printf("uplink %s default-route=%s — run `netgov plan` to see the change, `netgov apply` to make it\n",
			u.Name, canDefaultStr(u.CanDefault))
	case "define":
		if len(args) < 2 {
			fmt.Println("usage: netgov uplink define <name> --dev <iface> [--gw <ip>] [--table N]")
			os.Exit(2)
		}
		name := args[1]
		dev, _ := flagVal(args, "--dev")
		gw, _ := flagVal(args, "--gw")
		t := nextTable(st)
		if v, ok := flagVal(args, "--table"); ok {
			t, _ = strconv.Atoi(v)
		}
		if u := upByName(st, name); u != nil {
			if dev != "" {
				u.Dev = dev
			}
			u.Table = t
			if gw != "" {
				u.Gateway = gw
			}
		} else {
			st.Uplinks = append(st.Uplinks, Uplink{Name: name, Dev: dev, Table: t, Gateway: gw})
		}
		must(saveState(st, statePath()))
		fmt.Printf("uplink %s -> dev=%s table=%d gw=%s\n", name, dev, t, dash(gw))
	case "del":
		var keep []Uplink
		for _, u := range st.Uplinks {
			if u.Name != args[1] {
				keep = append(keep, u)
			}
		}
		st.Uplinks = keep
		must(saveState(st, statePath()))
		fmt.Println("removed uplink", args[1])
	default:
		fmt.Println("usage: netgov uplink [list|define <name> --dev <i> [--gw <ip>]|del <name>]")
	}
}

func cmdRule(st *State, args []string) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		for _, r := range destRules(st) {
			key := r.Domain
			if key == "" {
				key = "from:" + r.From
			}
			fmt.Printf("  %-28s -> %-8s [%s]\n", key, r.Via, dash(r.Fam))
		}
	case "add":
		dom, _ := flagVal(args, "--domain")
		from, _ := flagVal(args, "--from")
		via, _ := flagVal(args, "--via")
		fam, _ := flagVal(args, "--fam")
		if fam == "" {
			fam = "both"
		}
		if via == "" || (dom == "" && from == "") {
			fmt.Println("usage: netgov rule add (--domain <d> | --from <cidr|iface>) --via <uplink|block> [--fam 4|6|both]")
			os.Exit(2)
		}
		var keep []Rule
		for _, r := range st.Rules {
			if (dom != "" && r.Domain == dom) || (from != "" && r.From == from) {
				continue
			}
			keep = append(keep, r)
		}
		st.Rules = append(keep, Rule{Domain: dom, From: from, Via: via, Fam: fam})
		must(saveState(st, statePath()))
		fmt.Println("rule added")
	case "del":
		dom, _ := flagVal(args, "--domain")
		from, _ := flagVal(args, "--from")
		var keep []Rule
		for _, r := range st.Rules {
			if (dom != "" && r.Domain == dom) || (from != "" && r.From == from) {
				continue
			}
			keep = append(keep, r)
		}
		st.Rules = keep
		must(saveState(st, statePath()))
		fmt.Println("rule removed")
	default:
		fmt.Println("usage: netgov rule [list|add ...|del ...]")
	}
}

// cmdPin (2.44) — the pattern-proof pin store. Same verb shapes as cmdRule on
// purpose; the differences are the whole point: pins survive every pat-* rewrite,
// and a pin whose uplink is down realises as unreachable instead of vanishing.
func cmdPin(st *State, args []string) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		if st.PinsOff {
			fmt.Println("  (pins DISABLED — `netgov pin on` re-enables)")
		}
		for _, p := range st.Pins {
			note := ""
			if p.Note != "" {
				note = "  # " + p.Note
			}
			fmt.Printf("  %-40s -> %-8s [%s]%s\n", p.Domain, p.Via, dash(p.Fam), note)
		}
		sw := "on"
		if st.PinsOff {
			sw = "off"
		}
		fmt.Printf("  %d pin(s), pins %s\n", len(st.Pins), sw)
	case "add":
		dom, _ := flagVal(args, "--domain")
		via, _ := flagVal(args, "--via")
		fam, _ := flagVal(args, "--fam")
		note, _ := flagVal(args, "--note")
		if dom == "" || via == "" {
			fmt.Println("usage: netgov pin add --domain <host> --via <uplink|block> [--fam 4|6|both] [--note ...]")
			os.Exit(2)
		}
		if fam == "" {
			fam = "both"
		}
		var keep []Pin
		for _, p := range st.Pins {
			if p.Domain == dom {
				continue // replace-by-domain, same semantics as rule add
			}
			keep = append(keep, p)
		}
		st.Pins = append(keep, Pin{Domain: dom, Via: via, Fam: fam, Note: note})
		must(saveState(st, statePath()))
		fmt.Println("pin added (pattern-proof; fail-closed if the uplink goes down) — `netgov apply` to realise")
	case "del":
		dom, _ := flagVal(args, "--domain")
		if dom == "" {
			fmt.Println("usage: netgov pin del --domain <host>")
			os.Exit(2)
		}
		var keep []Pin
		n := 0
		for _, p := range st.Pins {
			if p.Domain == dom {
				n++
				continue
			}
			keep = append(keep, p)
		}
		st.Pins = keep
		must(saveState(st, statePath()))
		fmt.Printf("pin removed (%d) — `netgov apply` to realise\n", n)
	case "on", "off":
		st.PinsOff = args[0] == "off"
		must(saveState(st, statePath()))
		fmt.Println("pins", args[0], "— `netgov apply` to realise")
	default:
		fmt.Println("usage: netgov pin [list|add --domain <host> --via <u|block>|del --domain <host>|on|off]")
	}
}

func cmdDefault(st *State, args []string) {
	if len(args) == 0 {
		fmt.Printf("default v4=%s v6=%s\n", dash(st.DefaultV4), dash(st.DefaultV6))
		return
	}
	switch args[0] {
	case "set":
		if v, ok := flagVal(args, "--v4"); ok {
			st.DefaultV4 = v
		}
		if v, ok := flagVal(args, "--v6"); ok {
			st.DefaultV6 = v
		}
		must(saveState(st, statePath()))
		fmt.Printf("default v4=%s v6=%s\n", dash(st.DefaultV4), dash(st.DefaultV6))
	case "clear":
		st.DefaultV4, st.DefaultV6 = "", ""
		must(saveState(st, statePath()))
		fmt.Println("defaults cleared")
	default:
		fmt.Println("usage: netgov default [set [--v4 <u>] [--v6 <u|block>]|clear]")
	}
}

// ---------- patterns / roled-style failover ----------

const (
	checkInterval = 20 * time.Second // loop cadence
	valMax        = 45 * time.Second // max time to wait for a just-applied uplink to reach the internet
	valPoll       = 3 * time.Second  // poll granularity within a validation/debounce window
	debounceN     = 3                // consecutive failures before a disruptive re-eval (anti-flap)
)

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
func hasFlag(args []string, f string) bool {
	for _, a := range args {
		if a == f {
			return true
		}
	}
	return false
}

// normDefault maps the user-facing "direct" to the internal "" (main table).
func normDefault(v string) string {
	if v == "direct" {
		return ""
	}
	return v
}
func famDefault(p *Pattern, fam string) string {
	if fam == "6" {
		return p.V6
	}
	return p.V4
}

// patternHasDuty: false only if BOTH families are blocked (a deliberate no-egress pattern).
func patternHasDuty(p *Pattern) bool {
	return !(normDefault(p.V4) == blockVia && normDefault(p.V6) == blockVia)
}

func patByName(st *State, name string) *Pattern {
	for i := range st.Patterns {
		if st.Patterns[i].Name == name {
			return &st.Patterns[i]
		}
	}
	return nil
}
func patternsByPrio(st *State) []*Pattern {
	ps := make([]*Pattern, 0, len(st.Patterns))
	for i := range st.Patterns {
		ps = append(ps, &st.Patterns[i])
	}
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].Priority > ps[j].Priority })
	return ps
}

// ssidIfaceDev resolves a pattern's SSIDIface (an uplink name, or a raw device) to a netdev.
func ssidIfaceDev(st *State, p *Pattern) string {
	if p.SSIDIface == "" {
		return ""
	}
	if u := upByName(st, p.SSIDIface); u != nil {
		return u.Dev
	}
	return p.SSIDIface
}

// ssidVisible reports whether SSID is currently in range on dev, using NetworkManager's
// CACHED scan (--rescan no) so we never force a disruptive scan on a connected STA (the
// lifeline). NM refreshes the cache on its own background cadence.
func ssidVisible(dev, ssid string) bool {
	if dev == "" || ssid == "" {
		return false
	}
	out, err := run("nmcli", "-t", "-f", "SSID", "device", "wifi", "list", "ifname", dev, "--rescan", "no")
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(out, "\n") {
		if strings.ReplaceAll(strings.TrimSpace(ln), `\:`, ":") == ssid {
			return true
		}
	}
	return false
}

// patternSSIDOK: true if no SSID criterion, or ANY of the comma-listed SSIDs is in range.
func patternSSIDOK(st *State, p *Pattern) bool {
	if p.SSID == "" {
		return true
	}
	dev := ssidIfaceDev(st, p)
	for _, s := range splitCSV(p.SSID) {
		if ssidVisible(dev, s) {
			return true
		}
	}
	return false
}

// applyPatternAPs swaps the AP set to exactly this pattern's named APs (masking any on a
// radio the pattern uses as a Wi-Fi uplink).
func applyPatternAPs(st *State, p *Pattern) {
	reconcileAPs(st, p.APs, patternWifiUplinkDevs(st, p))
}

// patternSatisfiable: every Require uplink must exist and be live (v4 or v6), and the
// SSID criterion (if any) must be in range.
func patternSatisfiable(st *State, p *Pattern) bool {
	if p.Floor {
		return true
	}
	for _, name := range p.Require {
		u := upByName(st, name)
		if u == nil {
			return false
		}
		_, _, l4 := uplinkLive(*u, "4")
		_, _, l6 := uplinkLive(*u, "6")
		if !l4 && !l6 {
			return false
		}
	}
	return patternSSIDOK(st, p)
}

// ensureFloor guarantees a reachable fallback exists (direct v4, blocked v6, no rules).
func ensureFloor(st *State) {
	for i := range st.Patterns {
		if st.Patterns[i].Floor {
			return
		}
	}
	st.Patterns = append(st.Patterns, Pattern{Name: "floor", Priority: 0, Floor: true, V4: "direct", V6: blockVia})
}

var pingPlain = func(fam string) bool {
	args := []string{"ping", "-c1", "-W2", "1.1.1.1"}
	if fam == "6" {
		args = []string{"ping", "-6", "-c1", "-W2", "2606:4700:4700::1111"}
	}
	_, err := run(args...)
	return err == nil
}

// patternInternetOK: true if any non-blocked family reaches the internet via its default
// (direct = plain ping; uplink = ping bound to that uplink's source, honouring our rules).
func internetPlain(fam string) bool { return pingPlain(fam) || tcpVia("", fam) }

func patternInternetOK(st *State, p *Pattern) bool {
	for _, fam := range []string{"4", "6"} {
		v := normDefault(famDefault(p, fam))
		if v == blockVia {
			continue
		}
		if v == "" {
			if internetPlain(fam) {
				return true
			}
			continue
		}
		if u := upByName(st, v); u != nil {
			if src, _, live := uplinkLive(*u, fam); live && internetOK(src, fam) {
				return true
			}
		}
	}
	return false
}

// validatePattern polls patternInternetOK up to valMax, succeeding as soon as the link is up.
func validatePattern(st *State, p *Pattern) bool {
	deadline := time.Now().Add(valMax)
	for {
		if patternInternetOK(st, p) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(valPoll)
	}
}

// patternReallyDown confirms a sustained outage (debounceN consecutive failures).
func patternReallyDown(st *State, p *Pattern) bool {
	for i := 0; i < debounceN; i++ {
		if patternInternetOK(st, p) {
			return false
		}
		if i < debounceN-1 {
			time.Sleep(valPoll)
		}
	}
	return true
}

// hostLabel is the running kernel's hostname, read when asked (2.41). DISPLAY ONLY, and never
// stored: netgov is driven on several boxes at once through forwarded dashboards that were
// otherwise identical, so "which box is this?" must be on the page — but a name copied into state
// is wrong the moment a box is renamed or its state is restored onto another machine, and anything
// that KEYED on it would turn a rename into a config change.
func hostLabel() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return "(hostname unreadable)"
	}
	return h
}

// statusHeader is the first line of `netgov status`: which machine, which build.
func statusHeader() string { return "HOST " + hostLabel() + "   " + artefactVersion }

// activatePattern copies a pattern's snapshot into the live State (does NOT apply).
func activatePattern(st *State, p *Pattern) {
	st.DefaultV4 = normDefault(p.V4)
	st.DefaultV6 = normDefault(p.V6)
	st.Rules = append([]Rule(nil), p.Rules...)
	st.ActivePattern = p.Name
}

// evalPattern selects (and, if apply, activates+applies) the best pattern. Returns its name.
func evalPattern(st *State, apply bool) string {
	ensureFloor(st)
	var floor *Pattern
	for _, p := range patternsByPrio(st) {
		if p.Floor {
			if floor == nil {
				floor = p
			}
			continue
		}
		if !patternSatisfiable(st, p) {
			continue
		}
		if !apply {
			return p.Name // dry: highest-priority satisfiable
		}
		activatePattern(st, p)
		applyRoot(st)
		applyPatternAPs(st, p)
		applyPatternClaim(p)
		if !patternHasDuty(p) || validatePattern(st, p) {
			return p.Name
		}
		// no internet on this uplink -> walk to the next pattern
	}
	if floor != nil {
		if apply {
			activatePattern(st, floor)
			applyRoot(st)
			applyPatternAPs(st, floor)
		}
		return floor.Name
	}
	return ""
}

// saveStateKeepOwner writes state.json and, when run as root (the loop), restores the
// file's original owner so the user's config doesn't become root-owned.
func saveStateKeepOwner(st *State, path string) {
	uid, gid := -1, -1
	if fi, err := os.Stat(path); err == nil {
		if s, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(s.Uid), int(s.Gid)
		}
	}
	_ = saveState(st, path)
	if uid >= 0 {
		_ = os.Chown(path, uid, gid)
	}
}

func armState(st *State) string {
	if st.Armed == "" {
		return "off (disarmed)"
	}
	return "ON (mode=" + st.Armed + ", active=" + dash(st.ActivePattern) + ")"
}

// runPriv runs a privileged command directly when root, else via `sudo -A` (askpass).
func runPriv(argv ...string) error {
	if os.Geteuid() == 0 {
		_, err := run(argv...)
		return err
	}
	readMemo.clear() // a privileged command is a change by definition; do not let a view build outlive it
	cmd := exec.Command("sudo", append([]string{"-A"}, argv...)...)
	cmd.Env = askpassEnv()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func cmdPattern(st *State, verb string, args []string) {
	switch verb {
	case "pat-list":
		ensureFloor(st)
		fmt.Println("patterns (priority desc):")
		for _, p := range patternsByPrio(st) {
			sat := "not-now"
			if patternSatisfiable(st, p) {
				sat = "ok"
			}
			tag := ""
			if p.Floor {
				tag += " floor"
			}
			if p.Name == st.ActivePattern {
				tag += " *ACTIVE"
			}
			trig := dash(strings.Join(p.Require, ","))
			if p.SSID != "" {
				trig += " +ssid:" + p.SSID + "@" + dash(p.SSIDIface)
			}
			fmt.Printf("  [%3d] %-14s (%s)%s  v4=%s v6=%s trigger=%s rules=%d aps=%s\n",
				p.Priority, p.Name, sat, tag, dash(normDefault(p.V4)), dash(normDefault(p.V6)),
				trig, len(p.Rules), dash(strings.Join(p.APs, ",")))
		}
		fmt.Println("automation:", armState(st))
	case "pat-set":
		if len(args) < 2 {
			fmt.Println("usage: netgov pat-set <name> <prio> [--require a,b] [--v4 U|block|direct] [--v6 ...] [--snapshot] [--floor]")
			os.Exit(2)
		}
		name := args[0]
		prio, _ := strconv.Atoi(args[1])
		p := patByName(st, name)
		if p == nil {
			st.Patterns = append(st.Patterns, Pattern{Name: name})
			p = &st.Patterns[len(st.Patterns)-1]
		}
		p.Priority = prio
		if hasFlag(args, "--snapshot") { // capture the current live policy as this pattern
			p.V4 = st.DefaultV4
			p.V6 = st.DefaultV6
			p.Rules = append([]Rule(nil), st.Rules...)
			// DELIBERATE: st.Pins is NOT snapshotted (2.44). Pins are layer state, not
			// pattern state — a pattern that carried them could rewrite or drop them on
			// activation, which is the exact defect the pin store exists to prevent.
		}
		if v, ok := flagVal(args, "--v4"); ok {
			p.V4 = v
		}
		if v, ok := flagVal(args, "--v6"); ok {
			p.V6 = v
		}
		if v, ok := flagVal(args, "--require"); ok {
			p.Require = splitCSV(v)
		}
		if v, ok := flagVal(args, "--ssid"); ok {
			p.SSID = v
		}
		if v, ok := flagVal(args, "--ssid-iface"); ok {
			p.SSIDIface = v
		}
		if v, ok := flagVal(args, "--ap"); ok {
			p.APs = splitCSV(v)
		}
		if hasFlag(args, "--floor") {
			p.Floor = true
		}
		must(saveState(st, statePath()))
		fmt.Println("pattern saved:", name)
	case "pat-del":
		if len(args) < 1 {
			fmt.Println("usage: netgov pat-del <name>")
			os.Exit(2)
		}
		var keep []Pattern
		for _, p := range st.Patterns {
			if p.Name != args[0] {
				keep = append(keep, p)
			}
		}
		st.Patterns = keep
		must(saveState(st, statePath()))
		fmt.Println("pattern removed:", args[0])
	case "pat-apply":
		if len(args) < 1 {
			fmt.Println("usage: netgov pat-apply <name>")
			os.Exit(2)
		}
		p := patByName(st, args[0])
		if p == nil {
			fmt.Println("no such pattern:", args[0])
			os.Exit(1)
		}
		activatePattern(st, p)
		must(saveState(st, statePath()))
		fmt.Println("activated", p.Name, "-> applying")
		if os.Geteuid() == 0 {
			applyRoot(st)
		} else {
			sudoSelf("__apply")
		}
		applyPatternAPs(st, p)
	}
}

func cmdArm(st *State, args []string) {
	mode := "armed"
	if hasFlag(args, "--dry") || hasFlag(args, "dry") {
		mode = "dry"
	}
	ensureFloor(st)
	st.Armed = mode
	must(saveState(st, statePath()))
	if err := runPriv("systemctl", "enable", "--now", "netgov-roled.service"); err != nil {
		fmt.Fprintln(os.Stderr, "could not enable netgov-roled.service (run `netgov install`?):", err)
		os.Exit(1)
	}
	fmt.Println("armed (mode=" + mode + ") — netgov-roled.service enabled")
}

func cmdDisarm(st *State) {
	st.Armed = ""
	must(saveState(st, statePath()))
	if err := runPriv("systemctl", "disable", "--now", "netgov-roled.service"); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not disable service:", err)
	}
	fmt.Println("disarmed — netgov-roled.service stopped")
}

// roledLoop is the root failover loop started by netgov-roled.service. It boots/idles
// until armed, then keeps the active pattern's internet healthy (poll + debounce), and
// re-evaluates on a sustained outage. Logs to stderr (captured by journald).
func roledLoop(sp string) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "roled-loop must run as root")
		os.Exit(1)
	}
	logf := func(format string, a ...any) { fmt.Fprintf(os.Stderr, "[netgov-roled] "+format+"\n", a...) }
	logf("loop start")
	evaluated := false
	for {
		st := loadState(sp)
		if st.Armed == "" || len(st.Patterns) == 0 {
			evaluated = false
			time.Sleep(checkInterval)
			continue
		}
		active := patByName(st, st.ActivePattern)
		need := !evaluated || active == nil
		if active != nil && patternHasDuty(active) && patternReallyDown(st, active) {
			logf("active '%s' internet down (confirmed x%d)", active.Name, debounceN)
			need = true
		}
		if need {
			if st.Armed == "dry" {
				logf("re-eval (DRY): would select '%s'", evalPattern(st, false))
			} else {
				name := evalPattern(st, true)
				saveStateKeepOwner(st, sp)
				logf("re-eval -> selected '%s'", name)
			}
			evaluated = true
		}
		time.Sleep(checkInterval)
	}
}

func usage() { fmt.Println(usageText) }

// usageText is a const so a test can hold it to the verbs the dispatchers really accept (2.41).
// `claim set` had existed since 2.1 — its own comment says it exists so nobody hand-edits
// state.json — and this text never named it, so on 2026-09-21 a peer configuring a new box read
// the help, concluded there was no verb, and hand-edited state.json (n-1001). A verb the help does
// not name is, to the reader, a verb that does not exist.
const usageText = `netgov — host multi-homing / policy-routing switchboard
  status                                       uplinks, rules, defaults (per family), bridges
  init                                         auto-detect interfaces -> seed uplinks
  uplink list|define <n> --dev <i> [--gw ip]|del
  ap    list | save <name> --dev <i> --ssid <s> --psk <p> [--band bg|a] [--channel N] | on <name> | off <name> | del <name>
  link  list|up <name>|down <name>|reapply <dev>   (reapply = restore link to NM profile)
  rule  add (--domain <d>|--from <cidr|iface>) --via <u|block> [--fam 4|6|both] | del | list
  pin   add --domain <host> --via <u|block> [--fam 4|6|both] [--note ..] | del | list | on | off
                        pattern-proof pins (2.44): survive every pat-* rewrite; FAIL-CLOSED —
                        a pin whose uplink is down realises as unreachable, never silent direct
  default set [--v4 <u>] [--v6 <u|block>] | clear
  apply | refresh                              realise state (sudo -A)
  reset                                        flush all netgov rules -> restore NM baseline (sudo -A)
  plan                                         dry-run, nothing executed
  pat-list                                     patterns + satisfiability + arm state
  pat-set <name> <prio> [--require a,b] [--ssid S[,S2] --ssid-iface <uplink>] [--ap <dev,..>]
                        [--v4 U|block|direct] [--v6 ..] [--snapshot] [--floor]
  pat-del <name> | pat-apply <name>            delete / manually activate a pattern
  eval [--apply]                               pick best satisfiable pattern (dry, or apply)
  claim [status|eval|apply|arm|disarm]         same-address arbitration for the ACTIVE pattern's
                                               claim group (one address, N adapters, priority);
                                               separate arm flag, boots disarmed
  claim set <pattern> <address> [identity=<mac>] <dev:prio[:ssid,ssid]>...
                                               declare a pattern's claim group (pat-set never
                                               writes one; do not hand-edit state.json)
  claim clear <pattern>                        remove it
  arm [--dry] | disarm                         root failover loop (auto pattern selection); boots disarmed
  time [status]                                clock policy: source, client state, offsets
  time set unmanaged|pool|server|htpdate       pick the source (host-local; no router involved)
           [--servers a,b] [--gateway] [--via <uplink>]
  time apply | probe [addr…]                   realise it (sudo -A) / ask each source for the time
  web [--addr 127.0.0.1:8474] | install`
