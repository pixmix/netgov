package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// In-app help: the repo docs are embedded so /help is self-contained in the binary.
//
//go:embed docs/UI.md
var uiHelpMD string

//go:embed docs/CLI.md
var cliHelpMD string

// OPERATING.md is the custodian's view — what a verb DOES to a live host (mutates? needs root?),
// as opposed to what the feature is for. Embedded like the others so /help carries it onto every
// box: the operator who needs it most is on a headless peer with no repo checkout.
//
//go:embed docs/OPERATING.md
var opHelpMD string

type famView struct {
	Up       bool   `json:"up"`
	Src      string `json:"src"`
	GW       string `json:"gw"`
	Internet bool   `json:"internet"`
}
type uplinkView struct {
	Name  string  `json:"name"`
	Dev   string  `json:"dev"`
	Table int     `json:"table"`
	V4    famView `json:"v4"`
	V6    famView `json:"v6"`
	// CanDefault is tri-state and must survive as null in JSON — omitempty would erase the
	// difference between "unmanaged" and "may not carry the default", which are opposite states.
	CanDefault *bool `json:"can_default"`

	// NeverDefaultLive is what NETWORKMANAGER ACTUALLY HAS right now, which is a different fact
	// from CanDefault (what netgov intends). They agree only while netgov manages the property.
	// Shipping CanDefault alone reproduced the bug 2.21 existed to fix: on WS the card read "auto"
	// while the wired profile was `never-default yes` and genuinely could not carry a default
	// route. A control that shows only its own setting hides the state it controls. (2.23)
	NeverDefaultLive string `json:"never_default_live"`
}
type ruleView struct {
	Key  string   `json:"key"`  // domain or "from:..."
	Kind string   `json:"kind"` // "dest" | "src"
	Sel  string   `json:"sel"`  // raw domain / from value
	Via  string   `json:"via"`
	Fam  string   `json:"fam"`
	IPs  []string `json:"ips"`
}
type apView struct {
	Name   string `json:"name"`
	Dev    string `json:"dev"`
	SSID   string `json:"ssid"`
	Band   string `json:"band"`
	On     bool   `json:"on"`     // configured-on (intent)
	Active bool   `json:"active"` // live (iw says AP)
}
type patternView struct {
	Name        string   `json:"name"`
	Priority    int      `json:"priority"`
	Require     []string `json:"require"`
	SSID        string   `json:"ssid"`
	SSIDIface   string   `json:"ssid_iface"`
	APs         []string `json:"aps"`
	V4          string   `json:"v4"`
	V6          string   `json:"v6"`
	Rules       int      `json:"rules"`
	RulesText   string   `json:"rules_text"` // editable representation for the builder
	Floor       bool     `json:"floor"`
	Satisfiable bool     `json:"satisfiable"`
	Active      bool     `json:"active"`
	// Claim is surfaced because this is the one pattern property that can MOVE AN ADDRESS. A
	// feature whose whole risk is "it changes which adapter answers to an IP" must be visible in
	// the UI, or the operator cannot tell a pattern carries one. Nil when no claim is declared.
	Claim *Claim `json:"claim,omitempty"`
}
type stateView struct {
	Uplinks   []uplinkView  `json:"uplinks"`
	APs       []apView      `json:"aps"`
	WifiIf    []string      `json:"wifi_if"`
	Rules     []ruleView    `json:"rules"`
	Bridges   []bridgeInfo  `json:"bridges"`
	DefaultV4 string        `json:"default_v4"`
	DefaultV6 string        `json:"default_v6"`
	Patterns  []patternView `json:"patterns"`
	Armed     string        `json:"armed"`
	Active    string        `json:"active"`

	// Version/Source are the artefact's own declaration, carried into the UI so the page can
	// say WHICH BUILD drew it. Until now netgov declared its version only over `--version`, so
	// the dashboard could not answer "is this the build I just installed?" — and the operator
	// asked exactly that. Served from /api/state (Cache-Control: no-store), so a stale page
	// cannot show a stale version: the two are fetched together or not at all.
	Version string `json:"version"`
	Source  string `json:"source"`

	// Time is the host's clock policy, shown here because a clock that is wrong is invisible
	// until something else breaks — and the two booleans below are the pair a whole LAN's wrong
	// clocks hid behind: NTPEnabled says the client is running, NTPSynced says something answered
	// it. They are never merged into one badge for that reason.
	TimeMode    string   `json:"time_mode"`
	TimeSources []string `json:"time_sources"`
	TimeVia     string   `json:"time_via"`
	NTPEnabled  bool     `json:"ntp_enabled"`
	NTPSynced   bool     `json:"ntp_synced"`
	NTPFrom     string   `json:"ntp_from"`
	TimeDropIn  bool     `json:"time_dropin"`
	// TimeForeign: another tool's timesyncd drop-in. Shown because netgov's file outranks a
	// lower-numbered one silently — see foreignTimeDropIns.
	TimeForeign []string `json:"time_foreign"`

	// The htpdate dependency, carried to the panel because netgov DETECTS that tool and never
	// ships it (operator's ruling, n-840): a surface that offers a source must also say where the
	// source comes from, or it is asking for a decision with the facts withheld.
	HtpWhat     string   `json:"htp_what"`
	HtpFrom     string   `json:"htp_from"`
	HtpNeed     string   `json:"htp_need"`
	HtpWhyMin   string   `json:"htp_whymin"`
	HtpHere     string   `json:"htp_here"`
	HtpUsable   bool     `json:"htp_usable"`
	HtpWhyNot   string   `json:"htp_whynot"`
	HtpAgeS     int      `json:"htp_age_s"` // seconds since the verdict above was measured (2.42)
	TimeAsked   []string `json:"time_asked"`
	TimeLive    []string `json:"time_live"`
	TimeGateway string   `json:"time_gateway"`

	// ClaimArmed is the ADDRESS ARBITER's arm flag — deliberately separate from Armed above,
	// which is the pattern failover loop. Two switches, one word "arm": the operator armed the
	// loop on 2026-08-13 and reasonably believed arbitration was live. The UI must show them
	// apart, so the state that decides whether an address can MOVE is never inferred from the
	// state of something else.
	ClaimArmed bool `json:"claim_armed"`

	// ClaimEnforcing is the CONJUNCTION, not the arm flag. c-016: "armed=true is not a state, it
	// is an intention." A badge that reads ARMED while the hook is missing or cannot execute is
	// the same lie the CLI used to tell, one surface along.
	ClaimEnforcing bool     `json:"claim_enforcing"`
	ClaimChecks    []string `json:"claim_checks"`

	// ClaimPaths is the route disposition next to the holder: which adapter the host actually
	// TALKS on. Enforcing tells you arbitration works; this tells you what that bought. They can
	// disagree — on .153 on 2026-08-14 the arbiter was enforcing correctly and every packet the
	// box originated left on the other adapter. ClaimPathSplit is that condition as one flag, so
	// the badge does not have to grep prose. (2.20)
	ClaimPaths     []string `json:"claim_paths"`
	ClaimPathSplit bool     `json:"claim_path_split"`

	// MetricGovernance says whether netgov or NetworkManager actually decides the path. The
	// version tells you the capability is installed; this tells you it governs. (2.22, c-001)
	MetricGovernance []string `json:"metric_governance"`

	// BinaryReplaced: the binary THIS PROCESS is executing has been unlinked, i.e. netgov-web is
	// serving code older than what is installed. 2.24's page-vs-process check cannot see this —
	// both halves come from the same process and agree perfectly while it runs stale code. (2.26)
	BinaryReplaced bool `json:"binary_replaced"`

	// RestartHint is the command that restarts THIS process, derived from its own cgroup (2.41).
	// Only filled when BinaryReplaced — it is the remedy line of that banner.
	RestartHint string `json:"restart_hint,omitempty"`

	// Host is the running kernel's hostname, read per request (2.41). The page draws it into its
	// title and heading, so the tab names the box whose DATA it shows even if a forward is moved.
	Host string `json:"host"`
}

// restartHint names the command that restarts the process serving this page, read from
// /proc/self/cgroup at request time (2.41).
//
// The banner used to say `systemctl --user restart netgov-web`, which is right for exactly one
// deployment: the one it was written on. On a laptop where netgov-web runs under a service
// account while the operator logs in as himself, the line answered "Unit netgov-web.service not
// found" and he had to ask a peer (2026-09-21) — a remedy that fails is worse than none, because it reads as a second
// fault. The process's own cgroup knows its unit, whether that unit is user- or system-scope, and
// under whose manager — so ask it, rather than assume the account at the keyboard is the one
// running the service.
func restartHint() string {
	b, _ := os.ReadFile("/proc/self/cgroup")
	who := fmt.Sprintf("uid=%d", os.Getuid())
	if u, err := user.Current(); err == nil && u.Username != "" {
		who = u.Username
	}
	return restartHintFrom(string(b), who, os.Getpid())
}

// restartHintFrom is restartHint's pure half, so each deployment shape can be tested.
//
//	0::/system.slice/netgov-web.service                                       system unit
//	0::/user.slice/user-1001.slice/user@1001.service/app.slice/netgov-web.service  user unit
//	0::/user.slice/user-1000.slice/session-4.scope                            run by hand
func restartHintFrom(cgroup, who string, pid int) string {
	path := ""
	for _, ln := range strings.Split(cgroup, "\n") {
		if strings.HasPrefix(ln, "0::") { // cgroup v2 — the unified hierarchy
			path = strings.TrimSpace(ln[3:])
		} else if path == "" && strings.Contains(ln, ":name=systemd:") { // v1 fallback
			path = strings.TrimSpace(ln[strings.Index(ln, ":name=systemd:")+len(":name=systemd:"):])
		}
	}
	segs := strings.Split(path, "/")
	unit, userScope := "", false
	for i := len(segs) - 1; i >= 0; i-- {
		if strings.HasPrefix(segs[i], "user@") && strings.HasSuffix(segs[i], ".service") {
			userScope = true
			break // the user MANAGER is not the unit; anything above it is a session, not a service
		}
		if unit == "" && strings.HasSuffix(segs[i], ".service") {
			unit = segs[i]
		}
	}
	switch {
	case unit == "":
		return fmt.Sprintf("not a systemd service — stop PID %d (user %s) and start `netgov web` again", pid, who)
	case userScope:
		return fmt.Sprintf("as %s: systemctl --user restart %s   ·   from another login: sudo systemctl --user -M %s@ restart %s",
			who, unit, who, unit)
	default:
		return "sudo systemctl restart " + unit
	}
}

// renderPage stamps the running build and this host's name into the dashboard. html-escaped: a
// hostname is operator-chosen text going into markup.
func renderPage(host string) string {
	out := strings.Replace(pageHTML, "__PAGE_BUILD__", artefactVersion+" "+artefactSource(), 1)
	return strings.ReplaceAll(out, "__HOST__", html.EscapeString(host))
}

// patternRulesText renders a pattern's rules as one "selector via [fam]" line each
// (selector = domain, or "from:CIDR"); parsePatternRules is the inverse.
func patternRulesText(rs []Rule) string {
	var b strings.Builder
	for _, r := range rs {
		sel := r.Domain
		if sel == "" {
			sel = "from:" + r.From
		}
		fmt.Fprintf(&b, "%s %s %s\n", sel, r.Via, dash(r.Fam))
	}
	return b.String()
}

// parsePatternRules parses the builder textarea back into Rules.
func parsePatternRules(s string) []Rule {
	var out []Rule
	for _, ln := range strings.Split(s, "\n") {
		f := strings.Fields(strings.TrimSpace(ln))
		if len(f) < 2 {
			continue
		}
		fam := "both"
		if len(f) >= 3 && f[2] != "-" {
			fam = f[2]
		}
		if strings.HasPrefix(f[0], "from:") {
			out = append(out, Rule{From: strings.TrimPrefix(f[0], "from:"), Via: f[1], Fam: fam})
		} else {
			out = append(out, Rule{Domain: f[0], Via: f[1], Fam: fam})
		}
	}
	return out
}

func famOf(u Uplink, fam string) famView {
	src, gw, live := uplinkLive(u, fam)
	fv := famView{Up: live, Src: src, GW: gw}
	if live {
		fv.Internet = internetOK(src, fam)
	}
	return fv
}

func buildView() stateView {
	readMemo.begin() // one answer per identical read-only query for the length of this build (2.42)
	defer readMemo.end()
	st := loadState(statePath())
	v := stateView{DefaultV4: st.DefaultV4, DefaultV6: st.DefaultV6, Bridges: scanBridges(), WifiIf: wifiIfaces(),
		Armed: st.Armed, Active: st.ActivePattern,
		Version: artefactVersion, Source: artefactSource(), ClaimArmed: claimArmed()}
	v.ClaimEnforcing, v.ClaimChecks = claimEnforcement()
	v.TimeMode = "unmanaged"
	if st.Time != nil {
		v.TimeMode, v.TimeVia = st.Time.Mode, st.Time.Via
	}
	v.TimeSources = timeSources(st.Time)
	if v.TimeMode == "htpdate" {
		v.TimeSources = []string{"htpdate-fallback (HTTPS Date, TCP)"}
	}
	v.NTPEnabled, v.NTPSynced, v.NTPFrom = timesyncdState()
	if _, err := os.Stat(timeDropIn); err == nil {
		v.TimeDropIn = true
	}
	v.TimeGateway = defaultGateway4()
	v.TimeForeign = foreignTimeDropIns()
	v.HtpWhat, v.HtpFrom = htpdateWhat, htpdateSource+", owner "+htpdateOwner
	v.HtpNeed = "htpdate-fallback/" + htpdateMinVersion + " or newer at " + strings.Join(htpdateCandidates, " or ")
	v.HtpWhyMin, v.HtpHere = htpdateWhyMin, htpdateVersion()
	var htpAt time.Time
	v.HtpUsable, v.HtpWhyNot, htpAt = htpdateUsableForView()
	v.HtpAgeS = int(time.Since(htpAt).Seconds())
	// asked vs live is the 2.37 lesson on the panel: the file netgov wrote is not evidence about
	// what the client is using, because systemd concatenates NTP= across drop-ins.
	v.TimeAsked, v.TimeLive = v.TimeSources, systemNTPServers()
	v.MetricGovernance = governanceLines(st)
	v.BinaryReplaced, _ = runningBinaryReplaced()
	if v.BinaryReplaced {
		v.RestartHint = restartHint()
	}
	v.Host = hostLabel()
	if cl := claimForActive(st); cl != nil {
		v.ClaimPaths = claimPaths(cl, currentHolder(cl))
		for _, l := range v.ClaimPaths {
			if strings.Contains(l, "HOLDS is not PATH") {
				v.ClaimPathSplit = true
			}
		}
	}
	for _, p := range patternsByPrio(st) {
		v4, v6 := normDefault(p.V4), normDefault(p.V6)
		if v4 == "" {
			v4 = "direct"
		}
		if v6 == "" {
			v6 = "direct"
		}
		v.Patterns = append(v.Patterns, patternView{
			Name: p.Name, Priority: p.Priority, Require: p.Require, SSID: p.SSID, SSIDIface: p.SSIDIface,
			APs: p.APs, V4: v4, V6: v6, Rules: len(p.Rules), RulesText: patternRulesText(p.Rules),
			Floor: p.Floor, Satisfiable: patternSatisfiable(st, p), Active: p.Name == st.ActivePattern,
			Claim: p.Claim,
		})
	}
	for _, u := range st.Uplinks {
		if servingDev(st, u.Dev) {
			continue // shadowed by an AP
		}
		v.Uplinks = append(v.Uplinks, uplinkView{Name: u.Name, Dev: u.Dev, Table: u.Table, V4: famOf(u, "4"), V6: famOf(u, "6"), CanDefault: u.CanDefault, NeverDefaultLive: liveNeverDefault(u.Dev)})
	}
	for _, a := range st.APs {
		v.APs = append(v.APs, apView{Name: a.Name, Dev: a.Dev, SSID: a.SSID, Band: a.Band, On: a.On, Active: apActive(a.Dev) == "up"})
	}
	// A nil slice marshals as JSON `null`, not `[]`. That is how host-b's uplink-less dashboard
	// died: ulOpts() mapped over a null uplinks array, threw, and every render step AFTER it never
	// ran — the patterns table, the claim badge, and the version badge the operator had asked
	// about four times. One box configured for pure arbitration (no uplinks, by our own design)
	// was therefore the one box whose safety surface silently blanked.
	//
	// Guarding the client is necessary but this is the fix that generalises: EVERY consumer of
	// /api/state — this page, the dashboard tiles, any script — gets an array where the schema
	// says array. An empty collection is a fact; null is an absence, and they are not the same.
	if v.Uplinks == nil {
		v.Uplinks = []uplinkView{}
	}
	if v.APs == nil {
		v.APs = []apView{}
	}
	if v.Patterns == nil {
		v.Patterns = []patternView{}
	}
	if v.Bridges == nil {
		v.Bridges = []bridgeInfo{}
	}
	if v.WifiIf == nil {
		v.WifiIf = []string{}
	}

	for _, r := range destRules(st) {
		rv := ruleView{Via: r.Via, Fam: r.Fam}
		if r.Domain != "" {
			rv.Kind, rv.Sel, rv.Key, rv.IPs = "dest", r.Domain, r.Domain, resolveFam(r.Domain, "4")
		} else {
			rv.Kind, rv.Sel, rv.Key = "src", r.From, "from:"+r.From
		}
		v.Rules = append(v.Rules, rv)
	}
	if v.Rules == nil {
		v.Rules = []ruleView{}
	}
	return v
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	// Live state must never be cached: a stale /api/state would show the operator a network
	// posture that no longer exists, which is worse than showing him nothing.
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// serveStatic serves an in-binary asset with a cache VALIDATOR.
//
// WHY: the page is a static shell compiled into the binary and served from a URL that never
// changes, so with no ETag/Last-Modified/Cache-Control a browser may heuristically cache it and a
// normal reload legitimately serves the PRE-DEPLOY HTML. Meanwhile /api/state updates fine — so
// the operator gets fresh data rendered by stale JavaScript, and "deployed correctly" becomes
// visually identical to "did not deploy at all". That happened twice on 2026-08-12 (c-001, n-214):
// the second time the UI really had changed, everything server-side was correct, and he still
// could not see it. A deploy whose success is indistinguishable from its failure is not shippable.
//
// The ETag is a hash of the CONTENT, not of the build commit: it then changes exactly when the UI
// changes, so rebuilds that do not touch the page still answer 304 instead of forcing a re-fetch.
// `no-cache` means REVALIDATE (not "don't cache"), so the normal case stays a cheap 304.
func serveStatic(w http.ResponseWriter, r *http.Request, ctype, body string) {
	etag := etagOf(body)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", ctype)
	// A client may send several validators, or `*`; match any of them.
	for _, c := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		if c = strings.TrimSpace(c); c == etag || c == "*" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	_, _ = w.Write([]byte(body))
}

func etagOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return `"` + hex.EncodeToString(h[:8]) + `"`
}

func cmdWeb(st *State, args []string) {
	addr := "127.0.0.1:8474"
	if st.WebAddr != "" {
		addr = st.WebAddr
	}
	if v, ok := flagVal(args, "--addr"); ok {
		addr = v
	}
	if !strings.HasPrefix(addr, "127.0.0.1:") && !strings.HasPrefix(addr, "localhost:") {
		// The dashboard has no authentication and can change this host's routing, so a
		// non-loopback bind hands that to the network. Refuse rather than warn.
		fmt.Fprintln(os.Stderr, "refusing non-localhost bind (the dashboard has no authentication):", addr)
		os.Exit(1)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		// Stamp the RUNNING build into the page it serves. A dashboard left open across an
		// upgrade keeps its old markup and old inline JS while /api/state feeds it the NEW
		// version — so it displays the new version number and the old UI, which is the most
		// misleading combination available. The page can only detect that if it knows which
		// build it was itself loaded from. (2.24)
		serveStatic(w, r, "text/html; charset=utf-8", renderPage(hostLabel()))
	})
	mux.HandleFunc("/help", func(w http.ResponseWriter, r *http.Request) {
		serveStatic(w, r, "text/html; charset=utf-8", helpHTML)
	})
	mux.HandleFunc("/api/help", func(w http.ResponseWriter, r *http.Request) {
		serveStatic(w, r, "text/plain; charset=utf-8", opHelpMD+"\n\n---\n\n"+uiHelpMD+"\n\n---\n\n"+cliHelpMD)
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, buildView()) })

	mux.HandleFunc("/api/uplink", func(w http.ResponseWriter, r *http.Request) {
		s := loadState(statePath())
		_ = r.ParseForm()
		switch r.FormValue("action") {
		case "define":
			name, dev, gw := r.FormValue("name"), r.FormValue("dev"), r.FormValue("gw")
			t := nextTable(s)
			if tv := r.FormValue("table"); tv != "" {
				t, _ = strconv.Atoi(tv)
			}
			if u := upByName(s, name); u != nil {
				if dev != "" {
					u.Dev = dev
				}
				u.Table = t
				if gw != "" {
					u.Gateway = gw
				}
			} else {
				s.Uplinks = append(s.Uplinks, Uplink{Name: name, Dev: dev, Table: t, Gateway: gw})
			}
		case "default-route":
			// Tri-state, and "auto" must stay reachable from the UI: it is the only way to hand a
			// property back to NetworkManager once netgov has been asked to hold it. (2.21)
			if u := upByName(s, r.FormValue("name")); u != nil {
				switch r.FormValue("value") {
				case "yes":
					t := true
					u.CanDefault = &t
				case "no":
					f := false
					u.CanDefault = &f
				default:
					u.CanDefault = nil
				}
			}
		case "del":
			name := r.FormValue("name")
			var keep []Uplink
			for _, u := range s.Uplinks {
				if u.Name != name {
					keep = append(keep, u)
				}
			}
			s.Uplinks = keep
		}
		_ = saveState(s, statePath())
		writeJSON(w, buildView())
	})

	mux.HandleFunc("/api/ap", func(w http.ResponseWriter, r *http.Request) {
		s := loadState(statePath())
		_ = r.ParseForm()
		name := r.FormValue("name")
		switch r.FormValue("action") {
		case "save": // DEFINE/update a named AP (does not activate it)
			if name == "" {
				writeJSON(w, map[string]any{"ok": false, "out": "name required", "state": buildView()})
				return
			}
			a := apByName(s, name)
			if a == nil {
				s.APs = append(s.APs, AP{Name: name})
				a = &s.APs[len(s.APs)-1]
			}
			if dev := resolveDev(s, r.FormValue("dev")); dev != "" && isWifi(dev) {
				a.Dev = dev
				ensureUplink(s, dev)
			}
			if v := r.FormValue("ssid"); v != "" {
				a.SSID = v
			}
			if v := r.FormValue("psk"); v != "" {
				a.PSK = v
			}
			if v := r.FormValue("band"); v != "" {
				a.Band = v
			}
			if a.Band == "" {
				a.Band = "bg"
			}
			if v := r.FormValue("channel"); v != "" {
				a.Channel, _ = strconv.Atoi(v)
			}
			_ = saveState(s, statePath())
			writeJSON(w, buildView())
		case "on":
			err := apActivateOne(s, name)
			_ = saveState(s, statePath())
			out := ""
			if err != nil {
				out = err.Error()
			}
			writeJSON(w, map[string]any{"ok": err == nil, "out": out, "state": buildView()})
		case "off":
			if a := apByName(s, name); a != nil {
				_, _ = apDown(a.Dev)
				a.On = false
			}
			_ = saveState(s, statePath())
			writeJSON(w, map[string]any{"ok": true, "state": buildView()})
		case "del":
			var keep []AP
			for _, x := range s.APs {
				if x.Name == name {
					if x.On {
						_, _ = apDown(x.Dev)
					}
				} else {
					keep = append(keep, x)
				}
			}
			s.APs = keep
			_ = saveState(s, statePath())
			writeJSON(w, buildView())
		default:
			writeJSON(w, buildView())
		}
	})
	mux.HandleFunc("/api/rule", func(w http.ResponseWriter, r *http.Request) {
		s := loadState(statePath())
		_ = r.ParseForm()
		dom, from := r.FormValue("domain"), r.FormValue("from")
		switch r.FormValue("action") {
		case "add":
			fam := r.FormValue("fam")
			if fam == "" {
				fam = "both"
			}
			var keep []Rule
			for _, x := range s.Rules {
				if (dom != "" && x.Domain == dom) || (from != "" && x.From == from) {
					continue
				}
				keep = append(keep, x)
			}
			s.Rules = append(keep, Rule{Domain: dom, From: from, Via: r.FormValue("via"), Fam: fam})
		case "del":
			var keep []Rule
			for _, x := range s.Rules {
				if (dom != "" && x.Domain == dom) || (from != "" && x.From == from) {
					continue
				}
				keep = append(keep, x)
			}
			s.Rules = keep
		}
		_ = saveState(s, statePath())
		writeJSON(w, buildView())
	})

	mux.HandleFunc("/api/default", func(w http.ResponseWriter, r *http.Request) {
		s := loadState(statePath())
		_ = r.ParseForm()
		if v := r.FormValue("v4"); v != "" || r.Form.Has("v4") {
			s.DefaultV4 = v
		}
		if v := r.FormValue("v6"); v != "" || r.Form.Has("v6") {
			s.DefaultV6 = v
		}
		_ = saveState(s, statePath())
		writeJSON(w, buildView())
	})

	// Time: declaring the policy is unprivileged (it is a line in netgov's own state); writing
	// the drop-in and restarting the client is not, and goes through priv() like apply/reset.
	mux.HandleFunc("/api/time", func(w http.ResponseWriter, r *http.Request) {
		s := loadState(statePath())
		_ = r.ParseForm()
		mode, via := r.FormValue("mode"), r.FormValue("via")
		srv := splitCSV(r.FormValue("servers"))
		// ⚠️ A MODE-LESS POST USED TO MEAN "unmanaged", which made any malformed or partial request
		// silently WIPE the host's clock policy. And `via` alone must adjust the leg of whatever
		// policy is STORED — never re-assert the mode the calling page happens to remember, because
		// a page left open on a dashboard holds a snapshot and another hand may have changed the
		// policy since. Asked after a peer found a production box's source changed under them and
		// reasonably suspected netgov of re-applying stored state (n-841).
		if mode == "" {
			if via == "" || s.Time == nil {
				writeJSON(w, map[string]any{"ok": false,
					"out": "no mode given. To clear the policy say mode=unmanaged explicitly; a mode-less request is refused rather than guessed at"})
				return
			}
			s.Time.Via = via
			syncTimeRules(s)
			_ = saveState(s, statePath())
			writeJSON(w, buildView())
			return
		}
		switch mode {
		case "unmanaged":
			s.Time = nil
		case "pool":
			s.Time = &TimeSync{Mode: "pool", Servers: srv, Via: via}
		case "server":
			if r.FormValue("gateway") == "1" {
				if gw := defaultGateway4(); gw != "" {
					srv = append(srv, gw)
				}
			}
			if len(srv) == 0 {
				writeJSON(w, map[string]any{"ok": false, "out": "mode=server needs a server address (or use the gateway button)"})
				return
			}
			s.Time = &TimeSync{Mode: "server", Servers: srv, Via: via}
		case "htpdate":
			if htpdatePath() == "" {
				writeJSON(w, map[string]any{"ok": false,
					"out": "htpdate-fallback is not installed on this host — it is another project's artefact; netgov calls it, never ships it"})
				return
			}
			s.Time = &TimeSync{Mode: "htpdate", Via: via}
		default:
			writeJSON(w, map[string]any{"ok": false, "out": "unknown mode " + mode})
			return
		}
		syncTimeRules(s)
		_ = saveState(s, statePath())
		writeJSON(w, buildView())
	})

	// Probe is the verification instrument, kept separate from /api/state because it costs real
	// time on the wire: a source that does not answer takes the full timeout to say so, and the
	// page must not stall behind it on every refresh.
	mux.HandleFunc("/api/time-probe", func(w http.ResponseWriter, r *http.Request) {
		st := loadState(statePath())
		_ = r.ParseForm()
		targets := splitCSV(r.FormValue("targets"))
		if len(targets) == 0 {
			targets = timeProbeTargets(st)
		}
		type row struct {
			Addr    string  `json:"addr"`
			Stratum int     `json:"stratum"`
			Offset  float64 `json:"offset"`
			OK      bool    `json:"ok"`
			Note    string  `json:"note"`
		}
		var rows []row
		for _, t := range targets {
			str, off, err := sntpQuery(t, 3*time.Second)
			switch {
			case err != nil:
				rows = append(rows, row{Addr: t, Note: "no answer"})
			case str == 0 || str >= 16:
				rows = append(rows, row{Addr: t, Stratum: str,
					Note: "answers, but is NOT a clock — it cannot reach its own upstream"})
			default:
				rows = append(rows, row{Addr: t, Stratum: str, Offset: off.Seconds(), OK: true})
			}
		}
		// The HTTPS-Date source sits in the same list on purpose: it is differently shaped (TCP,
		// three hosts, a consensus), so it is the one row that can contradict the NTP rows.
		if htpdatePath() != "" {
			bind := ""
			if st.Time != nil && st.Time.Mode == "htpdate" && st.Time.Via != "" {
				if u := upByName(st, st.Time.Via); u != nil {
					bind = u.Dev
				}
			}
			hr, herr := htpdateRunReport(bind)
			switch {
			case hr == nil:
				rows = append(rows, row{Addr: "htpdate-fallback (HTTPS)", Note: "unavailable: " + herr.Error()})
			case !hr.HasOff:
				rows = append(rows, row{Addr: "htpdate-fallback (HTTPS)", Note: hr.Status + " — could not measure"})
			default:
				n := hr.Status
				if herr != nil {
					n += " ⚠ " + herr.Error()
				}
				rows = append(rows, row{Addr: "htpdate-fallback (HTTPS)", Stratum: 0, Offset: hr.Offset, OK: true, Note: n})
			}
		}
		writeJSON(w, map[string]any{"ok": true, "rows": rows})
	})

	mux.HandleFunc("/api/link", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		var out string
		var err error
		switch r.FormValue("action") {
		case "reapply":
			out, err = run("nmcli", "device", "reapply", r.FormValue("dev"))
		default:
			out, err = run("nmcli", "con", r.FormValue("action"), r.FormValue("name"))
		}
		writeJSON(w, map[string]any{"ok": err == nil, "out": out})
	})

	mux.HandleFunc("/api/pattern", func(w http.ResponseWriter, r *http.Request) {
		s := loadState(statePath())
		_ = r.ParseForm()
		switch r.FormValue("action") {
		case "set":
			name := r.FormValue("name")
			if name == "" {
				writeJSON(w, map[string]any{"ok": false, "out": "name required", "state": buildView()})
				return
			}
			// Parse the claim BEFORE mutating anything, so a bad claimant spec rejects the whole
			// save rather than leaving a half-applied pattern behind.
			var claim *Claim
			claimGiven := r.Form.Has("claim")
			if claimGiven {
				var cerr error
				claim, cerr = parseClaimForm(r.FormValue("claim"))
				if cerr != nil {
					writeJSON(w, map[string]any{"ok": false, "out": cerr.Error(), "state": buildView()})
					return
				}
			}
			prio, _ := strconv.Atoi(r.FormValue("priority"))
			p := patByName(s, name)
			if p == nil {
				s.Patterns = append(s.Patterns, Pattern{Name: name})
				p = &s.Patterns[len(s.Patterns)-1]
			}
			p.Priority = prio
			p.V4 = normDefault(r.FormValue("v4"))
			p.V6 = normDefault(r.FormValue("v6"))
			p.Require = splitCSV(r.FormValue("require"))
			p.SSID = strings.TrimSpace(r.FormValue("ssid"))
			p.SSIDIface = r.FormValue("ssid_iface")
			p.APs = splitCSV(r.FormValue("aps"))
			p.Rules = parsePatternRules(r.FormValue("rules"))
			// Only touch Claim when the client actually sent the field. A stale browser tab
			// (or any older client) that POSTs without it would otherwise SILENTLY WIPE a
			// configured claim — losing address arbitration as a side effect of editing a
			// pattern's priority.
			if claimGiven {
				p.Claim = claim
			}
			_ = saveState(s, statePath())
			writeJSON(w, buildView())
		case "del":
			var keep []Pattern
			for _, p := range s.Patterns {
				if p.Name != r.FormValue("name") {
					keep = append(keep, p)
				}
			}
			s.Patterns = keep
			_ = saveState(s, statePath())
			writeJSON(w, buildView())
		case "apply":
			p := patByName(s, r.FormValue("name"))
			if p == nil {
				writeJSON(w, map[string]any{"ok": false, "out": "no such pattern", "state": buildView()})
				return
			}
			activatePattern(s, p)
			_ = saveState(s, statePath())
			self, _ := os.Executable()
			cmd := exec.Command("sudo", "-A", self, "__apply", "--state", statePath())
			cmd.Env = askpassEnv()
			out, err := cmd.CombinedOutput()
			writeJSON(w, map[string]any{"ok": err == nil, "out": string(out), "state": buildView()})
		case "eval":
			self, _ := os.Executable()
			cmd := exec.Command("sudo", "-A", self, "__eval-apply", "--state", statePath())
			cmd.Env = askpassEnv()
			out, err := cmd.CombinedOutput()
			writeJSON(w, map[string]any{"ok": err == nil, "out": string(out), "state": buildView()})
		default:
			writeJSON(w, buildView())
		}
	})

	// Arms/disarms the ADDRESS ARBITER only. Kept separate from /api/arm because the two arm
	// different things and conflating them in one endpoint is how they get conflated in a UI.
	mux.HandleFunc("/api/claim-arm", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		argv := []string{"rm", "-f", claimArmedFlag}
		if r.FormValue("mode") == "on" {
			argv = []string{"touch", claimArmedFlag}
		}
		cmd := exec.Command("sudo", append([]string{"-A"}, argv...)...)
		cmd.Env = askpassEnv()
		out, err := cmd.CombinedOutput()
		writeJSON(w, map[string]any{"ok": err == nil, "out": string(out), "state": buildView()})
	})

	mux.HandleFunc("/api/arm", func(w http.ResponseWriter, r *http.Request) {
		s := loadState(statePath())
		_ = r.ParseForm()
		mode := r.FormValue("mode") // armed | dry | off
		argv := []string{"systemctl", "enable", "--now", "netgov-roled.service"}
		if mode == "off" {
			s.Armed = ""
			argv = []string{"systemctl", "disable", "--now", "netgov-roled.service"}
		} else {
			ensureFloor(s)
			s.Armed = mode
		}
		_ = saveState(s, statePath())
		cmd := exec.Command("sudo", append([]string{"-A"}, argv...)...)
		cmd.Env = askpassEnv()
		out, err := cmd.CombinedOutput()
		writeJSON(w, map[string]any{"ok": err == nil, "out": string(out), "state": buildView()})
	})

	priv := func(verb string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			self, _ := os.Executable()
			cmd := exec.Command("sudo", "-A", self, verb, "--state", statePath())
			cmd.Env = askpassEnv()
			out, err := cmd.CombinedOutput()
			writeJSON(w, map[string]any{"ok": err == nil, "out": string(out)})
		}
	}
	mux.HandleFunc("/api/apply", priv("__apply"))
	mux.HandleFunc("/api/reset", priv("__reset"))
	// A DISTINCT VERB for the panel, so the audit line can say which surface made the change.
	// Both paths run the same code; only the recorded provenance differs.
	mux.HandleFunc("/api/time-apply", priv("__time-apply-web"))

	fmt.Printf("netgov dashboard on http://%s\n", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func cmdInstall() {
	// THE BINARY PATH MUST COME FROM THE RUNNING BINARY, NOT FROM $HOME.
	//
	// This was filepath.Join(homeDir(), "bin", "netgov"). Under `sudo netgov install` homeDir() is
	// ROOT's home, so the dispatcher hook and the systemd unit were written pointing at
	// /root/bin/netgov — a path that does not exist. Both would then fail silently on every
	// carrier event: the hook redirects to a log nobody reads, and an armed arbiter would simply
	// never run. That is the same shape as the armed-but-unenforcing state 2.7 was written to end,
	// reintroduced through the install path, and it is invisible unless you read the generated
	// file. `sudo netgov install` is a plausible thing to type — OPERATING.md even documents that
	// install needs root — so this was reachable by following the instructions.
	//
	// os.Executable() names the binary that is actually running, whoever invoked it and however
	// PATH resolved. Fall back to the old derivation only if the kernel cannot tell us.
	bin := filepath.Join(homeDir(), "bin", "netgov")
	if exe, err := os.Executable(); err == nil && exe != "" {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
			bin = resolved
		} else {
			bin = exe
		}
	}
	// c-001's belt-and-braces (n-226): REFUSE to install a hook whose binary path does not exist.
	// os.Executable() makes that unreachable in practice, but the $HOME fallback above could still
	// produce a dead path, and the failure mode is silent by construction — the hook line ends in
	// `|| true`, so the dispatcher exits 0, systemctl looks clean, and the only trace is a log
	// nobody reads. Turning that into an install-time error is the difference between a tool that
	// cannot be misinstalled and one that merely usually isn't.
	if _, err := os.Stat(bin); err != nil {
		fmt.Fprintln(os.Stderr, "install REFUSED: the hook would point at "+bin+
			", which does not exist. Nothing written. Run install from the installed binary.")
		os.Exit(1)
	}
	sp := statePath()
	script := fmt.Sprintf(`#!/bin/sh
# netgov NM dispatcher hook — runs as root on link up/down.
case "$2" in up|down|vpn-up|vpn-down) ;; *) exit 0 ;; esac
LOG=/var/log/netgov-dispatch.log
LOCK=/run/netgov-claim.lock

# ---- 1. ADDRESS ARBITRATION (armed boxes only) --------------------------------------------
# THIS IS WHAT MAKES THE ARM FLAG MEAN SOMETHING. Arbitration used to run only when a PATTERN
# was activated, which is the wrong trigger: a cable dying does not change which pattern is
# satisfiable, so the floor stayed active, no activation happened, and the arbiter was never
# consulted on the one event it exists for. Pattern selection and claimant eligibility change
# on DIFFERENT events. This hook is the carrier event.
#
# Runs BEFORE the routing re-apply below: arbitration decides which adapter holds the claimed
# address, and the routing policy is computed from the addresses that result.
#
# "netgov claim apply" refuses unless /etc/netgov-claim.armed exists, and writes no state file,
# so this is inert on an unarmed box and cannot leave a root-owned state.json behind.
if [ -f /etc/netgov-claim.armed ]; then
  # Arbitration MOVES an address, which itself produces further dispatcher events, so the hook
  # can re-enter itself. mkdir is the atomic mutex. A stale lock (hook killed mid-run) must not
  # disable arbitration forever, so anything older than a minute is cleared first.
  [ -d "$LOCK" ] && find "$LOCK" -maxdepth 0 -mmin +1 -exec rmdir {} \; 2>/dev/null
  if mkdir "$LOCK" 2>/dev/null; then
    trap 'rmdir "$LOCK" 2>/dev/null' EXIT INT TERM
    echo "[$(date -Is)] $1 $2 -> claim apply" >> $LOG
    %s claim apply --from-dispatcher --state %s >> $LOG 2>&1 || true
  else
    echo "[$(date -Is)] $1 $2 -> claim apply SKIPPED (already in progress)" >> $LOG
  fi
fi

# ---- 2. re-apply host policy routing ------------------------------------------------------
%s __apply --state %s >> $LOG 2>&1 || true
`, bin, sp, bin, sp)
	// STAGE IN A PRIVATE RANDOM DIRECTORY, NOT FIXED NAMES IN /tmp.
	//
	// This used to write /tmp/90-netgov and /tmp/netgov-roled.service by fixed name. On a box with
	// `fs.protected_regular=2` (default on Ubuntu), a sticky world-writable directory refuses even
	// ROOT a write-open on a regular file it does not own — so once anyone had run `install`
	// unprivileged, every later `sudo netgov install` failed with "permission denied" on a path it
	// had itself created. c-001 hit it twice deploying 2.10.
	//
	// Three faults in one line: order-dependent (so intermittent, and it survived this long by
	// only ever being run one way on any given box), a symlink/pre-creation hazard in a
	// world-writable directory, and — worst — it could half-complete, leaving the hook updated
	// and the unit stale. For the one verb whose entire purpose is to make the hook match the
	// binary, a partial success is the most damaging outcome available.
	//
	// MkdirTemp gives a fresh 0700 directory owned by the caller: no name collision, not
	// world-writable, so protected_regular does not apply. Both artefacts are written BEFORE
	// anything is installed, so a write failure costs nothing on the live system.
	stage, err := os.MkdirTemp("", "netgov-install-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "install failed: could not create staging dir:", err)
		os.Exit(1)
	}
	defer os.RemoveAll(stage)

	tmp := filepath.Join(stage, "90-netgov")
	must(os.WriteFile(tmp, []byte(script), 0o755))
	dst := "/etc/NetworkManager/dispatcher.d/90-netgov"
	cmd := exec.Command("sudo", "-A", "install", "-m", "0755", "-o", "root", "-g", "root", tmp, dst)
	cmd.Env = append(os.Environ(), "SUDO_ASKPASS="+filepath.Join(homeDir(), "bin", "sudo-askpass-zenity"))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "install failed:", err)
		os.Exit(1)
	}
	fmt.Println("installed dispatcher hook:", dst)
	// The hook and unit are generated with THESE paths baked in. If install was run as a user
	// whose state file is not the one the daemon will use, say so now rather than let an armed
	// arbiter read an empty config on the next carrier event.
	if _, err := os.Stat(sp); err != nil {
		fmt.Fprintln(os.Stderr, "WARNING: baked state path does not exist: "+sp+
			" — run install as the user that owns netgov's state, or the hook will find no claim.")
	}

	// netgov-roled.service — the root failover loop. Installed but NOT enabled
	// (boots disarmed); `netgov arm` enables+starts it, `netgov disarm` stops it.
	unit := fmt.Sprintf(`[Unit]
Description=netgov roled failover loop (armed auto-pattern selection)
After=network-online.target NetworkManager.service
Wants=network-online.target

[Service]
ExecStart=%s roled-loop --state %s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, bin, sp)
	tmpU := filepath.Join(stage, "netgov-roled.service")
	must(os.WriteFile(tmpU, []byte(unit), 0o644))
	uDst := "/etc/systemd/system/netgov-roled.service"
	cmdU := exec.Command("sudo", "-A", "install", "-m", "0644", "-o", "root", "-g", "root", tmpU, uDst)
	cmdU.Env = askpassEnv()
	cmdU.Stdin, cmdU.Stdout, cmdU.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmdU.Run(); err != nil {
		// Say what DID land. "install failed" after the hook was already replaced leaves a reader
		// believing nothing changed, when in fact the box is now hook-new/unit-old.
		fmt.Fprintln(os.Stderr, "unit install failed:", err)
		fmt.Fprintln(os.Stderr, "PARTIAL INSTALL: the dispatcher hook at "+dst+" WAS replaced; the systemd unit was NOT. Re-run `netgov install` once the cause is cleared.")
		os.Exit(1)
	}
	// netgov-claim-watch.{service,timer} — the LIVENESS half of arbitration (2.25).
	//
	// The dispatcher hook covers carrier EDGES. This covers the absence of them: a failed claim
	// followed by a quiet network left .153 held by NOBODY for 19 minutes (c-001, n-243 §3),
	// because the cooldown lapsed with nothing watching. `claim tick` is probe-free unless the
	// address is actually stranded or the preferred leg has come back, so a 60s cadence costs
	// nothing on the normal case. Enabled by INSTALL, not by arming: it never moves an address
	// on its own — it only re-runs the arbitration the operator already armed, and refuses when
	// disarmed. A watchdog that needs arming is a watchdog that is off when you need it.
	watchUnit := fmt.Sprintf(`[Unit]
Description=netgov claim liveness tick (re-attempt a stranded address without waiting for a carrier event)
After=network-online.target NetworkManager.service

[Service]
Type=oneshot
ExecStart=%s claim tick --state %s
`, bin, sp)
	watchTimer := `[Unit]
Description=netgov claim liveness tick every 60s

[Timer]
OnBootSec=90
OnUnitActiveSec=60
AccuracySec=10

[Install]
WantedBy=timers.target
`
	for _, f := range []struct{ name, body, dst string }{
		{"netgov-claim-watch.service", watchUnit, "/etc/systemd/system/netgov-claim-watch.service"},
		{"netgov-claim-watch.timer", watchTimer, "/etc/systemd/system/netgov-claim-watch.timer"},
	} {
		tmpW := filepath.Join(stage, f.name)
		must(os.WriteFile(tmpW, []byte(f.body), 0o644))
		cw := exec.Command("sudo", "-A", "install", "-m", "0644", "-o", "root", "-g", "root", tmpW, f.dst)
		cw.Env = askpassEnv()
		cw.Stdin, cw.Stdout, cw.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cw.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "claim-watch install failed ("+f.name+"):", err)
			fmt.Fprintln(os.Stderr, "PARTIAL INSTALL: hook and roled unit landed; the liveness timer did NOT. Arbitration still works on carrier events but a stranded address will not self-recover.")
			os.Exit(1)
		}
	}

	reload := exec.Command("sudo", "-A", "systemctl", "daemon-reload")
	reload.Env = askpassEnv()
	reload.Stdin, reload.Stdout, reload.Stderr = os.Stdin, os.Stdout, os.Stderr
	_ = reload.Run()
	// Enable the liveness timer at INSTALL. It is a watchdog over the arbitration the operator
	// already armed, not a second thing to arm — and it takes no action while disarmed.
	if err := runPriv("systemctl", "enable", "--now", "netgov-claim-watch.timer"); err != nil {
		fmt.Fprintln(os.Stderr, "WARNING: netgov-claim-watch.timer installed but NOT enabled ("+err.Error()+
			") — arbitration still runs on carrier events, but a stranded address will not self-recover. Enable it manually.")
	} else {
		fmt.Println("installed + enabled: netgov-claim-watch.timer (60s liveness tick; no-op while disarmed)")
	}
	fmt.Println("installed systemd unit:", uDst, "(disarmed; enable with `netgov arm`)")
}

const pageHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>netgov · __HOST__</title><style>
:root{--bg:#0e0f12;--fg:#d7dae0;--mut:#7a8290;--ln:#2a2e36;--ok:#5fd68a;--no:#e06c75;--acc:#6fb3ff;--warn:#e5a24a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{padding:14px 20px;border-bottom:1px solid var(--ln);display:flex;align-items:center;gap:14px}
h1{font-size:14px;font-weight:600;letter-spacing:.08em;margin:0}
main{max-width:980px;margin:0 auto;padding:20px}
section{border:1px solid var(--ln);border-radius:6px;margin:0 0 18px;overflow:hidden}
section>h2{font-size:11px;letter-spacing:.12em;color:var(--mut);text-transform:uppercase;margin:0;padding:9px 14px;border-bottom:1px solid var(--ln);font-weight:600}
section.danger{border-color:#5a2b2b}section.danger>h2{color:var(--no);border-color:#5a2b2b}
table{width:100%;border-collapse:collapse}td,th{padding:7px 14px;text-align:left;font-weight:400;border-bottom:1px solid var(--ln);vertical-align:middle}
th{color:var(--mut);font-size:11px}tr:last-child td{border-bottom:none}
.pill{display:inline-block;padding:0 7px;border-radius:10px;border:1px solid var(--ln);font-size:11px}
.up{color:var(--ok);border-color:#274}.down{color:var(--mut)}
.mut{color:var(--mut)}.acc{color:var(--acc)}.warn{color:var(--warn)}
button{background:transparent;color:var(--fg);border:1px solid var(--ln);border-radius:4px;padding:3px 10px;font:inherit;cursor:pointer}
button:hover{border-color:var(--acc);color:var(--acc)}button.go{border-color:#274;color:var(--ok)}button.bad{border-color:#5a2b2b;color:var(--no)}
button.bad:hover{border-color:var(--no)}
input,select{background:#16181d;color:var(--fg);border:1px solid var(--ln);border-radius:4px;padding:4px 7px;font:inherit}
.row{display:flex;gap:8px;align-items:center;padding:10px 14px;flex-wrap:wrap;border-top:1px solid var(--ln)}
#log{white-space:pre-wrap;color:var(--mut);padding:10px 14px;font-size:12px}
small{color:var(--mut)}
</style></head><body>
<header><h1>NETGOV · <span id="host">__HOST__</span></h1><span class="mut" id="ver" title="the build that drew this page">…</span><span class="mut" id="sub">host switchboard</span>
<span style="flex:1"></span><button class="go" onclick="apply()">APPLY ▸</button>
<button onclick="load()" title="refresh status">↻ refresh</button>
<a href="/help" target="_blank" title="open the help page" style="color:var(--mut);border:1px solid var(--ln);border-radius:4px;padding:3px 10px;text-decoration:none;margin-left:6px">? help</a></header>
<main>
<section><h2>Uplinks</h2><table id="ut"><thead><tr><th>name</th><th>iface</th>
<th>IPv4</th><th>IPv6</th><th>tbl</th><th title="may this uplink carry the DEFAULT ROUTE? netgov owns ipv4.never-default when this is yes/no; auto leaves it to NetworkManager">default route</th><th></th></tr></thead><tbody></tbody></table>
<div class="row"><span class="mut">define:</span><input id="un" placeholder="name" size="8">
<input id="ud" placeholder="iface" size="14"><input id="ug" placeholder="gateway (optional)" size="15">
<button onclick="defUp()">+ uplink</button></div></section>

<section><h2>Access points — named definitions (a pattern picks one by name)</h2>
<table id="at"><thead><tr><th>name</th><th>radio</th><th>SSID</th><th>band</th><th>state</th><th></th></tr></thead><tbody></tbody></table>
<div class="row"><input id="apn" placeholder="name e.g. HomeAP" size="10"><select id="aif" title="Wi-Fi radio"></select>
<input id="assid" placeholder="SSID" size="12"><input id="apsk" placeholder="passphrase (≥8)" size="14">
<select id="aband"><option value="bg">2.4GHz</option><option value="a">5GHz</option></select>
<button onclick="apSave()">save</button></div>
<small style="display:block;padding:2px 14px 10px">Saving <b>defines</b> an AP — it doesn't switch on. Use <b>on/off</b> for a standalone AP, or list it in a pattern's “AP on”. One AP per radio at a time; turning one on shadows that radio's uplink.</small></section>

<section><h2>Destination rules — domain → uplink</h2><table id="rt"><tbody></tbody></table>
<div class="row"><input id="rd" placeholder="domain e.g. example.com" size="26"><span class="mut">→</span>
<select id="rv"></select><select id="rf"></select><button onclick="addDest()">+ pin</button></div></section>

<section><h2>Source rules — containers / VMs / subnet → uplink</h2><table id="st"><tbody></tbody></table>
<div class="row"><select id="sfrom"></select><span class="mut">→</span><select id="sv"></select>
<select id="sf"></select><button onclick="addSrc()">+ pin</button>
<small id="brs"></small></div></section>

<section><h2>Overall default — unpinned traffic</h2><div class="row">
<span class="mut">IPv4 →</span><select id="d4" onchange="setDef()"></select>
<span class="mut" style="margin-left:14px">IPv6 →</span><select id="d6" onchange="setDef()"></select>
<small style="margin-left:14px">local/LAN always stays direct · “block” = drop (leak-protect)</small></div></section>

<section><h2>Patterns — roled <span id="armbadge"></span></h2><table id="pt"><thead><tr>
<th>pri</th><th>name</th><th>trigger</th><th>v4</th><th>v6</th><th>rules/AP</th><th>state</th><th></th></tr></thead><tbody></tbody></table>
<div class="row"><span class="mut">automation:</span>
<button class="go" onclick="arm('armed')">Arm</button><button onclick="arm('dry')">Dry-run</button>
<button class="bad" onclick="arm('off')">Disarm</button><button onclick="evalNow()" title="re-evaluate &amp; apply the best pattern now">↻ eval now</button>
<small>armed = a root loop auto-selects the best satisfiable + internet-validated pattern (poll + debounce)</small></div>
<div class="row"><span class="mut">address arbitration:</span> <span id="clbadge"></span>
<button class="go" onclick="claimArm(true)" title="allow the active pattern's claim to move its address between adapters">Arm arbitration</button>
<button class="bad" onclick="claimArm(false)">Disarm</button>
<small id="clnote">separate from the loop above — this is what lets a claim MOVE AN ADDRESS between adapters</small></div>
<div class="row" style="align-items:flex-start;flex-wrap:wrap">
<input id="pn" placeholder="name" size="8"><input id="pp" placeholder="prio" size="4" value="50">
<span class="mut">v4</span><select id="pv4"></select><span class="mut">v6</span><select id="pv6"></select>
<span class="mut">require up</span><select id="prq" multiple size="2" style="min-width:74px" title="uplinks that must be UP"></select>
<span class="mut">SSID</span><input id="pssid" placeholder="e.g. VenueWiFi" size="17"><span class="mut">on</span><select id="pssidif" title="Wi-Fi uplink to scan"></select>
<span class="mut">AP on</span><select id="pap" multiple size="2" style="min-width:74px" title="access points to keep up"></select>
<textarea id="prules" rows="3" cols="26" placeholder="rules, one per line:&#10;api.anthropic.com WiFi0&#10;from:172.18.0.0/16 cable"></textarea>
<input id="pclaim" placeholder="claim: 10.0.0.10 enp114s0:100 wlo1:50:HomeAP" size="46" title="Same-address arbitration for THIS pattern: one address, then one dev:priority[:ssid,ssid] per adapter. Highest-priority ELIGIBLE adapter (carrier + associated to a listed SSID) holds the address; the others hold none. Leave blank for no claim. Inert until the pattern is active AND the claim arbiter is armed.">
<button onclick="patSnapshot()" title="fill v4/v6/rules + active AP from the CURRENT live config">↧ snapshot current</button>
<button onclick="patSave()">+ save</button></div>
<small style="display:block;padding:2px 14px 10px">trigger = required uplinks UP <i>and</i> (optional) an SSID in range on the chosen Wi-Fi. Uplink details live in NetworkManager / OS settings; APs in the card above. A “floor” fallback is auto-added. Click <b>edit</b> on a row to load it here.</small></section>

<section><h2>Clock — this host's time source <span id="tbadge"></span></h2>
<div class="row"><span class="mut">source:</span>
<button onclick="setTime('server',1)" title="ask whatever gateway this host is behind RIGHT NOW — read at the moment you click, never stored">Gateway</button>
<button onclick="setTime('pool')" title="public NTP servers, asked directly — the no-router case">Public pool</button>
<button onclick="setTime('htpdate')" title="HTTPS Date fallback (TCP): works where UDP 123 does not">htpdate</button>
<button onclick="setTime('unmanaged')" title="netgov holds nothing; the host's own timesyncd config applies">Unmanaged</button>
<input id="tsrv" placeholder="or a specific server" size="20"><button onclick="setTimeSrv()">Set</button>
</div>
<div class="row"><span class="mut">over leg:</span><select id="tvia" onchange="setTimeVia()"></select>
<small>pin the time source to one uplink — the point of doing this in netgov rather than in systemd</small></div>
<div class="row"><button class="go" onclick="timeApply()">Apply clock policy</button>
<button onclick="timeProbe()" title="ask each source for the time; stratum 16 = it cannot reach its own upstream">⟲ probe sources</button>
<small id="tnote"></small></div>
<div id="tprobe" class="mut" style="padding:2px 14px 8px"></div>
<div id="tlive" class="mut" style="padding:2px 14px 6px"></div>
<details style="padding:2px 14px 8px"><summary id="thtpsum" class="mut">htpdate source — a separate install, not shipped with netgov</summary>
<div class="mut" style="padding:6px 0 0"><div><b>what</b> <span id="thw"></span></div>
<div><b>from</b> <span id="thf"></span></div><div><b>need</b> <span id="thn"></span></div>
<div id="thstate" style="padding-top:4px"></div><div id="thwhy"></div></div></details>
<small style="display:block;padding:2px 14px 10px">A host's clock is its own business: this card never reads or writes a router's
configuration. <b>NTP=yes with synchronised=no means the client is running and nothing has answered it</b> — the state a
machine sits in indefinitely while its clock drifts on the RTC alone.</small></section>

<section class="danger"><h2>Restore</h2><div class="row">
<button class="bad" onclick="reset()">⟲ Restore to NetworkManager</button>
<small>removes ALL netgov rules &amp; tables → the OS/NM baseline reappears (netgov never edits NM itself)</small></div></section>

<section><h2>Log</h2><div id="log">—</div></section>
</main>
<script>
let S={uplinks:[],aps:[],wifi_if:[],rules:[],bridges:[],default_v4:"",default_v6:"",patterns:[],armed:"",active:""};
const $=s=>document.querySelector(s);
function ulOpts(cur,extra){let o=(extra||[]).map(e=>'<option value="'+e[0]+'" '+(e[0]===cur?'selected':'')+'>'+e[1]+'</option>').join('');
 return o+(S.uplinks||[]).map(u=>'<option '+(u.name===cur?'selected':'')+'>'+u.name+'</option>').join('')}
function famOpts(cur){return ['both','4','6'].map(f=>'<option '+(f===(cur||'both')?'selected':'')+'>'+f+'</option>').join('')}
function fcell(f){if(!f.up)return '<span class="down">—</span>';
 return '<span class="up">up</span> <span class="mut">'+(f.src||'-')+' gw '+(f.gw||'-')+'</span> '+(f.internet?'<span class="pill up">internet ✓</span>':'<span class="pill warn">no internet</span>')}
// A THROWN ERROR IN render() USED TO BLANK EVERYTHING AFTER THE THROW POINT, SILENTLY.
// On a host with no uplinks, ulOpts() mapped over a null uplinks array and every later step — patterns
// table, claim badge, version badge — simply never ran. The page looked deployed-but-empty, which
// is indistinguishable from a bad deploy, and on the one box configured for pure arbitration it
// hid the badge that says whether the arbiter can move an address.
//
// The null guards below and in buildView fix THAT instance; this catch fixes the CLASS. A render
// bug must announce itself rather than truncate the page: partial UI that looks whole is the worst
// failure mode a status dashboard has.
function render(){
 // The heading names the box whose DATA this is, refreshed from /api/state every load — a
 // forwarded port can be re-pointed at another host while this tab stays open. (2.41)
 if(S&&S.host){const h=$('#host');if(h&&h.textContent!==S.host)h.textContent=S.host;const t='netgov · '+S.host;if(document.title!==t)document.title=t}
 try{ renderBody() }catch(e){
   log('RENDER ERROR: '+(e&&e.message?e.message:e)+' — the page below may be incomplete. This is a bug; the data in /api/state is unaffected.');
   const v=$('#ver'); if(v&&S&&S.version)v.textContent=S.version;
   throw e
 }
}
const PAGE_BUILD="__PAGE_BUILD__";
// A page open across an upgrade renders OLD markup while the API feeds it the NEW version — it
// showed "netgov/2.23" above a 2.22 table, and nothing said so. Compare what the page was loaded
// from against what is running now. (2.24)
function checkStale(){
 const running=(S.version||"")+" "+(S.source||"");
 if(!PAGE_BUILD||PAGE_BUILD.indexOf("__")===0||running.trim()==="")return;
 if(S.binary_replaced){staleBar('&#9888; netgov-web is running <b>'+running.trim()+
   '</b> but the binary on disk has been REPLACED since it started — the service is serving old code. '+
   '<code>'+(S.restart_hint||'restart netgov-web').replace(/&/g,'&amp;').replace(/</g,'&lt;')+'</code>');return}
 if(running.trim()===PAGE_BUILD.trim())return;
 staleBar('&#9888; This dashboard was loaded from <b>'+PAGE_BUILD+'</b> but the service is now running <b>'+running.trim()+
   '</b> — the controls you see are from the OLD build. <button onclick="location.reload(true)" style="margin-left:8px">Reload</button>');
}
function staleBar(html){
 let b=$('#stalebar');
 if(!b){b=document.createElement('div');b.id='stalebar';
  b.style.cssText='position:sticky;top:0;z-index:99;padding:8px 14px;background:#3a2a00;color:#ffcf5a;border-bottom:1px solid var(--warn);font:13px/1.5 var(--mono,monospace)';
  document.body.insertBefore(b,document.body.firstChild)}
 b.innerHTML=html;
}
function renderBody(){
 checkStale();
 renderTime();
 // "default route" is a SELECT, not a checkbox: the property is tri-state and "auto" (hand it
 // back to NetworkManager) is a real, reachable choice, not the absence of one. A checkbox would
 // collapse unmanaged and no into the same unticked box. (2.21)
 $('#ut tbody').innerHTML=(S.uplinks||[]).map(u=>{
   const cd=(u.can_default===true?'yes':(u.can_default===false?'no':'auto'));
   const sel='<select title="may this uplink carry the DEFAULT ROUTE? netgov owns ipv4.never-default; auto = leave it to NetworkManager. Takes effect on apply; netgov reset restores the original." onchange="setDefRoute(\''+u.name+'\',this.value)">'
     +['yes','no','auto'].map(v=>'<option value="'+v+'"'+(v===cd?' selected':'')+'>'+(v==='auto'?'auto':v)+'</option>').join('')+'</select>';
   // The LIVE value beside the control. Without this the card showed "auto" on a NIC that
   // NetworkManager was barring from the default route entirely — a control that displays only
   // its own setting hides the state it exists to control. Only flagged when it BLOCKS, since
   // "can carry a default route" is the unremarkable case. (2.23)
   const live=u.never_default_live;
   const liveTag = live==='yes'
     ? ' <span class="pill" style="color:var(--warn);border-color:var(--warn)" title="NetworkManager has ipv4.never-default=yes on this profile: it cannot carry the default route, so no internet egress leaves via this NIC. LAN traffic on its own subnet still does.">⃠ no egress</span>'
     : (cd!=='auto'&&live&&((cd==='yes')!==(live==='no'))
        ? ' <span class="pill" style="color:var(--warn);border-color:var(--warn)" title="netgov wants '+cd+' but NetworkManager still has never-default='+live+' — not applied yet. Run netgov plan, then apply.">pending apply</span>'
        : '');
   return '<tr><td class="acc">'+u.name+'</td><td>'+u.dev+'</td><td>'+fcell(u.v4)+
  '</td><td>'+fcell(u.v6)+'</td><td class="mut">'+u.table+'</td><td>'+sel+liveTag+'</td><td><button title="restore link to NM profile" onclick="reapply(\''+u.dev+'\')">↺</button> <button onclick="delUp(\''+u.name+'\')">×</button></td></tr>'}).join('')||'<tr><td colspan=7 class=mut>none — run “netgov init”</td></tr>';
 const dr=(S.rules||[]).filter(r=>r.kind==='dest');
 $('#rt tbody').innerHTML=(dr.length?dr:[]).map(r=>'<tr><td>'+r.sel+'</td><td class="acc">'+r.via+'</td><td class="mut">['+r.fam+']</td><td class="mut">'+((r.ips||[]).join(' ')||'unresolved')+'</td><td><button onclick="delRule({domain:\''+r.sel+'\'})">×</button></td></tr>').join('')||'<tr><td class=mut colspan=5>none</td></tr>';
 const sr=(S.rules||[]).filter(r=>r.kind==='src');
 $('#st tbody').innerHTML=(sr.length?sr:[]).map(r=>'<tr><td>'+r.sel+'</td><td class="acc">'+r.via+'</td><td class="mut">['+r.fam+']</td><td><button onclick="delRule({from:\''+r.sel+'\'})">×</button></td></tr>').join('')||'<tr><td class=mut colspan=4>none</td></tr>';
 $('#at tbody').innerHTML=(S.aps||[]).map(a=>'<tr><td class="acc">'+a.name+'</td><td class="mut">'+a.dev+'</td><td>'+a.ssid+'</td><td class="mut">'+(a.band==='a'?'5G':'2.4G')+'</td><td>'+(a.on?'<span class="pill up">ON</span>'+(a.active?'':' <span class="warn">…</span>'):'<span class="pill">off</span>')+'</td><td>'+(a.on?'<button onclick="apOff(\''+a.name+'\')">off</button>':'<button class="go" onclick="apOn(\''+a.name+'\')">on</button>')+' <button onclick="apEdit(\''+a.name+'\')">edit</button> <button onclick="apDel(\''+a.name+'\')">×</button></td></tr>').join('')||'<tr><td class=mut colspan=6>none — define one below (saving defines it; “on” or a pattern activates it)</td></tr>';
 $('#aif').innerHTML=(S.wifi_if||[]).map(d=>'<option>'+d+'</option>').join('');
 $('#rv').innerHTML=ulOpts('',[['block','block']]);$('#rf').innerHTML=famOpts();
 $('#sv').innerHTML=ulOpts('',[['block','block']]);$('#sf').innerHTML=famOpts();
 $('#sfrom').innerHTML=(S.bridges||[]).map(b=>'<option value="'+b.name+'">'+b.name+(b.subnet?' ('+b.subnet+')':'')+'</option>').join('')+'<option value="">— custom CIDR —</option>';
 $('#brs').textContent=(S.bridges||[]).length?'':'(no container/VM bridges detected)';
 $('#d4').innerHTML=ulOpts(S.default_v4,[['','(none)'],['block','block']]);
 $('#d6').innerHTML=ulOpts(S.default_v6,[['','(none)'],['block','block']]);
 $('#pt tbody').innerHTML=(S.patterns||[]).map(p=>{let trig=[...(p.require||[]),(p.ssid?'📶'+p.ssid:'')].filter(Boolean).join(' ')||'-';let ra=p.rules+(p.aps&&p.aps.length?' +AP':'');if(p.claim){ra+=' <span class="pill warn" title="same-address arbitration: '+p.claim.address+'">⇄'+p.claim.address+'</span>'}return '<tr><td class=mut>'+p.priority+'</td><td class=acc>'+p.name+(p.floor?' <span class=mut>(floor)</span>':'')+'</td><td class=mut>'+trig+'</td><td>'+p.v4+'</td><td>'+p.v6+'</td><td class=mut>'+ra+'</td><td>'+(p.active?'<span class="pill up">ACTIVE</span> ':'')+(p.satisfiable?'<span class="pill up">ok</span>':'<span class="pill warn">not-now</span>')+'</td><td><button onclick="patApply(\''+p.name+'\')">activate</button> <button onclick="patEdit(\''+p.name+'\')">edit</button> <button onclick="patDel(\''+p.name+'\')">×</button></td></tr>'}).join('')||'<tr><td class=mut colspan=8>none — build one below (a floor is auto-added on arm)</td></tr>';
 $('#armbadge').innerHTML=S.armed?'<span class="pill up">ARMED · '+S.armed+'</span>':'<span class="pill">disarmed</span>';
 // The arbiter badge names the ADDRESS at stake, not just a state: "armed" alone does not tell
 // you what it is allowed to move, and that is the only fact that matters before arming.
 {const ap=(S.patterns||[]).find(p=>p.active), cl=ap&&ap.claim;
  $('#clbadge').innerHTML = !S.claim_armed ? '<span class="pill">disarmed</span>'
    : (S.claim_enforcing ? '<span class="pill up">ARMED · enforcing</span>'
                         : '<span class="pill" style="color:var(--warn);border-color:var(--warn)">ARMED · NOT ENFORCING</span>');
  if(S.claim_armed&&!S.claim_enforcing){$('#clbadge').title=(S.claim_checks||[]).join(' | ')}
  // ENFORCING is about the arbiter; the split is about the host. Both green and still every
  // packet leaving on the other adapter is a real state (.153, 2026-08-14), so it gets its own
  // badge rather than a footnote — the whole failure was a true verdict being read as more.
  if(S.claim_path_split){$('#clbadge').innerHTML += ' <span class="pill" style="color:var(--warn);border-color:var(--warn)" title="'+(S.claim_paths||[]).join(' | ').replace(/"/g,'&quot;')+'">HOLDS ≠ PATH</span>'}
  $('#clnote').textContent = cl
    ? 'active pattern '+ap.name+' can move '+cl.address+' between '+(cl.claimants||[]).map(c=>c.dev).join(' / ')
      +((S.claim_paths||[]).length?' — '+S.claim_paths.filter(l=>l.indexOf('path:')>=0).map(l=>l.trim()).join('; '):'')
    : 'no claim on the active pattern — arming changes nothing until one is declared';}
 $('#prq').innerHTML=(S.uplinks||[]).map(u=>'<option>'+u.name+'</option>').join('');
 $('#pssidif').innerHTML=(S.uplinks||[]).map(u=>'<option'+(u.name==='WiFi0'?' selected':'')+'>'+u.name+'</option>').join('');
 $('#pap').innerHTML=(S.aps||[]).map(a=>'<option value="'+a.name+'">'+a.name+' ('+a.ssid+'@'+a.dev+')</option>').join('')||'<option disabled>no APs — define one in the AP card</option>';
 $('#pv4').innerHTML=ulOpts('direct',[['direct','direct'],['block','block']]);
 $('#pv6').innerHTML=ulOpts('block',[['direct','direct'],['block','block']]);
 // The version badge is drawn from the SAME /api/state payload as the data below it, so a
 // cached page cannot show a fresh version (or vice versa) — they arrive together or not at all.
 if(S.version){const v=$('#ver');v.textContent=S.version;v.title=(S.source||'')+' — the build that drew this page'}
 $('#sub').textContent='default v4='+(S.default_v4||'none')+'  v6='+(S.default_v6||'none')+(S.armed?'  · ARMED('+S.armed+')':'');
}
async function load(){S=await (await fetch('/api/state')).json();render()}
function renderTime(){const b=$('#tbadge');if(!b)return;
  const mode=S.time_mode||'unmanaged';
  b.textContent=mode+(S.time_via?(' via '+S.time_via):'');
  b.className='badge '+(S.ntp_synced?'ok':(S.ntp_enabled?'warn':''));
  const sel=$('#tvia');if(sel){const cur=sel.value||S.time_via||'';
    sel.innerHTML='<option value="">(no pin — default route)</option>'+
      (S.uplinks||[]).map(u=>'<option value="'+u.name+'">'+u.name+'</option>').join('');
    sel.value=cur}
  let n='client: NTP='+(S.ntp_enabled?'yes':'no')+' · synchronised='+(S.ntp_synced?'yes':'NO');
  if(S.ntp_from)n+=' · from '+S.ntp_from;
  if((S.time_sources||[]).length)n+=' · declared: '+S.time_sources.join(' ');
  if(S.time_dropin)n+=' · netgov drop-in installed';
  const live=(S.time_live||[]),asked=(S.time_asked||[]);
  const same=live.length===asked.length&&asked.every(x=>live.includes(x));
  $('#tlive').innerHTML = live.length
    ? (asked.length&&!same
       ? '<b>⚠ the client is using: '+live.join(' ')+'</b> — not what netgov asked for ('+asked.join(' ')+
         '). systemd CONCATENATES NTP= across drop-ins and prefers the earliest; netgov resets the list to prevent that, so if this stands, press Apply.'
       : 'client is using: '+live.join(' ')) : '';
  $('#thw').textContent=S.htp_what||'';$('#thf').textContent=S.htp_from||'';$('#thn').textContent=S.htp_need||'';
  $('#thstate').innerHTML = S.htp_usable
    ? 'installed here: <b>'+(S.htp_here||'?')+'</b> — answering <code>--report</code> ✓'
    : '<b>not usable here: '+(S.htp_whynot||'?')+'</b>'+(S.htp_here&&S.htp_here!=='unknown'?' (found: '+S.htp_here+')':'');
  // The verdict is re-measured every few minutes, not every refresh (2.42) — so say how old it is.
  if(S.htp_age_s!=null)$('#thstate').innerHTML += ' <small>(measured '+(S.htp_age_s<60?S.htp_age_s+' s':Math.round(S.htp_age_s/60)+' min')+' ago)</small>';
  $('#thwhy').textContent = S.htp_usable?'':('why the minimum matters: '+(S.htp_whymin||''));
  $('#thtpsum').textContent = 'htpdate source — a separate install, not shipped with netgov'+(S.htp_usable?' · present and working':' · NOT AVAILABLE HERE');
  if(S.ntp_enabled&&!S.ntp_synced)n+='  ⚠ running, and nothing has answered it';
  if((S.time_foreign||[]).length)n+='  ⚠ another tool also sets a source here: '+S.time_foreign.join(', ')+
    (S.time_mode!=='unmanaged'?" — netgov's drop-in outranks it (Unmanaged gives it back)":'');
  $('#tnote').textContent=n}
function log(m){$('#log').textContent=m}
async function post(u,d){return (await fetch(u,{method:'POST',body:new URLSearchParams(d)})).json()}
async function defUp(){S=await post('/api/uplink',{action:'define',name:$('#un').value,dev:$('#ud').value,gw:$('#ug').value});render();$('#un').value='';$('#ud').value='';$('#ug').value=''}
async function delUp(n){if(confirm('remove uplink '+n+'?')){S=await post('/api/uplink',{action:'del',name:n});render()}}
// Saves the PREFERENCE only. Deliberately does not apply: this writes an NM profile property, and
// the standing rule for this box is that anything which can flip routing is inspectable first.
async function setDefRoute(n,v){S=await post('/api/uplink',{action:'default-route',name:n,value:v});render();
 alert('Saved: '+n+' default-route='+v+'\n\nNot applied yet. Run "netgov plan" to see exactly what would change, then Apply.\n\nnetgov saves the profile original value the first time it takes it over, and "netgov reset" restores it.')}
async function addDest(){S=await post('/api/rule',{action:'add',domain:$('#rd').value,via:$('#rv').value,fam:$('#rf').value});render();$('#rd').value=''}
async function addSrc(){let f=$('#sfrom').value;if(f===''){f=prompt('source CIDR (e.g. 172.20.0.0/16) or interface name');if(!f)return}
 S=await post('/api/rule',{action:'add',from:f,via:$('#sv').value,fam:$('#sf').value});render()}
async function delRule(d){S=await post('/api/rule',Object.assign({action:'del'},d));render()}
async function setDef(){S=await post('/api/default',{v4:$('#d4').value,v6:$('#d6').value});render()}
async function setTime(mode,gw){S=await post('/api/time',{mode:mode,gateway:gw?'1':'',via:$('#tvia').value||''});render();
  log('clock policy declared — press Apply to realise it')}
async function setTimeSrv(){const v=$('#tsrv').value.trim();if(!v){alert('server address or name');return}
  S=await post('/api/time',{mode:'server',servers:v,via:$('#tvia').value||''});render();$('#tsrv').value='';
  log('clock policy declared — press Apply to realise it')}
async function setTimeVia(){if(S.time_mode==='unmanaged')return;
  // Send ONLY the leg. The mode belongs to whatever policy is stored now — this page may be a
  // snapshot, and re-asserting a remembered mode is how an open tab overwrites someone else's
  // change with a single unrelated click (n-841).
  S=await post('/api/time',{via:$('#tvia').value||''});render()}
async function timeApply(){log('applying clock policy…');const r=await post('/api/time-apply',{});log(r.out||(r.ok?'applied':'failed'));load()}
async function timeProbe(){$('#tprobe').textContent='asking…';const r=await post('/api/time-probe',{});
  $('#tprobe').innerHTML=(r.rows||[]).map(x=>'<div>'+x.addr+' — '+(x.ok
    ?((x.stratum?('stratum '+x.stratum+', '):'')+'our offset '+x.offset.toFixed(3)+' s'+(x.note?(' · '+x.note):''))
    :('<b>'+(x.stratum?('stratum '+x.stratum+': '):'')+x.note+'</b>'))+'</div>').join('')||'nothing to probe'}
async function apSave(){if(!$('#apn').value){alert('name required');return}const psk=$('#apsk').value;if(psk&&psk.length<8){alert('passphrase must be ≥8 chars');return}
 S=await post('/api/ap',{action:'save',name:$('#apn').value,dev:$('#aif').value,ssid:$('#assid').value,psk:psk,band:$('#aband').value});render();$('#apn').value='';$('#assid').value='';$('#apsk').value='';log('AP defined — switch it on here, or add it to a pattern')}
async function apOn(n){log('enabling AP '+n+'…');const r=await post('/api/ap',{action:'on',name:n});log(r.out||(r.ok?'AP up':'failed'));if(r.state){S=r.state;render()}else load()}
async function apOff(n){if(!confirm('switch AP '+n+' off?'))return;log('disabling AP '+n+'…');const r=await post('/api/ap',{action:'off',name:n});log(r.out||'done');if(r.state){S=r.state;render()}else load()}
function apEdit(n){const a=(S.aps||[]).find(x=>x.name===n);if(!a)return;$('#apn').value=a.name;[...$('#aif').options].forEach(o=>o.selected=o.value===a.dev);$('#assid').value=a.ssid;$('#apsk').value='';[...$('#aband').options].forEach(o=>o.selected=o.value===a.band);log('editing AP '+n+' (leave passphrase blank to keep it)')}
async function apDel(n){if(confirm('delete AP '+n+'?')){S=await post('/api/ap',{action:'del',name:n});render()}}
async function reapply(dev){log('reapplying '+dev+'…');const r=await post('/api/link',{action:'reapply',dev:dev});log(r.out||'done');load()}
async function arm(mode){log((mode==='off'?'disarming':'arming '+mode)+'… (approve the sudo dialog)');const r=await post('/api/arm',{mode:mode});log(r.out||(r.ok?'done':'failed'));if(r.state){S=r.state;render()}else load()}
async function claimArm(on){
 const ap=(S.patterns||[]).find(p=>p.active), cl=ap&&ap.claim;
 if(on){
   if(!cl){ if(!confirm('The active pattern carries no claim, so arming changes nothing right now. Arm anyway?')) return; }
   else if(!confirm('Arm address arbitration?\n\n'+cl.address+' may be MOVED between '+(cl.claimants||[]).map(c=>c.dev+' (prio '+c.priority+')').join(' and ')+'.\n\nThe holder keeps the address if no claimant is eligible, but a move will drop connections bound to the old adapter.')) return;
 }
 const r=await post('/api/claim-arm',{mode:on?'on':'off'});
 if(r.state)S=r.state; render(); log(r.ok?('arbitration '+(on?'ARMED':'disarmed')):('failed: '+(r.out||'')));
}
async function evalNow(){log('evaluating… (approve the sudo dialog)');const r=await post('/api/pattern',{action:'eval'});log(r.out||'done');if(r.state){S=r.state;render()}else load()}
async function patSave(){if(!$('#pn').value){alert('name required');return}
 let rq=[...$('#prq').selectedOptions].map(o=>o.value).join(',');
 let ap=[...$('#pap').selectedOptions].map(o=>o.value).join(',');
 S=await post('/api/pattern',{action:'set',name:$('#pn').value,priority:$('#pp').value||'50',require:rq,ssid:$('#pssid').value,ssid_iface:$('#pssidif').value,aps:ap,v4:$('#pv4').value,v6:$('#pv6').value,rules:$('#prules').value,claim:$('#pclaim').value});if(S && S.ok===false){alert('claim not saved: '+S.out);S=S.state}render();$('#pn').value='';$('#prules').value='';$('#pssid').value='';$('#pclaim').value=''}
function patSnapshot(){ // fill the builder's egress fields from the CURRENT live config
 $('#pv4').innerHTML=ulOpts(S.default_v4||'direct',[['direct','direct'],['block','block']]);
 $('#pv6').innerHTML=ulOpts(S.default_v6||'block',[['direct','direct'],['block','block']]);
 $('#prules').value=(S.rules||[]).filter(r=>r.sel).map(r=>(r.kind==='src'?'from:'+r.sel:r.sel)+' '+r.via+' '+(r.fam||'both')).join('\n');
 [...$('#pap').options].forEach(o=>o.selected=(S.aps||[]).some(a=>a.name===o.value&&a.on));
 log('snapshotted current egress into the builder — add a name + trigger, then + save')}
async function patDel(n){if(confirm('delete pattern '+n+'?')){S=await post('/api/pattern',{action:'del',name:n});render()}}
async function patApply(n){log('activating '+n+'… (approve the sudo dialog)');const r=await post('/api/pattern',{action:'apply',name:n});log(r.out||'done');if(r.state){S=r.state;render()}else load()}
function patEdit(n){const p=(S.patterns||[]).find(x=>x.name===n);if(!p)return;
 $('#pn').value=p.name;$('#pp').value=p.priority;
 $('#pclaim').value=p.claim?([p.claim.address].concat((p.claim.claimants||[]).map(c=>c.dev+':'+c.priority+(c.ssids&&c.ssids.length?':'+c.ssids.join(','):''))).join(' ')):'';
 $('#pv4').innerHTML=ulOpts(p.v4,[['direct','direct'],['block','block']]);$('#pv6').innerHTML=ulOpts(p.v6,[['direct','direct'],['block','block']]);
 [...$('#prq').options].forEach(o=>o.selected=(p.require||[]).includes(o.value));
 $('#pssid').value=p.ssid||'';[...$('#pssidif').options].forEach(o=>o.selected=(o.value===(p.ssid_iface||'WiFi0')));
 [...$('#pap').options].forEach(o=>o.selected=(p.aps||[]).includes(o.value));
 $('#prules').value=p.rules_text||'';window.scrollTo(0,document.body.scrollHeight)}
async function apply(){log('applying… (approve the sudo dialog on screen)');const r=await post('/api/apply',{});log(r.out||(r.ok?'applied':'failed'));load()}
async function reset(){if(!confirm('Remove ALL netgov rules and restore the NetworkManager baseline?'))return;log('restoring…');const r=await post('/api/reset',{});log(r.out||'done');load()}
load();
// A tab nobody is looking at does not poll (2.42, lean-execution/1). Each refresh costs its HOST
// real work, and the operator keeps one tab per box open through forwarded ports — so a hidden tab
// polling every 15 s was a permanent load on a machine nobody was watching. Becoming visible
// refreshes at once, so nothing is lost but the work.
setInterval(()=>{if(document.hidden)return;const a=document.activeElement;if(a&&/^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName))return;load()},15000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)load()});
</script></body></html>`

// helpHTML renders the embedded docs (UI.md + CLI.md) with a tiny client-side markdown
// converter (stdlib-only: no server-side renderer). Backticks are written as ` so
// this stays a valid Go raw string.
const helpHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>netgov · help</title><style>
:root{--bg:#0e0f12;--fg:#d7dae0;--mut:#7a8290;--ln:#2a2e36;--ok:#5fd68a;--no:#e06c75;--acc:#6fb3ff;--warn:#e5a24a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.65 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{padding:14px 20px;border-bottom:1px solid var(--ln);display:flex;align-items:center;gap:14px;position:sticky;top:0;background:var(--bg);z-index:1}
h1{font-size:14px;font-weight:600;letter-spacing:.08em;margin:0}
a{color:var(--acc)}
main{max-width:820px;margin:0 auto;padding:8px 22px 60px}
#md h1{font-size:22px;border-bottom:1px solid var(--ln);padding-bottom:.3em;margin:1.5em 0 .6em}
#md h2{font-size:17px;color:var(--acc);margin:1.9em 0 .5em;border-bottom:1px solid var(--ln);padding-bottom:.2em}
#md h3{font-size:15px;margin:1.4em 0 .4em}
#md code{background:#16181d;border:1px solid var(--ln);border-radius:4px;padding:1px 5px;font:12.5px ui-monospace,Menlo,Consolas,monospace}
#md pre{background:#16181d;border:1px solid var(--ln);border-radius:6px;padding:12px 14px;overflow:auto}
#md pre code{background:none;border:none;padding:0}
#md blockquote{border-left:3px solid var(--warn);margin:1em 0;padding:.3em 14px;color:var(--mut)}
#md table{border-collapse:collapse;margin:1em 0;width:100%}
#md th,#md td{border:1px solid var(--ln);padding:6px 10px;text-align:left}
#md th{color:var(--mut)}
#md hr{border:none;border-top:1px solid var(--ln);margin:1.8em 0}
#md ul,#md ol{padding-left:1.4em}#md li{margin:.2em 0}
.back{color:var(--mut);border:1px solid var(--ln);border-radius:4px;padding:3px 10px;text-decoration:none}.back:hover{border-color:var(--acc);color:var(--acc)}
</style></head><body>
<header><h1>NETGOV · HELP</h1><span style="flex:1"></span><a class="back" href="/">← dashboard</a></header>
<main><div id="md">loading…</div></main>
<script>
const BT='\u0060',BT3=BT+BT+BT,codeRe=new RegExp(BT+'([^'+BT+']+)'+BT,'g');
function esc(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}
function inl(s){return esc(s).replace(codeRe,'<code>$1</code>').replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>').replace(/\*([^*]+)\*/g,'<em>$1</em>').replace(/\[([^\]]+)\]\(([^)]+)\)/g,'<a href="$2" target="_blank">$1</a>')}
function cells(r){return r.split('|').slice(1,-1).map(c=>c.trim())}
function md2html(md){const L=md.split('\n');let o=[],i=0;
 while(i<L.length){let ln=L[i];
  if(ln.slice(0,3)===BT3){let c=[];i++;while(i<L.length&&L[i].slice(0,3)!==BT3){c.push(esc(L[i]));i++}i++;o.push('<pre><code>'+c.join('\n')+'</code></pre>');continue}
  if(ln.startsWith('### ')){o.push('<h3>'+inl(ln.slice(4))+'</h3>');i++;continue}
  if(ln.startsWith('## ')){o.push('<h2>'+inl(ln.slice(3))+'</h2>');i++;continue}
  if(ln.startsWith('# ')){o.push('<h1>'+inl(ln.slice(2))+'</h1>');i++;continue}
  // Accept a BARE '>' too — a blank line inside a blockquote. It used to match neither this
  // branch (which required '> ') nor the paragraph branch (which refuses anything starting '>'),
  // so i never advanced and md2html span the browser tab forever. A doc must not be able to hang
  // the help page; see also the belt-and-braces guard at the end of the loop.
  if(ln.charAt(0)==='>'){let q=[];while(i<L.length&&L[i].charAt(0)==='>'){
    let t=L[i].startsWith('> ')?L[i].slice(2):L[i].slice(1); q.push(t.trim()===''?'<br>':inl(t)); i++}
   o.push('<blockquote>'+q.join(' ')+'</blockquote>');continue}
  if(/^---+\s*$/.test(ln)){o.push('<hr>');i++;continue}
  if(ln.startsWith('|')){let rows=[];while(i<L.length&&L[i].startsWith('|')){rows.push(L[i]);i++}
   let h=cells(rows[0]),b=rows.slice(2),t='<table><thead><tr>'+h.map(x=>'<th>'+inl(x)+'</th>').join('')+'</tr></thead><tbody>';
   b.forEach(r=>{t+='<tr>'+cells(r).map(c=>'<td>'+inl(c)+'</td>').join('')+'</tr>'});o.push(t+'</tbody></table>');continue}
  // Lists must ABSORB wrapped continuation lines. The docs are hard-wrapped at ~100 cols, so a
  // bullet's text routinely continues on an indented line that does NOT start with "- ". Treating
  // that line as a new block ended the list and emitted the remainder as its own <p> — which is
  // what put line breaks in the middle of sentences on the help page (11 such lines in UI/CLI.md).
  // A continuation = indented, non-blank, and not itself a new list item/heading/table/fence.
  const cont=s=>/^\s+\S/.test(s)&&!/^\s*([-*] |\d+\. |#|>|\||---)/.test(s)&&s.slice(0,3)!==BT3;
  if(/^\s*[-*] /.test(ln)){let it=[];while(i<L.length&&/^\s*[-*] /.test(L[i])){let t=L[i].replace(/^\s*[-*] /,'');i++;
    while(i<L.length&&cont(L[i])){t+=' '+L[i].trim();i++}it.push('<li>'+inl(t)+'</li>')}o.push('<ul>'+it.join('')+'</ul>');continue}
  if(/^\s*\d+\. /.test(ln)){let it=[];while(i<L.length&&/^\s*\d+\. /.test(L[i])){let t=L[i].replace(/^\s*\d+\. /,'');i++;
    while(i<L.length&&cont(L[i])){t+=' '+L[i].trim();i++}it.push('<li>'+inl(t)+'</li>')}o.push('<ol>'+it.join('')+'</ol>');continue}
  if(ln.trim()===''){i++;continue}
  let p=[];while(i<L.length&&L[i].trim()!==''&&!/^(#|>|\||---|\s*[-*] |\s*\d+\. )/.test(L[i])&&L[i].slice(0,3)!==BT3){p.push(inl(L[i]));i++}
  // A paragraph that consumed nothing means some line matched no branch and was not skipped.
  // Rather than spin, emit it and move on: an odd-looking line is a cosmetic defect, an infinite
  // loop is a hung page. This guard is what makes the renderer total over arbitrary input.
  if(p.length===0){o.push('<p>'+inl(L[i])+'</p>');i++;continue}
  o.push('<p>'+p.join(' ')+'</p>')}
 return o.join('\n')}
fetch('/api/help').then(r=>r.text()).then(t=>{document.getElementById('md').innerHTML=md2html(t)}).catch(e=>{document.getElementById('md').textContent='failed to load help: '+e});
</script></body></html>`
