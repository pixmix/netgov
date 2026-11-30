//go:build linux

package main

import (
	"strings"
	"testing"
)

// unreachableBackupFor returns the unreachable-default route command planned for
// the given table, or nil. (2.46: the fail-closed backup in every uplink table.)
func unreachableBackupFor(build [][]string, table string) []string {
	for _, c := range build {
		if strings.Join(c, " ") == "ip route add unreachable default table "+table+" metric "+itoa(metricUnreachable) {
			return c
		}
	}
	return nil
}

// TestDeadUplinkTable_GetsUnreachableBackup reproduces the .153 leak (26-27 Nov):
// the tunnel died AFTER an apply, its table lost the device route, and pinned
// destinations fell through to main for ~24 h. A dead uplink's table must carry
// the unreachable backup so the kernel fail-closes instead of falling through.
func TestDeadUplinkTable_GetsUnreachableBackup(t *testing.T) {
	defer stubResolve(map[string][]string{"api.anthropic.com": {"160.79.104.10"}})()
	st := &State{
		Uplinks: []Uplink{{Name: "funnel", Dev: "nosuchdev0", Table: 104}},
		Pins:    []Pin{{Domain: "api.anthropic.com", Via: "funnel", Fam: "4"}},
	}
	_, build := planFamily(st, "4")
	backup := unreachableBackupFor(build, "104")
	if backup == nil {
		t.Fatalf("dead uplink table 104 has no unreachable backup; build=%v", build)
	}
}

// TestLiveUplinkTable_CarriesUnreachableBackup: a LIVE uplink's table also gets
// the unreachable backup — the coexistence is the kernel's metric arbitration
// (device route, lower metric, wins while alive; the backup engages on death).
// The device default itself is pre-existing 2.45 builder behaviour (gw/p2p shaped).
func TestLiveUplinkTable_CarriesUnreachableBackup(t *testing.T) {
	defer stubResolve(map[string][]string{"api.anthropic.com": {"160.79.104.10"}})()
	defer stubUplinkLive(map[string]bool{"funnel": true})()
	st := &State{
		Uplinks: []Uplink{{Name: "funnel", Dev: "lo", Table: 104}},
		Pins:    []Pin{{Domain: "api.anthropic.com", Via: "funnel", Fam: "4"}},
	}
	_, build := planFamily(st, "4")
	backup := unreachableBackupFor(build, "104")
	if backup == nil {
		t.Fatalf("live uplink table 104 has no unreachable backup; build=%v", build)
	}
}

// TestDestRules_PinsShadowAndMerge: rendering merges pins (authoritative for their
// domains — the fail-closed contract) with legacy rules; a same-domain legacy rule
// is shadowed by the pin, other legacy rules (incl. from-rules) survive.
func TestDestRules_PinsShadowAndMerge(t *testing.T) {
	st := &State{
		Rules: []Rule{
			{Domain: "api.anthropic.com", Via: "cable", Fam: "4"}, // shadowed by the pin
			{Domain: "example.legacy", Via: "cable", Fam: "4"},
			{From: "192.168.222.0/24", Via: "WiFi", Fam: "4"},
		},
		Pins: []Pin{{Domain: "api.anthropic.com", Via: "funnel", Fam: "both"}},
	}
	out := destRules(st)
	if len(out) != 3 {
		t.Fatalf("destRules produced %d entries, want 3 (pin + legacy domain + from-rule): %v", len(out), out)
	}
	anthropic := out[0] // pins first
	if anthropic.Via != "funnel" || anthropic.Fam != "both" {
		t.Fatalf("the pin must shadow the legacy rule for its domain; got %v", anthropic)
	}
	if out[1].Domain != "example.legacy" {
		t.Fatalf("legacy domain lost: %v", out[1])
	}
	if out[2].From == "" {
		t.Fatalf("from-rule lost: %v", out[2])
	}
}
