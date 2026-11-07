package main

// probe_test.go — 2.45: the internet verdict must survive a venue that filters ICMP.
// The failure (NP 2026-11-07, measured) was that `net` was a one-dimension probe: TCP/443 flowed,
// pinned APIs answered, and automation still flapped the funnel because ping never returned.
// A venue cannot be reproduced in CI, so the stubs are the whole point: this test passes with two
// dimensions and FAILS the moment someone removes the TCP fallback — the mutation check.

import "testing"

func stubProbes(t *testing.T, icmp, tcp bool) func() {
	t.Helper()
	oldP, oldT, oldPP := pingVia, tcpVia, pingPlain
	pingVia = func(bind, fam string) bool { return icmp }
	tcpVia = func(bind, fam string) bool { return tcp }
	pingPlain = func(fam string) bool { return icmp }
	return func() { pingVia, tcpVia, pingPlain = oldP, oldT, oldPP }
}

func TestNetOKIcmpFilteredVenue(t *testing.T) {
	defer stubProbes(t, false, true)() // ICMP filtered, TCP fine — the NP case
	if got := netOK(true, "10.0.0.10", "4"); got != "OK" {
		t.Errorf("venue filters ICMP but TCP works: netOK = %q, want OK (TCP fallback removed?)", got)
	}
	defer stubProbes(t, false, false)()
	if got := netOK(true, "10.0.0.10", "4"); got != "--" {
		t.Errorf("both dimensions dead: netOK = %q, want --", got)
	}
	defer stubProbes(t, true, false)()
	if got := netOK(true, "10.0.0.10", "4"); got != "OK" {
		t.Errorf("ICMP fine TCP filtered (normal boxes): netOK = %q, want OK", got)
	}
}

func TestPatternValidationSurvivesICMPFilter(t *testing.T) {
	st := &State{Uplinks: []Uplink{{Name: "cable", Dev: "eth0", Table: 100}}}
	p := &Pattern{Name: "wired-first", V4: "cable", V6: blockVia}
	defer stubProbes(t, false, true)()
	defer stubUplinkLive(map[string]bool{"cable": true})()
	if !patternInternetOK(st, p) {
		t.Error("wired-first must validate when TCP/443 answers despite ICMP filtering — this is the funnel-flap defect")
	}
	defer stubProbes(t, false, false)()
	if patternInternetOK(st, p) {
		t.Error("no dimension up: patternInternetOK = true, want false")
	}
}

func TestInternetPlainTwoDimensions(t *testing.T) {
	defer stubProbes(t, false, true)()
	if !internetPlain("4") {
		t.Error("internetPlain must accept the TCP dimension too")
	}
}
