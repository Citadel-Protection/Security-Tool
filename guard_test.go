package main

import (
	"strings"
	"testing"
	"time"
)

func guardTestStatus(realtime bool, signatureAge float64) *defenderStatus {
	return &defenderStatus{
		Time:         time.Now(),
		Available:    true,
		Antivirus:    true,
		Tamper:       true,
		Signature:    "2026-11-25 08:00",
		SignatureAge: signatureAge,
		Toggles: buildDefenseToggles(map[string]bool{
			"realtime":  realtime,
			"behavior":  true,
			"ioav":      true,
			"nis":       true,
			"script":    true,
			"removable": true,
			"archive":   true,
			"cloud":     true,
		}, true, true),
	}
}

func TestEvaluateGuardProtected(t *testing.T) {
	verdict, checks, issues := evaluateGuard(guardTestStatus(true, 0.4))
	if verdict != guardProtected {
		t.Fatalf("verdict = %s, want PROTECTED", verdict)
	}
	if len(checks) != 8 {
		t.Fatalf("got %d checks, want 8", len(checks))
	}
	if len(issues) != 0 {
		t.Fatalf("got %d issues, want none", len(issues))
	}
	for _, c := range checks {
		if c.State != guardCheckOK {
			t.Errorf("check %q state = %d, want OK", c.ID, c.State)
		}
	}
}

func TestEvaluateGuardRealtimeOffIsRisk(t *testing.T) {
	verdict, checks, issues := evaluateGuard(guardTestStatus(false, 0.4))
	if verdict != guardRisk {
		t.Fatalf("verdict = %s, want AT RISK", verdict)
	}
	found := false
	for _, c := range checks {
		if c.ID == "realtime" {
			if c.State != guardCheckFail || c.Text != "OFF" {
				t.Errorf("realtime check = %d/%q, want fail/OFF", c.State, c.Text)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("realtime check missing")
	}
	if len(issues) != 1 || issues[0].Key != "realtime" {
		t.Fatalf("issues = %#v, want one realtime issue", issues)
	}
	if !strings.Contains(issues[0].Text, "Real-time protection") {
		t.Fatalf("issue text = %q", issues[0].Text)
	}
}

func TestEvaluateGuardStaleSignatures(t *testing.T) {
	verdict, checks, issues := evaluateGuard(guardTestStatus(true, 9.2))
	if verdict != guardRisk {
		t.Fatalf("verdict = %s, want AT RISK for 9-day-old signatures", verdict)
	}
	var sig GuardCheck
	for _, c := range checks {
		if c.ID == "signatures" {
			sig = c
		}
	}
	if sig.State != guardCheckFail || sig.Text != "9d OLD" {
		t.Fatalf("signature check = %d/%q, want fail/9d OLD", sig.State, sig.Text)
	}
	if len(issues) != 1 || !strings.Contains(issues[0].Text, "9 days old") {
		t.Fatalf("issues = %#v, want a stale-signature issue", issues)
	}
}

func TestEvaluateGuardUnavailable(t *testing.T) {
	verdict, checks, issues := evaluateGuard(&defenderStatus{Available: false, Err: "Defender service is not running"})
	if verdict != guardUnknown {
		t.Fatalf("verdict = %s, want UNKNOWN", verdict)
	}
	if len(checks) != 8 {
		t.Fatalf("got %d checks, want 8 placeholders", len(checks))
	}
	for _, c := range checks {
		if c.State != guardCheckUnknown {
			t.Errorf("check %q state = %d, want unknown", c.ID, c.State)
		}
	}
	if len(issues) != 1 || issues[0].Key != "status" {
		t.Fatalf("issues = %#v, want one status issue", issues)
	}
}

func TestEvaluateGuardIgnoresUnsupportedPreferences(t *testing.T) {
	s := guardTestStatus(true, 0.4)
	// Without Get-MpPreference data, script/cloud are unsupported rather than off.
	s.Toggles = buildDefenseToggles(map[string]bool{
		"realtime": true,
		"behavior": true,
		"ioav":     true,
		"nis":      true,
	}, true, false)
	verdict, checks, issues := evaluateGuard(s)
	if verdict != guardProtected {
		t.Fatalf("verdict = %s, want PROTECTED; unsupported rows must not look disabled", verdict)
	}
	if len(issues) != 0 {
		t.Fatalf("unsupported preferences produced issues: %#v", issues)
	}
	for _, c := range checks {
		if c.ID == "script" && c.State != guardCheckUnknown {
			t.Fatalf("script check = %d, want unknown", c.State)
		}
	}
}

func TestGuardEventsOnlyOnTransitions(t *testing.T) {
	g := NewGuard()
	g.supported = true
	g.running = true
	start := time.Now()

	g.applyResult(guardTestStatus(true, 0.4), start)
	if g.stats.Checks != 1 || g.total != 1 {
		t.Fatalf("first check: checks=%d events=%d, want 1/1 baseline", g.stats.Checks, g.total)
	}

	g.applyResult(guardTestStatus(false, 0.4), start)
	if g.total != 2 {
		t.Fatalf("degradation did not raise exactly one event: total=%d", g.total)
	}
	snap := g.Snapshot()
	if snap.Verdict != guardRisk {
		t.Fatalf("verdict = %s, want AT RISK", snap.Verdict)
	}
	if !strings.Contains(snap.Events[0].Text, "Real-time protection is off") {
		t.Fatalf("latest event = %q", snap.Events[0].Text)
	}

	g.applyResult(guardTestStatus(false, 0.4), start)
	if g.total != 2 {
		t.Fatalf("unchanged problem raised another event: total=%d", g.total)
	}

	g.applyResult(guardTestStatus(true, 0.4), start)
	if g.total != 3 {
		t.Fatalf("recovery did not raise an event: total=%d", g.total)
	}
	if !strings.Contains(g.Snapshot().Events[0].Text, "Resolved") {
		t.Fatalf("recovery event = %q", g.Snapshot().Events[0].Text)
	}
}

func TestGuardPauseStopsChecks(t *testing.T) {
	g := NewGuard()
	g.SetPaused(true)
	snap := g.Snapshot()
	if !snap.Paused {
		t.Fatal("guard was not paused")
	}
	if snap.EventTotal != 1 || !strings.Contains(snap.Events[0].Text, "paused") {
		t.Fatalf("pause event = %#v", snap.Events)
	}
	g.SetPaused(false)
	if g.Snapshot().Paused {
		t.Fatal("guard did not resume")
	}
}

func TestBuildGuardRendersChecksAndVerdict(t *testing.T) {
	a := &App{isAdmin: true}
	verdict, checks, issues := evaluateGuard(guardTestStatus(true, 0.4))
	a.guardSnap = GuardSnapshot{
		Running:   true,
		Supported: true,
		Started:   time.Now().Add(-time.Minute),
		Verdict:   verdict,
		Checks:    checks,
		Issues:    issues,
		Events:    []GuardEvent{{Time: time.Now(), Sev: sevLow, Text: "Background guard active: PROTECTED"}},
		Stats: GuardStats{
			Checks:       12,
			LastCheck:    time.Now().Add(-4 * time.Second),
			LastDuration: 250 * time.Millisecond,
			NextCheck:    time.Now().Add(26 * time.Second),
		},
	}
	a.buildGuard(20)

	var b strings.Builder
	for r := rowContent; r <= rowExtra2; r++ {
		for c := panelL + 1; c < panelR; c++ {
			ch := a.grid[r][c]
			if ch == 0 {
				ch = ' '
			}
			b.WriteRune(ch)
		}
		b.WriteByte('\n')
	}
	out := b.String()
	for _, want := range []string{
		"Real-time protection", "Signatures", "ON", "CURRENT",
		"Protection: PROTECTED", "Background guard active", "R re-check",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("guard screen is missing %q:\n%s", want, out)
		}
	}
}

func TestSyncGuardRaisesToastOnlyOffScreen(t *testing.T) {
	g := NewGuard()
	g.mu.Lock()
	g.addEventLocked(sevMedium, "Cloud protection is off")
	g.mu.Unlock()

	a := &App{guard: g, lastGuardSync: -1}
	a.syncGuard(0)
	if !strings.Contains(a.toastText, "GUARD") || !strings.Contains(a.toastText, "Cloud protection is off") {
		t.Fatalf("toast = %q, want a guard alert", a.toastText)
	}
	if a.toastSev != sevMedium {
		t.Fatalf("toast severity = %v, want medium", a.toastSev)
	}

	b := &App{guard: g, lastGuardSync: -1, state: stGuard}
	b.syncGuard(0)
	if b.toastText != "" {
		t.Fatalf("guard screen raised a duplicate toast: %q", b.toastText)
	}
}

func TestGuardStatusTextTracksVerdict(t *testing.T) {
	a := &App{}
	if got := a.guardStatusText(); !strings.Contains(got, "starting") {
		t.Fatalf("before start = %q", got)
	}
	a.guardSnap = GuardSnapshot{
		Supported: true,
		Started:   time.Now(),
		Running:   true,
		Verdict:   guardRisk,
		Stats:     GuardStats{Checks: 3},
	}
	if got := a.guardStatusText(); !strings.Contains(got, "AT RISK") {
		t.Fatalf("risk summary = %q", got)
	}
	a.guardSnap.Paused = true
	if got := a.guardStatusText(); !strings.Contains(got, "PAUSED") {
		t.Fatalf("paused summary = %q", got)
	}
}
