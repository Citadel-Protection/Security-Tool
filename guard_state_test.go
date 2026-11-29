package main

import (
	"testing"
	"time"
)

func TestGuardStateRoundTrip(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	snap := GuardSnapshot{
		Running:    true,
		Supported:  true,
		Started:    time.Now().Add(-time.Hour),
		Verdict:    guardAttention,
		Issues:     []GuardIssue{{Key: "cloud", Text: "Cloud protection is off", Sev: sevLow}},
		Stats:      GuardStats{Checks: 12, LastCheck: time.Now(), NextCheck: time.Now().Add(30 * time.Second)},
		EventTotal: 2,
		Events:     []GuardEvent{{Time: time.Now(), Sev: sevLow, Text: "Background guard active: ATTENTION"}},
		Checks:     []GuardCheck{{ID: "cloud", Label: "Cloud protection", State: guardCheckFail, Text: "OFF"}},
	}
	if err := saveGuardState(snap); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, saved, ok := loadGuardState(time.Minute)
	if !ok {
		t.Fatal("fresh state was not loaded")
	}
	if time.Since(saved) > time.Minute {
		t.Fatalf("saved time = %v", saved)
	}
	if !got.Running || got.Verdict != guardAttention || len(got.Issues) != 1 {
		t.Fatalf("round trip lost data: %#v", got)
	}
	if len(got.Checks) != 1 || got.Checks[0].Text != "OFF" {
		t.Fatalf("checks did not round trip: %#v", got.Checks)
	}
	if got.Stats.Checks != 12 || got.EventTotal != 2 {
		t.Fatalf("counters did not round trip: %#v", got)
	}

	if _, _, ok := loadGuardState(-time.Second); ok {
		t.Fatal("expired state should be ignored")
	}
}

func TestGuardStopHandshakeFile(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	clearGuardStop()
	if guardStopRequested() {
		t.Fatal("stop was requested before it was written")
	}
	if err := requestGuardStop(); err != nil {
		t.Fatalf("request stop: %v", err)
	}
	if !guardStopRequested() {
		t.Fatal("stop request file was not seen")
	}
	clearGuardStop()
	if guardStopRequested() {
		t.Fatal("stop request file was not cleared")
	}
}

func TestLoadCachedGuardIgnoresMissingState(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	a := &App{}
	a.loadCachedGuard()
	if !a.guardSnap.Started.IsZero() {
		t.Fatal("missing state produced a snapshot")
	}
}

func TestStartGuardRestoresPausedState(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	a := &App{guardSnap: GuardSnapshot{Paused: true, Started: time.Now().Add(-time.Minute)}}
	a.startGuard()
	defer a.guard.Stop()
	if !a.guard.pausedNow() {
		t.Fatal("a paused background guard restarted unpaused")
	}
}
