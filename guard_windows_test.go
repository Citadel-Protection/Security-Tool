//go:build windows

package main

import (
	"testing"
	"time"
)

// TestGuardLoadsLiveProtection exercises the real background sampler once and
// verifies the screen receives a full check set. It never changes protection.
func TestGuardLoadsLiveProtection(t *testing.T) {
	g := NewGuard()
	if !g.supported {
		t.Skip("protection guard is not supported on this platform")
	}
	g.Start()
	defer g.Stop()

	deadline := time.Now().Add(45 * time.Second)
	for g.Snapshot().Stats.Checks == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	snap := g.Snapshot()
	if snap.Stats.Checks == 0 {
		t.Fatal("background guard did not complete a check")
	}
	if snap.Err != "" && snap.Verdict == guardUnknown {
		t.Skipf("Defender is unavailable on this machine: %s", snap.Err)
	}
	if !snap.Running {
		t.Fatal("guard is not running after Start")
	}
	if len(snap.Checks) != 8 {
		t.Fatalf("got %d checks, want 8", len(snap.Checks))
	}
	if snap.Verdict == guardUnknown {
		t.Fatalf("verdict is UNKNOWN with no error: %#v", snap)
	}
	if snap.EventTotal == 0 {
		t.Fatal("first check did not record a baseline event")
	}
	if snap.Stats.LastCheck.IsZero() || snap.Stats.NextCheck.IsZero() {
		t.Fatalf("check timing was not recorded: %#v", snap.Stats)
	}
}
