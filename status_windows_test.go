//go:build windows

package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestStatusScreenLoadsLiveDefenderData drives the menu action the same way a
// key press does, then waits for the background read to land in the panel.
func TestStatusScreenLoadsLiveDefenderData(t *testing.T) {
	a := NewApp()
	a.isAdmin = true
	a.activate("status", 12)
	if a.state != stStatus {
		t.Fatalf("state = %v, want stStatus", a.state)
	}
	if !a.statusLoading {
		t.Fatal("opening the status screen did not start a read")
	}

	deadline := time.Now().Add(40 * time.Second)
	for a.statusLoading && time.Now().Before(deadline) {
		a.drainStatusChannel()
		if a.statusLoading {
			time.Sleep(25 * time.Millisecond)
		}
	}
	if a.statusLoading {
		t.Fatal("live Defender read timed out")
	}
	if a.statusErr != "" {
		t.Skipf("Defender unavailable on this machine: %s", a.statusErr)
	}
	if !a.statusSnap.Available {
		t.Skip("Defender status is unavailable on this machine")
	}
	if len(a.statusSnap.Toggles) != len(defenseSettings) {
		t.Fatalf("got %d toggles, want %d", len(a.statusSnap.Toggles), len(defenseSettings))
	}

	a.buildStatus(20)
	var b strings.Builder
	for r := rowContent; r <= rowInfo; r++ {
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
	if !strings.Contains(out, "Real-time protection") {
		t.Fatalf("live status screen has no rows:\n%s", out)
	}
	if !strings.Contains(out, "ON") && !strings.Contains(out, "OFF") {
		t.Fatalf("live status screen has no states:\n%s", out)
	}
	if !strings.Contains(out, "AV engine:") {
		t.Fatalf("live status screen has no engine line:\n%s", out)
	}
}

// TestSetDefenseToggleRefusesNonAdmin exercises the real encoded PowerShell
// bridge without changing Defender, because the script refuses non-admins.
func TestSetDefenseToggleRefusesNonAdmin(t *testing.T) {
	if checkAdmin() {
		t.Skip("elevated session; refusing to change Defender protection during a test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	note, err := setDefenseToggle(ctx, "realtime", false)
	if err == nil {
		t.Fatal("non-admin toggle was accepted")
	}
	if !strings.Contains(note, "[XX]") || !strings.Contains(strings.ToLower(note), "administrator") {
		t.Fatalf("note = %q, want an administrator refusal", note)
	}
}
