package main

import (
	"strings"
	"testing"
)

func TestBuildDefenseTogglesOrderAndSupport(t *testing.T) {
	states := map[string]bool{
		"realtime":  true,
		"behavior":  true,
		"ioav":      true,
		"nis":       true,
		"script":    true,
		"removable": false,
		"archive":   true,
		"cloud":     true,
	}
	got := buildDefenseToggles(states, true, true)
	if len(got) != len(defenseSettings) {
		t.Fatalf("got %d toggles, want %d", len(got), len(defenseSettings))
	}
	for i, d := range got {
		if d.ID != defenseSettings[i].ID {
			t.Errorf("toggle %d = %q, want %q", i, d.ID, defenseSettings[i].ID)
		}
		if d.Label == "" || d.Detail == "" {
			t.Errorf("toggle %q has empty text", d.ID)
		}
		if !d.Supported {
			t.Errorf("toggle %q should be supported", d.ID)
		}
	}
	if got[0].On != true || got[5].On != false {
		t.Errorf("state mapping is wrong: realtime=%v removable=%v", got[0].On, got[5].On)
	}

	// Without Get-MpPreference data, only computer-status rows stay usable.
	got = buildDefenseToggles(states, true, false)
	for _, d := range got {
		switch d.ID {
		case "realtime", "behavior", "ioav", "nis":
			if !d.Supported {
				t.Errorf("%q should still be supported", d.ID)
			}
		default:
			if d.Supported {
				t.Errorf("%q needs preference data and must be unsupported", d.ID)
			}
		}
	}
}

func TestStatusSelectionWrapsAndScrolls(t *testing.T) {
	a := &App{}
	a.statusSnap.Toggles = buildDefenseToggles(map[string]bool{}, true, true)
	a.statusSel = 0
	a.moveStatusSel(-1)
	if a.statusSel != len(a.statusSnap.Toggles)-1 {
		t.Fatalf("up from first = %d, want %d", a.statusSel, len(a.statusSnap.Toggles)-1)
	}
	if a.statusScroll != 0 {
		t.Fatalf("scroll = %d, want 0 while list fits", a.statusScroll)
	}
	a.moveStatusSel(1)
	if a.statusSel != 0 {
		t.Fatalf("down from last = %d, want 0", a.statusSel)
	}
}

func TestDisablingNeedsSecondPress(t *testing.T) {
	a := &App{isAdmin: true}
	a.statusCh = make(chan statusMsg, 1)
	a.statusSnap.Toggles = buildDefenseToggles(map[string]bool{"realtime": true}, true, true)
	a.statusSel = 0

	a.toggleSelectedDefense(10.0)
	if a.statusBusy {
		t.Fatal("first press started a change; expected confirmation")
	}
	if !strings.Contains(a.statusNotice, "Press Space again") {
		t.Fatalf("notice = %q, want a confirmation prompt", a.statusNotice)
	}
	if a.statusPendingID == "" {
		t.Fatal("pending confirmation was not recorded")
	}
}

func TestToggleBlockedWithoutAdmin(t *testing.T) {
	a := &App{isAdmin: false}
	a.statusSnap.Toggles = buildDefenseToggles(map[string]bool{"realtime": true}, true, true)
	a.statusSel = 0

	a.toggleSelectedDefense(10.0)
	if a.statusBusy {
		t.Fatal("non-admin change was started")
	}
	if !strings.Contains(a.statusNotice, "Administrator") {
		t.Fatalf("notice = %q, want an admin message", a.statusNotice)
	}
}

func TestStatusReadErrorSurvivesDrain(t *testing.T) {
	a := &App{statusCh: make(chan statusMsg, 1)}
	a.statusCh <- statusMsg{snap: &defenderStatus{Err: "Defender service is not running"}}
	a.drainStatusChannel()
	if !strings.Contains(a.statusErr, "not running") {
		t.Fatalf("statusErr = %q, want the script error", a.statusErr)
	}
	if !strings.Contains(a.statusNoticeText(10.0), "not running") {
		t.Fatalf("notice = %q, want the script error", a.statusNoticeText(10.0))
	}
}

func TestBuildStatusRendersRows(t *testing.T) {
	a := &App{isAdmin: true}
	a.statusSnap = defenderStatus{
		Available: true,
		Antivirus: true,
		Tamper:    true,
		Signature: "2026-11-25 08:00",
		Toggles: buildDefenseToggles(map[string]bool{
			"realtime": true,
			"behavior": true,
			"ioav":     true,
			"nis":      true,
			"script":   true,
			"archive":  true,
			"cloud":    true,
		}, true, true),
	}
	a.statusSel = 5
	a.buildStatus(20)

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
	for _, want := range []string{"Real-time protection", "Removable drive scan", "OFF", "AV engine: On", "Tamper: On"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered screen is missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, ">") {
		t.Errorf("selection marker is missing:\n%s", out)
	}
}
