package main

import "testing"

func TestStatusClickAccountsForScroll(t *testing.T) {
	a := NewApp()
	a.state = stStatus
	a.statusSnap.Toggles = make([]defenseToggle, 20)
	a.statusScroll = 5
	a.statusSel = 0
	a.statusPendingID = "off|old"
	a.handleClick(Key{Mouse: true, X: panelL + 5, Y: rowContent + 2}, 11)
	if a.statusSel != 7 {
		t.Fatalf("statusSel = %d, want 7", a.statusSel)
	}
	if a.statusPendingID != "" {
		t.Fatalf("statusPendingID = %q, want cleared", a.statusPendingID)
	}
}
