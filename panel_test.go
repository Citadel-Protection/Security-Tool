package main

import (
	"strings"
	"testing"
)

func TestPanelContentStaysInsideBorder(t *testing.T) {
	a := &App{}
	a.putStr(7, innerX, strings.Repeat("x", innerW+20), 5)
	if a.grid[7][panelR] != 0 {
		t.Fatalf("content overwrote the right border: %q", a.grid[7][panelR])
	}
	if a.grid[7][innerX] != 'x' {
		t.Fatalf("content did not start at innerX: %q", a.grid[7][innerX])
	}
	a.center(rowHint, strings.Repeat("y", 70), 8)
	if a.grid[rowHint][panelR] != 0 {
		t.Fatalf("centered content overwrote the right border: %q", a.grid[rowHint][panelR])
	}
}

func TestPanelWideRunesAreSanitized(t *testing.T) {
	a := &App{}
	a.putStr(8, innerX, "Wi-Fi-网络", 5)
	if a.grid[8][innerX] != 'W' {
		t.Fatalf("start of text = %q", a.grid[8][innerX])
	}
	if a.grid[8][innerX+6] != '?' || a.grid[8][innerX+7] != '?' {
		t.Fatalf("wide runes were not replaced: %q %q", a.grid[8][innerX+6], a.grid[8][innerX+7])
	}
	if a.grid[8][innerX+8] != 0 {
		t.Fatalf("wide runes shifted the row: %q", a.grid[8][innerX+8])
	}
}
