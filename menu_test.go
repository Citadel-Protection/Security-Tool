package main

import (
	"strings"
	"testing"
	"time"
)

func menuIDs(page menuPage) map[string]bool {
	ids := make(map[string]bool, len(page.items))
	for _, item := range page.items {
		ids[item.id] = true
	}
	return ids
}

func TestMainMenuIsCategorized(t *testing.T) {
	a := NewApp()
	page := a.currentMenu()
	if page.sub != "Security Console" {
		t.Fatalf("root subtitle = %q", page.sub)
	}
	ids := menuIDs(page)
	for _, want := range []string{"go:scans", "go:protection", "go:threats", "go:network", "go:audit", "go:av", "go:settings", "exit"} {
		if !ids[want] {
			t.Errorf("root menu is missing %q", want)
		}
	}
	for _, unwanted := range []string{"quick", "full", "custom", "update", "update_scan", "status", "realtime"} {
		if ids[unwanted] {
			t.Errorf("action %q should live in a category, not the root menu", unwanted)
		}
	}
	if len(page.items) != 8 {
		t.Fatalf("root has %d items, want 8", len(page.items))
	}
}

func TestScanCategoryHoldsScanActions(t *testing.T) {
	a := NewApp()
	page := a.menuPages["scans"]
	ids := menuIDs(page)
	for _, want := range []string{"quick", "full", "custom", "update_scan"} {
		if !ids[want] {
			t.Errorf("scans category is missing live action %q", want)
		}
	}
	if ids["back"] {
		t.Error("categories use Esc for back; a Back item should not consume a row")
	}
	if a.categoryCount("scans") != 50 {
		t.Fatalf("scans category count = %d, want 50", a.categoryCount("scans"))
	}
	if a.categoryCount("protection") != 41 {
		t.Fatalf("protection count = %d, want 41", a.categoryCount("protection"))
	}
	if a.categoryCount("threats") != 37 {
		t.Fatalf("threats count = %d, want 37", a.categoryCount("threats"))
	}
	if a.categoryCount("network") != 34 {
		t.Fatalf("network count = %d, want 34", a.categoryCount("network"))
	}
	if a.categoryCount("audit") != 54 {
		t.Fatalf("audit count = %d, want 54", a.categoryCount("audit"))
	}
	if a.categoryCount("av") != 36 {
		t.Fatalf("av count = %d, want 36", a.categoryCount("av"))
	}
	if a.categoryCount("settings") != 4 {
		t.Fatalf("settings count = %d, want 4", a.categoryCount("settings"))
	}
	for _, want := range []string{"av:quick", "av:full", "av:custom", "av:signatures", "av:quarantine", "av:detections", "av:config"} {
		if !menuIDs(a.menuPages["av"])[want] {
			t.Errorf("av category is missing live action %q", want)
		}
	}
	for _, other := range []string{"protection", "threats", "network", "audit"} {
		for _, item := range a.menuPages[other].items {
			if item.id == "quick" || item.id == "full" || item.id == "custom" || item.id == "update_scan" {
				t.Errorf("scan action %q leaked into %q", item.id, other)
			}
		}
	}
}

func TestCatalogContainsRequestedEntries(t *testing.T) {
	a := NewApp()
	labels := map[string]bool{}
	for _, page := range a.menuPages {
		for _, item := range page.items {
			labels[item.label] = true
			if item.id == "" {
				t.Errorf("catalog entry %q has no id", item.label)
			}
		}
	}
	for _, want := range []string{
		"GPU-accelerated scanning",
		"Cloud workload scan",
		"Anti-screenshot",
		"Ransomware recovery / shadow copy protection",
		"Machine-learning detections",
		"Micro-segmentation rules",
		"Real-time connection kill",
		"One-click harden system",
		"Advanced tools launcher",
	} {
		if !labels[want] {
			t.Errorf("catalog is missing %q", want)
		}
	}
}

func TestPlannedEntryExplainsAvailability(t *testing.T) {
	a := NewApp()
	a.activate("go:scans", 11)
	a.sel = 3
	item := a.currentMenu().items[a.sel]
	if !isPlanned(item) {
		t.Fatalf("expected a planned item at scans index 3, got %q", item.label)
	}
	a.activate(item.id, 11)
	if a.state != stOut {
		t.Fatalf("state = %v, want stOut", a.state)
	}
	var text strings.Builder
	for _, line := range a.out {
		text.WriteString(line.Text)
	}
	if !strings.Contains(text.String(), "Not implemented in this build") {
		t.Fatalf("capability screen does not explain the gap:\n%s", text.String())
	}
	if len(a.out) > rowCount {
		t.Fatalf("capability screen needs %d rows; only %d fit", len(a.out), rowCount)
	}
	for _, line := range a.out {
		if len([]rune(line.Text)) > innerW-1 {
			t.Fatalf("capability line wraps off screen: %q", line.Text)
		}
	}
	a.handleOutputKey(Key{Ch: 'x'}, 11)
	if a.state != stMenu || a.menuPath != "scans" {
		t.Fatalf("returned to state=%v path=%q", a.state, a.menuPath)
	}
}

func TestMenuPaginationKeepsSelectionVisible(t *testing.T) {
	a := NewApp()
	a.activate("go:scans", 11)
	for i := 0; i < 15; i++ {
		a.handleMenuKey(Key{VK: 0x28}, 11)
	}
	if a.sel != 15 {
		t.Fatalf("selection = %d, want 15", a.sel)
	}
	if a.menuScroll != 7 {
		t.Fatalf("scroll = %d, want 7 for a 9-row window", a.menuScroll)
	}
	a.buildMenu(11)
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
	for _, want := range []string{"Registry scan", "Port scan", "8-16 of 50", "PLANNED"} {
		if !strings.Contains(out, want) {
			t.Errorf("paged view is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Full system scan") {
		t.Errorf("scrolled-off item is still drawn:\n%s", out)
	}
	if strings.Contains(out, "Boot-time scan") {
		t.Errorf("scrolled-off item is still drawn:\n%s", out)
	}
}

func TestZeroExitsFromRootAndCategory(t *testing.T) {
	a := NewApp()
	a.handleMenuKey(Key{Ch: '0'}, 11)
	if a.state != stExit {
		t.Fatalf("root 0: state = %v, want stExit", a.state)
	}
	b := NewApp()
	b.menuPath = "network"
	b.handleMenuKey(Key{Ch: '0'}, 11)
	if b.state != stExit {
		t.Fatalf("category 0: state = %v, want stExit", b.state)
	}
}

func TestMenuNavigationOpensAndReturns(t *testing.T) {
	a := NewApp()
	a.sel = 0

	a.activate("go:scans", 11)
	if a.menuPath != "scans" || a.sel != 0 {
		t.Fatalf("after opening scans: path=%q sel=%d", a.menuPath, a.sel)
	}
	if page := a.currentMenu(); page.sub != "Scans" {
		t.Fatalf("current page = %q", page.sub)
	}

	a.handleMenuKey(Key{VK: 0x1B}, 11)
	if a.menuPath != "" || a.sel != 0 {
		t.Fatalf("after Esc: path=%q sel=%d, want root/0", a.menuPath, a.sel)
	}

	// Number shortcuts enter a category, and Esc restores the parent row.
	a.handleMenuKey(Key{Ch: '3'}, 11)
	if a.menuPath != "threats" || a.sel != 0 {
		t.Fatalf("after 3: path=%q sel=%d, want threats/0", a.menuPath, a.sel)
	}
	a.handleMenuKey(Key{VK: 0x1B}, 11)
	if a.menuPath != "" || a.sel != 2 {
		t.Fatalf("after Esc from threats: path=%q sel=%d, want root/2", a.menuPath, a.sel)
	}
}

func TestScreenReturnsToItsCategory(t *testing.T) {
	a := NewApp()
	a.sel = 0
	a.activate("go:scans", 11)
	a.sel = 2
	a.activate("custom", 11)
	if a.state != stInput {
		t.Fatalf("state = %v, want stInput", a.state)
	}
	a.handleInputKey(Key{VK: 0x1B}, 11)
	if a.state != stMenu || a.menuPath != "scans" || a.sel != 2 {
		t.Fatalf("returned to state=%v path=%q sel=%d", a.state, a.menuPath, a.sel)
	}
}

func TestMainMenuRendersCategories(t *testing.T) {
	a := NewApp()
	a.isAdmin = true
	a.buildMenu(11)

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
	for _, want := range []string{"Scans", "Protection", "Threats", "Network", "Audit and Tools", "Citadel Antivirus", "Settings", "Exit", "Selected: Scans", "OPEN", "50"} {
		if !strings.Contains(out, want) {
			t.Errorf("main menu is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Full system scan") {
		t.Errorf("scan actions should not appear on the root menu:\n%s", out)
	}
}

func TestPersistentStatusBarShowsRequiredFields(t *testing.T) {
	a := &App{isAdmin: true, state: stMenu}
	a.mon = &Monitor{}
	a.monSnap = MonSnapshot{Running: true, Supported: true, AlertTotal: 2, Level: sevLow}
	a.guardSnap = GuardSnapshot{
		Started:   time.Now(),
		Supported: true,
		Running:   true,
		Verdict:   guardAttention,
		Issues:    []GuardIssue{{Key: "cloud"}},
		Stats:     GuardStats{Checks: 3},
	}
	a.drawStatusBar(11)

	collect := func(row int) string {
		var b strings.Builder
		for c := 0; c < screenW; c++ {
			ch := a.grid[row][c]
			if ch == 0 {
				ch = ' '
			}
			b.WriteRune(ch)
		}
		return b.String()
	}
	row1 := collect(statusRow1)
	row2 := collect(statusRow2)
	joined := row1 + "\n" + row2
	for _, want := range []string{
		"ENGINE", "Windows Defender", "ADMIN", "Yes",
		"GUARD", "ATTENTION", "ISSUES", "1",
		"MONITOR", "ACTIVE", "ALERTS", "2", "THREAT", "LOW",
		"Guard continues after console closes",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("status bar is missing %q:\n%s", want, joined)
		}
	}

	// The compositor must render bar cells even though they are outside the panel.
	ch, _ := a.cell(10, statusRow1, 11)
	if ch != a.grid[statusRow1][10] {
		t.Fatalf("status bar cell was not composited: got %q want %q", ch, a.grid[statusRow1][10])
	}
}

func TestPausedGuardChangesPersistenceNote(t *testing.T) {
	a := &App{}
	a.guardSnap = GuardSnapshot{Started: time.Now(), Supported: true, Paused: true}
	if note := a.guardPersistenceNote(); !strings.Contains(note, "paused") {
		t.Fatalf("paused note = %q", note)
	}
	a.guardSnap.Paused = false
	if note := a.guardPersistenceNote(); !strings.Contains(note, "console closes") {
		t.Fatalf("running note = %q", note)
	}
}
