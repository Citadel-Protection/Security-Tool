package main

import (
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	panelL = 14
	panelW = 52
	panelT = 3
	panelH = 21

	panelR = panelL + panelW - 1
	panelB = panelT + panelH - 1

	innerW = panelW - 4
	innerX = panelL + 2

	rowTitle   = 4
	rowSub     = 5
	rowSep1    = 6
	rowContent = 7
	rowCount   = 10
	rowSep2    = 17
	rowInfo    = 18
	rowStatus  = 19
	rowHint    = 20
	rowExtra   = 21
	rowExtra2  = 22

	menuPageRows = 9
	statusRow1   = 24
	statusRow2   = 25
)

func (a *App) putStr(row, col int, s string, kind byte) {
	for i, ch := range []rune(s) {
		cc := col + i
		if cc < 0 || cc >= screenW || row < 0 || row >= screenH {
			continue
		}
		if cc < innerX || cc > innerX+innerW-1 {
			continue
		}
		if ch == ' ' {
			continue
		}
		if isWideRune(ch) || ch < 32 {
			ch = '?'
		}
		a.grid[row][cc] = ch
		a.kind[row][cc] = kind
	}
}

// isWideRune covers the double-width ranges that would otherwise shift a
// panel row and overwrite its right border.
func isWideRune(r rune) bool {
	switch {
	case r >= 0x1100 && r <= 0x115F,
		r >= 0x2E80 && r <= 0xA4CF,
		r >= 0xAC00 && r <= 0xD7A3,
		r >= 0xF900 && r <= 0xFAFF,
		r >= 0xFE10 && r <= 0xFE19,
		r >= 0xFE30 && r <= 0xFE6F,
		r >= 0xFF00 && r <= 0xFF60,
		r >= 0xFFE0 && r <= 0xFFE6,
		r >= 0x1F300 && r <= 0x1FAFF,
		r >= 0x20000 && r <= 0x3FFFD:
		return true
	}
	return false
}

func (a *App) center(row int, s string, kind byte) {
	s = truncRunes(s, innerW)
	n := len([]rune(s))
	a.putStr(row, panelL+(panelW-n)/2, s, kind)
}

func (a *App) separator(row int) {
	for c := panelL + 1; c <= panelR-1; c++ {
		a.grid[row][c] = '-'
		a.kind[row][c] = 1
	}
	a.grid[row][panelL] = '+'
	a.grid[row][panelR] = '+'
	a.kind[row][panelL] = 1
	a.kind[row][panelR] = 1
}

func (a *App) drawBorder() {
	for c := panelL; c <= panelR; c++ {
		a.grid[panelT][c] = '-'
		a.grid[panelB][c] = '-'
		a.kind[panelT][c] = 1
		a.kind[panelB][c] = 1
	}
	for r := panelT; r <= panelB; r++ {
		a.grid[r][panelL] = '|'
		a.grid[r][panelR] = '|'
		a.kind[r][panelL] = 1
		a.kind[r][panelR] = 1
	}
	a.grid[panelT][panelL] = '+'
	a.grid[panelT][panelR] = '+'
	a.grid[panelB][panelL] = '+'
	a.grid[panelB][panelR] = '+'
}

func truncRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	return string(r[:max])
}

func truncLeft(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	return string(r[len(r)-max:])
}

func wrapRunes(s string, width int) []string {
	r := []rune(s)
	if len(r) == 0 {
		return []string{""}
	}
	var out []string
	for len(r) > width {
		out = append(out, string(r[:width]))
		r = r[width:]
	}
	out = append(out, string(r))
	return out
}

func severityColor(sev Severity) byte {
	switch sev {
	case sevCritical:
		return 10
	case sevHigh:
		return 11
	case sevMedium:
		return 12
	case sevLow:
		return 13
	}
	return 8
}

func levelBar(level Severity) string {
	n := 2
	switch level {
	case sevMedium:
		n = 4
	case sevHigh:
		n = 7
	case sevCritical:
		n = 10
	}
	if n > 10 {
		n = 10
	}
	return strings.Repeat("#", n) + strings.Repeat("-", 10-n)
}

func (a *App) buildPanel(t float64) {
	a.grid = [screenH][screenW]rune{}
	a.kind = [screenH][screenW]byte{}
	if a.state == stExit {
		return
	}

	a.drawBorder()
	a.center(rowTitle, "C I T A D E L   P R O T E C T I O N", 2)
	a.separator(rowSep1)
	a.separator(rowSep2)

	switch a.state {
	case stMenu:
		a.buildMenu(t)
	case stInput:
		a.buildInput(t)
	case stOut:
		a.buildOutput(t)
	case stMon:
		a.buildMonitor(t)
	case stNet:
		a.buildNetwork(t)
	case stNetDetail:
		a.buildNetDetail(t)
	case stWifi:
		a.buildWifi(t)
	case stWifiDetail:
		a.buildWifiDetail(t)
	case stStatus:
		a.buildStatus(t)
	case stGuard:
		a.buildGuard(t)
	case stAV:
		a.buildAV(t)
	default:
		a.buildMenu(t)
	}
	// Borders win over any content that ran long.
	a.drawBorder()
	a.separator(rowSep1)
	a.separator(rowSep2)
	a.drawStatusBar(t)

	for r := panelT; r <= panelB; r++ {
		for c := panelL; c <= panelR; c++ {
			if !a.panelInit {
				a.stT[r][c] = uiStart + 0.65 + 0.9*rand01(hash(c, r, 31))
				a.rvT[r][c] = a.stT[r][c] + 0.2 + 0.15*rand01(hash(c, r, 32))
				a.prev[r][c] = a.grid[r][c]
			} else if a.grid[r][c] != a.prev[r][c] {
				a.stT[r][c] = t
				if t < uiEnd+0.8 {
					a.rvT[r][c] = t + 0.10 + 0.25*rand01(hash(c, r, int(t*30)))
				} else {
					// After the intro, live rows (monitor sweep, notices)
					// must repaint directly instead of re-scrambling.
					a.rvT[r][c] = t
				}
				a.prev[r][c] = a.grid[r][c]
			}
		}
	}
	a.panelInit = true
}

func (a *App) buildMenu(t float64) {
	page := a.currentMenu()
	a.center(rowSub, page.sub, 3)
	level, alerts := a.threatSummary()
	root := a.menuPath == ""
	visible := menuPageRows
	start := a.menuScroll
	if start < 0 {
		start = 0
	}
	if start > 0 && start+visible > len(page.items) {
		start = len(page.items) - visible
		if start < 0 {
			start = 0
		}
	}

	for i := 0; i < visible && start+i < len(page.items); i++ {
		idx := start + i
		item := page.items[idx]
		row := rowContent + i
		sel := idx == a.sel
		if sel {
			a.putStr(row, panelL+2, ">", 6)
		}
		keyKind := byte(4)
		labelKind := byte(5)
		if sel {
			keyKind = 6
			labelKind = 6
		}
		if isPlanned(item) {
			labelKind = 8
		}
		if root {
			a.putStr(row, panelL+4, "["+string(item.key)+"]", keyKind)
			a.putStr(row, panelL+8, truncRunes(item.label, innerW-12), labelKind)
			if strings.HasPrefix(item.id, "go:") {
				count := a.categoryCount(strings.TrimPrefix(item.id, "go:"))
				badge := fmt.Sprintf("%d", count)
				a.putStr(row, panelR-1-len(badge), badge, 8)
			}
		} else {
			labelWidth := innerW - 8
			if strings.HasPrefix(item.id, "set:") {
				labelWidth = innerW - 14
			}
			a.putStr(row, panelL+4, truncRunes(item.label, labelWidth), labelKind)
		}
		if strings.HasPrefix(item.id, "set:") {
			stateText := "OFF"
			stateKind := byte(8)
			if a.settingEnabled(item.id) {
				stateText = "ON"
				stateKind = 7
			}
			a.putStr(row, panelR-6, "["+stateText+"]", stateKind)
		}
		if isPlanned(item) {
			a.putStr(row, panelR-5, "PLAN", 8)
		} else if (item.id == "realtime" || item.id == "go:threats") && alerts > 0 {
			a.putStr(row, panelR-6, fmt.Sprintf("!%d", alerts), severityColor(level))
		}
	}

	if len(page.items) > visible {
		end := start + visible
		if end > len(page.items) {
			end = len(page.items)
		}
		pageText := fmt.Sprintf("%d-%d of %d   Up/Down scroll", start+1, end, len(page.items))
		a.center(rowContent+visible, truncRunes(pageText, innerW), 8)
	} else {
		note := page.note
		if root && a.guardSnap.Paused {
			note = "Guard paused; stops with console."
		}
		if root && a.settingsLoaded && !a.settings.GuardAfterClose {
			note = "Guard stops with console."
		}
		a.center(rowContent+visible, truncRunes(note, innerW), 8)
	}

	var selItem menuItem
	if a.sel >= 0 && a.sel < len(page.items) {
		selItem = page.items[a.sel]
	}
	info := "Selected: " + selItem.label
	a.putStr(rowInfo, innerX, truncRunes(info, innerW-8), 6)
	status := "LIVE"
	statusKind := byte(7)
	if isPlanned(selItem) {
		status = "PLANNED"
		statusKind = 8
	} else if root {
		status = "OPEN"
	}
	a.putStr(rowInfo, innerX+innerW-len(status), status, statusKind)

	descKind := byte(7)
	if isPlanned(selItem) {
		descKind = 8
	}
	desc := selItem.desc
	if root && selItem.id == "exit" && a.settingsLoaded && !a.settings.GuardAfterClose {
		desc = "Close the console and stop the background guard"
	}
	a.center(rowStatus, truncRunes(desc, innerW), descKind)
	hint := "Up/Down select   Enter open   Esc back   0 exit"
	if root {
		hint = "Up/Down select   1-7 open   Enter open   0 exit"
	}
	if a.menuPath == "settings" {
		hint = "Up/Down select   Space/Enter toggle   Esc back"
	}
	a.center(rowHint, hint, 8)
	note := page.note
	if len(page.items) > visible {
		note = "PLAN = reserved, not implemented in this build."
	}
	if root {
		note = "Live status is pinned to the bottom bar."
	}
	if a.menuPath == "settings" && a.settingsErr != "" {
		note = "Settings error: " + a.settingsErr
	}
	a.center(rowExtra, truncRunes(note, innerW), 8)
	a.center(rowExtra2, truncRunes(a.sourceLine(), innerW), 8)
}

func (a *App) categoryCount(path string) int {
	page, ok := a.menuPages[path]
	if !ok {
		return 0
	}
	n := len(page.items)
	for _, item := range page.items {
		if item.id == "back" {
			n--
		}
	}
	return n
}

type barSeg struct {
	text string
	kind byte
}

// drawStatusBar paints the persistent two-line bar below the panel. It is
// rebuilt every frame so it stays correct on every screen.
func (a *App) drawStatusBar(t float64) {
	for _, row := range []int{statusRow1, statusRow2} {
		for c := 0; c < screenW; c++ {
			a.grid[row][c] = ' '
			a.kind[row][c] = 8
		}
	}

	guardWord, guardKind := a.guardBarWord()
	monWord, monKind := a.monitorBarWord()
	level, _ := a.threatSummary()
	alerts := a.monSnap.AlertTotal
	issues := len(a.guardSnap.Issues)

	adminKind := byte(7)
	if !a.isAdmin {
		adminKind = 12
	}
	issueKind := byte(7)
	if issues > 0 {
		issueKind = 12
	}
	alertKind := byte(7)
	if alerts > 0 {
		alertKind = severityColor(level)
	}
	noteKind := byte(8)
	if a.guardSnap.Paused {
		noteKind = 12
	}

	row1 := []barSeg{
		{"ENGINE ", 8}, {"Windows Defender", 7},
		{"  ADMIN ", 8}, {yesNo(a.isAdmin), adminKind},
		{"  GUARD ", 8}, {guardWord, guardKind},
		{"  ISSUES ", 8}, {fmt.Sprintf("%d", issues), issueKind},
	}
	if a.avRealtimeOn() {
		row1 = append(row1, barSeg{"  AV ", 8}, barSeg{"WATCH", 7})
	}
	a.drawBarRow(statusRow1, row1)
	a.drawBarRow(statusRow2, []barSeg{
		{"MONITOR ", 8}, {monWord, monKind},
		{"  ALERTS ", 8}, {fmt.Sprintf("%d", alerts), alertKind},
		{"  THREAT ", 8}, {level.String(), severityColor(level)},
		{"  ", 8}, {a.guardPersistenceNote(), noteKind},
	})
}

func (a *App) drawBarRow(row int, segs []barSeg) {
	total := 0
	for _, s := range segs {
		total += len([]rune(s.text))
	}
	col := (screenW - total) / 2
	if col < 0 {
		col = 0
	}
	for _, s := range segs {
		a.barStr(row, col, s.text, s.kind)
		col += len([]rune(s.text))
	}
}

func (a *App) barStr(row, col int, s string, kind byte) {
	for i, ch := range []rune(s) {
		cc := col + i
		if row < 0 || row >= screenH || cc < 0 || cc >= screenW {
			continue
		}
		if isWideRune(ch) || ch < 32 {
			ch = '?'
		}
		a.grid[row][cc] = ch
		a.kind[row][cc] = kind
	}
}

func (a *App) guardBarWord() (string, byte) {
	snap := a.guardSnap
	switch {
	case snap.Started.IsZero():
		return "STARTING", 8
	case !snap.Supported:
		return "UNAVAILABLE", 8
	case snap.Paused:
		return "PAUSED", 12
	case snap.Stats.Checks == 0:
		return "CHECKING", 8
	}
	return snap.Verdict.String(), guardColor(snap.Verdict)
}

func (a *App) monitorBarWord() (string, byte) {
	if a.mon == nil {
		return "STARTING", 8
	}
	switch {
	case !a.monSnap.Supported:
		return "UNAVAILABLE", 8
	case !a.monSnap.Running:
		return "STARTING", 8
	}
	return "ACTIVE", 7
}

func (a *App) guardPersistenceNote() string {
	snap := a.guardSnap
	if snap.Paused {
		return "Guard paused; stops with console"
	}
	if a.settingsLoaded && !a.settings.GuardAfterClose {
		return "Guard stops with console"
	}
	if !snap.Supported && !snap.Started.IsZero() {
		return "Guard unavailable on this system"
	}
	return "Guard continues after console closes"
}

func (a *App) buildInput(t float64) {
	a.center(rowSub, "Scan a Folder or File", 3)
	a.putStr(rowContent+1, innerX, "Type a path to scan:", 5)
	shown := truncLeft(a.inPath, innerW-5)
	caret := " "
	if int(t*2)%2 == 0 {
		caret = "_"
	}
	a.putStr(rowContent+3, innerX, ">", 6)
	a.putStr(rowContent+3, innerX+2, shown+caret, 9)
	a.putStr(rowContent+5, innerX, "Enter = scan     Esc = back", 8)
	a.center(rowInfo, "Engine: Windows Defender   Admin: "+yesNo(a.isAdmin), 8)
	a.center(rowStatus, "Custom scan uses the Defender engine.", 7)
	a.center(rowHint, "Type or paste a full folder or file path.", 8)
	a.center(rowExtra, "Quotes are removed automatically.", 8)
}

func (a *App) buildOutput(t float64) {
	title := a.outTitle
	if title == "" {
		title = "Working"
	}
	a.center(rowSub, title, 3)

	var lines []outLine
	for _, ln := range a.out {
		text := strings.ReplaceAll(ln.Text, "\t", "    ")
		parts := wrapRunes(text, innerW-1)
		for _, p := range parts {
			lines = append(lines, outLine{Text: p, Kind: ln.Kind})
		}
	}
	maxLines := rowCount
	start := len(lines) - maxLines - a.outScroll
	if start < 0 {
		start = 0
	}
	if start > len(lines) {
		start = len(lines)
	}
	for i := 0; i < maxLines && start+i < len(lines); i++ {
		a.putStr(rowContent+i, innerX, lines[start+i].Text, lines[start+i].Kind)
	}

	if len(lines) == 0 {
		if a.outRunning {
			a.center(rowContent+3, "Starting...", 8)
		} else {
			a.center(rowContent+3, "No output.", 8)
		}
	}

	spin := "|/-\\"
	status := "Done.  Press any key to go back."
	if a.outRunning {
		status = "Working... " + string(spin[int(t*8)%4]) + "   (Esc = cancel)"
	}
	engine := a.outEngine
	if engine == "" {
		engine = "Windows Defender"
	}
	a.center(rowInfo, "Engine: "+engine+"   Admin: "+yesNo(a.isAdmin), 8)
	a.center(rowStatus, truncRunes(status, innerW), map[bool]byte{true: 7, false: 7}[!a.outRunning])
	hint := "Any key = back   Up/Down scroll"
	if a.outRunning {
		hint = "Esc = cancel"
	}
	a.center(rowHint, hint, 8)
	if a.outScroll > 0 {
		a.center(rowExtra, fmt.Sprintf("Scrollback: %d lines up", a.outScroll), 8)
	} else if engine == "Citadel Antivirus" {
		a.center(rowExtra, "Findings logged; no automatic removal.", 8)
	} else {
		a.center(rowExtra, truncRunes(a.sourceLine(), innerW), 8)
	}
}

func (a *App) buildMonitor(t float64) {
	snap := a.monSnap
	level := snap.Level
	subKind := severityColor(level)
	if level < sevMedium {
		subKind = 7
	}
	uptime := "00:00:00"
	if !snap.Started.IsZero() {
		d := time.Since(snap.Started)
		uptime = fmt.Sprintf("%02d:%02d:%02d", int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60)
	}
	stateText := "LIVE MONITOR"
	if !snap.Supported {
		stateText = "MONITOR UNAVAILABLE"
		subKind = 10
	} else if !snap.Running {
		stateText = "MONITOR STARTING"
		subKind = 8
	}
	a.center(rowSub, stateText+"  "+uptime, subKind)

	alerts := snap.Alerts
	start := a.monScroll
	if start < 0 {
		start = 0
	}
	if max := len(alerts) - rowCount; start > max && max >= 0 {
		start = max
	}
	if start > 0 && len(alerts) == 0 {
		start = 0
	}

	if len(alerts) == 0 {
		a.putStr(rowContent, innerX, "No indicators of compromise.", 7)
		a.putStr(rowContent+1, innerX, "Monitoring processes, logs, and network.", 8)
		pulse := 0.5 + 0.5*math.Sin(t*2.5)
		bar := make([]rune, innerW)
		for i := range bar {
			d := math.Abs(float64(i) - math.Mod(t*10, float64(innerW)))
			if d < 3 {
				bar[i] = '#'
			} else {
				bar[i] = '-'
			}
		}
		a.putStr(rowContent+3, innerX, string(bar), 1)
		_ = pulse
	} else {
		for i := 0; i < rowCount && start+i < len(alerts); i++ {
			al := alerts[start+i]
			marker := ".."
			switch al.Sev {
			case sevCritical:
				marker = "XX"
			case sevHigh:
				marker = "!!"
			case sevMedium:
				marker = "! "
			}
			line := fmt.Sprintf("%s %s %s", al.Time.Format("15:04:05"), marker, al.Text)
			a.putStr(rowContent+i, innerX, truncRunes(line, innerW), severityColor(al.Sev))
		}
	}

	stats := snap.Stats
	alertCount := snap.AlertTotal
	if alertCount == 0 {
		alertCount = len(alerts)
	}
	a.center(rowInfo, fmt.Sprintf("Polls %d   Events %d   Alerts %d", stats.Polls, stats.Events, alertCount), 8)
	levelLine := fmt.Sprintf("Threat: %-8s [%s]", level.String(), levelBar(level))
	a.center(rowStatus, levelLine, severityColor(level))
	hint := "Esc = back   Up/Down scroll"
	if snap.Err != "" {
		hint = "Telemetry: " + truncRunes(snap.Err, innerW-11)
	}
	a.center(rowHint, hint, 8)
	src := snap.SourceLine
	if src == "" {
		src = "Sources: initializing..."
	}
	a.center(rowExtra, truncRunes(src, innerW), 8)
}

func (a *App) guardStatusText() string {
	snap := a.guardSnap
	switch {
	case snap.Started.IsZero():
		return "Guard: starting..."
	case !snap.Supported:
		return "Guard: unavailable on this system"
	case snap.Paused:
		return "Guard: PAUSED   (background checks stopped)"
	case snap.Stats.Checks == 0:
		return "Guard: first check in progress..."
	}
	return fmt.Sprintf("Guard: %-9s  Issues: %d", snap.Verdict.String(), len(snap.Issues))
}

func (a *App) guardStatusKind() byte {
	snap := a.guardSnap
	if snap.Paused {
		return 12
	}
	if !snap.Supported || snap.Stats.Checks == 0 {
		return 8
	}
	return guardColor(snap.Verdict)
}

func (a *App) buildGuard(t float64) {
	snap := a.guardSnap
	stateText := "BACKGROUND GUARD"
	subKind := byte(7)
	switch {
	case snap.Paused:
		stateText = "GUARD PAUSED"
		subKind = 12
	case !snap.Supported && !snap.Started.IsZero():
		stateText = "GUARD UNAVAILABLE"
		subKind = 8
	case snap.Started.IsZero() || (snap.Running && snap.Stats.Checks == 0):
		stateText = "GUARD STARTING"
		subKind = 8
	}
	a.center(rowSub, stateText, subKind)

	if len(snap.Checks) == 0 {
		msg := "Waiting for the first protection check..."
		if snap.Paused {
			msg = "Paused. Resume to continue protection checks."
		}
		if snap.Err != "" {
			msg = truncRunes(snap.Err, innerW)
		}
		a.center(rowContent+2, msg, 3)
		if !snap.Paused {
			spin := "|/-\\"
			a.center(rowContent+3, string(spin[int(t*8)%4]), 7)
		}
	} else {
		for i := 0; i < rowCount-2 && i < len(snap.Checks); i++ {
			c := snap.Checks[i]
			a.putStr(rowContent+i, innerX, truncRunes(c.Label, innerW-9), 5)
			state := c.Text
			if state == "" {
				state = "--"
			}
			a.putStr(rowContent+i, innerX+innerW-len([]rune(state)), state, guardCheckColor(c.State))
		}
	}

	eventRow := rowContent + rowCount - 2
	if len(snap.Events) > 0 {
		ev := snap.Events[0]
		a.putStr(eventRow, innerX, truncRunes("Last event: "+ev.Text, innerW), severityColor(ev.Sev))
	}
	next := "Watching protection every 30 seconds."
	if snap.Paused {
		next = "Paused. Resume to continue protection checks."
	} else if !snap.Stats.LastCheck.IsZero() {
		next = fmt.Sprintf("Checked %s ago (%s)   next in %s",
			shortSpan(time.Since(snap.Stats.LastCheck)),
			snap.Stats.LastDuration.Round(time.Millisecond),
			shortSpan(time.Until(snap.Stats.NextCheck)))
	}
	a.center(rowContent+rowCount-1, truncRunes(next, innerW), 8)

	a.center(rowInfo, fmt.Sprintf("Checks %d   Issues %d   Admin %s",
		snap.Stats.Checks, len(snap.Issues), yesNo(a.isAdmin)), 8)

	statusLine := fmt.Sprintf("Protection: %-9s [%s]", snap.Verdict.String(), guardBar(snap.Verdict))
	if snap.Paused {
		statusLine = "Protection: PAUSED    last " + snap.Verdict.String()
	}
	a.center(rowStatus, truncRunes(statusLine, innerW), guardColor(snap.Verdict))

	hint := "R re-check   Space pause   Esc back"
	if snap.Paused {
		hint = "R re-check   Space resume   Esc back"
	}
	a.center(rowHint, hint, 8)
	note := "Continues checking after the console closes."
	if a.settingsLoaded && !a.settings.GuardAfterClose {
		note = "Stops checking when the console closes."
	}
	if snap.Paused {
		note = "Paused; guard stops with the console."
	}
	a.center(rowExtra, note, 8)
	if snap.Err != "" {
		a.center(rowExtra2, truncRunes(snap.Err, innerW), 10)
	} else {
		a.center(rowExtra2, "Scope: Defender engine, scanning, and signatures.", 8)
	}
}

// shortSpan renders a duration in at most two units so it fits the guard rows.
func shortSpan(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Second:
		return "0s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()+0.5))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()+0.5))
	default:
		return fmt.Sprintf("%dh", int(d.Hours()+0.5))
	}
}

// panelExpandedCell draws the interface inside the rounded region that the
// pupil grows into. This region is larger than the eye, so it must be
// composited above the eye rather than inside eyeCell.
func (a *App) panelExpandedCell(c, r int, t float64) (rune, rgb, bool) {
	mo := smooth(uiStart, uiEnd, t) * (1 - smooth(a.exitT, a.exitT+1.2, t))
	if mo <= 0 {
		return 0, rgb{}, false
	}
	rc := 13.2 - smooth(a.exitT+1.2, a.exitT+2.0, t)*7.2
	hx := rc + (27.0-rc)*mo
	hy := rc + (22.5-rc)*mo
	rad := rc + (1.0-rc)*mo
	px := math.Abs(float64(c) + 0.5 - 40.0)
	py := math.Abs(float64(r)+0.5-13.5) * 2.0
	qx := px - (hx - rad)
	qy := py - (hy - rad)
	sdf := math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - rad
	if sdf < 0 {
		return a.panelCell(c, r, t, 1.0)
	}
	return 0, rgb{}, false
}

func (a *App) panelCell(c, r int, t, g float64) (rune, rgb, bool) {
	if c < panelL || c > panelR || r < panelT || r > panelB {
		return 0, rgb{}, true
	}
	st := a.stT[r][c]
	rv := a.rvT[r][c]
	gch := a.grid[r][c]
	kd := a.kind[r][c]

	if t < st {
		fl := 1 - smooth(uiStart, uiStart+0.9, t)
		if idx, lc, ok := letterAt(c, r); ok && fl > 0.01 {
			pl := (0.9 + 0.1*math.Sin(t*6+float64(idx))) * fl * g
			return lc, rgb{120 * pl, 255 * pl, 215 * pl}, true
		}
		return ' ', rgb{}, true
	}
	if t < rv {
		hs := hash(c, r, int(t*20)+500)
		if gch == 0 && rand01(hs>>5) < 0.6 {
			return ' ', rgb{}, true
		}
		q := 0.5 + 0.5*rand01(hs>>2)
		return glyph(0.9, hs), rgb{120 * q * g, 255 * q * g, 215 * q * g}, true
	}
	if gch == 0 {
		return ' ', rgb{}, true
	}
	col := kindColor(kd, t, c)
	return gch, rgb{col.r * g, col.g * g, col.b * g}, true
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func (a *App) sourceLine() string {
	if a.monSnap.SourceLine != "" {
		return a.monSnap.SourceLine
	}
	return "Sources: log proc net Defender canary"
}

func (a *App) threatSummary() (Severity, int) {
	if a.mon == nil {
		return sevLow, 0
	}
	return a.monSnap.Level, a.monSnap.AlertTotal
}
