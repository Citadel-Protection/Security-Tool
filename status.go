package main

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// defenseSetting describes one Defender protection that the status screen can
// turn on or off. Every value passed to PowerShell comes from these constants.
type defenseSetting struct {
	ID            string
	Label         string
	Detail        string
	PSName        string
	OnValue       string
	OffValue      string
	RequiresPrefs bool
}

var defenseSettings = []defenseSetting{
	{"realtime", "Real-time protection", "Scans files and programs as they run", "DisableRealtimeMonitoring", "$false", "$true", false},
	{"behavior", "Behavior monitoring", "Watches apps for suspicious actions", "DisableBehaviorMonitoring", "$false", "$true", false},
	{"ioav", "Download and attachment scan", "Checks files downloaded or opened", "DisableIOAVProtection", "$false", "$true", false},
	{"nis", "Network inspection", "Blocks known hostile network traffic", "DisableIntrusionPreventionSystem", "$false", "$true", false},
	{"script", "Script scanning", "Inspects scripts before they execute", "DisableScriptScanning", "$false", "$true", true},
	{"removable", "Removable drive scan", "Scans USB drives when connected", "DisableRemovableDriveScanning", "$false", "$true", true},
	{"archive", "Archive scanning", "Looks inside ZIP and other archives", "DisableArchiveScanning", "$false", "$true", true},
	{"cloud", "Cloud-delivered protection", "Checks new files with Microsoft", "MAPSReporting", "2", "0", true},
}

type defenseToggle struct {
	ID        string
	Label     string
	Detail    string
	On        bool
	Supported bool
}

type defenderStatus struct {
	Time         time.Time
	Available    bool
	Antivirus    bool
	Tamper       bool
	Toggles      []defenseToggle
	Signature    string
	SignatureAge float64
	QuickScan    string
	FullScan     string
	Err          string
}

type statusMsg struct {
	snap   *defenderStatus
	err    error
	notice string
}

// buildDefenseToggles merges raw Defender readings with the ordered setting
// list so the screen always shows the same rows in the same order.
func buildDefenseToggles(states map[string]bool, available, prefs bool) []defenseToggle {
	toggles := make([]defenseToggle, 0, len(defenseSettings))
	for _, s := range defenseSettings {
		supported := available
		if s.RequiresPrefs {
			supported = available && prefs
		}
		toggles = append(toggles, defenseToggle{
			ID:        s.ID,
			Label:     s.Label,
			Detail:    s.Detail,
			On:        states[s.ID],
			Supported: supported,
		})
	}
	return toggles
}

func defenseByID(id string) (defenseSetting, bool) {
	for _, s := range defenseSettings {
		if s.ID == id {
			return s, true
		}
	}
	return defenseSetting{}, false
}

func (a *App) refreshStatus() {
	if a.statusLoading || a.statusBusy {
		return
	}
	a.statusPendingID = ""
	a.statusLoading = true
	a.statusErr = ""
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		snap, err := readDefenderStatus(ctx)
		a.statusCh <- statusMsg{snap: snap, err: err}
	}()
}

func (a *App) drainStatusChannel() {
	for {
		select {
		case m := <-a.statusCh:
			a.statusLoading = false
			a.statusBusy = false
			a.statusBusyID = ""
			if m.snap != nil {
				a.applyStatusSnapshot(m.snap)
			}
			if m.err != nil {
				a.statusErr = m.err.Error()
			} else if m.snap == nil {
				a.statusErr = ""
			}
			if m.notice != "" {
				a.statusNotice = cleanNotice(m.notice)
				a.statusNoticeKind = 7
				if m.err != nil || strings.HasPrefix(m.notice, "[XX]") {
					a.statusNoticeKind = 10
				} else if strings.HasPrefix(m.notice, "[!!]") {
					a.statusNoticeKind = 4
				}
				a.statusNoticeUntil = a.now() + 14
			}
		default:
			return
		}
	}
}

func (a *App) applyStatusSnapshot(s *defenderStatus) {
	selID := ""
	if d, ok := a.selectedDefense(); ok {
		selID = d.ID
	}
	a.statusSnap = *s
	if a.statusSnap.Time.IsZero() {
		a.statusSnap.Time = time.Now()
	}
	a.statusLast = a.statusSnap.Time
	if s.Err != "" {
		a.statusErr = s.Err
	} else {
		a.statusErr = ""
	}
	if selID != "" {
		for i, d := range s.Toggles {
			if d.ID == selID {
				a.statusSel = i
				break
			}
		}
	}
	a.clampStatusSel()
}

func (a *App) selectedDefense() (defenseToggle, bool) {
	if a.statusSel < 0 || a.statusSel >= len(a.statusSnap.Toggles) {
		return defenseToggle{}, false
	}
	return a.statusSnap.Toggles[a.statusSel], true
}

func (a *App) clampStatusSel() {
	n := len(a.statusSnap.Toggles)
	if n == 0 {
		a.statusSel = 0
		a.statusScroll = 0
		return
	}
	if a.statusSel >= n {
		a.statusSel = n - 1
	}
	if a.statusSel < 0 {
		a.statusSel = 0
	}
	maxScroll := n - rowCount
	if maxScroll < 0 {
		maxScroll = 0
	}
	if a.statusScroll > maxScroll {
		a.statusScroll = maxScroll
	}
	if a.statusScroll < 0 {
		a.statusScroll = 0
	}
	if a.statusSel < a.statusScroll {
		a.statusScroll = a.statusSel
	}
	if a.statusSel >= a.statusScroll+rowCount {
		a.statusScroll = a.statusSel - rowCount + 1
	}
}

func (a *App) moveStatusSel(delta int) {
	n := len(a.statusSnap.Toggles)
	if n == 0 {
		return
	}
	a.statusSel = (a.statusSel + delta + n) % n
	a.statusPendingID = ""
	if a.statusSel < a.statusScroll {
		a.statusScroll = a.statusSel
	}
	if a.statusSel >= a.statusScroll+rowCount {
		a.statusScroll = a.statusSel - rowCount + 1
	}
}

func (a *App) handleStatusKey(k Key, t float64) {
	switch k.VK {
	case 0x1B:
		a.state = stMenu
		a.statusPendingID = ""
	case 0x26:
		a.moveStatusSel(-1)
	case 0x28:
		a.moveStatusSel(1)
	case 0x0D:
		a.toggleSelectedDefense(t)
	default:
		switch k.Ch {
		case '0':
			a.state = stMenu
			a.statusPendingID = ""
		case ' ':
			a.toggleSelectedDefense(t)
		case 'r', 'R':
			a.refreshStatus()
		case 'k', 'K':
			a.moveStatusSel(-1)
		case 'j', 'J':
			a.moveStatusSel(1)
		}
	}
}

func (a *App) toggleSelectedDefense(t float64) {
	if a.statusBusy || a.statusLoading {
		a.setStatusNotice("Status is updating; try again.", t, 8)
		return
	}
	def, ok := a.selectedDefense()
	if !ok {
		a.setStatusNotice("No protection setting selected.", t, 8)
		return
	}
	if !def.Supported {
		a.setStatusNotice("Not available: "+def.Label, t, 4)
		return
	}
	if !a.isAdmin {
		a.setStatusNotice("Administrator rights are required.", t, 4)
		return
	}

	enable := !def.On
	if !enable {
		key := "off|" + def.ID
		if a.statusPendingID != key || t > a.statusPendingUntil {
			a.statusPendingID = key
			a.statusPendingUntil = t + 5
			a.setStatusNotice("Press Space again to turn it off.", t, 4)
			return
		}
	}
	a.statusPendingID = ""
	a.statusBusy = true
	a.statusBusyID = def.ID
	a.setStatusNotice("Turning "+onOffWord(enable)+" "+def.Label+"...", t, 8)

	go func(id string, enable bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		defer cancel()
		note, snap, err := a.applyDefenseChange(ctx, id, enable)
		a.statusCh <- statusMsg{snap: snap, err: err, notice: note}
	}(def.ID, enable)
}

// applyDefenseChange writes one preference and reads the state back, so the
// screen reports what Defender actually kept rather than what we asked for.
func (a *App) applyDefenseChange(ctx context.Context, id string, enable bool) (string, *defenderStatus, error) {
	def, ok := defenseByID(id)
	if !ok {
		return "", nil, fmt.Errorf("unknown protection setting")
	}
	note, err := setDefenseToggle(ctx, id, enable)
	if err != nil {
		return note, nil, err
	}
	snap, rerr := readDefenderStatus(ctx)
	if rerr != nil {
		return note, nil, rerr
	}
	actual, known := false, false
	for _, d := range snap.Toggles {
		if d.ID == id {
			actual, known = d.On, true
			break
		}
	}
	switch {
	case known && actual == enable:
		note = "[OK] " + def.Label + " is now " + onOffWord(enable) + "."
	case snap.Tamper:
		note = "[XX] Tamper Protection blocked the change."
	case known:
		note = "[!!] " + def.Label + " did not change."
	}
	return note, snap, nil
}

func (a *App) setStatusNotice(text string, t float64, kind byte) {
	a.statusNotice = text
	a.statusNoticeKind = kind
	a.statusNoticeUntil = t + 8
}

func (a *App) statusNoticeText(t float64) string {
	if a.statusNotice != "" && t < a.statusNoticeUntil {
		return a.statusNotice
	}
	if a.statusBusy {
		return "Applying the change..."
	}
	if a.statusLoading {
		return "Reading Windows Defender status..."
	}
	if a.statusErr != "" {
		return a.statusErr
	}
	if !a.statusLast.IsZero() {
		return "Updated " + a.statusLast.Format("15:04:05")
	}
	return "Ready."
}

func cleanNotice(s string) string {
	s = strings.TrimSpace(s)
	for _, p := range []string{"[OK]", "[!!]", "[XX]", "[..]"} {
		if strings.HasPrefix(s, p) {
			return strings.TrimSpace(strings.TrimPrefix(s, p))
		}
	}
	return s
}

func onOffWord(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func (a *App) buildStatus(t float64) {
	a.center(rowSub, "Protection Status", 3)
	toggles := a.statusSnap.Toggles

	if len(toggles) == 0 {
		if a.statusLoading {
			a.center(rowContent+2, "Reading Windows Defender status...", 3)
			spin := "|/-\\"
			a.center(rowContent+3, string(spin[int(t*8)%4]), 7)
		} else {
			a.center(rowContent+2, "Protection status unavailable.", 12)
			msg := a.statusErr
			if msg == "" {
				msg = "Windows Defender did not respond."
			}
			a.center(rowContent+3, truncRunes(msg, innerW), 8)
			a.center(rowContent+4, "Press R to retry.", 8)
		}
	} else {
		a.clampStatusSel()
		for i := 0; i < rowCount && a.statusScroll+i < len(toggles); i++ {
			idx := a.statusScroll + i
			d := toggles[idx]
			mark := " "
			if idx == a.statusSel {
				mark = ">"
			}
			state := "ON"
			stateKind := byte(7)
			switch {
			case !d.Supported:
				state = "--"
				stateKind = 8
			case a.statusBusy && d.ID == a.statusBusyID:
				state = ".."
				stateKind = 3
			case !d.On:
				state = "OFF"
				stateKind = 10
			}
			labelKind := byte(5)
			if idx == a.statusSel {
				labelKind = 6
			}
			line := fmt.Sprintf("%s %-30s", mark, d.Label)
			a.putStr(rowContent+i, innerX, truncRunes(line, innerW), labelKind)
			a.putStr(rowContent+i, innerX+innerW-len(state), state, stateKind)
		}
	}

	av := "Unknown"
	if a.statusSnap.Available {
		av = onOffTitle(a.statusSnap.Antivirus)
	}
	info := "AV engine: " + av
	if a.statusSnap.Available {
		info += "   Tamper: " + onOffTitle(a.statusSnap.Tamper)
	}
	if q := shortScanTime(a.statusSnap.QuickScan); q != "" {
		info += "   Quick: " + q
	}
	a.center(rowInfo, truncRunes(info, innerW), 8)
	notice := a.statusNoticeText(t)
	noticeKind := byte(7)
	if a.statusNotice != "" && t < a.statusNoticeUntil {
		noticeKind = a.statusNoticeKind
	} else if a.statusErr != "" {
		noticeKind = 10
	}
	a.center(rowStatus, truncRunes(notice, innerW), noticeKind)
	a.center(rowHint, "Up/Down  Space toggle  R refresh  Esc back", 8)

	sig := "Signatures: unknown"
	if a.statusSnap.Signature != "" {
		sig = "Signatures: " + a.statusSnap.Signature
		if a.statusSnap.SignatureAge >= 0 {
			if a.statusSnap.SignatureAge > 3 {
				sig += fmt.Sprintf("  (%.0f days old)", a.statusSnap.SignatureAge)
			} else {
				sig += "  (current)"
			}
		}
	}
	a.center(rowExtra, truncRunes(sig, innerW), 8)

	detail := "Turning a setting off leaves this PC less protected."
	if d, ok := a.selectedDefense(); ok {
		detail = d.Detail
	}
	// Long notices wrap onto the detail row so the reason is not cut off.
	if runes := []rune(notice); len(runes) > innerW {
		detail = string(runes[innerW:])
	}
	a.center(rowExtra2, truncRunes(detail, innerW), 8)
}

func onOffTitle(b bool) string {
	if b {
		return "On"
	}
	return "Off"
}

// shortScanTime trims a Defender timestamp to the space the info row has.
func shortScanTime(s string) string {
	if s == "" {
		return ""
	}
	parsed, err := time.Parse("2006-01-02 15:04", s)
	if err != nil {
		return s
	}
	now := time.Now()
	if parsed.Year() == now.Year() && parsed.YearDay() == now.YearDay() {
		return parsed.Format("15:04")
	}
	return parsed.Format("01-02 15:04")
}
