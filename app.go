package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"time"
)

type appState int

const (
	stMenu appState = iota
	stInput
	stOut
	stMon
	stNet
	stNetDetail
	stWifi
	stWifiDetail
	stStatus
	stGuard
	stAV
	stExit
)

type menuItem struct {
	key   rune
	label string
	id    string
	desc  string
}

// menuPage is one level of the menu. The root page lists categories; each
// category lists its own actions plus a Back entry.
type menuPage struct {
	sub   string
	note  string
	items []menuItem
}

type App struct {
	con *Console

	start time.Time
	tOff  float64
	exitT float64

	width  int
	height int
	left   int
	top    int

	state appState
	sel   int

	menuPages  map[string]menuPage
	menuPath   string
	menuScroll int
	parentSel  int
	isAdmin    bool

	grid      [screenH][screenW]rune
	kind      [screenH][screenW]byte
	prev      [screenH][screenW]rune
	stT       [screenH][screenW]float64
	rvT       [screenH][screenW]float64
	panelInit bool

	inPath    string
	inputMode string

	out         []outLine
	outScroll   int
	outTitle    string
	outEngine   string
	outRunning  bool
	outDone     bool
	runner      *PSRunner
	outCh       chan outLine
	doneCh      chan error
	plainMarker string

	mon            *Monitor
	monStarted     bool
	monSnap        MonSnapshot
	monScroll      int
	lastMonSync    float64
	lastAlert      int
	guard          *Guard
	guardStarted   bool
	guardSnap      GuardSnapshot
	persistGuard   bool
	lastGuardSync  float64
	lastGuardEvent int

	av              *AVEngine
	avScreen        avView
	avSel           int
	avNotice        string
	avNoticeUntil   float64
	avPendingID     string
	avPendingAction string
	avPendingUntil  float64
	avCancel        context.CancelFunc
	avRTCancel      context.CancelFunc
	avRTCh          chan AVIDetection
	avRTDropped     atomic.Int64
	avRTStartTried  bool

	settings       appSettings
	settingsErr    string
	settingsLoaded bool

	toastText  string
	toastSev   Severity
	toastUntil float64
	lastBeep   time.Time

	netSnap        NetSnapshot
	netSel         int
	netScroll      int
	netLoading     bool
	netStatus      string
	netErr         string
	netNotice      string
	netNoticeUntil float64
	netLast        time.Time
	netCh          chan netMsg

	netPendingKey   string
	netPendingUntil float64

	wifiSnap         WifiSnapshot
	wifiSel          int
	wifiScroll       int
	wifiDetailScroll int
	wifiLoading      bool
	wifiStatus       string
	wifiErr          string
	wifiNotice       string
	wifiNoticeUntil  float64
	wifiLast         time.Time
	wifiCh           chan wifiMsg

	statusSnap         defenderStatus
	statusSel          int
	statusScroll       int
	statusLoading      bool
	statusBusy         bool
	statusBusyID       string
	statusNotice       string
	statusNoticeKind   byte
	statusNoticeUntil  float64
	statusLast         time.Time
	statusErr          string
	statusPendingID    string
	statusPendingUntil float64
	statusCh           chan statusMsg

	quitNow bool
}

func NewApp() *App {
	settings, settingsErr := loadAppSettings()
	a := &App{
		exitT:          1e9,
		state:          stMenu,
		sel:            0,
		settings:       settings,
		settingsErr:    errText(settingsErr),
		settingsLoaded: true,
		netCh:          make(chan netMsg, 16),
		wifiCh:         make(chan wifiMsg, 8),
		statusCh:       make(chan statusMsg, 8),
		avRTCh:         make(chan AVIDetection, 16),
	}
	a.menuPages = buildMenuPages()
	return a
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// currentMenu returns the page the menu cursor is on.
func (a *App) currentMenu() menuPage {
	if a.menuPages == nil {
		return menuPage{}
	}
	if p, ok := a.menuPages[a.menuPath]; ok {
		return p
	}
	return a.menuPages[""]
}

func (a *App) now() float64 {
	return time.Since(a.start).Seconds() + a.tOff
}

func (a *App) Run() error {
	a.persistGuard = a.settings.GuardAfterClose
	installConsoleCloseHandler(a.handleConsoleClose)
	con, err := openConsole()
	if err != nil {
		return a.runPlain(err)
	}
	if err := con.Enter(); err != nil {
		return a.runPlain(err)
	}
	a.con = con
	if err := con.SetMouse(a.settings.MouseInput); err != nil {
		a.settingsErr = "mouse input: " + err.Error()
	}

	w, h, ok := con.Size()
	if !ok || w < screenW || h < screenH {
		con.Exit()
		return a.runPlain(fmt.Errorf("terminal window is %dx%d; at least %dx%d is required", w, h, screenW, screenH))
	}
	defer con.Exit()
	a.width, a.height = w, h
	a.left = (w - screenW) / 2
	a.top = (h - screenH) / 2
	if a.left < 0 {
		a.left = 0
	}
	if a.top < 0 {
		a.top = 0
	}

	a.start = time.Now()
	if !a.settings.IntroAnimation {
		a.start = a.start.Add(-time.Duration(readyAt * float64(time.Second)))
	}
	a.isAdmin = checkAdmin()
	a.loadCachedGuard()
	// A daemon from the previous session hands over to this console.
	go stopGuardDaemon()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	ticker := time.NewTicker(33 * time.Millisecond)
	defer ticker.Stop()

	lastSize := time.Now()
	for {
		select {
		case <-sigCh:
			a.quitNow = true
		default:
		}

		t := a.now()
		for _, k := range con.ReadKeys() {
			a.handleKey(k, t)
			if a.quitNow {
				break
			}
			t = a.now()
		}
		if a.quitNow {
			break
		}

		if time.Since(lastSize) > time.Second {
			lastSize = time.Now()
			if nw, nh, ok := con.Size(); ok && (nw != a.width || nh != a.height) {
				a.width, a.height = nw, nh
				a.left = (nw - screenW) / 2
				a.top = (nh - screenH) / 2
				if a.left < 0 {
					a.left = 0
				}
				if a.top < 0 {
					a.top = 0
				}
				os.Stdout.WriteString("\x1b[2J\x1b[H")
			}
		}

		if !a.monStarted && t >= readyAt {
			a.startMonitor()
		}
		if !a.guardStarted && t >= readyAt {
			a.startGuard()
		}
		if !a.avRTStartTried && t >= readyAt && a.settings.RealtimeProtection {
			a.avRTStartTried = true
			if !a.startAVRealtime(t) {
				a.settings.RealtimeProtection = false
				if err := saveAppSettings(a.settings); err != nil {
					a.settingsErr = "settings: " + err.Error()
				}
			}
		}
		a.syncMonitor(t)
		a.syncGuard(t)
		a.drainOutput()
		a.drainNetworkChannels()
		a.drainStatusChannel()
		a.drainAV()

		if a.state == stExit && t >= a.exitT+4.6 {
			break
		}

		if a.state != stExit && t >= uiStart {
			a.buildPanel(t)
		} else if a.state == stExit {
			a.grid = [screenH][screenW]rune{}
			a.kind = [screenH][screenW]byte{}
		}

		if t < uiStart {
			os.Stdout.Write(a.introFrame(t))
		} else {
			os.Stdout.Write(a.frame(t))
		}
		<-ticker.C
	}

	a.shutdown()
	return nil
}

func (a *App) shutdown() {
	if a.runner != nil {
		a.runner.Cancel()
	}
	if a.avCancel != nil {
		a.avCancel()
	}
	if a.avRTCancel != nil {
		a.avRTCancel()
	}
	if a.mon != nil {
		a.mon.Stop()
	}
	paused := a.guardSnap.Paused
	if a.guard != nil {
		paused = a.guard.pausedNow()
		a.guard.Stop()
	}
	if a.persistGuard {
		// Make sure a daemon left by an earlier console has released the
		// single-instance mutex before starting the replacement.
		stopGuardDaemon()
		_ = spawnGuardDaemon(paused)
	}
}

// handleConsoleClose is called from the Windows console control handler when
// the window closes or the session ends. It starts the detached guard before
// the console host tears this process down.
func (a *App) handleConsoleClose() {
	if !a.persistGuard {
		return
	}
	paused := a.guardSnap.Paused
	if a.guard != nil {
		paused = a.guard.pausedNow()
	}
	_ = spawnGuardDaemon(paused)
}

func (a *App) loadCachedGuard() {
	snap, _, ok := loadGuardState(2*guardInterval + guardTimeout + 15*time.Second)
	if !ok {
		return
	}
	a.guardSnap = snap
}

func (a *App) startMonitor() {
	if a.monStarted {
		return
	}
	a.monStarted = true
	a.mon = NewMonitor()
	a.mon.Start()
}

func (a *App) syncMonitor(t float64) {
	if a.mon == nil || t-a.lastMonSync < 0.20 {
		return
	}
	a.lastMonSync = t
	snap := a.mon.Snapshot()
	if snap.AlertTotal > a.lastAlert && len(snap.Alerts) > 0 {
		al := snap.Alerts[0]
		if a.state != stMon {
			a.toastText = strings.ToUpper(al.Source) + ": " + al.Text
			a.toastSev = al.Sev
			a.toastUntil = t + 9
		}
		if al.Sev >= sevHigh && time.Since(a.lastBeep) > 2*time.Second {
			os.Stdout.Write([]byte{7})
			a.lastBeep = time.Now()
		}
	}
	a.lastAlert = snap.AlertTotal
	a.monSnap = snap
}

func (a *App) startGuard() {
	if a.guardStarted {
		return
	}
	a.guardStarted = true
	if a.guardSnap.Started.IsZero() {
		a.loadCachedGuard()
	}
	paused := a.guardSnap.Paused
	a.guard = NewGuard()
	a.guard.Start()
	if paused {
		a.guard.SetPaused(true)
	}
}

func (a *App) syncGuard(t float64) {
	if a.guard == nil || t-a.lastGuardSync < 0.20 {
		return
	}
	a.lastGuardSync = t
	snap := a.guard.Snapshot()
	if snap.EventTotal > a.lastGuardEvent && len(snap.Events) > 0 {
		ev := snap.Events[0]
		if ev.Sev >= sevMedium && a.state != stGuard {
			a.toastText = "GUARD: " + ev.Text
			a.toastSev = ev.Sev
			a.toastUntil = t + 10
		}
		if ev.Sev >= sevHigh && time.Since(a.lastBeep) > 2*time.Second {
			os.Stdout.Write([]byte{7})
			a.lastBeep = time.Now()
		}
	}
	a.lastGuardEvent = snap.EventTotal
	a.guardSnap = snap
}

func (a *App) refreshGuard() {
	if a.guard == nil {
		a.startGuard()
	}
	if a.guard != nil {
		a.guard.Refresh()
	}
}

func (a *App) toggleGuard(t float64) {
	if a.guard == nil {
		a.startGuard()
		return
	}
	a.guard.SetPaused(!a.guard.pausedNow())
	a.guardSnap = a.guard.Snapshot()
}

func (a *App) drainOutput() {
	for {
		progressed := false
		if a.outCh != nil {
			select {
			case ln, ok := <-a.outCh:
				progressed = true
				if !ok {
					a.outCh = nil
				} else if len(a.out) < 4000 {
					a.out = append(a.out, ln)
				}
			default:
			}
		}
		if a.doneCh != nil {
			select {
			case err := <-a.doneCh:
				progressed = true
				a.doneCh = nil
				a.outRunning = false
				a.outDone = true
				if err != nil {
					a.out = append(a.out, outLine{Text: err.Error(), Kind: 10})
				}
			default:
			}
		}
		if !progressed {
			return
		}
	}
}

func (a *App) handleKey(k Key, t float64) {
	if k.Ch == 3 {
		a.quitNow = true
		return
	}
	if t < readyAt {
		a.tOff += readyAt - t
		return
	}
	if k.Mouse {
		a.handleClick(k, t)
		return
	}

	switch a.state {
	case stMenu:
		a.handleMenuKey(k, t)
	case stInput:
		a.handleInputKey(k, t)
	case stOut:
		a.handleOutputKey(k, t)
	case stMon:
		a.handleMonitorKey(k, t)
	case stNet:
		a.handleNetKey(k, t)
	case stNetDetail:
		a.handleNetDetailKey(k, t)
	case stWifi:
		a.handleWifiKey(k, t)
	case stWifiDetail:
		a.handleWifiDetailKey(k, t)
	case stStatus:
		a.handleStatusKey(k, t)
	case stGuard:
		a.handleGuardKey(k, t)
	case stAV:
		a.handleAVKey(k, t)
	}
}

func (a *App) handleMenuKey(k Key, t float64) {
	page := a.currentMenu()
	n := len(page.items)
	if n == 0 {
		return
	}
	switch k.VK {
	case 0x26: // up
		a.sel = (a.sel - 1 + n) % n
		a.ensureMenuVisible()
	case 0x28: // down
		a.sel = (a.sel + 1) % n
		a.ensureMenuVisible()
	case 0x0D: // enter
		if a.sel >= n {
			a.sel = 0
		}
		a.activate(page.items[a.sel].id, t)
	case 0x20: // space toggles settings
		if a.menuPath == "settings" && a.sel < n {
			a.activate(page.items[a.sel].id, t)
		}
	case 0x1B: // esc goes up one menu level
		if a.menuPath != "" {
			a.menuPath = ""
			a.sel = a.parentSel
			a.menuScroll = 0
		}
	default:
		if k.Ch == '0' {
			a.activate("exit", t)
			return
		}
		for i, item := range page.items {
			if item.key != 0 && item.key == k.Ch {
				a.sel = i
				a.ensureMenuVisible()
				a.activate(item.id, t)
				return
			}
		}
	}
}

// ensureMenuVisible keeps the cursor inside the visible window of a long
// catalog category.
func (a *App) ensureMenuVisible() {
	n := len(a.currentMenu().items)
	if a.sel < a.menuScroll {
		a.menuScroll = a.sel
	}
	if a.sel >= a.menuScroll+menuPageRows {
		a.menuScroll = a.sel - menuPageRows + 1
	}
	max := n - menuPageRows
	if max < 0 {
		max = 0
	}
	if a.menuScroll > max {
		a.menuScroll = max
	}
	if a.menuScroll < 0 {
		a.menuScroll = 0
	}
}

func (a *App) handleInputKey(k Key, t float64) {
	switch k.VK {
	case 0x1B:
		a.state = stMenu
		a.inputMode = ""
	case 0x0D:
		p := strings.TrimSpace(a.inPath)
		p = strings.Trim(p, "\"'")
		if p == "" {
			a.state = stMenu
			return
		}
		if _, err := os.Stat(p); err != nil {
			a.showMessage("Custom Scan", "[XX] Path not found: "+p, 10)
			return
		}
		if a.inputMode == "av" {
			a.inputMode = ""
			a.startAVScan("Citadel Antivirus - Custom Scan", "custom", p)
			return
		}
		a.startAction("Custom Scan", scriptFor("custom", p))
	case 0x08:
		r := []rune(a.inPath)
		if len(r) > 0 {
			a.inPath = string(r[:len(r)-1])
		}
	default:
		if k.Ch >= 32 && k.Ch != 127 && len([]rune(a.inPath)) < 260 {
			a.inPath += string(k.Ch)
		}
	}
}

func (a *App) handleOutputKey(k Key, t float64) {
	if a.outRunning {
		if k.VK == 0x1B {
			if a.runner != nil {
				a.runner.Cancel()
			}
			if a.avCancel != nil {
				a.avCancel()
			}
		}
		if k.VK == 0x26 {
			a.outScroll++
		}
		if k.VK == 0x28 && a.outScroll > 0 {
			a.outScroll--
		}
		return
	}

	switch k.VK {
	case 0x26:
		a.outScroll++
	case 0x28:
		if a.outScroll > 0 {
			a.outScroll--
		}
	default:
		a.state = stMenu
		a.outScroll = 0
	}
}

func (a *App) handleMonitorKey(k Key, t float64) {
	switch k.VK {
	case 0x1B:
		a.state = stMenu
	case 0x26:
		max := len(a.monSnap.Alerts) - rowCount
		if max < 0 {
			max = 0
		}
		if a.monScroll < max {
			a.monScroll++
		}
	case 0x28:
		if a.monScroll > 0 {
			a.monScroll--
		}
	default:
		if k.Ch == '0' {
			a.state = stMenu
		}
	}
}

func (a *App) handleGuardKey(k Key, t float64) {
	switch k.VK {
	case 0x1B:
		a.state = stMenu
	default:
		switch k.Ch {
		case '0':
			a.state = stMenu
		case 'r', 'R':
			a.refreshGuard()
		case ' ', 'g', 'G':
			a.toggleGuard(t)
		}
	}
}

func (a *App) activate(id string, t float64) {
	if strings.HasPrefix(id, "set:") {
		a.toggleSetting(id, t)
		return
	}
	if strings.HasPrefix(id, "go:") {
		a.parentSel = a.sel
		a.menuPath = strings.TrimPrefix(id, "go:")
		a.sel = 0
		a.menuScroll = 0
		return
	}
	if strings.HasPrefix(id, "soon:") {
		a.showCapability(strings.TrimPrefix(id, "soon:"))
		return
	}
	switch id {
	case "exit":
		a.beginExit(t)
	case "back":
		a.menuPath = ""
		a.sel = a.parentSel
	case "custom":
		a.state = stInput
		a.inPath = ""
		a.inputMode = ""
	case "guard":
		a.state = stGuard
		a.refreshGuard()
	case "realtime":
		a.state = stMon
		a.monScroll = 0
		if a.mon != nil {
			a.monSnap = a.mon.Snapshot()
		}
	case "network":
		a.state = stNet
		a.netSel = 0
		a.netScroll = 0
		a.netPendingKey = ""
		a.refreshNetwork()
	case "status":
		a.state = stStatus
		a.statusSel = 0
		a.statusScroll = 0
		a.statusPendingID = ""
		a.statusNotice = ""
		a.refreshStatus()
	case "quick", "full", "update", "update_scan", "threats", "events", "persist", "accounts", "patches":
		a.startAction(actionTitle(id), scriptFor(id, ""))
	case "av:quick":
		a.startAVScan("Citadel Antivirus - Quick Scan", "quick", "")
	case "av:full":
		a.startAVScan("Citadel Antivirus - Full Scan", "full", "")
	case "av:custom":
		a.state = stInput
		a.inPath = ""
		a.inputMode = "av"
	case "av:status":
		a.openAV(avViewStatus)
	case "av:signatures":
		a.openAV(avViewSignatures)
	case "av:quarantine":
		a.openAV(avViewQuarantine)
	case "av:detections":
		a.openAV(avViewDetections)
	case "av:config":
		a.openAV(avViewConfig)
	case "av:update":
		a.installIncomingAVSignatures()
	}
}

func actionTitle(id string) string {
	switch id {
	case "quick":
		return "Quick Scan"
	case "full":
		return "Full Scan"
	case "custom":
		return "Custom Scan"
	case "update":
		return "Update Definitions"
	case "update_scan":
		return "Update and Quick Scan"
	case "status":
		return "Protection Status"
	case "threats":
		return "Threat History"
	case "events":
		return "Security Event Summary"
	case "persist":
		return "Persistence Check"
	case "accounts":
		return "Account Audit"
	case "patches":
		return "Patch Check"
	}
	return "Citadel Protection"
}

func (a *App) beginExit(t float64) {
	if a.state == stExit {
		return
	}
	a.state = stExit
	a.exitT = t
	if a.runner != nil {
		a.runner.Cancel()
	}
	if a.mon != nil {
		a.mon.Stop()
	}
	if a.avCancel != nil {
		a.avCancel()
	}
	if a.avRTCancel != nil {
		a.avRTCancel()
	}
}

func (a *App) showCapability(label string) {
	a.state = stOut
	a.outTitle = label
	a.outEngine = "Citadel Protection"
	a.out = []outLine{
		{Text: "[!!] Not implemented in this build.", Kind: 4},
		{Text: "[..] Reserved catalog entry; no claim.", Kind: 3},
		{Text: "", Kind: 9},
		{Text: "[OK] Live now: quick, full, custom scans", Kind: 7},
		{Text: "     guard, status, signature updates", Kind: 7},
		{Text: "     monitor, history, LAN, Wi-Fi, firewall", Kind: 7},
		{Text: "     security and patch audits", Kind: 7},
		{Text: "", Kind: 9},
		{Text: "[..] Esc returns to the catalog.", Kind: 3},
	}
	a.outRunning = false
	a.outDone = true
	a.outScroll = 0
}

func (a *App) showMessage(title, text string, kind byte) {
	a.state = stOut
	a.outTitle = title
	a.outEngine = "Citadel Protection"
	a.out = []outLine{{Text: text, Kind: kind}}
	a.outRunning = false
	a.outDone = true
	a.outScroll = 0
}

func (a *App) startAction(title, script string) {
	if a.runner != nil {
		a.runner.Cancel()
	}
	if a.avCancel != nil {
		a.avCancel()
		a.avCancel = nil
	}
	a.state = stOut
	a.outTitle = title
	a.outEngine = "Windows Defender"
	a.out = nil
	a.outRunning = true
	a.outDone = false
	a.outScroll = 0
	a.outCh = make(chan outLine, 512)
	a.doneCh = make(chan error, 1)
	a.runner = &PSRunner{}
	go a.runner.Run(script, a.outCh, a.doneCh)
}
