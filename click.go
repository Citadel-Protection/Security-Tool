package main

// handleClick maps a console mouse cell to the visible fixed panel. Rows in
// menus and lists select or activate; right-click goes back one level.
func (a *App) handleClick(k Key, t float64) {
	if !a.settings.MouseInput {
		return
	}
	if k.Button&0x0002 != 0 { // right button
		a.mouseBack(t)
		return
	}
	ox, oy := 0, 0
	if a.con != nil {
		if w, h, ok := a.con.Size(); ok {
			a.width, a.height = w, h
			a.left = (w - screenW) / 2
			a.top = (h - screenH) / 2
			if a.left < 0 {
				a.left = 0
			}
			if a.top < 0 {
				a.top = 0
			}
		}
		ox, oy = a.con.MouseOrigin()
	}
	x := k.X - ox - a.left
	y := k.Y - oy - a.top
	if x < panelL || x > panelR {
		return
	}
	switch a.state {
	case stMenu:
		a.clickMenu(x, y, t)
	case stAV:
		a.clickAV(x, y, t)
	case stStatus:
		a.clickStatus(y, t)
	case stNet:
		a.clickNet(y, t)
	}
}

func (a *App) clickMenu(x, y int, t float64) {
	if y < rowContent || y >= rowContent+menuPageRows {
		return
	}
	page := a.currentMenu()
	start := a.menuScroll
	if start > 0 && start+menuPageRows > len(page.items) {
		start = len(page.items) - menuPageRows
		if start < 0 {
			start = 0
		}
	}
	idx := start + (y - rowContent)
	if idx < 0 || idx >= len(page.items) {
		return
	}
	a.sel = idx
	a.ensureMenuVisible()
	a.activate(page.items[idx].id, t)
}

func (a *App) clickAV(x, y int, t float64) {
	if a.av == nil {
		return
	}
	switch a.avScreen {
	case avViewQuarantine, avViewDetections:
		if y < rowContent || y >= rowContent+rowCount {
			return
		}
		n := a.avListCount()
		if n == 0 {
			return
		}
		start := avListStart(n, a.avSel)
		idx := start + (y - rowContent)
		if idx >= 0 && idx < n {
			a.avSel = idx
			a.avPendingID = ""
			a.avPendingAction = ""
		}
	case avViewStatus:
		if y != rowContent+7 {
			return
		}
		const buttons = "[Q Quick]  [F Full]  [T Watch]  [R Reload]"
		start := innerX + (innerW-len([]rune(buttons)))/2
		switch {
		case x >= start && x < start+9:
			a.startAVScan("Citadel Antivirus - Quick Scan", "quick", "")
		case x >= start+11 && x < start+19:
			a.startAVScan("Citadel Antivirus - Full Scan", "full", "")
		case x >= start+21 && x < start+30:
			a.setAVRealtime(!a.avRealtimeOn(), t)
		case x >= start+32 && x < start+42:
			if err := a.av.ReloadSignatures(); err != nil {
				a.avNotice = "Reload failed: " + err.Error()
			} else {
				a.avNotice = "Signatures reloaded: " + a.av.SignatureSet().Version
			}
			a.avNoticeUntil = t + 8
		}
	}
}

func (a *App) clickStatus(y int, t float64) {
	if y < rowContent || y >= rowContent+rowCount {
		return
	}
	idx := a.statusScroll + (y - rowContent)
	if idx >= 0 && idx < len(a.statusSnap.Toggles) {
		a.statusSel = idx
		a.statusPendingID = ""
		a.clampStatusSel()
	}
}

func (a *App) clickNet(y int, t float64) {
	if y < rowContent || y >= rowContent+rowCount {
		return
	}
	start := a.netScroll
	idx := start + (y - rowContent)
	if idx >= 0 && idx < len(a.netSnap.Devices) {
		a.netSel = idx
	}
}

func (a *App) mouseBack(t float64) {
	switch a.state {
	case stMenu:
		if a.menuPath != "" {
			a.menuPath = ""
			a.sel = a.parentSel
			a.menuScroll = 0
		}
	case stInput:
		a.state = stMenu
		a.inputMode = ""
	case stOut:
		a.handleOutputKey(Key{VK: 0x1B}, t)
	case stAV:
		a.state = stMenu
		a.avPendingID = ""
		a.avPendingAction = ""
	case stMon:
		a.handleMonitorKey(Key{VK: 0x1B}, t)
	case stNet:
		a.handleNetKey(Key{VK: 0x1B}, t)
	case stNetDetail:
		a.handleNetDetailKey(Key{VK: 0x1B}, t)
	case stWifi:
		a.handleWifiKey(Key{VK: 0x1B}, t)
	case stWifiDetail:
		a.handleWifiDetailKey(Key{VK: 0x1B}, t)
	case stStatus:
		a.handleStatusKey(Key{VK: 0x1B}, t)
	case stGuard:
		a.handleGuardKey(Key{VK: 0x1B}, t)
	}
}
