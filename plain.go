package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// runPlain is the fallback used when the animated console cannot start.
func (a *App) runPlain(cause error) error {
	a.isAdmin = checkAdmin()
	a.persistGuard = a.settings.GuardAfterClose
	a.loadCachedGuard()
	go stopGuardDaemon()
	a.startMonitor()
	a.startGuard()
	defer a.shutdown()

	reader := bufio.NewReader(os.Stdin)
	for {
		if !a.plainRoot(reader) {
			return nil
		}
	}
}

func (a *App) plainRoot(reader *bufio.Reader) bool {
	a.printPlainHeader()
	fmt.Println("    CATEGORIES")
	cats := make([]menuItem, 0, len(a.menuPages[""].items))
	for _, item := range a.menuPages[""].items {
		if item.id == "exit" {
			continue
		}
		path := strings.TrimPrefix(item.id, "go:")
		fmt.Printf("    [%d]  %s  (%d items)\n", len(cats)+1, item.label, a.categoryCount(path))
		cats = append(cats, item)
	}
	fmt.Println()
	fmt.Println("    [0]  Exit")
	fmt.Printf("\n  Category (1-%d, 0 exit): ", len(cats))
	line, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	choice := strings.TrimSpace(line)
	if choice == "0" {
		return false
	}
	n, err := strconv.Atoi(choice)
	if err != nil || n < 1 || n > len(cats) {
		return true
	}
	return a.plainCategory(reader, strings.TrimPrefix(cats[n-1].id, "go:"))
}

func (a *App) plainCategory(reader *bufio.Reader, path string) bool {
	page, ok := a.menuPages[path]
	if !ok {
		return true
	}
	for {
		a.printPlainHeader()
		fmt.Println("    " + strings.ToUpper(page.sub))
		fmt.Println("    " + page.note)
		fmt.Println()
		for i, item := range page.items {
			tag := ""
			if isPlanned(item) {
				tag = "  [PLAN]"
			} else if strings.HasPrefix(item.id, "set:") {
				if a.settingEnabled(item.id) {
					tag = "  [ON]"
				} else {
					tag = "  [OFF]"
				}
			}
			fmt.Printf("    [%3d]  %s%s\n", i+1, item.label, tag)
		}
		fmt.Println()
		if path == "settings" {
			fmt.Println("    Number = toggle    Enter = back    0 = exit")
		} else {
			fmt.Println("    Enter = back    0 = exit    PLAN = not in this build")
		}
		fmt.Print("\n  Item number: ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return false
		}
		choice := strings.TrimSpace(line)
		if choice == "" {
			return true
		}
		if choice == "0" {
			return false
		}
		n, err := strconv.Atoi(choice)
		if err != nil || n < 1 || n > len(page.items) {
			continue
		}
		item := page.items[n-1]
		if isPlanned(item) {
			fmt.Println()
			fmt.Println("  [!] " + item.label + " is not implemented in this build.")
			fmt.Println("  Citadel Protection does not claim to perform this capability.")
			fmt.Print("  Press Enter to return. ")
			_, _ = reader.ReadString('\n')
			continue
		}
		a.plainRunAction(reader, item)
	}
}

func (a *App) plainRunAction(reader *bufio.Reader, item menuItem) {
	if strings.HasPrefix(item.id, "set:") {
		a.toggleSetting(item.id, a.now())
		state := "OFF"
		if a.settingEnabled(item.id) {
			state = "ON"
		}
		fmt.Printf("  %s is now %s.\n", settingName(item.id), state)
		fmt.Print("  Press Enter to continue. ")
		_, _ = reader.ReadString('\n')
		return
	}
	if strings.HasPrefix(item.id, "av:") {
		a.plainAV(reader, item)
		return
	}
	switch item.id {
	case "realtime":
		a.plainMonitor(reader)
		return
	case "network":
		a.plainNetwork(reader)
		return
	case "wifi":
		a.plainWifi(reader)
		return
	case "status":
		a.plainStatus(reader)
		return
	case "guard":
		a.plainGuard(reader)
		return
	}

	title := actionTitle(item.id)
	script := scriptFor(item.id, "")
	if item.id == "custom" {
		fmt.Print("  Path to scan: ")
		p, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		path := strings.Trim(strings.TrimSpace(p), "\"'")
		if path == "" {
			return
		}
		script = scriptFor("custom", path)
	}

	a.startAction(title, script)
	fmt.Println()
	fmt.Println("  [" + title + "]")
	fmt.Println()
	ch := a.outCh
	done := a.doneCh
	for ch != nil || done != nil {
		select {
		case ln, ok := <-ch:
			if !ok {
				ch = nil
				continue
			}
			fmt.Println("  " + ln.Text)
		case e := <-done:
			done = nil
			if e != nil {
				fmt.Println("  " + e.Error())
			}
		}
	}
	a.outRunning = false
	a.state = stMenu
	fmt.Print("\n  Done. Press Enter to return. ")
	_, _ = reader.ReadString('\n')
}

func (a *App) plainAV(reader *bufio.Reader, item menuItem) {
	fmt.Println()
	var err error
	switch item.id {
	case "av:quick":
		err = runAVScan("quick")
	case "av:full":
		err = runAVScan("full")
	case "av:custom":
		fmt.Print("  Path to scan: ")
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			return
		}
		path := strings.Trim(strings.TrimSpace(line), "\"'")
		if path == "" {
			return
		}
		err = runAVScan(path)
	case "av:update":
		fmt.Print("  Signature JSON path: ")
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			return
		}
		path := strings.Trim(strings.TrimSpace(line), "\"'")
		if path == "" {
			return
		}
		err = runAVUpdate(path)
	case "av:quarantine":
		if err = runAVListQuarantine(); err == nil {
			fmt.Print("\n  R <id> restore   D <id> delete   Enter back: ")
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			fields := strings.Fields(line)
			if len(fields) == 2 {
				switch strings.ToLower(fields[0]) {
				case "r":
					err = runAVRestore(fields[1])
				case "d":
					err = runAVDelete(fields[1])
				}
			}
		}
	case "av:detections":
		var engine *AVEngine
		engine, err = OpenAVEngine()
		if err == nil {
			dets := engine.RecentDetections(50)
			if len(dets) == 0 {
				fmt.Println("  No detections logged.")
			}
			for _, det := range dets {
				fmt.Printf("  %s  %s  %s\n", det.Time.Local().Format("2006-01-02 15:04"), det.Name, det.Path)
			}
		}
	default:
		err = runAVStatus()
	}
	if err != nil {
		fmt.Println("  [XX] " + err.Error())
	}
	fmt.Print("\n  Press Enter to return. ")
	_, _ = reader.ReadString('\n')
}

func (a *App) printPlainHeader() {
	fmt.Print("\x1b[2J\x1b[H")
	fmt.Println()
	fmt.Println("  +------------------------------------------------------------+")
	fmt.Println("  |             C I T A D E L   P R O T E C T I O N            |")
	fmt.Println("  |       Defender scans + guard + continuous monitor          |")
	fmt.Println("  +------------------------------------------------------------+")
	fmt.Println()

	admin := "No (some actions need Run as administrator)"
	if a.isAdmin {
		admin = "Yes"
	}
	fmt.Println("    Admin rights ... " + admin)

	if a.mon != nil {
		s := a.mon.Snapshot()
		state := "starting"
		if s.Running {
			state = "ACTIVE"
		}
		if !s.Supported {
			state = "unavailable"
		}
		fmt.Printf("    Monitor ........ %s   alerts %d   threat %s\n", state, s.AlertTotal, s.Level.String())
		if s.Err != "" {
			fmt.Println("    Telemetry ...... " + s.Err)
		}
	}
	if a.guard != nil {
		s := a.guard.Snapshot()
		state := "starting"
		switch {
		case !s.Supported && !s.Started.IsZero():
			state = "unavailable"
		case s.Paused:
			state = "paused"
		case s.Running && s.Stats.Checks > 0:
			state = s.Verdict.String()
		case s.Running:
			state = "checking"
		}
		fmt.Printf("    Guard .......... %s   checks %d   issues %d\n", state, s.Stats.Checks, len(s.Issues))
	}
	note := "Guard continues after the console closes."
	if a.settingsLoaded && !a.settings.GuardAfterClose {
		note = "Guard stops with the console."
	} else if a.guard != nil && a.guard.Snapshot().Paused {
		note = "Guard paused; stops with the console."
	}
	fmt.Println("    " + note)
	fmt.Println()
}

func (a *App) plainNetwork(reader *bufio.Reader) {
	scanCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	fmt.Println()
	fmt.Println("  Scanning the local network...")
	snap, err := discoverNetwork(scanCtx)
	cancel()
	if err != nil {
		fmt.Println("  Network scan failed: " + err.Error())
		fmt.Print("  Press Enter to return. ")
		_, _ = reader.ReadString('\n')
		return
	}
	a.netSnap = *snap
	for {
		fmt.Print("\x1b[2J\x1b[H")
		fmt.Println()
		fmt.Println("  CITADEL PROTECTION - NETWORK CONTROL")
		fmt.Println("  Scope: traffic between this PC and each device. Controls are reversible.")
		fmt.Println()
		if len(snap.Devices) == 0 {
			fmt.Println("  No devices found on the local subnet.")
		}
		for i, d := range snap.Devices {
			flag := ""
			if d.Gateway {
				flag += " gateway"
			}
			if d.Self {
				flag += " this-pc"
			}
			if d.Blocked {
				flag += " BLOCKED"
			}
			if d.Limited {
				flag += " LIMITED"
			}
			fmt.Printf("  [%2d] %-15s %-17s %-10s %s%s\n", i+1, d.IP, d.MAC, d.State, d.Interface, flag)
		}
		fmt.Println()
		fmt.Printf("  Subnets: %s\n", strings.Join(snap.Subnets, ", "))
		if len(snap.Errors) > 0 {
			fmt.Println("  Notice: " + snap.Errors[0])
		}
		fmt.Print("  Device number (Enter to return): ")
		line, rerr := reader.ReadString('\n')
		if rerr != nil {
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return
		}
		n, err := strconv.Atoi(line)
		if err != nil || n < 1 || n > len(snap.Devices) {
			continue
		}
		d := snap.Devices[n-1]
		fmt.Println()
		fmt.Printf("  %s  %s\n", d.IP, d.MAC)
		fmt.Printf("  State %s   Interface %s\n", d.State, d.Interface)
		host := d.Hostname
		if host == "" {
			host = "(unresolved)"
		}
		fmt.Printf("  Hostname %s\n", host)
		fmt.Printf("  Firewall %v   Bandwidth limit %v", d.Blocked, d.Limited)
		if d.Limited {
			fmt.Printf(" (%d Mbps)", d.LimitMbps)
		}
		fmt.Println()
		fmt.Println("  [P] ping  [B] block  [U] allow  [L] limit 1M  [N] no-limit  Enter back")
		fmt.Print("  Action: ")
		actionLine, rerr := reader.ReadString('\n')
		if rerr != nil {
			return
		}
		actionLine = strings.ToLower(strings.TrimSpace(actionLine))
		if actionLine == "" {
			continue
		}
		action := ""
		mbps := 0
		switch actionLine {
		case "p":
			action = "ping"
		case "b":
			action = "block"
		case "u":
			action = "allow"
		case "l":
			action, mbps = "limit", 1
		case "n":
			action = "unlimit"
		default:
			continue
		}
		if !isLocalDeviceIP(d.IP) {
			fmt.Println("  Controls are private-LAN only.")
			fmt.Print("  Press Enter to continue. ")
			_, _ = reader.ReadString('\n')
			continue
		}
		if d.Self && action != "ping" {
			fmt.Println("  Local machine selected; choose another device.")
			fmt.Print("  Press Enter to continue. ")
			_, _ = reader.ReadString('\n')
			continue
		}
		if action != "ping" && !a.isAdmin {
			fmt.Println("  Admin rights needed for firewall/QoS changes.")
			fmt.Print("  Press Enter to continue. ")
			_, _ = reader.ReadString('\n')
			continue
		}
		if action == "block" || action == "limit" {
			fmt.Printf("  Type YES to confirm %s for %s: ", action, d.IP)
			confirm, _ := reader.ReadString('\n')
			if !strings.EqualFold(strings.TrimSpace(confirm), "YES") {
				fmt.Println("  Canceled.")
				fmt.Print("  Press Enter to continue. ")
				_, _ = reader.ReadString('\n')
				continue
			}
		}
		actCtx, actCancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := controlNetwork(actCtx, action, d.IP, mbps)
		actCancel()
		fmt.Println()
		if err != nil {
			fmt.Println("  " + err.Error())
		} else {
			fmt.Println("  " + strings.TrimSpace(out))
		}
		applied := err == nil && strings.HasPrefix(strings.TrimSpace(out), "[OK]")
		if applied && (action == "block" || action == "allow") {
			snap.Devices[n-1].Blocked = action == "block"
		}
		if applied && (action == "limit" || action == "unlimit") {
			snap.Devices[n-1].Limited = action == "limit"
			snap.Devices[n-1].LimitMbps = mbps
		}
		fmt.Print("  Press Enter to continue. ")
		_, _ = reader.ReadString('\n')
	}
}

func (a *App) plainWifi(reader *bufio.Reader) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fmt.Println()
	fmt.Println("  Reading Wi-Fi sources...")
	snap, err := scanWifi(ctx)
	if err != nil {
		fmt.Println("  Wi-Fi scan failed: " + err.Error())
		fmt.Print("  Press Enter to return. ")
		_, _ = reader.ReadString('\n')
		return
	}
	makeWifiSnapshot(snap)
	a.wifiSnap = *snap
	for {
		fmt.Print("\x1b[2J\x1b[H")
		fmt.Println()
		fmt.Println("  CITADEL PROTECTION - WI-FI SOURCES (read-only)")
		fmt.Println()
		if len(snap.Networks) == 0 {
			fmt.Println("  No visible Wi-Fi networks.")
		}
		for i, n := range snap.Networks {
			mark := " "
			if n.Connected {
				mark = "@"
			} else if n.Saved {
				mark = "*"
			}
			fmt.Printf("  [%2d] %s %-24s %3d%%  ch%-4d %-5s\n",
				i+1, mark, n.SSID, wifiSignal(n), wifiChannel(n), shortSecurity(n))
		}
		fmt.Println()
		fmt.Printf("  Interface service: %s\n", a.fallbackWifiService())
		fmt.Print("  Source number (Enter to return): ")
		line, rerr := reader.ReadString('\n')
		if rerr != nil {
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return
		}
		n, err := strconv.Atoi(line)
		if err != nil || n < 1 || n > len(snap.Networks) {
			continue
		}
		w := snap.Networks[n-1]
		fmt.Println()
		for _, ln := range a.wifiDetailLines(w) {
			fmt.Println("  " + ln.Text)
		}
		assessment, _ := securityAssessment(w)
		fmt.Println()
		fmt.Println("  " + assessment)
		fmt.Print("  Press Enter to return to the list. ")
		_, _ = reader.ReadString('\n')
	}
}

func (a *App) plainStatus(reader *bufio.Reader) {
	read := func() string {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		snap, err := readDefenderStatus(ctx)
		if err != nil {
			a.statusErr = err.Error()
			return "Status read failed: " + err.Error()
		}
		a.applyStatusSnapshot(snap)
		return ""
	}
	msg := read()

	for {
		fmt.Print("\x1b[2J\x1b[H")
		fmt.Println()
		fmt.Println("  CITADEL PROTECTION - PROTECTION STATUS")
		fmt.Println()
		toggles := a.statusSnap.Toggles
		if len(toggles) == 0 {
			fmt.Println("  Defender status is unavailable.")
			if a.statusSnap.Err != "" {
				fmt.Println("  " + a.statusSnap.Err)
			}
		}
		for i, d := range toggles {
			state := "ON"
			if !d.Supported {
				state = "--"
			} else if !d.On {
				state = "OFF"
			}
			fmt.Printf("  [%2d]  %-32s %s\n", i+1, d.Label, state)
		}
		fmt.Println()
		if a.statusSnap.Signature != "" {
			age := "(current)"
			if a.statusSnap.SignatureAge > 3 {
				age = fmt.Sprintf("(%.0f days old)", a.statusSnap.SignatureAge)
			}
			fmt.Printf("  Signatures: %s  %s\n", a.statusSnap.Signature, age)
		}
		if a.statusSnap.QuickScan != "" {
			fmt.Println("  Last quick scan: " + a.statusSnap.QuickScan)
		}
		if a.statusSnap.Tamper {
			fmt.Println("  Tamper Protection is on; Windows may refuse changes.")
		}
		fmt.Println("  Admin: " + yesNo(a.isAdmin))
		if msg != "" {
			fmt.Println()
			fmt.Println("  " + msg)
		}
		fmt.Println()
		fmt.Println("  Turning a setting off leaves this PC less protected.")
		fmt.Print("  Number to toggle (R refresh, Enter back): ")
		line, rerr := reader.ReadString('\n')
		if rerr != nil {
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return
		}
		if strings.EqualFold(line, "r") {
			msg = read()
			continue
		}
		n, err := strconv.Atoi(line)
		if err != nil || n < 1 || n > len(toggles) {
			continue
		}
		d := toggles[n-1]
		if !d.Supported {
			msg = d.Label + " is not reported by Defender on this PC."
			continue
		}
		if !a.isAdmin {
			msg = "Administrator rights are required to change protection."
			continue
		}
		enable := !d.On
		if !enable {
			fmt.Printf("  Type OFF to turn off %s: ", d.Label)
			confirm, cerr := reader.ReadString('\n')
			if cerr != nil {
				return
			}
			if !strings.EqualFold(strings.TrimSpace(confirm), "OFF") {
				msg = "Cancelled."
				continue
			}
		}
		actCtx, actCancel := context.WithTimeout(context.Background(), 50*time.Second)
		note, snap, serr := a.applyDefenseChange(actCtx, d.ID, enable)
		actCancel()
		if snap != nil {
			a.applyStatusSnapshot(snap)
		}
		if serr != nil {
			if note != "" {
				msg = cleanNotice(note)
			} else {
				msg = serr.Error()
			}
			continue
		}
		msg = cleanNotice(note)
	}
}

// fallbackWifiService returns the Wi-Fi service name for the plain fallback.
func (a *App) fallbackWifiService() string {
	if a.wifiSnap.WifiService == "" {
		return "unknown"
	}
	return a.wifiSnap.WifiService
}

func (a *App) plainGuard(reader *bufio.Reader) {
	if a.guard == nil {
		a.startGuard()
	}
	for {
		s := GuardSnapshot{}
		if a.guard != nil {
			s = a.guard.Snapshot()
		}
		fmt.Print("\x1b[2J\x1b[H")
		fmt.Println()
		fmt.Println("  CITADEL PROTECTION - BACKGROUND PROTECTION GUARD")
		fmt.Println()
		state := "starting"
		switch {
		case !s.Supported && !s.Started.IsZero():
			state = "unavailable"
		case s.Paused:
			state = "paused"
		case s.Running && s.Stats.Checks > 0:
			state = "ACTIVE"
		case s.Running:
			state = "checking"
		}
		fmt.Printf("  State: %s   Verdict: %s   Checks: %d   Issues: %d\n",
			state, s.Verdict.String(), s.Stats.Checks, len(s.Issues))
		if !s.Stats.LastCheck.IsZero() {
			fmt.Printf("  Last check: %s ago (%s)\n",
				shortSpan(time.Since(s.Stats.LastCheck)),
				s.Stats.LastDuration.Round(time.Millisecond))
		}
		fmt.Println()
		for _, c := range s.Checks {
			fmt.Printf("    %-28s %s\n", c.Label, c.Text)
		}
		if len(s.Events) > 0 {
			fmt.Println()
			fmt.Println("  Last event: " + s.Events[0].Text)
		}
		if s.Err != "" {
			fmt.Println()
			fmt.Println("  " + s.Err)
		}
		fmt.Println()
		fmt.Println("  R re-check   P pause/resume   Enter back")
		fmt.Print("  Action: ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "r":
			before := s.Stats.Checks
			fmt.Print("  Checking protection now...")
			a.refreshGuard()
			deadline := time.Now().Add(guardTimeout + 5*time.Second)
			for time.Now().Before(deadline) {
				time.Sleep(150 * time.Millisecond)
				if a.guard == nil || a.guard.Snapshot().Stats.Checks > before {
					break
				}
			}
		case "p":
			a.toggleGuard(0)
		case "":
			return
		default:
			return
		}
	}
}

func (a *App) plainMonitor(reader *bufio.Reader) {
	entered := make(chan struct{})
	go func() {
		_, _ = reader.ReadString('\n')
		close(entered)
	}()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		fmt.Print("\x1b[2J\x1b[H")
		fmt.Println()
		fmt.Println("  CITADEL PROTECTION - REAL-TIME THREAT DETECTION")
		fmt.Println()
		s := a.mon.Snapshot()
		fmt.Printf("  State: %v   Polls: %d   Events: %d   Alerts: %d\n",
			s.Running, s.Stats.Polls, s.Stats.Events, s.AlertTotal)
		fmt.Printf("  Threat: %s   Processes: %d   Connections: %d\n",
			s.Level.String(), s.Stats.Processes, s.Stats.Connections)
		fmt.Println("  " + s.SourceLine)
		if s.Err != "" {
			fmt.Println("  Notice: " + s.Err)
		}
		fmt.Println()
		if len(s.Alerts) == 0 {
			fmt.Println("  No indicators of compromise detected.")
		} else {
			fmt.Println("  Alerts (newest first):")
			for i, al := range s.Alerts {
				if i >= 18 {
					break
				}
				fmt.Printf("   %s  %-8s %-8s %s\n", al.Time.Format("15:04:05"), al.Sev.String(), al.Source, al.Text)
			}
		}
		fmt.Println()
		fmt.Println("  Press Enter to return to the menu.")
		select {
		case <-entered:
			return
		case <-ticker.C:
		}
	}
}
