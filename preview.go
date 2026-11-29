package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

type previewFrame struct {
	label      string
	t          float64
	state      appState
	avScreen   avView
	path       string
	sel        int
	capability string
}

func htmlChar(ch rune) string {
	switch ch {
	case '&':
		return "&amp;"
	case '<':
		return "&lt;"
	case '>':
		return "&gt;"
	case '"':
		return "&quot;"
	}
	return string(ch)
}

func colorKey(col rgb) string {
	r, g, b := quant(col.r), quant(col.g), quant(col.b)
	if r == 0 && g == 0 && b == 0 {
		return ""
	}
	return fmt.Sprintf("%d;%d;%d", r, g, b)
}

func writePreview(path string) error {
	// Keep preview generation from touching the user's real AV state.
	previewState, err := os.MkdirTemp("", "citadel-preview-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(previewState)
	oldLocal, hadLocal := os.LookupEnv("LOCALAPPDATA")
	if err := os.Setenv("LOCALAPPDATA", previewState); err != nil {
		return err
	}
	defer func() {
		if hadLocal {
			_ = os.Setenv("LOCALAPPDATA", oldLocal)
		} else {
			_ = os.Unsetenv("LOCALAPPDATA")
		}
	}()

	a := NewApp()
	a.isAdmin = true
	a.monStarted = true
	a.mon = &Monitor{}
	now := time.Now()
	a.monSnap = MonSnapshot{
		Running:   true,
		Supported: true,
		Started:   now.Add(-2*time.Minute - 17*time.Second),
		Alerts: []Alert{
			{Time: now.Add(-38 * time.Second), Sev: sevHigh, Source: "network", Text: "203.0.113.44:4444 (common C2 listener) by powershell.exe"},
			{Time: now.Add(-1*time.Minute - 12*time.Second), Sev: sevMedium, Source: "process", Text: "update_helper.exe running from a user-writable path"},
			{Time: now.Add(-2*time.Minute - 4*time.Second), Sev: sevLow, Source: "canary", Text: "Decoy honeytoken is intact"},
		},
		AlertTotal: 3,
		Level:      sevHigh,
		Stats: MonStats{
			Polls:       12,
			Events:      48,
			Processes:   257,
			Connections: 41,
			LastPoll:    now.Add(-2 * time.Second),
		},
		SourceLine: "Sources: log ok proc ok net ok def ok canary ok",
	}

	a.netSnap = NetSnapshot{
		Time:    now,
		Subnets: []string{"192.168.4.0/24"},
		Gateway: "192.168.4.1",
		Devices: []NetDevice{
			{IP: "192.168.4.1", MAC: "74:b6:b6:9f:c7:ed", State: "Reachable", Interface: "Wi-Fi", Gateway: true},
			{IP: "192.168.4.30", MAC: "08:bf:b8:49:02:eb", State: "Local", Interface: "Wi-Fi", Self: true},
			{IP: "192.168.4.42", MAC: "00:17:88:a2:9a:ec", State: "Reachable", Interface: "Wi-Fi", Blocked: true, Hostname: "kids-tablet"},
			{IP: "192.168.4.57", MAC: "30:57:8e:cf:c5:44", State: "Stale", Interface: "Wi-Fi", Limited: true, LimitMbps: 1},
			{IP: "192.168.4.61", MAC: "08:bf:b8:49:02:ec", State: "Reachable", Interface: "Wi-Fi", Hostname: "office-printer"},
			{IP: "192.168.4.72", MAC: "a4:83:e7:11:22:33", State: "Stale", Interface: "Wi-Fi"},
			{IP: "192.168.4.88", MAC: "d8:3a:dd:44:55:66", State: "Reachable", Interface: "Wi-Fi"},
			{IP: "192.168.4.101", MAC: "f0:18:98:77:88:99", State: "Stale", Interface: "Wi-Fi"},
		},
	}
	a.netSel = 2
	a.netLast = now.Add(-12 * time.Second)
	a.netStatus = "8 devices found"

	a.wifiSnap = WifiSnapshot{
		Time:        now,
		Available:   true,
		WifiService: "running",
		Profiles:    []string{"Morgans", "Cafe Guest"},
		Networks: []WifiNetwork{
			{SSID: "Morgans", Auth: "WPA2-Personal", Encryption: "CCMP", NetworkType: "Infrastructure", Saved: true, Connected: true,
				BSSIDs: []WifiBSSID{{BSSID: "30:57:8e:cf:c5:44", Signal: 78, Radio: "802.11n", Channel: 6}}},
			{SSID: "HomeNet-5G", Auth: "WPA3-Personal", Encryption: "CCMP", NetworkType: "Infrastructure",
				BSSIDs: []WifiBSSID{{BSSID: "ac:84:c6:11:22:33", Signal: 61, Radio: "802.11ax", Channel: 149}}},
			{SSID: "Cafe Guest", Auth: "Open", Encryption: "None", NetworkType: "Infrastructure",
				BSSIDs: []WifiBSSID{{BSSID: "e4:95:6e:aa:bb:cc", Signal: 47, Radio: "802.11n", Channel: 11}}},
			{SSID: "Neighbor", Auth: "WPA2-Personal", Encryption: "TKIP", NetworkType: "Infrastructure", Hidden: true,
				BSSIDs: []WifiBSSID{{BSSID: "60:38:e0:dd:ee:ff", Signal: 34, Radio: "802.11n", Channel: 1}}},
		},
		Interfaces: []WifiInterface{{
			Name: "Wi-Fi", State: "connected", SSID: "Morgans", BSSID: "30:57:8e:cf:c5:44",
			Signal: "78%", Radio: "802.11n", Auth: "WPA2-Personal", Cipher: "CCMP",
			Channel: "6", RxRate: "144", TxRate: "144",
		}},
		IPConfig: []IPConfig{{Alias: "Wi-Fi", IPv4: "192.168.4.30", Prefix: 24, Gateway: "192.168.4.1", DNS: []string{"1.1.1.1", "8.8.8.8"}}},
	}
	a.wifiSel = 0
	a.wifiLast = now.Add(-5 * time.Second)
	a.wifiStatus = "4 networks 2 saved  current Morgans"

	a.statusSnap = defenderStatus{
		Time:         now.Add(-3 * time.Second),
		Available:    true,
		Antivirus:    true,
		Tamper:       true,
		Signature:    now.Add(-6 * time.Hour).Format("2006-01-02 15:04"),
		SignatureAge: 0.3,
		QuickScan:    now.Add(-7 * time.Hour).Format("2006-01-02 15:04"),
		Toggles: buildDefenseToggles(map[string]bool{
			"realtime":  true,
			"behavior":  true,
			"ioav":      true,
			"nis":       true,
			"script":    true,
			"removable": false,
			"archive":   true,
			"cloud":     true,
		}, true, true),
	}
	a.statusSel = 5
	a.statusLast = a.statusSnap.Time

	guardVerdict, guardChecks, guardIssues := evaluateGuard(&a.statusSnap)
	a.guardSnap = GuardSnapshot{
		Running:   true,
		Supported: true,
		Started:   now.Add(-42 * time.Minute),
		Verdict:   guardVerdict,
		Checks:    guardChecks,
		Issues:    guardIssues,
		Events: []GuardEvent{
			{Time: now.Add(-9 * time.Second), Sev: sevLow, Text: "Background guard active: " + guardVerdict.String()},
		},
		EventTotal: 1,
		Stats: GuardStats{
			Checks:       84,
			LastCheck:    now.Add(-9 * time.Second),
			LastDuration: 412 * time.Millisecond,
			NextCheck:    now.Add(21 * time.Second),
		},
		Status: a.statusSnap,
	}

	// A few representative findings make the detections frame show the
	// severity/category columns without scanning anything on the build machine.
	if engine, err := a.ensureAV(); err == nil {
		engine.recent = []AVIDetection{
			{
				Time: now.Add(-2 * time.Minute), Path: `C:\Users\Public\Downloads\invoice.pdf`,
				SHA256: strings.Repeat("a", 64), Size: 184320, Kind: "pdf",
				Name: "Suspicious PDF", Reason: "embedded PDF JavaScript; PDF launch or remote-action entry",
				Score: 80, Category: "document", Severity: "high", Source: "scan",
			},
			{
				Time: now.Add(-6 * time.Minute), Path: `C:\Users\Public\Downloads\update.ps1`,
				SHA256: strings.Repeat("b", 64), Size: 2048, Kind: "script",
				Name: "Suspicious PowerShell", Reason: "base64-encoded command payload; dynamic expression evaluation (IEX/Invoke-Expression)",
				Score: 65, Category: "script", Severity: "medium", Source: "realtime",
			},
			{
				Time: now.Add(-11 * time.Minute), Path: `C:\Users\Public\Downloads\delivery.zip`,
				SHA256: strings.Repeat("c", 64), Size: 40960, Kind: "archive",
				Name: "Archive: setup.exe", Reason: "member setup.exe: SHA-256 signature match (archive container)",
				Category: "archive", Severity: "high", Source: "scan",
			},
			{
				Time: now.Add(-18 * time.Minute), Path: `C:\Users\Public\eicar.com`,
				SHA256: strings.Repeat("d", 64), Size: 68, Kind: "hash",
				Name: "EICAR-Test-File", Reason: "SHA-256 signature match",
				Category: "test", Severity: "test", Source: "scan", Quarantined: true,
			},
		}
	}

	frames := []previewFrame{
		{label: "waterfall", t: 1.2, state: stMenu},
		{label: "waterfall + eye", t: 2.6, state: stMenu},
		{label: "eye open", t: 4.6, state: stMenu},
		{label: "wordmark / dissolve", t: 7.2, state: stMenu},
		{label: "panel morph", t: 9.4, state: stMenu},
		{label: "main menu - categories", t: 11.0, state: stMenu},
		{label: "scans category", t: 11.0, state: stMenu, path: "scans"},
		{label: "scans category - scrolled", t: 11.0, state: stMenu, path: "scans", sel: 15},
		{label: "planned capability", t: 11.0, state: stOut, capability: "Port scan"},
		{label: "protection category", t: 11.0, state: stMenu, path: "protection"},
		{label: "background guard", t: 11.0, state: stGuard},
		{label: "real-time monitor", t: 11.0, state: stMon},
		{label: "network control", t: 11.0, state: stNet},
		{label: "device detail", t: 11.0, state: stNetDetail},
		{label: "wifi sources", t: 11.0, state: stWifi},
		{label: "wifi detail", t: 11.0, state: stWifiDetail},
		{label: "protection status", t: 11.0, state: stStatus},
		{label: "audit and tools category", t: 11.0, state: stMenu, path: "audit"},
		{label: "citadel antivirus category", t: 11.0, state: stMenu, path: "av", sel: 5},
		{label: "citadel antivirus status", t: 11.0, state: stAV, avScreen: avViewStatus},
		{label: "citadel antivirus signatures", t: 11.0, state: stAV, avScreen: avViewSignatures},
		{label: "citadel antivirus quarantine", t: 11.0, state: stAV, avScreen: avViewQuarantine},
		{label: "citadel antivirus detections", t: 11.0, state: stAV, avScreen: avViewDetections},
		{label: "settings", t: 11.0, state: stMenu, path: "settings"},
	}

	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>Citadel Protection " + appVersion + " - frames</title>")
	b.WriteString("<style>body{background:#05080a;color:#d8fff3;font-family:'Cascadia Mono','Consolas',monospace;margin:20px}")
	b.WriteString("h1{font-size:22px;letter-spacing:4px;color:#7fffd4;margin:0 0 6px}h2{font-size:14px;color:#8fb;margin:0 0 8px;font-weight:normal}")
	b.WriteString(".grid{display:grid;grid-template-columns:repeat(2,max-content);gap:18px}")
	b.WriteString(".frame{border:1px solid #14483f;background:#000;padding:10px 12px;box-shadow:0 0 24px #0b2b2555}")
	b.WriteString(".meta{font-size:11px;color:#4e8f82;margin-bottom:6px;letter-spacing:1px}")
	b.WriteString("pre{margin:0;font:13px/1 'Cascadia Mono','Consolas',monospace;white-space:pre}")
	b.WriteString("</style></head><body><h1>CITADEL PROTECTION</h1><h2>Renderer preview - actual Go cell output</h2><div class=\"grid\">")
	b.WriteString("</div></body></html>")

	// Rebuild the document around the frame blocks.
	head := b.String()
	var body strings.Builder
	for _, f := range frames {
		a.state = f.state
		a.avScreen = f.avScreen
		a.menuPath = f.path
		a.sel = f.sel
		a.menuScroll = 0
		a.panelInit = false
		a.exitT = 1e9
		if f.capability != "" {
			a.showCapability(f.capability)
		}
		if f.state == stMenu && f.path != "" {
			a.ensureMenuVisible()
		}
		if f.state == stNetDetail {
			a.netSel = 2
		} else {
			a.netSel = 0
		}
		a.wifiSel = 0
		if f.t >= uiStart {
			a.buildPanel(f.t)
		} else {
			a.grid = [screenH][screenW]rune{}
			a.kind = [screenH][screenW]byte{}
		}
		body.WriteString("<div class=\"frame\"><div class=\"meta\">")
		body.WriteString(f.label)
		body.WriteString(fmt.Sprintf("  t=%.1fs", f.t))
		body.WriteString("</div><pre>")

		for r := 0; r < screenH; r++ {
			last := ""
			open := false
			for c := 0; c < screenW; c++ {
				ch, col := a.cell(c, r, f.t)
				if ch == 0 {
					ch = ' '
				}
				key := colorKey(col)
				if ch != ' ' && key != "" && key != last {
					if open {
						body.WriteString("</span>")
					}
					body.WriteString("<span style=\"color:rgb(" + key + ")\">")
					open = true
					last = key
				}
				body.WriteString(htmlChar(ch))
			}
			if open {
				body.WriteString("</span>")
			}
			body.WriteString("\n")
		}
		body.WriteString("</pre></div>")
	}

	doc := strings.Replace(head, "</div></body></html>", body.String()+"</div></body></html>", 1)
	return os.WriteFile(path, []byte(doc), 0644)
}
