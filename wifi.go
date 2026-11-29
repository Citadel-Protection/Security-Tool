package main

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	wifiSSIDRe  = regexp.MustCompile(`(?i)^\s*SSID\s+\d+\s*:\s*(.*)$`)
	wifiBSSIDRe = regexp.MustCompile(`(?i)^\s*BSSID\s+\d+\s*:\s*(.*)$`)
)

func normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

func splitKV(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	i := strings.Index(line, ":")
	if i <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(line[:i])
	v := strings.TrimSpace(line[i+1:])
	if k == "" {
		return "", "", false
	}
	return k, v, true
}

func normalizeMAC(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.ReplaceAll(s, "-", ":")
	return s
}

func parsePercent(s string) int {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "%"); i > 0 {
		s = s[:i]
	}
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func parseIntLoose(s string) int {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if b.Len() > 0 {
			break
		}
	}
	n, _ := strconv.Atoi(b.String())
	return n
}

func parseNetshNetworks(raw string) []WifiNetwork {
	lines := strings.Split(normalizeNewlines(raw), "\n")
	var nets []WifiNetwork
	var cur *WifiNetwork
	var bss *WifiBSSID

	for _, line := range lines {
		line = strings.TrimRight(line, " \t")
		if m := wifiSSIDRe.FindStringSubmatch(line); m != nil {
			ssid := strings.TrimSpace(m[1])
			hidden := ssid == ""
			if hidden {
				ssid = "(hidden)"
			}
			nets = append(nets, WifiNetwork{SSID: ssid, Hidden: hidden})
			cur = &nets[len(nets)-1]
			bss = nil
			continue
		}
		if cur == nil {
			continue
		}
		if m := wifiBSSIDRe.FindStringSubmatch(line); m != nil {
			cur.BSSIDs = append(cur.BSSIDs, WifiBSSID{BSSID: normalizeMAC(m[1])})
			bss = &cur.BSSIDs[len(cur.BSSIDs)-1]
			continue
		}
		k, v, ok := splitKV(line)
		if !ok {
			continue
		}
		kl := strings.ToLower(k)
		switch {
		case strings.Contains(kl, "network type"):
			cur.NetworkType = v
		case strings.Contains(kl, "authentication"):
			cur.Auth = v
		case strings.Contains(kl, "encryption"):
			cur.Encryption = v
		case bss != nil && strings.Contains(kl, "signal"):
			bss.Signal = parsePercent(v)
		case bss != nil && strings.Contains(kl, "radio"):
			bss.Radio = v
		case bss != nil && strings.Contains(kl, "channel") && !strings.Contains(kl, "utilization"):
			bss.Channel = parseIntLoose(v)
		case bss != nil && kl == "band":
			bss.Band = v
		}
	}
	return nets
}

func parseNetshInterfaces(raw string) []WifiInterface {
	lines := strings.Split(normalizeNewlines(raw), "\n")
	var out []WifiInterface
	var cur *WifiInterface
	for _, line := range lines {
		k, v, ok := splitKV(line)
		if !ok {
			continue
		}
		kl := strings.ToLower(k)
		if kl == "name" {
			out = append(out, WifiInterface{Name: v})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			continue
		}
		switch {
		case kl == "state":
			cur.State = v
		case kl == "ssid":
			cur.SSID = v
		case strings.HasSuffix(kl, "bssid"):
			cur.BSSID = normalizeMAC(v)
		case strings.Contains(kl, "signal"):
			cur.Signal = v
		case strings.Contains(kl, "radio type"):
			cur.Radio = v
		case kl == "authentication":
			cur.Auth = v
		case kl == "cipher":
			cur.Cipher = v
		case strings.Contains(kl, "channel"):
			cur.Channel = v
		case kl == "band":
			cur.Band = v
		case strings.Contains(kl, "receive rate"):
			cur.RxRate = v
		case strings.Contains(kl, "transmit rate"):
			cur.TxRate = v
		}
	}
	return out
}

func parseNetshProfiles(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(normalizeNewlines(raw), "\n") {
		k, v, ok := splitKV(line)
		if !ok || v == "" {
			continue
		}
		kl := strings.ToLower(k)
		if !strings.Contains(kl, "profile") {
			continue
		}
		if strings.Contains(strings.ToLower(v), "there are") {
			continue
		}
		if seen[strings.ToLower(v)] {
			continue
		}
		seen[strings.ToLower(v)] = true
		out = append(out, v)
	}
	return out
}

func makeWifiSnapshot(raw *WifiSnapshot) {
	raw.Networks = parseNetshNetworks(raw.RawNetworks)
	raw.Interfaces = parseNetshInterfaces(raw.RawInterfaces)
	raw.Profiles = parseNetshProfiles(raw.RawProfiles)

	// A hidden network does not carry an SSID in the scan list. If its BSSID
	// matches the connected interface, adopt the interface's SSID so the
	// connected and saved markers still work.
	connectedSSID := ""
	connectedBSSID := ""
	for _, i := range raw.Interfaces {
		if strings.EqualFold(i.State, "connected") && i.SSID != "" {
			connectedSSID = i.SSID
			connectedBSSID = i.BSSID
			break
		}
	}
	if connectedSSID != "" {
		for i := range raw.Networks {
			n := &raw.Networks[i]
			if !n.Hidden {
				continue
			}
			match := false
			for _, b := range n.BSSIDs {
				if connectedBSSID != "" && strings.EqualFold(b.BSSID, connectedBSSID) {
					match = true
					break
				}
			}
			if match || (connectedBSSID == "" && len(raw.Networks) == 1) {
				n.SSID = connectedSSID
				n.Hidden = false
				break
			}
		}
	}

	profiles := map[string]bool{}
	for _, p := range raw.Profiles {
		profiles[strings.ToLower(p)] = true
	}
	connected := map[string]bool{}
	for _, i := range raw.Interfaces {
		if strings.EqualFold(i.State, "connected") && i.SSID != "" {
			connected[strings.ToLower(i.SSID)] = true
		}
	}
	for i := range raw.Networks {
		n := &raw.Networks[i]
		n.Saved = profiles[strings.ToLower(n.SSID)]
		n.Connected = connected[strings.ToLower(n.SSID)]
	}
	sort.SliceStable(raw.Networks, func(i, j int) bool {
		a, b := raw.Networks[i], raw.Networks[j]
		if a.Connected != b.Connected {
			return a.Connected
		}
		sa, sb := wifiSignal(a), wifiSignal(b)
		if sa != sb {
			return sa > sb
		}
		return a.SSID < b.SSID
	})
}

func wifiSignal(n WifiNetwork) int {
	best := 0
	for _, b := range n.BSSIDs {
		if b.Signal > best {
			best = b.Signal
		}
	}
	return best
}

func wifiChannel(n WifiNetwork) int {
	best := 0
	for _, b := range n.BSSIDs {
		if b.Signal >= best && b.Channel > 0 {
			best = b.Signal
		}
	}
	for _, b := range n.BSSIDs {
		if b.Signal == best && b.Channel > 0 {
			return b.Channel
		}
	}
	return 0
}

func wifiRadio(n WifiNetwork) string {
	best := -1
	radio := ""
	for _, b := range n.BSSIDs {
		if b.Signal > best {
			best = b.Signal
			radio = b.Radio
		}
	}
	return radio
}

func wifiBandFor(n WifiNetwork, ch int) string {
	best := -1
	band := ""
	for _, b := range n.BSSIDs {
		if b.Band != "" && b.Signal > best {
			best = b.Signal
			band = b.Band
		}
	}
	if band != "" {
		return band
	}
	return wifiBand(ch)
}

func wifiBand(ch int) string {
	if ch <= 0 {
		return "unknown"
	}
	if ch <= 14 {
		return "2.4 GHz"
	}
	if ch >= 32 && ch <= 196 {
		return "5 GHz"
	}
	return "unknown"
}

func shortSecurity(n WifiNetwork) string {
	a := strings.ToLower(n.Auth)
	switch {
	case strings.Contains(a, "wpa3"):
		return "WPA3"
	case strings.Contains(a, "wpa2"):
		return "WPA2"
	case strings.Contains(a, "wpa"):
		return "WPA"
	case strings.Contains(a, "wep"):
		return "WEP"
	case strings.Contains(a, "open") || a == "":
		return "OPEN"
	}
	return strings.ToUpper(truncRunes(n.Auth, 4))
}

func securityAssessment(n WifiNetwork) (string, byte) {
	a := strings.ToLower(n.Auth)
	e := strings.ToLower(n.Encryption)
	switch {
	case strings.Contains(a, "wpa3"):
		return "STRONG - WPA3", 7
	case strings.Contains(a, "wpa2"):
		return "GOOD - WPA2", 7
	case strings.Contains(a, "wep") || strings.Contains(e, "wep"):
		return "WEAK - WEP is broken", 10
	case strings.Contains(a, "wpa"):
		return "LEGACY - upgrade to WPA2/3", 12
	case strings.Contains(a, "open") || a == "":
		return "OPEN - no encryption", 10
	}
	return "UNKNOWN security", 12
}

func (a *App) openWifi() {
	a.state = stWifi
	a.netPendingKey = ""
	a.wifiSel = 0
	a.wifiScroll = 0
	a.refreshWifi()
}

func (a *App) refreshWifi() {
	if a.wifiLoading {
		return
	}
	a.wifiLoading = true
	a.wifiStatus = "Scanning visible Wi-Fi networks..."
	a.wifiErr = ""
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		snap, err := scanWifi(ctx)
		a.wifiCh <- wifiMsg{snap: snap, err: err}
	}()
}

func (a *App) applyWifiSnapshot(s *WifiSnapshot) {
	makeWifiSnapshot(s)
	selSSID := ""
	if n, ok := a.selectedWifi(); ok {
		selSSID = n.SSID
	}
	a.wifiSnap = *s
	a.wifiLoading = false
	a.wifiLast = time.Now()
	if len(s.Errors) > 0 {
		a.wifiErr = s.Errors[0]
	} else if !s.Available {
		a.wifiErr = "No wireless interface detected."
	} else {
		a.wifiErr = ""
	}
	if !s.Available {
		a.wifiStatus = "No Wi-Fi adapter detected."
	} else if len(s.Networks) == 1 {
		a.wifiStatus = "1 network visible"
	} else {
		a.wifiStatus = fmt.Sprintf("%d networks visible", len(s.Networks))
	}
	if selSSID != "" {
		for i, n := range s.Networks {
			if n.SSID == selSSID {
				a.wifiSel = i
			}
		}
	}
	if a.wifiSel >= len(s.Networks) {
		a.wifiSel = len(s.Networks) - 1
	}
	if a.wifiSel < 0 {
		a.wifiSel = 0
	}
	if a.wifiScroll > a.wifiSel {
		a.wifiScroll = a.wifiSel
	}
	if a.wifiSel >= a.wifiScroll+rowCount {
		a.wifiScroll = a.wifiSel - rowCount + 1
	}
}

func (a *App) selectedWifi() (WifiNetwork, bool) {
	if a.wifiSel < 0 || a.wifiSel >= len(a.wifiSnap.Networks) {
		return WifiNetwork{}, false
	}
	return a.wifiSnap.Networks[a.wifiSel], true
}

func (a *App) moveWifiSel(delta int) {
	n := len(a.wifiSnap.Networks)
	if n == 0 {
		return
	}
	a.wifiSel += delta
	if a.wifiSel < 0 {
		a.wifiSel = n - 1
	}
	if a.wifiSel >= n {
		a.wifiSel = 0
	}
	if a.wifiSel < a.wifiScroll {
		a.wifiScroll = a.wifiSel
	}
	if a.wifiSel >= a.wifiScroll+rowCount {
		a.wifiScroll = a.wifiSel - rowCount + 1
	}
}

func (a *App) handleWifiKey(k Key, t float64) {
	switch k.VK {
	case 0x1B:
		a.state = stNet
	case 0x26:
		a.moveWifiSel(-1)
	case 0x28:
		a.moveWifiSel(1)
	case 0x0D:
		if _, ok := a.selectedWifi(); ok {
			a.state = stWifiDetail
			a.wifiDetailScroll = 0
		}
	default:
		switch k.Ch {
		case '0':
			a.state = stNet
		case 'r', 'R':
			a.refreshWifi()
		}
	}
}

func (a *App) handleWifiDetailKey(k Key, t float64) {
	switch k.VK {
	case 0x1B:
		a.state = stWifi
	case 0x26:
		if a.wifiDetailScroll > 0 {
			a.wifiDetailScroll--
		}
	case 0x28:
		a.wifiDetailScroll++
	default:
		if k.Ch == '0' {
			a.state = stWifi
		}
	}
}

func (a *App) buildWifi(t float64) {
	a.center(rowSub, "Wi-Fi Sources", 3)
	nets := a.wifiSnap.Networks

	if !a.wifiSnap.Available && !a.wifiLoading {
		a.center(rowContent+2, "No Wi-Fi adapter detected.", 12)
		a.center(rowContent+3, "Use Network Control for wired LAN devices.", 8)
		a.center(rowContent+4, "Press R to rescan.", 8)
	} else if len(nets) == 0 {
		if a.wifiLoading {
			a.center(rowContent+2, "Scanning visible networks...", 3)
			spin := "|/-\\"
			a.center(rowContent+3, string(spin[int(t*8)%4]), 7)
		} else {
			a.center(rowContent+2, "No visible Wi-Fi networks.", 12)
			a.center(rowContent+3, "Wi-Fi may be off or out of range.", 8)
			a.center(rowContent+4, "Press R to rescan.", 8)
		}
	} else {
		for i := 0; i < rowCount && a.wifiScroll+i < len(nets); i++ {
			idx := a.wifiScroll + i
			n := nets[idx]
			mark := " "
			if idx == a.wifiSel {
				mark = ">"
			}
			sig := wifiSignal(n)
			flags := ""
			if n.Connected {
				flags += "@"
			}
			if n.Saved {
				flags += "*"
			}
			line := fmt.Sprintf("%s %-23s %3d%% %-4s %s", mark, truncRunes(n.SSID, 23), sig, shortSecurity(n), flags)
			kind := byte(5)
			if idx == a.wifiSel {
				kind = 6
			} else if strings.Contains(strings.ToLower(n.Auth), "open") {
				kind = 12
			} else if n.Connected {
				kind = 7
			}
			a.putStr(rowContent+i, innerX, truncRunes(line, innerW), kind)
		}
	}

	if n, ok := a.selectedWifi(); ok {
		line := n.Auth
		if n.Encryption != "" {
			line += " / " + n.Encryption
		}
		if line == "" || line == " / " {
			line = "Security details unavailable"
		}
		a.center(rowInfo, truncRunes(line, innerW), 3)
	} else {
		a.center(rowInfo, "No Wi-Fi source selected", 8)
	}

	status := a.wifiStatus
	if a.wifiLoading {
		spin := "|/-\\"
		status = "Scanning... " + string(spin[int(t*8)%4])
	} else if len(nets) > 0 {
		current := ""
		for _, i := range a.wifiSnap.Interfaces {
			if strings.EqualFold(i.State, "connected") && i.SSID != "" {
				current = i.SSID
				break
			}
		}
		word := "networks"
		if len(nets) == 1 {
			word = "network"
		}
		status = fmt.Sprintf("%d %s  %d saved", len(nets), word, len(a.wifiSnap.Profiles))
		if current != "" {
			status += "  current " + current
		}
	}
	a.center(rowStatus, truncRunes(status, innerW), 7)
	a.center(rowHint, "Up/Down select  Enter details  R rescan", 8)
	a.center(rowExtra, "Esc back  Read-only  No credentials stored", 8)
	notice := a.wifiErr
	if a.wifiNotice != "" && t < a.wifiNoticeUntil {
		notice = a.wifiNotice
	}
	if len(nets) > rowCount {
		shown := len(nets) - a.wifiScroll
		if shown > rowCount {
			shown = rowCount
		}
		notice = fmt.Sprintf("%d-%d/%d  %s", a.wifiScroll+1, a.wifiScroll+shown, len(nets), notice)
	}
	a.center(rowExtra2, truncRunes(notice, innerW), 8)
}

func (a *App) buildWifiDetail(t float64) {
	n, ok := a.selectedWifi()
	if !ok {
		a.center(rowSub, "Wi-Fi Sources", 3)
		a.center(rowContent+2, "No Wi-Fi source selected.", 8)
		return
	}
	a.center(rowSub, "Wi-Fi: "+truncRunes(n.SSID, 30), 3)
	lines := a.wifiDetailLines(n)
	if a.wifiDetailScroll > len(lines)-rowCount {
		a.wifiDetailScroll = len(lines) - rowCount
	}
	if a.wifiDetailScroll < 0 {
		a.wifiDetailScroll = 0
	}
	for i := 0; i < rowCount; i++ {
		idx := a.wifiDetailScroll + i
		if idx >= len(lines) {
			break
		}
		a.putStr(rowContent+i, innerX, truncRunes(lines[idx].Text, innerW), lines[idx].Kind)
	}
	assessment, kind := securityAssessment(n)
	a.center(rowInfo, truncRunes(n.Auth+" / "+n.Encryption, innerW), 3)
	badges := assessment
	if n.Connected {
		badges += "   CONNECTED"
	} else if n.Saved {
		badges += "   SAVED"
	}
	a.center(rowStatus, truncRunes(badges, innerW), kind)
	a.center(rowHint, "Esc back  Up/Down scroll  Source: netsh", 8)
	a.center(rowExtra, "Band from netsh; else channel estimate.", 8)
	notice := a.wifiErr
	if notice == "" && !a.wifiLast.IsZero() {
		notice = "Updated " + a.wifiLast.Format("15:04:05")
	}
	if len(lines) > rowCount {
		first := a.wifiDetailScroll + 1
		last := a.wifiDetailScroll + rowCount
		if last > len(lines) {
			last = len(lines)
		}
		notice = fmt.Sprintf("%d-%d/%d  %s", first, last, len(lines), notice)
	}
	a.center(rowExtra2, truncRunes(notice, innerW), 8)
}

func (a *App) wifiDetailLines(n WifiNetwork) []outLine {
	var lines []outLine
	lines = append(lines, outLine{"SSID            " + n.SSID, 5})
	lines = append(lines, outLine{"Authentication  " + fallback(n.Auth, "unknown"), 5})
	lines = append(lines, outLine{"Encryption      " + fallback(n.Encryption, "unknown"), 5})
	lines = append(lines, outLine{"Network type    " + fallback(n.NetworkType, "unknown"), 5})

	iface, connected := a.connectedInterface(n.SSID)
	if connected {
		lines = append(lines, outLine{"Interface       " + fallback(iface.Name, "unknown"), 5})
	}
	sig := wifiSignal(n)
	ch := wifiChannel(n)
	radio := wifiRadio(n)
	lines = append(lines, outLine{fmt.Sprintf("Signal          %d%%", sig), 7})
	lines = append(lines, outLine{fmt.Sprintf("Channel         %d  (%s)", ch, wifiBandFor(n, ch)), 5})
	lines = append(lines, outLine{"Radio type      " + fallback(radio, "unknown"), 5})

	for i, b := range n.BSSIDs {
		if i >= 4 {
			lines = append(lines, outLine{fmt.Sprintf("BSSIDs          +%d more", len(n.BSSIDs)-i), 8})
			break
		}
		line := fmt.Sprintf("BSSID %d         %s  %d%%  ch%d", i+1, b.BSSID, b.Signal, b.Channel)
		lines = append(lines, outLine{line, 3})
	}
	if len(n.BSSIDs) == 0 {
		lines = append(lines, outLine{"BSSID           hidden / unavailable", 8})
	}

	saved := "No"
	if n.Saved {
		saved = "Yes"
	}
	lines = append(lines, outLine{"Saved profile   " + saved, 5})

	conn := "No"
	connKind := byte(5)
	if connected {
		conn = "Yes (" + iface.Name + ", " + iface.State + ")"
		connKind = 7
		lines = append(lines, outLine{"Current BSSID   " + fallback(iface.BSSID, "unknown"), 3})
		if iface.RxRate != "" || iface.TxRate != "" {
			lines = append(lines, outLine{"Link rates      " + fallback(iface.RxRate, "?") + " / " + fallback(iface.TxRate, "?") + " Mbps", 5})
		}
		if cfg, ok := a.ipConfigFor(iface.Name); ok {
			lines = append(lines, outLine{fmt.Sprintf("IP address      %s/%d", cfg.IPv4, cfg.Prefix), 5})
			lines = append(lines, outLine{"Gateway         " + fallback(cfg.Gateway, "unknown"), 5})
			dns := ipv4DNS(cfg.DNS)
			if len(dns) > 0 {
				lines = append(lines, outLine{"DNS             " + strings.Join(dns, ", "), 5})
			}
		}
	}
	lines = append(lines, outLine{"Connected       " + conn, connKind})

	assessment, kind := securityAssessment(n)
	lines = append(lines, outLine{"Security        " + assessment, kind})
	if n.Hidden {
		lines = append(lines, outLine{"Note            hidden SSID", 8})
	}
	lines = append(lines, outLine{"Source          netsh wlan (read-only)", 8})
	return lines
}

func (a *App) connectedInterface(ssid string) (WifiInterface, bool) {
	for _, i := range a.wifiSnap.Interfaces {
		if strings.EqualFold(i.State, "connected") && strings.EqualFold(i.SSID, ssid) {
			return i, true
		}
	}
	return WifiInterface{}, false
}

func (a *App) ipConfigFor(alias string) (IPConfig, bool) {
	for _, c := range a.wifiSnap.IPConfig {
		if strings.EqualFold(c.Alias, alias) && c.IPv4 != "" {
			return c, true
		}
	}
	return IPConfig{}, false
}

func ipv4DNS(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if strings.Contains(s, ".") && !strings.Contains(s, ":") {
			out = append(out, s)
			if len(out) >= 3 {
				break
			}
		}
	}
	return out
}

func fallback(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
