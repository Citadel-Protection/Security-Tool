package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

func (a *App) refreshNetwork() {
	if a.netLoading {
		return
	}
	a.netLoading = true
	a.netStatus = "Sweeping local subnet and reading ARP table..."
	a.netErr = ""
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		snap, err := discoverNetwork(ctx)
		a.netCh <- netMsg{snap: snap, err: err}
	}()
}

func (a *App) drainNetworkChannels() {
	for {
		select {
		case m := <-a.netCh:
			if m.notice != "" {
				a.netNotice = m.notice
				a.netNoticeUntil = a.now() + 10
				if m.refresh && !a.netLoading {
					a.refreshNetwork()
				}
			}
			if m.hostIP != "" {
				for i := range a.netSnap.Devices {
					if a.netSnap.Devices[i].IP == m.hostIP {
						a.netSnap.Devices[i].Hostname = m.hostname
					}
				}
			}
			if m.err != nil {
				a.netLoading = false
				a.netStatus = "Scan failed"
				a.netErr = m.err.Error()
				continue
			}
			if m.snap != nil {
				a.applyNetSnapshot(m.snap)
			}
		case m := <-a.wifiCh:
			a.wifiLoading = false
			if m.err != nil {
				a.wifiErr = m.err.Error()
				a.wifiStatus = "Wi-Fi scan failed"
				continue
			}
			if m.snap != nil {
				a.applyWifiSnapshot(m.snap)
			}
		default:
			return
		}
	}
}

func (a *App) applyNetSnapshot(s *NetSnapshot) {
	hostnames := make(map[string]string, len(a.netSnap.Devices))
	hostByIP := make(map[string]string, len(a.netSnap.Devices))
	for _, d := range a.netSnap.Devices {
		if d.Hostname == "" {
			continue
		}
		if d.MAC != "" {
			hostnames[d.MAC] = d.Hostname
		} else {
			hostByIP[d.IP] = d.Hostname
		}
	}
	selIP := ""
	if d, ok := a.selectedDevice(); ok {
		selIP = d.IP
	}

	blocked := make(map[string]bool, len(s.Blocked))
	for _, ip := range s.Blocked {
		blocked[ip] = true
	}
	limits := make(map[string]int, len(s.Limited))
	for _, l := range s.Limited {
		limits[l.IP] = l.Mbps
	}
	for i := range s.Devices {
		if h, ok := hostnames[s.Devices[i].MAC]; ok && s.Devices[i].MAC != "" {
			s.Devices[i].Hostname = h
		} else if h, ok := hostByIP[s.Devices[i].IP]; ok {
			s.Devices[i].Hostname = h
		}
		s.Devices[i].Blocked = blocked[s.Devices[i].IP]
		if m, ok := limits[s.Devices[i].IP]; ok {
			s.Devices[i].Limited = true
			s.Devices[i].LimitMbps = m
		}
	}

	filterPhysicalDevices(s)

	sort.SliceStable(s.Devices, func(i, j int) bool {
		a, b := s.Devices[i], s.Devices[j]
		if a.Gateway != b.Gateway {
			return a.Gateway
		}
		if a.Self != b.Self {
			return a.Self
		}
		return ipLess(a.IP, b.IP)
	})

	a.netSnap = *s
	a.netLoading = false
	a.netLast = time.Now()
	if len(s.Errors) > 0 {
		a.netErr = s.Errors[0]
	} else {
		a.netErr = ""
	}
	if selIP != "" {
		for i, d := range s.Devices {
			if d.IP == selIP {
				a.netSel = i
			}
		}
	}
	if a.netSel >= len(s.Devices) {
		a.netSel = len(s.Devices) - 1
	}
	if a.netSel < 0 {
		a.netSel = 0
	}
	if a.netScroll > a.netSel {
		a.netScroll = a.netSel
	}
	if a.netSel >= a.netScroll+rowCount {
		a.netScroll = a.netSel - rowCount + 1
	}
	if a.netScroll < 0 {
		a.netScroll = 0
	}
	if len(s.Devices) == 0 {
		a.netStatus = "No devices responded."
	} else if len(s.Devices) == 1 {
		a.netStatus = "1 device found"
	} else {
		a.netStatus = fmt.Sprintf("%d devices found", len(s.Devices))
	}
}

// filterPhysicalDevices drops virtual switch and tunnel adapters, which are
// local plumbing rather than devices on the user's LAN.
func filterPhysicalDevices(s *NetSnapshot) {
	var physical []NetDevice
	for _, d := range s.Devices {
		if !virtualInterface(d.Interface) {
			physical = append(physical, d)
		}
	}
	if len(physical) == 0 {
		return
	}
	s.Devices = physical
	var subnets []string
	for _, n := range s.Subnets {
		for _, d := range s.Devices {
			if ipInSubnet(d.IP, n) {
				subnets = append(subnets, n)
				break
			}
		}
	}
	if len(subnets) > 0 {
		s.Subnets = subnets
	}
}

func virtualInterface(name string) bool {
	l := strings.ToLower(name)
	for _, marker := range []string{"vmware", "virtualbox", "hyper-v", "vethernet", "loopback", "bluetooth", "teredo", "isatap", "npcap"} {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

func ipInSubnet(ip, cidr string) bool {
	_, block, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	parsed := net.ParseIP(ip)
	return parsed != nil && block.Contains(parsed)
}

func (a *App) selectedDevice() (NetDevice, bool) {
	if a.netSel < 0 || a.netSel >= len(a.netSnap.Devices) {
		return NetDevice{}, false
	}
	return a.netSnap.Devices[a.netSel], true
}

func (a *App) moveNetSel(delta int) {
	n := len(a.netSnap.Devices)
	if n == 0 {
		return
	}
	a.netSel += delta
	if a.netSel < 0 {
		a.netSel = n - 1
	}
	if a.netSel >= n {
		a.netSel = 0
	}
	if a.netSel < a.netScroll {
		a.netScroll = a.netSel
	}
	if a.netSel >= a.netScroll+rowCount {
		a.netScroll = a.netSel - rowCount + 1
	}
	a.netPendingKey = ""
}

func (a *App) handleNetKey(k Key, t float64) {
	switch k.VK {
	case 0x1B:
		a.state = stMenu
		a.netPendingKey = ""
	case 0x26:
		a.moveNetSel(-1)
	case 0x28:
		a.moveNetSel(1)
	case 0x0D:
		if d, ok := a.selectedDevice(); ok {
			a.state = stNetDetail
			if d.Hostname == "" {
				a.resolveHostname(d.IP)
			}
		}
	default:
		switch k.Ch {
		case '0':
			a.state = stMenu
			a.netPendingKey = ""
		case 'r', 'R':
			a.refreshNetwork()
		case 'w', 'W':
			a.openWifi()
		case 'b', 'B':
			a.requestNetAction("block", t)
		case 'u', 'U':
			a.requestNetAction("allow", t)
		case 'l', 'L':
			a.requestNetAction("limit", t)
		case 'n', 'N':
			a.requestNetAction("unlimit", t)
		case 'p', 'P':
			a.requestNetAction("ping", t)
		}
	}
}

func (a *App) handleNetDetailKey(k Key, t float64) {
	switch k.VK {
	case 0x1B:
		a.state = stNet
		a.netPendingKey = ""
	case 0x26:
		a.moveNetSel(-1)
		if d, ok := a.selectedDevice(); ok && d.Hostname == "" {
			a.resolveHostname(d.IP)
		}
	case 0x28:
		a.moveNetSel(1)
		if d, ok := a.selectedDevice(); ok && d.Hostname == "" {
			a.resolveHostname(d.IP)
		}
	default:
		switch k.Ch {
		case '0':
			a.state = stNet
			a.netPendingKey = ""
		case 'b', 'B':
			a.requestNetAction("block", t)
		case 'u', 'U':
			a.requestNetAction("allow", t)
		case 'l', 'L':
			a.requestNetAction("limit", t)
		case 'n', 'N':
			a.requestNetAction("unlimit", t)
		case 'p', 'P':
			a.requestNetAction("ping", t)
		}
	}
}

func (a *App) requestNetAction(action string, t float64) {
	d, ok := a.selectedDevice()
	if !ok {
		a.netNotice = "No device selected."
		a.netNoticeUntil = t + 4
		return
	}
	if !isLocalDeviceIP(d.IP) {
		a.netNotice = "Controls are private-LAN only."
		a.netNoticeUntil = t + 6
		return
	}
	if d.Self && action != "ping" {
		a.netNotice = "Local machine selected; choose another device."
		a.netNoticeUntil = t + 5
		return
	}
	if action != "ping" && !a.isAdmin {
		a.netNotice = "Admin rights needed for firewall/QoS changes."
		a.netNoticeUntil = t + 7
		return
	}
	if action == "block" || action == "limit" {
		key := action + "|" + d.IP
		if a.netPendingKey != key || t > a.netPendingUntil {
			a.netPendingKey = key
			a.netPendingUntil = t + 5
			verb := "block"
			if action == "limit" {
				verb = "limit to 1 Mbps"
			}
			a.netNotice = "Press " + strings.ToUpper(string(action[0])) + " again to " + verb + " " + d.IP
			a.netNoticeUntil = t + 5
			return
		}
	}
	a.netPendingKey = ""
	a.netNotice = "Applying " + action + " to " + d.IP + "..."
	a.netNoticeUntil = t + 25

	mbps := 0
	if action == "limit" {
		mbps = 1
	}
	go func(ip string) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		out, err := controlNetwork(ctx, action, ip, mbps)
		cancel()
		msg := firstLine(out)
		if err != nil {
			if msg == "" {
				msg = err.Error()
			} else {
				msg += " (" + err.Error() + ")"
			}
		}
		if msg == "" {
			msg = "[OK] " + action + " completed for " + ip
		}
		a.netCh <- netMsg{notice: msg, refresh: action != "ping"}
	}(d.IP)
}

func (a *App) resolveHostname(ip string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		if err != nil || len(names) == 0 {
			return
		}
		a.netCh <- netMsg{hostIP: ip, hostname: strings.TrimSuffix(names[0], ".")}
	}()
}

func (a *App) buildNetwork(t float64) {
	a.center(rowSub, "Network Control", 3)
	devices := a.netSnap.Devices

	if len(devices) == 0 {
		if a.netLoading {
			a.center(rowContent+2, "Sweeping the local subnet...", 3)
			spin := "|/-\\"
			a.center(rowContent+3, string(spin[int(t*8)%4]), 7)
		} else {
			a.center(rowContent+2, "No devices found.", 12)
			a.center(rowContent+3, "Check that this PC is on a private LAN.", 8)
			a.center(rowContent+4, "Press R to rescan.", 8)
		}
	} else {
		for i := 0; i < rowCount && a.netScroll+i < len(devices); i++ {
			idx := a.netScroll + i
			d := devices[idx]
			mark := " "
			if idx == a.netSel {
				mark = ">"
			}
			mac := d.MAC
			if mac == "" {
				mac = "--"
			}
			flags := ""
			if d.Gateway {
				flags += "G"
			} else {
				flags += " "
			}
			if d.Self {
				flags += "S"
			} else {
				flags += " "
			}
			if d.Blocked {
				flags += "B"
			} else {
				flags += " "
			}
			if d.Limited {
				flags += "L"
			} else {
				flags += " "
			}
			line := fmt.Sprintf("%s %-15s %-17s %s", mark, d.IP, mac, flags)
			kind := byte(5)
			if idx == a.netSel {
				kind = 6
			}
			if d.Blocked {
				kind = 10
			} else if d.Limited && idx != a.netSel {
				kind = 12
			}
			a.putStr(rowContent+i, innerX, truncRunes(line, innerW), kind)
		}
	}

	if d, ok := a.selectedDevice(); ok {
		line := d.IP + "  " + d.MAC
		if d.Hostname != "" {
			line += "  " + d.Hostname
		}
		a.center(rowInfo, truncRunes(line, innerW), 3)
	} else {
		a.center(rowInfo, "No device selected", 8)
	}

	status := a.netStatus
	if a.netLoading {
		spin := "|/-\\"
		status = "Scanning... " + string(spin[int(t*8)%4])
	} else if len(devices) > 0 {
		sub := strings.Join(a.netSnap.Subnets, ", ")
		word := "devices"
		if len(devices) == 1 {
			word = "device"
		}
		status = fmt.Sprintf("%d %s  %s  %s", len(devices), word, sub, a.netLast.Format("15:04:05"))
	}
	a.center(rowStatus, truncRunes(status, innerW), 7)
	a.center(rowHint, "Up/Down  Enter details  R rescan  W Wi-Fi", 8)
	a.center(rowExtra, "B block U allow L limit N no-limit P ping", 8)
	notice := a.netNoticeText(t)
	if len(devices) > rowCount {
		shown := len(devices) - a.netScroll
		if shown > rowCount {
			shown = rowCount
		}
		notice = fmt.Sprintf("%d-%d/%d  %s", a.netScroll+1, a.netScroll+shown, len(devices), notice)
	}
	a.center(rowExtra2, truncRunes(notice, innerW), 8)
}

func (a *App) buildNetDetail(t float64) {
	d, ok := a.selectedDevice()
	if !ok {
		a.center(rowSub, "Network Control", 3)
		a.center(rowContent+2, "No device selected.", 8)
		return
	}
	a.center(rowSub, "Device "+d.IP, 3)
	host := d.Hostname
	if host == "" {
		host = "(resolving or unavailable)"
	}
	mac := d.MAC
	if mac == "" {
		mac = "unknown"
	}
	role := "Endpoint"
	if d.Self {
		role = "This PC"
	} else if d.Gateway {
		role = "Default gateway"
	}
	blocked := "Allowed"
	blockedKind := byte(7)
	if d.Blocked {
		blocked = "BLOCKED (this PC <-> device)"
		blockedKind = 10
	}
	limit := "Unrestricted"
	limitKind := byte(7)
	if d.Limited {
		limit = fmt.Sprintf("Limited to %d Mbps outbound", d.LimitMbps)
		limitKind = 12
	}

	lines := []outLine{
		{"IP        " + d.IP, 5},
		{"MAC       " + mac, 5},
		{"Hostname  " + host, 5},
		{"State     " + d.State, 5},
		{"Interface " + d.Interface, 5},
		{"Role      " + role, 3},
		{"Firewall  " + blocked, blockedKind},
		{"Bandwidth " + limit, limitKind},
		{"Scope     traffic between this PC and the device", 8},
		{"Rules are removable with U / N at any time.", 8},
	}
	for i, ln := range lines {
		if i >= rowCount {
			break
		}
		a.putStr(rowContent+i, innerX, truncRunes(ln.Text, innerW), ln.Kind)
	}
	info := "Traffic control is scoped to this PC only."
	if !a.isAdmin {
		info = "Admin rights needed for firewall/QoS changes."
	}
	a.center(rowInfo, truncRunes(info, innerW), 8)
	a.center(rowStatus, truncRunes(a.netNoticeText(t), innerW), 7)
	a.center(rowHint, "B block U allow L limit N no-limit P ping", 8)
	a.center(rowExtra, "Up/Down device  Esc back  Reversible", 8)
	a.center(rowExtra2, truncRunes(role+"   "+d.State, innerW), 8)
}

func (a *App) netNoticeText(t float64) string {
	if a.netNotice != "" && t < a.netNoticeUntil {
		return a.netNotice
	}
	if a.netErr != "" {
		return a.netErr
	}
	if !a.netLast.IsZero() {
		return "Updated " + a.netLast.Format("15:04:05")
	}
	return "Ready."
}

func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

func isLocalDeviceIP(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || ip.To4() == nil {
		return false
	}
	return ip.IsPrivate() && !ip.IsLoopback() && !ip.IsUnspecified()
}

func ipLess(a, b string) bool {
	ia := net.ParseIP(a).To4()
	ib := net.ParseIP(b).To4()
	if ia == nil || ib == nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if ia[i] != ib[i] {
			return ia[i] < ib[i]
		}
	}
	return false
}
