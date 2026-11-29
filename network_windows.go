//go:build windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type netScanJSON struct {
	Time    string   `json:"time"`
	Subnets []string `json:"subnets"`
	Gateway string   `json:"gateway"`
	Devices []struct {
		IP        string `json:"ip"`
		MAC       string `json:"mac"`
		State     string `json:"state"`
		Interface string `json:"interface"`
		IfIndex   int    `json:"ifIndex"`
		Self      bool   `json:"self"`
		Gateway   bool   `json:"gateway"`
	} `json:"devices"`
	Blocked []string `json:"blocked"`
	Limited []struct {
		IP   string `json:"ip"`
		Mbps int    `json:"mbps"`
	} `json:"limited"`
	Errors []string `json:"errors"`
}

func discoverNetwork(ctx context.Context) (*NetSnapshot, error) {
	raw, err := psFiles.ReadFile("ps/net_scan.ps1")
	if err != nil {
		return nil, fmt.Errorf("LAN discovery script missing: %w", err)
	}
	// Encoded execution preserves the script's multi-line blocks exactly; the
	// stdin command reader can drop trailing output on longer scripts.
	out, err := runPSEncoded(ctx, string(raw), 35*time.Second)
	if err != nil {
		return nil, err
	}
	line := lastNonEmptyLine(out)
	if line == "" {
		return nil, fmt.Errorf("LAN discovery returned no data")
	}
	var parsed netScanJSON
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		return nil, fmt.Errorf("LAN discovery JSON invalid: %w", err)
	}
	snap := &NetSnapshot{
		Time:    parsePSTime(parsed.Time),
		Subnets: parsed.Subnets,
		Gateway: parsed.Gateway,
		Blocked: parsed.Blocked,
		Errors:  parsed.Errors,
	}
	if snap.Time.IsZero() {
		snap.Time = time.Now()
	}
	for _, d := range parsed.Devices {
		snap.Devices = append(snap.Devices, NetDevice{
			IP:        strings.TrimSpace(d.IP),
			MAC:       normalizeMAC(d.MAC),
			State:     d.State,
			Interface: d.Interface,
			IfIndex:   d.IfIndex,
			Self:      d.Self,
			Gateway:   d.Gateway,
		})
	}
	for _, l := range parsed.Limited {
		snap.Limited = append(snap.Limited, NetLimit{IP: l.IP, Mbps: l.Mbps})
	}
	blocked := make(map[string]bool, len(snap.Blocked))
	for _, ip := range snap.Blocked {
		blocked[ip] = true
	}
	limits := make(map[string]int, len(snap.Limited))
	for _, l := range snap.Limited {
		limits[l.IP] = l.Mbps
	}
	for i := range snap.Devices {
		snap.Devices[i].Blocked = blocked[snap.Devices[i].IP]
		if m, ok := limits[snap.Devices[i].IP]; ok {
			snap.Devices[i].Limited = true
			snap.Devices[i].LimitMbps = m
		}
	}
	filterPhysicalDevices(snap)
	return snap, nil
}

func controlNetwork(ctx context.Context, action, ip string, mbps int) (string, error) {
	switch action {
	case "block", "allow", "limit", "unlimit", "ping":
	default:
		return "", fmt.Errorf("unknown traffic action %q", action)
	}
	if !isLocalDeviceIP(ip) {
		return "", fmt.Errorf("traffic controls are limited to private LAN addresses")
	}
	raw, err := psFiles.ReadFile("ps/net_control.ps1")
	if err != nil {
		return "", fmt.Errorf("traffic control script missing: %w", err)
	}
	script := string(raw)
	script = strings.ReplaceAll(script, "__ACTION__", action)
	script = strings.ReplaceAll(script, "__IP__", ip)
	script = strings.ReplaceAll(script, "__MBPS__", strconv.Itoa(mbps))
	out, err := runPSEncoded(ctx, script, 20*time.Second)
	return out, err
}

type wifiScanJSON struct {
	Time          string     `json:"time"`
	Available     bool       `json:"available"`
	WifiService   string     `json:"wifiService"`
	RawInterfaces string     `json:"rawInterfaces"`
	RawNetworks   string     `json:"rawNetworks"`
	RawProfiles   string     `json:"rawProfiles"`
	IPConfig      []IPConfig `json:"ipconfig"`
	Errors        []string   `json:"errors"`
}

func scanWifi(ctx context.Context) (*WifiSnapshot, error) {
	raw, err := psFiles.ReadFile("ps/wifi_scan.ps1")
	if err != nil {
		return nil, fmt.Errorf("Wi-Fi script missing: %w", err)
	}
	decode := func(capture string) (*wifiScanJSON, error) {
		line := lastNonEmptyLine(capture)
		if line == "" {
			return nil, fmt.Errorf("Wi-Fi scan returned no data")
		}
		var parsed wifiScanJSON
		if err := json.Unmarshal([]byte(line), &parsed); err != nil {
			return nil, fmt.Errorf("Wi-Fi scan JSON invalid: %w", err)
		}
		return &parsed, nil
	}

	out, err := runPSCapture(ctx, string(raw), 20*time.Second)
	if err != nil {
		return nil, err
	}
	parsed, perr := decode(out)
	if perr != nil {
		if enc, eerr := runPSEncoded(ctx, string(raw), 20*time.Second); eerr == nil {
			if retry, rerr := decode(enc); rerr == nil {
				parsed, perr = retry, nil
			}
		}
	}
	if perr != nil {
		return nil, perr
	}
	snap := &WifiSnapshot{
		Time:          parsePSTime(parsed.Time),
		Available:     parsed.Available,
		WifiService:   parsed.WifiService,
		RawNetworks:   parsed.RawNetworks,
		RawInterfaces: parsed.RawInterfaces,
		RawProfiles:   parsed.RawProfiles,
		IPConfig:      parsed.IPConfig,
		Errors:        parsed.Errors,
	}
	if snap.Time.IsZero() {
		snap.Time = time.Now()
	}
	return snap, nil
}

func lastNonEmptyLine(s string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	line := ""
	for _, candidate := range strings.Split(s, "\n") {
		candidate = strings.TrimSpace(candidate)
		if candidate != "" {
			line = candidate
		}
	}
	return line
}
