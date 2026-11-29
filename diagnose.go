package main

import (
	"context"
	"fmt"
	"strings"
	"time"
)

func runDiagnose() error {
	m := NewMonitor()
	if !m.supported {
		return fmt.Errorf("real-time telemetry is not available on this platform")
	}
	m.Start()
	defer m.Stop()

	fmt.Println(appName, "telemetry diagnostics")
	fmt.Println("collecting one live snapshot...")
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		snap := m.Snapshot()
		if snap.Stats.Polls > 0 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	snap := m.Snapshot()

	fmt.Printf("supported: %v\n", snap.Supported)
	fmt.Printf("running:   %v\n", snap.Running)
	fmt.Printf("polls:     %d\n", snap.Stats.Polls)
	fmt.Printf("processes: %d\n", snap.Stats.Processes)
	fmt.Printf("conns:     %d\n", snap.Stats.Connections)
	fmt.Printf("events:    %d\n", snap.Stats.Events)
	fmt.Printf("last poll: %s (%s)\n", snap.Stats.LastPoll.Format("15:04:05.000"), snap.Stats.LastDuration.Round(time.Millisecond))
	fmt.Printf("sources:   %s\n", snap.SourceLine)
	fmt.Printf("level:     %s\n", snap.Level.String())
	fmt.Printf("alerts:    %d\n", snap.AlertTotal)
	if snap.Err != "" {
		fmt.Printf("notice:    %s\n", snap.Err)
	}
	for i, a := range snap.Alerts {
		if i >= 10 {
			break
		}
		fmt.Printf("  %s [%-8s] %-8s %s\n", a.Time.Format("15:04:05"), a.Sev.String(), a.Source, a.Text)
	}
	if snap.Stats.Polls == 0 {
		return fmt.Errorf("no telemetry snapshot completed")
	}
	return nil
}

func runNetDiag() error {
	fmt.Println(appName, "network diagnostics (read-only)")
	start := time.Now()
	lanCtx, lanCancel := context.WithTimeout(context.Background(), 45*time.Second)
	netSnap, err := discoverNetwork(lanCtx)
	lanCancel()
	if err != nil {
		fmt.Println("LAN discovery error:", err)
	} else {
		fmt.Printf("LAN scan: %s  subnets=%s  gateway=%s  devices=%d\n",
			time.Since(start).Round(time.Millisecond), strings.Join(netSnap.Subnets, ","), netSnap.Gateway, len(netSnap.Devices))
		for i, d := range netSnap.Devices {
			if i >= 20 {
				fmt.Printf("  ... %d more\n", len(netSnap.Devices)-i)
				break
			}
			tags := ""
			if d.Self {
				tags += " self"
			}
			if d.Gateway {
				tags += " gateway"
			}
			if d.Blocked {
				tags += " blocked"
			}
			if d.Limited {
				tags += fmt.Sprintf(" limit=%dM", d.LimitMbps)
			}
			fmt.Printf("  %-15s %-17s %-10s %s%s\n", d.IP, d.MAC, d.State, d.Interface, tags)
		}
		for _, e := range netSnap.Errors {
			fmt.Println("  notice:", e)
		}
		if netSnap.Gateway != "" {
			pingCtx, pingCancel := context.WithTimeout(context.Background(), 20*time.Second)
			pingOut, pingErr := controlNetwork(pingCtx, "ping", netSnap.Gateway, 0)
			pingCancel()
			fmt.Printf("gateway ping: %s", strings.TrimSpace(pingOut))
			if pingErr != nil {
				fmt.Printf("  (%v)", pingErr)
			}
			fmt.Println()
		}
	}

	start = time.Now()
	wifiCtx, wifiCancel := context.WithTimeout(context.Background(), 30*time.Second)
	wifiSnap, err := scanWifi(wifiCtx)
	wifiCancel()
	if err != nil {
		fmt.Println("Wi-Fi scan error:", err)
		return nil
	}
	makeWifiSnapshot(wifiSnap)
	fmt.Printf("Wi-Fi scan: %s  available=%v  service=%s  networks=%d  profiles=%d\n",
		time.Since(start).Round(time.Millisecond), wifiSnap.Available, wifiSnap.WifiService, len(wifiSnap.Networks), len(wifiSnap.Profiles))
	for _, n := range wifiSnap.Networks {
		fmt.Printf("  %-24s %3d%%  ch%-4d %-5s saved=%v connected=%v  bssids=%d\n",
			n.SSID, wifiSignal(n), wifiChannel(n), shortSecurity(n), n.Saved, n.Connected, len(n.BSSIDs))
		for _, b := range n.BSSIDs {
			fmt.Printf("      %s  %d%%  ch%d  %s\n", b.BSSID, b.Signal, b.Channel, b.Radio)
		}
	}
	for _, i := range wifiSnap.Interfaces {
		fmt.Printf("  interface: %s state=%s ssid=%q bssid=%s signal=%s channel=%s rx=%s tx=%s\n",
			i.Name, i.State, i.SSID, i.BSSID, i.Signal, i.Channel, i.RxRate, i.TxRate)
	}
	for _, c := range wifiSnap.IPConfig {
		fmt.Printf("  ipconfig: %s %s/%d gw=%s dns=%s\n", c.Alias, c.IPv4, c.Prefix, c.Gateway, strings.Join(ipv4DNS(c.DNS), ","))
	}
	for _, e := range wifiSnap.Errors {
		fmt.Println("  notice:", e)
	}
	return nil
}
