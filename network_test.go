package main

import (
	"context"
	"strings"
	"testing"
)

func TestIPInSubnet(t *testing.T) {
	cases := []struct {
		ip, cidr string
		want     bool
	}{
		{"192.168.4.30", "192.168.4.0/24", true},
		{"192.168.4.30", "192.168.4.0/22", true},
		{"192.168.7.30", "192.168.4.0/22", true},
		{"192.168.8.30", "192.168.4.0/22", false},
		{"10.0.0.5", "10.0.0.0/8", true},
		{"not-an-ip", "10.0.0.0/8", false},
		{"10.0.0.5", "bogus", false},
	}
	for _, c := range cases {
		if got := ipInSubnet(c.ip, c.cidr); got != c.want {
			t.Errorf("ipInSubnet(%q, %q) = %v, want %v", c.ip, c.cidr, got, c.want)
		}
	}
}

func TestFilterPhysicalDevices(t *testing.T) {
	s := &NetSnapshot{
		Subnets: []string{"192.168.4.0/24", "192.168.221.0/24"},
		Devices: []NetDevice{
			{IP: "192.168.4.50", Interface: "Wi-Fi"},
			{IP: "192.168.221.1", Interface: "VMware Network Adapter VMnet8"},
			{IP: "192.168.4.1", Interface: "Wi-Fi", Gateway: true},
			{IP: "192.168.4.30", Interface: "Wi-Fi", Self: true},
		},
	}
	filterPhysicalDevices(s)
	if len(s.Devices) != 3 {
		t.Fatalf("devices = %d, want 3", len(s.Devices))
	}
	for _, d := range s.Devices {
		if d.IP == "192.168.221.1" {
			t.Fatal("virtual adapter device was kept")
		}
	}
	if len(s.Subnets) != 1 || s.Subnets[0] != "192.168.4.0/24" {
		t.Fatalf("subnets = %#v", s.Subnets)
	}

	// If every device is virtual, keep the scan result rather than an empty list.
	onlyVirtual := &NetSnapshot{
		Subnets: []string{"192.168.221.0/24"},
		Devices: []NetDevice{{IP: "192.168.221.1", Interface: "Hyper-V Virtual Ethernet Adapter"}},
	}
	filterPhysicalDevices(onlyVirtual)
	if len(onlyVirtual.Devices) != 1 {
		t.Fatalf("virtual-only scan lost its devices: %#v", onlyVirtual)
	}
}

func TestApplyNetSnapshotOrderAndFlags(t *testing.T) {
	a := &App{}
	a.netSnap = NetSnapshot{Devices: []NetDevice{{IP: "192.168.4.99", Hostname: "printer"}}}
	s := &NetSnapshot{
		Subnets: []string{"192.168.4.0/24"},
		Devices: []NetDevice{
			{IP: "192.168.4.9"},
			{IP: "192.168.4.30", Self: true},
			{IP: "192.168.4.1", Gateway: true},
			{IP: "192.168.4.99"},
			{IP: "192.168.4.10", Blocked: true},
		},
		Blocked: []string{"192.168.4.10"},
		Limited: []NetLimit{{IP: "192.168.4.9", Mbps: 1}},
	}
	a.applyNetSnapshot(s)

	if len(a.netSnap.Devices) != 5 {
		t.Fatalf("devices = %d", len(a.netSnap.Devices))
	}
	if !a.netSnap.Devices[0].Gateway || !a.netSnap.Devices[1].Self {
		t.Fatalf("order = %+v", a.netSnap.Devices)
	}
	want := []string{"192.168.4.1", "192.168.4.30", "192.168.4.9", "192.168.4.10", "192.168.4.99"}
	for i, ip := range want {
		if a.netSnap.Devices[i].IP != ip {
			t.Fatalf("device %d = %s, want %s", i, a.netSnap.Devices[i].IP, ip)
		}
	}
	if !a.netSnap.Devices[3].Blocked {
		t.Error("blocked flag not applied")
	}
	if !a.netSnap.Devices[2].Limited || a.netSnap.Devices[2].LimitMbps != 1 {
		t.Errorf("limit flag not applied: %+v", a.netSnap.Devices[2])
	}
	if a.netSnap.Devices[4].Hostname != "printer" {
		t.Errorf("hostname cache lost: %+v", a.netSnap.Devices[4])
	}
	if a.netLoading {
		t.Error("netLoading should clear")
	}
}

func TestTrafficControlRejectsPublicAddress(t *testing.T) {
	if _, err := controlNetwork(context.Background(), "ping", "8.8.8.8", 0); err == nil {
		t.Fatal("public address accepted")
	}
	if _, err := controlNetwork(context.Background(), "bogus", "192.168.4.1", 0); err == nil {
		t.Fatal("unknown action accepted")
	}
}

func TestHostnameFollowsMAC(t *testing.T) {
	a := &App{netSnap: NetSnapshot{Devices: []NetDevice{{IP: "192.168.4.20", MAC: "aa:bb:cc:dd:ee:ff", Hostname: "phone"}}}}
	a.applyNetSnapshot(&NetSnapshot{Devices: []NetDevice{{IP: "192.168.4.77", MAC: "aa:bb:cc:dd:ee:ff"}}})
	if len(a.netSnap.Devices) != 1 || a.netSnap.Devices[0].Hostname != "phone" {
		t.Fatalf("hostname did not follow the MAC: %+v", a.netSnap.Devices)
	}
}

func TestNetActionGuards(t *testing.T) {
	a := &App{
		netCh:   make(chan netMsg, 4),
		isAdmin: false,
		netSnap: NetSnapshot{Devices: []NetDevice{{IP: "192.168.4.42"}}},
	}
	a.requestNetAction("block", 1)
	if !strings.Contains(a.netNotice, "Admin") {
		t.Fatalf("non-admin notice = %q", a.netNotice)
	}
	if len([]rune(a.netNotice)) > innerW {
		t.Fatalf("notice is %d runes, panel fits %d", len([]rune(a.netNotice)), innerW)
	}
	select {
	case m := <-a.netCh:
		t.Fatalf("refused action queued a message: %+v", m)
	default:
	}

	a.netSnap.Devices[0] = NetDevice{IP: "8.8.8.8"}
	a.requestNetAction("ping", 2)
	if !strings.Contains(a.netNotice, "private") {
		t.Fatalf("public-address notice = %q", a.netNotice)
	}

	a.netSnap.Devices[0] = NetDevice{IP: "192.168.4.30", Self: true}
	a.isAdmin = true
	a.requestNetAction("block", 3)
	if !strings.Contains(a.netNotice, "Local machine") {
		t.Fatalf("self-device notice = %q", a.netNotice)
	}
	if len([]rune(a.netNotice)) > innerW {
		t.Fatalf("notice is %d runes, panel fits %d", len([]rune(a.netNotice)), innerW)
	}
}

func TestIsLocalDeviceIP(t *testing.T) {
	local := []string{"192.168.4.1", "10.1.2.3", "172.16.0.9", "172.31.255.1"}
	for _, ip := range local {
		if !isLocalDeviceIP(ip) {
			t.Errorf("%s should be local", ip)
		}
	}
	remote := []string{"8.8.8.8", "172.15.0.1", "172.32.0.1", "203.0.113.5", "127.0.0.1", "169.254.1.1", "not-an-ip"}
	for _, ip := range remote {
		if isLocalDeviceIP(ip) {
			t.Errorf("%s should not be local", ip)
		}
	}
}
