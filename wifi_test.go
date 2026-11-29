package main

import "testing"

const netshNetworksSample = `
Interface name : Wi-Fi 
There are 2 networks currently visible. 

SSID 1 : Morgans
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP 
    BSSID 1                 : 30:57:8e:cf:c5:44
         Signal             : 76%  
         Radio type         : 802.11ac
         Band               : 5 GHz
         Channel            : 40 
         Bss Load:
             Connected Stations:         7
             Channel Utilization:        34 (13 %)
             Medium Available Capacity:  0 (0 us/s)
         Basic rates (Mbps) : 6 12 24
    BSSID 2                 : 30:57:8e:cf:c5:43
         Signal             : 78%  
         Radio type         : 802.11ac
         Band               : 2.4 GHz
         Channel            : 11 
         Bss Load:
             Channel Utilization:        21 (8 %)

SSID 2 : 
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : CCMP 
    BSSID 1                 : 80:b9:7a:f1:48:31
         Signal             : 48%  
         Radio type         : 802.11ac
         Channel            : 149 
`

const netshInterfacesSample = `

There is 1 interface on the system: 

    Name                   : Wi-Fi
    Description            : ASUS USB-AC53 Nano USB Wireless adapter
    GUID                   : ac7de000-fecf-4247-a5da-0d98136e1536
    Physical address       : 08:bf:b8:49:02:eb
    Interface type         : Primary
    State                  : connected
    SSID                   : Morgans
    AP BSSID               : 30:57:8e:cf:c5:44
    Band                   : 5 GHz
    Channel                : 40
    Network type           : Infrastructure
    Radio type             : 802.11ac
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Receive rate (Mbps)    : 585
    Transmit rate (Mbps)   : 585
    Signal                 : 78% 
    Profile                : Morgans 
`

func TestParseNetshNetworks(t *testing.T) {
	nets := parseNetshNetworks(netshNetworksSample)
	if len(nets) != 2 {
		t.Fatalf("networks = %d, want 2", len(nets))
	}
	m := nets[0]
	if m.SSID != "Morgans" || m.Auth != "WPA2-Personal" || m.Encryption != "CCMP" {
		t.Fatalf("first network = %+v", m)
	}
	if len(m.BSSIDs) != 2 {
		t.Fatalf("BSSIDs = %d, want 2", len(m.BSSIDs))
	}
	if m.BSSIDs[0].BSSID != "30:57:8e:cf:c5:44" || m.BSSIDs[0].Signal != 76 || m.BSSIDs[0].Channel != 40 || m.BSSIDs[0].Band != "5 GHz" {
		t.Fatalf("BSSID 1 = %+v", m.BSSIDs[0])
	}
	if m.BSSIDs[1].Signal != 78 || m.BSSIDs[1].Channel != 11 || m.BSSIDs[1].Band != "2.4 GHz" {
		t.Fatalf("BSSID 2 = %+v", m.BSSIDs[1])
	}
	if got := wifiSignal(m); got != 78 {
		t.Fatalf("wifiSignal = %d, want 78", got)
	}
	if got := wifiChannel(m); got != 11 {
		t.Fatalf("wifiChannel = %d, want 11", got)
	}
	if !nets[1].Hidden || nets[1].SSID != "(hidden)" {
		t.Fatalf("hidden network = %+v", nets[1])
	}
}

func TestParseNetshInterfaces(t *testing.T) {
	ifaces := parseNetshInterfaces(netshInterfacesSample)
	if len(ifaces) != 1 {
		t.Fatalf("interfaces = %d, want 1", len(ifaces))
	}
	i := ifaces[0]
	if i.Name != "Wi-Fi" || i.State != "connected" || i.SSID != "Morgans" {
		t.Fatalf("interface = %+v", i)
	}
	if i.BSSID != "30:57:8e:cf:c5:44" {
		t.Fatalf("BSSID = %q", i.BSSID)
	}
	if i.Channel != "40" || i.Signal != "78%" || i.RxRate != "585" || i.TxRate != "585" {
		t.Fatalf("rates = %+v", i)
	}
	if i.Band != "5 GHz" {
		t.Fatalf("band = %q", i.Band)
	}
}

func TestMakeWifiSnapshotAdoptsHiddenSSID(t *testing.T) {
	raw := &WifiSnapshot{
		RawNetworks: "SSID 1 : \n" +
			"    Authentication          : WPA2-Personal\n" +
			"    Encryption              : CCMP\n" +
			"    BSSID 1                 : 30:57:8e:cf:c5:44\n" +
			"         Signal             : 76%\n" +
			"         Radio type         : 802.11ac\n" +
			"         Band               : 5 GHz\n" +
			"         Channel            : 40\n",
		RawInterfaces: "    Name                   : Wi-Fi\n" +
			"    State                  : connected\n" +
			"    SSID                   : Morgans\n" +
			"    AP BSSID               : 30:57:8e:cf:c5:44\n" +
			"    Band                   : 5 GHz\n",
		RawProfiles: "User profiles\n-------------\n    All User Profile     : Morgans\n",
	}
	makeWifiSnapshot(raw)
	if len(raw.Networks) != 1 {
		t.Fatalf("networks = %d", len(raw.Networks))
	}
	n := raw.Networks[0]
	if n.SSID != "Morgans" || n.Hidden {
		t.Fatalf("hidden network was not resolved: %+v", n)
	}
	if !n.Connected || !n.Saved {
		t.Fatalf("markers = connected:%v saved:%v", n.Connected, n.Saved)
	}
	if got := wifiBandFor(n, 40); got != "5 GHz" {
		t.Fatalf("band = %q", got)
	}
}

func TestParseNetshProfiles(t *testing.T) {
	raw := `Profiles on interface Wi-Fi:

Group policy profiles (read only)
---------------------------------
    <None>

User profiles
-------------
    All User Profile     : Morgans
    All User Profile     : Cafe Guest
`
	got := parseNetshProfiles(raw)
	if len(got) != 2 || got[0] != "Morgans" || got[1] != "Cafe Guest" {
		t.Fatalf("profiles = %#v", got)
	}
}

func TestWifiBand(t *testing.T) {
	cases := map[int]string{0: "unknown", 6: "2.4 GHz", 14: "2.4 GHz", 36: "5 GHz", 149: "5 GHz", 200: "unknown"}
	for ch, want := range cases {
		if got := wifiBand(ch); got != want {
			t.Errorf("wifiBand(%d) = %q, want %q", ch, got, want)
		}
	}
}
