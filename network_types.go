package main

import "time"

type NetDevice struct {
	IP        string
	MAC       string
	State     string
	Interface string
	IfIndex   int
	Self      bool
	Gateway   bool
	Hostname  string
	Blocked   bool
	Limited   bool
	LimitMbps int
}

type NetLimit struct {
	IP   string
	Mbps int
}

type NetSnapshot struct {
	Time    time.Time
	Subnets []string
	Gateway string
	Devices []NetDevice
	Blocked []string
	Limited []NetLimit
	Errors  []string
}

type netMsg struct {
	snap     *NetSnapshot
	err      error
	notice   string
	refresh  bool
	hostIP   string
	hostname string
}

type WifiBSSID struct {
	BSSID   string
	Signal  int
	Radio   string
	Channel int
	Band    string
}

type WifiNetwork struct {
	SSID        string
	NetworkType string
	Auth        string
	Encryption  string
	BSSIDs      []WifiBSSID
	Saved       bool
	Connected   bool
	Hidden      bool
}

type WifiInterface struct {
	Name    string
	State   string
	SSID    string
	BSSID   string
	Signal  string
	Radio   string
	Auth    string
	Cipher  string
	Channel string
	Band    string
	RxRate  string
	TxRate  string
}

type IPConfig struct {
	Alias   string   `json:"alias"`
	IPv4    string   `json:"ipv4"`
	Prefix  int      `json:"prefix"`
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dns"`
}

type WifiSnapshot struct {
	Time          time.Time
	Available     bool
	WifiService   string
	Networks      []WifiNetwork
	Interfaces    []WifiInterface
	Profiles      []string
	IPConfig      []IPConfig
	RawNetworks   string
	RawInterfaces string
	RawProfiles   string
	Errors        []string
}

type wifiMsg struct {
	snap *WifiSnapshot
	err  error
}
