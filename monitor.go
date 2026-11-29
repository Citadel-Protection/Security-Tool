package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	monitorInterval = 5 * time.Second
	maxAlerts       = 500
)

type Severity int

const (
	sevNone Severity = iota
	sevLow
	sevMedium
	sevHigh
	sevCritical
)

func (s Severity) String() string {
	switch s {
	case sevCritical:
		return "CRITICAL"
	case sevHigh:
		return "HIGH"
	case sevMedium:
		return "MEDIUM"
	case sevLow:
		return "LOW"
	}
	return "NONE"
}

type Alert struct {
	Time   time.Time
	Sev    Severity
	Source string
	Text   string
}

type MonStats struct {
	Polls        int
	Events       int
	Processes    int
	Connections  int
	LastPoll     time.Time
	LastDuration time.Duration
}

type MonSnapshot struct {
	Running    bool
	Supported  bool
	Started    time.Time
	Alerts     []Alert
	AlertTotal int
	Level      Severity
	Stats      MonStats
	SourceLine string
	Err        string
}

type Monitor struct {
	mu sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc

	supported bool
	running   bool
	started   time.Time

	alerts []Alert
	total  int
	level  Severity
	stats  MonStats
	err    string

	srcLog    bool
	srcProc   bool
	srcNet    bool
	srcDef    bool
	srcCanary bool

	seenProc   map[string]bool
	seenConn   map[string]bool
	seenEvt    map[string]bool
	seenFailed map[int64]bool
	failedBy   map[string][]time.Time
	dedup      map[string]time.Time

	primed         bool
	consecutiveErr int

	canaryPath string
	canaryHash string
}

func NewMonitor() *Monitor {
	return &Monitor{
		supported:  platformSupported(),
		seenProc:   map[string]bool{},
		seenConn:   map[string]bool{},
		seenEvt:    map[string]bool{},
		seenFailed: map[int64]bool{},
		failedBy:   map[string][]time.Time{},
		dedup:      map[string]time.Time{},
		srcLog:     true,
		srcProc:    true,
		srcNet:     true,
		srcDef:     true,
		srcCanary:  true,
		level:      sevLow,
		started:    time.Now(),
	}
}

func (m *Monitor) Start() {
	m.mu.Lock()
	m.started = time.Now()
	if !m.supported {
		m.err = "Real-time telemetry is not available on this platform."
		m.running = false
		m.mu.Unlock()
		return
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.running = true
	m.prepareCanaryLocked()
	m.mu.Unlock()
	go m.loop()
}

func (m *Monitor) Stop() {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	m.running = false
	path := m.canaryPath
	m.mu.Unlock()
	if path != "" {
		_ = os.Remove(path)
	}
}

func (m *Monitor) loop() {
	m.pollOnce()
	ticker := time.NewTicker(monitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.pollOnce()
		}
	}
}

func (m *Monitor) pollOnce() {
	m.mu.Lock()
	ctx := m.ctx
	m.mu.Unlock()
	if ctx == nil || ctx.Err() != nil {
		return
	}

	start := time.Now()
	snap, err := pollPlatform(ctx, 30)
	if ctx.Err() != nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.stats.Polls++
	m.stats.LastPoll = time.Now()
	m.stats.LastDuration = time.Since(start)

	if err != nil {
		m.consecutiveErr++
		m.err = "Telemetry error: " + clip(err.Error(), 120)
		if m.consecutiveErr >= 3 {
			m.raiseLocked("telemetry-failure", sevMedium, "monitor",
				"Telemetry collection is failing; run as administrator.", 10*time.Minute)
		}
		return
	}
	m.consecutiveErr = 0
	m.err = ""
	m.stats.Processes = len(snap.Processes)
	m.stats.Connections = len(snap.Connections)

	m.srcLog = snap.SecurityLogAccessible
	m.srcProc = true
	m.srcNet = true
	if len(snap.Errors) > 0 {
		m.err = clip(snap.Errors[0], 120)
	}
	for _, e := range snap.Errors {
		le := strings.ToLower(e)
		switch {
		case strings.Contains(le, "security log"), strings.Contains(le, "system log"):
			m.srcLog = false
		case strings.Contains(le, "process"):
			m.srcProc = false
		case strings.Contains(le, "tcp"), strings.Contains(le, "connection"):
			m.srcNet = false
		case strings.Contains(le, "defender"):
			m.srcDef = false
		}
	}

	if !m.primed {
		m.primeLocked(snap)
		m.analyzeDefenderLocked(snap)
		m.checkCanaryLocked()
		m.primed = true
		return
	}

	m.analyzeEventsLocked(snap)
	m.analyzeFailedLocked(snap)
	m.analyzeProcessesLocked(snap)
	m.analyzeConnectionsLocked(snap)
	m.analyzeDefenderLocked(snap)
	m.checkCanaryLocked()
}

func (m *Monitor) Snapshot() MonSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	alerts := make([]Alert, len(m.alerts))
	copy(alerts, m.alerts)

	level := sevLow
	cutoff := time.Now().Add(-15 * time.Minute)
	for _, a := range m.alerts {
		if a.Time.After(cutoff) && a.Sev > level {
			level = a.Sev
		}
	}
	m.level = level

	return MonSnapshot{
		Running:    m.running,
		Supported:  m.supported,
		Started:    m.started,
		Alerts:     alerts,
		AlertTotal: m.total,
		Level:      level,
		Stats:      m.stats,
		SourceLine: m.sourceLineLocked(),
		Err:        m.err,
	}
}

func (m *Monitor) sourceLineLocked() string {
	if !m.supported {
		return "Sources: unavailable on this platform"
	}
	return fmt.Sprintf("Sources: log %s proc %s net %s def %s canary %s",
		okNA(m.srcLog), okNA(m.srcProc), okNA(m.srcNet), okNA(m.srcDef), okNA(m.srcCanary))
}

func okNA(b bool) string {
	if b {
		return "ok"
	}
	return "NA"
}

func (m *Monitor) raiseLocked(key string, sev Severity, source, text string, cooldown time.Duration) {
	now := time.Now()
	if t, ok := m.dedup[key]; ok && now.Sub(t) < cooldown {
		return
	}
	m.dedup[key] = now
	al := Alert{Time: now, Sev: sev, Source: source, Text: clip(text, 90)}
	m.alerts = append([]Alert{al}, m.alerts...)
	if len(m.alerts) > maxAlerts {
		m.alerts = m.alerts[:maxAlerts]
	}
	m.total++
	if sev > m.level {
		m.level = sev
	}
	if len(m.dedup) > 6000 {
		for k, t := range m.dedup {
			if now.Sub(t) > time.Hour {
				delete(m.dedup, k)
			}
		}
	}
}

func (m *Monitor) primeLocked(snap *psSnapshot) {
	for _, p := range snap.Processes {
		m.seenProc[procKey(p)] = true
	}
	for _, c := range snap.Connections {
		m.seenConn[connKey(c)] = true
	}
	for _, e := range snap.Events {
		m.seenEvt[evtKey(e)] = true
	}
	for _, f := range snap.FailedLogons {
		m.seenFailed[f.RecordID] = true
	}
}

func (m *Monitor) analyzeEventsLocked(snap *psSnapshot) {
	next := make(map[string]bool, len(snap.Events))
	for _, ev := range snap.Events {
		k := evtKey(ev)
		next[k] = true
		if m.seenEvt[k] {
			continue
		}
		m.stats.Events++
		m.handleEventLocked(ev)
	}
	m.seenEvt = next
}

func (m *Monitor) handleEventLocked(ev psEvent) {
	data := ev.Data
	switch ev.ID {
	case 1102:
		who := dataVal(data, "SubjectUserName", "TargetUserName")
		m.raiseLocked("evt:"+evtKey(ev), sevCritical, "log",
			"Security audit log was cleared by "+clip(who, 24), 0)
	case 7045:
		svc := dataVal(data, "ServiceName")
		img := dataVal(data, "ImagePath", "ServiceFileName")
		sev := sevHigh
		if isUserWritable(img) {
			sev = sevCritical
		}
		m.raiseLocked("evt:"+evtKey(ev), sev, "log",
			"New service: "+clip(svc, 26)+" -> "+clip(img, 34), 0)
	case 4697:
		svc := dataVal(data, "ServiceName", "ServiceFileName")
		m.raiseLocked("evt:"+evtKey(ev), sevHigh, "log",
			"Service installed via 4697: "+clip(svc, 38), 0)
	case 4720:
		user := dataVal(data, "TargetUserName")
		m.raiseLocked("evt:"+evtKey(ev), sevMedium, "log",
			"New local account created: "+clip(user, 30), 0)
	case 4732:
		member := dataVal(data, "MemberName", "TargetUserName")
		group := dataVal(data, "GroupName", "TargetUserName")
		m.raiseLocked("evt:"+evtKey(ev), sevMedium, "log",
			"Account added to group: "+clip(member, 20)+" -> "+clip(group, 18), 0)
	case 4740:
		user := dataVal(data, "TargetUserName")
		m.raiseLocked("evt:"+evtKey(ev), sevMedium, "log",
			"Account lockout: "+clip(user, 30), 0)
	}
}

func (m *Monitor) analyzeFailedLocked(snap *psSnapshot) {
	next := make(map[int64]bool, len(snap.FailedLogons))
	now := time.Now()
	cutoff := now.Add(-10 * time.Minute)

	for _, f := range snap.FailedLogons {
		next[f.RecordID] = true
		if m.seenFailed[f.RecordID] {
			continue
		}
		m.stats.Events++
		user := f.User
		if user == "" || user == "-" {
			user = "unknown"
		}
		ts := parsePSTime(f.Time)
		if ts.IsZero() {
			ts = now
		}
		key := strings.ToLower(user)
		if f.IP != "" && f.IP != "-" {
			key += "|" + f.IP
		}
		list := append(m.failedBy[key], ts)
		pruned := list[:0]
		for _, t := range list {
			if t.After(cutoff) {
				pruned = append(pruned, t)
			}
		}
		m.failedBy[key] = pruned
		if len(pruned) >= 5 {
			m.raiseLocked("brute:"+key, sevHigh, "auth",
				fmt.Sprintf("Possible brute force: %d failed logons for %s", len(pruned), clip(user, 22)), 30*time.Minute)
		}
	}
	m.seenFailed = next
}

func (m *Monitor) analyzeProcessesLocked(snap *psSnapshot) {
	pidName := make(map[int]string, len(snap.Processes))
	for _, p := range snap.Processes {
		pidName[p.Pid] = strings.ToLower(p.Name)
	}
	next := make(map[string]bool, len(snap.Processes))
	created := 0
	self := os.Getpid()
	for _, p := range snap.Processes {
		key := procKey(p)
		next[key] = true
		if m.seenProc[key] {
			continue
		}
		created++
		if p.Pid == self || p.Ppid == self {
			continue
		}
		m.inspectProcessLocked(p, pidName)
	}
	m.seenProc = next
	if created >= 20 && created < 200 {
		m.raiseLocked("proc-burst", sevMedium, "process",
			fmt.Sprintf("Process creation burst: %d new processes", created), 5*time.Minute)
	}
}

func (m *Monitor) inspectProcessLocked(p psProcess, pidName map[int]string) {
	name := strings.ToLower(p.Name)
	path := strings.ToLower(p.Path)
	cmd := strings.ToLower(p.Cmd)
	sev := sevNone
	var reasons []string

	masquerade := map[string]bool{
		"lsass.exe": true, "csrss.exe": true, "winlogon.exe": true,
		"services.exe": true, "smss.exe": true, "wininit.exe": true,
		"svchost.exe": true,
	}
	if masquerade[name] && path != "" &&
		!strings.Contains(path, `\windows\system32\`) &&
		!strings.Contains(path, `\windows\syswow64\`) {
		sev = sevCritical
		reasons = append(reasons, "system process name outside System32")
	}

	badNames := map[string]bool{
		"mimikatz.exe": true, "psexec.exe": true, "psexesvc.exe": true,
		"cobaltstrike.exe": true, "beacon.exe": true, "rubeus.exe": true,
		"lazagne.exe": true, "sharphound.exe": true,
	}
	if badNames[name] {
		sev = maxSev(sev, sevCritical)
		reasons = append(reasons, "known attacker tool name")
	}
	if name == "nc.exe" || name == "ncat.exe" || name == "netcat.exe" {
		sev = maxSev(sev, sevHigh)
		reasons = append(reasons, "network shell utility")
	}

	if isUserWritable(p.Path) && strings.HasSuffix(name, ".exe") {
		sev = maxSev(sev, sevMedium)
		reasons = append(reasons, "running from a user-writable path")
		h := fileSHA256(p.Path)
		if h == eicarHash {
			sev = sevCritical
			reasons = append(reasons, "known test-malware signature")
		}
	}

	cmdFlags := []struct {
		needle string
		label  string
		sev    Severity
	}{
		{"-encodedcommand", "encoded PowerShell command", sevHigh},
		{" -enc ", "encoded PowerShell command", sevHigh},
		{"frombase64string", "base64-decoded payload", sevHigh},
		{"downloadstring", "remote payload download", sevHigh},
		{"invoke-expression", "dynamic code execution", sevHigh},
		{" iex ", "dynamic code execution", sevHigh},
		{"iex(", "dynamic code execution", sevHigh},
		{"mshta http", "remote HTA execution", sevHigh},
		{"mshta vbscript", "scriptlet execution", sevHigh},
		{"certutil -urlcache", "certutil download", sevHigh},
		{"certutil -decode", "certutil decode", sevHigh},
		{"bitsadmin /transfer", "BITS transfer", sevHigh},
		{"regsvr32 /i:http", "remote scriptlet execution", sevCritical},
		{"rundll32 javascript", "scriptlet execution", sevCritical},
		{"vssadmin delete", "shadow copy deletion", sevCritical},
		{"wevtutil cl", "event log clearing", sevCritical},
		{"bcdedit /set", "boot configuration change", sevHigh},
		{"wmic process call create", "remote process creation", sevHigh},
		{"schtasks /create", "scheduled task creation", sevMedium},
		{"net localgroup administrators", "admin group change", sevHigh},
		{"comsvcs.dll", "credential dumping", sevCritical},
		{"procdump", "process memory dump", sevHigh},
	}
	for _, f := range cmdFlags {
		if strings.Contains(cmd, f.needle) {
			sev = maxSev(sev, f.sev)
			reasons = append(reasons, f.label)
			break
		}
	}

	parent := pidName[p.Ppid]
	office := map[string]bool{"winword.exe": true, "excel.exe": true, "powerpnt.exe": true, "outlook.exe": true, "acrord32.exe": true}
	browser := map[string]bool{"chrome.exe": true, "msedge.exe": true, "firefox.exe": true, "teams.exe": true, "slack.exe": true}
	shell := map[string]bool{"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true, "wscript.exe": true, "cscript.exe": true, "mshta.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true, "bitsadmin.exe": true}
	if shell[name] {
		if office[parent] {
			sev = maxSev(sev, sevCritical)
			reasons = append(reasons, "office application spawned a shell")
		} else if browser[parent] {
			sev = maxSev(sev, sevHigh)
			reasons = append(reasons, "browser spawned a shell")
		}
	}

	if sev >= sevMedium && len(reasons) > 0 {
		key := "proc:" + procKey(p)
		text := clip(p.Name+" ("+p.Path+")", 50) + ": " + strings.Join(reasons, ", ")
		m.raiseLocked(key, sev, "process", text, 15*time.Minute)
	}
}

func (m *Monitor) analyzeConnectionsLocked(snap *psSnapshot) {
	next := make(map[string]bool, len(snap.Connections))
	for _, c := range snap.Connections {
		k := connKey(c)
		next[k] = true
		if m.seenConn[k] {
			continue
		}
		if !isPublicIP(c.Remote) {
			continue
		}
		reason, risky := suspiciousPorts[c.Port]
		if !risky {
			continue
		}
		proc := c.Process
		if proc == "" {
			proc = "unknown process"
		}
		m.raiseLocked("conn:"+c.Remote+":"+fmt.Sprint(c.Port)+":"+proc, sevHigh, "network",
			fmt.Sprintf("%s:%d (%s) by %s", c.Remote, c.Port, reason, clip(proc, 20)), 30*time.Minute)
	}
	m.seenConn = next
}

func (m *Monitor) analyzeDefenderLocked(snap *psSnapshot) {
	d := snap.Defender
	if d == nil || !d.Available {
		m.srcDef = false
		return
	}
	m.srcDef = true
	if !d.Enabled {
		m.raiseLocked("def:off", sevCritical, "defender", "Windows Defender antivirus is disabled", 30*time.Minute)
	}
	if !d.RT {
		m.raiseLocked("def:rt", sevHigh, "defender", "Real-time protection is disabled", 30*time.Minute)
	}
	if !d.Behavior {
		m.raiseLocked("def:beh", sevMedium, "defender", "Behavior monitoring is disabled", 24*time.Hour)
	}
	if d.SigAgeDays > 7 {
		m.raiseLocked("def:sig", sevMedium, "defender",
			fmt.Sprintf("Defender signatures are %.0f days old", d.SigAgeDays), 12*time.Hour)
	}
}

func (m *Monitor) prepareCanaryLocked() {
	path := filepath.Join(os.TempDir(), fmt.Sprintf("citadel-protection-canary-%d.txt", os.Getpid()))
	data := []byte("CITADEL PROTECTION DECOY FILE\n" +
		"This file is a honeytoken. No real credentials belong here.\n" +
		"Any modification or access triggers a local alert.\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		m.srcCanary = false
		return
	}
	sum := sha256.Sum256(data)
	m.canaryPath = path
	m.canaryHash = hex.EncodeToString(sum[:])
	m.srcCanary = true
}

func (m *Monitor) checkCanaryLocked() {
	if m.canaryPath == "" {
		m.srcCanary = false
		return
	}
	data, err := os.ReadFile(m.canaryPath)
	if err != nil {
		m.srcCanary = false
		m.raiseLocked("canary:missing", sevHigh, "canary", "Decoy honeytoken was removed or became unreadable", 10*time.Minute)
		return
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != m.canaryHash {
		m.srcCanary = false
		m.raiseLocked("canary:changed", sevCritical, "canary", "Decoy honeytoken was modified", 10*time.Minute)
		return
	}
	m.srcCanary = true
}

var suspiciousPorts = map[int]string{
	4444:  "common C2 listener",
	1337:  "common backdoor port",
	31337: "backdoor port",
	6667:  "IRC channel",
	6697:  "IRC over TLS",
	2323:  "alternate telnet",
	23:    "telnet",
	445:   "SMB outbound",
	3389:  "RDP outbound",
	5900:  "VNC remote desktop",
	5800:  "VNC web",
	1080:  "SOCKS proxy",
	9050:  "Tor SOCKS proxy",
	9001:  "Tor relay",
	4899:  "remote administration",
	12345: "backdoor port",
}

const eicarHash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

func maxSev(a, b Severity) Severity {
	if b > a {
		return b
	}
	return a
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

func procKey(p psProcess) string {
	if p.Created == "" {
		return fmt.Sprintf("%d", p.Pid)
	}
	return fmt.Sprintf("%d|%s", p.Pid, p.Created)
}

func connKey(c psConn) string {
	return fmt.Sprintf("%s|%d|%d", c.Remote, c.Port, c.Pid)
}

func evtKey(e psEvent) string {
	return fmt.Sprintf("%d:%d", e.ID, e.RecordID)
}

func dataVal(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != "" {
			return v
		}
	}
	return "unknown"
}

func parsePSTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func isPublicIP(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// RFC 6598 carrier-grade NAT.
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
		if v4[0] == 169 && v4[1] == 254 {
			return false
		}
		return true
	}
	// IPv6 unique local addresses.
	if len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc {
		return false
	}
	return true
}

func isUserWritable(path string) bool {
	p := strings.ToLower(path)
	if p == "" {
		return false
	}
	needles := []string{
		`\appdata\local\temp\`, `\windows\temp\`, `\downloads\`,
		`\users\public\`, `\programdata\`, `\temp\`,
	}
	for _, n := range needles {
		if strings.Contains(p, n) {
			return true
		}
	}
	return false
}

func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() > 64*1024*1024 {
		return ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
