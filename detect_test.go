package main

import (
	"testing"
	"time"
)

func TestEyeWordmarkDrawn(t *testing.T) {
	a := NewApp()
	a.exitT = 1e9
	drawnLetters := 0
	for r := 0; r < screenH; r++ {
		for c := 0; c < screenW; c++ {
			if idx, lc, ok := letterAt(c, r); ok {
				ch, _, drawn := a.eyeCell(c, r, 7.2)
				if drawn && ch == lc {
					drawnLetters++
				}
				_ = idx
			}
		}
	}
	if drawnLetters == 0 {
		t.Fatalf("wordmark was not visible at t=7.2")
	}
	var row12, row14 []rune
	for c := 30; c < 50; c++ {
		ch, _ := a.cell(c, 12, 7.2)
		row12 = append(row12, ch)
		ch, _ = a.cell(c, 14, 7.2)
		row14 = append(row14, ch)
	}
	t.Logf("row12 cols30-49: %q", string(row12))
	t.Logf("row14 cols30-49: %q", string(row14))
	t.Logf("visible wordmark letters: %d", drawnLetters)
}

func TestPanelBorderCovered(t *testing.T) {
	a := NewApp()
	a.exitT = 1e9
	a.state = stMenu
	a.isAdmin = true
	a.buildPanel(11.0)

	cells := []struct {
		c, r int
		want rune
	}{
		{panelL, panelT, '+'},
		{panelR, panelT, '+'},
		{panelL, panelB, '+'},
		{panelR, panelB, '+'},
		{panelL + 10, panelT, '-'},
		{panelL + 10, panelB, '-'},
	}
	for _, tc := range cells {
		ch, _ := a.cell(tc.c, tc.r, 11.0)
		if ch != tc.want {
			t.Errorf("cell (%d,%d) = %q, want %q", tc.c, tc.r, ch, tc.want)
		}
	}
}

func TestSuspiciousNetworkPort(t *testing.T) {
	m := NewMonitor()
	m.supported = true
	snap := &psSnapshot{
		Connections: []psConn{{Remote: "203.0.113.44", Port: 4444, Pid: 1234, Process: "powershell.exe"}},
	}
	m.analyzeConnectionsLocked(snap)
	if len(m.alerts) == 0 {
		t.Fatal("expected an alert for outbound port 4444")
	}
	if m.alerts[0].Sev != sevHigh || m.alerts[0].Source != "network" {
		t.Fatalf("unexpected alert: %+v", m.alerts[0])
	}
}

func TestMaskedSystemProcess(t *testing.T) {
	m := NewMonitor()
	snap := &psSnapshot{Processes: []psProcess{
		{Pid: 4321, Ppid: 4, Name: "lsass.exe", Path: `C:\Users\Public\lsass.exe`, Created: "2026-01-01T00:00:00Z"},
	}}
	m.analyzeProcessesLocked(snap)
	if len(m.alerts) == 0 {
		t.Fatal("expected an alert for lsass.exe outside System32")
	}
	if m.alerts[0].Sev != sevCritical {
		t.Fatalf("expected critical, got %s", m.alerts[0].Sev)
	}
}

func TestOfficeSpawnsPowerShell(t *testing.T) {
	m := NewMonitor()
	snap := &psSnapshot{Processes: []psProcess{
		{Pid: 100, Ppid: 4, Name: "WINWORD.EXE", Path: `C:\Program Files\Microsoft Office\WINWORD.EXE`, Created: "2026-01-01T00:00:00Z"},
		{Pid: 101, Ppid: 100, Name: "powershell.exe", Path: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Created: "2026-01-01T00:00:01Z", Cmd: "powershell.exe -nop"},
	}}
	m.analyzeProcessesLocked(snap)
	found := false
	for _, al := range m.alerts {
		if al.Sev == sevCritical {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a critical office-spawn alert, got %+v", m.alerts)
	}
}

func TestAuditLogCleared(t *testing.T) {
	m := NewMonitor()
	snap := &psSnapshot{Events: []psEvent{{RecordID: 77, ID: 1102, Data: map[string]string{"SubjectUserName": "bob"}}}}
	m.analyzeEventsLocked(snap)
	if len(m.alerts) == 0 || m.alerts[0].Sev != sevCritical {
		t.Fatalf("expected critical audit-log-cleared alert, got %+v", m.alerts)
	}
}

func TestBruteForceThreshold(t *testing.T) {
	m := NewMonitor()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var fails []psFailed
	for i := 0; i < 5; i++ {
		fails = append(fails, psFailed{RecordID: int64(1000 + i), Time: now, User: "alice", IP: "198.51.100.9"})
	}
	m.analyzeFailedLocked(&psSnapshot{FailedLogons: fails})
	if len(m.alerts) == 0 || m.alerts[0].Source != "auth" || m.alerts[0].Sev != sevHigh {
		t.Fatalf("expected high auth alert, got %+v", m.alerts)
	}
}

func TestDefenderDisabled(t *testing.T) {
	m := NewMonitor()
	m.analyzeDefenderLocked(&psSnapshot{Defender: &psDefender{Available: true, Enabled: true, RT: false, Behavior: true}})
	if len(m.alerts) != 1 || m.alerts[0].Source != "defender" || m.alerts[0].Sev != sevHigh {
		t.Fatalf("expected one high defender alert, got %+v", m.alerts)
	}
}

func TestPublicIPClassification(t *testing.T) {
	private := []string{"10.0.0.5", "172.16.2.4", "192.168.1.20", "127.0.0.1", "169.254.1.2", "100.64.0.9", "::1", "fc00::1", "fe80::1"}
	for _, s := range private {
		if isPublicIP(s) {
			t.Errorf("%s classified as public, want private", s)
		}
	}
	public := []string{"203.0.113.44", "8.8.8.8", "2001:4860:4860::8888"}
	for _, s := range public {
		if !isPublicIP(s) {
			t.Errorf("%s classified as private, want public", s)
		}
	}
}

func TestUserWritablePaths(t *testing.T) {
	yes := []string{`C:\Users\bob\AppData\Local\Temp\x.exe`, `C:\Windows\Temp\x.exe`, `C:\Users\bob\Downloads\x.exe`, `C:\ProgramData\x.exe`}
	for _, s := range yes {
		if !isUserWritable(s) {
			t.Errorf("%s not marked user-writable", s)
		}
	}
	if isUserWritable(`C:\Windows\System32\svchost.exe`) {
		t.Error("System32 marked user-writable")
	}
}
