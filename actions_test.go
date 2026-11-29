//go:build windows

package main

import (
	"strings"
	"testing"
	"time"
)

func runActionForTest(t *testing.T, id string) []outLine {
	t.Helper()
	ch := make(chan outLine, 256)
	done := make(chan error, 1)
	r := &PSRunner{}
	go r.Run(scriptFor(id, ""), ch, done)

	var lines []outLine
	deadline := time.After(30 * time.Second)
	for ch != nil {
		select {
		case ln, ok := <-ch:
			if !ok {
				ch = nil
				continue
			}
			lines = append(lines, ln)
		case <-deadline:
			r.Cancel()
			t.Fatal("action timed out")
		}
	}
	if err := <-done; err != nil {
		t.Fatalf("%s action failed: %v", id, err)
	}
	return lines
}

func TestUpdateScanScriptEmbedded(t *testing.T) {
	s := scriptFor("update_scan", "")
	if !strings.Contains(s, "Update-MpSignature") {
		t.Fatal("update_scan does not update signatures")
	}
	if !strings.Contains(s, "Start-MpScan -ScanType QuickScan") {
		t.Fatal("update_scan does not start the quick scan")
	}
}

func TestDefenderStatusAction(t *testing.T) {
	lines := runActionForTest(t, "status")
	if len(lines) == 0 {
		t.Fatalf("status produced no lines")
	}
	joined := ""
	for _, ln := range lines {
		joined += ln.Text + "\n"
	}
	if !strings.Contains(joined, "[OK]") && !strings.Contains(joined, "[XX]") {
		t.Fatalf("status output has no classified result:\n%s", joined)
	}
}

func TestThreatHistoryAction(t *testing.T) {
	lines := runActionForTest(t, "threats")
	if len(lines) == 0 {
		t.Fatal("threat history produced no lines")
	}
	if len(lines) == 1 && strings.Contains(lines[0].Text, "No output") {
		t.Fatalf("threat history returned only %#v", lines[0])
	}
}

func TestAuditActionsProduceOutput(t *testing.T) {
	for _, id := range []string{"events", "persist", "accounts", "patches"} {
		lines := runActionForTest(t, id)
		if len(lines) == 0 {
			t.Errorf("%s produced no lines", id)
		}
	}
}

func TestActionScriptsFitCommandLine(t *testing.T) {
	for id := range scriptNames {
		n := len(encodePSCommand(scriptFor(id, "")))
		if n > 30000 {
			t.Errorf("%s encodes to %d chars, near the Windows command-line limit", id, n)
		}
	}
}
