package main

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"unicode/utf16"
)

type outLine struct {
	Text string
	Kind byte
}

var errCancelled = errors.New("[!!] Cancelled by user.")

// PSRunner executes one PowerShell action and streams classified output lines.
type PSRunner struct {
	mu        sync.Mutex
	cmd       *exec.Cmd
	cancelled bool
}

var ansiPattern = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")

func cleanLine(s string) string {
	s = ansiPattern.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.TrimRight(s, " \t")
}

func classifyLine(s string) outLine {
	switch {
	case strings.HasPrefix(s, "[OK]"):
		return outLine{s, 7}
	case strings.HasPrefix(s, "[!!]"):
		return outLine{s, 4}
	case strings.HasPrefix(s, "[XX]"):
		return outLine{s, 10}
	case strings.HasPrefix(s, "[..]"):
		return outLine{s, 3}
	default:
		return outLine{s, 9}
	}
}

func isPSNoise(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	if strings.HasPrefix(t, "#<") || strings.HasPrefix(t, "<Objs") {
		return true
	}
	if strings.HasPrefix(t, "+ CategoryInfo") ||
		strings.HasPrefix(t, "+ FullyQualifiedErrorId") ||
		strings.HasPrefix(t, "+ ~") ||
		strings.HasPrefix(t, "At line:") {
		return true
	}
	if strings.HasPrefix(t, "    + ") && strings.Contains(t, "CategoryInfo") {
		return true
	}
	return false
}

func scanStream(scanner *bufio.Scanner, ch chan<- outLine, isErr bool) {
	for scanner.Scan() {
		raw := cleanLine(scanner.Text())
		if raw == "" {
			ch <- outLine{"", 9}
			continue
		}
		if isPSNoise(raw) {
			continue
		}
		if isErr && !strings.HasPrefix(raw, "[") {
			raw = "[XX] " + raw
		}
		ch <- classifyLine(raw)
	}
}

func (r *PSRunner) Run(script string, ch chan<- outLine, done chan<- error) {
	defer close(ch)

	// Encoded execution preserves the script's blocks exactly. The stdin
	// command reader can silently drop output for some longer scripts.
	cmd := exec.Command("powershell.exe",
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", encodePSCommand(script))
	configureCommand(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		done <- fmt.Errorf("[XX] Could not open PowerShell output: %v", err)
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		done <- fmt.Errorf("[XX] Could not open PowerShell errors: %v", err)
		return
	}

	r.mu.Lock()
	r.cmd = cmd
	r.mu.Unlock()

	if err := cmd.Start(); err != nil {
		done <- fmt.Errorf("[XX] Could not start PowerShell: %v", err)
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		scanStream(sc, ch, false)
	}()
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		scanStream(sc, ch, true)
	}()

	wg.Wait()
	err = cmd.Wait()

	r.mu.Lock()
	cancelled := r.cancelled
	r.cmd = nil
	r.mu.Unlock()

	if cancelled {
		done <- errCancelled
		return
	}
	if err != nil {
		done <- fmt.Errorf("[XX] PowerShell exited with an error: %v", err)
		return
	}
	done <- nil
}

func encodePSCommand(script string) string {
	u := utf16.Encode([]rune(script))
	buf := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(buf[i*2:], v)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func (r *PSRunner) Cancel() {
	r.mu.Lock()
	r.cancelled = true
	cmd := r.cmd
	r.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		killProcessTree(cmd.Process.Pid)
	}
}
