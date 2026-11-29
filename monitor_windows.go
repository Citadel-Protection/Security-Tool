//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func platformSupported() bool { return true }

func pollPlatform(parent context.Context, sinceSeconds int) (*psSnapshot, error) {
	raw, err := psFiles.ReadFile("ps/monitor.ps1")
	if err != nil {
		return nil, fmt.Errorf("telemetry script missing: %w", err)
	}
	script := strings.ReplaceAll(string(raw), "__SINCE_SECONDS__", strconv.Itoa(sinceSeconds))

	decode := func(capture string) (*psSnapshot, error) {
		line := lastNonEmptyLine(capture)
		if line == "" {
			return nil, errors.New("telemetry returned no data")
		}
		var snap psSnapshot
		if err := json.Unmarshal([]byte(line), &snap); err != nil {
			return nil, fmt.Errorf("telemetry JSON invalid: %w", err)
		}
		return &snap, nil
	}

	out, err := runPSCapture(parent, script, 20*time.Second)
	if err != nil {
		return nil, err
	}
	snap, perr := decode(out)
	if perr == nil {
		return snap, nil
	}
	// A stdin run can exit 0 with truncated output. Retry the exact script
	// once in encoded form before giving up.
	if enc, eerr := runPSEncoded(parent, script, 20*time.Second); eerr == nil {
		if retry, rerr := decode(enc); rerr == nil {
			return retry, nil
		}
	}
	return nil, perr
}

func runPSCapture(parent context.Context, script string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "powershell.exe",
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-")
	configureCommand(cmd)
	cmd.Stdin = strings.NewReader(script)
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err := cmd.Run()

	if parent.Err() != nil {
		return "", parent.Err()
	}
	if ctx.Err() != nil {
		return "", errors.New("telemetry timed out")
	}
	if err != nil && strings.TrimSpace(out.String()) == "" {
		// Fall back to the encoded form if stdin execution was unavailable.
		if enc, eerr := runPSEncoded(parent, script, timeout); eerr == nil {
			return enc, nil
		}
		msg := strings.TrimSpace(errOut.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("PowerShell: %s", clip(msg, 180))
	}
	return out.String(), nil
}

func runPSEncoded(parent context.Context, script string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	encoded := encodePSCommand(script)
	cmd := exec.CommandContext(ctx, "powershell.exe",
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", encoded)
	configureCommand(cmd)
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err := cmd.Run()
	if parent.Err() != nil {
		return "", parent.Err()
	}
	if ctx.Err() != nil {
		return "", errors.New("telemetry timed out")
	}
	if err != nil && strings.TrimSpace(out.String()) == "" {
		msg := strings.TrimSpace(errOut.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("PowerShell: %s", clip(msg, 180))
	}
	return out.String(), nil
}
