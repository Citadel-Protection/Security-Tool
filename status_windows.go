//go:build windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type defenderJSON struct {
	Time         string  `json:"time"`
	Available    bool    `json:"available"`
	Prefs        bool    `json:"prefs"`
	Error        string  `json:"error"`
	Antivirus    bool    `json:"antivirus"`
	Tamper       bool    `json:"tamper"`
	Realtime     bool    `json:"realtime"`
	Behavior     bool    `json:"behavior"`
	Ioav         bool    `json:"ioav"`
	Nis          bool    `json:"nis"`
	Script       bool    `json:"script"`
	Removable    bool    `json:"removable"`
	Archive      bool    `json:"archive"`
	Cloud        bool    `json:"cloud"`
	Signature    string  `json:"signature"`
	SignatureAge float64 `json:"signatureAge"`
	QuickScan    string  `json:"quickScan"`
	FullScan     string  `json:"fullScan"`
}

func readDefenderStatus(ctx context.Context) (*defenderStatus, error) {
	raw, err := psFiles.ReadFile("ps/status_read.ps1")
	if err != nil {
		return nil, fmt.Errorf("protection status script missing: %w", err)
	}
	out, err := runPSEncoded(ctx, string(raw), 25*time.Second)
	if err != nil {
		return nil, err
	}
	line := lastNonEmptyLine(out)
	if line == "" {
		return nil, fmt.Errorf("Defender status returned no data")
	}
	var d defenderJSON
	if err := json.Unmarshal([]byte(line), &d); err != nil {
		return nil, fmt.Errorf("Defender status JSON invalid: %w", err)
	}
	snap := &defenderStatus{
		Time:         parsePSTime(d.Time),
		Available:    d.Available,
		Antivirus:    d.Antivirus,
		Tamper:       d.Tamper,
		Signature:    d.Signature,
		SignatureAge: d.SignatureAge,
		QuickScan:    d.QuickScan,
		FullScan:     d.FullScan,
		Err:          d.Error,
	}
	if snap.Time.IsZero() {
		snap.Time = time.Now()
	}
	states := map[string]bool{
		"realtime":  d.Realtime,
		"behavior":  d.Behavior,
		"ioav":      d.Ioav,
		"nis":       d.Nis,
		"script":    d.Script,
		"removable": d.Removable,
		"archive":   d.Archive,
		"cloud":     d.Cloud,
	}
	snap.Toggles = buildDefenseToggles(states, d.Available, d.Prefs)
	return snap, nil
}

func setDefenseToggle(ctx context.Context, id string, enable bool) (string, error) {
	def, ok := defenseByID(id)
	if !ok {
		return "", fmt.Errorf("unknown protection setting")
	}
	raw, err := psFiles.ReadFile("ps/status_set.ps1")
	if err != nil {
		return "", fmt.Errorf("protection control script missing: %w", err)
	}
	value := def.OnValue
	state := "on"
	if !enable {
		value = def.OffValue
		state = "off"
	}
	script := string(raw)
	script = strings.ReplaceAll(script, "__SETTING__", def.PSName)
	script = strings.ReplaceAll(script, "__VALUE__", value)
	script = strings.ReplaceAll(script, "__LABEL__", escapePS(def.Label))
	script = strings.ReplaceAll(script, "__STATE__", state)

	out, err := runPSEncoded(ctx, script, 35*time.Second)
	msg := firstLine(out)
	if strings.HasPrefix(msg, "[XX]") {
		detail := strings.TrimSpace(strings.TrimPrefix(msg, "[XX]"))
		if detail == "" {
			detail = "Defender rejected the change"
		}
		return msg, fmt.Errorf("%s", detail)
	}
	if err != nil {
		if msg == "" {
			msg = err.Error()
		}
		return msg, err
	}
	if msg == "" {
		msg = "[OK] " + def.Label + " is now " + state
	}
	return msg, nil
}
