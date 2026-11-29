package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type avView int

const (
	avViewStatus avView = iota
	avViewSignatures
	avViewQuarantine
	avViewDetections
	avViewConfig
)

func (a *App) ensureAV() (*AVEngine, error) {
	if a.av != nil {
		return a.av, nil
	}
	engine, err := OpenAVEngine()
	if err != nil {
		return nil, err
	}
	a.av = engine
	return engine, nil
}

func (a *App) openAV(view avView) {
	if _, err := a.ensureAV(); err != nil {
		a.showMessage("Citadel Antivirus", "[XX] "+err.Error(), 10)
		return
	}
	a.state = stAV
	a.avScreen = view
	a.avSel = 0
	a.avPendingID = ""
	a.avPendingAction = ""
	a.avNotice = ""
}

func (a *App) startAVScan(title, mode, target string) {
	engine, err := a.ensureAV()
	if err != nil {
		a.showMessage("Citadel Antivirus", "[XX] "+err.Error(), 10)
		return
	}
	if a.runner != nil {
		a.runner.Cancel()
	}
	if a.avCancel != nil {
		a.avCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.avCancel = cancel
	a.state = stOut
	a.outTitle = title
	a.outEngine = "Citadel Antivirus"
	a.out = nil
	a.outRunning = true
	a.outDone = false
	a.outScroll = 0
	ch := make(chan outLine, 512)
	done := make(chan error, 1)
	a.outCh = ch
	a.doneCh = done

	go func() {
		defer close(ch)
		defer cancel()
		send := func(line outLine) {
			select {
			case ch <- line:
			default:
			}
		}
		report, err := engine.Scan(ctx, mode, target, func(p AVProgress) {
			send(outLine{Text: fmt.Sprintf("[..] %d scanned  %d detections  %s", p.Scanned, p.Detections, p.Current), Kind: 8})
		})
		if err != nil {
			done <- err
			return
		}
		if report.Cancelled {
			send(outLine{Text: "[!!] Scan cancelled by user.", Kind: 4})
			done <- nil
			return
		}
		send(outLine{Text: fmt.Sprintf("[OK] Scanned %d files in %s; skipped %d; errors %d.", report.Scanned, report.Duration.Round(time.Millisecond), report.Skipped, report.Errors), Kind: 7})
		if len(report.Detections) == 0 {
			send(outLine{Text: "[OK] No signature, content, archive, or heuristic detections.", Kind: 7})
		} else {
			send(outLine{Text: fmt.Sprintf("[XX] %d detection(s):", len(report.Detections)), Kind: 10})
			for _, det := range report.Detections {
				send(outLine{Text: fmt.Sprintf("[XX] %s  [%s/%s]", det.Name, det.Severity, det.Category), Kind: 10})
				send(outLine{Text: "     kind: " + det.Kind, Kind: 8})
				send(outLine{Text: "     " + det.Path, Kind: 9})
				if det.SHA256 != "" {
					send(outLine{Text: "     sha256 " + det.SHA256, Kind: 8})
				}
				if det.Reason != "" {
					send(outLine{Text: "     " + det.Reason, Kind: 8})
				}
			}
			send(outLine{Text: "[..] Nothing was deleted or quarantined automatically.", Kind: 3})
		}
		send(outLine{Text: "[..] Signatures " + report.SignatureVersion + "   log " + report.LogPath, Kind: 3})
		done <- nil
	}()
}

func (a *App) installIncomingAVSignatures() {
	engine, err := a.ensureAV()
	if err != nil {
		a.showMessage("Citadel Antivirus", "[XX] "+err.Error(), 10)
		return
	}
	incoming := filepath.Join(engine.Dir, "signatures-incoming.json")
	if _, err := os.Stat(incoming); err != nil {
		a.avNotice = "No signatures-incoming.json to install."
		a.avNoticeUntil = a.now() + 10
		a.state = stAV
		a.avScreen = avViewSignatures
		return
	}
	if err := engine.InstallSignatures(incoming); err != nil {
		a.avNotice = "Signature update failed: " + err.Error()
		a.avNoticeUntil = a.now() + 12
		a.state = stAV
		a.avScreen = avViewSignatures
		return
	}
	sigs := engine.SignatureSet()
	hashes, patterns := sigs.counts()
	a.avNotice = fmt.Sprintf("Installed %s: %d hashes, %d patterns", sigs.Version, hashes, patterns)
	a.avNoticeUntil = a.now() + 10
	a.state = stAV
	a.avScreen = avViewSignatures
}

func (a *App) avRealtimeOn() bool { return a.avRTCancel != nil }

// avDefenderLabel reports Defender's own state without pretending Citadel is
// registered with Windows Security Center.
func (a *App) avDefenderLabel() string {
	st := a.guardSnap.Status
	switch {
	case st.Time.IsZero():
		return "Defender status pending"
	case !st.Available:
		return "Defender unavailable"
	case st.Antivirus:
		return "Defender ON; Citadel scans alongside"
	default:
		return "Defender OFF; check Protection Status"
	}
}

// avDisplayPath keeps long state paths readable inside the fixed panel.
func avDisplayPath(path string) string {
	for _, env := range []string{"LOCALAPPDATA", "APPDATA", "ProgramData", "USERPROFILE"} {
		base := os.Getenv(env)
		if base == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(path), strings.ToLower(base)) {
			return "%" + env + "%" + path[len(base):]
		}
	}
	return path
}

func (a *App) startAVRealtime(t float64) bool {
	if a.avRTCancel != nil {
		return true
	}
	engine, err := a.ensureAV()
	if err != nil {
		a.avNotice = "Antivirus engine unavailable: " + err.Error()
		a.avNoticeUntil = t + 10
		a.toastText = "AV real-time unavailable: " + err.Error()
		a.toastSev = sevHigh
		a.toastUntil = t + 8
		return false
	}
	interval := time.Duration(engine.Config.RealtimeIntervalSeconds) * time.Second
	if interval < 2*time.Second {
		interval = 5 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	watcher := NewAVRealtime(engine, engine.Config.RealtimePaths, interval)
	a.avRTCancel = cancel
	go watcher.Run(ctx, func(det AVIDetection) {
		select {
		case a.avRTCh <- det:
		default:
			a.avRTDropped.Add(1)
		}
	})
	a.avNotice = fmt.Sprintf("Real-time watcher ON: notify + %s poll", interval)
	a.avNoticeUntil = t + 8
	return true
}

func (a *App) stopAVRealtime() {
	if a.avRTCancel != nil {
		a.avRTCancel()
		a.avRTCancel = nil
	}
}

func (a *App) setAVRealtime(on bool, t float64) {
	if on && !a.startAVRealtime(t) {
		on = false
	}
	if !on {
		a.stopAVRealtime()
	}
	a.settings.RealtimeProtection = on
	if err := saveAppSettings(a.settings); err != nil {
		a.settingsErr = err.Error()
		a.toastText = "Settings save failed: " + err.Error()
		a.toastSev = sevHigh
		a.toastUntil = t + 8
		return
	}
	a.settingsErr = ""
	if on {
		a.toastText = "Real-time protection ON"
	} else {
		a.toastText = "Real-time protection OFF"
	}
	a.toastSev = sevLow
	a.toastUntil = t + 6
}

func (a *App) toggleAVRealtime(t float64) {
	a.setAVRealtime(!a.avRealtimeOn(), t)
}

func (a *App) drainAV() {
	for {
		select {
		case det := <-a.avRTCh:
			a.avNotice = "Detection: " + det.Name + "  " + det.Path
			a.avNoticeUntil = a.now() + 12
			if a.state != stAV {
				a.toastText = "AV: " + det.Name + "  " + filepath.Base(det.Path)
				a.toastSev = sevHigh
				a.toastUntil = a.now() + 10
			}
		default:
			if n := a.avRTDropped.Swap(0); n > 0 {
				text := fmt.Sprintf("%d real-time detection(s) dropped; see the log.", n)
				a.avNotice = text
				a.avNoticeUntil = a.now() + 12
				a.toastText = "AV: " + text
				a.toastSev = sevHigh
				a.toastUntil = a.now() + 10
			}
			return
		}
	}
}

func (a *App) handleAVKey(k Key, t float64) {
	if a.av == nil {
		a.state = stMenu
		return
	}
	switch k.VK {
	case 0x1B:
		a.state = stMenu
		a.avPendingID = ""
		a.avPendingAction = ""
		return
	case 0x26:
		a.avPendingID = ""
		a.avPendingAction = ""
		if a.avSel > 0 {
			a.avSel--
		}
		return
	case 0x28:
		a.avPendingID = ""
		a.avPendingAction = ""
		a.avSel++
		if a.avScreen == avViewQuarantine || a.avScreen == avViewDetections {
			n := a.avListCount()
			if a.avSel >= n {
				if n == 0 {
					a.avSel = 0
				} else {
					a.avSel = n - 1
				}
			}
		} else {
			a.avSel = 0
		}
		return
	}
	if k.Ch == '0' {
		a.state = stMenu
		a.avPendingID = ""
		a.avPendingAction = ""
		return
	}
	switch a.avScreen {
	case avViewStatus:
		switch k.Ch {
		case 'q', 'Q':
			a.startAVScan("Citadel Antivirus - Quick Scan", "quick", "")
		case 'f', 'F':
			a.startAVScan("Citadel Antivirus - Full Scan", "full", "")
		case 't', 'T':
			a.toggleAVRealtime(t)
		case 'r', 'R':
			if err := a.av.ReloadSignatures(); err != nil {
				a.avNotice = "Reload failed: " + err.Error()
			} else {
				a.avNotice = "Signatures reloaded: " + a.av.SignatureSet().Version
			}
			a.avNoticeUntil = t + 8
		case 'c', 'C':
			a.avScreen = avViewConfig
			a.avSel = 0
			a.avPendingID = ""
			a.avPendingAction = ""
		case 'u', 'U':
			a.installIncomingAVSignatures()
		}
	case avViewQuarantine:
		entries, err := a.av.Quarantine.List()
		if err != nil || len(entries) == 0 || a.avSel >= len(entries) {
			return
		}
		entry := entries[a.avSel]
		switch k.Ch {
		case 'r', 'R':
			if a.avPendingID == entry.ID && a.avPendingAction == "restore" && t < a.avPendingUntil {
				path, err := a.av.Quarantine.Restore(entry.ID)
				if err != nil {
					a.avNotice = "Restore failed: " + err.Error()
				} else {
					a.avNotice = "Restored " + path
				}
				a.avNoticeUntil = t + 10
				a.avPendingID = ""
				a.avPendingAction = ""
			} else {
				a.avPendingID = entry.ID
				a.avPendingAction = "restore"
				a.avPendingUntil = t + 5
				a.avNotice = "Press R again to restore."
				a.avNoticeUntil = t + 5
			}
		case 'd', 'D':
			if a.avPendingID == entry.ID && a.avPendingAction == "delete" && t < a.avPendingUntil {
				if err := a.av.Quarantine.Delete(entry.ID); err != nil {
					a.avNotice = "Delete failed: " + err.Error()
				} else {
					a.avNotice = "Permanently deleted " + entry.ID
				}
				a.avNoticeUntil = t + 10
				a.avPendingID = ""
				a.avPendingAction = ""
			} else {
				a.avPendingID = entry.ID
				a.avPendingAction = "delete"
				a.avPendingUntil = t + 5
				a.avNotice = "Press D again to delete permanently."
				a.avNoticeUntil = t + 5
			}
		}
	case avViewSignatures:
		switch k.Ch {
		case 'u', 'U':
			a.installIncomingAVSignatures()
		case 'r', 'R':
			if err := a.av.ReloadSignatures(); err != nil {
				a.avNotice = "Reload failed: " + err.Error()
			} else {
				a.avNotice = "Signatures reloaded: " + a.av.SignatureSet().Version
			}
			a.avNoticeUntil = t + 8
		}
	case avViewDetections:
		if k.Ch != 'q' && k.Ch != 'Q' {
			return
		}
		dets := a.av.RecentDetections(50)
		if len(dets) == 0 || a.avSel < 0 || a.avSel >= len(dets) {
			return
		}
		det := dets[a.avSel]
		if det.Quarantined {
			a.avNotice = "This detection is already quarantined."
			a.avNoticeUntil = t + 6
			return
		}
		if a.avPendingID == det.Path && a.avPendingAction == "quarantine" && t < a.avPendingUntil {
			target := det
			if info, statErr := os.Stat(det.Path); statErr == nil {
				target.Size = info.Size()
			}
			if det.Kind == "archive" {
				// The stored hash belongs to the malicious member; quarantine
				// needs the container's own hash before it removes it.
				hash, err := hashFile(det.Path)
				if err != nil {
					a.avNotice = "Quarantine failed: " + err.Error()
					a.avNoticeUntil = t + 10
					a.avPendingID = ""
					a.avPendingAction = ""
					return
				}
				target.SHA256 = hash
			}
			if _, err := a.av.Quarantine.Add(det.Path, target, true); err != nil {
				a.avNotice = "Quarantine failed: " + err.Error()
			} else {
				a.avNotice = "Quarantined " + filepath.Base(det.Path)
			}
			a.avNoticeUntil = t + 10
			a.avPendingID = ""
			a.avPendingAction = ""
			return
		}
		a.avPendingID = det.Path
		a.avPendingAction = "quarantine"
		a.avPendingUntil = t + 5
		a.avNotice = "Press Q again to quarantine " + filepath.Base(det.Path) + "."
		a.avNoticeUntil = t + 5
	}
}

func avListStart(n, selected int) int {
	start := selected - rowCount + 1
	if start < 0 {
		start = 0
	}
	if max := n - rowCount; start > max {
		start = max
	}
	if start < 0 {
		start = 0
	}
	return start
}

func (a *App) avListCount() int {
	if a.av == nil {
		return 0
	}
	switch a.avScreen {
	case avViewQuarantine:
		entries, err := a.av.Quarantine.List()
		if err != nil {
			return 0
		}
		return len(entries)
	case avViewDetections:
		return len(a.av.RecentDetections(50))
	}
	return 0
}

func (a *App) buildAV(t float64) {
	engine, err := a.ensureAV()
	if err != nil {
		a.center(rowSub, "CITADEL ANTIVIRUS", 10)
		a.center(rowContent+2, truncRunes(err.Error(), innerW), 10)
		a.center(rowHint, "Esc back", 8)
		return
	}
	title := "CITADEL ANTIVIRUS"
	switch a.avScreen {
	case avViewSignatures:
		title = "CITADEL ANTIVIRUS - SIGNATURES"
	case avViewQuarantine:
		title = "CITADEL ANTIVIRUS - QUARANTINE"
	case avViewDetections:
		title = "CITADEL ANTIVIRUS - DETECTIONS"
	case avViewConfig:
		title = "CITADEL ANTIVIRUS - CONFIG"
	}
	a.center(rowSub, title, 3)

	notice := ""
	if a.avNotice != "" && t < a.avNoticeUntil {
		notice = a.avNotice
	}
	switch a.avScreen {
	case avViewSignatures:
		sigs := engine.SignatureSet()
		hashes, patterns := sigs.counts()
		a.putStr(rowContent, innerX, fmt.Sprintf("Version   %s", truncRunes(sigs.Version, innerW-10)), 5)
		a.putStr(rowContent+1, innerX, fmt.Sprintf("Updated   %s", sigs.Updated.Local().Format("2006-01-02 15:04")), 5)
		a.putStr(rowContent+2, innerX, fmt.Sprintf("Hashes    %d", hashes), 5)
		a.putStr(rowContent+3, innerX, fmt.Sprintf("Patterns  %d", patterns), 5)
		a.putStr(rowContent+4, innerX, "Path      "+truncRunes(avDisplayPath(filepath.Dir(engine.SignaturePath)), innerW-10), 8)
		a.putStr(rowContent+5, innerX, "Incoming  signatures-incoming.json", 8)
		a.center(rowInfo, "Signature packages are unsigned in this build.", 7)
		a.center(rowStatus, "Hashes and bounded byte patterns.", 7)
		a.center(rowHint, "U install incoming   R reload   Esc back", 8)
		a.center(rowExtra, "Install reads signatures-incoming.json.", 8)
	case avViewQuarantine:
		entries, err := engine.Quarantine.List()
		if err != nil {
			a.center(rowContent+2, truncRunes(err.Error(), innerW), 10)
			break
		}
		if len(entries) == 0 {
			a.center(rowContent+2, "No quarantined files.", 8)
			a.center(rowStatus, "0 entries", 7)
		} else {
			if a.avSel >= len(entries) {
				a.avSel = len(entries) - 1
			}
			start := avListStart(len(entries), a.avSel)
			for i := 0; i < rowCount && start+i < len(entries); i++ {
				index := start + i
				entry := entries[index]
				marker := "  "
				if index == a.avSel {
					marker = "> "
				}
				line := fmt.Sprintf("%s%s  %s", marker, entry.Time.Local().Format("2006-01-02 15:04"), filepath.Base(entry.Original))
				a.putStr(rowContent+i, innerX, truncRunes(line, innerW), 5)
			}
			sel := entries[a.avSel]
			a.center(rowInfo, "Selected: "+truncRunes(sel.Original, innerW-10), 6)
			a.center(rowStatus, truncRunes(sel.Name+"  "+sel.SHA256, innerW), 8)
		}
		a.center(rowHint, "R restore twice   D delete twice   Esc back", 8)
		a.center(rowExtra, "AES-GCM encrypted; restore refuses to overwrite.", 8)
	case avViewDetections:
		dets := engine.RecentDetections(50)
		if len(dets) == 0 {
			a.center(rowContent+2, "No detections logged.", 8)
		} else {
			if a.avSel >= len(dets) {
				a.avSel = len(dets) - 1
			}
			start := avListStart(len(dets), a.avSel)
			for i := 0; i < rowCount && start+i < len(dets); i++ {
				index := start + i
				det := dets[index]
				marker := "  "
				if index == a.avSel {
					marker = "> "
				}
				line := fmt.Sprintf("%s%s  %-6s %s", marker, det.Time.Local().Format("01-02 15:04"), strings.ToUpper(det.Severity), det.Name)
				a.putStr(rowContent+i, innerX, truncRunes(line, innerW), 5)
			}
			sel := dets[a.avSel]
			a.center(rowInfo, "Selected: "+truncRunes(sel.Path, innerW-10), 6)
			a.center(rowStatus, truncRunes(sel.Kind+" / "+sel.Category+" / "+sel.Severity, innerW), 8)
			a.center(rowExtra, truncRunes(sel.Reason, innerW), 8)
		}
		a.center(rowHint, "Up/Down select   Q quarantine   Esc back", 8)
	case avViewConfig:
		a.putStr(rowContent, innerX, fmt.Sprintf("Max file     %d MB", engine.Config.MaxFileMB), 5)
		a.putStr(rowContent+1, innerX, fmt.Sprintf("PE score     %d (2+ indicators)", engine.Config.HeuristicScore), 5)
		a.putStr(rowContent+2, innerX, fmt.Sprintf("Content      %d (2+ groups)", avContentMinScore), 5)
		a.putStr(rowContent+3, innerX, fmt.Sprintf("Realtime     %ds  roots %d", engine.Config.RealtimeIntervalSeconds, len(engine.Config.RealtimePaths)), 5)
		a.putStr(rowContent+4, innerX, "Config       "+truncRunes(avDisplayPath(engine.ConfigPath), innerW-13), 8)
		a.putStr(rowContent+5, innerX, "State        "+truncRunes(avDisplayPath(engine.Dir), innerW-13), 8)
		a.putStr(rowContent+6, innerX, fmt.Sprintf("Exclusions   %d", len(engine.Config.Exclusions)), 5)
		for i := 0; i < 3 && i < len(engine.Config.Exclusions); i++ {
			a.putStr(rowContent+7+i, innerX, truncRunes("  "+engine.Config.Exclusions[i], innerW), 8)
		}
		a.center(rowInfo, "Content rules cover scripts, macros, and PDFs.", 8)
		a.center(rowStatus, "Archives: ZIP/JAR/OOXML, 8 MiB per member.", 7)
		a.center(rowHint, "Esc back", 8)
	default:
		sigs := engine.SignatureSet()
		hashes, patterns := sigs.counts()
		a.putStr(rowContent, innerX, "Engine      Citadel Antivirus "+avEngineVersion+" (user mode)", 5)
		a.putStr(rowContent+1, innerX, "Signatures  "+truncRunes(sigs.Version, innerW-12), 5)
		a.putStr(rowContent+2, innerX, fmt.Sprintf("Hashes      %d    Patterns %d", hashes, patterns), 5)
		realtime := "OFF"
		if a.avRealtimeOn() {
			realtime = "ON (notify + poll)"
		}
		a.putStr(rowContent+3, innerX, "Real-time   "+realtime, 5)
		a.putStr(rowContent+4, innerX, fmt.Sprintf("Quarantine  %d    Detections %d", engine.Quarantine.Count(), engine.detectionCount()), 5)
		a.putStr(rowContent+5, innerX, "Layers      hash, pattern, PE, script, PDF, ZIP", 5)
		a.putStr(rowContent+6, innerX, fmt.Sprintf("Limits      %d MB   PE score %d", engine.Config.MaxFileMB, engine.Config.HeuristicScore), 5)
		a.putStr(rowContent+8, innerX, "Coexist     "+truncRunes(a.avDefenderLabel(), innerW-12), 5)
		a.center(rowContent+7, "[Q Quick]  [F Full]  [T Watch]  [R Reload]", 7)
		a.center(rowInfo, "Q quick   F full   T realtime   R reload", 8)
		a.center(rowStatus, "C config   U update   Esc back", 8)
		a.center(rowHint, "Scans detect and log; they do not block.", 7)
		a.center(rowExtra, "Defender stays primary; Citadel scans alongside", 8)
	}
	if notice != "" {
		a.center(rowExtra2, truncRunes(notice, innerW), 12)
	}
}
