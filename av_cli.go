package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func runAVStatus() error {
	engine, err := OpenAVEngine()
	if err != nil {
		return err
	}
	sigs := engine.SignatureSet()
	hashes, patterns := sigs.counts()
	fmt.Println("Citadel Antivirus")
	fmt.Println("  engine ........... " + avEngineVersion + " (user mode)")
	fmt.Println("  state ............ " + engine.Dir)
	fmt.Println("  signatures ....... " + sigs.Version)
	fmt.Printf("  hash signatures .. %d\n", hashes)
	fmt.Printf("  patterns ......... %d\n", patterns)
	fmt.Printf("  updated .......... %s\n", sigs.Updated.Local().Format("2006-01-02 15:04"))
	fmt.Printf("  quarantine ....... %d entries\n", engine.Quarantine.Count())
	fmt.Printf("  recent detections  %d\n", engine.detectionCount())
	fmt.Println("  layers ........... hash, pattern, PE imports, scripts, macros, PDF, ZIP")
	fmt.Println("  coexistence ...... scans alongside Defender; Defender stays primary")
	fmt.Printf("  heuristic score .. %d (requires 2+ indicators)\n", engine.Config.HeuristicScore)
	fmt.Printf("  content score .... %d (requires 2+ indicator groups)\n", avContentMinScore)
	fmt.Printf("  max file size .... %d MB\n", engine.Config.MaxFileMB)
	fmt.Println("  quick roots:")
	for _, p := range engine.Config.QuickPaths {
		fmt.Println("    " + p)
	}
	fmt.Println("  real-time roots (native notifications + polling):")
	for _, p := range engine.Config.RealtimePaths {
		fmt.Println("    " + p)
	}
	fmt.Println("  log .............. " + engine.LogPath)
	return nil
}

func runAVScan(mode string) error {
	engine, err := OpenAVEngine()
	if err != nil {
		return err
	}
	scanMode, target, err := resolveAVTarget(mode)
	if err != nil {
		return err
	}
	fmt.Printf("Citadel Antivirus %s scan\n", scanMode)
	fmt.Printf("  signatures %s\n", engine.SignatureSet().Version)
	if target != "" {
		fmt.Printf("  target ..... %s\n", target)
	}
	last := time.Now()
	report, err := engine.Scan(context.Background(), scanMode, target, func(p AVProgress) {
		if time.Since(last) < time.Second {
			return
		}
		last = time.Now()
		fmt.Printf("  %d scanned  %d skipped  %d errors  %d detections  %s\n",
			p.Scanned, p.Skipped, p.Errors, p.Detections, p.Current)
	})
	if err != nil {
		return err
	}
	fmt.Println()
	if report.Cancelled {
		fmt.Println("Scan cancelled.")
	}
	fmt.Printf("Scanned %d files in %s; skipped %d; errors %d; detections %d.\n",
		report.Scanned, report.Duration.Round(time.Millisecond), report.Skipped, report.Errors, len(report.Detections))
	for _, det := range report.Detections {
		fmt.Printf("[XX] %s  [%s/%s]\n", det.Name, det.Severity, det.Category)
		fmt.Printf("     kind: %s\n", det.Kind)
		fmt.Println("     path: " + det.Path)
		if det.SHA256 != "" {
			fmt.Println("     sha256: " + det.SHA256)
		}
		if det.Reason != "" {
			fmt.Println("     reason: " + det.Reason)
		}
	}
	if len(report.Detections) == 0 {
		fmt.Println("[OK] No signature, content, archive, or heuristic detections.")
	} else {
		fmt.Println("[..] Findings are logged only. Nothing was deleted or quarantined.")
	}
	fmt.Println("Log: " + report.LogPath)
	return nil
}

func resolveAVTarget(arg string) (string, string, error) {
	switch strings.ToLower(strings.TrimSpace(arg)) {
	case "quick":
		return "quick", "", nil
	case "full":
		return "full", "", nil
	}
	p := strings.Trim(strings.TrimSpace(arg), "\"'")
	if p == "" {
		return "", "", fmt.Errorf("choose quick, full, or a path")
	}
	if _, err := os.Stat(p); err != nil {
		return "", "", err
	}
	return "custom", p, nil
}

func runAVUpdate(source string) error {
	engine, err := OpenAVEngine()
	if err != nil {
		return err
	}
	if strings.TrimSpace(source) == "" {
		source = filepath.Join(engine.Dir, "signatures-incoming.json")
	}
	if err := engine.InstallSignatures(source); err != nil {
		return err
	}
	sigs := engine.SignatureSet()
	hashes, patterns := sigs.counts()
	fmt.Printf("Installed signatures %s: %d hashes, %d patterns.\n", sigs.Version, hashes, patterns)
	fmt.Println("Path: " + engine.SignaturePath)
	fmt.Println("[..] Signature packages are not cryptographically signed in this build.")
	return nil
}

func runAVQuarantine(path string) error {
	engine, err := OpenAVEngine()
	if err != nil {
		return err
	}
	hash, err := hashFile(path)
	if err != nil {
		return err
	}
	det := AVIDetection{
		Time:   time.Now().UTC(),
		Path:   path,
		SHA256: hash,
		Kind:   "manual",
		Name:   "Manual quarantine",
		Reason: "requested with --av-quarantine",
	}
	classifyAVDetection(&det, "manual")
	entry, err := engine.Quarantine.Add(path, det, true)
	if err != nil {
		return err
	}
	fmt.Printf("Quarantined %s\n  id: %s\n  sha256: %s\n", entry.Original, entry.ID, entry.SHA256)
	return nil
}

func runAVRestore(id string) error {
	engine, err := OpenAVEngine()
	if err != nil {
		return err
	}
	path, err := engine.Quarantine.Restore(id)
	if err != nil {
		return err
	}
	fmt.Println("Restored " + path)
	return nil
}

func runAVDelete(id string) error {
	engine, err := OpenAVEngine()
	if err != nil {
		return err
	}
	if err := engine.Quarantine.Delete(id); err != nil {
		return err
	}
	fmt.Println("Deleted quarantine entry " + id)
	return nil
}

func runAVListQuarantine() error {
	engine, err := OpenAVEngine()
	if err != nil {
		return err
	}
	entries, err := engine.Quarantine.List()
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		fmt.Println("No quarantined files.")
		return nil
	}
	for _, entry := range entries {
		fmt.Printf("%s  %s\n", entry.ID, entry.Original)
		fmt.Printf("  %s  %d bytes  %s\n", entry.Time.Local().Format("2006-01-02 15:04"), entry.Size, entry.SHA256)
	}
	return nil
}
