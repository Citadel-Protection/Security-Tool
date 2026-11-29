package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// AVConfig controls scan roots, exclusions, and scan cost limits.
type AVConfig struct {
	Exclusions              []string `json:"exclusions"`
	QuickPaths              []string `json:"quick_paths"`
	FullRoots               []string `json:"full_roots"`
	RealtimePaths           []string `json:"realtime_paths"`
	RealtimeIntervalSeconds int      `json:"realtime_interval_seconds"`
	MaxFileMB               int64    `json:"max_file_mb"`
	HeuristicScore          int      `json:"heuristic_score"`
}

// AVIDetection is one scanner finding. A finding is not automatically removed
// or quarantined; the user decides through the console or CLI.
type AVIDetection struct {
	Time        time.Time `json:"time"`
	Path        string    `json:"path"`
	SHA256      string    `json:"sha256,omitempty"`
	Size        int64     `json:"size,omitempty"`
	Kind        string    `json:"kind"`
	Name        string    `json:"name"`
	Reason      string    `json:"reason,omitempty"`
	Score       int       `json:"score,omitempty"`
	Category    string    `json:"category,omitempty"`
	Severity    string    `json:"severity,omitempty"`
	Source      string    `json:"source,omitempty"`
	Quarantined bool      `json:"quarantined,omitempty"`
}

// AVProgress is a snapshot used by the console for live scan reporting.
type AVProgress struct {
	Scanned    int
	Skipped    int
	Errors     int
	Detections int
	Current    string
	Elapsed    time.Duration
}

// AVReport is the final result of one scan.
type AVReport struct {
	Mode             string
	Roots            []string
	Started          time.Time
	Duration         time.Duration
	Scanned          int
	Skipped          int
	Errors           int
	Detections       []AVIDetection
	SignatureVersion string
	LogPath          string
	Cancelled        bool
}

// AVEngine owns the signature set, configuration, quarantine, and log for the
// in-process antivirus module.
type AVEngine struct {
	Dir           string
	ConfigPath    string
	SignaturePath string
	LogPath       string
	Config        AVConfig
	Signatures    *AVSignatures
	Quarantine    *AVQuarantine

	mu     sync.Mutex
	recent []AVIDetection

	sigMu sync.RWMutex
}

func avStateDir() string { return filepath.Join(guardStateDir(), "av") }

// classifyAVDetection fills the user-facing category, severity, and source
// fields. Existing values are preserved so archive findings can keep the
// category of the member that matched.
func classifyAVDetection(det *AVIDetection, source string) {
	if det == nil {
		return
	}
	if det.Source == "" {
		det.Source = source
	}
	lower := strings.ToLower(det.Name)
	if det.Category == "" {
		switch {
		case strings.Contains(lower, "eicar"):
			det.Category = "test"
		case strings.Contains(lower, "pua"), strings.Contains(lower, "adware"),
			strings.Contains(lower, "unwanted"), strings.Contains(lower, "bundle"):
			det.Category = "pup"
		case det.Kind == "script":
			det.Category = "script"
		case det.Kind == "pdf":
			det.Category = "document"
		case det.Kind == "archive":
			det.Category = "archive"
		case det.Kind == "heuristic":
			det.Category = "heuristic"
		case det.Kind == "manual":
			det.Category = "manual"
		default:
			det.Category = "malware"
		}
	}
	if det.Severity == "" {
		switch {
		case det.Category == "test":
			det.Severity = "test"
		case det.Kind == "hash" || det.Kind == "pattern" || det.Category == "archive":
			det.Severity = "high"
		case det.Score >= 80:
			det.Severity = "high"
		case det.Score >= 60:
			det.Severity = "medium"
		default:
			det.Severity = "high"
		}
	}
}

const avMaxFileMB = int64(4096)

const avEngineVersion = "2.0"

func defaultAVConfig() AVConfig {
	home, _ := os.UserHomeDir()
	appData := os.Getenv("APPDATA")
	localData := os.Getenv("LOCALAPPDATA")
	programData := os.Getenv("ProgramData")
	temp := os.TempDir()

	quick := []string{}
	add := func(p string) {
		if p == "" {
			return
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		for _, existing := range quick {
			if strings.EqualFold(existing, abs) {
				return
			}
		}
		quick = append(quick, abs)
	}
	if home != "" {
		add(filepath.Join(home, "Downloads"))
		add(filepath.Join(home, "Desktop"))
	}
	add(temp)
	if localData != "" {
		add(filepath.Join(localData, "Temp"))
	}
	if appData != "" {
		add(filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
	}
	if programData != "" {
		add(filepath.Join(programData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
	}

	full := []string{}
	if drive := os.Getenv("SystemDrive"); drive != "" {
		full = append(full, drive+`\`)
	} else {
		full = append(full, "/")
	}

	realtime := append([]string(nil), quick...)
	exclusions := []string{
		filepath.Join(avStateDir(), "*"),
		`*\Windows\WinSxS\*`,
		`*\$Recycle.Bin\*`,
		`*\System Volume Information\*`,
		`*\node_modules\*`,
		`*\.git\*`,
	}
	return AVConfig{
		Exclusions:              exclusions,
		QuickPaths:              quick,
		FullRoots:               full,
		RealtimePaths:           realtime,
		RealtimeIntervalSeconds: 5,
		MaxFileMB:               512,
		HeuristicScore:          70,
	}
}

func loadAVConfig(path string) (AVConfig, error) {
	cfg := defaultAVConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("antivirus config: %w", err)
	}
	if cfg.MaxFileMB <= 0 || cfg.MaxFileMB > avMaxFileMB {
		cfg.MaxFileMB = 512
	}
	if cfg.HeuristicScore <= 0 || cfg.HeuristicScore > 100 {
		cfg.HeuristicScore = 70
	}
	if cfg.RealtimeIntervalSeconds < 2 {
		cfg.RealtimeIntervalSeconds = 5
	}
	if len(cfg.QuickPaths) == 0 {
		cfg.QuickPaths = defaultAVConfig().QuickPaths
	}
	if len(cfg.FullRoots) == 0 {
		cfg.FullRoots = defaultAVConfig().FullRoots
	}
	if len(cfg.RealtimePaths) == 0 {
		cfg.RealtimePaths = append([]string(nil), cfg.QuickPaths...)
	}
	return cfg, nil
}

func saveAVConfig(path string, cfg AVConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// OpenAVEngine creates the state directory and loads config, signatures, and
// quarantine metadata. Missing files are initialized with safe defaults.
func OpenAVEngine() (*AVEngine, error) {
	dir := avStateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(dir, "config.json")
	cfg, err := loadAVConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		if err := saveAVConfig(cfgPath, cfg); err != nil {
			return nil, err
		}
	}

	sigPath := filepath.Join(dir, "signatures.json")
	var sigs *AVSignatures
	if _, err := os.Stat(sigPath); os.IsNotExist(err) {
		boot := defaultAVSignatures()
		if err := SaveAVSignatures(sigPath, &boot); err != nil {
			return nil, err
		}
		sigs = &boot
	} else {
		sigs, err = LoadAVSignatures(sigPath)
		if err != nil {
			return nil, fmt.Errorf("signatures: %w", err)
		}
	}

	q, err := OpenAVQuarantine(filepath.Join(dir, "quarantine"))
	if err != nil {
		return nil, err
	}
	engine := &AVEngine{
		Dir:           dir,
		ConfigPath:    cfgPath,
		SignaturePath: sigPath,
		LogPath:       filepath.Join(dir, "detections.jsonl"),
		Config:        cfg,
		Signatures:    sigs,
		Quarantine:    q,
	}
	engine.loadRecent()
	return engine, nil
}

// SignatureSet returns the current immutable signature set. Updates replace the
// pointer under a lock so scans and the real-time watcher never race with an
// update.
func (e *AVEngine) SignatureSet() *AVSignatures {
	e.sigMu.RLock()
	defer e.sigMu.RUnlock()
	return e.Signatures
}

func (e *AVEngine) setSignatures(sigs *AVSignatures) {
	e.sigMu.Lock()
	e.Signatures = sigs
	e.sigMu.Unlock()
}

// ReloadSignatures replaces the in-memory set after a successful update.
func (e *AVEngine) ReloadSignatures() error {
	sigs, err := LoadAVSignatures(e.SignaturePath)
	if err != nil {
		return err
	}
	e.setSignatures(sigs)
	return nil
}

// InstallSignatures validates a source file, copies it into the engine state
// directory, and reloads it. Signature packages are not signed in this build.
func (e *AVEngine) InstallSignatures(source string) error {
	sigs, err := LoadAVSignatures(source)
	if err != nil {
		return err
	}
	if err := SaveAVSignatures(e.SignaturePath, sigs); err != nil {
		return err
	}
	e.setSignatures(sigs)
	return nil
}

func (e *AVEngine) logDetection(det AVIDetection) {
	classifyAVDetection(&det, "scan")
	e.mu.Lock()
	e.recent = append(e.recent, det)
	if len(e.recent) > 500 {
		e.recent = append([]AVIDetection(nil), e.recent[len(e.recent)-500:]...)
	}
	e.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(e.LogPath), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(e.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	data, err := json.Marshal(det)
	if err != nil {
		return
	}
	_, _ = f.Write(append(data, '\n'))
}

func (e *AVEngine) loadRecent() {
	f, err := os.Open(e.LogPath)
	if err != nil {
		return
	}
	defer f.Close()
	var all []AVIDetection
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var det AVIDetection
		if json.Unmarshal(sc.Bytes(), &det) == nil {
			all = append(all, det)
		}
	}
	if len(all) > 500 {
		all = all[len(all)-500:]
	}
	e.recent = all
}

// RecentDetections returns newest-first detection records.
func (e *AVEngine) RecentDetections(limit int) []AVIDetection {
	e.mu.Lock()
	recent := append([]AVIDetection(nil), e.recent...)
	e.mu.Unlock()
	for i := range recent {
		classifyAVDetection(&recent[i], "scan")
	}
	sort.SliceStable(recent, func(i, j int) bool {
		return recent[i].Time.After(recent[j].Time)
	})
	if limit > 0 && len(recent) > limit {
		recent = recent[:limit]
	}
	return recent
}

func (e *AVEngine) detectionCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.recent)
}

func (e *AVEngine) isExcluded(path string) bool {
	norm := filepath.Clean(path)
	lower := strings.ToLower(norm)
	for _, raw := range e.Config.Exclusions {
		ex := strings.TrimSpace(raw)
		if ex == "" {
			continue
		}
		ex = os.ExpandEnv(ex)
		exNorm := filepath.Clean(ex)
		exLower := strings.ToLower(exNorm)
		if strings.ContainsAny(exNorm, "*?") {
			if avGlobMatch(exLower, lower) {
				return true
			}
			if avGlobMatch(exLower, strings.ToLower(filepath.Base(norm))) {
				return true
			}
			continue
		}
		if lower == exLower || strings.HasPrefix(lower, strings.TrimRight(exLower, `\/`)+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// avGlobMatch matches a path-like string where * spans directory separators.
// filepath.Match intentionally does not cross separators, which makes patterns
// such as *\Windows\WinSxS\* useless for full paths. The DP is bounded by the
// pattern and path lengths and is only used for small exclusion strings.
func avGlobMatch(pattern, name string) bool {
	p := []rune(strings.ReplaceAll(pattern, `\`, "/"))
	n := []rune(strings.ReplaceAll(name, `\`, "/"))
	dp := make([]bool, len(n)+1)
	dp[0] = true
	for _, pc := range p {
		next := make([]bool, len(n)+1)
		switch pc {
		case '*':
			next[0] = dp[0]
			for j := 1; j <= len(n); j++ {
				next[j] = dp[j] || next[j-1]
			}
		case '?':
			for j := 1; j <= len(n); j++ {
				next[j] = dp[j-1]
			}
		default:
			for j := 1; j <= len(n); j++ {
				next[j] = dp[j-1] && n[j-1] == pc
			}
		}
		dp = next
	}
	return dp[len(n)]
}

func (e *AVEngine) rootsFor(mode, target string) []string {
	switch strings.ToLower(mode) {
	case "quick":
		return append([]string(nil), e.Config.QuickPaths...)
	case "full":
		return append([]string(nil), e.Config.FullRoots...)
	case "custom":
		if target != "" {
			return []string{target}
		}
	}
	return nil
}
