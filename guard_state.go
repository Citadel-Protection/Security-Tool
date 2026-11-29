package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// guardState is the on-disk snapshot shared with the persistent guard daemon.
// The console reads it on startup so the last background check is visible
// immediately; the daemon rewrites it after every poll.
type guardState struct {
	SavedAt  time.Time     `json:"savedAt"`
	PID      int           `json:"pid"`
	Snapshot GuardSnapshot `json:"snapshot"`
}

func guardStateDir() string {
	if base := os.Getenv("LOCALAPPDATA"); base != "" {
		return filepath.Join(base, "CitadelProtection")
	}
	if base, err := os.UserCacheDir(); err == nil {
		return filepath.Join(base, "CitadelProtection")
	}
	return filepath.Join(os.TempDir(), "CitadelProtection")
}

func guardStatePath() string { return filepath.Join(guardStateDir(), "guard-state.json") }
func guardStopPath() string  { return filepath.Join(guardStateDir(), "guard.stop") }
func guardPIDPath() string   { return filepath.Join(guardStateDir(), "guard.pid") }

func saveGuardState(snap GuardSnapshot) error {
	if err := os.MkdirAll(guardStateDir(), 0o700); err != nil {
		return err
	}
	st := guardState{SavedAt: time.Now(), PID: os.Getpid(), Snapshot: snap}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	path := guardStatePath()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	// Windows rename does not reliably replace an existing file, so drop the
	// old snapshot first. A reader that catches the gap simply retries.
	_ = os.Remove(path)
	return os.Rename(tmp, path)
}

// readGuardState reads the raw state file without a freshness check.
func readGuardState() (guardState, error) {
	data, err := os.ReadFile(guardStatePath())
	if err != nil {
		return guardState{}, err
	}
	var st guardState
	if err := json.Unmarshal(data, &st); err != nil {
		return guardState{}, err
	}
	return st, nil
}

// loadGuardState returns the last snapshot only when it is fresh enough to be
// meaningful. Old files are ignored rather than shown as current protection.
func loadGuardState(maxAge time.Duration) (GuardSnapshot, time.Time, bool) {
	st, err := readGuardState()
	if err != nil {
		return GuardSnapshot{}, time.Time{}, false
	}
	if st.SavedAt.IsZero() || time.Since(st.SavedAt) > maxAge {
		return GuardSnapshot{}, time.Time{}, false
	}
	return st.Snapshot, st.SavedAt, true
}

func requestGuardStop() error {
	if err := os.MkdirAll(guardStateDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(guardStopPath(), []byte("stop\n"), 0o600)
}

func guardStopRequested() bool {
	_, err := os.Stat(guardStopPath())
	return err == nil
}

func clearGuardStop() {
	_ = os.Remove(guardStopPath())
}
