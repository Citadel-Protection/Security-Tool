package main

import (
	"os"
	"testing"
)

// TestMain keeps tests away from the developer's real settings and guard
// state. Tests that need their own isolated tree still call t.Setenv.
func TestMain(m *testing.M) {
	old, had := os.LookupEnv("LOCALAPPDATA")
	dir, err := os.MkdirTemp("", "citadel-protection-test-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("LOCALAPPDATA", dir)
	code := m.Run()
	_ = os.RemoveAll(dir)
	if had {
		_ = os.Setenv("LOCALAPPDATA", old)
	} else {
		_ = os.Unsetenv("LOCALAPPDATA")
	}
	os.Exit(code)
}
