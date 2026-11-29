//go:build !windows

package main

import "errors"

func runGuardDaemon(paused bool) error {
	return errors.New("the persistent protection guard requires Windows")
}

func spawnGuardDaemon(paused bool) error { return nil }

func stopGuardDaemon() bool { return false }

func installConsoleCloseHandler(fn func()) {}
