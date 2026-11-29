//go:build !windows

package main

import (
	"context"
	"fmt"
	"runtime"
)

// watchAVRoot reports that native filesystem notifications are unavailable on
// this platform. Callers fall back to the polling watcher in av_realtime.go,
// which behaves identically, just less efficiently.
func watchAVRoot(ctx context.Context, root string, changed func(path string)) error {
	return fmt.Errorf("citadel: native filesystem notifications are unavailable on %s; use the polling watcher", runtime.GOOS)
}
