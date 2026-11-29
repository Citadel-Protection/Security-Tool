//go:build !windows

package main

import (
	"context"
	"errors"
)

func platformSupported() bool { return false }

func pollPlatform(ctx context.Context, sinceSeconds int) (*psSnapshot, error) {
	return nil, errors.New("real-time telemetry requires Windows")
}
