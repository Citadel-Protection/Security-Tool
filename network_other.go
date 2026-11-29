//go:build !windows

package main

import (
	"context"
	"errors"
)

func discoverNetwork(ctx context.Context) (*NetSnapshot, error) {
	return nil, errors.New("LAN discovery requires Windows")
}

func controlNetwork(ctx context.Context, action, ip string, mbps int) (string, error) {
	return "", errors.New("traffic controls require Windows")
}

func scanWifi(ctx context.Context) (*WifiSnapshot, error) {
	return nil, errors.New("Wi-Fi discovery requires Windows")
}
