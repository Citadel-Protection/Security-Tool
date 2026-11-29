//go:build !windows

package main

import (
	"context"
	"errors"
)

func readDefenderStatus(ctx context.Context) (*defenderStatus, error) {
	return nil, errors.New("protection status requires Windows")
}

func setDefenseToggle(ctx context.Context, id string, enable bool) (string, error) {
	return "", errors.New("protection controls require Windows")
}
