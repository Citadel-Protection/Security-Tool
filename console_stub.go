//go:build !windows

package main

import "errors"

// Key is one terminal key or mouse event.
type Key struct {
	Ch     rune
	VK     uint16
	Mouse  bool
	X      int
	Y      int
	Button uint32
}

// Console is a stub so the source still builds on non-Windows systems.
type Console struct{}

func openConsole() (*Console, error) {
	return nil, errors.New("the animated console requires Windows 10 or newer")
}

func (c *Console) Enter() error            { return errors.New("unsupported platform") }
func (c *Console) Exit()                   {}
func (c *Console) Size() (int, int, bool)  { return 80, 26, true }
func (c *Console) ReadKeys() []Key         { return nil }
func (c *Console) SetMouse(on bool) error  { return nil }
func (c *Console) MouseOrigin() (int, int) { return 0, 0 }
