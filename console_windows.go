//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32                          = syscall.NewLazyDLL("kernel32.dll")
	procGetStdHandle                  = kernel32.NewProc("GetStdHandle")
	procGetConsoleMode                = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode                = kernel32.NewProc("SetConsoleMode")
	procGetConsoleScreenBufferInfo    = kernel32.NewProc("GetConsoleScreenBufferInfo")
	procSetConsoleScreenBufferSize    = kernel32.NewProc("SetConsoleScreenBufferSize")
	procSetConsoleWindowInfo          = kernel32.NewProc("SetConsoleWindowInfo")
	procGetNumberOfConsoleInputEvents = kernel32.NewProc("GetNumberOfConsoleInputEvents")
	procReadConsoleInputW             = kernel32.NewProc("ReadConsoleInputW")
	procGetConsoleOutputCP            = kernel32.NewProc("GetConsoleOutputCP")
	procSetConsoleOutputCP            = kernel32.NewProc("SetConsoleOutputCP")
)

const (
	stdInputHandle  = -10
	stdOutputHandle = -11

	enableProcessedOutput           = 0x0001
	enableWrapAtEOL                 = 0x0002
	enableVirtualTerminalProcessing = 0x0004
	enableProcessedInput            = 0x0001
	enableLineInput                 = 0x0002
	enableEchoInput                 = 0x0004
	enableMouseInput                = 0x0010
	enableQuickEditMode             = 0x0040
	enableExtendedFlags             = 0x0080

	keyEventType   = 1
	mouseEventType = 2
	utf8CodePage   = 65001

	mouseMoved          = 0x0001
	mouseDoubleClick    = 0x0002
	mouseWheeled        = 0x0004
	fromLeft1stButton   = 0x0001
	fromRight2ndButton  = 0x0002
	fromSecond3rdButton = 0x0004
)

type coord struct {
	X int16
	Y int16
}

type smallRect struct {
	Left   int16
	Top    int16
	Right  int16
	Bottom int16
}

type consoleScreenBufferInfo struct {
	Size              coord
	CursorPosition    coord
	Attributes        uint16
	Window            smallRect
	MaximumWindowSize coord
}

type keyEventRecord struct {
	KeyDown         int32
	RepeatCount     uint16
	VirtualKeyCode  uint16
	VirtualScanCode uint16
	UnicodeChar     uint16
	ControlKeyState uint32
}

type inputRecord struct {
	EventType uint16
	_         uint16
	Event     [16]byte
}

type mouseEventRecord struct {
	X               int16
	Y               int16
	ButtonState     uint32
	ControlKeyState uint32
	EventFlags      uint32
}

// Key is one console key or mouse event.
type Key struct {
	Ch     rune
	VK     uint16
	Mouse  bool
	X      int
	Y      int
	Button uint32
}

// Console owns the Windows console modes and screen size while the TUI runs.
type Console struct {
	out uintptr
	in  uintptr

	outMode uint32
	inMode  uint32

	origBuffer coord
	origWindow smallRect
	haveOrig   bool
	fitted     bool

	origCodePage uint32
	mouseDown    bool
	mouseRDown   bool
	originX      int
	originY      int
}

func stdHandle(n int32) uintptr {
	v := n
	r, _, _ := procGetStdHandle.Call(uintptr(v))
	return r
}

func openConsole() (*Console, error) {
	c := &Console{
		out: stdHandle(stdOutputHandle),
		in:  stdHandle(stdInputHandle),
	}
	if c.out == 0 || c.out == ^uintptr(0) || c.in == 0 || c.in == ^uintptr(0) {
		return nil, errors.New("no Windows console is attached")
	}
	if r, _, err := procGetConsoleMode.Call(c.out, uintptr(unsafe.Pointer(&c.outMode))); r == 0 {
		return nil, fmt.Errorf("console output mode unavailable: %v", err)
	}
	if r, _, err := procGetConsoleMode.Call(c.in, uintptr(unsafe.Pointer(&c.inMode))); r == 0 {
		return nil, fmt.Errorf("console input mode unavailable: %v", err)
	}
	return c, nil
}

func (c *Console) Enter() error {
	vtMode := c.outMode | enableProcessedOutput | enableWrapAtEOL | enableVirtualTerminalProcessing
	if r, _, err := procSetConsoleMode.Call(c.out, uintptr(vtMode)); r == 0 {
		return fmt.Errorf("this terminal does not support ANSI/VT output: %v", err)
	}

	rawInput := c.inMode &^ uint32(enableProcessedInput|enableLineInput|enableEchoInput|enableQuickEditMode|enableMouseInput)
	rawInput |= enableMouseInput | enableExtendedFlags
	if r, _, _ := procSetConsoleMode.Call(c.in, uintptr(rawInput)); r == 0 {
		procSetConsoleMode.Call(c.out, uintptr(c.outMode))
		return errors.New("could not switch the console to raw input mode")
	}

	if cp, _, _ := procGetConsoleOutputCP.Call(); cp != 0 {
		c.origCodePage = uint32(cp)
		procSetConsoleOutputCP.Call(utf8CodePage)
	}

	c.fit(100, 32)

	os.Stdout.WriteString("\x1b[?1049h\x1b[2J\x1b[H\x1b[?25l")
	os.Stdout.WriteString("\x1b]0;Citadel Protection\x07")
	return nil
}

func (c *Console) Exit() {
	os.Stdout.WriteString("\x1b[0m\x1b[?25h\x1b[?1049l")
	procSetConsoleMode.Call(c.in, uintptr(c.inMode))
	procSetConsoleMode.Call(c.out, uintptr(c.outMode))
	if c.origCodePage != 0 {
		procSetConsoleOutputCP.Call(uintptr(c.origCodePage))
	}
	if c.haveOrig && c.fitted {
		procSetConsoleWindowInfo.Call(c.out, 1, uintptr(unsafe.Pointer(&c.origWindow)))
		procSetConsoleScreenBufferSize.Call(c.out, uintptr(unsafe.Pointer(&c.origBuffer)))
	}
}

// SetMouse enables or disables console mouse events while keeping raw input.
func (c *Console) SetMouse(on bool) error {
	mode := c.inMode &^ uint32(enableProcessedInput|enableLineInput|enableEchoInput|enableQuickEditMode|enableMouseInput)
	mode |= enableExtendedFlags
	if on {
		mode |= enableMouseInput
	} else {
		mode |= enableQuickEditMode
	}
	if r, _, err := procSetConsoleMode.Call(c.in, uintptr(mode)); r == 0 {
		return fmt.Errorf("console mouse mode: %v", err)
	}
	return nil
}

// MouseOrigin returns the screen-buffer origin of the visible window.
func (c *Console) MouseOrigin() (int, int) {
	return c.originX, c.originY
}

func (c *Console) fit(minW, minH int16) {
	var info consoleScreenBufferInfo
	if r, _, _ := procGetConsoleScreenBufferInfo.Call(c.out, uintptr(unsafe.Pointer(&info))); r == 0 {
		return
	}
	c.origBuffer = info.Size
	c.origWindow = info.Window
	c.haveOrig = true

	winW := info.Window.Right - info.Window.Left + 1
	winH := info.Window.Bottom - info.Window.Top + 1
	if winW >= minW && winH >= minH {
		return
	}

	targetW := winW
	targetH := winH
	if targetW < minW {
		targetW = minW
	}
	if targetH < minH {
		targetH = minH
	}

	// Grow the buffer first, then the visible window. The extra rows keep
	// SetConsoleScreenBufferSize from failing on some hosts.
	if info.Size.X < targetW || info.Size.Y < targetH {
		buf := coord{X: targetW, Y: targetH + 8}
		if r, _, _ := procSetConsoleScreenBufferSize.Call(c.out, uintptr(unsafe.Pointer(&buf))); r == 0 {
			return
		}
	}
	rect := smallRect{Left: 0, Top: 0, Right: targetW - 1, Bottom: targetH - 1}
	if r, _, _ := procSetConsoleWindowInfo.Call(c.out, 1, uintptr(unsafe.Pointer(&rect))); r == 0 {
		return
	}
	// Match the buffer to the window so the scrollback is not left taller
	// than the view while the intro owns the screen.
	buf := coord{X: targetW, Y: targetH}
	procSetConsoleScreenBufferSize.Call(c.out, uintptr(unsafe.Pointer(&buf)))
	c.fitted = true
}

func (c *Console) Size() (int, int, bool) {
	var info consoleScreenBufferInfo
	if r, _, _ := procGetConsoleScreenBufferInfo.Call(c.out, uintptr(unsafe.Pointer(&info))); r == 0 {
		return 0, 0, false
	}
	c.originX = int(info.Window.Left)
	c.originY = int(info.Window.Top)
	return int(info.Window.Right - info.Window.Left + 1), int(info.Window.Bottom - info.Window.Top + 1), true
}

func (c *Console) ReadKeys() []Key {
	var n uint32
	if r, _, _ := procGetNumberOfConsoleInputEvents.Call(c.in, uintptr(unsafe.Pointer(&n))); r == 0 || n == 0 {
		return nil
	}
	if n > 64 {
		n = 64
	}
	recs := make([]inputRecord, n)
	var read uint32
	if r, _, _ := procReadConsoleInputW.Call(c.in, uintptr(unsafe.Pointer(&recs[0])), uintptr(n), uintptr(unsafe.Pointer(&read))); r == 0 {
		return nil
	}
	keys := make([]Key, 0, read)
	for i := uint32(0); i < read; i++ {
		rec := recs[i]
		switch rec.EventType {
		case keyEventType:
			ev := (*keyEventRecord)(unsafe.Pointer(&rec.Event[0]))
			if ev.KeyDown == 0 {
				continue
			}
			ch := rune(ev.UnicodeChar)
			vk := ev.VirtualKeyCode
			if ch == 0 && !isSpecialKey(vk) {
				continue
			}
			keys = append(keys, Key{Ch: ch, VK: vk})
		case mouseEventType:
			ev := (*mouseEventRecord)(unsafe.Pointer(&rec.Event[0]))
			leftDown := ev.ButtonState&fromLeft1stButton != 0
			rightDown := ev.ButtonState&fromRight2ndButton != 0
			if ev.EventFlags&mouseMoved != 0 || ev.EventFlags&mouseWheeled != 0 {
				c.mouseDown = leftDown
				c.mouseRDown = rightDown
				continue
			}
			if ev.EventFlags&mouseDoubleClick != 0 {
				c.mouseDown = leftDown
				c.mouseRDown = rightDown
				continue
			}
			if leftDown && !c.mouseDown {
				keys = append(keys, Key{
					Mouse:  true,
					X:      int(ev.X),
					Y:      int(ev.Y),
					Button: ev.ButtonState,
				})
			}
			if rightDown && !c.mouseRDown {
				keys = append(keys, Key{Mouse: true, X: int(ev.X), Y: int(ev.Y), Button: fromRight2ndButton})
			}
			c.mouseDown = leftDown
			c.mouseRDown = rightDown
		}
	}
	return keys
}

func isSpecialKey(vk uint16) bool {
	switch vk {
	case 0x08, 0x09, 0x0D, 0x1B, 0x20, 0x25, 0x26, 0x27, 0x28, 0x2E:
		return true
	}
	return false
}
