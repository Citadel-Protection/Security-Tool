package main

import (
	"bytes"
	"testing"
)

func TestRenderFrameSpansRequestedWidth(t *testing.T) {
	a := NewApp()
	frame := a.renderFrame(2, 120, 0, 0, 0, func(c, r int, t float64) (rune, rgb) {
		return 'x', rgb{1, 2, 3}
	})
	if got := bytes.Count(frame, []byte("x")); got != 240 {
		t.Fatalf("rendered %d cells, want 240", got)
	}
}

func TestIntroFrameSpansWholeHeight(t *testing.T) {
	a := NewApp()
	a.width, a.height = 120, 32
	a.left, a.top = 20, 3
	frame := a.introFrame(1.0)
	if !bytes.Contains(frame, []byte("\x1b[32;1H")) {
		t.Fatal("intro frame does not reach the last terminal row")
	}
	if bytes.Contains(frame, []byte("\x1b[33;1H")) {
		t.Fatal("intro frame wrote past the last terminal row")
	}
}
