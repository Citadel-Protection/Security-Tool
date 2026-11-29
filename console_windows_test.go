//go:build windows

package main

import (
	"testing"
	"unsafe"
)

func TestConsoleInputRecordLayout(t *testing.T) {
	if got := unsafe.Sizeof(keyEventRecord{}); got != 16 {
		t.Fatalf("keyEventRecord size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(mouseEventRecord{}); got != 16 {
		t.Fatalf("mouseEventRecord size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(inputRecord{}); got != 20 {
		t.Fatalf("inputRecord size = %d, want 20", got)
	}
}
