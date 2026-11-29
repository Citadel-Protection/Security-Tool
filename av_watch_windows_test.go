//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unicode/utf16"
)

// avTestNotifyRecord builds one FILE_NOTIFY_INFORMATION record with
// NextEntryOffset left at zero (a single-record buffer always ends with zero).
func avTestNotifyRecord(action uint32, name string) []byte {
	units := utf16.Encode([]rune(name))
	rec := make([]byte, avNotifyHeaderSize+len(units)*2)
	binary.LittleEndian.PutUint32(rec[0:], 0)
	binary.LittleEndian.PutUint32(rec[4:], action)
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(units)*2))
	for i, u := range units {
		binary.LittleEndian.PutUint16(rec[avNotifyHeaderSize+i*2:], u)
	}
	return rec
}

// avTestNotifyBuffer concatenates records and fills NextEntryOffset the way the
// kernel does: the byte distance to the following record, zero for the last.
func avTestNotifyBuffer(recs ...[]byte) ([]byte, uint32) {
	buf := make([]byte, 0, 256)
	for _, rec := range recs {
		buf = append(buf, rec...)
	}
	offset := 0
	for offset+avNotifyHeaderSize <= len(buf) {
		nameLen := binary.LittleEndian.Uint32(buf[offset+8:])
		end := offset + avNotifyHeaderSize + int(nameLen)
		if end > len(buf) {
			break
		}
		if end == len(buf) {
			binary.LittleEndian.PutUint32(buf[offset:], 0)
			break
		}
		binary.LittleEndian.PutUint32(buf[offset:], uint32(end-offset))
		offset = end
	}
	return buf, uint32(len(buf))
}

func TestParseAVNotifyBufferScannableActions(t *testing.T) {
	buf, n := avTestNotifyBuffer(
		avTestNotifyRecord(avActionAdded, "added.exe"),
		avTestNotifyRecord(avActionRemoved, "removed.exe"),
		avTestNotifyRecord(avActionModified, "modified.exe"),
		avTestNotifyRecord(avActionRenamedOld, "old.exe"),
		avTestNotifyRecord(avActionRenamedNew, "new.exe"),
	)
	got := parseAVNotifyBuffer(buf, n)
	want := []string{"added.exe", "modified.exe", "new.exe"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseAVNotifyBuffer = %v, want %v", got, want)
	}
}

func TestParseAVNotifyBufferSubdirectoriesAndUnicode(t *testing.T) {
	buf, n := avTestNotifyBuffer(
		avTestNotifyRecord(avActionAdded, `sub\inner.txt`),
		avTestNotifyRecord(avActionModified, "caf\u00e9-\U0001f600.txt"),
	)
	got := parseAVNotifyBuffer(buf, n)
	want := []string{`sub\inner.txt`, "caf\u00e9-\U0001f600.txt"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseAVNotifyBuffer = %v, want %v", got, want)
	}
}

func TestParseAVNotifyBufferOverflowIsEmpty(t *testing.T) {
	// ReadDirectoryChanges reports an overflow as a successful read of zero
	// bytes; the watcher turns that into a single rescan request. The parser
	// itself must contribute no names.
	buf, _ := avTestNotifyBuffer(avTestNotifyRecord(avActionAdded, "ignored.exe"))
	if got := parseAVNotifyBuffer(buf, 0); len(got) != 0 {
		t.Fatalf("n=0 parseAVNotifyBuffer = %v, want no names", got)
	}
	if got := parseAVNotifyBuffer(nil, 0); len(got) != 0 {
		t.Fatalf("nil buffer parseAVNotifyBuffer = %v, want no names", got)
	}
	if got := parseAVNotifyBuffer(nil, 64); len(got) != 0 {
		t.Fatalf("nil buffer with n>0 = %v, want no names", got)
	}
}

func TestParseAVNotifyBufferClampsLength(t *testing.T) {
	// A byte count larger than the slice must be clamped, not trusted.
	buf, _ := avTestNotifyBuffer(avTestNotifyRecord(avActionAdded, "clamped.exe"))
	got := parseAVNotifyBuffer(buf, uint32(len(buf))+4096)
	if want := []string{"clamped.exe"}; !slices.Equal(got, want) {
		t.Fatalf("parseAVNotifyBuffer = %v, want %v", got, want)
	}
}

func TestParseAVNotifyBufferRejectsTruncatedRecord(t *testing.T) {
	full, _ := avTestNotifyBuffer(avTestNotifyRecord(avActionAdded, "truncated.exe"))
	// Cut the buffer in the middle of the file name but keep the claimed
	// FileNameLength, which is what a clipped read looks like.
	for _, keep := range []int{0, 1, 4, avNotifyHeaderSize - 1, avNotifyHeaderSize, avNotifyHeaderSize + 2, len(full) - 2} {
		if keep < 0 || keep > len(full) {
			continue
		}
		if got := parseAVNotifyBuffer(full[:keep], uint32(keep)); len(got) != 0 {
			t.Fatalf("truncated to %d bytes returned %v, want no names", keep, got)
		}
	}
}

func TestParseAVNotifyBufferMalformedOffsetsDoNotPanic(t *testing.T) {
	base, _ := avTestNotifyBuffer(
		avTestNotifyRecord(avActionAdded, "one.exe"),
		avTestNotifyRecord(avActionModified, "two.exe"),
	)
	cases := map[string]struct {
		buf []byte
		n   uint32
	}{
		"backwards next offset": {mutate(base, 0, 0xFFFFFFF0), uint32(len(base))},
		"zero-length advance":   {mutate(base, 0, 1), uint32(len(base))},
		"offset past end":       {mutate(base, 0, 0x7FFFFFFF), uint32(len(base))},
		"odd file name length":  {mutate(base, 8, 3), uint32(len(base))},
		"huge file name length": {mutate(base, 8, 0xFFFFFFFF), uint32(len(base))},
		"huge action":           {mutate(base, 4, 0xFFFFFFFF), uint32(len(base))},
		"n larger than buffer":  {base, uint32(len(base)) + 1},
		"empty":                 {nil, 0},
		"header sized":          {make([]byte, avNotifyHeaderSize), avNotifyHeaderSize},
		"zeroed records":        {make([]byte, avNotifyHeaderSize*2), avNotifyHeaderSize * 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("parseAVNotifyBuffer panicked: %v", r)
				}
			}()
			got := parseAVNotifyBuffer(tc.buf, tc.n)
			for _, g := range got {
				if g == "" {
					t.Fatalf("parseAVNotifyBuffer returned an empty name for %s", name)
				}
			}
		})
	}
}

// mutate returns a copy of buf with the little-endian uint32 at off replaced.
func mutate(buf []byte, off int, value uint32) []byte {
	out := make([]byte, len(buf))
	copy(out, buf)
	if off+4 <= len(out) {
		binary.LittleEndian.PutUint32(out[off:], value)
	}
	return out
}

func TestWatchAVRootRejectsNonDirectory(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := watchAVRoot(context.Background(), file, func(string) {}); err == nil {
		t.Fatal("watchAVRoot on a file returned nil, want an error")
	}
	if err := watchAVRoot(context.Background(), filepath.Join(dir, "missing"), func(string) {}); err == nil {
		t.Fatal("watchAVRoot on a missing root returned nil, want an error")
	}
	if err := watchAVRoot(context.Background(), dir, nil); err == nil {
		t.Fatal("watchAVRoot with a nil callback returned nil, want an error")
	}
}

func TestWatchAVRootCancelUnblocksRead(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- watchAVRoot(ctx, root, func(string) {}) }()

	// Give the goroutine time to park inside ReadDirectoryChangesW so the test
	// cancels a genuinely blocked call rather than a not-yet-started one.
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("watchAVRoot returned %v after cancellation, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not unblock watchAVRoot within 3s")
	}
}

func TestWatchAVRootAlreadyCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() { done <- watchAVRoot(ctx, t.TempDir(), func(string) {}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("watchAVRoot returned %v for a cancelled context, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watchAVRoot did not return for an already cancelled context")
	}
}

func TestWatchAVRootLiveNotification(t *testing.T) {
	if testing.Short() {
		t.Skip("live filesystem watch test")
	}
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	events := make(chan string, 64)
	done := make(chan error, 1)
	go func() {
		done <- watchAVRoot(ctx, root, func(p string) {
			select {
			case events <- p:
			default:
			}
		})
	}()

	target := filepath.Join(root, "created.txt")
	deadline := time.Now().Add(2 * time.Second)
	seen := false
	// The watch may not be armed on the first attempt, so rewrite the file
	// until a matching event arrives instead of sleeping for a fixed period.
	for !seen && time.Now().Before(deadline) {
		if err := os.WriteFile(target, []byte("hello"), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		select {
		case p := <-events:
			if p != "" && filepath.Clean(p) == filepath.Clean(target) {
				seen = true
			}
		case <-time.After(150 * time.Millisecond):
		}
	}
	if !seen {
		t.Fatalf("no notification for %s within 2s", target)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("watchAVRoot returned %v after cancellation, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watchAVRoot did not return within 3s of cancellation")
	}
}
