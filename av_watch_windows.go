//go:build windows

package main

// Native filesystem change notifications for the realtime scanner.
//
// av_realtime.go polls because a poller works everywhere, but polling a large
// tree is expensive. watchAVRoot gives the scanner a kernel-side heads-up:
// Windows queues ReadDirectoryChangesW records for every create, write and
// rename underneath the root, and those records are turned into the same
// "scan this path" callback the poller already uses.
//
// The kernel fills a plain byte buffer and everything here is parsed with
// explicit bounds checks, so a malformed or truncated buffer cannot panic the
// scanner. No unsafe pointers are needed: syscall.ReadDirectoryChanges takes a
// *byte, which &buf[0] already is.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	// avWatchBufferSize is big enough for a burst of activity under one root to
	// arrive in a single call instead of many tiny batches.
	avWatchBufferSize = 64 * 1024

	// avWatchShareAll is FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE. A
	// scanner must never be the reason another process fails to delete or
	// replace a file it is watching.
	avWatchShareAll = 0x00000007

	// avWatchMask is
	// FILE_NOTIFY_CHANGE_FILE_NAME|DIR_NAME|SIZE|LAST_WRITE|CREATION.
	avWatchMask = syscall.FILE_NOTIFY_CHANGE_FILE_NAME |
		syscall.FILE_NOTIFY_CHANGE_DIR_NAME |
		syscall.FILE_NOTIFY_CHANGE_SIZE |
		syscall.FILE_NOTIFY_CHANGE_LAST_WRITE |
		syscall.FILE_NOTIFY_CHANGE_CREATION

	// FILE_NOTIFY_INFORMATION action codes.
	avActionAdded      = 1
	avActionRemoved    = 2
	avActionModified   = 3
	avActionRenamedOld = 4
	avActionRenamedNew = 5

	// avNotifyHeaderSize is the fixed part of a FILE_NOTIFY_INFORMATION record:
	// NextEntryOffset, Action and FileNameLength, three DWORDs.
	avNotifyHeaderSize = 12
)

// watchAVRoot blocks and calls changed for file create/modify/rename events
// under root. It returns when ctx is cancelled or the watch fails.
//
// Events are recursive: anything created or written below root is reported,
// prefixed with root. Directories themselves are filtered out, but files inside
// a newly created directory are still reported.
//
// An empty path is passed to changed when the kernel reports a buffer overflow,
// which means the caller should rescan root rather than trust the event stream.
func watchAVRoot(ctx context.Context, root string, changed func(path string)) error {
	if root == "" {
		return errors.New("av watch: empty root")
	}
	if changed == nil {
		return errors.New("av watch: nil change callback")
	}
	if err := ctx.Err(); err != nil {
		return nil
	}

	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("av watch %s: %w", root, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("av watch: %s is not a directory", root)
	}

	name, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return fmt.Errorf("av watch %s: %w", root, err)
	}

	// FILE_FLAG_BACKUP_SEMANTICS is required to open a directory handle at all.
	handle, err := syscall.CreateFile(
		name,
		syscall.FILE_LIST_DIRECTORY,
		avWatchShareAll,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return fmt.Errorf("av watch %s: %w", root, err)
	}

	var closeOnce sync.Once
	// close aborts any in-flight ReadDirectoryChanges call and releases the
	// handle. A synchronous ReadDirectoryChanges call cannot observe ctx, so
	// cancellation has to come from outside: CancelIoEx asks the kernel to
	// abort the pending request, and closing the handle is what reliably wakes
	// the blocked call with ERROR_OPERATION_ABORTED/ERROR_INVALID_HANDLE.
	// sync.Once guarantees the handle is never closed twice.
	closeHandle := func() {
		closeOnce.Do(func() {
			_ = syscall.CancelIoEx(handle, nil)
			_ = syscall.CloseHandle(handle)
		})
	}

	stopWatcher := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
			closeHandle()
		case <-stopWatcher:
		}
	}()
	// Joining the canceller before releasing the handle keeps teardown
	// deterministic and makes sure nothing touches the handle afterwards.
	defer func() {
		close(stopWatcher)
		<-watcherDone
		closeHandle()
	}()

	buf := make([]byte, avWatchBufferSize)
	for {
		if ctx.Err() != nil {
			return nil
		}

		var n uint32
		// nil overlapped means a blocking call: this goroutine parks in the
		// kernel until a change lands or the handle is cancelled/closed.
		err := syscall.ReadDirectoryChanges(
			handle,
			&buf[0],
			uint32(len(buf)),
			true, // watch the whole subtree
			avWatchMask,
			&n,
			nil,
			0,
		)
		if err != nil {
			if ctx.Err() != nil {
				return nil // the abort we asked for; not a failure
			}
			// Real errors are returned instead of retried, so a broken handle
			// can never turn into a busy loop.
			return fmt.Errorf("av watch %s: %w", root, err)
		}

		if n == 0 {
			// The kernel dropped records because the buffer filled before it
			// was read. The lost paths cannot be recovered, so ask for a full
			// rescan of the root rather than reporting a partial picture.
			changed("")
			continue
		}

		for _, rel := range parseAVNotifyBuffer(buf, n) {
			path := filepath.Join(root, rel)
			if avWatchIsDir(path) {
				continue
			}
			changed(path)
		}
	}
}

// parseAVNotifyBuffer decodes the FILE_NOTIFY_INFORMATION records that
// ReadDirectoryChanges wrote into buf and returns the relative names worth
// scanning: added (1), modified (3) and renamed-new (5). Removed (2) and
// renamed-old (4) are dropped because the path no longer holds a file to scan.
//
// n is the byte count reported by ReadDirectoryChanges; n == 0 means an
// overflow and yields no names. n is clamped to the buffer length, every offset
// and length is bounds-checked, and malformed or truncated records simply stop
// the walk instead of panicking.
func parseAVNotifyBuffer(buf []byte, n uint32) []string {
	limit := len(buf)
	if uint64(n) < uint64(limit) {
		limit = int(n)
	}
	if limit < avNotifyHeaderSize {
		return nil
	}

	var names []string
	offset := 0
	for offset+avNotifyHeaderSize <= limit {
		next := binary.LittleEndian.Uint32(buf[offset:])
		action := binary.LittleEndian.Uint32(buf[offset+4:])
		nameLen := binary.LittleEndian.Uint32(buf[offset+8:])

		// UTF-16 code units are two bytes wide; an odd length is corrupt.
		if nameLen%2 != 0 {
			break
		}
		// Compare in 64-bit space so a huge nameLen cannot wrap.
		if int64(offset)+avNotifyHeaderSize+int64(nameLen) > int64(limit) {
			break // truncated final record
		}
		nameEnd := offset + avNotifyHeaderSize + int(nameLen)

		switch action {
		case avActionAdded, avActionModified, avActionRenamedNew:
			if name := avNotifyUTF16Name(buf[offset+avNotifyHeaderSize : nameEnd]); name != "" {
				names = append(names, name)
			}
		}

		if next == 0 {
			break // last record in the buffer
		}
		nextOffset := offset + int(next)
		// A valid NextEntryOffset always moves forward and stays in bounds.
		// Anything else risks an infinite loop, so stop.
		if nextOffset <= offset || nextOffset > limit {
			break
		}
		offset = nextOffset
	}
	return names
}

// avNotifyUTF16Name converts a little-endian UTF-16 file name without a NUL
// terminator into a Go string. UTF16ToString stops at the first NUL, which also
// strips any embedded terminator a driver may have left in place.
func avNotifyUTF16Name(raw []byte) string {
	if len(raw) < 2 {
		return ""
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	return syscall.UTF16ToString(units)
}

// avWatchIsDir reports whether path currently resolves to a directory, in which
// case there is nothing to scan. A stat error (file already renamed or deleted)
// yields false so the event is still delivered: the caller can decide.
func avWatchIsDir(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.IsDir()
}
