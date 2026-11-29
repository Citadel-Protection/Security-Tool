package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Archive inspection limits. Containers are treated as an opaque list of
// members: nothing is expanded recursively, and every read is bounded so a
// crafted ZIP cannot exhaust memory or scan budget.
const (
	avArchiveMaxEntries = 128
	avArchiveMaxMember  = int64(8 << 20)
	avArchiveMaxTotal   = int64(64 << 20)
)

// avArchiveExtensions is the closed set of ZIP-based container formats that are
// inspected. Unknown extensions are ignored so a renamed archive cannot make
// the scanner open arbitrary files.
var avArchiveExtensions = map[string]struct{}{
	".zip":   {},
	".jar":   {},
	".war":   {},
	".ear":   {},
	".docx":  {},
	".xlsx":  {},
	".pptx":  {},
	".docm":  {},
	".xlsm":  {},
	".pptm":  {},
	".vsix":  {},
	".nupkg": {},
}

// isAVArchiveExtension reports whether ext (including the dot) names a ZIP
// based container this module inspects.
func isAVArchiveExtension(ext string) bool {
	_, ok := avArchiveExtensions[strings.ToLower(strings.TrimSpace(ext))]
	return ok
}

// scanAVArchive inspects members of a ZIP container with strict limits.
// scanMember is called for each safe member and returns a detection or nil.
// The returned detection is rewritten to describe the container path.
//
// Members are never written to disk and nested archives are not expanded: the
// callback receives the raw member bytes and decides what to do with them. The
// container itself is only opened once, read-only, and closed before returning.
func scanAVArchive(ctx context.Context, path string, scanMember func(member string, data []byte, size int64) *AVIDetection) *AVIDetection {
	if ctx == nil {
		ctx = context.Background()
	}
	if scanMember == nil || ctx.Err() != nil {
		return nil
	}
	if !isAVArchiveExtension(filepath.Ext(path)) {
		return nil
	}

	rc, err := zip.OpenReader(path)
	if err != nil {
		// Unreadable, truncated, or not actually a ZIP: nothing to inspect.
		return nil
	}
	defer rc.Close()

	entries := rc.File
	if len(entries) == 0 {
		return nil
	}
	// A huge central directory must not turn into a huge scan. Only the first
	// entries are inspected; anything beyond the cap is ignored.
	if len(entries) > avArchiveMaxEntries {
		entries = entries[:avArchiveMaxEntries]
	}

	var total int64
	for _, f := range entries {
		if ctx.Err() != nil {
			return nil
		}
		if f == nil {
			continue
		}
		member := avArchiveMemberName(f.Name)
		if member == "" {
			continue
		}
		if f.FileInfo().IsDir() {
			continue
		}
		// Generic purpose bit 0 marks a traditional encrypted member.
		if f.Flags&0x1 != 0 {
			continue
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			continue
		}
		if mode != 0 && !mode.IsRegular() {
			// Devices, sockets, and other pseudo entries are not scan targets.
			continue
		}
		// The unsigned size is checked before converting: a hostile archive can
		// declare a value that overflows int64.
		if f.UncompressedSize64 > uint64(avArchiveMaxMember) {
			continue
		}
		declared := int64(f.UncompressedSize64)
		if total+declared > avArchiveMaxTotal {
			return nil
		}

		r, openErr := f.Open()
		if openErr != nil {
			continue
		}
		// LimitReader keeps the allocation bounded even when the header lies
		// about the uncompressed size. One extra byte detects an overrun.
		data, readErr := io.ReadAll(io.LimitReader(r, avArchiveMaxMember+1))
		r.Close()
		total += int64(len(data))
		if readErr != nil {
			continue
		}
		if int64(len(data)) > avArchiveMaxMember {
			continue
		}
		if total > avArchiveMaxTotal {
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}

		det := scanMember(member, data, int64(len(data)))
		if det == nil {
			continue
		}
		return avArchiveDetection(path, member, data, det)
	}
	return nil
}

// avArchiveMemberName normalizes a member path: ZIP uses forward slashes, but
// tools on Windows sometimes store backslashes. A leading "./" or "/" is
// removed so macro-part matching and reporting are stable.
func avArchiveMemberName(name string) string {
	n := strings.TrimSpace(name)
	n = strings.ReplaceAll(n, "\\", "/")
	for strings.HasPrefix(n, "./") {
		n = strings.TrimPrefix(n, "./")
	}
	n = strings.TrimPrefix(n, "/")
	if n == "" || n == "." {
		return ""
	}
	return n
}

// avArchiveBase returns the last path element of a normalized member name.
func avArchiveBase(member string) string {
	if i := strings.LastIndex(member, "/"); i >= 0 && i+1 < len(member) {
		return member[i+1:]
	}
	return member
}

// avArchiveDetection rewrites a member finding so it describes the container.
// The member hash and size are preserved (or filled in when the callback left
// them empty) because the container file itself is what the user can act on.
func avArchiveDetection(container, member string, data []byte, det *AVIDetection) *AVIDetection {
	out := *det
	out.Path = container
	out.Kind = "archive"
	// Callers normally stamp Time themselves; fill it in when they did not so a
	// container finding never lands in the log with a zero timestamp.
	if out.Time.IsZero() {
		out.Time = time.Now().UTC()
	}

	name := strings.TrimSpace(out.Name)
	if name == "" {
		name = avArchiveBase(member)
	}
	out.Name = "Archive: " + name

	if out.SHA256 == "" {
		sum := sha256.Sum256(data)
		out.SHA256 = hex.EncodeToString(sum[:])
	}
	if out.Size <= 0 {
		out.Size = int64(len(data))
	}

	reason := strings.TrimSpace(out.Reason)
	if reason == "" {
		out.Reason = "member " + member
	} else {
		out.Reason = "member " + member + ": " + reason
	}
	if !strings.Contains(strings.ToLower(out.Reason), "archive container") {
		out.Reason += " (archive container)"
	}
	return &out
}
