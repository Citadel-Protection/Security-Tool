package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// avArchiveTestMember is one entry used to build a container in a test.
type avArchiveTestMember struct {
	Name string
	Data []byte
}

// writeAVArchiveTestZip writes a ZIP file containing the supplied members and
// returns its path. Members are stored with deflate compression so large
// synthetic payloads stay small on disk.
func writeAVArchiveTestZip(t *testing.T, dir, name string, members []avArchiveTestMember) string {
	t.Helper()
	path := filepath.Join(dir, name)
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	zw := zip.NewWriter(file)
	for _, m := range members {
		hdr := &zip.FileHeader{Name: m.Name, Method: zip.Deflate}
		hdr.SetMode(0o644)
		entry, err := zw.CreateHeader(hdr)
		if err != nil {
			file.Close()
			t.Fatalf("create member %q: %v", m.Name, err)
		}
		if _, err := entry.Write(m.Data); err != nil {
			file.Close()
			t.Fatalf("write member %q: %v", m.Name, err)
		}
	}
	if err := zw.Close(); err != nil {
		file.Close()
		t.Fatalf("close zip %s: %v", path, err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close %s: %v", path, err)
	}
	return path
}

func TestScanAVArchiveRewritesDetection(t *testing.T) {
	root := t.TempDir()
	marker := []byte("CITADEL-ARCHIVE-MARKER payload")
	path := writeAVArchiveTestZip(t, root, "bundle.zip", []avArchiveTestMember{
		{Name: "docs/readme.txt", Data: []byte("nothing interesting here")},
		{Name: "payload/inner.txt", Data: marker},
	})

	var seen []string
	det := scanAVArchive(context.Background(), path, func(member string, data []byte, size int64) *AVIDetection {
		seen = append(seen, member)
		if !bytes.Contains(data, []byte("CITADEL-ARCHIVE-MARKER")) {
			return nil
		}
		return &AVIDetection{
			Name:   "Citadel.Test.Marker",
			Kind:   "pattern",
			Reason: "marker found in member",
		}
	})

	if len(seen) != 2 {
		t.Fatalf("callback members = %v, want 2 entries", seen)
	}
	if det == nil {
		t.Fatal("detection is nil, want finding for marked member")
	}
	if det.Path != path {
		t.Fatalf("Path = %q, want container %q", det.Path, path)
	}
	if det.Kind != "archive" {
		t.Fatalf("Kind = %q, want archive", det.Kind)
	}
	if det.Name != "Archive: Citadel.Test.Marker" {
		t.Fatalf("Name = %q, want %q", det.Name, "Archive: Citadel.Test.Marker")
	}
	if !strings.Contains(det.Reason, "payload/inner.txt") {
		t.Fatalf("Reason = %q, want member name", det.Reason)
	}
	if !strings.Contains(det.Reason, "marker found in member") {
		t.Fatalf("Reason = %q, want original reason", det.Reason)
	}
	if !strings.Contains(det.Reason, "archive container") {
		t.Fatalf("Reason = %q, want archive container note", det.Reason)
	}
	if det.SHA256 == "" {
		t.Fatal("SHA256 is empty, want member hash")
	}
	sum := sha256.Sum256(marker)
	if want := hex.EncodeToString(sum[:]); det.SHA256 != want {
		t.Fatalf("SHA256 = %q, want %q", det.SHA256, want)
	}
	if det.Size != int64(len(marker)) {
		t.Fatalf("Size = %d, want %d", det.Size, len(marker))
	}
}

func TestScanAVArchiveCleanContainer(t *testing.T) {
	root := t.TempDir()
	path := writeAVArchiveTestZip(t, root, "clean.xlsx", []avArchiveTestMember{
		{Name: "[Content_Types].xml", Data: []byte("<Types/>")},
		{Name: "xl/workbook.xml", Data: []byte("<workbook/>")},
		{Name: "xl/worksheets/sheet1.xml", Data: []byte("<worksheet/>")},
	})

	calls := 0
	det := scanAVArchive(context.Background(), path, func(member string, data []byte, size int64) *AVIDetection {
		calls++
		return nil
	})
	if det != nil {
		t.Fatalf("detection = %+v, want nil for clean container", det)
	}
	if calls != 3 {
		t.Fatalf("callback calls = %d, want 3", calls)
	}
}

func TestScanAVArchiveSkipsNonZipExtension(t *testing.T) {
	root := t.TempDir()
	// Valid ZIP content behind an extension the scanner never inspects.
	inner := writeAVArchiveTestZip(t, root, "inner.zip", []avArchiveTestMember{
		{Name: "member.txt", Data: []byte("CITADEL-ARCHIVE-MARKER")},
	})
	data, err := os.ReadFile(inner)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "renamed.iso")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	calls := 0
	det := scanAVArchive(context.Background(), path, func(member string, data []byte, size int64) *AVIDetection {
		calls++
		return &AVIDetection{Name: "should-not-happen", Reason: "unexpected"}
	})
	if det != nil {
		t.Fatalf("detection = %+v, want nil for non-archive extension", det)
	}
	if calls != 0 {
		t.Fatalf("callback calls = %d, want 0", calls)
	}
}

func TestScanAVArchiveInvalidZip(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "broken.zip")
	if err := os.WriteFile(path, []byte("this is not a zip archive at all"), 0o600); err != nil {
		t.Fatal(err)
	}

	calls := 0
	det := scanAVArchive(context.Background(), path, func(member string, data []byte, size int64) *AVIDetection {
		calls++
		return &AVIDetection{Name: "should-not-happen", Reason: "unexpected"}
	})
	if det != nil {
		t.Fatalf("detection = %+v, want nil for invalid zip", det)
	}
	if calls != 0 {
		t.Fatalf("callback calls = %d, want 0", calls)
	}

	// Missing file must behave the same way.
	missingCalls := 0
	missingDet := scanAVArchive(context.Background(), filepath.Join(root, "absent.zip"), func(member string, data []byte, size int64) *AVIDetection {
		missingCalls++
		return nil
	})
	if missingDet != nil {
		t.Fatalf("detection = %+v, want nil for missing file", missingDet)
	}
	if missingCalls != 0 {
		t.Fatalf("callback calls = %d, want 0 for missing file", missingCalls)
	}
}

func TestScanAVArchiveSkipsOversizedMember(t *testing.T) {
	root := t.TempDir()
	big := bytes.Repeat([]byte{0x41}, int(avArchiveMaxMember)+4096)
	small := []byte("CITADEL-ARCHIVE-MARKER")
	path := writeAVArchiveTestZip(t, root, "big.jar", []avArchiveTestMember{
		{Name: "huge.bin", Data: big},
		{Name: "small.txt", Data: small},
	})

	var members []string
	var sizes []int64
	det := scanAVArchive(context.Background(), path, func(member string, data []byte, size int64) *AVIDetection {
		members = append(members, member)
		sizes = append(sizes, size)
		if int64(len(data)) > avArchiveMaxMember {
			t.Fatalf("callback received %d bytes, exceeds %d cap", len(data), avArchiveMaxMember)
		}
		return nil
	})
	if det != nil {
		t.Fatalf("detection = %+v, want nil", det)
	}
	for _, name := range members {
		if name == "huge.bin" {
			t.Fatalf("oversized member was scanned: %v", members)
		}
	}
	if len(members) != 1 || members[0] != "small.txt" {
		t.Fatalf("callback members = %v, want [small.txt]", members)
	}
	if len(sizes) != 1 || sizes[0] != int64(len(small)) {
		t.Fatalf("callback sizes = %v, want %d", sizes, len(small))
	}
}

func TestScanAVArchivePassesOOXMLMacroPart(t *testing.T) {
	root := t.TempDir()
	path := writeAVArchiveTestZip(t, root, "macro.docm", []avArchiveTestMember{
		{Name: "word/document.xml", Data: []byte("<document/>")},
		{Name: "word/vbaProject.bin", Data: []byte("VBA-PROJECT-BYTES")},
		{Name: "word/media/image1.png", Data: []byte{0x89, 'P', 'N', 'G'}},
	})

	var got []string
	det := scanAVArchive(context.Background(), path, func(member string, data []byte, size int64) *AVIDetection {
		got = append(got, member)
		if member != "word/vbaProject.bin" {
			return nil
		}
		if string(data) != "VBA-PROJECT-BYTES" {
			t.Fatalf("macro part bytes = %q", string(data))
		}
		return &AVIDetection{Name: "Citadel.Macro.VBA", Reason: "macro project present"}
	})
	found := false
	for _, name := range got {
		if name == "word/vbaProject.bin" {
			found = true
		}
	}
	if !found {
		t.Fatalf("callback did not receive macro part, members = %v", got)
	}
	if det == nil {
		t.Fatal("detection is nil, want macro part finding")
	}
	if !strings.Contains(det.Reason, "word/vbaProject.bin") {
		t.Fatalf("Reason = %q, want macro member name", det.Reason)
	}
	if det.Kind != "archive" || det.Name != "Archive: Citadel.Macro.VBA" {
		t.Fatalf("detection = %+v, want archive rewrite", det)
	}
	if det.Path != path {
		t.Fatalf("Path = %q, want %q", det.Path, path)
	}
}

func TestScanAVArchiveCancelledContext(t *testing.T) {
	root := t.TempDir()
	path := writeAVArchiveTestZip(t, root, "cancel.zip", []avArchiveTestMember{
		{Name: "a.txt", Data: []byte("CITADEL-ARCHIVE-MARKER")},
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	if det := scanAVArchive(ctx, path, func(member string, data []byte, size int64) *AVIDetection {
		calls++
		return &AVIDetection{Name: "should-not-happen", Reason: "unexpected"}
	}); det != nil {
		t.Fatalf("detection = %+v, want nil for cancelled context", det)
	}
	if calls != 0 {
		t.Fatalf("callback calls = %d, want 0", calls)
	}

	// Cancellation between members must also stop inspection.
	path = writeAVArchiveTestZip(t, root, "cancel-mid.zip", []avArchiveTestMember{
		{Name: "a.txt", Data: []byte("first")},
		{Name: "b.txt", Data: []byte("second")},
		{Name: "c.txt", Data: []byte("third")},
	})
	midCtx, midCancel := context.WithCancel(context.Background())
	defer midCancel()
	midCalls := 0
	det := scanAVArchive(midCtx, path, func(member string, data []byte, size int64) *AVIDetection {
		midCalls++
		midCancel()
		return nil
	})
	if det != nil {
		t.Fatalf("detection = %+v, want nil", det)
	}
	if midCalls != 1 {
		t.Fatalf("callback calls after cancellation = %d, want 1", midCalls)
	}
}

func TestScanAVArchiveSkipsDirsAndSymlinks(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "mixed.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(file)

	dirHdr := &zip.FileHeader{Name: "docs/", Method: zip.Store}
	dirHdr.SetMode(os.ModeDir | 0o755)
	if _, err := zw.CreateHeader(dirHdr); err != nil {
		t.Fatalf("create dir member: %v", err)
	}

	linkHdr := &zip.FileHeader{Name: "link.txt", Method: zip.Deflate}
	linkHdr.SetMode(os.ModeSymlink | 0o777)
	link, err := zw.CreateHeader(linkHdr)
	if err != nil {
		t.Fatalf("create symlink member: %v", err)
	}
	if _, err := link.Write([]byte("../outside")); err != nil {
		t.Fatalf("write symlink member: %v", err)
	}

	realHdr := &zip.FileHeader{Name: "real.txt", Method: zip.Deflate}
	realHdr.SetMode(0o644)
	real, err := zw.CreateHeader(realHdr)
	if err != nil {
		t.Fatalf("create real member: %v", err)
	}
	if _, err := real.Write([]byte("CITADEL-ARCHIVE-MARKER")); err != nil {
		t.Fatalf("write real member: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	var got []string
	det := scanAVArchive(context.Background(), path, func(member string, data []byte, size int64) *AVIDetection {
		got = append(got, member)
		return nil
	})
	if det != nil {
		t.Fatalf("detection = %+v, want nil", det)
	}
	if len(got) != 1 || got[0] != "real.txt" {
		t.Fatalf("callback members = %v, want [real.txt]", got)
	}
}

func TestScanAVArchiveEntryCap(t *testing.T) {
	root := t.TempDir()
	members := make([]avArchiveTestMember, 0, avArchiveMaxEntries+16)
	for i := 0; i < avArchiveMaxEntries+16; i++ {
		members = append(members, avArchiveTestMember{
			Name: fmt.Sprintf("member-%03d.txt", i),
			Data: []byte("payload"),
		})
	}
	path := writeAVArchiveTestZip(t, root, "many.zip", members)

	calls := 0
	det := scanAVArchive(context.Background(), path, func(member string, data []byte, size int64) *AVIDetection {
		calls++
		return nil
	})
	if det != nil {
		t.Fatalf("detection = %+v, want nil", det)
	}
	if calls > avArchiveMaxEntries {
		t.Fatalf("callback calls = %d, want <= %d", calls, avArchiveMaxEntries)
	}
	if calls == 0 {
		t.Fatal("callback never ran, want bounded inspection")
	}
}

func TestScanAVArchiveTotalBudget(t *testing.T) {
	root := t.TempDir()
	// All members share one backing slice so the test itself stays small; only
	// the scanner's byte accounting is under test here.
	chunk := bytes.Repeat([]byte{0x42}, int(avArchiveMaxMember))
	members := make([]avArchiveTestMember, 0, 10)
	for i := 0; i < 10; i++ {
		members = append(members, avArchiveTestMember{
			Name: fmt.Sprintf("part%d.bin", i),
			Data: chunk,
		})
	}
	path := writeAVArchiveTestZip(t, root, "budget.zip", members)

	var total int64
	calls := 0
	det := scanAVArchive(context.Background(), path, func(member string, data []byte, size int64) *AVIDetection {
		calls++
		total += size
		return nil
	})
	if det != nil {
		t.Fatalf("detection = %+v, want nil", det)
	}
	if total > avArchiveMaxTotal {
		t.Fatalf("inspected %d bytes, want <= %d", total, avArchiveMaxTotal)
	}
	if calls >= len(members) {
		t.Fatalf("callback calls = %d, want fewer than %d after budget stop", calls, len(members))
	}
}
