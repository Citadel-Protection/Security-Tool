package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	avPEWindow           = int64(8 << 20)
	avMaxQuarantineBytes = int64(256 << 20)
)

type avFileResult struct {
	path    string
	size    int64
	hash    string
	det     *AVIDetection
	skipped bool
	err     error
}

// Scan walks the selected roots with a small worker pool. It never deletes or
// quarantines a file; detections are logged and returned to the caller.
func (e *AVEngine) Scan(ctx context.Context, mode, target string, progress func(AVProgress)) (AVReport, error) {
	roots := e.rootsFor(mode, target)
	if len(roots) == 0 {
		return AVReport{}, fmt.Errorf("no scan roots configured for %q", mode)
	}
	report := AVReport{
		Mode:             mode,
		Roots:            append([]string(nil), roots...),
		Started:          time.Now(),
		SignatureVersion: e.SignatureSet().Version,
		LogPath:          e.LogPath,
	}
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan string, 256)
	results := make(chan avFileResult, 256)
	var workers sync.WaitGroup

	workers.Add(1)
	go func() {
		defer workers.Done()
		defer close(jobs)
		for _, root := range roots {
			if scanCtx.Err() != nil {
				return
			}
			info, err := os.Stat(root)
			if err != nil {
				select {
				case results <- avFileResult{path: root, err: err}:
				case <-scanCtx.Done():
				}
				continue
			}
			if !info.IsDir() {
				if !e.isExcluded(root) {
					select {
					case jobs <- root:
					case <-scanCtx.Done():
						return
					}
				}
				continue
			}
			err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
				if scanCtx.Err() != nil {
					return filepath.SkipAll
				}
				if walkErr != nil {
					select {
					case results <- avFileResult{path: path, err: walkErr}:
					case <-scanCtx.Done():
					}
					return nil
				}
				if e.isExcluded(path) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
					return nil
				}
				select {
				case jobs <- path:
				case <-scanCtx.Done():
					return filepath.SkipAll
				}
				return nil
			})
			if err != nil && err != filepath.SkipAll && scanCtx.Err() == nil {
				select {
				case results <- avFileResult{path: root, err: err}:
				case <-scanCtx.Done():
				}
			}
		}
	}()

	workerCount := runtime.NumCPU()
	if workerCount > 8 {
		workerCount = 8
	}
	if workerCount < 2 {
		workerCount = 2
	}
	for i := 0; i < workerCount; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for path := range jobs {
				res := e.scanFile(scanCtx, path)
				select {
				case results <- res:
				case <-scanCtx.Done():
					return
				}
			}
		}()
	}
	go func() {
		workers.Wait()
		close(results)
	}()

	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	var current string
	lastProgress := time.Time{}
	emit := func(force bool) {
		if progress == nil {
			return
		}
		if !force && time.Since(lastProgress) < 250*time.Millisecond {
			return
		}
		lastProgress = time.Now()
		progress(AVProgress{
			Scanned:    report.Scanned,
			Skipped:    report.Skipped,
			Errors:     report.Errors,
			Detections: len(report.Detections),
			Current:    current,
			Elapsed:    time.Since(report.Started),
		})
	}

	for {
		select {
		case res, ok := <-results:
			if !ok {
				report.Duration = time.Since(report.Started)
				emit(true)
				return report, nil
			}
			current = res.path
			if res.err != nil {
				report.Errors++
				continue
			}
			if res.skipped {
				report.Skipped++
				continue
			}
			report.Scanned++
			if res.det != nil {
				det := *res.det
				classifyAVDetection(&det, "scan")
				report.Detections = append(report.Detections, det)
				e.logDetection(det)
				emit(true)
			} else {
				emit(false)
			}
		case <-ticker.C:
			emit(false)
		case <-scanCtx.Done():
			report.Cancelled = true
			report.Duration = time.Since(report.Started)
			cancel()
			emit(true)
			return report, nil
		}
	}
}

func (e *AVEngine) scanFile(ctx context.Context, path string) avFileResult {
	res := avFileResult{path: path}
	info, err := os.Stat(path)
	if err != nil {
		res.err = err
		return res
	}
	if !info.Mode().IsRegular() {
		res.skipped = true
		return res
	}
	res.size = info.Size()
	maxFileMB := e.Config.MaxFileMB
	if maxFileMB <= 0 {
		maxFileMB = 512
	}
	if maxFileMB > avMaxFileMB {
		maxFileMB = avMaxFileMB
	}
	if info.Size() > maxFileMB<<20 {
		res.skipped = true
		return res
	}
	if ctx.Err() != nil {
		res.err = ctx.Err()
		return res
	}

	hash, err := hashFileContext(ctx, path)
	if err != nil {
		res.err = err
		return res
	}
	res.hash = hash
	sigs := e.SignatureSet()
	if name, ok := sigs.matchHash(hash); ok {
		det := AVIDetection{
			Time:   time.Now().UTC(),
			Path:   path,
			SHA256: hash,
			Size:   res.size,
			Kind:   "hash",
			Name:   name,
			Reason: "SHA-256 signature match",
		}
		res.det = &det
		return res
	}

	var head []byte
	if len(sigs.Patterns) > 0 {
		head, err = readHeadContext(ctx, path, sigs.patternWindow())
		if err == nil {
			if name, ok := sigs.matchPattern(head); ok {
				det := AVIDetection{
					Time:   time.Now().UTC(),
					Path:   path,
					SHA256: hash,
					Size:   res.size,
					Kind:   "pattern",
					Name:   name,
					Reason: "byte-pattern signature match",
				}
				res.det = &det
				return res
			}
		}
	}

	ext := filepath.Ext(path)
	if avContentKind(strings.ToLower(ext)) != "" {
		if head == nil || int64(len(head)) < avContentWindow {
			head, err = readHeadContext(ctx, path, avContentWindow)
		}
		if err == nil {
			kind, name, score, reasons := analyzeAVContent(path, head)
			if kind != "" && score >= avContentMinScore && len(reasons) >= 2 {
				det := AVIDetection{
					Time:   time.Now().UTC(),
					Path:   path,
					SHA256: hash,
					Size:   res.size,
					Kind:   kind,
					Name:   name,
					Reason: strings.Join(reasons, "; "),
					Score:  score,
				}
				res.det = &det
				return res
			}
		}
	}

	if isPEExtension(ext) {
		data, err := readHeadContext(ctx, path, avPEWindow)
		if err == nil {
			score, reasons := analyzePE(data, res.size > int64(len(data)))
			if score >= e.Config.HeuristicScore && len(reasons) >= 2 {
				det := AVIDetection{
					Time:   time.Now().UTC(),
					Path:   path,
					SHA256: hash,
					Size:   res.size,
					Kind:   "heuristic",
					Name:   "Suspicious PE",
					Reason: strings.Join(reasons, "; "),
					Score:  score,
				}
				res.det = &det
				return res
			}
		}
	}

	if isAVArchiveExtension(ext) {
		det := scanAVArchive(ctx, path, func(member string, data []byte, size int64) *AVIDetection {
			return e.scanAVMember(member, data, size, sigs)
		})
		if det != nil {
			det.Source = "scan"
			res.det = det
			return res
		}
	}
	return res
}

// scanAVMember applies the cheap content checks to one archive member. The
// archive reader has already bounded its size and memory use.
func (e *AVEngine) scanAVMember(member string, data []byte, size int64, sigs *AVSignatures) *AVIDetection {
	if len(data) == 0 {
		return nil
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if name, ok := sigs.matchHash(hash); ok {
		det := AVIDetection{
			Time:   time.Now().UTC(),
			Path:   member,
			SHA256: hash,
			Size:   size,
			Kind:   "hash",
			Name:   name,
			Reason: "SHA-256 signature match",
		}
		classifyAVDetection(&det, "scan")
		return &det
	}
	if name, ok := sigs.matchPattern(data); ok {
		det := AVIDetection{
			Time:   time.Now().UTC(),
			Path:   member,
			SHA256: hash,
			Size:   size,
			Kind:   "pattern",
			Name:   name,
			Reason: "byte-pattern signature match",
		}
		classifyAVDetection(&det, "scan")
		return &det
	}

	contentPath := member
	if strings.EqualFold(filepath.Base(member), "vbaProject.bin") {
		// The macro-part extension is .bin, but its bytes are VBA source.
		contentPath = "vbaProject.docm"
	}
	if kind, name, score, reasons := analyzeAVContent(contentPath, data); kind != "" && score >= avContentMinScore && len(reasons) >= 2 {
		det := AVIDetection{
			Time:   time.Now().UTC(),
			Path:   member,
			SHA256: hash,
			Size:   size,
			Kind:   kind,
			Name:   name,
			Reason: strings.Join(reasons, "; "),
			Score:  score,
		}
		classifyAVDetection(&det, "scan")
		return &det
	}

	ext := strings.ToLower(filepath.Ext(member))
	if isPEExtension(ext) {
		score, reasons := analyzePE(data, size > int64(len(data)))
		if score >= e.Config.HeuristicScore && len(reasons) >= 2 {
			det := AVIDetection{
				Time:   time.Now().UTC(),
				Path:   member,
				SHA256: hash,
				Size:   size,
				Kind:   "heuristic",
				Name:   "Suspicious PE",
				Reason: strings.Join(reasons, "; "),
				Score:  score,
			}
			classifyAVDetection(&det, "scan")
			return &det
		}
	}
	return nil
}

// ScanFile runs the same checks on one file for the real-time watcher.
func (e *AVEngine) ScanFile(ctx context.Context, path string) *AVIDetection {
	res := e.scanFile(ctx, path)
	if res.det == nil {
		return nil
	}
	det := *res.det
	classifyAVDetection(&det, "realtime")
	e.logDetection(det)
	return &det
}

func hashFile(path string) (string, error) {
	return hashFileContext(context.Background(), path)
}

func hashFileContext(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, avContextReader{ctx: ctx, r: f}); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readHead(path string, limit int64) ([]byte, error) {
	return readHeadContext(context.Background(), path, limit)
}

func readHeadContext(ctx context.Context, path string, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = avDefaultPatternWindow
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(avContextReader{ctx: ctx, r: f}, limit))
}

type avContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r avContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func isPEExtension(ext string) bool {
	switch strings.ToLower(ext) {
	case ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv":
		return true
	}
	return false
}
