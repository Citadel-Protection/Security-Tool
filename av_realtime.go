package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type avStamp struct {
	size    int64
	modTime time.Time
}

// AVRealtime watches configured roots with native file notifications and a
// polling fallback. It scans new or changed files while the console is open;
// it is not a kernel minifilter and cannot block execution.
type AVRealtime struct {
	Engine   *AVEngine
	Roots    []string
	Interval time.Duration
	seen     map[string]avStamp
	lastDet  map[string]time.Time
}

func NewAVRealtime(engine *AVEngine, roots []string, interval time.Duration) *AVRealtime {
	if interval < 2*time.Second {
		interval = 5 * time.Second
	}
	return &AVRealtime{
		Engine:   engine,
		Roots:    append([]string(nil), roots...),
		Interval: interval,
		seen:     make(map[string]avStamp),
		lastDet:  make(map[string]time.Time),
	}
}

func (r *AVRealtime) Run(ctx context.Context, notify func(AVIDetection)) {
	// Native notifications make new files visible immediately; the poller
	// remains as a fallback for roots the OS will not watch and for events the
	// kernel drops while the process is busy. Watchers start before the baseline
	// walk so a file dropped during startup still produces an event.
	changed := make(chan string, 1024)
	for _, root := range r.Roots {
		root := root
		go func() {
			_ = watchAVRoot(ctx, root, func(path string) {
				select {
				case changed <- path:
				default:
				}
			})
		}()
	}

	r.baseline(ctx)

	pollTicker := time.NewTicker(r.Interval)
	defer pollTicker.Stop()
	debounce := time.NewTicker(300 * time.Millisecond)
	defer debounce.Stop()
	pending := make(map[string]time.Time)
	for {
		select {
		case <-ctx.Done():
			return
		case path := <-changed:
			if path == "" {
				// Notification buffer overflow: rescan the roots.
				clear(pending)
				r.poll(ctx, notify)
				continue
			}
			if r.Engine.isExcluded(path) {
				continue
			}
			pending[path] = time.Now()
		case <-debounce.C:
			now := time.Now()
			for path, at := range pending {
				if now.Sub(at) < 300*time.Millisecond {
					continue
				}
				delete(pending, path)
				r.scanPath(ctx, path, notify, true)
			}
		case <-pollTicker.C:
			r.poll(ctx, notify)
		}
	}
}

func (r *AVRealtime) baseline(ctx context.Context) {
	for _, root := range r.Roots {
		_ = r.walk(ctx, root, func(path string, info fs.FileInfo) {
			if ctx.Err() != nil {
				return
			}
			r.seen[path] = avStamp{size: info.Size(), modTime: info.ModTime()}
		})
	}
}

func (r *AVRealtime) poll(ctx context.Context, notify func(AVIDetection)) {
	for _, root := range r.Roots {
		_ = r.walk(ctx, root, func(path string, info fs.FileInfo) {
			if ctx.Err() != nil {
				return
			}
			r.scanPathInfo(ctx, path, info, notify, false)
		})
	}
}

func (r *AVRealtime) scanPath(ctx context.Context, path string, notify func(AVIDetection), force bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	r.scanPathInfo(ctx, path, info, notify, force)
}

func (r *AVRealtime) scanPathInfo(ctx context.Context, path string, info fs.FileInfo, notify func(AVIDetection), force bool) {
	if ctx.Err() != nil || r.Engine.isExcluded(path) {
		return
	}
	stamp := avStamp{size: info.Size(), modTime: info.ModTime()}
	prev, ok := r.seen[path]
	if !force && ok && prev.size == stamp.size && prev.modTime.Equal(stamp.modTime) {
		return
	}
	r.seen[path] = stamp
	res := r.Engine.scanFile(ctx, path)
	if res.det == nil {
		return
	}
	det := *res.det
	classifyAVDetection(&det, "realtime")
	key := fmt.Sprintf("%s\x00%d\x00%d\x00%s", strings.ToLower(path), stamp.size, stamp.modTime.UnixNano(), det.SHA256)
	now := time.Now()
	if at, ok := r.lastDet[key]; ok && now.Sub(at) < 10*time.Minute {
		return
	}
	if len(r.lastDet) > 4096 {
		for k, at := range r.lastDet {
			if now.Sub(at) > time.Hour {
				delete(r.lastDet, k)
			}
		}
		if len(r.lastDet) > 4096 {
			clear(r.lastDet)
		}
	}
	r.lastDet[key] = now
	r.Engine.logDetection(det)
	if notify != nil {
		notify(det)
	}
}

func (r *AVRealtime) walk(ctx context.Context, root string, fn func(string, fs.FileInfo)) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		if info.Mode().IsRegular() && !r.Engine.isExcluded(root) {
			fn(root, info)
		}
		return nil
	}
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return filepath.SkipAll
		}
		if walkErr != nil {
			return nil
		}
		if r.Engine.isExcluded(path) {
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
		fi, err := d.Info()
		if err == nil {
			fn(path, fi)
		}
		return nil
	})
}
