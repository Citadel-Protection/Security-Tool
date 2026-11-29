package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AVSignatures is the validated signature set used by the scanner.
type AVSignatures struct {
	Version  string
	Updated  time.Time
	Hashes   map[string]string
	Patterns []AVPattern
}

// AVPattern is a byte sequence detected anywhere in the first MaxBytes of a
// file. Keeping the match window bounded avoids reading entire large files
// twice.
type AVPattern struct {
	Name     string
	Bytes    []byte
	MaxBytes int64
}

type avSignatureFile struct {
	Version  string            `json:"version"`
	Updated  string            `json:"updated,omitempty"`
	Hashes   map[string]string `json:"hashes"`
	Patterns []avPatternFile   `json:"patterns,omitempty"`
}

type avPatternFile struct {
	Name     string `json:"name"`
	Hex      string `json:"hex"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
}

const (
	avDefaultPatternWindow = int64(2 << 20)
	avMaxPatternWindow     = int64(16 << 20)
	avEicarHash            = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
	eicarString            = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
)

// defaultAVSignatures ships one safe test signature. Real signature sets are
// loaded from signatures.json or installed with --av-update.
func defaultAVSignatures() AVSignatures {
	return AVSignatures{
		Version: "builtin-1",
		Updated: time.Now().UTC(),
		Hashes: map[string]string{
			avEicarHash: "EICAR-Test-File",
		},
		Patterns: []AVPattern{
			{
				Name:     "EICAR-Test-File (pattern)",
				Bytes:    []byte(eicarString),
				MaxBytes: 4096,
			},
		},
	}
}

// LoadAVSignatures reads and validates a JSON signature database.
func LoadAVSignatures(path string) (*AVSignatures, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw avSignatureFile
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("signature JSON: %w", err)
	}
	set := &AVSignatures{
		Version: strings.TrimSpace(raw.Version),
		Hashes:  make(map[string]string, len(raw.Hashes)),
	}
	if set.Version == "" {
		set.Version = "unnamed"
	}
	if raw.Updated != "" {
		if t, err := time.Parse(time.RFC3339, raw.Updated); err == nil {
			set.Updated = t
		}
	}
	if set.Updated.IsZero() {
		if info, err := os.Stat(path); err == nil {
			set.Updated = info.ModTime()
		}
	}
	for hash, name := range raw.Hashes {
		h := strings.ToLower(strings.TrimSpace(hash))
		name = strings.TrimSpace(name)
		if len(h) != 64 || !isHex(h) {
			return nil, fmt.Errorf("signature hash %q is not a SHA-256 hex digest", hash)
		}
		if name == "" {
			return nil, fmt.Errorf("signature %s has no name", h)
		}
		set.Hashes[h] = name
	}
	for i, p := range raw.Patterns {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			return nil, fmt.Errorf("pattern %d has no name", i+1)
		}
		hexText := strings.TrimSpace(p.Hex)
		hexText = strings.TrimPrefix(hexText, "0x")
		decoded, err := hex.DecodeString(hexText)
		if err != nil || len(decoded) == 0 {
			return nil, fmt.Errorf("pattern %q is not valid non-empty hex", name)
		}
		window := p.MaxBytes
		if window <= 0 {
			window = avDefaultPatternWindow
		}
		if window > avMaxPatternWindow {
			window = avMaxPatternWindow
		}
		set.Patterns = append(set.Patterns, AVPattern{Name: name, Bytes: decoded, MaxBytes: window})
	}
	if len(set.Hashes) == 0 && len(set.Patterns) == 0 {
		return nil, errors.New("signature set contains no hashes or patterns")
	}
	return set, nil
}

// SaveAVSignatures writes a validated set atomically.
func SaveAVSignatures(path string, set *AVSignatures) error {
	if set == nil {
		return errors.New("nil signature set")
	}
	raw := avSignatureFile{
		Version: set.Version,
		Hashes:  set.Hashes,
	}
	if !set.Updated.IsZero() {
		raw.Updated = set.Updated.UTC().Format(time.RFC3339)
	}
	for _, p := range set.Patterns {
		raw.Patterns = append(raw.Patterns, avPatternFile{
			Name:     p.Name,
			Hex:      hex.EncodeToString(p.Bytes),
			MaxBytes: p.MaxBytes,
		})
	}
	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *AVSignatures) matchHash(hash string) (string, bool) {
	name, ok := s.Hashes[strings.ToLower(hash)]
	return name, ok
}

func (s *AVSignatures) matchPattern(data []byte) (string, bool) {
	for _, p := range s.Patterns {
		limit := len(data)
		if p.MaxBytes > 0 && int64(limit) > p.MaxBytes {
			limit = int(p.MaxBytes)
		}
		if bytes.Contains(data[:limit], p.Bytes) {
			return p.Name, true
		}
	}
	return "", false
}

func (s *AVSignatures) patternWindow() int64 {
	var max int64
	for _, p := range s.Patterns {
		if p.MaxBytes > max {
			max = p.MaxBytes
		}
	}
	if max == 0 {
		return avDefaultPatternWindow
	}
	if max > avMaxPatternWindow {
		return avMaxPatternWindow
	}
	return max
}

func (s *AVSignatures) counts() (int, int) {
	return len(s.Hashes), len(s.Patterns)
}

func isHex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
