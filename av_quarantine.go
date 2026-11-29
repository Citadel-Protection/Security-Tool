package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// AVQuarantineEntry is the metadata for one encrypted quarantine blob.
type AVQuarantineEntry struct {
	ID            string    `json:"id"`
	Time          time.Time `json:"time"`
	Original      string    `json:"original"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	Mode          uint32    `json:"mode,omitempty"`
	Kind          string    `json:"kind,omitempty"`
	Name          string    `json:"name,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	Score         int       `json:"score,omitempty"`
	QuarantinedAt time.Time `json:"quarantined_at"`
}

// AVQuarantine stores AES-GCM encrypted copies with metadata. The key is local
// to this installation; this protects against casual inspection, not a user
// who can read the key file.
type AVQuarantine struct {
	Dir     string
	KeyPath string
}

func OpenAVQuarantine(dir string) (*AVQuarantine, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	q := &AVQuarantine{Dir: dir, KeyPath: filepath.Join(dir, "quarantine.key")}
	if _, err := q.key(); err != nil {
		return nil, err
	}
	return q, nil
}

func (q *AVQuarantine) key() ([]byte, error) {
	for attempt := 0; attempt < 50; attempt++ {
		data, err := os.ReadFile(q.KeyPath)
		if err == nil {
			if len(data) == 32 {
				return data, nil
			}
			// Another process may still be writing a newly created key.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if !os.IsNotExist(err) {
			return nil, err
		}
		f, err := os.OpenFile(q.KeyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if os.IsExist(err) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return nil, err
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			_ = f.Close()
			_ = os.Remove(q.KeyPath)
			return nil, err
		}
		_, writeErr := f.Write(key)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			_ = os.Remove(q.KeyPath)
			if writeErr != nil {
				return nil, writeErr
			}
			return nil, closeErr
		}
		return key, nil
	}
	return nil, errors.New("timed out waiting for a valid quarantine key")
}

func (q *AVQuarantine) entryPaths(id string) (string, string) {
	return filepath.Join(q.Dir, id+".q"), filepath.Join(q.Dir, id+".json")
}

func validAVQuarantineID(id string) error {
	if id == "" || id != filepath.Base(id) || strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return fmt.Errorf("invalid quarantine id %q", id)
	}
	return nil
}

// Add encrypts a file into quarantine. It leaves the original in place unless
// removeOriginal is requested, and it rechecks the hash before deleting.
func (q *AVQuarantine) Add(path string, det AVIDetection, removeOriginal bool) (AVQuarantineEntry, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return AVQuarantineEntry{}, err
	}
	path = abs
	info, err := os.Stat(path)
	if err != nil {
		return AVQuarantineEntry{}, err
	}
	if !info.Mode().IsRegular() {
		return AVQuarantineEntry{}, errors.New("quarantine only accepts regular files")
	}
	if info.Size() > avMaxQuarantineBytes {
		return AVQuarantineEntry{}, fmt.Errorf("file is larger than the %d MB quarantine limit", avMaxQuarantineBytes>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return AVQuarantineEntry{}, err
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if det.SHA256 != "" && !strings.EqualFold(det.SHA256, hash) {
		return AVQuarantineEntry{}, errors.New("file changed before it could be quarantined")
	}
	det.SHA256 = hash
	det.Size = info.Size()
	if det.Name == "" {
		det.Name = "Manual quarantine"
	}
	if det.Kind == "" {
		det.Kind = "manual"
	}
	det.Quarantined = true

	now := time.Now().UTC()
	id := now.Format("20060102T150405.000000000") + "-" + hash[:8]
	blobPath, metaPath := q.entryPaths(id)
	entry := AVQuarantineEntry{
		ID:            id,
		Time:          now,
		Original:      path,
		SHA256:        hash,
		Size:          info.Size(),
		Mode:          uint32(info.Mode().Perm()),
		Kind:          det.Kind,
		Name:          det.Name,
		Reason:        det.Reason,
		Score:         det.Score,
		QuarantinedAt: now,
	}
	meta, err := json.Marshal(entry)
	if err != nil {
		return AVQuarantineEntry{}, err
	}

	key, err := q.key()
	if err != nil {
		return AVQuarantineEntry{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return AVQuarantineEntry{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return AVQuarantineEntry{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return AVQuarantineEntry{}, err
	}
	// Bind the metadata to the ciphertext so a modified sidecar cannot redirect
	// a restore or change the expected hash.
	sealed := gcm.Seal(nil, nonce, data, meta)
	blob := append(nonce, sealed...)

	if err := writeAtomic(blobPath, blob, 0o600); err != nil {
		return AVQuarantineEntry{}, err
	}
	if err := writeAtomic(metaPath, meta, 0o600); err != nil {
		_ = os.Remove(blobPath)
		return AVQuarantineEntry{}, err
	}

	if removeOriginal {
		current, err := hashFile(path)
		if err != nil || !strings.EqualFold(current, hash) {
			return entry, errors.New("original changed after quarantine; it was left in place")
		}
		if err := os.Remove(path); err != nil {
			return entry, fmt.Errorf("quarantined copy saved, but original could not be removed: %w", err)
		}
	}
	return entry, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (q *AVQuarantine) Get(id string) (AVQuarantineEntry, error) {
	if err := validAVQuarantineID(id); err != nil {
		return AVQuarantineEntry{}, err
	}
	_, metaPath := q.entryPaths(id)
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return AVQuarantineEntry{}, err
	}
	var entry AVQuarantineEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return AVQuarantineEntry{}, err
	}
	return entry, nil
}

func (q *AVQuarantine) List() ([]AVQuarantineEntry, error) {
	entries, err := os.ReadDir(q.Dir)
	if err != nil {
		return nil, err
	}
	var out []AVQuarantineEntry
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		entry, err := q.Get(id)
		if err == nil {
			out = append(out, entry)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Time.After(out[j].Time)
	})
	return out, nil
}

func (q *AVQuarantine) Count() int {
	entries, err := q.List()
	if err != nil {
		return 0
	}
	return len(entries)
}

// Restore decrypts an entry to its original absolute path. It refuses to
// overwrite an existing file.
func (q *AVQuarantine) Restore(id string) (string, error) {
	if err := validAVQuarantineID(id); err != nil {
		return "", err
	}
	blobPath, metaPath := q.entryPaths(id)
	metaData, err := os.ReadFile(metaPath)
	if err != nil {
		return "", err
	}
	var entry AVQuarantineEntry
	if err := json.Unmarshal(metaData, &entry); err != nil {
		return "", err
	}
	if !filepath.IsAbs(entry.Original) {
		return "", errors.New("quarantine metadata does not contain an absolute restore path")
	}
	cleanOriginal := filepath.Clean(entry.Original)
	if strings.HasPrefix(strings.ToLower(cleanOriginal), strings.ToLower(filepath.Clean(q.Dir))+string(filepath.Separator)) {
		return "", errors.New("refusing to restore into the quarantine directory")
	}
	if _, err := os.Stat(cleanOriginal); err == nil {
		return "", fmt.Errorf("refusing to overwrite existing file %s", cleanOriginal)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	blob, err := os.ReadFile(blobPath)
	if err != nil {
		return "", err
	}
	key, err := q.key()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(blob) < gcm.NonceSize() {
		return "", errors.New("quarantine blob is truncated")
	}
	plain, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], metaData)
	if err != nil {
		return "", fmt.Errorf("quarantine blob failed authentication: %w", err)
	}
	sum := sha256.Sum256(plain)
	if entry.SHA256 != "" && !strings.EqualFold(hex.EncodeToString(sum[:]), entry.SHA256) {
		return "", errors.New("restored data does not match stored hash")
	}
	if err := os.MkdirAll(filepath.Dir(cleanOriginal), 0o700); err != nil {
		return "", err
	}
	mode := os.FileMode(entry.Mode)
	if mode == 0 {
		mode = 0o600
	}
	// O_EXCL makes the no-overwrite decision atomic. A crash can leave a
	// partial restored file, but it can never replace an existing one.
	f, err := os.OpenFile(cleanOriginal, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(plain); err != nil {
		_ = f.Close()
		_ = os.Remove(cleanOriginal)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(cleanOriginal)
		return "", err
	}
	_ = os.Remove(blobPath)
	_ = os.Remove(metaPath)
	return cleanOriginal, nil
}

// Delete permanently removes a quarantined entry.
func (q *AVQuarantine) Delete(id string) error {
	if err := validAVQuarantineID(id); err != nil {
		return err
	}
	blobPath, metaPath := q.entryPaths(id)
	if _, err := os.Stat(metaPath); err != nil {
		return err
	}
	if err := os.Remove(blobPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(metaPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (q *AVQuarantine) entryName(entry AVQuarantineEntry) string {
	name := filepath.Base(entry.Original)
	if name == "." || name == string(filepath.Separator) || name == "" {
		name = entry.Name
	}
	return name
}
