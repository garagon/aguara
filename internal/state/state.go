// Package state provides a persistent JSON store for tracking file content
// hashes across scan runs. This enables rug-pull detection by comparing
// current tool descriptions against previously observed versions.
package state

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/garagon/aguara/internal/safefile"
)

// Entry represents a stored hash for a single file or description.
type Entry struct {
	Hash      string `json:"hash"`
	WarningV1 string `json:"warning_v1,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

// Keep legacy relative names separate: their project cannot be inferred,
// and a name from an old file must never be interpreted as a scoped key.
type history struct {
	Entries map[string]Entry `json:"scoped_v1"`
	Legacy  map[string]Entry `json:"entries,omitempty"`
}

// Store persists content hashes to a JSON file on disk.
type Store struct {
	mu sync.RWMutex
	history
	path    string
	loaded  os.FileInfo
	changed map[string]struct{}
}

// New creates a new Store backed by the given file path.
func New(path string) *Store {
	return &Store{
		history: history{Entries: make(map[string]Entry)},
		path:    path,
		changed: make(map[string]struct{}),
	}
}

// DefaultPath returns the default state file path (~/.aguara/state.json).
func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".aguara/state.json"
	}
	return filepath.Join(home, ".aguara", "state.json")
}

// MaxFileBytes bounds the state file read by Load.
const MaxFileBytes = 256 << 20

// Load reads the state file from disk. If the file doesn't exist,
// the store starts empty (no error). Symlinks, named pipes, devices and
// files over MaxFileBytes are rejected.
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	info, err := os.Lstat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state file is a symlink (rejected for security): %s", s.path)
	}

	// Not following a link and not blocking on a named pipe or device
	// swapped in after the Lstat above.
	data, err := safefile.ReadRegular(s.path, false, MaxFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	// Decode off to the side. Do not accept a partial or unknown format
	// and then overwrite the user's history with an empty store.
	var sections map[string]map[string]Entry
	if err := json.Unmarshal(data, &sections); err != nil {
		return err
	}
	if len(sections) == 0 {
		return fmt.Errorf("missing monitor state")
	}
	for name, entries := range sections {
		if entries == nil || (name != "scoped_v1" && name != "entries") {
			return fmt.Errorf("invalid or unsupported monitor state")
		}
		for _, entry := range entries {
			if entry.Hash == "" {
				return fmt.Errorf("missing monitor hash")
			}
		}
	}
	s.history = history{Entries: sections["scoped_v1"], Legacy: sections["entries"]}
	s.loaded = info
	clear(s.changed)
	if s.Entries == nil {
		s.Entries = make(map[string]Entry)
	}
	return nil
}

// LegacyOnly reports an upgrade from a populated relative-path store.
func (s *Store) LegacyOnly() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.Legacy) != 0 && len(s.Entries) == 0
}

// Library scans have independent stores. Serialize only the read/merge/write
// step within this process, not the scans. Separate processes need one writer.
var saveMu sync.Mutex

// Save writes the current state to disk, creating parent directories if needed.
// Directories are created with 0o700, files with 0o600 (owner-only).
// Symlinks are rejected.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	saveMu.Lock()
	defer saveMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}

	// Atomic replacement changes the inode. Only reread if another scan
	// committed since Load, and carry over just this scan's observations.
	info, err := os.Lstat(s.path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if info != nil && (s.loaded == nil || !os.SameFile(info, s.loaded) ||
		info.Size() != s.loaded.Size() || !info.ModTime().Equal(s.loaded.ModTime())) {
		latest := New(s.path)
		if err := latest.Load(); err != nil {
			return err
		}
		for k := range s.changed {
			latest.Entries[k] = s.Entries[k]
		}
		s.history = latest.history
	}

	data, err := json.MarshalIndent(s.history, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > MaxFileBytes {
		return fmt.Errorf("monitor state exceeds %d bytes", MaxFileBytes)
	}

	if err := safefile.Write(s.path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	}); err != nil {
		return err
	}
	clear(s.changed)
	return nil
}

// Get returns the entry for the given key and whether it exists.
func (s *Store) Get(key string) (Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.Entries[key]
	return e, ok
}

// Set stores a hash for the given key with the current timestamp.
func (s *Store) Set(key, hash string) {
	s.SetObservation(key, hash, "")
}

// SetObservation replaces both hashes together. A plain observation must
// not carry a previous warning's digest forward.
func (s *Store) SetObservation(key, hash, warning string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.changed[key] = struct{}{}
	s.Entries[key] = Entry{
		Hash:      hash,
		WarningV1: warning,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

// Path returns the file path of this store.
func (s *Store) Path() string {
	return s.path
}
