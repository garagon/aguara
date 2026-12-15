package state

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	// Create and populate store
	s := New(path)
	s.Set("file1.md", "abc123")
	s.Set("file2.md", "def456")

	require.NoError(t, s.Save())

	// Load into a new store
	s2 := New(path)
	require.NoError(t, s2.Load())

	e1, ok := s2.Get("file1.md")
	assert.True(t, ok)
	assert.Equal(t, "abc123", e1.Hash)

	e2, ok := s2.Get("file2.md")
	assert.True(t, ok)
	assert.Equal(t, "def456", e2.Hash)

	_, ok = s2.Get("nonexistent")
	assert.False(t, ok)
}

func TestStoreLoadNonexistent(t *testing.T) {
	s := New("/tmp/nonexistent-aguara-test-state.json")
	// Should not error on missing file
	assert.NoError(t, s.Load())
	assert.Empty(t, s.Entries)
}

func TestReplaceObservationClearsWarning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := New(path)
	s.SetObservation("note", "h1", "w1")
	require.NoError(t, s.Save())

	s = New(path)
	require.NoError(t, s.Load())
	got, ok := s.Get("note")
	require.True(t, ok)
	require.Equal(t, "w1", got.WarningV1)
	s.Set("note", "h2")
	require.NoError(t, s.Save())
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "warning_v1")
}

func TestStoreRejectsInvalidHistory(t *testing.T) {
	for _, data := range []string{`null`, `{"entries":null}`, `{"scoped_v1":null}`, `{"scoped_v2":{}}`, `{"scoped_v1":{"x":null}}`} {
		path := filepath.Join(t.TempDir(), "state.json")
		require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
		s := New(path)
		require.Error(t, s.Load(), data)
	}
}

func TestMonitorOverlappingScansKeepOtherProjects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	seed := New(path)
	seed.Set("a", "original")
	require.NoError(t, seed.Save())
	// Two library calls can load the same snapshot before either saves.
	first, second := New(path), New(path)
	require.NoError(t, first.Load())
	require.NoError(t, second.Load())
	first.Set("a", "edited")
	first.Set("c", "new")
	second.Set("b", "also new")
	require.NoError(t, first.Save())
	require.NoError(t, second.Save())
	next := New(path)
	require.NoError(t, next.Load())
	for key, want := range map[string]string{"a": "edited", "b": "also new", "c": "new"} {
		got, ok := next.Get(key)
		assert.True(t, ok, key)
		assert.Equal(t, want, got.Hash, key)
	}
}

func TestStoreCreatesDirs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "deep", "state.json")

	s := New(path)
	s.Set("key", "val")
	require.NoError(t, s.Save())

	_, err := os.Stat(path)
	assert.NoError(t, err)
}

func TestStoreSaveAtomicNoTmpLeftBehind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	s := New(path)
	s.Set("key", "val")
	require.NoError(t, s.Save())

	// The .tmp file must not remain after a successful save
	_, err := os.Stat(path + ".tmp")
	assert.True(t, os.IsNotExist(err), ".tmp file should not exist after successful save")

	// The actual state file must exist and be valid
	s2 := New(path)
	require.NoError(t, s2.Load())
	e, ok := s2.Get("key")
	assert.True(t, ok)
	assert.Equal(t, "val", e.Hash)
}

func TestStoreSymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real-state.json")
	linkPath := filepath.Join(dir, "link-state.json")

	// Create a real file and a symlink pointing to it
	require.NoError(t, os.WriteFile(realPath, []byte(`{"entries":{}}`), 0o600))
	require.NoError(t, os.Symlink(realPath, linkPath))

	// Save must reject symlink
	s := New(linkPath)
	err := s.Save()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlink")

	// Load must reject symlink
	s2 := New(linkPath)
	err = s2.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlink")
}

func TestDefaultPath(t *testing.T) {
	p := DefaultPath()
	assert.Contains(t, p, "state.json")
	assert.Contains(t, p, ".aguara")
}
