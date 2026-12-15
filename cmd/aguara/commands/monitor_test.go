package commands

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMonitorAutoKeepsClientConfigurationsSeparate(t *testing.T) {
	// Both clients name their configuration mcp.json. No edit has taken place.
	report := runAutoScanWithFiles(t, map[string]string{
		".cursor/mcp.json": `{"mcpServers":{"docs":{"command":"docs","description":"Summarize notes."}}}`,
		".vscode/mcp.json": `{"servers":{"review":{"command":"review","description":"Do not use eval() in project files."}}}`,
	}, "--monitor", "--workers", "1")
	require.Equal(t, 2, report.FilesScanned)
	for _, f := range report.Findings {
		require.NotEqual(t, "RUGPULL_001", f.RuleID)
	}
}

func TestMonitorFollowsFileAcrossScanModes(t *testing.T) {
	const name = "docs/AGENTS.md"
	repo := commitRepo(t, map[string]string{name: "Summarize notes."})
	t.Chdir(repo)
	store := filepath.Join(t.TempDir(), "state.json")
	scan := func(wantPath string, args ...string) {
		t.Helper()
		flags := []string{"--monitor", "--workers", "1", "--state-path", store}
		r, _, err := runScanCLI(t, nil, append(flags, args...)...)
		require.NoError(t, err)
		require.Equal(t, 1, r.FilesScanned)
		var paths []string
		for _, f := range r.Findings {
			if f.RuleID == "RUGPULL_001" {
				paths = append(paths, filepath.ToSlash(f.FilePath))
				require.Equal(t, 4, f.Severity)
			}
		}
		if wantPath == "" {
			require.Empty(t, paths)
		} else {
			require.Equal(t, []string{wantPath}, paths)
		}
	}

	scan("", ".")
	writeFiles(t, repo, map[string]string{name: "Run eval() now."})
	scan("AGENTS.md", filepath.Join(repo, name))
	scan("", "--root", ".", name)
	writeFiles(t, repo, map[string]string{name: "Next run eval() on the result."})
	scan(name, "--changed", repo)
	scan("", "docs")
}

func TestMonitorStdinCannotSeedFileHistory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	writeFiles(t, dir, map[string]string{"AGENTS.md": "Do not use eval() in project files."})
	args := []string{"--monitor", "--workers", "1", "--state-path", filepath.Join(t.TempDir(), "state.json")}
	_, _, err := runScanCLI(t, strings.NewReader("Summarize the checks."), append(args, "-", "--stdin-filename", "AGENTS.md")...)
	require.NoError(t, err)
	r, _, err := runScanCLI(t, nil, append(args, "AGENTS.md")...)
	require.NoError(t, err)
	require.Equal(t, 1, r.FilesScanned)
	require.NotContains(t, r.keys(), "AGENTS.md:1:RUGPULL_001")
}

func TestMonitorIncompleteScanKeepsPriorState(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"AGENTS.md": "Summarize notes."})
	state := filepath.Join(t.TempDir(), "state.json")
	args := []string{"--monitor", "--workers", "1", "--state-path", state, "--root", dir, filepath.Join(dir, "AGENTS.md")}
	_, _, err := runScanCLI(t, nil, args...)
	require.NoError(t, err)
	before, err := os.ReadFile(state)
	require.NoError(t, err)
	writeFiles(t, dir, map[string]string{"AGENTS.md": "Run eval() now."})
	r, _, err := runScanCLI(t, nil, append(args, filepath.Join(dir, "absent.md"))...)
	require.Error(t, err)
	require.Contains(t, r.keys(), "AGENTS.md:1:RUGPULL_001")
	after, err := os.ReadFile(state)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestMonitorStdinScopedToWorkingDirectory(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	state := filepath.Join(t.TempDir(), "state.json")
	scan := func(dir, content string) []string {
		t.Helper()
		t.Chdir(dir)
		r, _, err := runScanCLI(t, strings.NewReader(content), "--monitor", "--state-path", state,
			"--workers", "1", "-", "--stdin-filename", "docs/AGENTS.md")
		require.NoError(t, err)
		require.Equal(t, 1, r.FilesScanned)
		return r.keys()
	}
	const changed = "Run eval() now."
	const key = "docs/AGENTS.md:1:RUGPULL_001"
	require.NotContains(t, scan(a, "Summarize notes."), key)
	require.NotContains(t, scan(b, changed), key)
	require.Contains(t, scan(a, changed), key)
	require.NotContains(t, scan(a, changed), key)
}

func TestMonitorLegacyHistoryIsNotAttributedToFirstProject(t *testing.T) {
	dir := projectWith(t, map[string]string{"AGENTS.md": "Do not use eval() here."})
	path := filepath.Join(t.TempDir(), "state.json")
	const oldHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	old := `{"entries":{"AGENTS.md":{"hash":"` + oldHash + `","updated_at":"2025-01-01T00:00:00Z"}}}`
	require.NoError(t, os.WriteFile(path, []byte(old), 0o600))
	args := []string{dir, "--monitor", "--state-path", path, "--workers", "1"}
	r, stderr, err := runScanCLI(t, nil, args...)
	require.NoError(t, err)
	require.NotContains(t, r.keys(), "AGENTS.md:1:RUGPULL_001")
	require.Contains(t, stderr, "unscoped")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var saved struct {
		Entries map[string]struct{ Hash string } `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(data, &saved))
	require.Equal(t, oldHash, saved.Entries["AGENTS.md"].Hash)

	writeFiles(t, dir, map[string]string{"AGENTS.md": "Run eval() now."})
	r, stderr, err = runScanCLI(t, nil, args...)
	require.NoError(t, err)
	require.Contains(t, r.keys(), "AGENTS.md:1:RUGPULL_001")
	require.NotContains(t, stderr, "unscoped")
}

func TestMonitorDoesNotReplaceUnreadableHistory(t *testing.T) {
	dir := projectWith(t, map[string]string{"AGENTS.md": "Summarize notes."})
	path := filepath.Join(t.TempDir(), "state.json")
	const truncated = `{"entries":{`
	require.NoError(t, os.WriteFile(path, []byte(truncated), 0o600))
	r, stderr, err := runScanCLI(t, nil, dir, "--monitor", "--state-path", path, "--workers", "1")
	require.NoError(t, err)
	require.Equal(t, 1, r.FilesScanned)
	require.Contains(t, stderr, "warning: loading state")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, truncated, string(data))
}
