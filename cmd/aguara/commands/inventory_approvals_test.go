package commands

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryApprovalComparisonCLI(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	writeFiles(t, before, map[string]string{
		".codex/config.toml":    "[mcp_servers.docs]\ncommand='old-private'\ntools.publish.approval_mode='prompt'",
		".claude/settings.json": `{"permissions":{"ask":["mcp__docs__publish","Bash(old-private)"]}}`,
	})
	writeFiles(t, after, map[string]string{
		".codex/config.toml":          "[mcp_servers.docs]\ncommand='new-private'\ntools.publish.approval_mode='approve'",
		".claude/settings.json":       `{"permissions":{"allow":["mcp__docs__publish","Read(new-private)"]}}`,
		".claude/settings.local.json": `{"permissions":{"deny":["mcp__files__*"]}}`,
	})

	schema := absTestPath("../../../schema/inventory-report.schema.json")
	data, err := runReport(t, "inventory", after, "--compare-to", before, "--format", "json")
	require.NoError(t, err)
	requireNoUndocumented(t, schema, data)
	for _, field := range []string{`"approval_diff"`, `"before": "prompt"`, `"after": "approve"`, `"before": "ask"`, `"after": "allow"`, `"selector": "mcp__files__*"`} {
		require.Contains(t, string(data), field)
	}
	report, err := runReport(t, "inventory", after, "--compare-to", before)
	require.NoError(t, err)
	for _, want := range []string{"Codex", "docs", "publish", "prompt -> approve", "Claude Code", "mcp__docs__publish", "ask -> allow", ".claude/settings.local.json", "not effective permissions"} {
		require.Contains(t, string(report), want)
	}
	for _, secret := range []string{"old-private", "new-private", before, after} {
		require.NotContains(t, string(data), secret)
		require.NotContains(t, string(report), secret)
	}

	same, err := runReport(t, "inventory", after, "--compare-to", after)
	require.NoError(t, err)
	require.Contains(t, string(same), "No changes")
	single, err := runReport(t, "inventory", after, "--format", "json")
	require.NoError(t, err)
	require.NotContains(t, string(single), `"approval_diff"`)
}

func TestInventoryApprovalComparisonRequiresTwoRoots(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const name = ".claude/settings.json"
	const body = `{"permissions":{"ask":["mcp__docs__publish"]}}`
	for _, dir := range []string{before, after} {
		writeFiles(t, dir, map[string]string{name: body})
	}
	requireUsageError(t, runCLI(t, "inventory", "--compare-to", before))
	requireUsageError(t, runCLI(t, "inventory", after, "--compare-to="))
	requireUsageError(t, runCLI(t, "inventory", after, "--compare-to", filepath.Join(before, name)))
	requireUsageError(t, runCLI(t, "inventory", after, "--capture", "capture.json", "--compare-to", before))
	for _, dir := range []string{before, after} {
		path := filepath.Join(dir, name)
		requireUsageError(t, runCLI(t, "inventory", after, "--compare-to", before, "-o", path), "overwrite")
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, body, string(b))
	}
}

func TestInventoryApprovalPartialCLI(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	writeFiles(t, before, map[string]string{".claude/settings.json": `{"permissions":{"allow":false}}`})
	writeFiles(t, after, map[string]string{".claude/settings.json": `{"permissions":{"allow":["mcp__docs__publish"]}}`})
	data, err := runReport(t, "inventory", after, "--compare-to", before, "--format", "json")
	require.ErrorContains(t, err, "partial")
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), data)
	require.Contains(t, string(data), `"partial": true`)
	require.Contains(t, string(data), "invalid_permissions")
	require.Contains(t, string(data), "baseline")
	require.NotContains(t, string(data), `"approval_diff"`)
	report, err := runReport(t, "inventory", after, "--compare-to", before)
	require.ErrorContains(t, err, "partial")
	require.Contains(t, string(report), "Comparison withheld")
	require.NotContains(t, string(report), "No changes")
	require.NotContains(t, string(report), " -> ")
}

func TestInventoryApprovalNoConfig(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	b, err := runReport(t, "inventory", after, "--compare-to", before)
	require.NoError(t, err)
	require.Contains(t, string(b), "No Codex or Claude Code project settings")
	require.NotContains(t, string(b), "No changes")
	writeFiles(t, before, map[string]string{".claude/settings.local.json": `{"permissions":{"ask":["mcp__docs__edit"]}}`})
	b, err = runReport(t, "inventory", after, "--compare-to", before)
	require.NoError(t, err)
	require.Contains(t, string(b), "ask -> unspecified")
	require.NotContains(t, string(b), "No Codex or Claude Code project settings")
	b, err = runReport(t, "inventory", after, "--compare-to", before, "--format", "json")
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), b)
	require.Contains(t, string(b), `"baseline_files"`)
	require.Contains(t, string(b), `"sources": []`)
}

func TestInventoryApprovalOutputAliases(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires symlinks")
	}
	before, after, other := t.TempDir(), t.TempDir(), t.TempDir()
	const body = `{"permissions":{"ask":["mcp__docs__publish"]}}`
	writeFiles(t, other, map[string]string{"settings.json": body})
	dir := filepath.Join(before, ".claude")
	require.NoError(t, os.Symlink(other, dir))
	dest := filepath.Join(dir, "settings.json")
	requireUsageError(t, runCLI(t, "inventory", after, "--compare-to", before, "-o", dest), "overwrite")
	data, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, body, string(data))

	// Conversely the output's parent may be an alias of a real settings directory.
	writeFiles(t, after, map[string]string{".claude/settings.json": body})
	alias := filepath.Join(other, "alias")
	require.NoError(t, os.Symlink(filepath.Join(after, ".claude"), alias))
	requireUsageError(t, runCLI(t, "inventory", after, "--compare-to", t.TempDir(), "-o", filepath.Join(alias, "settings.json")), "overwrite")
}

func TestInventoryApprovalExposureCLI(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	writeFiles(t, before, map[string]string{
		".codex/config.toml":    "[mcp_servers.a]\ncommand='x'\nenabled=false\n[mcp_servers.b]\ncommand='y'\ndisabled_tools=['publish']",
		".claude/settings.json": "{}",
	})
	writeFiles(t, after, map[string]string{
		".codex/config.toml": "[mcp_servers.a]\ncommand='x'\nenabled=true\n[mcp_servers.b]\ncommand='y'\nenabled_tools=[]",
	})
	report, err := runReport(t, "inventory", after, "--compare-to", before)
	require.NoError(t, err)
	for _, want := range []string{"disabled -> enabled", "enabled_tools: unspecified -> []", "disabled_tools: [publish] -> unspecified"} {
		require.Contains(t, string(report), want)
	}
	data, err := runReport(t, "inventory", after, "--compare-to", before, "--format", "json")
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), data)
	require.Contains(t, string(data), `"changes": []`)

	missing := filepath.Join(before, ".claude", "settings.local.json")
	requireUsageError(t, runCLI(t, "inventory", after, "--compare-to", before, "-o", missing), "overwrite")
	require.NoFileExists(t, missing)
}
