package commands

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	require.NotContains(t, string(data), `"partial_approval_diff"`)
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
	require.NotContains(t, string(single), `"partial_approval_diff"`)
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

func TestInventoryApprovalClaudeSkippedGlobs(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		".claude/settings.local.json": `{"permissions":{"allow":["mcp__*","mcp__draft_*","mcp__docs:*","mcp__docs__read"],"ask":["mcp__other__*"]}}`,
	})
	data, err := runReport(t, "inventory", root, "--format", "json")
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), data)
	require.Contains(t, string(data), `"ignored_allow_globs": 3`)
	require.Contains(t, string(data), "mcp__docs__read")
	require.Contains(t, string(data), "mcp__other__*")
	out, err := runReport(t, "inventory", root)
	require.NoError(t, err)
	require.Contains(t, string(out), "Ignored MCP allow patterns: 3")
	compared, err := runReport(t, "inventory", root, "--compare-to", t.TempDir())
	require.NoError(t, err)
	require.Contains(t, string(compared), "Ignored MCP allow patterns: 3")
	require.Contains(t, string(compared), "mcp__docs__read: unspecified -> allow")
	for _, ignored := range []string{"mcp__draft_*", "mcp__docs:*", "mcp__*"} {
		require.NotContains(t, string(compared), ignored)
		require.NotContains(t, string(data), ignored)
		require.NotContains(t, string(out), ignored)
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
	require.NotContains(t, string(data), `"partial_approval_diff"`)
	report, err := runReport(t, "inventory", after, "--compare-to", before)
	require.ErrorContains(t, err, "partial")
	require.Contains(t, string(report), "Comparison withheld")
	require.NotContains(t, string(report), "No changes")
	require.NotContains(t, string(report), " -> ")
}

func TestInventoryApprovalPartialFilesCLI(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const good = ".codex/config.toml"
	const bad = ".claude/settings.json"
	const server = "[mcp_servers.docs]\ncommand='private-command'\ntools.publish.approval_mode="
	writeFiles(t, before, map[string]string{
		good: server + "'prompt'",
		bad:  `{"permissions":{"ask":["mcp__docs__publish"]}}`,
	})
	writeFiles(t, after, map[string]string{
		good: server + "'approve'",
		bad:  `{"permissions":{"allow":false}}`,
	})
	args := []string{"inventory", after, "--compare-to", before}
	data, err := runReport(t, append(args, "--format", "json")...)
	require.ErrorContains(t, err, "partial")
	require.Contains(t, string(data), `"partial": true`)
	require.NotContains(t, string(data), `"approval_diff"`)
	var out struct {
		Diff struct {
			Compared []string            `json:"compared_files"`
			Skipped  []string            `json:"skipped_files"`
			Changes  []map[string]string `json:"changes"`
		} `json:"partial_approval_diff"`
	}
	require.NoError(t, json.Unmarshal(data, &out))
	require.Equal(t, []string{good}, out.Diff.Compared)
	require.Equal(t, []string{bad}, out.Diff.Skipped)
	require.Len(t, out.Diff.Changes, 1)
	require.Equal(t, good, out.Diff.Changes[0]["file"])
	require.Equal(t, "prompt", out.Diff.Changes[0]["before"])
	require.Equal(t, "approve", out.Diff.Changes[0]["after"])
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), data)
	report, err := runReport(t, args...)
	require.ErrorContains(t, err, "partial")
	for _, want := range []string{"Comparison incomplete: 1 of 2 files compared.", "Current", bad, "invalid_permissions", good, "prompt -> approve"} {
		require.Contains(t, string(report), want)
	}
	require.Less(t, strings.Index(string(report), "invalid_permissions"), strings.Index(string(report), "prompt -> approve"))
	for _, secret := range []string{"private-command", before, after, "mcp__docs__publish"} {
		require.NotContains(t, string(data), secret)
		require.NotContains(t, string(report), secret)
	}
	require.NotContains(t, string(report), "Comparison withheld")

	data, err = runReport(t, "inventory", after, "--format", "json")
	require.ErrorContains(t, err, "partial")
	require.NotContains(t, string(data), `"approval_diff"`)
	require.NotContains(t, string(data), `"partial_approval_diff"`)

	// The readable subset is unchanged, but this isn't a clean comparison.
	report, err = runReport(t, "inventory", after, "--compare-to", after)
	require.ErrorContains(t, err, "partial")
	require.Contains(t, string(report), "Comparison incomplete")
	require.Contains(t, string(report), good)
	require.Contains(t, string(report), "Earlier")
	require.Contains(t, string(report), "Current")
	require.NotContains(t, string(report), "No changes")
	require.NotContains(t, string(report), " -> ")
}

func TestInventoryApprovalPartialCoverageCLI(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	settings := map[string]string{
		".claude/settings.json":       "{}",
		".claude/settings.local.json": "{}",
		".cursor/permissions.json":    "{}",
		".github/mcp.json":            "{}",
		".codex/config.toml":          "invalid",
		".kiro/settings/mcp.json":     "{}",
	}
	writeFiles(t, before, settings)
	writeFiles(t, after, settings)
	out, err := runReport(t, "inventory", after, "--compare-to", before)
	require.ErrorContains(t, err, "partial")
	require.Contains(t, string(out), "Comparison incomplete: 5 of 6 files compared.")
	for file := range settings {
		require.Contains(t, string(out), file)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		require.LessOrEqual(t, len(line), 80, line)
	}
	require.NotContains(t, string(out), "No changes")
}

func TestInventoryApprovalNoConfig(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	b, err := runReport(t, "inventory", after, "--compare-to", before)
	require.NoError(t, err)
	require.Contains(t, string(b), "No supported project settings")
	require.NotContains(t, string(b), "No changes")
	writeFiles(t, before, map[string]string{".claude/settings.local.json": `{"permissions":{"ask":["mcp__docs__edit"]}}`})
	b, err = runReport(t, "inventory", after, "--compare-to", before)
	require.NoError(t, err)
	require.Contains(t, string(b), "ask -> unspecified")
	require.NotContains(t, string(b), "No supported project settings")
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
