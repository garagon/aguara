package commands

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryServerIdentityClientScopes(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const t3 = ".t3/userdata/settings.json"
	const droid = ".factory/mcp.json"
	const amp = ".config/amp/settings.jsonc"
	const warp = ".warp/.mcp.json"
	const doc = `{"mcpServers":{"docs":{"command":"old"}}}`
	writeFiles(t, before, map[string]string{
		t3:    `{"projectSettingsOverrides":{"private-place":{"mcpServers":{"docs":{"command":"old"}}}}}`,
		droid: doc,
		amp:   `{"amp.mcpServers":{"docs":{"command":"old"}}}`,
		warp:  `{"mcpServers":{"docs":{"command":"old","args":[]}}}`,
	})
	writeFiles(t, after, map[string]string{
		t3:    `{"projectSettingsOverrides":{"private-place":{"mcpServers":{"docs":{"command":"new"},"extra":{"command":"added"}}}}}`,
		droid: `{"mcpServers":{"docs":{"command":"new"}}}`,
		amp:   `{"amp.mcpServers":{"docs":{"command":"new"}}}`,
		warp:  `{"mcpServers":{"docs":{"command":"new","args":[]}}}`,
	})
	args := []string{"inventory", after, "--compare-to", before, "--user-snapshots"}
	report, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(report), "T3 Code  "+t3+"  project-1  docs: command")
	require.Contains(t, string(report), "T3 Code  "+t3+"  project-1  extra: added")
	require.Contains(t, string(report), "Factory Droid  "+droid+"  docs: command")
	require.Contains(t, string(report), "Amp  "+amp+"  docs: command")
	require.Contains(t, string(report), "Warp  "+warp+"  docs: command")
	require.NotContains(t, string(report), "private-place")
	data, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), data)
	require.NotContains(t, string(data), "private-place")
	for _, dir := range []string{before, after} {
		for _, file := range []string{t3, droid, amp, warp} {
			target := filepath.Join(dir, file)
			original, err := os.ReadFile(target)
			require.NoError(t, err)
			requireUsageError(t, runCLI(t, append(args, "-o", target)...), "must not overwrite")
			unchanged, err := os.ReadFile(target)
			require.NoError(t, err)
			require.Equal(t, original, unchanged)
		}
	}
}

func TestInventoryServerIdentityCLI(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const file = ".codex/config.toml"
	const tools = "\ntools.publish.approval_mode='approve'\n"
	writeFiles(t, before, map[string]string{
		file: "[mcp_servers.docs]\nurl='https://old.private.invalid/old?token=private-marker'" + tools,
	})
	writeFiles(t, after, map[string]string{
		file: "[mcp_servers.docs]\nurl='https://new.private.invalid/new?token=private-marker'" + tools,
	})
	args := []string{"inventory", after, "--compare-to", before}
	raw, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
	var report struct {
		SchemaVersion string                     `json:"schema_version"`
		Diff          map[string]json.RawMessage `json:"approval_diff"`
	}
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Contains(t, report.Diff, "server_identity_changes")
	require.JSONEq(t, `[{"client":"codex","file":".codex/config.toml","server":"docs","changed":["origin","path"],"retained_approvals":["publish"]}]`,
		string(report.Diff["server_identity_changes"]))
	require.Equal(t, "1.11", report.SchemaVersion)
	require.Equal(t, "1.0", reportHeader(nil).SchemaVersion, "other command contracts must not change")
	for _, key := range []string{"changes", "filters", "servers"} {
		require.JSONEq(t, "[]", string(report.Diff[key]))
	}
	text, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(text), "Server identity changes:")
	require.Contains(t, string(text), "Codex  .codex/config.toml  docs: origin, path\n    Still approved in this file: publish\n")
	for _, unexpected := range []string{"Tool approvals:", "No changes", "Server declarations:", ".private.invalid", "private-marker", "/old", "/new", before, after} {
		require.NotContains(t, string(raw), unexpected)
		require.NotContains(t, string(text), unexpected)
	}

	// An unrelated invalid input must not hide the new launch target.
	writeFiles(t, after, map[string]string{".cursor/mcp.json": `{"mcpServers":{"bad":{}}}`})
	partial, err := runReport(t, append(args, "--format", "json")...)
	require.ErrorContains(t, err, "partial")
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), partial)
	require.Contains(t, string(partial), `"partial_approval_diff"`)
	var incomplete struct {
		Diff map[string]json.RawMessage `json:"partial_approval_diff"`
	}
	require.NoError(t, json.Unmarshal(partial, &incomplete))
	require.JSONEq(t, string(report.Diff["server_identity_changes"]), string(incomplete.Diff["server_identity_changes"]))
	require.NotContains(t, string(partial), `"approval_diff"`)
	text, err = runReport(t, args...)
	require.ErrorContains(t, err, "partial")
	require.Contains(t, string(text), "docs: origin, path\n    Still approved in this file: publish\n")
	require.NotContains(t, string(text), "unchanged")
}

func TestInventoryServerIdentityUserCLI(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const file = ".cline/data/settings/cline_mcp_settings.json"
	writeFiles(t, before, map[string]string{file: `{"mcpServers":{"docs":{"command":"npx","args":["-y","@private/old"],"autoApprove":["read"]}}}`})
	writeFiles(t, after, map[string]string{file: `{"mcpServers":{"docs":{"transport":{"type":"stdio","command":"npx","args":["-y","@private/new","--token","private-marker"]},"autoApprove":["read"]}}}`})
	args := []string{"inventory", after, "--compare-to", before, "--user-snapshots"}
	text, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(text), "Cline  "+file+"  docs: entry point\n    Still approved in this file: read\n")
	raw, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
	require.Contains(t, string(raw), `"entrypoint"`)
	require.Contains(t, string(raw), `"retained_approvals"`)
	for _, token := range []string{"private", "npx", "--token", "Tool approvals:", "No changes"} {
		require.NotContains(t, string(text), token)
		require.NotContains(t, string(raw), token)
	}
}

func TestInventoryRetainedApprovalPreview(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const file = ".kiro/settings/mcp.json"
	const servers = `","autoApprove":["write","share","edit","read","build","share"]},"other":{"command":"fixed","autoApprove":["unrelated"]}}}`
	writeFiles(t, before, map[string]string{file: `{"mcpServers":{"docs":{"command":"old` + servers})
	writeFiles(t, after, map[string]string{file: `{"mcpServers":{"docs":{"command":"new` + servers})
	args := []string{"inventory", after, "--compare-to", before}
	text, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(text), "docs: command\n    Still approved in this file: build, edit, read, +2 more (--format json)\n")
	require.NotContains(t, string(text), "unrelated")
	raw, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
	var report struct {
		Diff struct {
			Rows []struct {
				Tools []string `json:"retained_approvals"`
			} `json:"server_identity_changes"`
		} `json:"approval_diff"`
	}
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Diff.Rows, 1)
	require.Equal(t, []string{"build", "edit", "read", "share", "write"}, report.Diff.Rows[0].Tools)
}
