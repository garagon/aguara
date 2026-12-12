package commands

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryPlatformComparisonCLI(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	writeFiles(t, before, map[string]string{
		".cursor/permissions.json": `{"mcpAllowlist":["docs:read"]}`,
		".github/mcp.json":         `{"mcpServers":{"docs":{"command":"private-marker","tools":["read"]}}}`,
		".kiro/settings/mcp.json":  `{"mcpServers":{"docs":{"command":"node","autoApprove":[]}}}`,
		".grok/config.toml":        "[mcp_servers.docs]\ncommand='reader'\nenabled=false",
		".coderabbit.yaml":         "knowledge_base:\n  mcp:\n    usage: disabled\n    disabled_servers: [private-marker]\n",
	})
	writeFiles(t, after, map[string]string{
		".cursor/permissions.json": `{"mcpAllowlist":["DOCS:read","docs:publish"],"terminalAllowlist":["private-marker"]}`,
		".github/mcp.json":         `{"mcpServers":{"docs":{"command":"node","tools":["*"]}}}`,
		".kiro/settings/mcp.json":  `{"mcpServers":{"docs":{"command":"node","autoApprove":["publish"]}}}`,
		".grok/config.toml":        "[mcp_servers.docs]\ncommand='reader'\nenabled=true",
		".coderabbit.yaml":         "knowledge_base:\n  mcp:\n    usage: enabled\n    disabled_servers: [private-replacement]\n",
		".vscode/mcp.json":         `{"servers":{"docs":{"command":"private-marker"}}}`,
	})
	args := []string{"inventory", after, "--compare-to", before}
	b, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), b)
	var result struct {
		Diff struct {
			Changes  []map[string]string `json:"changes"`
			Filters  []map[string]any    `json:"filters"`
			Servers  []map[string]string `json:"servers"`
			Policies []map[string]any    `json:"policies"`
		} `json:"approval_diff"`
	}
	require.NoError(t, json.Unmarshal(b, &result))
	require.Len(t, result.Diff.Changes, 2)
	require.Len(t, result.Diff.Filters, 1)
	require.Equal(t, "copilot-cli", result.Diff.Filters[0]["client"])
	require.Equal(t, ".github/mcp.json", result.Diff.Filters[0]["file"])
	require.Len(t, result.Diff.Servers, 2)
	require.Len(t, result.Diff.Policies, 2)
	require.Equal(t, "usage", result.Diff.Policies[0]["setting"])
	require.Equal(t, "disabled_servers", result.Diff.Policies[1]["setting"])
	report, err := runReport(t, args...)
	require.NoError(t, err)
	for _, want := range []string{"Cursor / Grok", "docs:publish", "Kiro", "publish", "Copilot CLI", "tools: [read] -> [*]", "Grok", "disabled -> enabled", "CodeRabbit", "disabled -> enabled", "VS Code", "added"} {
		require.Contains(t, string(report), want)
	}
	for _, secret := range []string{before, after, "private-marker", "private-replacement", "terminalAllowlist"} {
		require.NotContains(t, string(b), secret)
		require.NotContains(t, string(report), secret)
	}
}

func TestInventoryCopilotLegacyCLI(t *testing.T) {
	const legacy = ".copilot/permissions-config"
	const current = legacy + ".json"
	a, b := t.TempDir(), t.TempDir()
	writeFiles(t, a, map[string]string{legacy: `{"locations":{"/private-marker":{"tool_approvals":[]}}}`})
	writeFiles(t, b, map[string]string{current: `{"locations":{"/private-marker":{"tool_approvals":[{"kind":"mcp","serverName":"docs","toolName":null}]}}}`})
	args := []string{"inventory", b, "--compare-to", a, "--user-snapshots"}
	for _, dir := range []string{a, b} {
		requireUsageError(t, runCLI(t, append(args, "-o", filepath.Join(dir, legacy))...), "overwrite")
	}
	data, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), data)
	require.Contains(t, string(data), `"selector": "docs/*"`)
	require.NotContains(t, string(data), "private-marker")
	report, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(report), current)
	require.Contains(t, string(report), "docs/*: unspecified -> allow")
	require.NotContains(t, string(report), "private-marker")
}

func TestInventoryPlatformUserSnapshotsCLI(t *testing.T) {
	home, before, after := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	const file = ".cline/data/settings/cline_mcp_settings.json"
	writeFiles(t, home, map[string]string{file: `{"mcpServers":{"private":{"command":"private"}}}`})
	writeFiles(t, before, map[string]string{file: `{"mcpServers":{"docs":{"command":"node"}}}`})
	writeFiles(t, after, map[string]string{file: `{"mcpServers":{"docs":{"command":"node","autoApprove":["edit"]}}}`,
		".claude/settings.local.json": `{"permissions":{"allow":["mcp__private__edit"]}}`,
		".claude.json":                `{"projects":{"/private":{"mcpServers":{"private":{"command":"x"}}}}}`,
	})
	args := []string{"inventory", after, "--compare-to", before, "--user-snapshots"}
	b, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), b)
	require.Contains(t, string(b), `"scope": "user"`)
	require.Contains(t, string(b), `"tool": "edit"`)
	require.NotContains(t, string(b), "private")
	report, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(report), "Cline")
	require.Contains(t, string(report), "autoApprove")
	require.NotContains(t, string(report), "private")
	requireUsageError(t, runCLI(t, append(args, "-o", filepath.Join(before, file))...), "overwrite")
	requireUsageError(t, runCLI(t, append(args, "-o", filepath.Join(after, ".claude.json"))...), "overwrite")
	requireUsageError(t, runCLI(t, "inventory", "--user-snapshots"))
	requireUsageError(t, runCLI(t, "inventory", after, "--user-snapshots"))
	requireUsageError(t, runCLI(t, "inventory", "--user-snapshots", "--capture", "f", "--compare-to", "g"), "--user-snapshots")
	// A later project comparison must not inherit the user-only flag.
	project, err := runReport(t, "inventory", after, "--compare-to", before, "--format", "json")
	require.NoError(t, err)
	require.Contains(t, string(project), `"scope": "project"`)
	require.NotContains(t, string(project), "cline_mcp_settings")
}

func TestInventoryPlatformComparisonNoMutation(t *testing.T) {
	for _, file := range []string{".cursor/permissions.json", ".mcp.json", "opencode.jsonc", ".kiro/settings/mcp.json", ".coderabbit.yaml"} {
		before, after := t.TempDir(), t.TempDir()
		writeFiles(t, before, map[string]string{file: "{}"})
		out := filepath.Join(before, file)
		requireUsageError(t, runCLI(t, "inventory", after, "--compare-to", before, "-o", out), "overwrite")
		body, err := os.ReadFile(out)
		require.NoError(t, err)
		require.Equal(t, "{}", string(body))
	}
}

func TestInventoryPlatformOutputProtection(t *testing.T) {
	for _, tc := range []struct {
		file string
		user bool
	}{
		{".cursor/permissions.json", false},
		{"opencode.jsonc", false},
		{".claude.json", true},
		{".cline/data/settings/cline_mcp_settings.json", true},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			writeFiles(t, dir, map[string]string{tc.file: "{}"})
			args := []string{"inventory"}
			if tc.user {
				t.Setenv("HOME", dir)
				t.Setenv("USERPROFILE", dir)
			} else {
				args = append(args, dir)
			}
			out := filepath.Join(dir, tc.file)
			requireUsageError(t, runCLI(t, append(args, "-o", out)...), "overwrite")
			data, err := os.ReadFile(out)
			require.NoError(t, err)
			require.Equal(t, "{}", string(data))
			report := filepath.Join(t.TempDir(), filepath.Base(tc.file))
			require.NoError(t, runCLI(t, append(args, "-o", report)...))
			require.FileExists(t, report)
		})
	}
}

func TestInventoryPlatformCopilotSavedApprovals(t *testing.T) {
	const file = ".copilot/permissions-config.json"
	const old = `{"locations":{"/private/repo":{"tool_approvals":[{"kind":"mcp","serverName":"docs","toolName":"publish"}]}}}`
	const now = `{"locations":{"/private/other":{"tool_approvals":[{"kind":"commands","commandIdentifiers":["private-shell"]}]},
	"/private/repo":{"tool_approvals":[{"kind":"mcp","serverName":"docs","toolName":null},{"kind":"mcp-sampling","serverName":"private-sampling"}]}}}`
	before, after := t.TempDir(), t.TempDir()
	writeFiles(t, before, map[string]string{file: old})
	writeFiles(t, after, map[string]string{file: now})
	args := []string{"inventory", after, "--compare-to", before, "--user-snapshots"}
	raw, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
	require.NotContains(t, string(raw), "private")
	require.Contains(t, string(raw), `"selector": "docs/*"`)
	require.Contains(t, string(raw), `"location": "location-`)
	out, err := runReport(t, args...)
	require.NoError(t, err)
	require.NotContains(t, string(out), "private")
	require.Contains(t, string(out), "Copilot CLI")
	require.Contains(t, string(out), "location-")
	require.Contains(t, string(out), "docs/*: unspecified -> allow")
	require.NotContains(t, string(out), "publish")
	requireUsageError(t, runCLI(t, append(args, "-o", filepath.Join(before, file))...), "overwrite")
}

func TestInventoryPlatformOpenCodeOverridesCLI(t *testing.T) {
	const file = "opencode.json"
	p, old := t.TempDir(), t.TempDir()
	writeFiles(t, p, map[string]string{file: `{"mcp":{"docs":{"enabled":false},"news":{"type":"remote","url":"https://example.invalid"}}}`})
	data, err := runReport(t, "inventory", p, "--format", "json")
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), data)
	require.Contains(t, string(data), `"server_overrides"`)
	require.Contains(t, string(data), `"docs": false`)
	require.NotContains(t, string(data), `"name": "docs"`)
	out, err := runReport(t, "inventory", p)
	require.NoError(t, err)
	require.Contains(t, string(out), "1 MCP declaration")
	require.Contains(t, string(out), "Override: docs / enabled: false")
	out, err = runReport(t, "inventory", p, "--compare-to", old)
	require.NoError(t, err)
	require.Contains(t, string(out), "mcp[docs].enabled: unspecified -> false")
	require.Contains(t, string(out), "news: added")
	require.NotContains(t, string(out), "docs: added")
	require.NotContains(t, string(out), "Tool approvals:")
}

func TestInventoryPlatformOpenCodeGlobalPolicyCLI(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"opencode.json": `{
		"mcp":{"servers":{"docs":{"type":"local","command":["private"]}}},
		"permissions":[
			{"action":"*","resource":"*","effect":"allow"},
			{"action":"docs_publish","resource":"*","effect":"ask"}
		]
	}`})
	raw, err := runReport(t, "inventory", dir, "--format", "json")
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
	require.Contains(t, string(raw), `"permission_fallback": "allow"`)
	require.NotContains(t, string(raw), `"allow": [`)
	out, err := runReport(t, "inventory", dir)
	require.NoError(t, err)
	require.Contains(t, string(out), "Global permission fallback: allow")
	require.Contains(t, string(out), "MCP ask: docs_publish")
	require.NotContains(t, string(out), "MCP allow: *")
	require.NotContains(t, string(out), "private")
}
