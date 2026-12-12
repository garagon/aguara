package commands

import (
	"encoding/json"
	"testing"

	"github.com/garagon/aguara/discover"
	"github.com/stretchr/testify/require"
)

func TestInventoryCLI(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		".codex/config.toml":    "[mcp_servers.docs]\ncommand='private-binary'\nenabled_tools=['search']\ndisabled_tools=['publish']\ndefault_tools_approval_mode='auto'\n[mcp_servers.docs.tools.search]\napproval_mode='prompt'",
		".github/mcp.json":      `{"mcpServers":{"files":{"command":"node","args":[],"tools":["*"]}}}`,
		".coderabbit.yaml":      "knowledge_base:\n  mcp:\n    usage: disabled\n    disabled_servers: [internal-name]\n",
		".mcp.json":             `{"mcpServers":{"shared":{"command":"node","tools":["read"]}}}`,
		".claude/settings.json": `{"permissions":{"ask":["mcp__shared__edit"]}}`,
	})
	data, err := runReport(t, "inventory", dir, "--format", "json")
	require.NoError(t, err)
	schema := absTestPath("../../../schema/inventory-report.schema.json")
	requireNoUndocumented(t, schema, data)
	var r discover.InventoryReport
	require.NoError(t, json.Unmarshal(data, &r))
	require.Equal(t, "project", r.Scope)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 5)
	require.Contains(t, string(data), `"default_approval_mode": "auto"`)
	require.Contains(t, string(data), `"search": "prompt"`)
	report, err := runReport(t, "inventory", dir)
	require.NoError(t, err)
	require.Contains(t, string(report), "approval (search): prompt")
	require.Contains(t, string(report), "allow (Copilot CLI): read")
	for _, s := range []string{"3 MCP declarations", "codex", "allow: search", "deny: publish", "allow: *", "usage: disabled", "shared-mcp", "not observed", "MCP ask: mcp__shared__edit"} {
		require.Contains(t, string(report), s)
	}
	for _, s := range []string{"private-binary", "internal-name", dir} {
		require.NotContains(t, string(report), s)
		require.NotContains(t, string(data), s)
	}
	requireUsageError(t, runCLI(t, "inventory", dir, dir))
	requireUsageError(t, runCLI(t, "inventory", dir, "--format", "sarif"), "terminal, json")
}

func TestInventoryPartialCLI(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{".cursor/mcp.json": `{"mcpServers":{"valid":{"command":"node"},"broken":false}}`})
	b, err := runReport(t, "inventory", root, "--format", "json")
	require.ErrorContains(t, err, "partial")
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), b)
	require.Contains(t, string(b), `"partial": true`)
	require.Contains(t, string(b), `"name": "valid"`)
	blank, err := runReport(t, "inventory", t.TempDir(), "--format", "json")
	require.NoError(t, err)
	require.Contains(t, string(blank), `"sources": []`)
}
