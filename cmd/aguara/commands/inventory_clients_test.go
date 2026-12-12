package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryExtendedSettingsContract(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	files := map[string]string{
		".gitlab/duo/mcp.json":       `{"mcpServers":{"wiki":{"type":"stdio","command":"private-marker","approvedTools":true}}}`,
		".qwen/settings.json":        `{"mcp":{"excluded":["sandbox*"]},"mcpServers":{"remote":{"trust":true,"httpUrl":"https://private-marker.test"}}}`,
		".kimi-code/mcp.json":        `{"mcpServers":{"wiki":{"enabled":true,"enabledTools":["read"],"deferred":false},"docs":{"command":"x","deferred":true}}}`,
		".claude/agents/audit.md":    "---\nname: audit\ndescription: private-marker\nmcpServers: [wiki]\n---\nprivate-marker",
		".github/agents/ci.agent.md": "---\ndescription: private-marker\ntools: ['github/*']\n---\n",
		".codex/config.toml": `[plugins."wiki@local"]
enabled=true
[plugins."wiki@local".mcp_servers.docs]
enabled=true
enabled_tools=["read"]
default_tools_approval_mode="prompt"
tools.read.approval_mode="approve"
`,
		".mcp.json":                 `{"mcpServers":{"gw":{"command":"docker","args":["mcp","gateway","run","--profile","private-marker"]}}}`,
		".codex-plugin/plugin.json": `{"name":"sample","mcpServers":"./.mcp.json"}`,
	}
	writeFiles(t, after, files)
	for _, args := range [][]string{{"inventory", after}, {"inventory", after, "--compare-to", before}} {
		raw, err := runReport(t, append(args, "--format", "json")...)
		require.NoError(t, err)
		requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
		require.NotContains(t, string(raw), "private-marker")
		out, err := runReport(t, args...)
		require.NoError(t, err)
		require.NotContains(t, string(out), "private-marker")
		for _, label := range []string{"all current and future tools", "trusted workspace", "wiki@local", "github/*", "sandbox*", "deferred", "profile"} {
			require.Contains(t, string(out), label)
		}
	}
	for path, original := range files {
		target := filepath.Join(after, path)
		requireUsageError(t, runCLI(t, "inventory", after, "--compare-to", before, "-o", target), "must not overwrite")
		data, err := os.ReadFile(target)
		require.NoError(t, err)
		require.Equal(t, original, string(data))
	}
	for _, path := range []string{"mcp.json", "plugin.json", ".app.json", ".github/agents/new.md", ".claude/agents/a.md"} {
		requireUsageError(t, runCLI(t, "inventory", after, "-o", filepath.Join(after, path)), "must not overwrite")
	}
}

func TestInventoryExtendedSelectionsOnly(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const file = ".github/agents/security.agent.md"
	const doc = "---\ndescription: test\ntools: [github/read]\n---\n"
	writeFiles(t, before, map[string]string{file: doc})
	writeFiles(t, after, map[string]string{file: strings.Replace(doc, "github/read", "github/write", 1)})
	out, err := runReport(t, "inventory", after, "--compare-to", before)
	require.NoError(t, err)
	require.Contains(t, string(out), "[github/read] -> [github/write]")
	require.NotContains(t, string(out), "No changes")
	require.NotContains(t, string(out), "Tool approvals:")
}
