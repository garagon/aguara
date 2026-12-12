package discover

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	pluginManifest   = `{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"search-tools"}`
	pluginMCP        = `{"$schema":"https://agent-plugins.org/schemas/1.0.0/mcp.schema.json","mcpServers":{"docs":{"type":"streamable-http","url":"https://old.test/server?token=private-marker"}}}`
	legacyPluginFile = ".codex-plugin/plugin.json"
)

func TestInventoryExtendedCodexPlugins(t *testing.T) {
	const before = `[mcp_servers.docs]
command = "private-marker"
[plugins._default]
enabled = false
[plugins."alpha@local"]
enabled = true
[plugins."alpha@local".mcp_servers.docs]
enabled = true
enabled_tools = ["read","write"]
default_tools_approval_mode = "prompt"
[plugins."alpha@local".mcp_servers.docs.tools.write]
approval_mode = "prompt"
[plugins."beta@local".mcp_servers.docs]
enabled = false
`
	after := strings.Replace(before, `approval_mode = "prompt"`+"\n[plugins.\"beta", `approval_mode = "approve"`+"\n[plugins.\"beta", 1)
	after = strings.Replace(after, "enabled_tools =", "disabled_tools = [\"delete\"]\nenabled_tools =", 1)
	for _, user := range []bool{true, false} {
		a, b := t.TempDir(), t.TempDir()
		inventoryFile(t, a, codexSettings, before)
		inventoryFile(t, b, codexSettings, after)
		f := InventoryApprovals
		if user {
			f = InventoryUserApprovals
		}
		r, err := f(t.Context(), b, a)
		require.NoError(t, err)
		require.False(t, r.Partial, "%+v", r)
		require.Len(t, r.Sources, 1)
		require.Len(t, r.Sources[0].Servers, 1, "plugin overrides are not connections")
		raw := inventoryJSON(t, r.Sources[0])
		require.Contains(t, raw, `"alpha@local"`)
		require.Contains(t, raw, `"beta@local"`)
		require.Contains(t, raw, `"_default"`)
		d := r.ApprovalDiff
		require.Empty(t, d.Servers)
		require.Len(t, d.Changes, 1)
		require.Equal(t, "alpha@local", d.Changes[0].Location)
		require.Equal(t, "write", d.Changes[0].Tool)
		require.Equal(t, "approve", d.Changes[0].After)
		require.Contains(t, inventoryJSON(t, d), "plugins[alpha@local].mcp_servers[docs].disabled_tools")
	}
	d := compareSettings(t, codexSettings, before, strings.Replace(before, "enabled = true", "enabled = false", 1))
	require.Empty(t, d.Changes)
	require.Len(t, d.Policies, 1)
	require.Equal(t, "plugins[alpha@local].enabled", d.Policies[0].Setting)
}

func TestInventoryExtendedCodexManifests(t *testing.T) {
	const server = `{"docs":{"command":"node","args":["private-marker.js"]}}`
	for _, tc := range []struct{ manifest, body, path, extra, transport string }{
		{"plugin.json", pluginManifest, "mcp.json", pluginMCP, "streamable-http"},
		{legacyPluginFile, `{"name":"demo","mcpServers":` + server + "}", "", "", "stdio"},
		{legacyPluginFile, `{"name":"demo","mcpServers":{"mcpServers":` + server + "}}", "", "", "stdio"},
		{legacyPluginFile, `{"name":"demo","mcpServers":"./.mcp.json"}`, ".mcp.json", server, "stdio"},
		{legacyPluginFile, `{"name":"demo"}`, ".mcp.json", `{"mcpServers":` + server + "}", "stdio"},
	} {
		t.Run(tc.manifest, func(t *testing.T) {
			dir := t.TempDir()
			inventoryFile(t, dir, tc.manifest, tc.body)
			if tc.path != "" {
				inventoryFile(t, dir, tc.path, tc.extra)
			}
			r, err := Inventory(t.Context(), dir)
			require.NoError(t, err)
			require.False(t, r.Partial, "%+v", r)
			var servers []Declaration
			for _, s := range r.Sources {
				servers = append(servers, s.Servers...)
			}
			require.Len(t, servers, 1)
			require.Equal(t, tc.transport, servers[0].Transport)
			require.Contains(t, inventoryJSON(t, r), `"client":"codex-plugin"`)
		})
	}
}

func TestInventoryExtendedCodexDefaultPluginState(t *testing.T) {
	const doc = `[plugins._default]
enabled=false
[plugins."docs@local".mcp_servers.wiki]
default_tools_approval_mode="prompt"
`
	change := strings.Replace(doc, "prompt", "approve", 1)
	d := compareSettings(t, codexSettings, doc, change)
	require.Empty(t, d.Changes, "the plugin is disabled on both sides")
	override := func(v string) string {
		return strings.Replace(v, `[plugins."docs@local".mcp_servers.wiki]`, `[plugins."docs@local"]
enabled=true
[plugins."docs@local".mcp_servers.wiki]`, 1)
	}
	d = compareSettings(t, codexSettings, override(doc), override(change))
	require.Len(t, d.Changes, 1)
	require.Equal(t, "docs@local", d.Changes[0].Location)
	require.Equal(t, "approve", d.Changes[0].After)
}

func TestInventoryExtendedCodexBindings(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for dir, host := range map[string]string{a: "old.test", b: "new.test"} {
		inventoryFile(t, dir, "plugin.json", strings.TrimSuffix(pluginManifest, "}")+`,"extensions":{"com.openai":{"apps":"./.app.json"}}}`)
		inventoryFile(t, dir, "mcp.json", strings.Replace(pluginMCP, "old.test", host, 1))
		inventoryFile(t, dir, ".app.json", `{"apps":{"service":{"id":"private-marker-`+host+`"}}}`)
		inventoryFile(t, dir, legacyPluginFile, `{"name":"other","mcpServers":{"ignored":{"command":"old"}}}`)
	}
	r, err := InventoryApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.False(t, r.Partial, "%+v", r)
	require.Len(t, r.Sources, 1)
	require.Len(t, r.Sources[0].Servers, 1)
	requireIdentityFields(t, r.ApprovalDiff, "origin")
	require.Contains(t, inventoryJSON(t, r), "apps[service].id")
	require.NotContains(t, inventoryJSON(t, r), "ignored")
	require.Empty(t, r.ApprovalDiff.Changes)
	inventoryFile(t, b, "mcp.json", `{"mcpServers":{}}`)
	r, err = InventoryApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Nil(t, r.ApprovalDiff)
}

func TestInventoryExtendedCodexBoundaries(t *testing.T) {
	dir := t.TempDir()
	for path, body := range map[string]string{
		"plugin.json":           `{"name":"not-a-plugin"}`,
		"mcp.json":              `{"mcpServers":{"docs":{"command":"private-marker"}}}`,
		".app.json":             `{"apps":{"docs":{"id":"private-marker"}}}`,
		"unrelated/plugin.json": pluginManifest,
		"unrelated/mcp.json":    pluginMCP,
	} {
		inventoryFile(t, dir, path, body)
	}
	r, err := Inventory(t.Context(), dir)
	require.NoError(t, err)
	require.Empty(t, r.Sources)
	require.False(t, r.Partial)
	for _, invalid := range []struct{ file, body string }{
		{legacyPluginFile, `{"name":"demo","mcpServers":"../private-marker"}`},
		{legacyPluginFile, `{"name":"demo","mcpServers":"./.mcp.json"}`},
		{legacyPluginFile, `{"name":"demo","mcpServers":{"wiki":{"url":"https://private-marker.test","command":"bad"}}}`},
		{codexSettings, "[plugins.\"bad/private-marker@store\"]\nenabled=true"},
		{codexSettings, "[plugins.\"demo@store\".mcp_servers.wiki]\nenabled_tools=[1]"},
		{codexSettings, "[plugins.\"demo@store\".mcp_servers.wiki]\ndefault_tools_approval_mode='always'"},
	} {
		d := t.TempDir()
		inventoryFile(t, d, invalid.file, invalid.body)
		r, err := Inventory(t.Context(), d)
		require.NoError(t, err)
		require.True(t, r.Partial, "%s", invalid.body)
		inventoryJSON(t, r)
	}
	if runtime.GOOS != "windows" {
		d := t.TempDir()
		inventoryFile(t, d, "plugin.json", pluginManifest)
		require.NoError(t, os.Symlink(filepath.Join(dir, "mcp.json"), filepath.Join(d, "mcp.json")))
		r, err := Inventory(t.Context(), d)
		require.NoError(t, err)
		require.True(t, r.Partial)
		inventoryJSON(t, r)
	}
}

func TestInventoryExtendedCodexInvalidManifestDoesNotRemoveServers(t *testing.T) {
	for _, doc := range []string{
		`{"name":"broken",`,
		`{"$schema":"https://agent-plugins.org/schemas/9.0.0/plugin.schema.json","name":"new-version"}`,
	} {
		before, after := t.TempDir(), t.TempDir()
		inventoryFile(t, before, "plugin.json", pluginManifest)
		inventoryFile(t, before, "mcp.json", pluginMCP)
		inventoryFile(t, after, "plugin.json", doc)
		inventoryFile(t, after, "mcp.json", pluginMCP)
		r, err := InventoryApprovals(t.Context(), after, before)
		require.NoError(t, err)
		require.True(t, r.Partial)
		require.Nil(t, r.ApprovalDiff)
		require.Nil(t, r.PartialApprovalDiff)
		inventoryJSON(t, r)
	}
}
