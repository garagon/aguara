package discover

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func inventoryFile(t *testing.T, root, file, body string) {
	t.Helper()
	path := filepath.Join(root, file)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	require.NoError(t, os.WriteFile(path, []byte(body), 0600))
}

func inventoryHome(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE", "APPDATA"} {
		t.Setenv(key, root)
	}
	return root
}

func TestInventoryDeclarations(t *testing.T) {
	for _, tc := range []struct {
		client, path, body, transport, state string
		project                              bool
	}{
		{"codex", ".codex/config.toml", "[mcp_servers.docs]\ncommand='node'\nenabled=false", "stdio", "disabled", false},
		{"codex", ".codex/config.toml", "[mcp_servers.docs]\nurl='https://example.invalid/mcp'", "remote", "unspecified", true},
		{"grok", ".grok/config.toml", "[mcp_servers.docs]\ncommand='node'\nenabled=true", "stdio", "enabled", true},
		{"grok", ".grok/config.toml", "[mcp_servers.docs]\nurl='https://example.invalid/mcp'", "remote", "unspecified", false},
		{"cursor", ".cursor/mcp.json", `{"mcpServers":{"docs":{"command":"reader"}}}`, "stdio", "unspecified", true},
		{"cursor", ".cursor/mcp.json", `{"mcpServers":{"docs":{"url":"https://example.invalid"}}}`, "remote", "unspecified", false},
		{"shared-mcp", ".mcp.json", `{"mcpServers":{"docs":{"command":"reader"}}}`, "stdio", "unspecified", true},
		{"copilot-cli", ".github/mcp.json", "{ // workspace\n \"mcpServers\":{\"docs\":{\"type\":\"local\",\"command\":\"node\",\"args\":[],\"tools\":[\"*\"],},},}", "stdio", "unspecified", true},
		{"copilot-cli", ".copilot/mcp-config.json", `{"mcpServers":{"docs":{"type":"sse","url":"https://example.invalid","tools":["read"]}}}`, "sse", "unspecified", false},
		{"vscode", ".vscode/mcp.json", `{"servers":{"docs":{"type":"http","url":"https://example.invalid"}}}`, "http", "unspecified", true},
		{"devin", ".devin/mcp_config.json", `{"mcpServers":{"docs":{"command":"devin-local"}}}`, "stdio", "unspecified", true},
		{"devin", ".devin/mcp_config.local.json", `{"mcpServers":{"docs":{"url":"https://example.invalid","disabled":true}}}`, "remote", "disabled", true},
		{"antigravity", ".agents/mcp_config.json", `{"mcpServers":{"docs":{"serverUrl":"https://example.invalid"}}}`, "remote", "unspecified", true},
		{"antigravity", ".gemini/config/mcp_config.json", `{"mcpServers":{"docs":{"command":"node","disabled":true}}}`, "stdio", "disabled", false},
		{"kiro", ".kiro/settings/mcp.json", `{"mcpServers":{"docs":{"command":"node","disabled":false}}}`, "stdio", "enabled", false},
		{"kiro", ".kiro/settings/mcp.json", `{"mcpServers":{"docs":{"url":"https://example.invalid"}}}`, "remote", "unspecified", true},
		{"opencode", ".config/opencode/opencode.json", `{"mcp":{"docs":{"type":"local","command":["node","doc.js"],"enabled":false}}}`, "stdio", "disabled", false},
		{"opencode", ".opencode/opencode.jsonc", `{/* v2 */"mcp":{"servers":{"docs":{"type":"remote","url":"https://example.invalid//x,]","disabled":true,},}}}`, "remote", "disabled", true},
		{"cline", ".cline/data/settings/cline_mcp_settings.json", `{"mcpServers":{"docs":{"type":"stdio","command":"reader","disabled":true}}}`, "stdio", "disabled", false},
		{"cline", ".cline/data/settings/cline_mcp_settings.json", `{"mcpServers":{"docs":{"type":"streamableHttp","url":"https://example.invalid/mcp"}}}`, "streamable-http", "unspecified", false},
	} {
		t.Run(tc.client+"/"+tc.path, func(t *testing.T) {
			root, project := inventoryHome(t), ""
			if tc.project {
				root = t.TempDir()
				project = root
			}
			inventoryFile(t, root, tc.path, tc.body)
			r, err := Inventory(context.Background(), project)
			require.NoError(t, err)
			require.False(t, r.Partial)
			require.Len(t, r.Sources, 1)
			s := r.Sources[0]
			require.Equal(t, tc.client, s.Client)
			require.Equal(t, tc.path, s.File)
			require.Len(t, s.Servers, 1)
			entry := s.Servers[0]
			require.Equal(t, "docs", entry.Name)
			require.Equal(t, tc.transport, entry.Transport)
			require.Equal(t, tc.state, entry.State)
		})
	}
}

func TestInventoryClaudeScopes(t *testing.T) {
	root := inventoryHome(t)
	inventoryFile(t, root, ".claude.json", `{"mcpServers":{"reports":{"command":"node"}},"projects":{
	  "/secret-client-b":{"mcpServers":{"reports":{"url":"https://other.invalid"}}},
	  "/secret-client-a":{"mcpServers":{"reports":{"command":"node"}}},
	  "/not-a-server":{"lastUsage":123}}}`)
	r, err := Inventory(context.Background(), "")
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 3)
	for i, scope := range []string{"user", "local-1", "local-2"} {
		s := r.Sources[i]
		require.Equal(t, scope, s.Scope)
		require.Equal(t, "claude-code", s.Client)
		require.Len(t, s.Servers, 1)
		require.Equal(t, "reports", s.Servers[0].Name)
	}
	require.Equal(t, "remote", r.Sources[2].Servers[0].Transport)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(b), "secret-client")
	again, err := Inventory(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, r, again)
	legacy, err := Scan()
	require.NoError(t, err)
	require.Equal(t, 1, legacy.TotalServers(), "discover keeps the historical name-based projection")
}

func TestInventoryClaudePermissionsAreNotServers(t *testing.T) {
	home, dir := inventoryHome(t), t.TempDir()
	inventoryFile(t, home, ".claude/settings.json", `{"permissions":{"ask":["mcp__*"]}}`)
	inventoryFile(t, dir, ".claude/settings.json", `{"permissions":{
		"allow":["mcp__docs__search","Read(secret-marker)","mcp__docs__search","mcp__docs__get_*"],
		"deny":["mcp__docs__publish","Bash(secret-marker)"]}}`)
	inventoryFile(t, dir, ".claude/settings.local.json", `{"permissions":{"ask":["mcp__docs__*"]}}`)
	r, err := Inventory(context.Background(), dir)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 2)
	require.Empty(t, r.Sources[0].Servers)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(b), "secret-marker")
	require.Contains(t, string(b), `"mcp_permissions":{"allow":["mcp__docs__get_*","mcp__docs__search"],"deny":["mcp__docs__publish"]}`)
	require.Contains(t, string(b), `"ask":["mcp__docs__*"]`)
	r, err = Inventory(context.Background(), "")
	require.NoError(t, err)
	require.Len(t, r.Sources, 1)
	b, err = json.Marshal(r)
	require.NoError(t, err)
	require.Contains(t, string(b), `"ask":["mcp__*"]`)
}

func TestInventoryRejectsAmbiguousInput(t *testing.T) {
	for _, tc := range []struct{ file, body string }{
		{".mcp.json", `{"mcpServers":{"bad":{"command":"node","type":4}}}`},
		{".cursor/mcp.json", `{"mcpServers":{"bad":{"url":"file:///secret-marker"}}}`},
		{"opencode.json", `{"mcp":{"servers":{"bad":{"command":["node",3],"type":"local"}}}}`},
		{".coderabbit.yaml", "knowledge_base:\n  mcp:\n    disabled_servers: [1]\n"},
		{".coderabbit.yaml", "knowledge_base: {mcp: {usage: enabled}}\n---\n{}\n"},
		{".claude/settings.json", `{"permissions":{"allow":["mcp__*","mcp__secret-marker(foo)"]}}`},
		{".github/mcp.json", `{"mcpServers":{,}}`},
		{".mcp.json", strings.Repeat(" ", maxInventoryFile) + "a"},
		{".codex/config.toml", "[mcp_servers.bad]\ncommand='x'\nurl='https://example.invalid'\n"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			inventoryFile(t, dir, tc.file, tc.body)
			r, err := Inventory(context.Background(), dir)
			require.NoError(t, err)
			require.True(t, r.Partial)
			require.Len(t, r.Sources, 1)
			require.Empty(t, r.Sources[0].Servers)
			require.Empty(t, r.Sources[0].Usage)
			b, err := json.Marshal(r)
			require.NoError(t, err)
			require.NotContains(t, string(b), "secret-marker")
		})
	}
}

func TestInventoryFiltersAndRedaction(t *testing.T) {
	root := t.TempDir()
	inventoryFile(t, root, ".codex/config.toml", `[mcp_servers.docs]
command="never"
default_tools_approval_mode="secret-marker"
[mcp_servers.docs.tools."/secret-marker"]
approval_mode="approve"
[mcp_servers.docs.tools.valid]
approval_mode="writes"`)
	inventoryFile(t, root, ".mcp.json", `{"mcpServers":{"secret-marker@example.org":{"command":"node"}}}`)
	inventoryFile(t, root, ".agents/mcp_config.json", `{"mcpServers":{"docs":{"command":"node","enabledTools":[],"disabledTools":["edit","edit"]}}}`)
	inventoryFile(t, root, ".devin/mcp_config.json", `{"mcpServers":{"docs":{"command":"node","disabledTools":["exec"]}}}`)
	r, err := Inventory(context.Background(), root)
	require.NoError(t, err)
	require.True(t, r.Partial)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	for _, want := range []string{`"valid":"writes"`, `"name":"[withheld]"`, `"allow":[],"deny":["edit"]`, `"deny":["exec"]`} {
		require.Contains(t, string(b), want)
	}
	require.NotContains(t, string(b), "secret-marker")
}

func TestInventoryBoundaries(t *testing.T) {
	home, project := inventoryHome(t), t.TempDir()
	inventoryFile(t, home, ".cursor/mcp.json", `{"mcpServers":{"personal":{"command":"private"}}}`)
	inventoryFile(t, project, ".codex/config.toml", `[mcp_servers.docs]
command="not-to-be-run"
args=["hidden-value"]
enabled_tools=["write","read"]
disabled_tools=["write"]
[mcp_servers.docs.env]
KEY="hidden-value"`)
	inventoryFile(t, project, ".kiro/settings/mcp.json", `{"mcpServers":{"server":{"url":"https://hidden-value.invalid/path","headers":{"Authorization":"hidden-value"},"autoApprove":["read"],"disabledTools":["write"]}}}`)
	inventoryFile(t, project, ".coderabbit.yaml", "knowledge_base:\n  mcp:\n    usage: enabled\n    disabled_servers: [hidden-value]\n")
	r, err := Inventory(context.Background(), project)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 3)
	byClient := map[string]InventorySource{}
	for _, s := range r.Sources {
		byClient[s.Client] = s
	}
	codex := byClient["codex"].Servers[0]
	require.Equal(t, []string{"read", "write"}, codex.Allow)
	require.Equal(t, []string{"write"}, codex.Deny)
	kiro := byClient["kiro"].Servers[0]
	require.Equal(t, []string{"read"}, kiro.AutoApprove)
	require.Equal(t, []string{"write"}, kiro.Deny)
	rabbit := byClient["coderabbit"]
	require.Empty(t, rabbit.Servers)
	require.Equal(t, "enabled", rabbit.Usage)
	require.Equal(t, 1, rabbit.DisabledServerCount)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	for _, v := range []string{home, project, "personal", "private", "hidden-value", "not-to-be-run", "Authorization"} {
		require.NotContains(t, string(b), v)
	}
}

func TestInventoryUserExtension(t *testing.T) {
	home := inventoryHome(t)
	editor := ".config/Code/User"
	switch runtime.GOOS {
	case "darwin":
		editor = "Library/Application Support/Code/User"
	case "windows":
		editor = "AppData/Roaming/Code/User"
	}
	inventoryFile(t, home, editor+"/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
		`{"mcpServers":{"docs":{"command":"reader","autoApprove":["search"]}}}`)
	r, err := Inventory(context.Background(), "")
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 1)
	require.Equal(t, "cline", r.Sources[0].Client)
	require.Len(t, r.Sources[0].Servers, 1)
	require.Equal(t, []string{"search"}, r.Sources[0].Servers[0].AutoApprove)
}

func TestInventoryPartialAndConfinement(t *testing.T) {
	dir := t.TempDir()
	inventoryFile(t, dir, ".grok/config.toml", "[mcp_servers.invalid\nsecret-marker")
	inventoryFile(t, dir, ".cursor/mcp.json", `{"mcpServers":{"ok":{"command":"reader"},"empty":{},"malformed":null,"rogue":{"command":"node","url":"secret-marker"}}}`)
	inventoryFile(t, dir, ".devin/mcp_config.json", `{"mcpServers":{"example":{"command":"node","disabled":"false","disabledTools":["read",4]}}}`)
	inventoryFile(t, dir, ".github/mcp.json", `{"mcpServers":{"wrong":{"command":"node"}},/*`)
	inventoryFile(t, dir, ".coderabbit.yaml", "knowledge_base:\n  mcp:\n    usage: secret-marker\n")
	r, err := Inventory(context.Background(), dir)
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Len(t, r.Sources, 5)
	for _, s := range r.Sources {
		require.NotEmpty(t, s.Issues, s.Client)
		switch s.Client {
		case "cursor":
			require.Len(t, s.Servers, 1)
			require.Equal(t, "ok", s.Servers[0].Name)
		case "devin":
			require.Len(t, s.Servers, 1)
			require.Equal(t, "unknown", s.Servers[0].State)
			require.Nil(t, s.Servers[0].Deny)
		default:
			require.Empty(t, s.Servers)
		}
	}
	b, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(b), "secret-marker")
	if runtime.GOOS == "windows" {
		return
	}
	root, out := t.TempDir(), t.TempDir()
	inventoryFile(t, out, "mcp.json", `{"mcpServers":{"external":{"command":"reader"}}}`)
	require.NoError(t, os.Symlink(out, filepath.Join(root, ".cursor")))
	require.NoError(t, os.Symlink(filepath.Join(out, "mcp.json"), filepath.Join(root, ".mcp.json")))
	r, err = Inventory(context.Background(), root)
	require.NoError(t, err)
	require.True(t, r.Partial)
	var blocked []string
	for _, s := range r.Sources {
		blocked = append(blocked, s.File)
		require.Empty(t, s.MCPPermissions)
		require.Empty(t, s.Servers)
		require.NotEmpty(t, s.Issues)
	}
	require.ElementsMatch(t, []string{".mcp.json", ".cursor/mcp.json", ".cursor/permissions.json"}, blocked)
}
