package discover

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Decode the public wire form separately: before/after addresses, commands
// and equality keys are not evidence that should ever leave a comparison.
func identityRows(t *testing.T, d ApprovalDiff) []map[string]any {
	t.Helper()
	data, err := json.Marshal(d)
	require.NoError(t, err)
	var wire struct {
		Changes []map[string]any `json:"server_identity_changes"`
	}
	require.NoError(t, json.Unmarshal(data, &wire))
	if len(wire.Changes) == 0 {
		require.NotContains(t, string(data), `"server_identity_changes"`)
	}
	return wire.Changes
}

func TestInventoryServerIdentityPlatforms(t *testing.T) {
	for _, tc := range []struct {
		client, file, body, field string
		user                      bool
	}{
		{"codex", codexSettings, "[mcp_servers.docs]\ncommand='npx'\nargs=['-y','@private/%s']", "entrypoint", false},
		{"grok", ".grok/config.toml", "[mcp_servers.docs]\ncommand='/private/%s'", "command", true},
		{"shared-mcp", ".mcp.json", `{"mcpServers":{"docs":{"type":"http","url":"https://%s.invalid/mcp"}}}`, "origin", false},
		{"cursor", ".cursor/mcp.json", `{"mcpServers":{"docs":{"command":"uvx","args":["%s"]}}}`, "entrypoint", false},
		{"copilot-cli", ".github/mcp.json", `{"mcpServers":{"docs":{"type":"local","command":"node","args":["%s.js"]}}}`, "entrypoint", false},
		{"copilot-cli", ".copilot/mcp-config.json", `{"mcpServers":{"docs":{"url":"https://example.invalid/%s"}}}`, "path", true},
		{"vscode", ".vscode/mcp.json", `{"servers":{"docs":{"type":"http","url":"https://%s.invalid"}}}`, "origin", false},
		{"devin", ".devin/config.local.json", `{"mcpServers":{"docs":{"command":"%s"}}}`, "command", false},
		{"devin", ".devin/mcp_config.json", `{"mcpServers":{"docs":{"transport":"sse","url":"https://example.invalid/%s"}}}`, "path", false},
		{"antigravity", ".agents/mcp_config.json", `{"mcpServers":{"docs":{"serverUrl":"https://%s.invalid/"}}}`, "origin", false},
		{"opencode", "opencode.jsonc", `{"mcp":{"docs":{"type":"local","command":["npx","--yes","%s"]}}}`, "entrypoint", false},
		{"opencode", ".config/opencode/opencode.json", `{"mcp":{"servers":{"docs":{"type":"local","command":["%s","ignored"]}}}}`, "command", true},
		{"kiro", ".kiro/settings/mcp.json", `{"mcpServers":{"docs":{"command":"python3","args":["-m","%s"]}}}`, "entrypoint", true},
		{"cline", ".cline/data/settings/cline_mcp_settings.json", `{"mcpServers":{"docs":{"transport":{"type":"streamableHttp","url":"https://%s.invalid/mcp"}}}}`, "origin", true},
		{"t3-code", ".t3/userdata/settings.json", `{"mcpServers":{"docs":{"transport":{"type":"http","url":"https://%s.invalid/mcp"}}}}`, "origin", true},
		{"factory-droid", ".factory/mcp.json", `{"mcpServers":{"docs":{"type":"sse","url":"https://%s.invalid/mcp"}}}`, "origin", false},
		{"factory-droid", ".factory/mcp.json", `{"mcpServers":{"docs":{"command":"npx","args":["%s"]}}}`, "entrypoint", true},
		{"warp", ".warp/.mcp.json", `{"mcpServers":{"docs":{"url":"https://%s.invalid/mcp"}}}`, "origin", false},
		{"warp", ".warp/.mcp.json", `{"mcpServers":{"docs":{"command":"node","args":["%s.mjs"]}}}`, "entrypoint", true},
		{"amp", ".amp/settings.json", `{"amp.mcpServers":{"docs":{"command":"%s"}}}`, "command", false},
		{"amp", ".amp/settings.jsonc", `{/* team */"amp.mcpServers":{"docs":{"url":"https://%s.invalid"},}}`, "origin", false},
		{"amp", ".config/amp/settings.json", `{"amp.mcpServers":{"docs":{"transport":"sse","url":"https://docs.invalid/%s"}}}`, "path", true},
		{"amp", ".config/amp/settings.jsonc", `{"amp.mcpServers":{"docs":{"command":"uvx","args":["%s"],}}}`, "entrypoint", true},
	} {
		t.Run(tc.client+"/"+tc.file, func(t *testing.T) {
			a, b := t.TempDir(), t.TempDir()
			inventoryFile(t, a, tc.file, fmt.Sprintf(tc.body, "privatebefore"))
			inventoryFile(t, b, tc.file, fmt.Sprintf(tc.body, "privateafter"))
			compare := InventoryApprovals
			if tc.user {
				compare = InventoryUserApprovals
			}
			for _, pair := range [][2]string{{b, a}, {a, b}} {
				r, err := compare(t.Context(), pair[0], pair[1])
				require.NoError(t, err)
				require.False(t, r.Partial)
				require.NotNil(t, r.ApprovalDiff)
				d := *r.ApprovalDiff
				require.Empty(t, d.Changes)
				require.Empty(t, d.Filters)
				require.Empty(t, d.Servers)
				require.Empty(t, d.Policies)
				require.Equal(t, []map[string]any{{
					"client": tc.client, "file": tc.file, "server": "docs", "changed": []any{tc.field},
				}}, identityRows(t, d))
				data, err := json.Marshal(r)
				require.NoError(t, err)
				for _, marker := range []string{"privatebefore", "privateafter", ".invalid", "sha256", "fingerprint"} {
					require.NotContains(t, string(data), marker)
					require.NotContains(t, fmt.Sprintf("%#v", r.Sources), marker)
				}
			}
		})
	}
}

func TestInventoryServerIdentityRemote(t *testing.T) {
	for _, tc := range []struct{ name, a, b, fields string }{
		{"origin", "https://a.invalid/mcp", "https://b.invalid/mcp", "origin"},
		{"downgrade", "https://a.invalid/", "http://a.invalid/", "origin"},
		{"port", "https://a.invalid/", "https://a.invalid:8443/", "origin"},
		{"path case", "https://a.invalid/Docs", "https://a.invalid/docs", "path"},
		{"escaped slash is not a separator", "https://a.invalid/a%2Fb", "https://a.invalid/a/b", "path"},
		{"different tenant", "https://a.invalid/team-a/mcp", "https://a.invalid/team-b/mcp", "path"},
		{"both", "https://a.invalid/mcp", "https://b.invalid/tools", "origin,path"},
		{"canonical", "HTTPS://HOST.invalid:443", "https://host.invalid/", ""},
		{"IPv6", "http://[0:0:0:0:0:0:0:1]:80/", "http://[::1]", ""},
		{"escapes", "https://a.invalid/%6dcp%2fdocs", "https://a.invalid/mcp%2Fdocs", ""},
		{"credential rotation", "https://a:old@a.invalid/mcp?token=1#doc", "https://b:new@a.invalid/mcp?token=2#other", ""},
		{"opaque capability", "https://a.invalid/mcp/abc12345678901234567890", "https://a.invalid/mcp/abc12345678901234567891", ""},
		{"escaped reserved delimiter", "https://a.invalid/team%3Adocs", "https://a.invalid/team:docs", "path"},
		{"opaque origin changes", "https://a.invalid/mcp/abc12345678901234567890", "https://b.invalid/mcp/abc12345678901234567891", "origin"},
		{"visible route around capability", "https://a.invalid/abc12345678901234567890/docs", "https://a.invalid/abc12345678901234567891/team", "path"},
		{"default port numeric", "https://a.invalid:0443/mcp", "https://a.invalid/mcp", ""},
		{"dynamic path", "https://a.invalid/mcp/$ONE", "https://a.invalid/mcp/$TWO", ""},
		{"credential rotation in proxy path", "https://a.invalid/abc12345678901234567890/mcp", "https://a.invalid/abc12345678901234567891/mcp", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tpl = `{"mcpServers":{"docs":{"url":%q}}}`
			d := compareSettings(t, ".mcp.json", fmt.Sprintf(tpl, tc.a), fmt.Sprintf(tpl, tc.b))
			requireIdentityFields(t, d, tc.fields)
		})
	}
}

func requireIdentityFields(t *testing.T, d *ApprovalDiff, fields string) {
	t.Helper()
	rows := identityRows(t, *d)
	if fields == "" {
		require.Empty(t, rows)
		return
	}
	require.Len(t, rows, 1)
	var want []any
	for _, field := range strings.Split(fields, ",") {
		want = append(want, field)
	}
	require.Equal(t, want, rows[0]["changed"])
}

func TestInventoryServerIdentityLaunch(t *testing.T) {
	const server = `{"mcpServers":{"docs":{%s}}}`
	for _, tc := range []struct{ name, a, b, fields string }{
		{"local executable", `"command":"/a/server"`, `"command":"/b/server"`, "command"},
		{"new transport", `"command":"node"`, `"url":"https://example.invalid"`, "transport"},
		{"explicit SSE to HTTP", `"type":"sse","url":"https://a.invalid"`, `"type":"http","url":"https://a.invalid"`, "transport"},
		{"refine unknown", `"url":"https://a.invalid"`, `"type":"http","url":"https://a.invalid"`, ""},
		{"http spelling", `"type":"http","url":"https://a.invalid"`, `"type":"streamable-http","url":"https://a.invalid"`, ""},
		{"node", `"command":"node","args":["a.js"]`, `"command":"node","args":["b.js"]`, "entrypoint"},
		{"scoped pin", `"command":"npx","args":["-y","@org/srv@1.0.0"]`, `"command":"npx","args":["@org/srv@2.0.0"]`, "entrypoint"},
		{"windows npx", `"command":"C:\\bin\\npx.cmd","args":["one"]`, `"command":"C:\\bin\\npx.cmd","args":["two"]`, "entrypoint"},
		{"proxy", `"command":"npx","args":["-y","mcp-remote","https://one.invalid/mcp"]`, `"command":"npx","args":["mcp-remote","https://two.invalid/mcp"]`, "origin"},
		{"proxy auth", `"command":"mcp-remote","args":["https://one.invalid/","--header","old"]`, `"command":"mcp-remote","args":["https://one.invalid?token=new","--header","new"]`, ""},
		{"python", `"command":"python3","args":["-u","one.py"]`, `"command":"python3","args":["two.py"]`, "entrypoint"},
		{"environment", `"command":"node","args":["srv.js"],"env":{"KEY":"a"}`, `"env":{"KEY":"b"},"command":"node","args":["srv.js"]`, ""},
		{"headers", `"url":"https://example.invalid","headers":{"Authorization":"a"}`, `"url":"https://example.invalid","headers":{"Authorization":"b"}`, ""},
		{"npx flags", `"command":"npx","args":["-y","@org/server","--key","one"]`, `"command":"npx","args":["--yes","@org/server","--key","two"]`, ""},
		{"opaque arguments", `"command":"reader","args":["a"]`, `"command":"reader","args":["b"]`, ""},
		{"unknown npx option", `"command":"npx","args":["--config","a","docs"]`, `"command":"npx","args":["--config","b","docs"]`, ""},
		{"unknown launch shape", `"command":"node","args":["a.js"]`, `"command":"node","args":["--require","b.js","a.js"]`, ""},
		{"mcp-remote port", `"command":"npx","args":["mcp-remote@latest","https://a.invalid:443"]`, `"command":"npx","args":["mcp-remote@latest","https://a.invalid:4433"]`, "origin"},
		{"remote without a proxy", `"command":"npx","args":["other","https://a.invalid"]`, `"command":"npx","args":["other","https://b.invalid"]`, ""},
		{"malformed trailing argument", `"command":"npx","args":["one",true]`, `"command":"npx","args":["two",false]`, ""},
		{"dynamic command", `"command":"$BIN/old"`, `"command":"$BIN/new"`, ""},
		{"equivalent node entrypoint", `"command":"node","args":["./docs.mjs"]`, `"command":"node","args":["docs.mjs"]`, ""},
		{"equivalent python entrypoint", `"command":"python3","args":["././docs.py"]`, `"command":"python3","args":["docs.py"]`, ""},
		{"different script locations", `"command":"node","args":["./docs.mjs"]`, `"command":"node","args":["/docs.mjs"]`, "entrypoint"},
		{"bare executable is not relative", `"command":"docs"`, `"command":"./docs"`, "command"},
		{"python module flag", `"command":"python","args":["-m","one.docs","--key","a"]`, `"command":"python","args":["-u","-m","one.docs","--key","b"]`, ""},
		{"unknown python arguments", `"command":"python","args":["-c","a.py"]`, `"command":"python","args":["-c","b.py"]`, ""},
		{"npx command switch", `"command":"npx","args":["one"]`, `"command":"uvx","args":["two"]`, "command"},
		{"uvx version", `"command":"uvx","args":["docs@1.9.0"]`, `"command":"uvx","args":["docs@1.9.1"]`, "entrypoint"},
		{"shell arguments are not parsed", `"command":"sh","args":["-c","a"]`, `"command":"sh","args":["-c","b"]`, ""},
		{"dynamic package", `"command":"npx","args":["$ONE"]`, `"command":"npx","args":["$TWO"]`, ""},
		{"unsupported arguments", `"command":"npx","args":[true]`, `"command":"npx","args":["docs"]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := compareSettings(t, ".mcp.json", fmt.Sprintf(server, tc.a), fmt.Sprintf(server, tc.b))
			requireIdentityFields(t, d, tc.fields)
			require.Empty(t, d.Servers)
			require.Empty(t, d.Changes)
		})
	}
}

func TestInventoryServerIdentityBoundaries(t *testing.T) {
	const a = "[mcp_servers.docs]\ncommand='private-one'\n"
	const b = "[mcp_servers.docs]\ncommand='private-two'\n"
	d := compareSettings(t, codexSettings, a+"enabled=false", b+"enabled=false")
	requireIdentityFields(t, d, "")
	d = compareSettings(t, codexSettings, a+"enabled=false", b+"enabled=true\ntools.publish.approval_mode='approve'")
	requireIdentityFields(t, d, "command")
	require.Len(t, d.Changes, 1)
	require.Len(t, d.Servers, 1)
	d = compareSettings(t, codexSettings, a+"enabled_tools=['search']", a+"enabled_tools=['publish']")
	requireIdentityFields(t, d, "")
	require.Len(t, d.Filters, 1)
	// Same label in distinct MCP files is not the same declaration.
	old, now := t.TempDir(), t.TempDir()
	inventoryFile(t, old, ".mcp.json", `{"mcpServers":{"docs":{"command":"one"}}}`)
	inventoryFile(t, now, ".cursor/mcp.json", `{"mcpServers":{"docs":{"command":"two"}}}`)
	r, err := InventoryApprovals(t.Context(), now, old)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.ApprovalDiff.Servers, 2)
	requireIdentityFields(t, r.ApprovalDiff, "")

	// Invalid siblings disqualify an entire file, never another client.
	inventoryFile(t, old, ".mcp.json", `{"mcpServers":{"docs":{"command":"one"},"extra":{}}}`)
	inventoryFile(t, now, ".mcp.json", `{"mcpServers":{"docs":{"command":"two"}}}`)
	inventoryFile(t, old, codexSettings, a)
	inventoryFile(t, now, codexSettings, b)
	r, err = InventoryApprovals(t.Context(), now, old)
	require.NoError(t, err)
	partial := partialSettings(t, r, []string{codexSettings, ".cursor/mcp.json"}, []string{".mcp.json"})
	requireIdentityFields(t, &partial, "command")
	require.Equal(t, codexSettings, identityRows(t, partial)[0]["file"])
}

func TestInventoryRetainedCodexApprovals(t *testing.T) {
	const old = "[mcp_servers.docs]\nurl='https://old.invalid/mcp'\n"
	const now = "[mcp_servers.docs]\nurl='https://new.invalid/mcp'\n"
	const publish = "tools.publish.approval_mode='approve'\n"
	const defaults = "default_tools_approval_mode='approve'\n"
	const tools = publish + "tools.read.approval_mode='prompt'\ntools.edit.approval_mode='writes'\ntools.list.approval_mode='auto'\n"
	t.Run("explicit only", func(t *testing.T) {
		d := compareSettings(t, codexSettings, old+tools, now+tools)
		require.Empty(t, d.Changes)
		require.Equal(t, []map[string]any{{
			"client": "codex", "file": codexSettings, "server": "docs", "changed": []any{"origin"},
			"retained_approvals": []any{"publish"},
		}}, identityRows(t, *d))
	})

	for _, tc := range []struct{ name, a, b string }{
		{"approval added", "", publish},
		{"approval changed", "tools.publish.approval_mode='prompt'", publish},
		{"default only", defaults, defaults},
		{"same mode through default", defaults + publish, defaults},
		{"server disabled", publish, "enabled=false\n" + publish},
		{"tool disabled", publish, "disabled_tools=['publish']\n" + publish},
		{"unresolved exclusion", publish, "disabled_tools=['*']\n" + publish},
		{"outside allowlist", "enabled_tools=['read']\n" + publish, publish},
		{"empty allowlist", publish, "enabled_tools=[]\n" + publish},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, pair := range [][2]string{{tc.a, tc.b}, {tc.b, tc.a}} {
				diff := compareSettings(t, codexSettings, old+pair[0], now+pair[1])
				requireIdentityFields(t, diff, "origin")
				require.NotContains(t, identityRows(t, *diff)[0], "retained_approvals")
			}
		})
	}
	// A normalized URL and credential rotation are not an identity change.
	same := "[mcp_servers.docs]\nurl='https://OLD.invalid:443/mcp?token=private-marker'\n"
	requireIdentityFields(t, compareSettings(t, codexSettings, old+tools, same+tools), "")
}

func TestInventoryRetainedNamedApprovals(t *testing.T) {
	const kiro = ".kiro/settings/mcp.json"
	const cline = ".cline/data/settings/cline_mcp_settings.json"
	const tpl = `{"mcpServers":{"docs":{"type":"stdio","command":"python3","args":["-m","%s.docs"],%s}}}`
	before, after := t.TempDir(), t.TempDir()
	for _, dir := range []string{before, after} {
		module := "earlier"
		if dir == after {
			module = "current"
		}
		inventoryFile(t, dir, kiro, fmt.Sprintf(tpl, module, `"autoApprove":["read","edit","edit","archive"],"disabledTools":["archive"]`))
		inventoryFile(t, dir, cline, fmt.Sprintf(tpl, module, `"autoApprove":["publish"]`))
	}
	r, err := InventoryUserApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Empty(t, r.ApprovalDiff.Changes)
	t.Run("same label in separate clients", func(t *testing.T) {
		require.ElementsMatch(t, []map[string]any{
			{"client": "kiro", "file": kiro, "server": "docs", "changed": []any{"entrypoint"}, "retained_approvals": []any{"edit", "read"}},
			{"client": "cline", "file": cline, "server": "docs", "changed": []any{"entrypoint"}, "retained_approvals": []any{"publish"}},
		}, identityRows(t, *r.ApprovalDiff))
	})

	for _, tc := range []struct{ name, file, a, b string }{
		{"wildcard", kiro, `"autoApprove":["*"]`, `"autoApprove":["*"]`},
		{"implicit wildcard", kiro, `"autoApprove":["*"]`, `"autoApprove":["read"]`},
		{"wildcard shadows name", kiro, `"autoApprove":["*","read"]`, `"autoApprove":["read"]`},
		{"disabled earlier", kiro, `"disabled":true,"autoApprove":["read"]`, `"autoApprove":["read"]`},
		{"excluded later", kiro, `"autoApprove":["read"]`, `"autoApprove":["read"],"disabledTools":["read"]`},
		{"different tools", kiro, `"autoApprove":["read"]`, `"autoApprove":["write"]`},
		{"blanket approval", duoFile, `"approvedTools":true`, `"approvedTools":["read"]`},
		{"both blanket", duoFile, `"approvedTools":true`, `"approvedTools":true`},
		{"filter only", ".github/mcp.json", `"tools":["read"]`, `"tools":["read"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := compareSettings(t, tc.file, fmt.Sprintf(tpl, "old", tc.a), fmt.Sprintf(tpl, "new", tc.b))
			requireIdentityFields(t, d, "entrypoint")
			require.NotContains(t, identityRows(t, *d)[0], "retained_approvals")
		})
	}
}

func TestInventoryRetainedApprovalsSeparateFromChanges(t *testing.T) {
	const tpl = `{"mcpServers":{"docs":{"type":"http","url":"https://%s.invalid","approvedTools":%s}}}`
	d := compareSettings(t, duoFile, fmt.Sprintf(tpl, "old", `["read","publish"]`), fmt.Sprintf(tpl, "new", `["publish","edit"]`))
	requireIdentityFields(t, d, "origin")
	require.Equal(t, []any{"publish"}, identityRows(t, *d)[0]["retained_approvals"])
	require.Equal(t, []ApprovalChange{
		{Client: "gitlab-duo", File: duoFile, Server: "docs", Tool: "edit", Before: "unspecified", After: "autoApprove"},
		{Client: "gitlab-duo", File: duoFile, Server: "docs", Tool: "read", Before: "autoApprove", After: "unspecified"},
	}, d.Changes)
}

func TestInventoryServerIdentityDeterminism(t *testing.T) {
	const a = `{"mcpServers":{"z":{"command":"a"},"docs":{"command":"b"},"old":{"command":"a"}}}`
	const b = `{"mcpServers":{"z":{"command":"b"},"new":{"command":"a"},"docs":{"command":"a"}}}`
	d := compareSettings(t, ".mcp.json", a, b)
	rows := identityRows(t, *d)
	require.Len(t, rows, 2)
	require.Equal(t, "docs", rows[0]["server"])
	require.Equal(t, "z", rows[1]["server"])
	require.Len(t, d.Servers, 2)
	require.Equal(t, rows, identityRows(t, *compareSettings(t, ".mcp.json", b, a)))
}

func TestInventoryServerIdentityAmpAndWarp(t *testing.T) {
	const amp = ".amp/settings.json"
	const warp = ".warp/.mcp.json"
	const raw = `{"mcpServers":{"docs":{"command":"node","args":["docs.js"]}}}`
	const other = `{"amp":{"mcpServers":{"docs":{"command":"server"}}}}`
	d := compareSettings(t, amp, raw, other)
	require.Empty(t, d.Servers)
	requireIdentityFields(t, d, "")
	const sse = `{"amp.mcpServers":{"docs":{"transport":"sse","url":"https://docs.invalid"}}}`
	d = compareSettings(t, amp, sse, strings.ReplaceAll(sse, `"sse"`, `"http"`))
	requireIdentityFields(t, d, "transport")
	d = compareSettings(t, amp, sse, strings.ReplaceAll(sse, `"sse"`, `"http-first"`))
	requireIdentityFields(t, d, "")

	// Warp can optionally read other clients' files. Don't count those again.
	a, b := t.TempDir(), t.TempDir()
	for _, f := range []string{warp, ".mcp.json", ".agents/.mcp.json"} {
		inventoryFile(t, b, f, raw)
	}
	r, err := InventoryApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 2)
	require.Len(t, r.ApprovalDiff.Servers, 2)
	require.Equal(t, "shared-mcp", r.Sources[0].Client)
	require.Equal(t, "warp", r.Sources[1].Client)
	for _, tc := range []struct{ file, body string }{
		{warp, `{"mcpServers":{"docs":{"command":"node"}}}`},
		{warp, `{"mcpServers":{"docs":{"command":"node","args":[false]}}}`},
		{amp, `{"amp.mcpServers":{"docs":{"command":"node","args":true}}}`},
		{amp, `{"amp.mcpServers":{"docs":{"command":"node","transport":"http"}}}`},
		{amp, `{"amp.mcpServers":{"docs":{"url":"https://docs.invalid","transport":"invalid"}}}`},
		{amp, `{"amp.mcpServers":{"docs":{"url":"https://docs.invalid","headers":false}}}`},
		{warp, `{"mcpServers":{"docs":{"url":"https://docs.invalid","headers":{"Token":false}}}}`},
	} {
		c := t.TempDir()
		inventoryFile(t, c, tc.file, tc.body)
		r, err = InventoryApprovals(t.Context(), c, a)
		require.NoError(t, err)
		require.True(t, r.Partial, tc.body)
		require.Nil(t, r.ApprovalDiff)
	}
}

func TestInventoryServerIdentityAmpVariables(t *testing.T) {
	const file = ".amp/settings.json"
	const literal = `{"amp.mcpServers":{"docs":{"url":"https://docs.invalid/mcp"}}}`
	const unresolved = `{"amp.mcpServers":{"docs":{"url":"${SRC_ENDPOINT}/mcp"}}}`
	t.Setenv("SRC_ENDPOINT", "https://private-host.invalid")
	old, now := t.TempDir(), t.TempDir()
	inventoryFile(t, old, file, literal)
	inventoryFile(t, now, file, unresolved)
	r, err := InventoryApprovals(t.Context(), now, old)
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Nil(t, r.ApprovalDiff)
	require.Contains(t, r.Sources[0].Issues, "invalid_endpoint")
	data, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(data), "SRC_ENDPOINT")
	require.NotContains(t, string(data), "private-host")

	const cmd = `{"amp.mcpServers":{"docs":{"command":"$PATH_A"}}}`
	d := compareSettings(t, file, cmd, strings.ReplaceAll(cmd, "$PATH_A", "$PATH_B"))
	requireIdentityFields(t, d, "")
}
