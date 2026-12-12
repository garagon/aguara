package discover

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryPlatformApprovals(t *testing.T) {
	const cursor = ".cursor/permissions.json"
	const grok = ".grok/config.toml"
	const kiro = ".kiro/settings/mcp.json"
	const auto = `{"mcpServers":{"docs":{"command":"node","autoApprove":`
	for _, tc := range []struct {
		name, file, before, after string
		want                      ApprovalChange
	}{
		{"cursor add", cursor, `{}`, `{"mcpAllowlist":["Docs:Publish"],"terminalAllowlist":["private"]}`,
			ApprovalChange{Client: "cursor", File: cursor, Selector: "docs:publish", Before: "unspecified", After: "allow"}},
		{"cursor remove", cursor, `{"mcpAllowlist":["docs:publish"]}`, `{"mcpAllowlist":[]}`,
			ApprovalChange{Client: "cursor", File: cursor, Selector: "docs:publish", Before: "allow", After: "unspecified"}},
		{"cursor wildcard", cursor, `{"mcpAllowlist":["docs:read"]}`, `{"mcpAllowlist":["docs:*","docs:read"]}`,
			ApprovalChange{Client: "cursor", File: cursor, Selector: "docs:*", Before: "unspecified", After: "allow"}},
		{"grok compact and structured", grok, `[permission]
ask = ['MCPTool(docs__publish)','Bash(private)']`, `[permission]
rules=[{tool='mcp',pattern='docs__publish',action='allow'}]`,
			ApprovalChange{Client: "grok", File: grok, Selector: "docs__publish", Before: "ask", After: "allow"}},
		{"grok whole server", grok, `[permission]
deny = ['MCPTool(docs__*)']`, `[permission]
ask = ['MCPTool(docs__*)']`,
			ApprovalChange{Client: "grok", File: grok, Selector: "docs__*", Before: "deny", After: "ask"}},
		{"kiro added", kiro, auto + `[]}}}`, auto + `["publish"]}}}`,
			ApprovalChange{Client: "kiro", File: kiro, Server: "docs", Tool: "publish", Before: "unspecified", After: "autoApprove"}},
		{"kiro narrowed", kiro, auto + `["*"]}}}`, auto + `["read"]}}}`,
			ApprovalChange{Client: "kiro", File: kiro, Server: "docs", Tool: "*", Before: "autoApprove", After: "unspecified"}},
		{"kiro broad grant once", kiro, auto + `[]}}}`, auto + `["read","*"]}}}`,
			ApprovalChange{Client: "kiro", File: kiro, Server: "docs", Tool: "*", Before: "unspecified", After: "autoApprove"}},
		{"kiro broad removal once", kiro, auto + `["*","read"]}}}`, auto + `[]}}}`,
			ApprovalChange{Client: "kiro", File: kiro, Server: "docs", Tool: "*", Before: "autoApprove", After: "unspecified"}},
		{"kiro unapproved", kiro, auto + `["publish","read"]}}}`, auto + `["read"]}}}`,
			ApprovalChange{Client: "kiro", File: kiro, Server: "docs", Tool: "publish", Before: "autoApprove", After: "unspecified"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := compareSettings(t, tc.file, tc.before, tc.after)
			require.Equal(t, []ApprovalChange{tc.want}, d.Changes)
			require.Empty(t, d.Servers)
			require.Empty(t, d.Filters)
		})
	}
}

func TestInventoryPlatformEquivalentSettings(t *testing.T) {
	for _, tc := range []struct{ name, file, before, after string }{
		{"Cursor JSONC order and case", ".cursor/permissions.json", `{"mcpAllowlist":["docs:write","docs:read"]}`, `{ /* notes */ "mcpAllowlist":["DOCS:Read","docs:write","docs:read",],}`},
		{"Cursor controlled by wildcard", ".cursor/permissions.json", `{"mcpAllowlist":["*:publish"]}`, `{"mcpAllowlist":["*:publish","docs:publish"]}`},
		{"Cursor broad wildcard", ".cursor/permissions.json", `{"mcpAllowlist":["*:*"]}`, `{"mcpAllowlist":["*:*","docs:*","*:list_*"]}`},
		{"Cursor narrower wildcard", ".cursor/permissions.json", `{"mcpAllowlist":["org-*:get_*"]}`, `{"mcpAllowlist":["org-*:get_*","org-docs:get_items*"]}`},
		{"Cursor both parts", ".cursor/permissions.json", `{"mcpAllowlist":["org-*:get_*"]}`, `{"mcpAllowlist":["org-*:get_*","org-docs:get_item"]}`},
		{"Cursor unrelated policy", ".cursor/permissions.json", `{}`, `{"terminalAllowlist":["docs:write"],"autoRun":{"allow":"docs:write"}}`},
		{"Grok compact and verbose", ".grok/config.toml", "[permission]\ndeny=['MCPTool(docs__edit)']", "[permission]\nrules=[{tool='mcp',action='deny',pattern='docs__edit'}]"},
		{"Grok shadowed allow", ".grok/config.toml", "[permission]\ndeny=['MCPTool(docs__*)']", "[permission]\ndeny=['MCPTool(docs__*)']\nallow=['MCPTool(docs__write)']"},
		{"Grok no shell policy", ".grok/config.toml", "[permission]\nallow=['Bash(private)']", "[permission]\ndeny=['Read(private)']"},
		{"Kiro disabled tool", ".kiro/settings/mcp.json", `{"mcpServers":{"s":{"command":"x","disabledTools":["write"]}}}`, `{"mcpServers":{"s":{"command":"x","disabledTools":["write"],"autoApprove":["write"]}}}`},
		{"Kiro disabled server", ".kiro/settings/mcp.json", `{"mcpServers":{"s":{"command":"x","disabled":true}}}`, `{"mcpServers":{"s":{"command":"x","disabled":true,"autoApprove":["*"]}}}`},
		{"Kiro wildcard covers names", ".kiro/settings/mcp.json", `{"mcpServers":{"s":{"command":"x","autoApprove":["*"]}}}`, `{"mcpServers":{"s":{"command":"x","autoApprove":["a","*","a"]}}}`},
		{"Copilot duplicate", ".github/mcp.json", `{"mcpServers":{"s":{"command":"x","tools":["read","write"]}}}`, `{"mcpServers":{"s":{"command":"x","tools":["write","read","write"]}}}`},
		{"Cursor MCP file does not grant", ".cursor/mcp.json", `{"mcpServers":{"s":{"command":"x"}}}`, `{"mcpServers":{"s":{"command":"x","autoApprove":["write"]}}}`},
		{"Antigravity eager is not approval", ".agents/mcp_config.json", `{"mcpServers":{"s":{"command":"x"}}}`, `{"mcpServers":{"s":{"command":"x","tools":{"write":{"eager":true}}}}}`},
		{"VS Code unrelated args", ".vscode/mcp.json", `{"servers":{"s":{"command":"a"}}}`, `{"servers":{"s":{"command":"b","args":["private"]}}}`},
		{"CodeRabbit order and duplicate", ".coderabbit.yaml", "knowledge_base: {mcp: {disabled_servers: [a,b]}}", "knowledge_base: {mcp: {disabled_servers: [b,a,a]}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := compareSettings(t, tc.file, tc.before, tc.after)
			require.Equal(t, []string{tc.file}, d.BaselineFiles)
			require.Empty(t, d.Changes)
			require.Empty(t, d.Servers)
			require.Empty(t, d.Filters)
			require.Empty(t, d.Policies)
		})
	}
}

func TestInventoryPlatformFiltersAndServerState(t *testing.T) {
	for _, tc := range []struct{ client, file, field string }{
		{"copilot-cli", ".github/mcp.json", "tools"},
		{"shared-mcp", ".mcp.json", "tools"},
		{"devin", ".devin/mcp_config.json", "disabledTools"},
		{"devin", ".devin/mcp_config.local.json", "disabledTools"},
		{"antigravity", ".agents/mcp_config.json", "enabledTools"},
		{"antigravity", ".agents/mcp_config.json", "disabledTools"},
		{"kiro", ".kiro/settings/mcp.json", "disabledTools"},
	} {
		t.Run(tc.file+"/"+tc.field, func(t *testing.T) {
			before := `{"mcpServers":{"docs":{"command":"node","` + tc.field + `":["read"]}}}`
			d := compareSettings(t, tc.file, before, strings.Replace(before, `["read"]`, `[]`, 1))
			require.Empty(t, d.Changes)
			require.Empty(t, d.Servers)
			require.Len(t, d.Filters, 1)
			f := d.Filters[0]
			require.Equal(t, tc.client, f.Client)
			require.Equal(t, tc.file, f.File)
			require.Equal(t, tc.field, f.Filter)
			require.Equal(t, []string{"read"}, f.Before)
			require.Equal(t, []string{}, f.After)
		})
	}
	for _, tc := range []struct{ client, file, before string }{
		{"grok", ".grok/config.toml", "[mcp_servers.docs]\ncommand='node'\nenabled=false"},
		{"opencode", ".opencode/opencode.jsonc", `{"mcp":{"servers":{"docs":{"type":"local","command":["node"],"disabled":true,}}}}`},
		{"opencode", "opencode.json", `{"mcp":{"docs":{"type":"local","command":["node"],"enabled":false}}}`},
		{"devin", ".devin/mcp_config.json", `{"mcpServers":{"docs":{"command":"node","disabled":true}}}`},
		{"antigravity", ".agents/mcp_config.json", `{"mcpServers":{"docs":{"serverUrl":"https://private.invalid","disabled":true}}}`},
		{"kiro", ".kiro/settings/mcp.json", `{"mcpServers":{"docs":{"command":"node","disabled":true}}}`},
	} {
		t.Run(tc.file+"/state", func(t *testing.T) {
			d := compareSettings(t, tc.file, tc.before, strings.NewReplacer("true", "false", "false", "true").Replace(tc.before))
			require.Empty(t, d.Changes)
			require.Empty(t, d.Filters)
			require.Len(t, d.Servers, 1)
			s := d.Servers[0]
			require.Equal(t, tc.client, s.Client)
			require.Equal(t, tc.file, s.File)
			require.Equal(t, "disabled", s.Before)
			require.Equal(t, "enabled", s.After)
		})
	}
}

func TestInventoryPlatformCodeRabbitPolicy(t *testing.T) {
	const p = "knowledge_base:\n  mcp:\n    usage: auto\n    disabled_servers: [private-label]\n"
	d := compareSettings(t, ".coderabbit.yaml", p, strings.Replace(p, "private-label", "private-replacement", 1))
	require.Len(t, d.Policies, 1, "a same-size replacement must not be invisible")
	require.Empty(t, d.Changes)
	require.Empty(t, d.Filters)
	require.Empty(t, d.Servers)
	b, err := json.Marshal(d)
	require.NoError(t, err)
	require.Contains(t, string(b), "disabled_servers")
	require.NotContains(t, string(b), "private")
}

func TestInventoryPlatformPrivateComparisonKeysDoNotEscape(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	inventoryFile(t, dir, ".copilot/permissions-config.json", `{"locations":{"/private":{"tool_approvals":[{"kind":"mcp","serverName":"docs","toolName":"edit"}]}}}`)
	inventoryFile(t, dir, ".coderabbit.yaml", "knowledge_base: {mcp: {disabled_servers: [private]}}")
	check := func(r *InventoryReport, err error) {
		require.NoError(t, err)
		require.NotEmpty(t, r.Sources)
		for _, src := range r.Sources {
			require.Empty(t, src.savedLocations)
			require.Zero(t, src.disabledSet)
		}
	}
	check(Inventory(t.Context(), ""))
	check(Inventory(t.Context(), dir))
	check(InventoryUserApprovals(t.Context(), dir, dir))
	check(InventoryApprovals(t.Context(), dir, dir))
	inventoryFile(t, dir, ".cursor/permissions.json", "not-json")
	check(InventoryUserApprovals(t.Context(), dir, dir))
	check(InventoryApprovals(t.Context(), dir, dir))
}

func TestInventoryPlatformStrictInput(t *testing.T) {
	for _, tc := range []struct{ file, body string }{
		{".cursor/permissions.json", `{"mcpAllowlist":["docs:write"],"mcpAllowlist":[]}`},
		{".cursor/permissions.json", `{"mcpAllowlist":["docs:private@host"]}`},
		{".cursor/permissions.json", `{"mcpAllowlist":["docs:read:private"]}`},
		{".cursor/permissions.json", `{"mcpAllowlist":false}`},
		{".grok/config.toml", "[permission]\nallow=['MCPTool(private@domain__read)']"},
		{".grok/config.toml", "[permission]\nrules=[{tool='mcp', action='private'}]"},
		{".kiro/settings/mcp.json", `{"mcpServers":{"docs":{"command":"x","autoApprove":[true]}}}`},
		{".github/mcp.json", `{"mcpServers":{"docs":{"command":"a","tools":[],"tools":["*"]}}}`},
		{".agents/mcp_config.json", `{"mcpServers":{"docs":{"command":"x","disabledTools":"private"}}}`},
		{"opencode.jsonc", `{"mcp":{ "servers":{}, "servers":{} }}`},
		{".coderabbit.yaml", "knowledge_base: {mcp: {usage: private}}"},
		{".devin/mcp_config.local.json", `{"mcpServers":{"docs":{"disabled":true,"url":"private"}}}`},
		{".devin/config.json", `{"permissions":{"allow":["mcp__docs__read"],"allow":[]}}`},
		{".devin/config.local.json", `{"permissions":{"deny":["mcp__*__private"]}}`},
		{".devin/config.local.json", `{"permissions":{"allow":["mcp__private"]}}`},
		{".devin/config.local.json", `{"permissions":{"allow":["mcp__docs__x","mcp__docs__private@host"]}}`},
		{"opencode.json", `{"mcp":{"servers":{"s":{"type":"local","command":["private"]}}},"permissions":[{"action":"s_write","resource":"*","effect":"allow","effect":"ask"}]}`},
		{".claude/settings.json", `{"permissions":{"allow":["mcp__docs__publish"]},"permissions":{}}`},
		{".mcp.json", `{"mcpServers":{},"mcpServers":{}}`},
	} {
		t.Run(tc.file, func(t *testing.T) {
			bad, good := t.TempDir(), t.TempDir()
			inventoryFile(t, bad, tc.file, tc.body)
			single, err := Inventory(t.Context(), bad)
			require.NoError(t, err)
			require.True(t, single.Partial, "ordinary inventory must not trust ambiguous values")

			inventoryFile(t, good, claudeSettings, `{"permissions":{"allow":["mcp__docs__publish"]}}`)
			for _, pair := range [][2]string{{bad, good}, {good, bad}} {
				r, err := InventoryApprovals(t.Context(), pair[0], pair[1])
				require.NoError(t, err)
				require.True(t, r.Partial)
				require.Nil(t, r.ApprovalDiff)
				data, err := json.Marshal(r)
				require.NoError(t, err)
				require.NotContains(t, string(data), "private")
			}
		})
	}
}

func TestInventoryPlatformUserScopes(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const body = `{"mcpServers":{"docs":{"command":"private","autoApprove":["write"]}}}`
	for _, spec := range inventoryPaths(false) {
		if spec.client == "cline" {
			inventoryFile(t, before, spec.file, strings.Replace(body, `["write"]`, `[]`, 1))
			inventoryFile(t, after, spec.file, body)
		}
	}
	inventoryFile(t, after, ".claude.json", `{"projects":{"/private":{"mcpServers":{"private":{"command":"x"}}}}}`)
	inventoryFile(t, after, ".github/mcp.json", `{"mcpServers":{"private":{"command":"x","tools":["*"]}}}`)
	r, err := InventoryUserApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.Equal(t, "user", r.Scope)
	require.False(t, r.Partial)
	require.NotNil(t, r.ApprovalDiff)
	require.Len(t, r.ApprovalDiff.Changes, 2)
	require.NotEqual(t, r.ApprovalDiff.Changes[0].File, r.ApprovalDiff.Changes[1].File)
	require.Empty(t, r.ApprovalDiff.Servers)
	data, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(data), "private")
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		require.NoError(t, os.Symlink("missing", filepath.Join(dir, ".cline")))
		r, err = InventoryUserApprovals(t.Context(), dir, before)
		require.NoError(t, err)
		require.True(t, r.Partial)
		require.Nil(t, r.ApprovalDiff)
	}
}

// Independent truth table over a global, server and exact rule at the
// same level. Each may be in any combination of the three action lists.
func TestInventoryPlatformPrecedenceMatrix(t *testing.T) {
	for _, tc := range []struct {
		client    string
		selectors [3]string
	}{
		{"devin", [3]string{"mcp__*", "mcp__docs__*", "mcp__docs__x"}},
		{"grok", [3]string{"*", "docs__*", "docs__x"}},
		{"antigravity", [3]string{"*", "docs/*", "docs/x"}},
	} {
		t.Run(tc.client, func(t *testing.T) {
			for mask := 0; mask < 512; mask++ {
				list := map[string][]string{}
				want := ""
				for i, selector := range tc.selectors {
					bits := mask >> (3 * i) & 7
					for j, kind := range []string{"allow", "ask", "deny"} {
						if bits&(1<<j) != 0 {
							list[kind] = append(list[kind], selector)
						}
					}
					if tc.client == "devin" {
						switch {
						case bits&4 != 0 || want == "deny":
							want = "deny"
						case bits&1 != 0:
							want = "allow"
						case bits&2 != 0:
							want = "ask"
						}
					}
				}
				if tc.client != "devin" {
					switch {
					case len(list["deny"]) > 0:
						want = "deny"
					case len(list["ask"]) > 0:
						want = "ask"
					case len(list["allow"]) > 0:
						want = "allow"
					}
				}
				got, _ := indexSelectors(tc.client, list).action(tc.selectors[2])
				require.Equal(t, want, got, "mask %09b", mask)
			}
		})
	}
}

func TestInventoryPlatformRoundTrip(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, v := range []struct{ file, old, now string }{
		{".cursor/permissions.json", `{"mcpAllowlist":["docs:read"]}`, `{"mcpAllowlist":["docs:*"]}`},
		{".devin/config.json", `{"permissions":{"ask":["mcp__docs__*"]}}`, `{"permissions":{"ask":["mcp__docs__*"],"allow":["mcp__docs__edit"]}}`},
		{".grok/config.toml", "[permission]\nask=['MCPTool(docs__publish)']", "[permission]\nallow=['MCPTool(docs__publish)']"},
		{".kiro/settings/mcp.json", `{"mcpServers":{"docs":{"command":"node","autoApprove":["*"]}}}`, `{"mcpServers":{"docs":{"command":"node","autoApprove":["read"]}}}`},
		{"opencode.json", `{"mcp":{"servers":{"docs":{"type":"local","command":["node"]}}},"permissions":[{"action":"docs_edit","effect":"deny","resource":"*"}]}`, `{"mcp":{"servers":{"docs":{"type":"local","command":["node"]}}},"permissions":[{"action":"docs_edit","effect":"allow","resource":"*"}]}`},
	} {
		inventoryFile(t, a, v.file, v.old)
		inventoryFile(t, b, v.file, v.now)
	}
	fwd, err := InventoryApprovals(t.Context(), b, a)
	require.NoError(t, err)
	rev, err := InventoryApprovals(t.Context(), a, b)
	require.NoError(t, err)
	require.NotNil(t, fwd.ApprovalDiff)
	require.NotNil(t, rev.ApprovalDiff)
	require.Len(t, fwd.ApprovalDiff.Changes, 5)
	for i, c := range rev.ApprovalDiff.Changes {
		c.Before, c.After = c.After, c.Before
		rev.ApprovalDiff.Changes[i] = c
	}
	require.Equal(t, fwd.ApprovalDiff, rev.ApprovalDiff)
}

func TestInventoryPlatformSharedFiles(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const server = `{"mcpServers":{"docs":{"command":"private"}}}`
	inventoryFile(t, before, ".mcp.json", server)
	inventoryFile(t, after, ".cursor/mcp.json", server)
	inventoryFile(t, after, ".vscode/mcp.json", strings.Replace(server, "mcpServers", "servers", 1))
	inventoryFile(t, after, ".cursor/permissions.json", `{"mcpAllowlist":["docs:read","DOCS:read","invalid"],"terminalAllowlist":["private"]}`)
	r, err := InventoryApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.False(t, r.Partial)
	d := r.ApprovalDiff
	require.NotNil(t, d)
	require.Len(t, d.Changes, 1)
	require.Len(t, d.Servers, 3)
	require.Equal(t, "absent", d.Servers[0].After)
	require.Equal(t, "shared-mcp", d.Servers[0].Client)
	require.Equal(t, "cursor", d.Servers[1].Client)
	require.Equal(t, "vscode", d.Servers[2].Client)
	require.Equal(t, "absent", d.Servers[2].Before)
	again, err := InventoryApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.Equal(t, r, again)
	r, err = Inventory(t.Context(), after)
	require.NoError(t, err)
	require.Len(t, r.Sources, 3)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(b), "private")
	require.Contains(t, string(b), `"docs:read"`)
}

func TestInventoryPlatformOpenCodeStateOverrides(t *testing.T) {
	const file = ".opencode/opencode.json"
	const initial = `{"mcp":{"docs":{"enabled":false},"other":{"enabled":true}}}`
	const next = `{"mcp":{"docs":{"enabled":true},"extra":{"enabled":false}}}`
	for _, tc := range []struct{ from, to string }{{initial, next}, {next, initial}} {
		d := compareSettings(t, file, tc.from, tc.to)
		require.Empty(t, d.Servers)
		require.Empty(t, d.Filters)
		require.Empty(t, d.Changes)
		require.Len(t, d.Policies, 3)
		want := []PolicyChange{
			{Client: "opencode", File: file, Setting: "mcp[docs].enabled", Before: "false", After: "true"},
			{Client: "opencode", File: file, Setting: "mcp[extra].enabled", Before: "unspecified", After: "false"},
			{Client: "opencode", File: file, Setting: "mcp[other].enabled", Before: "true", After: "unspecified"},
		}
		if tc.from == next {
			for i := range want {
				want[i].Before, want[i].After = want[i].After, want[i].Before
			}
		}
		require.Equal(t, want, d.Policies)
	}
	d := compareSettings(t, file, initial, initial)
	require.Empty(t, d.Policies)
	require.Empty(t, d.Servers)
	d = compareSettings(t, file, `{"mcp":{"docs":{"enabled":false}}}`,
		`{"mcp":{"docs":{"type":"local","command":["node"],"enabled":true}}}`)
	require.Empty(t, d.Changes)
	require.Len(t, d.Policies, 1)
	require.Equal(t, "unspecified", d.Policies[0].After)
	require.Len(t, d.Servers, 1)
	require.Equal(t, "absent", d.Servers[0].Before)
	require.Equal(t, "enabled", d.Servers[0].After)
}

func TestInventoryPlatformOpenCodeSettingsBoundaries(t *testing.T) {
	const file = "opencode.json"
	const valid = `{"mcp":{"docs":{"type":"remote","url":"https://example.invalid/foo//path","enabled":true}}}`
	const commented = "// old format\n" + `{"mcp":{/* demo */"docs":{"type":"remote","url":"https://example.invalid/foo//path","enabled":true,},},}`
	d := compareSettings(t, file, valid, commented)
	require.Empty(t, d.Changes)
	require.Empty(t, d.Servers)
	require.Empty(t, d.Policies)
	for _, bad := range []string{
		`{"mcp":{"docs":{"enabled":"false"}}}`,
		`{"mcp":{"docs":{"enabled":false,"type":"local"}}}`,
		`{"mcp":{"docs":{"enabled":false,"type":"local","url":"https://example.invalid"}}}`,
		`{"mcp":{"docs":{"enabled":true,"extra":true}}}`,
		`{"mcp":{"docs":{"enabled":false,"enabled":true}}}`,
		`{"mcp":{"private-marker@domain":{"enabled":false}}}`,
		`{"mcp":{"servers":{"docs":{"enabled":false}}}}`,
		`{"mcp":{"servers":{"docs":{"disabled":true}}}}`,
		`{"mcp":{"servers":{},"docs":{"enabled":false}}}`,
		`{"mcp":{"servers":{"docs":{"type":"remote","url":"https://example.invalid"}},"docs":{"enabled":true}}}`,
		`{"mcp":{"servers":{},"timeout":{"enabled":true}}}`,
		`{"mcp":{"timeout":{"enabled":true}}}`,
		`{"mcp":{"timeout":{"startup":false},"servers":{}}}`,
		`{"mcp":{"timeout":{"execution":0}}}`,
		`{"mcp":{"timeout":{"catalog":2.5}}}`,
		`{"mcp":{"timeout":{"startup":{"enabled":true}}}}`,
		`{"mcp":{"timeout":{"startup":9007199254740992}}}`,
		`{"mcp":{"docs":{"enabled":fa/* comment */lse}}}`,
		`{"mcp":{} /* unclosed`,
	} {
		p := t.TempDir()
		inventoryFile(t, p, file, bad)
		r, err := InventoryApprovals(t.Context(), p, t.TempDir())
		require.NoError(t, err)
		require.True(t, r.Partial, bad)
		require.Nil(t, r.ApprovalDiff)
		require.Nil(t, r.PartialApprovalDiff)
		b, err := json.Marshal(r)
		require.NoError(t, err)
		require.NotContains(t, string(b), "private-marker")
	}
}

func TestInventoryPlatformOpenCodeReservedNames(t *testing.T) {
	const docs = `{"mcp":{"servers":{"docs":{"type":"local","command":["node"]}}}}`
	const timeout = `{"mcp":{"timeout":{"startup":1000},"servers":{"docs":{"type":"local","command":["node"]}}}}`
	d := compareSettings(t, "opencode.json", docs, timeout)
	require.Empty(t, d.Policies)
	require.Empty(t, d.Servers)
	d = compareSettings(t, "opencode.json", "{}", `{"mcp":{"timeout":{"catalog":250,"execution":1500}}}`)
	require.Empty(t, d.Policies)
	require.Empty(t, d.Servers)
	const legacy = `{"mcp":{"servers":{"type":"local","command":["node"],"enabled":true}}}`
	d = compareSettings(t, "opencode.json", "{}", legacy)
	require.Len(t, d.Servers, 1)
	require.Equal(t, "servers", d.Servers[0].Server)
	require.Empty(t, d.Policies)
}

func TestInventoryPlatformOpenCode(t *testing.T) {
	const file = "opencode.jsonc"
	const docs = `"docs-api":{"type":"local","command":["private"]}`
	const all = `{"action":"*","resource":"*","effect":"ask"}`
	const deny = `{"action":"docs-api_*","resource":"*","effect":"deny"}`
	const ask = `{"action":"docs-api_publish","resource":"*","effect":"ask"}`
	const allow = `{"action":"docs-api_publish","resource":"*","effect":"allow"}`
	config := func(servers, rules string) string {
		return `{"mcp":{"servers":{` + servers + `}},"permissions":[` + rules + `]}`
	}
	t.Run("disabled state alone does not revoke a tool rule", func(t *testing.T) {
		off := strings.Replace(docs, `"type"`, `"disabled":true,"type"`, 1)
		d := compareSettings(t, file, config(docs, all+","+allow), config(off, all+","+allow))
		require.Len(t, d.Servers, 1)
		require.Empty(t, d.Changes)
		require.Empty(t, d.Policies)
		d = compareSettings(t, file, config(off+","+strings.Replace(docs, "docs-api", "b", 1), ""), config(off+","+strings.Replace(docs, "docs-api", "b", 1), allow))
		require.Empty(t, d.Changes)
	})
	t.Run("global policy is not a list of grants", func(t *testing.T) {
		d := compareSettings(t, file, config(docs, all), config(docs, strings.Replace(all, "ask", "allow", 1)))
		require.Empty(t, d.Changes)
		require.Equal(t, []PolicyChange{{Client: "opencode", File: file, Setting: "permissions[*]", Before: "ask", After: "allow"}}, d.Policies)
	})
	for _, tc := range []struct{ name, before, after, selector, from, to string }{
		{"new tool", "", allow, "docs-api_publish", "unspecified", "allow"},
		{"same effect server exception", "", deny + "," + strings.Replace(allow, "allow", "deny", 1), "docs-api_*", "unspecified", "deny"},
		{"implicit matching resource wildcard", "", strings.Replace(allow, `"resource":"*"`, `"resource":"?"`, 1), "docs-api_publish", "unspecified", "allow"},
		{"server wide", "", deny, "docs-api_*", "unspecified", "deny"},
		{"order can grant", allow + "," + deny, deny + "," + allow, "docs-api_publish", "deny", "allow"},
		{"order can revoke", deny + "," + allow, allow + "," + deny, "docs-api_publish", "allow", "deny"},
		{"last same action wins", ask + "," + allow, allow + "," + ask, "docs-api_publish", "allow", "ask"},
		{"unchanged global fallback", all, all + "," + allow, "docs-api_publish", "ask", "allow"},
		{"shadowed by global", all, allow + "," + all, "", "", ""},
		{"redundant exception", all, all + "," + ask, "", "", ""},
		{"server overrides global", all, all + "," + deny, "docs-api_*", "ask", "deny"},
		{"specific overrides global and server", all + "," + deny, all + "," + deny + "," + allow, "docs-api_publish", "deny", "allow"},
		{"repeated shadowed name", deny, allow + "," + ask + "," + deny, "", "", ""},
		{"server name hyphen is preserved", "", `{"action":"docs_api_publish","resource":"*","effect":"allow"}`, "", "", ""},
		{"shadowed by server", deny, ask + "," + deny, "", "", ""},
		{"no rule for other server", "", `{"action":"docs_publish","resource":"*","effect":"allow"}`, "", "", ""},
		{"other resource", "", `{"action":"docs-api_publish","resource":"private/path","effect":"allow"}`, "", "", ""},
		{"shell is not MCP", "", `{"action":"shell","resource":"docs-api_*","effect":"allow"}`, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := compareSettings(t, file, config(docs, tc.before), config(docs, tc.after))
			require.Empty(t, d.Filters)
			require.Empty(t, d.Servers)
			require.Empty(t, d.Policies)
			if tc.selector == "" {
				require.Empty(t, d.Changes)
				return
			}
			require.Equal(t, []ApprovalChange{{Client: "opencode", File: file, Selector: tc.selector, Before: tc.from, After: tc.to}}, d.Changes)
		})
	}
	for _, tc := range []struct{ name, servers, rule string }{
		{"disabled", strings.Replace(docs, `"type"`, `"disabled":true,"type"`, 1), allow},
		{"resource action", strings.Replace(docs, "docs-api", "opencode", 1), `{"action":"opencode_list_mcp_resources","resource":"*","effect":"allow"}`},
		{"builtin", strings.Replace(docs, "docs-api", "external", 1), `{"action":"external_directory","resource":"*","effect":"allow"}`},
		{"no server", "", all},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := compareSettings(t, file, config(tc.servers, ""), config(tc.servers, tc.rule))
			require.Empty(t, d.Changes)
		})
	}
	server := strings.Replace(docs, "docs-api", "docs.v2", 1)
	rule := strings.Replace(allow, "docs-api", "docs_v2", 1)
	d := compareSettings(t, file, config(server, ""), config(server, rule))
	require.Len(t, d.Changes, 1)
	require.Equal(t, "docs_v2_publish", d.Changes[0].Selector)
	for _, bad := range []string{
		config(server+","+strings.Replace(docs, "docs-api", "docs_v2", 1), rule),
		config(server+","+strings.Replace(docs, "docs-api", "docs", 1), rule),
		config(docs, strings.Replace(allow, "allow", "private", 1)),
		config(docs, strings.Replace(allow, "publish", "private@host", 1)),
		config(docs, strings.Replace(allow, "publish", "p?b*", 1)),
		config(docs, `{"action":"docs_publish","effect":"private"},`+all),
		config(docs, allow+`,{"action":"*_publish","resource":"*","effect":"deny"}`),
	} {
		dir := t.TempDir()
		inventoryFile(t, dir, file, bad)
		r, err := InventoryApprovals(t.Context(), dir, t.TempDir())
		require.NoError(t, err)
		require.True(t, r.Partial)
		require.Nil(t, r.ApprovalDiff)
		data, err := json.Marshal(r)
		require.NoError(t, err)
		require.NotContains(t, string(data), "private")
	}
}

func TestInventoryPlatformDevinLegacyServers(t *testing.T) {
	const server = `{"mcpServers":{"docs":{"command":"private-command","disabledTools":["erase"]}}}`
	const both = `{"mcpServers":{"docs":{"url":"https://private.invalid","disabled":true}},"permissions":{"ask":["mcp__docs__read"]}}`
	for _, file := range []string{".devin/config.json", ".devin/config.local.json"} {
		t.Run(file, func(t *testing.T) {
			d := compareSettings(t, file, "{}", server)
			require.Equal(t, []ServerStateChange{{Client: "devin", File: file, Server: "docs", Before: "absent", After: "unspecified"}}, d.Servers)
			require.Equal(t, []ToolFilterChange{{"devin", file, "docs", "disabledTools", nil, []string{"erase"}}}, d.Filters)
			require.Empty(t, d.Changes)
			d = compareSettings(t, file, server, "{}")
			require.Equal(t, []ServerStateChange{{Client: "devin", File: file, Server: "docs", Before: "unspecified", After: "absent"}}, d.Servers)
			d = compareSettings(t, file, "{}", both)
			require.Equal(t, []ServerStateChange{{Client: "devin", File: file, Server: "docs", Before: "absent", After: "disabled"}}, d.Servers)
			require.Equal(t, []ApprovalChange{{Client: "devin", File: file, Selector: "mcp__docs__read", Before: "unspecified", After: "ask"}}, d.Changes)
		})
	}

	// A shared server name is not a reason to combine or override files.
	p := t.TempDir()
	inventoryFile(t, p, ".devin/config.json", both)
	inventoryFile(t, p, ".devin/mcp_config.json", server)
	r, err := InventoryApprovals(t.Context(), p, t.TempDir())
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.ElementsMatch(t, []ServerStateChange{
		{Client: "devin", File: ".devin/config.json", Server: "docs", Before: "absent", After: "disabled"},
		{Client: "devin", File: ".devin/mcp_config.json", Server: "docs", Before: "absent", After: "unspecified"},
	}, r.ApprovalDiff.Servers)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(b), "private")

	for _, file := range []string{claudeSettings, claudeLocal} {
		d := compareSettings(t, file, "{}", both)
		require.Empty(t, d.Servers)
		require.Len(t, d.Changes, 1)
	}
}

func TestInventoryPlatformDevinLegacyUserServers(t *testing.T) {
	file := ".config/devin/config.json"
	if runtime.GOOS == "windows" {
		file = "AppData/Roaming/devin/config.json"
	}
	p := t.TempDir()
	inventoryFile(t, p, file, `{"mcpServers":{"docs":{"command":"node"}}}`)
	r, err := InventoryUserApprovals(t.Context(), p, t.TempDir())
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Equal(t, []ServerStateChange{{Client: "devin", File: file, Server: "docs", Before: "absent", After: "unspecified"}}, r.ApprovalDiff.Servers)
	require.Empty(t, r.ApprovalDiff.Changes)
}

func TestInventoryPlatformDevinLegacyInvalid(t *testing.T) {
	const file = ".devin/config.json"
	for _, body := range []string{
		`{"mcpServers":false}`,
		`{"mcpServers":{"docs":{"command":"node","url":"https://example.invalid"}}}`,
		`{"mcpServers":{"docs":{"disabled":true}}}`,
		`{"mcpServers":{"private@host":{"command":"node"}}}`,
	} {
		p := t.TempDir()
		inventoryFile(t, p, file, body)
		r, err := InventoryApprovals(t.Context(), p, t.TempDir())
		require.NoError(t, err)
		require.True(t, r.Partial)
		require.Nil(t, r.ApprovalDiff)
		require.Nil(t, r.PartialApprovalDiff)
	}
}

func TestInventoryPlatformDevinPrecedence(t *testing.T) {
	const file = ".devin/config.json"
	const tool = "mcp__docs__publish"
	const broad = `"ask":["mcp__docs__*"]`
	const exact = `"allow":["mcp__docs__publish"]`
	const deny = `"deny":["mcp__*"]`
	cfg := func(entries string) string { return `{"permissions":{` + entries + `}}` }
	for _, tc := range []struct{ name, before, after, selector, from, to string }{
		{"new permission", "", exact, tool, "unspecified", "allow"},
		{"specific allow", broad, broad + "," + exact, tool, "ask", "allow"},
		{"single letter exception", broad, broad + `,"allow":["mcp__docs__x"]`, "mcp__docs__x", "ask", "allow"},
		{"broad allow together with exact", "", `"allow":["mcp__*","mcp__docs__publish"]`, "mcp__*", "unspecified", "allow"},
		{"broad deny together with exact", "", `"deny":["mcp__*","mcp__docs__publish"]`, "mcp__*", "unspecified", "deny"},
		{"global ask", `"ask":["mcp__*"]`, `"ask":["mcp__*"],"allow":["mcp__docs__*"]`, "mcp__docs__*", "ask", "allow"},
		{"same specificity", `"ask":["mcp__docs__publish"]`, `"ask":["mcp__docs__publish"],` + exact, tool, "ask", "allow"},
		{"deny always wins", deny, deny + "," + broad + "," + exact, "", "", ""},
		{"narrower ask", `"allow":["mcp__*"]`, `"allow":["mcp__*"],` + broad, "mcp__docs__*", "allow", "ask"},
		{"not a permission", `"allow":["exec(private)"]`, `"allow":["Read(private)"]`, "", "", ""},
		{"redundant allow", `"allow":["mcp__*"]`, `"allow":["mcp__*","mcp__docs__publish"]`, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := compareSettings(t, file, cfg(tc.before), cfg(tc.after))
			require.Equal(t, []string{file}, d.BaselineFiles)
			if tc.selector == "" {
				require.Empty(t, d.Changes)
				return
			}
			require.Equal(t, []ApprovalChange{{Client: "devin", File: file, Selector: tc.selector, Before: tc.from, After: tc.to}}, d.Changes)
		})
	}
	d := compareSettings(t, claudeSettings, cfg(broad), cfg(broad+","+exact))
	require.Empty(t, d.Changes, "Devin precedence must not leak into Claude")
	d = compareSettings(t, ".devin/config.local.json", cfg(""), "// local\n"+cfg(exact))
	require.Len(t, d.Changes, 1)
	require.Equal(t, ".devin/config.local.json", d.Changes[0].File)
	d = compareSettings(t, ".devin/mcp_config.json", cfg(""), cfg(exact))
	require.Empty(t, d.Changes, "server declarations are not permission files")
}

func TestInventoryPlatformUserPermissions(t *testing.T) {
	devin := ".config/devin/config.json"
	if runtime.GOOS == "windows" {
		devin = "AppData/Roaming/devin/config.json"
	}
	const antigravity = ".gemini/antigravity-cli/settings.json"
	for _, tc := range []struct{ name, client, file, before, after, selector, from, to string }{
		{"devin user", "devin", devin, `"ask":["mcp__docs__publish"]`, `"allow":["mcp__docs__publish"]`, "mcp__docs__publish", "ask", "allow"},
		{"antigravity user", "antigravity", antigravity, `"ask":["mcp(docs/publish)"]`, `"allow":["mcp(docs/publish)","command(private)"]`, "docs/publish", "ask", "allow"},
		{"antigravity global", "antigravity", antigravity, `"allow":["mcp(*)"]`, `"allow":["mcp(*)"],"ask":["mcp(docs/*)"]`, "docs/*", "allow", "ask"},
		{"antigravity blocked", "antigravity", antigravity, `"deny":["mcp(*)"]`, `"deny":["mcp(*)"],"allow":["mcp(docs/publish)"]`, "", "", ""},
		{"antigravity ask first", "antigravity", antigravity, `"ask":["mcp(docs/*)"]`, `"ask":["mcp(docs/*)"],"allow":["mcp(docs/publish)"]`, "", "", ""},
		{"antigravity command only", "antigravity", antigravity, `"ask":["command(mcp(private))"]`, `"deny":["command(private)"]`, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := t.TempDir(), t.TempDir()
			inventoryFile(t, a, tc.file, `{"permissions":{`+tc.before+`}}`)
			inventoryFile(t, b, tc.file, `{"permissions":{`+tc.after+`}}`)
			r, err := InventoryUserApprovals(t.Context(), b, a)
			require.NoError(t, err)
			require.False(t, r.Partial)
			require.NotNil(t, r.ApprovalDiff)
			require.Equal(t, []string{tc.file}, r.ApprovalDiff.BaselineFiles)
			if tc.selector == "" {
				require.Empty(t, r.ApprovalDiff.Changes)
			} else {
				require.Equal(t, []ApprovalChange{{Client: tc.client, File: tc.file, Selector: tc.selector, Before: tc.from, After: tc.to}}, r.ApprovalDiff.Changes)
			}
			data, err := json.Marshal(r)
			require.NoError(t, err)
			require.NotContains(t, string(data), "private")
			project, err := InventoryApprovals(t.Context(), b, a)
			require.NoError(t, err)
			require.Empty(t, project.Sources)
		})
	}
}

func TestInventoryPlatformCopilotLocations(t *testing.T) {
	const file = ".copilot/permissions-config.json"
	const all = `{"kind":"mcp","serverName":"docs","toolName":null}`
	const one = `{"kind":"mcp","serverName":"docs","toolName":"publish"}`
	const read = `{"kind":"mcp","serverName":"docs","toolName":"read"}`
	const other = `{"kind":"custom-tool","toolName":"private"}`
	const sampling = `{"kind":"mcp-sampling","serverName":"private"}`
	entry := func(key, tools string) string { return `"` + key + `":{"tool_approvals":[` + tools + `]}` }
	config := func(locations string) string { return `{"locations":{` + locations + `}}` }
	compare := func(t *testing.T, a, b string) *InventoryReport {
		t.Helper()
		before, after := t.TempDir(), t.TempDir()
		inventoryFile(t, before, file, config(a))
		inventoryFile(t, after, file, config(b))
		r, err := InventoryUserApprovals(t.Context(), after, before)
		require.NoError(t, err)
		data, err := json.Marshal(r)
		require.NoError(t, err)
		require.NotContains(t, string(data), "private")
		require.NotContains(t, string(data), "tool_approvals")
		return r
	}
	for _, tc := range []struct{ name, old, now, selector, from, to string }{
		{"grant", "", one, "docs/publish", "unspecified", "allow"},
		{"revoke", one, "", "docs/publish", "allow", "unspecified"},
		{"whole server", one, all, "docs/*", "unspecified", "allow"},
		{"narrowed", all, read, "docs/*", "allow", "unspecified"},
		{"no duplicate", all, all + "," + one, "", "", ""},
		{"sets", read + "," + one, one + "," + read + "," + read, "", "", ""},
		{"different kinds", other, sampling, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := entry("/private/repo", tc.old)
			b := entry("/private/another", other) + "," + entry("/private/repo", tc.now)
			r := compare(t, a, b)
			require.False(t, r.Partial)
			require.NotNil(t, r.ApprovalDiff)
			require.Equal(t, []string{file}, r.ApprovalDiff.BaselineFiles)
			require.Empty(t, r.ApprovalDiff.Policies)
			if tc.selector == "" {
				require.Empty(t, r.ApprovalDiff.Changes)
				return
			}
			require.Len(t, r.ApprovalDiff.Changes, 1)
			c := r.ApprovalDiff.Changes[0]
			require.Equal(t, tc.selector, c.Selector)
			require.Equal(t, tc.from, c.Before)
			require.Equal(t, tc.to, c.After)
			require.Equal(t, file, c.File)
			require.Equal(t, "copilot-cli", c.Client)
		})
	}
	t.Run("different locations do not compare by ordinal", func(t *testing.T) {
		r := compare(t, entry("/private/a", one), entry("/private/b", all))
		require.False(t, r.Partial)
		require.Empty(t, r.ApprovalDiff.Changes)
		require.Len(t, r.ApprovalDiff.Policies, 1)
		require.Equal(t, "saved_mcp_locations", r.ApprovalDiff.Policies[0].Setting)
	})
	t.Run("matched location not global union", func(t *testing.T) {
		a := entry("/private/a", one) + "," + entry("/private/b", "")
		b := entry("/private/b", one) + "," + entry("/private/a", "")
		r := compare(t, a, b)
		require.Len(t, r.ApprovalDiff.Changes, 2)
		require.NotEqual(t, r.ApprovalDiff.Changes[0].Before, r.ApprovalDiff.Changes[1].Before)
	})
	t.Run("Windows path is a private key, never opened", func(t *testing.T) {
		a := entry(`C:\\private\\repo`, "")
		b := entry(`C:\\private\\repo`, one)
		r := compare(t, a, b)
		require.Len(t, r.ApprovalDiff.Changes, 1)
	})
	for _, bad := range []string{
		entry("private", one),
		entry("/private", `{"kind":"mcp","serverName":"docs"}`),
		entry("/private", `{"kind":"mcp","serverName":"docs","toolName":true}`),
		entry("/private", `{"kind":"mcp","serverName":"docs","toolName":"*"}`),
		entry("/private", `{"kind":"mcp","serverName":"docs","toolName":"private/secret"}`),
		entry("/private", `{"kind":"mcp","serverName":"private@host","toolName":null}`),
		entry("/private", one) + "," + entry("/private", all),
	} {
		r := compare(t, entry("/private", one), bad)
		require.True(t, r.Partial)
		require.Nil(t, r.ApprovalDiff)
	}
}
