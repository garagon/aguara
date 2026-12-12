package discover

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	duoFile  = ".gitlab/duo/mcp.json"
	qwenFile = ".qwen/settings.json"
	kimiFile = ".kimi-code/mcp.json"
)

func gooseFile() string {
	if runtime.GOOS == "windows" {
		return "AppData/Roaming/Block/goose/config/config.yaml"
	}
	return ".config/goose/config.yaml"
}

func inventoryJSON(t *testing.T, report any) string {
	t.Helper()
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "private-marker")
	return string(raw)
}

func TestInventoryExtendedClients(t *testing.T) {
	for _, tc := range []struct{ client, path, body, want string }{
		{"gitlab-duo", duoFile, `{"mcpServers":{"docs":{"type":"stdio","command":"private-marker","approvedTools":["search","read","read"]}}}`,
			`{"name":"docs","transport":"stdio","state":"unspecified","allow":null,"deny":null,"auto_approve":["read","search"]}`},
		{"gitlab-duo", duoFile, `{"mcpServers":{"docs":{"type":"http","url":"https://private-marker.test","approvedTools":true}}}`,
			`{"name":"docs","transport":"http","state":"unspecified","allow":null,"deny":null,"auto_approve":null,"default_approval_mode":"approve_all"}`},
		{"gitlab-duo", duoFile, `{"mcpServers":{"docs":{"type":"streamable-http","url":"https://private-marker.test","approvedTools":false}}}`,
			`{"name":"docs","transport":"http","state":"unspecified","allow":null,"deny":null,"auto_approve":null}`},
		{"qwen-code", qwenFile, `{"mcpServers":{"docs":{"httpUrl":"https://private-marker.test","includeTools":["read"],"excludeTools":[],"trust":true}}}`,
			`{"name":"docs","transport":"http","state":"unspecified","allow":["read"],"deny":[],"auto_approve":null,"default_approval_mode":"trust_if_workspace_trusted"}`},
		{"qwen-code", qwenFile, `{"mcpServers":{"docs":{"url":"https://example.invalid","headers":{"X":"private-marker"}}}}`,
			`{"name":"docs","transport":"sse","state":"unspecified","allow":null,"deny":null,"auto_approve":null}`},
		{"kimi-code", kimiFile, `{"mcpServers":{"docs":{"url":"https://private-marker.test","enabled":false,"enabledTools":[],"disabledTools":["push"],"deferred":false}}}`,
			`{"name":"docs","transport":"http","state":"disabled","allow":[],"deny":["push"],"auto_approve":null,"deferred":false}`},
		{"kimi-code", kimiFile, `{"mcpServers":{"docs":{"transport":"sse","url":"https://private-marker.test"}}}`,
			`{"name":"docs","transport":"sse","state":"unspecified","allow":null,"deny":null,"auto_approve":null}`},
		{"goose", gooseFile(), `extensions:
  developer: {type: builtin, enabled: true}
  ui: {type: frontend, enabled: true}
  docs: {type: stdio, enabled: true, cmd: private-marker, args: [], envs: {X: private-marker}, available_tools: [read]}
`, `{"name":"docs","transport":"stdio","state":"enabled","allow":["read"],"deny":null,"auto_approve":null}`},
		{"goose", gooseFile(), `extensions:
  docs: {type: streamable_http, uri: 'https://private-marker.test', enabled: false}
`, `{"name":"docs","transport":"streamable-http","state":"disabled","allow":null,"deny":null,"auto_approve":null}`},
	} {
		t.Run(tc.client, func(t *testing.T) {
			dir := inventoryHome(t)
			file := tc.path
			if tc.client == "gitlab-duo" && runtime.GOOS == "windows" {
				file = "AppData/Roaming/GitLab/duo/mcp.json"
			}
			inventoryFile(t, dir, file, tc.body)
			for _, user := range []bool{true, false} {
				root := dir
				if user {
					root = ""
				} else if file != tc.path {
					inventoryFile(t, dir, tc.path, tc.body)
				}
				r, err := Inventory(t.Context(), root)
				require.NoError(t, err)
				require.False(t, r.Partial, "%+v", r)
				if !user && tc.client == "goose" {
					require.Empty(t, r.Sources)
					continue
				}
				require.Len(t, r.Sources, 1)
				s := r.Sources[0]
				require.Equal(t, tc.client, s.Client)
				require.Len(t, s.Servers, 1)
				require.JSONEq(t, tc.want, inventoryJSON(t, s.Servers[0]))
			}
		})
	}
}

func TestInventoryExtendedDuoApprovals(t *testing.T) {
	doc := func(value string) string {
		return `{"mcpServers":{"docs":{"type":"sse","url":"https://example.test"` + value + `}}}`
	}
	list := doc(`,"approvedTools":["read"]`)
	all := doc(`,"approvedTools":true`)
	for _, tc := range []struct{ from, to, before, after, tool string }{
		{doc(""), list, "unspecified", "autoApprove", "read"},
		{list, all, "selected", "approve_all", ""},
		{all, list, "approve_all", "selected", ""},
		{doc(""), all, "unspecified", "approve_all", ""},
	} {
		d := compareSettings(t, duoFile, tc.from, tc.to)
		require.Equal(t, []ApprovalChange{{Client: "gitlab-duo", File: duoFile, Server: "docs", Tool: tc.tool, Before: tc.before, After: tc.after}}, d.Changes)
		require.Empty(t, d.Filters)
	}
	require.Empty(t, compareSettings(t, duoFile, list, doc(`,"approvedTools":["read","read"]`)).Changes)
	home := t.TempDir()
	inventoryFile(t, home, duoFile, doc(`,"approvedTools":["*"]`))
	r, err := Inventory(t.Context(), home)
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Empty(t, r.Sources[0].Servers[0].DefaultApprovalMode)
	require.Nil(t, r.Sources[0].Servers[0].AutoApprove)
}

func TestInventoryExtendedQwenComments(t *testing.T) {
	// Qwen strips a UTF-8 BOM and comments, then uses JSON.parse.
	const base = `{"mcpServers":{"docs":{"httpUrl":"https://example.invalid/mcp"}}}`
	doc := "\xef\xbb\xbf" + `{// private-marker
	"mcpServers":{/* "other": {"command":"invented"} */
		"docs":{"httpUrl":"https://example.invalid/mcp","trust":true}}}`
	d := compareSettings(t, qwenFile, base, doc)
	require.Empty(t, d.Servers)
	require.Empty(t, d.ServerIdentityChanges)
	require.Len(t, d.Changes, 1)
	require.Equal(t, "trust_if_workspace_trusted", d.Changes[0].After)
	inventoryJSON(t, d)
}

func TestInventoryExtendedKimiOverrides(t *testing.T) {
	inherited := `{"mcpServers":{"docs":{"enabled":true,"enabledTools":["read"],"deferred":true}}}`
	local := `{"mcpServers":{"docs":{"command":"node","enabled":true,"enabledTools":["read"],"deferred":true}}}`
	for _, pair := range [][2]string{{inherited, local}, {local, inherited}} {
		d := compareSettings(t, kimiFile, pair[0], pair[1])
		require.Len(t, d.Servers, 1)
		require.Empty(t, d.ServerIdentityChanges)
		require.Empty(t, d.Filters, "moving a connection does not remove and re-add the same filter")
		require.Empty(t, d.Policies)
	}
	d := compareSettings(t, kimiFile, inherited, strings.ReplaceAll(strings.Replace(local, "read", "write", 1), "true", "false"))
	require.Len(t, d.Filters, 1)
	require.Equal(t, []string{"read"}, d.Filters[0].Before)
	require.Equal(t, []string{"write"}, d.Filters[0].After)
	require.Len(t, d.Policies, 2)
	require.Equal(t, "false", d.Policies[0].After)
	require.Equal(t, "false", d.Policies[1].After)
}

func TestInventoryExtendedKimiDisabled(t *testing.T) {
	const before = `{"mcpServers":{"docs":{"enabled":false,"enabledTools":["read"],"deferred":true}}}`
	const after = `{"mcpServers":{"docs":{"enabled":false,"disabledTools":["write"],"deferred":false}}}`
	local := strings.Replace(after, `"enabled":`, `"command":"node","enabled":`, 1)
	for _, pair := range [][2]string{{before, after}, {before, local}, {local, before}} {
		d := compareSettings(t, kimiFile, pair[0], pair[1])
		require.Empty(t, d.Policies)
		require.Empty(t, d.Filters)
		require.Empty(t, d.Changes)
		if pair[0] == local || pair[1] == local {
			require.Len(t, d.Servers, 1, "keep the switch between an inherited and a local server")
		}
	}
	for _, current := range []string{after, local} {
		d := compareSettings(t, kimiFile, before, strings.Replace(current, `"enabled":false`, `"enabled":true`, 1))
		require.Len(t, d.Policies, 2, "activation and deferred loading")
		require.Len(t, d.Filters, 2)
		require.Empty(t, d.Changes)
	}
}

func TestInventoryExtendedFilters(t *testing.T) {
	d := compareSettings(t, qwenFile, `{"mcpServers":{"docs":{"url":"https://old.invalid"}}}`,
		`{"mcp":{"allowed":["wiki","docs*","wiki"],"excluded":["*-test"]},"mcpServers":{"docs":{"httpUrl":"https://new.invalid","trust":true,"includeTools":["read"]}}}`)
	requireIdentityFields(t, d, "transport,origin")
	require.Len(t, d.Changes, 1)
	require.Equal(t, "trust_if_workspace_trusted", d.Changes[0].After)
	require.Len(t, d.Filters, 1)
	require.Equal(t, "includeTools", d.Filters[0].Filter)
	require.Contains(t, inventoryJSON(t, d), `"setting":"mcp.allowed"`)
	require.Contains(t, inventoryJSON(t, d), `"after":["docs*","wiki"]`)
	require.Contains(t, inventoryJSON(t, d), `"setting":"mcp.excluded"`)
	d = compareSettings(t, kimiFile, `{"mcpServers":{"docs":{"enabled":false,"deferred":true,"enabledTools":[]}}}`,
		`{"mcpServers":{"docs":{"enabled":true,"disabledTools":["write"],"deferred":false}}}`)
	require.Empty(t, d.Servers)
	require.Empty(t, d.Changes)
	require.Len(t, d.Policies, 2)
	require.Len(t, d.Filters, 2)
	require.Equal(t, []string{}, d.Filters[0].Before)
	require.Nil(t, d.Filters[0].After)
	d = compareSettings(t, kimiFile, `{"mcpServers":{"docs":{"command":"old"}}}`, `{"mcpServers":{"docs":{"command":"new","deferred":true}}}`)
	requireIdentityFields(t, d, "command")
	require.Len(t, d.Policies, 1)
	dir := inventoryHome(t)
	inventoryFile(t, dir, kimiFile, `{"mcpServers":{"docs":{"enabled":false}}}`)
	r, err := Inventory(t.Context(), "")
	require.NoError(t, err)
	require.True(t, r.Partial, "only a project may override a user connection")
}

func TestInventoryExtendedGooseSnapshots(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	for dir, version := range map[string]string{before: "old", after: "new"} {
		inventoryFile(t, dir, gooseFile(), fmt.Sprintf("extensions:\n  wiki: {type: stdio, enabled: true, cmd: npx, args: [%s], available_tools: [%s]}\n", version, version))
	}
	r, err := InventoryUserApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.False(t, r.Partial)
	requireIdentityFields(t, r.ApprovalDiff, "entrypoint")
	require.Len(t, r.ApprovalDiff.Filters, 1)
	require.Empty(t, r.ApprovalDiff.Changes)
}

func TestInventoryExtendedGoosePermissionFile(t *testing.T) {
	path := strings.TrimSuffix(gooseFile(), "config.yaml") + "permission.yaml"
	a, b := t.TempDir(), t.TempDir()
	inventoryFile(t, a, path, `user:
  always_allow: [docs__read]
  ask_before: [wiki__read]
  never_allow: [docs__read]
`)
	inventoryFile(t, b, path, `user:
  always_allow: [wiki__read, docs__read]
  ask_before: [wiki__read]
  never_allow: [docs__read]
smart_approve:
  always_allow: [private-marker__tool]
  ask_before: []
  never_allow: []
`)
	r, err := InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 1)
	require.Empty(t, r.Sources[0].Servers)
	require.Equal(t, []ApprovalChange{{Client: "goose", File: path, Selector: "wiki__read", Before: "ask", After: "allow"}}, r.ApprovalDiff.Changes)
	inventoryJSON(t, r)
	inventoryFile(t, b, path, "user: {always_allow: [fake__invalid/secret]}")
	r, err = InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Nil(t, r.ApprovalDiff)
}

func TestInventoryExtendedInvalid(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{duoFile, `{"type":"http","command":"local"}`},
		{duoFile, `{"type":"stdio","command":"local","approvedTools":"true"}`},
		{duoFile, `{"type":"stdio","command":"local","approvedTools":["*"]}`},
		{qwenFile, `{"command":"x","httpUrl":"https://private-marker.test"}`},
		{qwenFile, `{"url":"https://a.test","httpUrl":"https://b.test"}`},
		{qwenFile, `{"command":"x","trust":"true"}`},
		{qwenFile, `{"command":"x","trust":true,/* private-marker */}`},
		{qwenFile, `{"command":"x","trust":true,/* duplicate */"trust":false}`},
		{duoFile, `{/* comment */"type":"stdio","command":"x"}`},
		{qwenFile, `{"command":"x","includeTools":[1]}`},
		{kimiFile, `{"enabled":true,"headers":{"secret":"private-marker"}}`},
		{kimiFile, `{"command":"x","args":[true]}`},
		{kimiFile, `{"transport":"sse","command":"local"}`},
		{kimiFile, `{"enabled":true,"enabled":false}`},
		{kimiFile, `{"enabled":true,"deferred":"false"}`},
		{gooseFile(), "extensions:\n  x: {type: stdio, enabled: true, cmd: one, cmd: two}"},
		{gooseFile(), "extensions:\n  x: {type: stdio, enabled: true, cmd: [not,a,string]}"},
		{gooseFile(), "extensions: {}\n---\nextensions: {}"},
		{gooseFile(), "extensions: {x: &x [*x]}"},
		{gooseFile(), "extensions: {x: {type: stdio, enabled: true, cmd: !secret private-marker}}"},
		{gooseFile(), "extensions: {x: !secret {type: stdio, enabled: true, cmd: x}}"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			before, after := t.TempDir(), t.TempDir()
			f := InventoryApprovals
			body := tc.body
			if tc.path == gooseFile() {
				f = InventoryUserApprovals
			} else {
				body = `{"mcpServers":{"docs":` + body + "}}"
			}
			inventoryFile(t, after, tc.path, body)
			r, err := f(t.Context(), after, before)
			require.NoError(t, err)
			require.True(t, r.Partial, strings.TrimSpace(tc.body))
			require.Nil(t, r.ApprovalDiff)
			require.Nil(t, r.PartialApprovalDiff)
			inventoryJSON(t, r)
		})
	}
}
