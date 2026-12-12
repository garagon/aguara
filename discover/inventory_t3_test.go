package discover

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const t3File = ".t3/userdata/settings.json"

func TestInventoryT3OnDisk(t *testing.T) {
	home := inventoryHome(t)
	const config = "\ufeff" + `{ // settings can contain comments
		"mcpServers":{"docs":{"command":"npx","args":["@team/docs"],},},
		"projectSettingsOverrides":{"private-project":{
			"mcpServers":{"docs":{"enabled":false},"other":{"serverUrl":"https://private.invalid/mcp"}}
		}},
	}`
	inventoryFile(t, home, t3File, config)
	r, err := Inventory(t.Context(), "")
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 2)
	require.Nil(t, r.ApprovalDiff)
	require.Equal(t, "user", r.Sources[0].Scope)
	require.Equal(t, "project-1", r.Sources[1].Scope)
	require.Equal(t, []Declaration{{Name: "other", Transport: "http", State: "unspecified"}}, r.Sources[1].Servers)
	require.Equal(t, map[string]bool{"docs": false}, r.Sources[1].ServerOverrides)
	compare, err := InventoryUserApprovals(t.Context(), home, home)
	require.NoError(t, err)
	require.False(t, compare.Partial)
	require.Equal(t, r.Sources, compare.Sources, "comparison keys must not survive on the returned sources")
	requireIdentityFields(t, compare.ApprovalDiff, "")
	require.Empty(t, compare.ApprovalDiff.Policies)
}

func TestInventoryT3Settings(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	// A snippet pasted into settings and T3's own persisted transport
	// describe the same servers. Secret rotation is not a new destination.
	inventoryFile(t, a, t3File, `{
		"mcpServers":{
			"docs":{"command":"npx","args":["-y","@team/docs"],"env":{"KEY":"private-a"}},
			"web":{"serverUrl":"https://private.invalid/mcp","headers":{"Authorization":"private-token"}},
			"off":{"url":"https://private.invalid/old","enabled":false}
		},
		"providerInstances":{"private":{"mcpServers":{"unrelated":{"command":"ignored"}}}}
	}`)
	inventoryFile(t, b, t3File, `{
		"mcpServers":{
			"docs":{"enabled":true,"transport":{"type":"stdio","command":"npx","args":["@team/docs"],
			    "env":[{"name":"KEY","value":"private-b"}]}},
			"web":{"transport":{"type":"http","url":"https://private.invalid/mcp",
			    "headers":[{"name":"Authorization","value":"","valueRedacted":true}]}},
			"off":{"url":"https://private.invalid/new","enabled":false}
		},
		"projectSettingsOverrides":{"private-path":{"disabledSkills":{"ignored":true}}}
	}`)
	r, err := InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 1)
	require.Equal(t, "t3-code", r.Sources[0].Client)
	require.Equal(t, []Declaration{
		{Name: "docs", Transport: "stdio", State: "enabled"},
		{Name: "off", Transport: "http", State: "disabled"},
		{Name: "web", Transport: "http", State: "unspecified"},
	}, r.Sources[0].Servers)
	require.Equal(t, []string{t3File}, r.ApprovalDiff.BaselineFiles)
	require.Empty(t, r.ApprovalDiff.Servers)
	require.Empty(t, r.ApprovalDiff.Policies)
	requireIdentityFields(t, r.ApprovalDiff, "")
	project, err := InventoryApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.Empty(t, project.Sources, "T3 is not a project-relative file")
}

func TestInventoryT3Projects(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	const common = `{"mcpServers":{"docs":{"command":"global"}},"projectSettingsOverrides":{`
	inventoryFile(t, a, t3File, common+`
	  "private-b":{"mcpServers":{"docs":{"command":"old"},"other":{"enabled":false}}},
	  "private-c":{"mcpServers":{"docs":{"command":"untouched"}}}
	}}`)
	inventoryFile(t, b, t3File, common+`
	  "private-a":{"mcpServers":{"docs":{"enabled":false}}},
	  "private-b":{"mcpServers":{"docs":{"command":"new"},"other":{"enabled":true},"extra":{"url":"https://private.invalid"}}},
	  "private-c":{"mcpServers":{"docs":{"command":"untouched"}}}
	}}`)
	r, err := InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 4)
	require.Equal(t, "project-1", r.Sources[1].Scope)
	require.Empty(t, r.Sources[1].Servers)
	require.Equal(t, map[string]bool{"docs": false}, r.Sources[1].ServerOverrides)
	d := r.ApprovalDiff
	require.Equal(t, []map[string]any{{
		"client": "t3-code", "file": t3File, "server": "docs", "location": "project-2", "changed": []any{"command"},
	}}, identityRows(t, *d))
	require.Empty(t, d.Changes)
	require.Len(t, d.Servers, 1)
	require.Equal(t, "extra", d.Servers[0].Server)
	require.Len(t, d.Policies, 2)
	require.Equal(t, "project-2.mcpServers[other].enabled", d.Policies[0].Setting)
	require.Equal(t, "false", d.Policies[0].Before)
	require.Equal(t, "true", d.Policies[0].After)
	require.Equal(t, "unmatched_mcp_projects", d.Policies[1].Setting)
	require.Equal(t, "0", d.Policies[1].Before)
	require.Equal(t, "1", d.Policies[1].After)
	raw, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "private")
	require.NotContains(t, fmt.Sprintf("%#v", r.Sources), "private")
	var wire struct {
		Diff struct {
			Servers []map[string]string `json:"servers"`
		} `json:"approval_diff"`
	}
	require.NoError(t, json.Unmarshal(raw, &wire))
	require.Len(t, wire.Diff.Servers, 1)
	require.Equal(t, "project-2", wire.Diff.Servers[0]["location"])

	// The same ordinal in two snapshots does not identify a project.
	inventoryFile(t, a, t3File, common+`"private-x":{"mcpServers":{"docs":{"command":"a"}}}}}`)
	inventoryFile(t, b, t3File, common+`"private-y":{"mcpServers":{"docs":{"command":"b"}}}}}`)
	r, err = InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.False(t, r.Partial)
	requireIdentityFields(t, r.ApprovalDiff, "")
	require.Len(t, r.ApprovalDiff.Policies, 1)
	require.Equal(t, "unmatched_mcp_projects", r.ApprovalDiff.Policies[0].Setting)
}

func TestInventoryT3AndDroidInvalid(t *testing.T) {
	for _, tc := range []struct{ file, body string }{
		{t3File, `{"mcpServers":{"t3-code":{"command":"tool"}}}`},
		{t3File, `{"mcpServers":{"t3-code-direct":{"command":"tool"}}}`},
		{t3File, `{"mcpServers":{"A.B":{"command":"tool"}}}`},
		{t3File, fmt.Sprintf(`{"mcpServers":{%q:{"command":"tool"}}}`, strings.Repeat("a", 49))},
		{t3File, `{"mcpServers":{"docs":{"enabled":false}}}`},
		{t3File, `{"mcpServers":{"docs":{"command":"node","args":[1]}}}`},
		{t3File, `{"mcpServers":{"docs":{"transport":{"type":"sse","url":"https://private.invalid"}}}}`},
		{t3File, `{"mcpServers":{"docs":{"transport":{"type":"http","url":"https://a.invalid","serverUrl":"https://b.invalid"}}}}`},
		{t3File, `{"mcpServers":{"docs":{"command":"server","url":"https://a.invalid"}}}`},
		{t3File, `{"mcpServers":{"docs":{"command":"server","serverUrl":"https://a.invalid"}}}`},
		{t3File, `{"mcpServers":{"docs":{"command":"server","env":{"TOKEN":false}}}}`},
		{t3File, `{"mcpServers":{"docs":{"transport":{"type":"http","url":"https://a.invalid","headers":[{"name":"Accept","value":false}]}}}}`},
		{t3File, `{"mcpServers":{"docs":{"transport":{"type":"http","url":"https://private.invalid","headers":[{"name":"Key","valueRedacted":"false"}]}}}}`},
		{t3File, `{"mcpServers":{"docs":{"transport":{"type":"stdio","command":"node","env":[{"name":"Key","sensitive":1}]}}}}`},
		{t3File, `{"mcpServers":{"docs":{"transport":{"type":"stdio","command":"node","env":[{"name":"Key","storedAs":{"variable":"OLD"}}]}}}}`},
		{t3File, `{"mcpServers":{"docs":{"transport":{"type":"stdio","command":"node","env":[{"name":"","value":"secret"}]}}}}`},
		{t3File, `{"mcpServers":{"docs":{"command":"other","transport":{"type":"stdio","command":"node"}}}}`},
		{t3File, `{"mcpServers":{"docs":{"enabled":null,"url":"https://private.invalid"}}}`},
		{t3File, `{"projectSettingsOverrides":{"private-a":{"mcpServers":{"docs":{}}}}}`},
		{t3File, `{"projectSettingsOverrides":{"private-a":false}}`},
		{t3File, `{"mcpServers":{"docs":{"command":"a"},"docs":{"command":"b"}}}`},
		{".factory/mcp.json", `{"mcpServers":{"docs":{"url":"https://private.invalid"}}}`},
		{".factory/mcp.json", `{"mcpServers":{"docs":{"type":"local","command":"node"}}}`},
		{".factory/mcp.json", `{"mcpServers":{"docs":{"type":"http","url":"https://private.invalid","headers":{"a":false}}}}`},
		{".factory/mcp.json", `{"mcpServers":{"docs":{"type":"stdio","command":"node","disabled":"false"}}}`},
		{".factory/mcp.json", `{"mcpServers":{"docs":{"command":"node","enabledTools":"publish"}}}`},
		{".factory/mcp.json", `{"mcpServers":{"docs":{"command":"node","disabledTools":["private/path"]}}}`},
	} {
		a, b := t.TempDir(), t.TempDir()
		inventoryFile(t, a, tc.file, `{"mcpServers":{"docs":{"command":"one"}}}`)
		inventoryFile(t, b, tc.file, tc.body)
		for _, pair := range [][2]string{{a, b}, {b, a}} {
			r, err := InventoryUserApprovals(t.Context(), pair[0], pair[1])
			require.NoError(t, err)
			require.True(t, r.Partial, tc.body)
			require.Nil(t, r.ApprovalDiff)
			require.Nil(t, r.PartialApprovalDiff)
		}
	}
}

func TestInventoryFactoryDroid(t *testing.T) {
	const file = ".factory/mcp.json"
	const a = `{"mcpServers":{"docs":{"type":"http","url":"https://private.invalid/mcp","disabled":false}}}`
	const b = `{"mcpServers":{"docs":{"type":"sse","url":"https://private.invalid/mcp","disabled":true}}}`
	d := compareSettings(t, file, a, b)
	require.Len(t, d.Servers, 1)
	require.Equal(t, "enabled", d.Servers[0].Before)
	require.Equal(t, "disabled", d.Servers[0].After)
	requireIdentityFields(t, d, "transport")
	require.Empty(t, d.Changes)
	requireIdentityFields(t, compareSettings(t, file, b, strings.ReplaceAll(b, "private", "other")), "")
}

func TestInventoryFactoryDroidToolFilters(t *testing.T) {
	const file = ".factory/mcp.json"
	const before = `{"mcpServers":{"docs":{"command":"server","enabledTools":["view","edit","view"],"disabledTools":["edit"]}}}`
	const same = `{"mcpServers":{"docs":{"command":"server","enabledTools":["edit","view"],"disabledTools":["edit"]}}}`
	const after = `{"mcpServers":{"docs":{"command":"server","enabledTools":[],"disabledTools":["publish"]}}}`
	require.Empty(t, compareSettings(t, file, before, same).Filters)
	d := compareSettings(t, file, before, after)
	require.Equal(t, []ToolFilterChange{
		{"factory-droid", file, "docs", "enabledTools", []string{"edit", "view"}, []string{}},
		{"factory-droid", file, "docs", "disabledTools", []string{"edit"}, []string{"publish"}},
	}, d.Filters)
	requireIdentityFields(t, d, "")
	require.Empty(t, d.Changes)
	require.Empty(t, d.Servers)
}
