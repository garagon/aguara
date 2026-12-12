package discover

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryClineNestedTransport(t *testing.T) {
	for _, tc := range []struct{ kind, endpoint string }{
		{"stdio", `"type":"stdio","command":"private-marker","args":["serve"],"env":{"TOKEN":"private-marker"},"cwd":"/private-marker"`},
		{"sse", `"type":"sse","url":"https://private-marker.invalid","headers":{"Authorization":"private-marker"}`},
		{"streamable-http", `"type":"streamableHttp","url":"https://private-marker.invalid/mcp"`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			before, after := t.TempDir(), t.TempDir()
			const start = `{"mcpServers":{"docs":{`
			flat := start + tc.endpoint + `,"disabled":false,"autoApprove":["read"]}}}`
			nested := start + `"transport":{` + tc.endpoint + `,"autoApprove":["private-marker"],"disabled":true},"disabled":false,"autoApprove":["read"]}}}`
			var expected []ApprovalChange
			for _, spec := range inventoryPaths(false) {
				if spec.client != "cline" {
					continue
				}
				inventoryFile(t, before, spec.file, flat)
				inventoryFile(t, after, spec.file, nested)
				expected = append(expected, ApprovalChange{Client: "cline", File: spec.file, Server: "docs",
					Tool: "publish", Before: "unspecified", After: "autoApprove"})
			}
			r, err := InventoryUserApprovals(t.Context(), after, before)
			require.NoError(t, err)
			require.False(t, r.Partial)
			require.Empty(t, r.ApprovalDiff.Changes)
			require.Empty(t, r.ApprovalDiff.Servers)
			require.Len(t, r.Sources, 2)
			for _, src := range r.Sources {
				require.Equal(t, []Declaration{{Name: "docs", Transport: tc.kind, State: "enabled", AutoApprove: []string{"read"}}}, src.Servers)
				inventoryFile(t, after, src.File, start+`"transport":{`+tc.endpoint+`},"disabled":false,"autoApprove":["read","publish"]}}}`)
			}
			data, err := json.Marshal(r)
			require.NoError(t, err)
			require.NotContains(t, string(data), "private-marker")
			r, err = InventoryUserApprovals(t.Context(), after, before)
			require.NoError(t, err)
			require.False(t, r.Partial)
			require.Equal(t, expected, r.ApprovalDiff.Changes)
		})
	}
}

func TestInventoryClineNestedInvalid(t *testing.T) {
	const file = ".cline/data/settings/cline_mcp_settings.json"
	for _, transport := range []string{
		`null`, `"stdio"`, `{"command":"node"}`, `{"type":"stdio","command":""}`,
		`{"type":"sse","url":"relative"}`, `{"type":"http","url":"https://example.invalid"}`,
		`{"type":"streamableHttp","command":"node"}`, `{"type":"stdio","command":"node","url":"https://example.invalid"}`,
		`{"type":"stdio","command":"node"},"url":"https://example.invalid"`,
		`{"type":"stdio","command":"node"},"type":"sse"`,
		`{"type":"stdio","command":"node","args":"serve"}`, `{"type":"stdio","command":"node","args":[1]}`,
		`{"type":"stdio","command":"node","env":{"TOKEN":false}}`, `{"type":"stdio","command":"node","cwd":null}`,
		`{"type":"sse","url":"https://example.invalid","headers":[]}`,
		`{"type":"streamableHttp","url":"https://example.invalid","headers":{"Authorization":null}}`,
		`{"type":"stdio","command":"node"},"remoteConfigured":"false"`,
	} {
		t.Run(transport, func(t *testing.T) {
			a, b := t.TempDir(), t.TempDir()
			inventoryFile(t, a, file, `{"mcpServers":{"docs":{"command":"node","autoApprove":["read"]}}}`)
			inventoryFile(t, b, file, `{"mcpServers":{"docs":{"transport":`+transport+`,"autoApprove":["publish"]}}}`)
			r, err := InventoryUserApprovals(t.Context(), b, a)
			require.NoError(t, err)
			require.True(t, r.Partial, transport)
			require.Nil(t, r.ApprovalDiff)
			require.Nil(t, r.PartialApprovalDiff)
			require.Equal(t, []string{"invalid_endpoint"}, r.Sources[0].Issues)
		})
	}
	_, ok := transportOf("kiro", object{"transport": object{"type": "stdio", "command": "node"}})
	require.False(t, ok)
}

func TestInventoryCopilotLegacy(t *testing.T) {
	const legacy = ".copilot/permissions-config"
	const empty = `{"locations":{"/private-marker":{"tool_approvals":[]}}}`
	const grant = `{"locations":{"/private-marker":{"tool_approvals":[{"kind":"mcp","serverName":"docs","toolName":"publish"}]}}}`
	before, after := inventoryHome(t), t.TempDir()
	inventoryFile(t, before, legacy, grant)
	inventoryFile(t, after, copilotPermissions, grant)
	inventoryFile(t, after, legacy, empty)
	r, err := Inventory(t.Context(), "")
	require.NoError(t, err)
	require.Len(t, r.Sources, 2)
	require.Equal(t, legacy, r.Sources[0].File)
	require.Equal(t, []string{"docs/publish"}, r.Sources[1].MCPPermissions["allow"])
	project, err := Inventory(t.Context(), before)
	require.NoError(t, err)
	require.Empty(t, project.Sources)

	// Renaming the file without editing the grant is not a policy change.
	r, err = InventoryUserApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Equal(t, []string{legacy}, r.ApprovalDiff.BaselineFiles)
	require.Empty(t, r.ApprovalDiff.Changes)
	require.Empty(t, r.ApprovalDiff.Policies)
	require.Len(t, r.Sources, 2)
	inventoryFile(t, before, legacy, empty)
	for _, tc := range []struct{ a, b, file, from, to string }{
		{before, after, copilotPermissions, "unspecified", "allow"},
		{after, before, legacy, "allow", "unspecified"},
	} {
		r, err := InventoryUserApprovals(t.Context(), tc.b, tc.a)
		require.NoError(t, err)
		require.False(t, r.Partial)
		require.Equal(t, []ApprovalChange{{Client: "copilot-cli", File: tc.file, Location: "location-1",
			Selector: "docs/publish", Before: tc.from, After: tc.to}}, r.ApprovalDiff.Changes)
		require.Empty(t, r.ApprovalDiff.Policies)
		data, err := json.Marshal(r)
		require.NoError(t, err)
		require.NotContains(t, string(data), "private-marker")
	}
}

func TestInventoryCopilotLegacyPartial(t *testing.T) {
	const legacy = ".copilot/permissions-config"
	const empty = `{"locations":{}}`
	a, b := t.TempDir(), t.TempDir()
	inventoryFile(t, a, legacy, empty)
	inventoryFile(t, b, legacy, empty)
	inventoryFile(t, b, copilotPermissions, `{"locations":{}`)
	inventoryFile(t, b, claudeSettings, `{}`)
	r, err := InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	d := partialSettings(t, r, []string{claudeSettings}, []string{legacy, copilotPermissions})
	require.Empty(t, d.Changes)
	require.Empty(t, d.Policies)
	inventoryFile(t, b, copilotPermissions, empty)
	inventoryFile(t, b, claudeSettings, `{`)
	r, err = InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	d = partialSettings(t, r, []string{legacy, copilotPermissions}, []string{claudeSettings})
	require.Equal(t, []string{legacy}, d.BaselineFiles)

	inventoryFile(t, a, legacy, `{"locations":{},}`)
	r, err = InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.NotEmpty(t, r.BaselineIssues[legacy])
	require.Nil(t, r.PartialApprovalDiff)
	require.Nil(t, r.ApprovalDiff)
}

func TestInventoryCopilotLegacyDoesNotMaskLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink privileges vary on Windows")
	}
	dir := inventoryHome(t)
	inventoryFile(t, dir, ".copilot/permissions-config", `{"locations":{}}`)
	require.NoError(t, os.Symlink("missing", filepath.Join(dir, copilotPermissions)))
	r, err := Inventory(t.Context(), "")
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Len(t, r.Sources, 1)
	require.Equal(t, copilotPermissions, r.Sources[0].File)
	require.Equal(t, []string{"unreadable"}, r.Sources[0].Issues)
}
