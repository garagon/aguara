package discover

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const reviewSettings = "[mcp_servers.wiki]\nurl='https://before.invalid/mcp'\ntools.query.approval_mode='approve'\n"

func reviewExample() MCPApprovalInput {
	previous := captureHTTP(modernRequest, modernResult)
	current := strings.Replace(previous, `"name":"query"`, `"name":"query","description":"private-marker"`, 1)
	calls := callWindow(callRequest(1, "1", "query"), callResponse(1, "1", "rpc_error"),
		callRequest(1, "2", "query"), callResponse(1, "2", "tool_error"))
	return MCPApprovalInput{
		SettingsScope: "project", SettingsFile: ".codex/config.toml", Server: "wiki",
		PreviousSettings: []byte(reviewSettings),
		Settings:         []byte(strings.Replace(reviewSettings, "before.invalid", "after.invalid", 1)),
		PreviousCatalog:  []byte(strings.Replace(previous, "10-01", "09-30", 1)),
		Catalog:          []byte(current),
		Calls:            []byte(strings.Replace(calls, `"transport":"stdio"`, `"transport":"streamable-http","protocol_version":"2026-07-28"`, 1)),
	}
}

// A consumer supplies the association independently of the reviewed files.
func reviewBinding(in MCPApprovalInput) object {
	sum := func(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
	return object{
		"version": 1, "client": "codex", "scope": "project-a", "server": in.Server,
		"access_profile": "reader", "protocol_version": currentMCP, "transport": "streamable-http",
		"settings_scope": in.SettingsScope, "settings_file": in.SettingsFile,
		"previous_settings_sha256": sum(in.PreviousSettings), "settings_sha256": sum(in.Settings),
		"previous_catalog_sha256": sum(in.PreviousCatalog), "catalog_sha256": sum(in.Catalog),
		"calls_sha256": sum(in.Calls),
	}
}

func reviewJSON(t *testing.T, x any) []byte {
	t.Helper()
	b, err := json.Marshal(x)
	require.NoError(t, err)
	return b
}

func TestReviewMCPApprovals(t *testing.T) {
	in := reviewExample()
	binding := reviewBinding(in)
	got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, binding))
	require.NoError(t, err)
	require.Equal(t, "compared", got.Status)
	require.Empty(t, got.Reason)
	require.Equal(t, []MCPApprovalLink{{
		Tool: "query", Requests: 2, ServerChanges: []string{"origin"}, ToolChanges: []string{"description"},
	}}, got.Links)
	require.Equal(t, []string{"query"}, got.Declaration.RetainedApprovals)
	require.Equal(t, 1, got.Observed.Tools[0].RPCErrors)
	require.Equal(t, 1, got.Observed.Tools[0].ToolErrors)
	require.Zero(t, got.Observed.Tools[0].Returned)
	report := string(reviewJSON(t, got))
	for _, s := range []string{"before.invalid", "after.invalid", "private-marker", "sha256", binding["calls_sha256"].(string), `"events"`, `"executed"`, `"arguments"`} {
		require.NotContains(t, report, s)
	}
}

func TestReviewMCPApprovalsNeedsIndependentBinding(t *testing.T) {
	in := reviewExample()
	proof := reviewBinding(in)
	for _, tc := range []struct {
		name    string
		binding []byte
		reason  string
	}{
		{"missing", nil, "missing_binding"},
		{"empty", []byte("{}"), "invalid_binding"},
		{"duplicate", []byte(`{"version":1,` + string(reviewJSON(t, proof))[1:]), "invalid_binding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReviewMCPApprovals(t.Context(), in, tc.binding)
			require.NoError(t, err)
			require.Equal(t, "withheld", got.Status)
			require.Equal(t, tc.reason, got.Reason)
			require.Empty(t, got.Links)
			require.Equal(t, 2, got.Observed.Requests)
			require.Equal(t, []string{"query"}, got.Declaration.RetainedApprovals)
			require.Equal(t, []string{"origin"}, got.Declaration.Changed)
			require.Equal(t, []string{"description"}, got.Observed.Catalog.RequestedDiff.Changed["query"])
		})
	}
	for key := range proof {
		t.Run(key, func(t *testing.T) {
			b := reviewBinding(in)
			b[key] = "other"
			if strings.HasSuffix(key, "_sha256") {
				b[key] = strings.Repeat("a", 64)
			}
			if key == "version" {
				b[key] = 2
			}
			got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, b))
			require.NoError(t, err)
			require.Equal(t, "withheld", got.Status)
			require.NotEmpty(t, got.Reason)
			require.Empty(t, got.Links)
		})
	}
}

func reviewReplace(original []byte, from, to string) []byte {
	return []byte(strings.ReplaceAll(string(original), from, to))
}

func TestReviewMCPApprovalsIntersection(t *testing.T) {
	// Independently vary every required observation. A requested name alone
	// cannot stand in for its presence in both listings and both approvals.
	for mask := 0; mask < 128; mask++ {
		in := reviewExample()
		if mask&1 == 0 {
			in.PreviousSettings = reviewReplace(in.PreviousSettings, "'approve'", "'prompt'")
		}
		if mask&2 == 0 {
			in.Settings = reviewReplace(in.Settings, "'approve'", "'prompt'")
		}
		if mask&4 == 0 {
			in.PreviousCatalog = reviewReplace(in.PreviousCatalog, "query", "other")
		}
		if mask&8 == 0 {
			in.Catalog = reviewReplace(in.Catalog, "query", "other")
		}
		if mask&16 == 0 {
			in.Calls = reviewReplace(in.Calls, "query", "Query")
		}
		if mask&32 == 0 {
			in.Settings = reviewReplace(in.Settings, "after.invalid", "BEFORE.invalid:443")
		}
		if mask&64 == 0 {
			in.Catalog = reviewReplace(in.Catalog, `"description":"private-marker",`, "")
		}
		got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
		require.NoError(t, err, "case %07b", mask)
		require.Equal(t, "compared", got.Status, "case %07b: %s", mask, got.Reason)
		require.NotNil(t, got.Links)
		if mask&31 != 31 || mask&96 == 0 {
			require.Empty(t, got.Links, "case %07b", mask)
			continue
		}
		require.Len(t, got.Links, 1)
		require.Equal(t, mask&32 != 0, len(got.Links[0].ServerChanges) != 0)
		require.Equal(t, mask&64 != 0, len(got.Links[0].ToolChanges) != 0)
	}
}

func TestReviewMCPApprovalsExcludedGrants(t *testing.T) {
	for _, option := range []string{"disabled_tools=['query']", "disabled_tools=['*']", "enabled_tools=['list']", "enabled=false", "default_tools_approval_mode='approve'"} {
		t.Run(option, func(t *testing.T) {
			in := reviewExample()
			if strings.HasPrefix(option, "default") {
				in.Settings = reviewReplace(in.Settings, "tools.query.approval_mode='approve'", option)
			} else {
				in.Settings = append(in.Settings, option...)
			}
			got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
			require.NoError(t, err)
			require.Empty(t, got.Links)
			require.Empty(t, got.Declaration.RetainedApprovals)
		})
	}
}

func TestReviewMCPApprovalsContexts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*MCPApprovalInput)
	}{
		{"prior profile", func(i *MCPApprovalInput) { i.PreviousCatalog = reviewReplace(i.PreviousCatalog, "reader", "editor") }},
		{"different server", func(i *MCPApprovalInput) { i.Calls = reviewReplace(i.Calls, "wiki", "docs") }},
		{"different settings server", func(i *MCPApprovalInput) { i.Server = "docs" }},
		{"different client", func(i *MCPApprovalInput) { i.Catalog = reviewReplace(i.Catalog, "codex", "kiro") }},
		{"different project", func(i *MCPApprovalInput) { i.Calls = reviewReplace(i.Calls, "project-a", "project-b") }},
		{"transport mismatch", func(i *MCPApprovalInput) {
			i.Settings = reviewReplace(i.Settings, "url='https://after.invalid/mcp'", "command='wiki'")
		}},
		{"missing version", func(i *MCPApprovalInput) { i.Calls = reviewReplace(i.Calls, `,"protocol_version":"2026-07-28"`, "") }},
		{"partial window", func(i *MCPApprovalInput) { i.Calls = reviewReplace(i.Calls, `"complete":true`, `"complete":false`) }},
		{"list changed", func(i *MCPApprovalInput) {
			i.Calls = reviewReplace(i.Calls, `"events":[`, `"events":[{"type":"notifications/tools/list_changed","at":"`+callTime+`"},`)
		}},
		{"late listing", func(i *MCPApprovalInput) { i.Catalog = reviewReplace(i.Catalog, "13:00:00", "13:00:02") }},
		{"not earlier", func(i *MCPApprovalInput) { i.PreviousCatalog = i.Catalog }},
		{"invalid settings", func(i *MCPApprovalInput) { i.Settings = []byte("[private-marker") }},
		{"unresolved target", func(i *MCPApprovalInput) {
			i.Settings = reviewReplace(i.Settings, "https://after.invalid/mcp", "$ENDPOINT")
		}},
		{"no named approval parser", func(i *MCPApprovalInput) { i.SettingsFile = ".mcp.json" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := reviewExample()
			tc.change(&in)
			got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
			require.NoError(t, err)
			require.Equal(t, "withheld", got.Status)
			require.NotEmpty(t, got.Reason)
			require.Empty(t, got.Links)
			require.NotNil(t, got.Observed)
			require.NotContains(t, string(reviewJSON(t, got)), "private-marker")
		})
	}
}

func TestReviewMCPApprovalsNamedClients(t *testing.T) {
	for _, tc := range []struct{ client, scope, file, server, transport, changed string }{
		{"kiro", "project", ".kiro/settings/mcp.json", `{"command":"python3","args":["-m","earlier.docs"],"autoApprove":["query"]}`, "stdio", "entrypoint"},
		{"cline", "user", ".cline/data/settings/cline_mcp_settings.json", `{"command":"python3","args":["-m","earlier.docs"],"autoApprove":["query"]}`, "stdio", "entrypoint"},
		{"gitlab-duo", "project", ".gitlab/duo/mcp.json", `{"type":"http","url":"https://earlier.invalid","approvedTools":["query"]}`, "streamable-http", "origin"},
	} {
		t.Run(tc.client, func(t *testing.T) {
			in := reviewExample()
			in.SettingsScope, in.SettingsFile = tc.scope, tc.file
			in.PreviousSettings = []byte(`{"mcpServers":{"wiki":` + tc.server + `}}`)
			in.Settings = reviewReplace(in.PreviousSettings, "earlier", "current")
			for _, data := range []*[]byte{&in.PreviousCatalog, &in.Catalog, &in.Calls} {
				*data = reviewReplace(reviewReplace(*data, "codex", tc.client), "streamable-http", tc.transport)
			}
			b := reviewBinding(in)
			b["client"], b["transport"] = tc.client, tc.transport
			got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, b))
			require.NoError(t, err)
			require.Equal(t, "compared", got.Status, "%+v", got)
			require.Len(t, got.Links, 1)
			require.Equal(t, []string{tc.changed}, got.Links[0].ServerChanges)
		})
	}
}

func TestReviewMCPApprovalsVersions(t *testing.T) {
	t.Run("old exports omit the protocol", func(t *testing.T) {
		in := reviewExample()
		list := captureHTTP(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"query","inputSchema":{"type":"object"}}]}}`)
		in.Catalog = []byte(list)
		in.PreviousCatalog = reviewReplace(in.Catalog, "10-01", "09-30")
		in.Calls = reviewReplace(in.Calls, `,"protocol_version":"2026-07-28"`, "")
		got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
		require.NoError(t, err)
		require.Equal(t, "protocol_required", got.Reason)
		require.Empty(t, got.Links)
		require.Equal(t, 2, got.Observed.Requests)
	})
	t.Run("different client capabilities", func(t *testing.T) {
		in := reviewExample()
		in.Catalog = reviewReplace(in.Catalog, `clientCapabilities":{}`, `clientCapabilities":{"roots":{}}`)
		got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
		require.NoError(t, err)
		require.Equal(t, "different_client_capabilities", got.Reason)
		require.Empty(t, got.Links)
	})
	t.Run("bytes changed since association", func(t *testing.T) {
		in := reviewExample()
		b := reviewJSON(t, reviewBinding(in))
		in.Calls = append(in.Calls, '\n')
		got, err := ReviewMCPApprovals(t.Context(), in, b)
		require.NoError(t, err)
		require.Equal(t, "revision_mismatch", got.Reason)
		require.Empty(t, got.Links)
		require.NotContains(t, string(reviewJSON(t, in)), "private-marker")
	})
}

func TestReviewMCPApprovalsBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*MCPApprovalInput)
	}{
		{"missing", func(i *MCPApprovalInput) { i.PreviousSettings = nil }},
		{"oversize settings", func(i *MCPApprovalInput) { i.Settings = make([]byte, (1<<20)+1) }},
		{"oversize capture", func(i *MCPApprovalInput) { i.PreviousCatalog = make([]byte, (2<<20)+1) }},
		{"aggregate", func(i *MCPApprovalInput) { i.PreviousCatalog, i.Catalog = make([]byte, 2<<20), make([]byte, 2<<20) }},
		{"unsafe label", func(i *MCPApprovalInput) { i.Server = "/private-marker" }},
		{"malformed capture", func(i *MCPApprovalInput) { i.Catalog = []byte("{private-marker") }},
		{"malformed calls", func(i *MCPApprovalInput) { i.Calls = []byte(`{"private-marker":true}`) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := reviewExample()
			tc.change(&in)
			got, err := ReviewMCPApprovals(t.Context(), in, nil)
			require.Error(t, err)
			require.Nil(t, got)
			require.NotContains(t, err.Error(), "private-marker")
		})
	}
}

func TestReviewMCPApprovalsForeignSettings(t *testing.T) {
	// The browser's OS does not identify the exporter. Recognize only the
	// exact relative identifiers used by the native inventory on each OS.
	for _, tc := range []struct{ client, file, grant string }{
		{"cline", "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", "autoApprove"},
		{"cline", "AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", "autoApprove"},
		{"cline", ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", "autoApprove"},
		{"gitlab-duo", "AppData/Roaming/GitLab/duo/mcp.json", "approvedTools"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			in := reviewExample()
			in.SettingsScope, in.SettingsFile = "user", tc.file
			in.PreviousSettings = []byte(`{"mcpServers":{"wiki":{"url":"https://before.invalid","type":"http","` + tc.grant + `":["query"]}}}`)
			in.Settings = reviewReplace(in.PreviousSettings, "before", "after")
			for _, data := range []*[]byte{&in.PreviousCatalog, &in.Catalog, &in.Calls} {
				*data = reviewReplace(*data, "codex", tc.client)
			}
			b := reviewBinding(in)
			b["client"] = tc.client
			got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, b))
			require.NoError(t, err)
			require.Equal(t, "compared", got.Status, got.Reason)
			require.Len(t, got.Links, 1)
			for _, file := range []string{"../" + tc.file, "/" + tc.file, "not/" + tc.file} {
				in.SettingsFile = file
				b["settings_file"] = file
				got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, b))
				require.NoError(t, err)
				require.Equal(t, "unsupported_settings", got.Reason)
				require.Empty(t, got.Links)
			}
		})
	}
}

func TestReviewMCPApprovalsMultiPage(t *testing.T) {
	first := reviewReplace([]byte(modernResult), `"tools":[`, `"nextCursor":"next","tools":[`)
	for _, test := range []struct{ capabilities, reason string }{
		{`{}`, ""}, {`{"roots":{}}`, "different_client_capabilities"},
	} {
		in := reviewExample()
		next := strings.Replace(modernRequest, `"params":{`, `"params":{"cursor":"next",`, 1)
		next = strings.Replace(next, `Capabilities":{}`, `Capabilities":`+test.capabilities, 1)
		in.Catalog = []byte(captureHTTP(modernRequest, string(first), next, strings.Replace(modernResult, "query", "list", 1)))
		got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
		require.NoError(t, err)
		require.Equal(t, test.reason, got.Reason)
		require.Equal(t, test.reason == "", len(got.Links) == 1)
		if test.reason != "" {
			require.Nil(t, got.Observed.Catalog)
			require.True(t, got.Observed.CatalogWithheld)
			require.Equal(t, 2, got.Observed.Requests)
		}
	}
}

func TestReviewMCPApprovalsLocalTarget(t *testing.T) {
	for _, tc := range []struct{ label, command, args string }{
		{"shared gateway", "docker", "['mcp','gateway','run']"},
		{"dynamic command", "$SERVER", "[]"},
		{"dynamic script", "python3", "['$SCRIPT']"},
		{"invalid args", "docs", "42"},
		{"unknown module", "python3", "['-m','$MODULE']"},
		{"unresolved package", "npx", "['-y','$PACKAGE']"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			in := reviewExample()
			in.PreviousSettings = []byte("[mcp_servers.wiki]\ncommand='wiki'\ntools.query.approval_mode='approve'")
			in.Settings = []byte(fmt.Sprintf("[mcp_servers.wiki]\ncommand='%s'\nargs=%s\ntools.query.approval_mode='approve'", tc.command, tc.args))
			for _, data := range []*[]byte{&in.PreviousCatalog, &in.Catalog, &in.Calls} {
				*data = reviewReplace(*data, "streamable-http", "stdio")
			}
			b := reviewBinding(in)
			b["transport"] = "stdio"
			got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, b))
			require.NoError(t, err)
			require.Equal(t, "withheld", got.Status)
			require.Empty(t, got.Links)
		})
	}
}

func TestReviewMCPApprovalsTransportEvidence(t *testing.T) {
	in := reviewExample()
	in.SettingsScope, in.SettingsFile = "user", ".cline/data/settings/cline_mcp_settings.json"
	in.PreviousSettings = []byte(`{"mcpServers":{"wiki":{"type":"sse","url":"https://before.invalid/mcp","autoApprove":["query"]}}}`)
	in.Settings = reviewReplace(in.PreviousSettings, "before.invalid", "after.invalid")
	for _, data := range []*[]byte{&in.PreviousCatalog, &in.Catalog, &in.Calls} {
		*data = reviewReplace(*data, "codex", "cline")
	}
	b := reviewBinding(in)
	b["client"] = "cline"
	got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, b))
	require.NoError(t, err)
	require.Equal(t, "transport_mismatch", got.Reason)
	require.Equal(t, []string{"query"}, got.Declaration.RetainedApprovals)
	require.Equal(t, 2, got.Observed.Requests)
	require.Empty(t, got.Links)
}

func TestReviewMCPApprovalsToolChangeOnly(t *testing.T) {
	in := reviewExample()
	in.Settings = in.PreviousSettings
	got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
	require.NoError(t, err)
	require.Equal(t, []string{}, got.Declaration.Changed)
	require.JSONEq(t, `[{"tool":"query","requests":2,"tool_changes":["description"]}]`, string(reviewJSON(t, got.Links)))
	in.Catalog = reviewReplace(in.Catalog, `"description":"private-marker"`, `"annotations":{"readOnlyHint":false}`)
	got, err = ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
	require.NoError(t, err)
	require.Equal(t, "compared", got.Status)
	require.Empty(t, got.Links)
	require.Equal(t, []string{"query"}, got.Observed.Catalog.RequestedDiff.EquivalentAnnotations)
}

func TestReviewMCPApprovalsSettingsParity(t *testing.T) {
	t.Run("disabled on both sides", func(t *testing.T) {
		in := reviewExample()
		in.PreviousSettings = append(in.PreviousSettings, "enabled=false"...)
		in.Settings = append(in.Settings, "enabled=false"...)
		got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
		require.NoError(t, err)
		require.Empty(t, got.Declaration.Changed)
		require.Empty(t, got.Declaration.RetainedApprovals)
		require.Empty(t, got.Links)
	})
	t.Run("invalid sibling plugin", func(t *testing.T) {
		in := reviewExample()
		in.Settings = append(in.Settings, "[plugins.invalid]\nenabled=true"...)
		got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
		require.NoError(t, err)
		require.Equal(t, "partial_settings", got.Reason)
		require.Nil(t, got.Declaration)
		require.Empty(t, got.Links)
	})
	t.Run("duplicate server", func(t *testing.T) {
		in := reviewExample()
		in.SettingsFile = ".kiro/settings/mcp.json"
		in.PreviousSettings = []byte(`{"mcpServers":{"wiki":{"url":"https://before.invalid","autoApprove":["query"]}}}`)
		in.Settings = []byte(`{"mcpServers":{"wiki":{"disabled":true},"wiki":{"url":"https://after.invalid","autoApprove":["query"]}}}`)
		got, err := ReviewMCPApprovals(t.Context(), in, reviewJSON(t, reviewBinding(in)))
		require.NoError(t, err)
		require.Equal(t, "partial_settings", got.Reason)
		require.Nil(t, got.Declaration)
		require.Empty(t, got.Links)
	})
}

func TestReviewMCPApprovalsAdmission(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := ReviewMCPApprovals(ctx, reviewExample(), nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, got)
}
