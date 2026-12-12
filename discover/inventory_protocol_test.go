package discover

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	modernRequest   = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	modernResult    = `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[{"name":"query","inputSchema":{"type":"object","properties":{"account":{"type":"object","properties":{"accessToken":{"type":"string","x-mcp-header":"private-marker"}}},"region":{"type":"string","x-mcp-header":"Region"}}}}]}}`
	discoveryResult = `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true},"resources":{},"prompts":{},"extensions":{"private-marker":{}}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"private-marker","version":"1"}},"ttlMs":1000,"cacheScope":"public"}}`
)

func captureHTTP(msgs ...string) string {
	return strings.Replace(captureJSON(msgs...), `"messages":`, `"transport":"streamable-http","messages":`, 1)
}

func TestInventoryCurrentProtocol(t *testing.T) {
	discovery := strings.Replace(modernRequest, "tools/list", "server/discover", 1)
	raw := captureHTTP(discovery, discoveryResult, modernRequest, modernResult)
	r, err := InventoryCapture(context.Background(), saveCapture(t, raw), "")
	require.NoError(t, err)
	require.False(t, r.Partial)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	for _, want := range []string{`"protocol_version":"2026-07-28"`, `"capabilities":["prompts","resources","tools"]`, `"cache_scope":"private"`, `"ttl_ms":0`, `"header_parameters":{"query":{"count":2,"sensitive_names":1}}`} {
		require.Contains(t, string(b), want)
	}
	for _, secret := range []string{"private-marker", "accessToken", "Region", "serverInfo"} {
		require.NotContains(t, string(b), secret)
	}
	for _, other := range []string{"stdio", ""} {
		b2 := strings.Replace(raw, `"transport":"streamable-http",`, "", 1)
		if other != "" {
			b2 = strings.Replace(raw, "streamable-http", other, 1)
		}
		r, err = InventoryCapture(context.Background(), saveCapture(t, b2), "")
		require.NoError(t, err)
		require.False(t, r.Partial)
		b, err = json.Marshal(r)
		require.NoError(t, err)
		require.NotContains(t, string(b), "header_parameters")
	}
}

func TestInventoryExtensionEvidence(t *testing.T) {
	req := strings.Replace(modernRequest, "tools/list", "server/discover", 1)
	discovery := strings.Replace(discoveryResult, `"private-marker":{}`, `"private-marker":{},"io.modelcontextprotocol/tasks":{},"io.modelcontextprotocol/skills":{}`, 1)
	before := captureHTTP(req, discovery, modernRequest, modernResult)
	withUI := strings.Replace(before, `"name":"query"`, `"name":"query","_meta":{"ui":{"resourceUri":"ui://private-marker/view.html"}}`, 1)
	later := strings.Replace(withUI, "10-01", "10-02", 1)
	r, err := InventoryCapture(context.Background(), saveCapture(t, later), saveCapture(t, before))
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Equal(t, []string{"query"}, r.Advertised.Tools)
	require.Equal(t, []string{"_meta.ui.resourceUri"}, r.Advertised.Diff.Changed["query"])
	b, err := json.Marshal(r)
	require.NoError(t, err)
	require.Contains(t, string(b), `"extensions":["skills","tasks"]`)
	require.Contains(t, string(b), `"app_tools":["query"]`)
	require.NotContains(t, string(b), "private-marker")
	require.NotContains(t, string(b), "ui://")
}

func TestInventoryMCPResultValidation(t *testing.T) {
	for _, tc := range []struct{ name, body, issue string }{
		{"interim", captureHTTP(modernRequest, strings.Replace(modernResult, "complete", "input_required", 1)), "input_required"},
		{"legacy interim", captureJSON(listRequest, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{"x":{}}}}`), "input_required"},
		{"unrecognized result", captureHTTP(modernRequest, strings.Replace(modernResult, "complete", "other", 1)), "invalid_result_type"},
		{"missing result type", captureHTTP(modernRequest, firstResult), "invalid_result_type"},
		{"missing client caps", captureHTTP(strings.Replace(modernRequest, "clientCapabilities", "other", 1), modernResult), "invalid_request_meta"},
		{"unsupported version", captureHTTP(strings.Replace(modernRequest, "2026-07-28", "future", 1), modernResult), "unsupported_protocol"},
		{"missing discovery list", captureHTTP(strings.Replace(modernRequest, "tools/list", "server/discover", 1), discoveryResult), "missing_page"},
		{"invalid discover", captureHTTP(strings.Replace(modernRequest, "tools/list", "server/discover", 1), firstResult, modernRequest, modernResult), "invalid_discovery"},
		{"negative ttl", captureHTTP(modernRequest, strings.Replace(modernResult, `"ttlMs":0`, `"ttlMs":-1`, 1)), "invalid_cache_metadata"},
		{"unknown cache", captureHTTP(modernRequest, strings.Replace(modernResult, `"private"`, `"untrusted"`, 1)), "invalid_cache_metadata"},
		{"absent ttl", captureHTTP(modernRequest, strings.Replace(modernResult, `"ttlMs":0,`, "", 1)), "invalid_cache_metadata"},
		{"duplicate header", captureHTTP(modernRequest, strings.Replace(modernResult, "private-marker", "REGION", 1)), "invalid_header_mapping"},
		{"unsafe header", captureHTTP(modernRequest, strings.Replace(modernResult, "private-marker", `bad\nname`, 1)), "invalid_header_mapping"},
		{"number header", captureHTTP(modernRequest, strings.Replace(modernResult, `"type":"string"`, `"type":"number"`, 1)), "invalid_header_mapping"},
		{"non-static location", captureHTTP(modernRequest, strings.Replace(modernResult, `"properties":{"accessToken"`, `"$defs":{"accessToken"`, 1)), "invalid_header_mapping"},
		{"mixed metadata", captureHTTP(modernRequest, strings.Replace(modernResult, `"tools":`, `"nextCursor":"","tools":`, 1), nextRequest, nextResult), "protocol_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := InventoryCapture(context.Background(), saveCapture(t, tc.body), "")
			require.NoError(t, err)
			require.True(t, r.Partial)
			require.Contains(t, r.Advertised.Issues, tc.issue)
			require.Nil(t, r.Advertised.Diff)
			if tc.issue == "input_required" {
				require.Empty(t, r.Advertised.Tools)
			}
		})
	}
}

func TestInventoryMCPHeaderFalsePositives(t *testing.T) {
	for _, property := range []string{
		`"examples":[{"x-mcp-header":"not a header"}]`,
		`"default":{"x-mcp-header":"token"}`,
		`"properties":{"x-mcp-header":{"type":"string"}}`,
		`"description":"x-mcp-header"`,
		`"anyOf":[{"$ref":"https://example.invalid/not-fetched"}]`,
	} {
		result := strings.Replace(modernResult, `"properties":{"account"`, property+`,"ignored":{"account"`, 1)
		r, err := InventoryCapture(context.Background(), saveCapture(t, captureHTTP(modernRequest, result)), "")
		require.NoError(t, err)
		require.False(t, r.Partial)
		b, err := json.Marshal(r)
		require.NoError(t, err)
		require.NotContains(t, string(b), "header_parameters")
	}
}
