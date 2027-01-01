package discover

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCompareMCPToolCatalogs(t *testing.T) {
	a, err := os.ReadFile("../doc/examples/mcp-before.json")
	require.NoError(t, err)
	b, err := os.ReadFile("../doc/examples/mcp-after.json")
	require.NoError(t, err)
	c := bytes.Replace(b, []byte("12-02"), []byte("12-03"), 1)

	// No change since yesterday. The client last reviewed an older listing.
	got, err := CompareMCPToolCatalogs(t.Context(), b, c, a)
	require.NoError(t, err)
	require.Equal(t, "2026-12-03T09:00:00Z", got.CapturedAt)
	require.Equal(t, "compared", got.Previous.Status)
	require.Equal(t, "2026-12-02T09:00:00Z", got.Previous.Diff.ComparedTo)
	require.Empty(t, got.Previous.Diff.Changed)
	require.Empty(t, got.Previous.Diff.Added)
	require.Empty(t, got.Previous.InputChanges)
	require.Equal(t, "compared", got.Reference.Status)
	ref := got.Reference.Diff
	require.Equal(t, "2026-12-01T09:00:00Z", ref.ComparedTo)
	require.Equal(t, []string{"publish"}, ref.Added)
	require.Equal(t, []string{"inputSchema", "_meta.ui.resourceUri"}, ref.Changed["search"])
	require.Equal(t, HeaderParameters{Count: 2, SensitiveNames: 1}, ref.HeaderMappingChanges["search"].Added)
	// The two parameters used to accept any value. Requiring strings
	// narrows the domain even though the HTTP exposure is new.
	require.Equal(t, map[string]ToolInputChange{"search": {Relation: "narrowed"}}, got.Reference.InputChanges)
	require.Equal(t, &CacheScopeChange{Before: "private", After: "public"}, ref.CacheScopeChange)
	require.Equal(t, []string{"resources"}, ref.DiscoveryChanges.CapabilitiesAdded)
	for _, private := range []string{"accessToken", "x-mcp-header", "sample.invalid", "docs-prod", "reviewer", "approved", "executed"} {
		require.NotContains(t, string(reviewJSON(t, got)), private)
	}

	// A caller may deliberately select the previous listing. Neither a prior
	// comparison nor a field in a captured document supplies that selection.
	reset, err := CompareMCPToolCatalogs(t.Context(), b, c, b)
	require.NoError(t, err)
	require.Equal(t, got.Previous, *reset.Reference)
	noRef, err := CompareMCPToolCatalogs(t.Context(), b, c, nil)
	require.NoError(t, err)
	require.Equal(t, got.Previous, noRef.Previous)
	require.Nil(t, noRef.Reference)
	require.NotContains(t, string(reviewJSON(t, noRef)), "reference")

	// A temporary change can be undone: the two comparisons answer
	// different questions even when the current definition matches A.
	back := bytes.Replace(a, []byte("12-01"), []byte("12-03"), 1)
	reverted, err := CompareMCPToolCatalogs(t.Context(), b, back, a)
	require.NoError(t, err)
	require.Equal(t, []string{"publish"}, reverted.Previous.Diff.Removed)
	require.Equal(t, []string{"inputSchema", "_meta.ui.resourceUri"}, reverted.Previous.Diff.Changed["search"])
	require.Equal(t, "widened", reverted.Previous.InputChanges["search"].Relation)
	require.Empty(t, reverted.Reference.Diff.Changed)
	require.Empty(t, reverted.Reference.InputChanges)
	require.Empty(t, reverted.Reference.Diff.Removed)
}

func TestCompareMCPToolCatalogsReappeared(t *testing.T) {
	// One name disappeared between listings. Keep the unrelated change,
	// and don't imply continuity for the name that came back.
	const item = `{"name":"fetch","inputSchema":{"type":"object"}},`
	a := strings.Replace(modernResult, `"tools":[`, `"tools":[`+item, 1)
	c := strings.Replace(a, `"name":"query"`, `"name":"query","description":"private-marker"`, 1)
	capture := func(day, result string) []byte {
		return []byte(strings.Replace(captureHTTP(modernRequest, result), "10-01", day, 1))
	}
	got, err := CompareMCPToolCatalogs(t.Context(), capture("10-02", modernResult), capture("10-03", c), capture("10-01", a))
	require.NoError(t, err)
	require.Equal(t, []string{"fetch"}, got.Previous.Diff.Added)
	require.Equal(t, []string{"fetch"}, got.Reappeared)
	require.Equal(t, []string{"description"}, got.Reference.Diff.Changed["query"])
	require.NotContains(t, string(reviewJSON(t, got)), "private-marker")
}

func TestCompareMCPToolCatalogsIndependentGaps(t *testing.T) {
	in := reviewExample()
	b, c := in.PreviousCatalog, in.Catalog
	a := strings.Replace(string(b), "09-30", "09-29", 1)
	want, err := CompareMCPToolCatalogs(t.Context(), b, c, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"description"}, want.Previous.Diff.Changed["query"])
	for _, tc := range []struct {
		name, from, to, reason string
	}{
		{"client", "codex", "other", "context_mismatch"},
		{"scope", "project-a", "another", "context_mismatch"},
		{"server", "wiki", "other", "context_mismatch"},
		{"profile", "reader", "writer", "context_mismatch"},
		{"transport", "streamable-http", "stdio", "context_mismatch"},
		{"unknown transport", `"transport":"streamable-http",`, "", "transport_required"},
		{"capabilities", `clientCapabilities":{}`, `clientCapabilities":{"roots":{}}`, "different_client_capabilities"},
		{"reference after previous", "09-29T13", "09-30T14", "reference_order"},
		{"ambiguous timestamp", "13:00:00", "13:00:00.0000000001", "catalog_time_uncertain"},
		{"interrupted", `"tools":[`, `"nextCursor":"secret","tools":[`, "missing_page"},
		{"continued", `"params":{`, `"params":{"requestState":{},`, "request_state"},
		{"answers", `"params":{`, `"params":{"inputResponses":{},`, "request_state"},
		{"protocol", currentMCP, "2025-03-26", "unsupported_protocol"},
		{"same timestamp, different bytes", "09-29", "09-30", "reference_order"},
		{"ambiguous key", `"server":"wiki"`, `"server":"wiki","server":"secret"`, "invalid_reference"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := strings.Replace(a, tc.from, tc.to, 1)
			require.NotEqual(t, a, ref)
			got, err := CompareMCPToolCatalogs(t.Context(), b, c, []byte(ref+"\n"))
			require.NoError(t, err)
			require.Equal(t, want.Previous, got.Previous)
			require.Equal(t, "withheld", got.Reference.Status)
			require.Equal(t, tc.reason, got.Reference.Reason)
			require.Nil(t, got.Reference.Diff)
			require.Empty(t, got.Reappeared)
			require.NotContains(t, string(reviewJSON(t, got)), "secret")
		})
	}
}

func TestCompareMCPToolCatalogsLimits(t *testing.T) {
	in := reviewExample()
	b, c := in.PreviousCatalog, in.Catalog
	large := make([]byte, MaxMCPCaptureBytes)
	for _, args := range [][3][]byte{
		{nil, c, nil}, {b, nil, nil}, {b, c, []byte{}}, {b, []byte(`{"secret":`), nil},
		{b, c, make([]byte, MaxMCPCaptureBytes+1)}, {large, large, b},
	} {
		got, err := CompareMCPToolCatalogs(t.Context(), args[0], args[1], args[2])
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret")
		require.Nil(t, got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := CompareMCPToolCatalogs(ctx, b, c, b)
	require.ErrorIs(t, err, context.Canceled)

	// Whitespace is still part of the transfer budget. Equal to the
	// individual and total limits is permitted, one byte over is not.
	full := func(data []byte) []byte {
		return append(bytes.Clone(data), bytes.Repeat([]byte(" "), MaxMCPCaptureBytes-len(data))...)
	}
	got, err := CompareMCPToolCatalogs(t.Context(), full(b), full(c), nil)
	require.NoError(t, err)
	require.Equal(t, "compared", got.Previous.Status)
	_, err = CompareMCPToolCatalogs(t.Context(), full(b), full(c), []byte(" "))
	require.ErrorContains(t, err, "size")
}

func TestCompareMCPToolCatalogsSeparateObservations(t *testing.T) {
	in := reviewExample()
	b, c := in.PreviousCatalog, in.Catalog
	// A capture cannot nominate its own reference. Even fields shaped like
	// tools on a discovery reply cannot override the actual list.
	wrong := strings.Replace(discoveryResult, `"capabilities":`, `"tools":[{"name":"query","inputSchema":{"type":"object"}}],"capabilities":`, 1)
	req := strings.Replace(modernRequest, "tools/list", "server/discover", 1)
	updated := strings.Replace(modernResult, `"properties":`, `"additionalProperties":false,"properties":`, 1)
	// Use a flat schema so the proof can distinguish the true input from the decoy.
	flat := `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[{"name":"query","inputSchema":{"type":"object","additionalProperties":false}}]}}`
	now := captureHTTP(req, wrong, modernRequest, flat)
	now = strings.Replace(now, `"client":`, `"reference":{"server":"other"},"client":`, 1)
	before := strings.Replace(captureHTTP(modernRequest, strings.Replace(flat, "false", "true", 1)), "10-01", "09-30", 1)
	got, err := CompareMCPToolCatalogs(t.Context(), []byte(before), []byte(now), nil)
	require.NoError(t, err)
	require.Nil(t, got.Reference)
	require.Equal(t, "narrowed", got.Previous.InputChanges["query"].Relation)
	require.Equal(t, "missing_discovery", got.Previous.Diff.DiscoveryUncompared)

	// Two equal baselines produce separate public results.
	got, err = CompareMCPToolCatalogs(t.Context(), b, c, b)
	require.NoError(t, err)
	got.Previous.Diff.Changed["query"][0] = "edited by caller"
	require.Equal(t, []string{"description"}, got.Reference.Diff.Changed["query"])

	got, err = CompareMCPToolCatalogs(t.Context(), b, []byte(captureHTTP(modernRequest, updated)), nil)
	require.NoError(t, err)
	require.Equal(t, []string{"inputSchema"}, got.Previous.Diff.Changed["query"])
	require.Equal(t, "unknown", got.Previous.InputChanges["query"].Relation)
}

func TestCompareMCPToolCatalogsAppContext(t *testing.T) {
	list := appListing(appTool("view", appTestURI))
	read := appRead(appTestURI, appContent(appTestURI, object{}))
	changed := appRead(appTestURI, appContent(appTestURI, object{"permissions": object{"camera": object{}}}))
	capture := func(day, msg string) []byte {
		return []byte(strings.Replace(captureHTTP(list, msg), "10-01", day, 1))
	}
	a, b, c := capture("10-01", read), capture("10-02", read), capture("10-03", changed)
	got, err := CompareMCPToolCatalogs(t.Context(), b, c, a)
	require.NoError(t, err)
	require.Equal(t, []string{"app.permissions"}, got.Previous.Diff.Changed["view"])
	require.Equal(t, []string{"camera"}, got.Reference.Diff.AppPolicyChanges["view"].PermissionsAdded)

	// A client capability drift on just the read can also affect its policy.
	// Do not report it as a change to the tool across unlike contexts.
	other := strings.Replace(read, `clientCapabilities":{}`, `clientCapabilities":{"roots":{}}`, 1)
	require.NotEqual(t, read, other)
	got, err = CompareMCPToolCatalogs(t.Context(), capture("10-02", other), c, a)
	require.NoError(t, err)
	require.Equal(t, withheldCatalog("different_client_capabilities"), got.Previous)
	require.Equal(t, []string{"camera"}, got.Reference.Diff.AppPolicyChanges["view"].PermissionsAdded)
	require.NotContains(t, string(reviewJSON(t, got)), "private-marker")
}

func TestCompareMCPToolCatalogsIndependentVisibility(t *testing.T) {
	capture := func(day, audience string) []byte {
		msg := appListing(visibilityTool("publish", []string{audience}))
		return []byte(strings.Replace(captureHTTP(msg), "10-01", day, 1))
	}
	b, c := capture("10-02", "app"), capture("10-03", "model")
	got, err := CompareMCPToolCatalogs(t.Context(), b, c, b)
	require.NoError(t, err)
	require.Equal(t, got.Previous, *got.Reference)
	change := got.Previous.Diff.ToolVisibilityChanges["publish"]
	change.Before[0], change.After[0] = "changed", "changed"
	ref := got.Reference.Diff.ToolVisibilityChanges["publish"]
	require.Equal(t, []string{"app"}, ref.Before)
	require.Equal(t, []string{"model"}, ref.After)
}

func TestCompareMCPToolCatalogsListingContext(t *testing.T) {
	in := reviewExample()
	b, c := in.PreviousCatalog, in.Catalog
	a := bytes.Replace(b, []byte("09-30"), []byte("09-29"), 1)
	before := strings.Replace(modernRequest, `clientCapabilities":{}`, `clientCapabilities":{"roots":{}}`, 1)
	prev := func(msgs ...string) []byte {
		return []byte(strings.Replace(captureHTTP(msgs...), "10-01", "09-30", 1))
	}
	next := strings.Replace(modernRequest, `"params":{`, `"params":{"cursor":"second",`, 1)
	page := strings.Replace(modernResult, `"tools":[`, `"nextCursor":"second","tools":[`, 1)
	second := strings.Replace(modernResult, `"query"`, `"other"`, 1)
	for _, tc := range []struct {
		name string
		raw  []byte
		gap  string
	}{
		{"client changed", prev(before, modernResult), "different_client_capabilities"},
		{"client changed between pages", prev(before, page, next, second), "different_client_capabilities"},
		{"client changed since discovery", prev(strings.Replace(before, "tools/list", "server/discover", 1), discoveryResult, modernRequest, modernResult), "different_client_capabilities"},
		{"duplicate tool", prev(modernRequest, page, next, modernResult), "duplicate_tool"},
		{"legacy", prev(listRequest, firstResult), "protocol_required"},
		{"null next cursor", prev(modernRequest, strings.Replace(modernResult, `"tools":[`, `"nextCursor":null,"tools":[`, 1)), "invalid_cursor"},
		{"null first cursor", prev(strings.Replace(modernRequest, `"params":{`, `"params":{"cursor":null,`, 1), modernResult), "cursor_mismatch"},
		{"different family", prev(strings.Replace(modernRequest, "tools/list", "prompts/list", 1), strings.Replace(modernResult, `"tools"`, `"prompts"`, 1)), "catalog_kind_mismatch"},
		{"same instant", c, "capture_order"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CompareMCPToolCatalogs(t.Context(), tc.raw, c, a)
			require.NoError(t, err)
			require.Equal(t, "withheld", got.Previous.Status)
			require.Equal(t, tc.gap, got.Previous.Reason)
			require.Nil(t, got.Previous.Diff)
			require.Equal(t, "compared", got.Reference.Status)
			require.Empty(t, got.Reappeared)
		})
	}
	valid, err := CompareMCPToolCatalogs(t.Context(), prev(modernRequest, page, next, second), c, a)
	require.NoError(t, err)
	require.Equal(t, []string{"other"}, valid.Previous.Diff.Removed)
	incomplete := []byte(captureHTTP(modernRequest, page))
	got, err := CompareMCPToolCatalogs(t.Context(), b, incomplete, a)
	require.NoError(t, err)
	for _, view := range []*MCPToolCatalogDelta{&got.Previous, got.Reference} {
		require.Equal(t, "withheld", view.Status)
		require.Equal(t, "missing_page", view.Reason)
		require.Nil(t, view.Diff)
	}
}
