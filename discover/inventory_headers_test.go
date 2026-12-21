package discover

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryHeaderMappingPlainFields(t *testing.T) {
	// Unmapped leaf properties should not allocate a comparison key each.
	fields := object{}
	for i := range 256 {
		fields["field"+strconv.Itoa(i)] = object{"type": "string"}
	}
	schema := object{"type": "object", "properties": fields}
	var fp toolFingerprint
	var summary HeaderParameters
	var ok bool
	allocs := testing.AllocsPerRun(3, func() {
		summary, ok = fp.headerMappings(schema)
	})
	require.True(t, ok)
	require.Empty(t, summary)
	require.Nil(t, fp.headers)
	t.Logf("header mapping allocations for %d plain fields: %.0f", len(fields), allocs)
	require.Less(t, allocs, 16.0)
}

func headerListing(properties string) string {
	result := `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private",` +
		`"tools":[{"name":"query","inputSchema":{"type":"object","properties":{` + properties + `}}}]}}`
	return captureHTTP(modernRequest, result)
}

func TestInventoryHeaderMappingChanges(t *testing.T) {
	const (
		plain  = `"accessToken":{"type":"string"}`
		mapped = `"accessToken":{"type":"string","x-mcp-header":"private-marker"}`
		other  = `"region":{"type":"integer","x-mcp-header":"ConfidentialRoute"}`
		nested = `"account":{"type":"object","properties":{` + mapped + `}}`
	)
	one := HeaderParameters{Count: 1}
	sensitive := HeaderParameters{Count: 1, SensitiveNames: 1}
	for _, tc := range []struct {
		name, before, after string
		want                HeaderMappingChange
	}{
		{"new mapping on existing field", plain, mapped, HeaderMappingChange{Added: sensitive}},
		{"mapping withdrawn", mapped, plain, HeaderMappingChange{Removed: sensitive}},
		{"same parameter different header", mapped, strings.Replace(mapped, "private-marker", "X-Other", 1), HeaderMappingChange{Remapped: sensitive}},
		{"same header new parameter", mapped, strings.Replace(mapped, "accessToken", "pageToken", 1), HeaderMappingChange{Removed: sensitive, Added: one}},
		{"nested move", mapped, nested, HeaderMappingChange{Removed: sensitive, Added: sensitive}},
		{"property names are case sensitive", other, strings.Replace(other, "region", "Region", 1), HeaderMappingChange{Removed: one, Added: one}},
		{"literal dot not nesting", nested, strings.Replace(mapped, "accessToken", "account.accessToken", 1), HeaderMappingChange{Removed: sensitive, Added: one}},
		{"distinct empty path segments", mapped, `"":{"properties":{` + mapped + `}}`, HeaderMappingChange{Removed: sensitive, Added: sensitive}},
		{"two changes at constant count", mapped + "," + other, strings.NewReplacer("private-marker", "ConfidentialRoute", "ConfidentialRoute", "private-marker").Replace(mapped + "," + other),
			HeaderMappingChange{Remapped: HeaderParameters{Count: 2, SensitiveNames: 1}}},
		{"header case only", mapped, strings.Replace(mapped, "private-marker", "PRIVATE-MARKER", 1), HeaderMappingChange{}},
		{"primitive type only", other, strings.Replace(other, "integer", "boolean", 1), HeaderMappingChange{}},
		{"non-header field", other, other + "," + plain, HeaderMappingChange{}},
		{"data in default", plain, `"q":{"type":"object","default":{"x-mcp-header":"private-marker"}}`, HeaderMappingChange{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := strings.Replace(headerListing(tc.before), "10-01", "09-30", 1)
			r, err := InventoryCapture(t.Context(), saveCapture(t, headerListing(tc.after)), saveCapture(t, before))
			require.NoError(t, err)
			require.False(t, r.Partial)
			d := r.Advertised.Diff
			require.NotNil(t, d)
			require.Equal(t, []string{"inputSchema"}, d.Changed["query"])
			if tc.want == (HeaderMappingChange{}) {
				require.Empty(t, d.HeaderMappingChanges)
			} else {
				require.Equal(t, map[string]HeaderMappingChange{"query": tc.want}, d.HeaderMappingChanges)
			}
			data, err := json.Marshal(r)
			require.NoError(t, err)
			for _, secret := range []string{"accessToken", "private-marker", "PRIVATE-MARKER", "ConfidentialRoute", "X-Other", "sha256"} {
				require.NotContains(t, string(data), secret)
			}
		})
	}
}

func TestInventoryHeaderMappingScope(t *testing.T) {
	list := captureHTTP(modernRequest, modernResult)
	changed := strings.Replace(list, "private-marker", "X-Other", 1)
	legacy := func(s string) string {
		return strings.Replace(s, modernRequest, listRequest, 1)
	}
	for _, tc := range []struct {
		name, old, now string
		issue          string
	}{
		{"stdio", strings.Replace(list, "streamable-http", "stdio", 1), strings.Replace(changed, "streamable-http", "stdio", 1), ""},
		{"legacy", legacy(list), legacy(changed), ""},
		{"whole tool added", strings.Replace(list, "query", "old", 1), changed, ""},
		{"order only", list, strings.Replace(list, `"type":"string","x-mcp-header":"Region"`, `"x-mcp-header":"Region","type":"string"`, 1), ""},
		{"incomplete reference", strings.Replace(list, "private-marker", "region", 1), changed, "partial_baseline"},
		{"invalid current", list, strings.Replace(changed, "X-Other", "REGION", 1), "invalid_header_mapping"},
		{"different profile", list, strings.Replace(changed, "reader", "admin", 1), "context_mismatch"},
		{"different transport", list, strings.Replace(changed, "streamable-http", "stdio", 1), "context_mismatch"},
		{"ambiguous baseline time", strings.Replace(list, "13:00:00", "13:00:00.0000000001", 1), changed, "catalog_time_uncertain"},
		{"invalid current offset", list, strings.Replace(changed, "+01:00", "+00:60", 1), "catalog_time_uncertain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := saveCapture(t, strings.Replace(tc.old, "10-01", "09-30", 1))
			r, err := InventoryCapture(t.Context(), saveCapture(t, tc.now), old)
			require.NoError(t, err)
			if tc.issue != "" {
				require.True(t, r.Partial)
				require.Contains(t, r.Advertised.Issues, tc.issue)
				require.Nil(t, r.Advertised.Diff)
				return
			}
			require.False(t, r.Partial)
			require.NotNil(t, r.Advertised.Diff)
			require.Empty(t, r.Advertised.Diff.HeaderMappingChanges)
			b, err := json.Marshal(r)
			require.NoError(t, err)
			require.NotContains(t, string(b), "header_mapping_changes")
		})
	}
}

func TestInventoryHeaderMappingRequestedOnly(t *testing.T) {
	// Both tools change their header mapping. Only one was requested.
	const entry = `{"name":"other","inputSchema":{"type":"object","properties":{"accessToken":{"type":"string","x-mcp-header":"private-marker"}}}},`
	list := captureHTTP(modernRequest, strings.Replace(modernResult, `"tools":[`, `"tools":[`+entry, 1))
	before := strings.Replace(list, "10-01", "09-30", 1)
	now := strings.ReplaceAll(list, "private-marker", "X-Other")
	window := callWindow(callRequest(1, "1", "query"), callResponse(1, "1", "rpc_error"),
		callRequest(1, "2", "query"), callResponse(1, "2", "returned"))
	window = strings.Replace(window, `"transport":"stdio"`, `"transport":"streamable-http","protocol_version":"2026-07-28"`, 1)
	got := requestedCatalog(t, window, now, before)
	require.Equal(t, 2, got.Requests)
	require.Equal(t, []string{"other"}, got.Catalog.ListedWithoutRequest)
	require.Equal(t, map[string]HeaderMappingChange{
		"query": {Remapped: HeaderParameters{Count: 1, SensitiveNames: 1}},
	}, got.Catalog.RequestedDiff.HeaderMappingChanges)
}
