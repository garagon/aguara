package discover

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A list can change page boundaries and TTLs without changing its cache scope.
func cacheListing(kind string, scopes ...string) string {
	var pages []string
	for i, scope := range scopes {
		params := object{}
		result := object{kind: []object{}, "cacheScope": scope, "ttlMs": i * 60000}
		if i == 0 {
			switch kind {
			case "tools":
				result[kind] = []object{{"name": "view", "inputSchema": object{"type": "object"}}}
			case "prompts":
				result[kind] = []object{{"name": "view", "description": privateNote}}
			case "skills":
				result[kind] = []object{remoteEntry()}
			}
		} else {
			params["cursor"] = privateNote + strconv.Itoa(i)
		}
		if i+1 < len(scopes) {
			result["nextCursor"] = privateNote + strconv.Itoa(i+1)
		}
		pages = append(pages, instructionPair(kind+"/list", params, result))
	}
	return captureHTTP(pages...)
}

func TestInventoryListCacheScope(t *testing.T) {
	for _, kind := range []string{"tools", "prompts", "skills"} {
		t.Run(kind, func(t *testing.T) {
			single := cacheListing(kind, "private")
			shared := cacheListing(kind, "public", "public")
			mixed := cacheListing(kind, "private", "public", "private")
			compare := func(now, before string, issues ...string) object {
				t.Helper()
				if kind == "tools" {
					return appReport(t, now, before, issues...)
				}
				return instructionReport(t, strings.Replace(now, "10-01", "10-02", 1), before, issues...)
			}

			r := compare(shared, single)
			require.Equal(t, []any{
				object{"cache_scope": "public", "ttl_ms": 0.0},
				object{"cache_scope": "public", "ttl_ms": 60000.0},
			}, r["page_cache"])
			diff := r["diff"].(object)
			require.Equal(t, object{"before": "private", "after": "public"}, diff["cache_scope_change"])
			for _, key := range []string{"added", "removed", "changed"} {
				require.Empty(t, diff[key], "cache hints describe lists, not individual entries")
			}
			reverse := compare(single, shared)["diff"].(object)
			require.Equal(t, object{"before": "public", "after": "private"}, reverse["cache_scope_change"])

			same := compare(cacheListing(kind, "private", "private"), single)["diff"].(object)
			require.NotContains(t, same, "cache_scope_change")
			compare(mixed, single, "inconsistent_cache_scope")
			compare(single, mixed, "partial_baseline")
			compare(strings.Replace(shared, "reader", "writer", 1), single, "context_mismatch")
		})
	}
}

func TestInventoryListCacheBoundaries(t *testing.T) {
	before := cacheListing("tools", "private")
	after := cacheListing("tools", "public")
	appReport(t, strings.Replace(after, "+01:00", "+00:60", 1), before, "catalog_time_uncertain")
	appReport(t, after, strings.Replace(before, "13:00:00", "13:00:00.0000000001", 1), "catalog_time_uncertain")
	appReport(t, strings.Replace(after, `"tools":`, `"nextCursor":"","tools":`, 1), before, "missing_page")

	changed := strings.Replace(after, `"name":"view"`, `"name":"view","description":"never-print"`, 1)
	diff := appReport(t, changed, before)["diff"].(object)
	require.Equal(t, object{"view": []any{"description"}}, diff["changed"])
	require.Contains(t, diff, "cache_scope_change")

	// Discovery, app reads and legacy metadata are not list-page hints.
	disco := strings.Replace(modernRequest, "tools/list", "server/discover", 1)
	list := appListing(appTool("view", appTestURI))
	read := appRead(appTestURI, appContent(appTestURI, object{}))
	publicRead := strings.Replace(read, `"private"`, `"public"`, 1)
	r := appReport(t, captureJSON(disco, discoveryResult, list, publicRead), captureJSON(list, read))
	require.Len(t, r["page_cache"], 1)
	require.NotContains(t, r["diff"], "cache_scope_change")

	legacy := captureJSON(listRequest, modernResult)
	r = appReport(t, strings.Replace(legacy, `"private"`, `"public"`, 1), legacy)
	require.NotContains(t, r, "page_cache")
	require.NotContains(t, r["diff"], "cache_scope_change")

	get := instructionPair("skills/get", object{"uri": remoteRoot}, object{"skill": remoteEntry(), "cacheScope": "public"})
	require.NotContains(t, instructionReport(t, captureJSON(get), ""), "page_cache")
	r = instructionReport(t, captureJSON(remoteList(remoteEntry()), remoteRead(remoteRoot, remoteText)), "")
	require.Len(t, r["page_cache"], 1)
}

func TestInventoryListCacheTTL(t *testing.T) {
	for _, ttl := range []string{"60000", "60000.0", "6e4", "600000e-1"} {
		hint, ok := cachePolicy(object{"ttlMs": json.Number(ttl), "cacheScope": "private"})
		require.True(t, ok, ttl)
		require.Equal(t, PageCache{CacheScope: "private", TTLMillis: 60000}, hint)
	}
	for _, ttl := range []string{"0.5", "1.000000000000000001", "1e-500", "-1e-500", "9007199254740993", "1e1000000000"} {
		t.Run(ttl, func(t *testing.T) {
			bad := strings.Replace(cacheListing("tools", "public"), `"ttlMs":0`, `"ttlMs":`+ttl, 1)
			appReport(t, bad, cacheListing("tools", "private"), "invalid_cache_metadata")
		})
	}
}

func TestInventoryListCacheRequestedTools(t *testing.T) {
	window := callWindow(callRequest(1, "1", "view"), callResponse(1, "1", "returned"))
	window = strings.Replace(window, `"transport":"stdio"`, `"transport":"streamable-http","protocol_version":"2026-07-28"`, 1)
	old := strings.Replace(cacheListing("tools", "private"), "10-01", "09-30", 1)
	got := requestedCatalog(t, window, cacheListing("tools", "public"), old)
	b, err := json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(b), "cache_scope_change")
	require.Empty(t, got.Catalog.RequestedDiff.Changed)

	mixed := cacheListing("tools", "public", "private")
	r, err := InventoryCallsWithBaseline(t.Context(), saveCapture(t, window), saveCapture(t, mixed), saveCapture(t, old))
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.True(t, r.Observed.CatalogWithheld)
	require.Nil(t, r.Observed.Catalog)
	require.Equal(t, got.Tools, r.Observed.Tools)
}
