package discover

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const appTestURI = "ui://private-marker/panel"

func appTool(name, uri string) object {
	return object{"name": name, "inputSchema": object{"type": "object"},
		"_meta": object{"ui": object{"resourceUri": uri}}}
}

func appListing(tools ...object) string {
	return instructionPair("tools/list", nil, object{"tools": tools})
}

func appContent(uri string, ui object) object {
	return object{"uri": uri, "mimeType": "text/html;profile=mcp-app",
		"text": "<html>never-print</html>", "_meta": object{"ui": ui}}
}

func appRead(uri string, items ...object) string {
	return instructionPair("resources/read", object{"uri": uri}, object{"contents": items})
}

func appReport(t *testing.T, current, previous string, issues ...string) object {
	t.Helper()
	if previous != "" {
		previous = saveCapture(t, previous)
		current = strings.Replace(current, "2026-10-01", "2026-10-02", 1)
	}
	r, err := InventoryCapture(t.Context(), saveCapture(t, current), previous)
	require.NoError(t, err)
	require.NotNil(t, r.Advertised)
	require.Nil(t, r.Instructions)
	require.Nil(t, r.Observed)
	require.Equal(t, len(issues) > 0, r.Partial, r.Advertised.Issues)
	for _, code := range issues {
		require.Contains(t, r.Advertised.Issues, code)
	}
	if len(issues) > 0 || previous == "" {
		require.Nil(t, r.Advertised.Diff)
	}
	raw, err := json.Marshal(r.Advertised)
	require.NoError(t, err)
	for _, hidden := range []string{"private-marker", "never-print", "ui://", ".invalid", "sha256:", "PGh0bWw+"} {
		require.NotContains(t, string(raw), hidden)
	}
	var out object
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func TestInventoryAppPolicy(t *testing.T) {
	list := appListing(appTool("view", appTestURI), appTool("preview", appTestURI), appTool("other", appTestURI+"2"))
	ui := object{
		"permissions": object{"microphone": object{}, "camera": object{}, "clipboardWrite": object{}, "geolocation": object{}},
		"csp": object{
			"connectDomains":  []string{"https://a.invalid", "https://a.invalid", "wss://b.invalid"},
			"resourceDomains": []string{"https://static.invalid"},
			"frameDomains":    []string{"https://embed.invalid"},
			"baseUriDomains":  []string{"https://base.invalid"},
		},
		"domain": "private-marker", "prefersBorder": true,
	}
	read := appRead(appTestURI, appContent(appTestURI, ui))
	r := appReport(t, captureJSON(list, read), "")
	require.Equal(t, []any{"other", "preview", "view"}, r["app_tools"])
	require.Len(t, r["page_cache"], 1, "an app resource is not a tools/list page")
	require.Equal(t, float64(1), r["pages"])
	want := object{"permissions": []any{"camera", "clipboardWrite", "geolocation", "microphone"},
		"csp": object{"connectDomains": 2.0, "resourceDomains": 1.0, "frameDomains": 1.0, "baseUriDomains": 1.0}}
	require.Equal(t, object{"preview": want, "view": want}, r["app_policies"])
	require.NotContains(t, appReport(t, captureJSON(list), ""), "app_policies")
}

func TestInventoryAppPolicyComparison(t *testing.T) {
	list := appListing(appTool("view", appTestURI))
	snapshot := func(permissions object, origins ...string) string {
		ui := object{"permissions": permissions, "csp": object{"connectDomains": origins}}
		return captureJSON(list, appRead(appTestURI, appContent(appTestURI, ui)))
	}
	before := snapshot(object{"camera": object{}}, "https://a.invalid", "https://b.invalid")
	after := snapshot(object{"microphone": object{}}, "https://b.invalid", "https://c.invalid")
	diff := appReport(t, after, before)["diff"].(object)
	require.Equal(t, object{"view": []any{"app.permissions", "app.csp"}}, diff["changed"])
	require.Equal(t, object{"view": object{
		"permissions_added": []any{"microphone"}, "permissions_removed": []any{"camera"},
		"csp_changed": []any{"connectDomains"},
	}}, diff["app_policy_changes"], "replacing a destination matters even at equal counts")
	same := snapshot(object{"camera": object{}}, "https://b.invalid", "https://a.invalid", "https://a.invalid")
	diff = appReport(t, same, before)["diff"].(object)
	require.Empty(t, diff["changed"])
	require.NotContains(t, diff, "app_policy_changes")
	for _, pair := range [][2]string{{before, captureJSON(list)}, {captureJSON(list), before}} {
		diff = appReport(t, pair[0], pair[1])["diff"].(object)
		require.Empty(t, diff["changed"])
		require.NotContains(t, diff, "app_policy_changes")
		require.Equal(t, []any{"view"}, diff["app_policy_uncompared"])
	}
	diff = appReport(t, strings.ReplaceAll(after, appTestURI, appTestURI+"2"), before)["diff"].(object)
	require.Equal(t, object{"view": []any{"_meta.ui.resourceUri"}}, diff["changed"])
	require.NotContains(t, diff, "app_policy_changes")
}

// Exercise all 16 sets of requests in each direction. Keep the expected
// differences independent of the production list and comparison logic.
func TestInventoryAppPolicyPermissionMatrix(t *testing.T) {
	keys := []string{"camera", "clipboardWrite", "geolocation", "microphone"}
	const sets = 16
	names := func(mask int) []string {
		var result []string
		for i, key := range keys {
			if mask&(1<<i) != 0 {
				result = append(result, key)
			}
		}
		return result
	}
	policies := make([]*capturedPolicy, sets)
	for mask := range sets {
		requests := object{}
		for _, key := range names(mask) {
			requests[key] = object{}
		}
		p, issue := parseAppPolicy(appContent(appTestURI, object{"permissions": requests}))
		require.Empty(t, issue)
		require.NotNil(t, p)
		require.Equal(t, names(mask), p.summary.Permissions)
		policies[mask] = p
	}
	for before, a := range policies {
		for after, b := range policies {
			var d CatalogDiff
			fields := d.compareApp("view", a, b)
			if before == after {
				require.Empty(t, fields)
				require.Empty(t, d.AppPolicyChanges)
				continue
			}
			require.Equal(t, []string{"app.permissions"}, fields)
			require.Equal(t, AppPolicyChange{
				PermissionsAdded:   names(after &^ before),
				PermissionsRemoved: names(before &^ after),
			}, d.AppPolicyChanges["view"], "%04b -> %04b", before, after)
		}
	}
}

func TestInventoryAppPolicyBinding(t *testing.T) {
	tool := appTool("view", appTestURI)
	list := appListing(tool)
	item := appContent(appTestURI, object{"permissions": object{"camera": object{}}})
	read := appRead(appTestURI, item)
	prev := captureJSON(list, read)
	other := appTestURI + "-other"
	declared := func(ui object) string {
		return appRead(appTestURI, appContent(appTestURI, ui))
	}
	for _, tc := range []struct{ name, messages, issue string }{
		{"unrelated resource", appRead(other, appContent(other, object{})), "unbound_resource"},
		{"different response", appRead(appTestURI, appContent(other, object{})), "resource_mismatch"},
		{"ambiguous response", appRead(appTestURI, item, item), "invalid_resource"},
		{"missing content", appRead(appTestURI, object{"uri": appTestURI, "mimeType": "text/html;profile=mcp-app"}), "invalid_resource"},
		{"wrong profile", strings.Replace(read, "text/html;profile=mcp-app", "text/html", 1), "invalid_app_resource"},
		{"non-object ui", strings.Replace(read, `"ui":{`, `"ui":null,"junk":{`, 1), "invalid_app_policy"},
		{"non-object permission", declared(object{"permissions": object{"camera": false}}), "invalid_app_policy"},
		{"invalid csp", declared(object{"csp": "never-print"}), "invalid_app_policy"},
		{"invalid list", declared(object{"csp": object{"frameDomains": nil}}), "invalid_app_policy"},
		{"not a string", declared(object{"csp": object{"resourceDomains": []any{true}}}), "invalid_app_policy"},
		{"blank entry", declared(object{"csp": object{"baseUriDomains": []string{" "}}}), "invalid_app_policy"},
		{"unknown feature", declared(object{"permissions": object{"private-marker": object{}}}), "unsupported_app_policy"},
		{"unknown directive", declared(object{"csp": object{"private-marker": []string{"x"}}}), "unsupported_app_policy"},
		{"wrong ID", strings.Replace(read, `"id":1`, `"id":"1"`, 1), "invalid_response"},
		{"incomplete", strings.Replace(read, "complete", "input_required", 1), "input_required"},
		{"invalid read hint", strings.Replace(read, `"ttlMs":1000`, `"ttlMs":-1`, 1), "invalid_cache_metadata"},
		{"conflicting policies", read + "," + declared(object{}), "ambiguous_app_policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := appReport(t, captureJSON(list, tc.messages), prev, tc.issue)
			require.NotContains(t, r, "app_policies")
			require.Equal(t, []any{"view"}, r["tools"])
		})
	}
	first := instructionPair("tools/list", nil, object{"tools": []object{tool}, "nextCursor": ""})
	appReport(t, captureJSON(first, read), prev, "missing_page")
	last := instructionPair("tools/list", object{"cursor": ""}, object{"tools": []object{}})
	r := appReport(t, captureJSON(first, last, read, read), prev)
	require.Len(t, r["page_cache"], 2)
	require.Empty(t, r["diff"].(object)["changed"])
	disco := instructionPair("server/discover", nil, object{"supportedVersions": []string{currentMCP}, "capabilities": object{"tools": object{}}})
	appReport(t, captureJSON(disco, list, read), prev, "capability_mismatch")
	appReport(t, prev, captureJSON(list, appRead(appTestURI, item, item)), "partial_baseline")
	appReport(t, prev, strings.Replace(prev, "reader", "other", 1), "context_mismatch")
}

func TestInventoryAppPolicyEvidence(t *testing.T) {
	tool := appTool("view", appTestURI)
	tool["_meta"].(object)["ui"].(object)["permissions"] = object{"camera": object{}}
	list := appListing(tool)
	item := appContent(appTestURI, object{"csp": object{"connectDomains": []string{}}})
	delete(item, "text")
	item["blob"] = "PGh0bWw+PC9odG1sPg=="
	withEmpty := captureJSON(list, appRead(appTestURI, item))
	r := appReport(t, withEmpty, captureJSON(list, appRead(appTestURI, appContent(appTestURI, object{}))))
	require.Equal(t, object{"view": object{}}, r["app_policies"], "only content metadata is authoritative here")
	diff := r["diff"].(object)
	require.NotContains(t, diff, "app_policy_changes")
	require.Equal(t, object{"view": []any{"app.content"}}, diff["changed"], "the HTML differs even though the policies agree")
	delete(item, "_meta")
	without := captureJSON(list, appRead(appTestURI, item))
	r = appReport(t, without, withEmpty)
	require.NotContains(t, r, "app_policies")
	require.Equal(t, []any{"view"}, r["diff"].(object)["app_policy_uncompared"])
	item["blob"] = "not base64"
	appReport(t, captureJSON(list, appRead(appTestURI, item)), "", "invalid_resource")
}

func TestInventoryAppPolicySeparateResources(t *testing.T) {
	const other = appTestURI + "-other"
	list := appListing(appTool("view", appTestURI), appTool("publish", other))
	read := func(uri, permission string) string {
		item := appContent(uri, object{"permissions": object{permission: object{}}})
		item["text"] = "" // The exporter removed the HTML.
		return appRead(uri, item)
	}
	view, publish := read(appTestURI, "camera"), read(other, "clipboardWrite")
	before := captureJSON(list, view, publish)
	r := appReport(t, captureJSON(list, publish, view), before)
	require.Empty(t, r["diff"].(object)["changed"])
	require.Equal(t, object{
		"view":    object{"permissions": []any{"camera"}},
		"publish": object{"permissions": []any{"clipboardWrite"}},
	}, r["app_policies"])
	// A missing read for one tool must not hide the other's policy or schema change.
	list = strings.Replace(list, `"name":"publish"`, `"name":"publish","description":"new private-marker"`, 1)
	diff := appReport(t, captureJSON(list, read(other, "geolocation")), before)["diff"].(object)
	require.Equal(t, []any{"view"}, diff["app_policy_uncompared"])
	require.Equal(t, object{"publish": []any{"description", "app.permissions"}}, diff["changed"])
	require.Equal(t, object{"publish": object{
		"permissions_added": []any{"geolocation"}, "permissions_removed": []any{"clipboardWrite"},
	}}, diff["app_policy_changes"])
	appReport(t, strings.Replace(before, "13:00:00", "13:00:00.0000000001", 1), before, "catalog_time_uncertain")
}

func TestInventoryAppPolicyIsNotACall(t *testing.T) {
	win := strings.Replace(callWindow(callRequest(1, "2", "other"), callResponse(1, "2", "returned")),
		`"version":1`, `"version":1,"protocol_version":"2026-07-28"`, 1)
	list := appListing(appTool("view", appTestURI), object{"name": "other", "inputSchema": object{"type": "object"}})
	read := appRead(appTestURI, appContent(appTestURI, object{"permissions": object{"camera": object{}}}))
	body := strings.Replace(captureJSON(list, read), `"messages"`, `"transport":"stdio","messages"`, 1)
	r, err := InventoryCalls(t.Context(), saveCapture(t, win), saveCapture(t, body))
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Nil(t, r.Advertised)
	require.Equal(t, 1, r.Observed.Requests)
	require.NotNil(t, r.Observed.Catalog)
	require.Equal(t, []string{"other"}, r.Observed.Catalog.ListedAndRequested)
	require.Equal(t, []string{"view"}, r.Observed.Catalog.ListedWithoutRequest)
}

func TestInventoryAppPolicyRequiresListing(t *testing.T) {
	read := appRead(appTestURI, appContent(appTestURI, object{"permissions": object{"camera": object{}}}))
	for _, body := range []string{
		captureJSON(read),
		captureJSON(instructionPair("server/discover", nil, object{
			"supportedVersions": []string{currentMCP}, "capabilities": object{"tools": object{}, "resources": object{}},
		}), read),
	} {
		r := appReport(t, body, "", "listing_required")
		require.Empty(t, r["tools"])
		require.NotContains(t, r, "app_policies")
	}
	// The final page must actually finish the listing before a read.
	list := appListing(appTool("view", appTestURI))
	appReport(t, captureJSON(list, read, list), "", "unexpected_message")
	appReport(t, captureJSON(list, read, `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`), "", "list_changed")
}
