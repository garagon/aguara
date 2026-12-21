package discover

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func visibilityTool(name string, visibility any) object {
	return object{
		"name": name, "inputSchema": object{"type": "object"},
		"_meta": object{"ui": object{"visibility": visibility}},
	}
}

func TestInventoryToolVisibility(t *testing.T) {
	// Visibility applies to individual tools, even those with no UI resource
	// or with a shared resource whose metadata claims a different audience.
	model := appTool("edit", appTestURI)
	model["_meta"].(object)["ui"].(object)["visibility"] = []string{"model"}
	list := appListing(
		model, appTool("view", appTestURI),
		visibilityTool("publish", []string{"app"}),
		visibilityTool("empty", []string{}),
		visibilityTool("both", []string{"app", "model", "app"}),
		object{"name": "plain", "inputSchema": object{"type": "object", "visibility": []string{"model"}},
			"_meta": object{"ui/visibility": []string{"model"}, "visibility": []string{"app"}}},
	)
	read := appRead(appTestURI, appContent(appTestURI, object{"visibility": []string{privateNote}}))
	r := appReport(t, captureJSON(list, read), "")
	require.Equal(t, []any{"both", "edit", "empty", "plain", "publish", "view"}, r["tools"])
	require.Equal(t, []any{"edit", "view"}, r["app_tools"])
	require.Equal(t, object{
		"edit": []any{"model"}, "publish": []any{"app"}, "empty": []any{}, "both": []any{"model", "app"},
	}, r["tool_visibility"])
	require.NotContains(t, appReport(t, captureJSON(appListing(appTool("view", appTestURI))), ""), "tool_visibility")
}

func TestInventoryToolVisibilityMatrix(t *testing.T) {
	// Each declaration is paired with every other declaration. The expected
	// audience is independent of the production parser and of list order.
	both := []any{"model", "app"}
	cases := []struct {
		tool     object
		audience []any
		implicit bool
	}{
		{object{"name": "publish", "inputSchema": object{"type": "object"}}, both, true},
		{visibilityTool("publish", []string{}), []any{}, false},
		{visibilityTool("publish", []string{"model"}), []any{"model"}, false},
		{visibilityTool("publish", []string{"app"}), []any{"app"}, false},
		{visibilityTool("publish", []string{"model", "app"}), both, false},
		{visibilityTool("publish", []string{"app", "model"}), both, false},
		{visibilityTool("publish", []string{"app", "app"}), []any{"app"}, false},
	}
	for i, before := range cases {
		for j, after := range cases {
			d := appReport(t, captureJSON(appListing(after.tool)), captureJSON(appListing(before.tool)))["diff"].(object)
			if slices.Equal(before.audience, after.audience) {
				require.Empty(t, d["changed"], "%d -> %d", i, j)
				require.NotContains(t, d, "tool_visibility_changes")
				continue
			}
			change := object{"before": before.audience, "after": after.audience}
			if before.implicit {
				change["before_default"] = true
			}
			if after.implicit {
				change["after_default"] = true
			}
			require.Equal(t, object{"publish": []any{"_meta.ui.visibility"}}, d["changed"], "%d -> %d", i, j)
			require.Equal(t, object{"publish": change}, d["tool_visibility_changes"], "%d -> %d", i, j)
		}
	}
}

func TestInventoryToolVisibilityIndependentDiff(t *testing.T) {
	before := captureJSON(appListing(visibilityTool("publish", []string{"app"})))
	after := captureJSON(appListing(visibilityTool("publish", []string{"model", "app"})))
	after = strings.Replace(after, "2026-10-01", "2026-10-02", 1)
	r, err := InventoryCapture(t.Context(), saveCapture(t, after), saveCapture(t, before))
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.NotNil(t, r.Advertised.Diff)

	// Sorting the current listing for display must not reorder the diff.
	slices.Sort(r.Advertised.ToolVisibility["publish"])
	require.Equal(t, []string{"app", "model"}, r.Advertised.ToolVisibility["publish"])
	require.Equal(t, []string{"model", "app"}, r.Advertised.Diff.ToolVisibilityChanges["publish"].After)
}

func TestInventoryToolVisibilityWithAppChanges(t *testing.T) {
	snapshot := func(uri, audience, permission string) string {
		tool := appTool("report", uri)
		tool["_meta"].(object)["ui"].(object)["visibility"] = []string{audience}
		read := appRead(uri, appContent(uri, object{"permissions": object{permission: object{}}}))
		return captureJSON(appListing(tool), read)
	}
	before := snapshot(appTestURI, "app", "camera")
	diff := appReport(t, snapshot(appTestURI, "model", "microphone"), before)["diff"].(object)
	require.Equal(t, object{"report": []any{"app.permissions", "_meta.ui.visibility"}}, diff["changed"])
	require.Contains(t, diff, "app_policy_changes")
	require.Contains(t, diff, "tool_visibility_changes")
	moved := appReport(t, snapshot(appTestURI+"2", "model", "camera"), before)["diff"].(object)
	require.Equal(t, object{"report": []any{"_meta.ui.resourceUri", "_meta.ui.visibility"}}, moved["changed"])
	require.NotContains(t, moved, "app_policy_changes")
	require.Contains(t, moved, "tool_visibility_changes")
}

func TestInventoryToolVisibilityInvalid(t *testing.T) {
	valid := captureJSON(appListing(visibilityTool("publish", []string{"app"})))
	for _, bad := range []any{nil, true, "app", object{}, []any{nil}, []any{"app", privateNote}, []any{"Model"}, []any{"app", object{}}, []any{[]any{"app"}}} {
		body := captureJSON(appListing(visibilityTool("publish", bad), appTool("valid", appTestURI)))
		r := appReport(t, body, valid, "invalid_tool_visibility")
		require.Equal(t, []any{"valid"}, r["tools"])
		require.NotContains(t, r, "tool_visibility")
		appReport(t, valid, body, "partial_baseline")
	}
	for _, meta := range []any{nil, "app", object{"ui": nil}, object{"ui": []string{"app"}}} {
		tool := visibilityTool("publish", []string{"app"})
		tool["_meta"] = meta
		appReport(t, captureJSON(appListing(tool)), valid, "invalid_tool")
	}
}

func TestInventoryToolVisibilityBoundaries(t *testing.T) {
	old := visibilityTool("old", []string{"model"})
	next := visibilityTool("new", []string{"app"})
	before := captureJSON(appListing(old))
	after := captureJSON(appListing(next))
	d := appReport(t, after, before)["diff"].(object)
	require.Equal(t, []any{"new"}, d["added"])
	require.Equal(t, []any{"old"}, d["removed"])
	require.Empty(t, d["changed"])
	require.NotContains(t, d, "tool_visibility_changes")

	// Changing context or ending a page early cannot establish wider visibility.
	both := captureJSON(appListing(visibilityTool("old", []string{"app", "model"})))
	appReport(t, strings.Replace(both, "reader", "editor", 1), before, "context_mismatch")
	appReport(t, strings.Replace(both, `"tools":[`, `"nextCursor":"next","tools":[`, 1), before, "missing_page")
	conflict := captureJSON(appListing(old, visibilityTool("old", []string{"app"})))
	appReport(t, conflict, before, "duplicate_tool")

	// A valid declaration on a malformed tool must not leak into the summary.
	next["annotations"] = object{"readOnlyHint": privateNote}
	r := appReport(t, captureJSON(appListing(old, next)), before, "invalid_tool")
	require.Equal(t, object{"old": []any{"model"}}, r["tool_visibility"])
}

func TestInventoryToolVisibilityRequested(t *testing.T) {
	win := strings.Replace(callWindow(
		callRequest(1, "1", "publish"), callResponse(1, "1", "rpc_error"),
		callRequest(1, "2", "publish"), callResponse(1, "2", "returned")),
		`"version":1`, `"version":1,"protocol_version":"2026-07-28"`, 1)
	snapshot := func(day, audience, extra string) string {
		list := appListing(visibilityTool("publish", []string{audience}),
			visibilityTool("Publish", []string{audience}), visibilityTool(extra, []string{audience}))
		return strings.NewReplacer("10-01", day, `"messages":`, `"transport":"stdio","messages":`).Replace(captureJSON(list))
	}
	old := snapshot("09-30", "app", "unrequested-before")
	now := snapshot("10-01", "model", "later")
	r := requestedCatalog(t, win, now, old)
	require.Equal(t, 2, r.Requests)
	require.Equal(t, map[string][]string{"publish": {"_meta.ui.visibility"}}, r.Catalog.RequestedDiff.Changed)
	raw, err := json.Marshal(r.Catalog.RequestedDiff)
	require.NoError(t, err)
	var d object
	require.NoError(t, json.Unmarshal(raw, &d))
	require.Equal(t, object{"publish": object{"before": []any{"app"}, "after": []any{"model"}}}, d["tool_visibility_changes"])
	require.Empty(t, d["added"])
	require.Empty(t, d["removed"])
	bad := strings.Replace(now, `["model"]`, `["private-marker"]`, 1)
	partial, err := InventoryCallsWithBaseline(t.Context(), saveCapture(t, win), saveCapture(t, bad), saveCapture(t, old))
	require.NoError(t, err)
	require.True(t, partial.Partial)
	require.Nil(t, partial.Observed.Catalog)
	require.True(t, partial.Observed.CatalogWithheld)
	require.Equal(t, r.Tools, partial.Observed.Tools)
}
