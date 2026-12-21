package discover

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func requestedCatalog(t *testing.T, window, current, previous string) *ObservedCalls {
	t.Helper()
	r, err := InventoryCallsWithBaseline(t.Context(), saveCapture(t, window), saveCapture(t, current), saveCapture(t, previous))
	require.NoError(t, err)
	require.NotNil(t, r.Observed)
	require.False(t, r.Partial, r.Observed.Issues)
	require.NotNil(t, r.Observed.Catalog)
	require.NotNil(t, r.Observed.Catalog.RequestedDiff)
	require.Nil(t, r.Advertised)
	require.Nil(t, r.Instructions)
	data, err := json.Marshal(r)
	require.NoError(t, err)
	for _, marker := range []string{"private-marker", "never-print", "ui://", "https://", "sha256:", "unrequested-before"} {
		require.NotContains(t, string(data), marker)
	}
	return r.Observed
}

func TestInventoryCallsRequestedDiff(t *testing.T) {
	list := func(tools string) string {
		return callListing(`{"jsonrpc":"2.0","id":1,"result":{"tools":[` + tools + `]}}`)
	}
	earlier := list(`
		{"name":"unrequested-before","inputSchema":{"type":"object"}},
		{"name":"export","inputSchema":{"type":"object"}},
		{"name":"edit","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
		{"name":"lookup","inputSchema":{"type":"object"}}
	`)
	earlier = strings.Replace(earlier, "10-01", "09-30", 1)
	now := list(`
		{"name":"edit","inputSchema":{"type":"object"},"description":"private-marker"},
		{"name":"post","inputSchema":{"type":"object"}},
		{"name":"approve","inputSchema":{"type":"object"}},
		{"name":"lookup","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}},
		{"name":"unrequested-now","inputSchema":{"type":"object"}}
	`)
	// Repeated attempts, an RPC error and a case-sensitive name absent
	// from both catalogs all still count as requests.
	window := callWindow(
		callRequest(1, "1", "post"), callResponse(1, "1", "returned"),
		callRequest(1, "2", "edit"), callResponse(1, "2", "input_required"),
		callRequest(1, "3", "export"), callResponse(1, "3", "rpc_error"),
		callRequest(1, "4", "approve"), callResponse(1, "4", "task_created"),
		callRequest(2, "1", "post"), callResponse(2, "1", "tool_error"),
		callRequest(2, "2", "lookup"), callResponse(2, "2", "returned"),
		callRequest(2, "3", "Export"), callResponse(2, "3", "rpc_error"),
	)
	got := requestedCatalog(t, window, now, earlier)
	require.Equal(t, 7, got.Requests)
	require.Equal(t, []string{"Export", "export"}, got.Catalog.RequestedNotListed)
	require.Equal(t, []string{"unrequested-now"}, got.Catalog.ListedWithoutRequest)
	require.Equal(t, []string{"approve", "edit", "lookup", "post"}, got.Catalog.ListedAndRequested)
	d := got.Catalog.RequestedDiff
	require.Equal(t, "2026-09-30T12:00:00Z", d.ComparedTo)
	require.Equal(t, []string{"approve", "post"}, d.Added)
	require.Equal(t, []string{"export"}, d.Removed)
	require.Equal(t, map[string][]string{"edit": {"description", "annotations"}}, d.Changed)
	require.Equal(t, []string{"lookup"}, d.EquivalentAnnotations)
	require.Contains(t, d.HintChanges["edit"], ToolHintChange{Hint: "readOnlyHint", Before: "true", After: "default_false"})

	// A valid comparison with no requests is distinct from no comparison.
	empty := requestedCatalog(t, callWindow(), now, earlier)
	require.Equal(t, &CatalogDiff{ComparedTo: d.ComparedTo, Added: []string{}, Removed: []string{}, Changed: map[string][]string{}}, empty.Catalog.RequestedDiff)
	single, err := InventoryCalls(t.Context(), saveCapture(t, window), saveCapture(t, now))
	require.NoError(t, err)
	got.Catalog.RequestedDiff = nil
	require.Equal(t, single.Observed, got, "a baseline cannot alter the call totals or current listing")
}

// Each name is absent or has one of two definitions in each listing, and
// may or may not be requested. Exercise all (3 x 3 x 2)^2 combinations.
func TestInventoryCallsRequestedDiffMatrix(t *testing.T) {
	names := []string{"Export", "export"}
	listings := make([][2]string, 9)
	for i := range listings {
		var entries []string
		for j, state := range []int{i / 3, i % 3} {
			if state > 0 {
				entries = append(entries, fmt.Sprintf(`{"name":%q,"description":"v%d","inputSchema":{"type":"object"}}`, names[j], state))
			}
		}
		result := `{"jsonrpc":"2.0","id":1,"result":{"tools":[` + strings.Join(entries, ",") + `]}}`
		body := callListing(result)
		listings[i] = [2]string{saveCapture(t, strings.Replace(body, "10-01", "09-30", 1)), saveCapture(t, body)}
	}
	for mask := range 4 {
		var events []string
		for i, name := range names {
			if mask&(1<<i) != 0 {
				events = append(events, callRequest(i+1, "1", name), callResponse(i+1, "1", "returned"))
			}
		}
		calls := saveCapture(t, callWindow(events...))
		for from, old := range listings {
			for to, now := range listings {
				r, err := InventoryCallsWithBaseline(t.Context(), calls, now[1], old[0])
				require.NoError(t, err)
				require.False(t, r.Partial)
				want := &CatalogDiff{ComparedTo: "2026-09-30T12:00:00Z", Added: []string{}, Removed: []string{}, Changed: map[string][]string{}}
				for i, divisor := range []int{3, 1} {
					a, b := from/divisor%3, to/divisor%3
					if mask&(1<<i) == 0 || a == b {
						continue
					}
					switch {
					case a == 0:
						want.Added = append(want.Added, names[i])
					case b == 0:
						want.Removed = append(want.Removed, names[i])
					default:
						want.Changed[names[i]] = []string{"description"}
					}
				}
				require.Equal(t, want, r.Observed.Catalog.RequestedDiff, "before %d, after %d, requests %d", from, to, mask)
			}
		}
	}
}

func TestInventoryCallsRequestedDiffApps(t *testing.T) {
	win := strings.Replace(callWindow(callRequest(1, "1", "view"), callResponse(1, "1", "returned")),
		`"version":1`, `"version":1,"protocol_version":"2026-07-28"`, 1)
	list := appListing(appTool("view", appTestURI), appTool("other", appTestURI))
	snapshot := func(day, permission, dest string) string {
		msgs := []string{list}
		if permission != "" {
			ui := object{"permissions": object{permission: object{}}, "csp": object{"connectDomains": []string{dest}}}
			msgs = append(msgs, appRead(appTestURI, appContent(appTestURI, ui)))
		}
		return strings.NewReplacer("10-01", day, `"messages":`, `"transport":"stdio","messages":`).Replace(captureJSON(msgs...))
	}
	before := snapshot("09-30", "camera", "https://one.invalid")
	now := snapshot("10-01", "microphone", "https://two.invalid")
	d := requestedCatalog(t, win, now, before).Catalog.RequestedDiff
	require.Equal(t, map[string][]string{"view": {"app.permissions", "app.csp"}}, d.Changed)
	require.Equal(t, map[string]AppPolicyChange{"view": {
		PermissionsAdded: []string{"microphone"}, PermissionsRemoved: []string{"camera"}, CSPChanged: []string{"connectDomains"},
	}}, d.AppPolicyChanges)
	missing := requestedCatalog(t, win, snapshot("10-01", "", ""), before).Catalog.RequestedDiff
	require.Empty(t, missing.Changed)
	require.Equal(t, []string{"view"}, missing.AppPolicyUncompared)
	renamed := requestedCatalog(t, win, strings.ReplaceAll(now, appTestURI, appTestURI+"2"), before).Catalog.RequestedDiff
	require.Equal(t, map[string][]string{"view": {appReference}}, renamed.Changed)
	require.Empty(t, renamed.AppPolicyChanges)
}

func TestInventoryCallsRequestedDiffGuards(t *testing.T) {
	current := callListing(firstResult)
	earlier := strings.Replace(current, "10-01", "09-30", 1)
	req, reply := callRequest(1, "1", "search"), callResponse(1, "1", "returned")
	window := callWindow(req, reply)
	notice := `{"type":"notifications/tools/list_changed","at":"` + callTime + `"}`
	partial := strings.Replace(earlier, firstResult, pagedResult(), 1)
	invalidOther := strings.Replace(earlier, `"tools":[`, `"tools":[{"name":"other","inputSchema":null},`, 1)
	prompts := strings.NewReplacer("tools/list", "prompts/list", `"tools":[`, `"prompts":[`).Replace(earlier)
	for _, tc := range []struct {
		name, calls, now, before, issue string
	}{
		{"different client", window, current, strings.Replace(earlier, "codex", "other", 1), "context_mismatch"},
		{"different server", window, current, strings.Replace(earlier, "wiki", "other", 1), "context_mismatch"},
		{"different scope", window, current, strings.Replace(earlier, "project-a", "other", 1), "context_mismatch"},
		{"different profile", window, current, strings.Replace(earlier, "reader", "other", 1), "context_mismatch"},
		{"different transport", window, current, strings.Replace(earlier, "stdio", "streamable-http", 1), "context_mismatch"},
		{"different protocol", window, current, strings.Replace(earlier, listRequest+","+firstResult, appListing(appTool("search", appTestURI)), 1), "protocol_mismatch"},
		{"prompt baseline", window, current, prompts, "catalog_kind_mismatch"},
		{"partial baseline", window, current, partial, "partial_baseline"},
		{"unrequested but invalid", window, current, invalidOther, "partial_baseline"},
		{"coincident baseline", window, current, current, "capture_order"},
		{"newer baseline", window, current, strings.Replace(current, "10-01", "10-02", 1), "capture_order"},
		{"baseline precision", window, current, strings.Replace(earlier, "13:00:00", "13:00:00.0000000001", 1), "catalog_time_uncertain"},
		{"baseline zone", window, current, strings.Replace(earlier, "+01:00", "+24:00", 1), "catalog_time_uncertain"},
		{"partial current", window, callListing(pagedResult()), earlier, "partial_catalog"},
		{"current after request", window, strings.Replace(current, "13:00:00", "13:00:02", 1), earlier, "catalog_outside_window"},
		{"listing changed", callWindow(req, reply, notice), current, earlier, "list_changed"},
		{"incomplete window", strings.Replace(window, "true", "false", 1), current, earlier, "incomplete_window"},
		{"unanswered", callWindow(req), current, earlier, "missing_response"},
		{"orphan", callWindow(req, reply, callResponse(2, "2", "returned")), current, earlier, "orphan_response"},
		{"ambiguous", callWindow(req, reply, callRequest(2, "3", "other"), callRequest(2, "3", "other")), current, earlier, "ambiguous_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := InventoryCallsWithBaseline(t.Context(), saveCapture(t, tc.calls), saveCapture(t, tc.now), saveCapture(t, tc.before))
			require.NoError(t, err)
			require.True(t, r.Partial)
			require.Contains(t, r.Observed.Issues, tc.issue)
			require.Equal(t, 1, r.Observed.Requests)
			require.True(t, r.Observed.CatalogWithheld)
			require.Nil(t, r.Observed.Catalog)
			require.Nil(t, r.Advertised)
		})
	}
	path, now := saveCapture(t, window), saveCapture(t, current)
	r, err := InventoryCallsWithBaseline(t.Context(), path, now, saveCapture(t, `{"messages":[{"private-marker":true}]}`))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private-marker")
	require.Nil(t, r)
	r, err = InventoryCallsWithBaseline(t.Context(), path, "", saveCapture(t, earlier))
	require.Error(t, err)
	require.Nil(t, r)
}
