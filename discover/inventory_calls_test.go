package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	callStart = "2026-10-01T12:00:00Z"
	callTime  = "2026-10-01T12:00:01Z"
	callEnd   = "2026-10-01T12:01:00Z"
)

func callWindow(events ...string) string {
	return `{"version":1,"client":"codex","scope":"project-a","server":"wiki","access_profile":"reader",
		"transport":"stdio","started_at":"` + callStart + `","ended_at":"` + callEnd + `",
		"complete":true,"events":[` + strings.Join(events, ",") + `]}`
}

func callRequest(conn int, id, name string) string {
	return fmt.Sprintf(`{"type":"tools/call","at":%q,"connection":%d,"id":%s,"tool":%q}`, callTime, conn, id, name)
}

func callResponse(conn int, id, outcome string) string {
	return fmt.Sprintf(`{"type":"response","at":%q,"connection":%d,"id":%s,"outcome":%q}`, callTime, conn, id, outcome)
}

func callListing(response string) string {
	return strings.Replace(captureJSON(listRequest, response), `"messages"`, `"transport":"stdio","messages"`, 1)
}

func TestInventoryCallsCorrelatesWithinConnection(t *testing.T) {
	t.Setenv("HOME", "")
	const id = `"private-marker"`
	path := saveCapture(t, callWindow(
		callRequest(1, "1", "search"), callRequest(1, `"1"`, "publish"), callRequest(2, "1", "search"),
		callResponse(2, "1", "tool_error"), callResponse(1, `"1"`, "rpc_error"), callResponse(1, "1", "returned"),
		callRequest(1, id, "search"), callResponse(1, id, "input_required"),
		callRequest(1, "3", "search"), callResponse(1, "3", "task_created"),
	))
	r, err := InventoryCalls(context.Background(), path, "")
	require.NoError(t, err)
	require.Equal(t, "calls", r.Scope)
	require.False(t, r.Partial)
	require.Nil(t, r.Advertised)
	require.Empty(t, r.Sources)
	o := r.Observed
	require.NotNil(t, o)
	require.Equal(t, 5, o.Requests)
	require.Equal(t, []ToolCalls{
		{Name: "publish", Requests: 1, RPCErrors: 1},
		{Name: "search", Requests: 4, Returned: 1, ToolErrors: 1, InputRequired: 1, TasksCreated: 1},
	}, o.Tools)
	require.Nil(t, o.Catalog)
	data, err := json.Marshal(r)
	require.NoError(t, err)
	for _, forbidden := range []string{"private-marker", path, `"id"`, `"connection"`, `"events"`, callTime} {
		require.NotContains(t, string(data), forbidden)
	}
}

func TestInventoryCallsAmbiguousPairs(t *testing.T) {
	req := callRequest(1, "7", "search")
	res := callResponse(1, "7", "returned")
	listing := saveCapture(t, callListing(firstResult))
	for _, tc := range []struct {
		name, issue          string
		events               []string
		unanswered, excluded int
	}{
		{"no response", "missing_response", []string{req}, 1, 0},
		{"orphan", "orphan_response", []string{res}, 0, 1},
		{"wrong connection", "orphan_response", []string{req, callResponse(2, "7", "returned")}, 1, 1},
		{"wrong type", "orphan_response", []string{req, callResponse(1, `"7"`, "returned")}, 1, 1},
		{"before request", "orphan_response", []string{res, req}, 0, 2},
		{"overlap", "ambiguous_id", []string{req, callRequest(1, "7", "publish"), res}, 0, 3},
		{"replayed request", "ambiguous_id", []string{req, res, req}, 0, 3},
		{"replayed exchange", "ambiguous_id", []string{req, res, req, res}, 0, 4},
		{"two outcomes", "ambiguous_id", []string{req, res, callResponse(1, "7", "rpc_error")}, 0, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := append([]string{callRequest(3, "7", "docs"), callResponse(3, "7", "returned")}, tc.events...)
			r, err := InventoryCalls(t.Context(), saveCapture(t, callWindow(events...)), listing)
			require.NoError(t, err)
			require.True(t, r.Partial)
			o := r.Observed
			require.Contains(t, o.Issues, tc.issue)
			require.Nil(t, o.Catalog)
			require.Equal(t, tc.excluded, o.ExcludedEvents)
			require.Equal(t, 1+tc.unanswered, o.Requests)
			want := []ToolCalls{{Name: "docs", Requests: 1, Returned: 1}}
			if tc.unanswered != 0 {
				want = append(want, ToolCalls{Name: "search", Requests: 1, Unanswered: 1})
			}
			require.Equal(t, want, o.Tools)
		})
	}
}

func TestInventoryCallsCatalogWindow(t *testing.T) {
	const changed = `{"type":"notifications/tools/list_changed","at":"2026-10-01T12:00:10Z"}`
	search, reply := callRequest(1, "1", "search"), callResponse(1, "1", "returned")
	events := []string{search, reply, callRequest(1, "2", "publish"), callResponse(1, "2", "rpc_error")}
	body := callWindow(events...)
	listing := callListing(strings.Replace(firstResult, `"tools":[`, `"tools":[{"name":"draft","inputSchema":{"type":"object"}},`, 1))
	compare := func(t *testing.T, body, listing string) *InventoryReport {
		t.Helper()
		r, err := InventoryCalls(t.Context(), saveCapture(t, body), saveCapture(t, listing))
		require.NoError(t, err)
		return r
	}
	r := compare(t, body, listing)
	require.False(t, r.Partial)
	require.Equal(t, &CallCatalog{CapturedAt: callStart, ListedAndRequested: []string{"search"}, ListedWithoutRequest: []string{"draft"}, RequestedNotListed: []string{"publish"}}, r.Observed.Catalog)
	r = compare(t, callWindow(), listing)
	require.False(t, r.Partial)
	require.Equal(t, []string{"draft", "search"}, r.Observed.Catalog.ListedWithoutRequest)
	require.Equal(t, []ToolCalls{}, r.Observed.Tools)
	callsOnly, err := InventoryCalls(t.Context(), saveCapture(t, callWindow(search, reply, changed)), "")
	require.NoError(t, err)
	require.False(t, callsOnly.Partial)
	raw, err := json.Marshal(callsOnly)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"list_changed":true`)
	for _, tc := range []struct{ name, window, catalog, issue string }{
		{"client", body, strings.Replace(listing, "codex", "other", 1), "context_mismatch"},
		{"scope", body, strings.Replace(listing, "project-a", "project-b", 1), "context_mismatch"},
		{"server", body, strings.Replace(listing, "wiki", "private-marker", 1), "context_mismatch"},
		{"profile", body, strings.Replace(listing, "reader", "publisher", 1), "context_mismatch"},
		{"transport", body, strings.Replace(listing, "stdio", "streamable-http", 1), "context_mismatch"},
		{"missing transport", body, strings.Replace(listing, `"transport":"stdio",`, "", 1), "context_mismatch"},
		{"protocol", strings.Replace(body, `"version"`, `"protocol_version":"2026-07-28","version"`, 1), listing, "protocol_mismatch"},
		{"earlier listing", body, strings.Replace(listing, "13:00:00", "12:59:59", 1), "catalog_outside_window"},
		{"later listing", body, strings.Replace(listing, "13:00:00", "13:00:02", 1), "catalog_outside_window"},
		{"truncated time", body, strings.Replace(listing, "13:00:00", "13:00:01.0000000001", 1), "catalog_time_uncertain"},
		{"invalid zone", body, strings.Replace(listing, "+01:00", "+00:60", 1), "catalog_time_uncertain"},
		{"after empty window", callWindow(), strings.Replace(listing, "13:00:00", "13:02:00", 1), "catalog_outside_window"},
		{"incomplete listing", body, callListing(pagedResult()), "partial_catalog"},
		{"dropped events", strings.Replace(body, "true", "false", 1), listing, "incomplete_window"},
		{"notification", callWindow(search, reply, changed), listing, "list_changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := compare(t, tc.window, tc.catalog)
			require.True(t, result.Partial)
			require.Contains(t, result.Observed.Issues, tc.issue)
			require.Nil(t, result.Observed.Catalog)
			require.Nil(t, result.Advertised)
			data, err := json.Marshal(result)
			require.NoError(t, err)
			require.NotContains(t, string(data), "private-marker")
		})
	}
}

func TestInventoryCallsStrictProjection(t *testing.T) {
	const marker = "private-marker"
	req, res := callRequest(1, "7", "search"), callResponse(1, "7", "returned")
	base := callWindow(req, res)
	for _, tc := range []struct{ name, from, to string }{
		{"old version", `"version":1`, `"version":0`},
		{"key case", `"server"`, `"Server"`},
		{"missing window flag", `"complete":true,`, ""},
		{"invalid window flag", `"complete":true`, `"complete":"yes"`},
		{"metadata", `"version"`, `"_meta":"private-marker","version"`},
		{"argument", `"tool":`, `"arguments":{"data":"private-marker"},"tool":`},
		{"result", `"outcome":`, `"content":"private-marker","outcome":`},
		{"dup", `"id":7`, `"id":7,"\u0069d":1`},
		{"null id", `"id":7`, `"id":null`},
		{"non-integer id", `"id":7`, `"id":7.1`},
		{"unsafe number", `"id":7`, `"id":9007199254740992`},
		{"unsafe id", `"id":7`, `"id":"https://private-marker.example/"`},
		{"unsafe id token", `"id":7`, `"id":"ghp_` + strings.Repeat("x", 25) + `"`},
		{"secret label", "reader", "ghp_" + strings.Repeat("x", 25)},
		{"secret name", "search", "ghp_" + strings.Repeat("x", 25)},
		{"id surrogate", `"id":7`, `"id":"\ud800"`},
		{"id plus key", `"id":7`, `"id":7,"token":"private-marker"`},
		{"connection zero", `"connection":1`, `"connection":0`},
		{"invalid version date", `"version"`, `"protocol_version":"private-marker","version"`},
		{"unknown transport", "stdio", "private-marker"},
		{"empty id", `"id":7`, `"id":""`},
		{"malformed event", req, `null`},
		{"numeric outcome", `"returned"`, "2"},
		{"array event type", `"tools/call"`, `["tools/call"]`},
		{"notification with data", req, `{"type":"notifications/tools/list_changed","at":"` + callTime + `","data":"private-marker"}`},
		{"connection token", `"connection":1`, `"connection":"private-marker"`},
		{"missing connection", `"connection":1,`, ""},
		{"tool URI", "search", "https://private-marker.example/"},
		{"control character", "search", `se\u001barch`},
		{"invalid label", "wiki", "private-marker?secret"},
		{"RPC outcome", "returned", "error: private-marker"},
		{"unsupported event", "tools/call", "tools/list"},
		{"wrong direction", `"outcome":"returned"`, `"tool":"search"`},
		{"missing events", `"events"`, `"entries"`},
		{"invalid start", callStart, "unknown"},
		{"excess precision", callStart, "2026-10-01T12:00:00.0000000007Z"},
		{"bad timezone", callStart, "2026-10-01T12:00:00+24:00"},
		{"bad UTC year", callStart, "0000-01-01T00:00:00+01:00"},
		{"time reversed", callEnd, "2026-10-01T11:59:00Z"},
		{"later than end", callTime, "2026-10-01T13:00:00Z"},
		{"earlier than start", callTime, "2026-10-01T11:00:00Z"},
		{"out of order", callTime, "2026-10-01T12:00:10Z"},
		{"trailing input", "]}", "]}{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(base, tc.from, tc.to, 1)
			require.NotEqual(t, base, body)
			r, err := InventoryCalls(t.Context(), saveCapture(t, body), "")
			require.Error(t, err)
			require.Nil(t, r)
			require.NotContains(t, err.Error(), marker)
		})
	}
	dir := t.TempDir()
	original := saveCapture(t, base)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := InventoryCalls(ctx, original, "")
	require.ErrorIs(t, err, context.Canceled)
	link := filepath.Join(dir, marker)
	if os.Symlink(original, link) == nil {
		_, err = InventoryCalls(t.Context(), link, "")
		require.Error(t, err)
		require.NotContains(t, err.Error(), marker)
	}
	for _, path := range []string{dir, saveCapture(t, base+strings.Repeat(" ", 2<<20)), saveCapture(t, callWindow(strings.Repeat(req+",", 4096)+req))} {
		_, err = InventoryCalls(t.Context(), path, "")
		require.Error(t, err)
	}
}

func TestInventoryCallsMaxWindow(t *testing.T) {
	const maxRequests = 2048
	events := make([]string, 0, 2*maxRequests)
	for i := range maxRequests {
		events = append(events, callRequest(1, fmt.Sprint(i), "search"))
	}
	for i := maxRequests - 1; i >= 0; i-- {
		events = append(events, callResponse(1, fmt.Sprint(i), "returned"))
	}
	r, err := InventoryCalls(t.Context(), saveCapture(t, callWindow(events...)), "")
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Equal(t, []ToolCalls{{Name: "search", Requests: maxRequests, Returned: maxRequests}}, r.Observed.Tools)
}

func TestInventoryCallsBoundaries(t *testing.T) {
	const max = "9007199254740991"
	req := strings.Replace(callRequest(1, max, "search"), callTime, "2026-10-01T13:00:00+01:00", 1)
	res := strings.Replace(callResponse(1, max, "returned"), callTime, callEnd, 1)
	input := saveCapture(t, callWindow(req, res))
	cat := saveCapture(t, callListing(firstResult))
	r, err := InventoryCalls(t.Context(), input, cat)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Equal(t, []string{"search"}, r.Observed.Catalog.ListedAndRequested)
	_, err = InventoryCalls(t.Context(), input, saveCapture(t, `{"messages":[{"arguments":"private-marker"}]}`))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private-marker")
}

func TestInventoryCallsIndependentOrder(t *testing.T) {
	// Each connection starts at 1. A string ID also exists on the first.
	// All reply orders must produce the same counts and serialized report.
	requests := []string{callRequest(1, "1", "read"), callRequest(1, `"1"`, "read"), callRequest(2, "1", "update")}
	replies := []string{callResponse(1, "1", "returned"), callResponse(1, `"1"`, "rpc_error"), callResponse(2, "1", "tool_error")}
	var first []byte
	for _, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		events := append(requests, replies[order[0]], replies[order[1]], replies[order[2]])
		r, err := InventoryCalls(t.Context(), saveCapture(t, callWindow(events...)), "")
		require.NoError(t, err)
		require.False(t, r.Partial)
		require.Equal(t, []ToolCalls{
			{Name: "read", Requests: 2, Returned: 1, RPCErrors: 1},
			{Name: "update", Requests: 1, ToolErrors: 1},
		}, r.Observed.Tools)
		data, err := json.Marshal(r)
		require.NoError(t, err)
		if first == nil {
			first = data
		}
		require.Equal(t, first, data)
	}
}
