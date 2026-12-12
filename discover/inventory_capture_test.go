package discover

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	listRequest = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	firstResult = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","description":"private-marker","inputSchema":{"type":"object"}}]}}`
	nextRequest = `{"jsonrpc":"2.0","id":"2","method":"tools/list","params":{"cursor":""}}`
	nextResult  = `{"jsonrpc":"2.0","id":"2","result":{"tools":[{"name":"create","inputSchema":{"type":"object"}}]}}`
)

func captureJSON(messages ...string) string {
	return `{"client":"codex","scope":"project-a","server":"wiki","access_profile":"reader","captured_at":"2026-10-01T13:00:00+01:00","messages":[` + strings.Join(messages, ",") + `]}`
}

func saveCapture(t *testing.T, body string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "capture.json")
	require.NoError(t, os.WriteFile(name, []byte(body), 0600))
	return name
}

func pagedResult() string {
	return strings.Replace(firstResult, `"tools":`, `"nextCursor":"","tools":`, 1)
}

func TestInventoryCapture(t *testing.T) {
	t.Setenv("HOME", "")
	source := saveCapture(t, captureJSON(listRequest, pagedResult(), nextRequest, nextResult))
	r, err := InventoryCapture(context.Background(), source, "")
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Empty(t, r.Sources)
	require.Equal(t, "capture", r.Scope)
	require.Equal(t, "2026-10-01T12:00:00Z", r.Advertised.CapturedAt)
	require.Equal(t, 2, r.Advertised.Pages)
	require.Equal(t, []string{"create", "search"}, r.Advertised.Tools)
	require.Nil(t, r.Advertised.Diff)
	data, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(data), "private-marker")
	require.NotContains(t, string(data), source)
}

func TestInventoryCapturePartial(t *testing.T) {
	firstPage := pagedResult()
	change := `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`
	for _, tc := range []struct {
		name     string
		messages []string
		issue    string
		valid    int
	}{
		{"incomplete", []string{listRequest, firstPage}, "missing_page", 1},
		{"incomplete exchange", []string{listRequest}, "missing_response", 0},
		{"response only", []string{firstResult}, "unexpected_message", 0},
		{"call result is not a list", []string{strings.Replace(listRequest, "tools/list", "tools/call", 1), firstResult}, "unexpected_message", 0},
		{"wrong ID type", []string{listRequest, strings.Replace(firstResult, `:1,`, `:"1",`, 1)}, "invalid_response", 0},
		{"error", []string{listRequest, `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"private-marker"}}`}, "invalid_response", 0},
		{"cursor skipped", []string{listRequest, firstPage, listRequest, firstResult}, "cursor_mismatch", 1},
		{"cursor loop", []string{listRequest, firstPage, nextRequest, strings.Replace(nextResult, `"tools":`, `"nextCursor":"","tools":`, 1)}, "cursor_loop", 2},
		{"changed during listing", []string{listRequest, firstPage, change, nextRequest, nextResult}, "list_changed", 1},
		{"changed after listing", []string{listRequest, firstResult, change}, "list_changed", 1},
		{"second catalog", []string{listRequest, firstResult, listRequest, firstResult}, "unexpected_message", 1},
		{"duplicate", []string{listRequest, firstPage, nextRequest, strings.Replace(nextResult, "create", "search", 1)}, "duplicate_tool", 1},
		{"null tools", []string{listRequest, `{"jsonrpc":"2.0","id":1,"result":{"tools":null}}`}, "invalid_response", 0},
		{"missing schema", []string{listRequest, strings.Replace(firstResult, "inputSchema", "InputSchema", 1)}, "invalid_tool", 0},
		{"invalid sibling", []string{listRequest, strings.Replace(firstResult, `"tools":[`, `"tools":[null,`, 1)}, "invalid_tool", 1},
		{"unsafe label", []string{listRequest, strings.Replace(firstResult, "search", "private-marker/endpoint", 1)}, "invalid_tool", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := InventoryCapture(context.Background(), saveCapture(t, captureJSON(tc.messages...)), "")
			require.NoError(t, err)
			require.True(t, r.Partial)
			require.Contains(t, r.Advertised.Issues, tc.issue)
			require.Len(t, r.Advertised.Tools, tc.valid)
			require.Nil(t, r.Advertised.Diff)
		})
	}
}

func TestInventoryCaptureDiff(t *testing.T) {
	before := captureJSON(listRequest, firstResult)
	after := func(body string) string { return strings.Replace(body, "2026-10-01", "2026-10-02", 1) }
	old := saveCapture(t, before)
	compare := func(raw string) *InventoryReport {
		t.Helper()
		r, err := InventoryCapture(context.Background(), saveCapture(t, raw), old)
		require.NoError(t, err)
		return r
	}
	more := after(captureJSON(listRequest, pagedResult(), nextRequest, nextResult))
	r := compare(strings.Replace(more, "private-marker", "new private-marker", 1))
	require.False(t, r.Partial)
	require.Equal(t, []string{"create"}, r.Advertised.Diff.Added)
	require.Empty(t, r.Advertised.Diff.Removed)
	require.Equal(t, []string{"description"}, r.Advertised.Diff.Changed["search"])
	data, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(data), "private-marker")

	d := compare(after(strings.Replace(before, `"inputSchema":{"type":"object"}`, `"inputSchema":{"properties":{},"type":"object"},"outputSchema":{}`, 1))).Advertised.Diff
	require.Equal(t, []string{"inputSchema", "outputSchema"}, d.Changed["search"])
	d = compare(after(strings.Replace(before, `"name":"search","description":"private-marker"`, `"description":"private-marker", "name":"search"`, 1))).Advertised.Diff
	require.NotNil(t, d)
	require.Empty(t, d.Changed)
	r = compare(after(captureJSON(listRequest, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)))
	require.False(t, r.Partial)
	require.Equal(t, []string{"search"}, r.Advertised.Diff.Removed)

	for _, label := range []string{"reader", "codex", "wiki", "project-a"} {
		r = compare(strings.Replace(more, label, "another", 1))
		require.True(t, r.Partial)
		require.Contains(t, r.Advertised.Issues, "context_mismatch")
		require.Nil(t, r.Advertised.Diff)
	}
	require.Contains(t, compare(before).Advertised.Issues, "capture_order")
	require.Nil(t, compare(after(captureJSON(listRequest, pagedResult()))).Advertised.Diff)
	r, err = InventoryCapture(context.Background(), saveCapture(t, more), saveCapture(t, captureJSON(listRequest, pagedResult())))
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Contains(t, r.Advertised.Issues, "partial_baseline")
	require.Nil(t, r.Advertised.Diff)
}

func TestInventoryCaptureRejectsInvalidFiles(t *testing.T) {
	ok := captureJSON(listRequest, firstResult)
	for _, raw := range []string{
		"", "null", "[]", ok + ok, strings.Replace(ok, "reader", "private-marker/unsafe", 1),
		strings.Replace(ok, "captured_at", "timestamp", 1),
		strings.Replace(ok, `"server":`, `"server":"a","\u0073erver":`, 1),
		strings.Replace(ok, `"tools":`, `"tools":[],"tools":`, 1),
		strings.Repeat("[", 90) + strings.Repeat("]", 90), strings.Repeat(" ", (2<<20)+1),
	} {
		_, err := InventoryCapture(context.Background(), saveCapture(t, raw), "")
		require.Error(t, err)
		require.NotContains(t, err.Error(), "private-marker")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := InventoryCapture(ctx, saveCapture(t, ok), "")
	require.ErrorIs(t, err, context.Canceled)
}
