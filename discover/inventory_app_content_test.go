package discover

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func appHTMLRead(uri, html string, blob bool) string {
	item := appContent(uri, object{})
	if blob {
		delete(item, "text")
		item["blob"] = base64.StdEncoding.EncodeToString([]byte(html))
	} else {
		item["text"] = html
	}
	return appRead(uri, item)
}

func TestInventoryAppContentDiff(t *testing.T) {
	const html = "<html>never-print\nReview</html>"
	list := appListing(appTool("view", appTestURI))
	plain := appHTMLRead(appTestURI, html, false)
	blob := appHTMLRead(appTestURI, html, true)
	edited := appHTMLRead(appTestURI, "<html>never-print\nPublish</html>", true)
	empty := appHTMLRead(appTestURI, "", false)
	caps := func(msg, value string) string {
		return strings.Replace(msg, "clientCapabilities\":{}", "clientCapabilities\":"+value, 1)
	}
	for _, tc := range []struct {
		name, old, now string
		changed        bool
		gap            string
	}{
		{"text to blob", plain, blob, false, ""},
		{"edited blob", plain, edited, true, ""},
		{"edited text", edited, plain, true, ""},
		{"line endings", plain, appHTMLRead(appTestURI, strings.ReplaceAll(html, "\n", "\r\n"), true), false, ""},
		{"meaningful spacing", plain, appHTMLRead(appTestURI, strings.Replace(html, "Review", "  Review", 1), false), true, ""},
		{"missing earlier read", "", plain, false, "missing_before"},
		{"missing current read", plain, "", false, "missing_after"},
		{"empty text", plain, empty, false, "empty_after"},
		{"empty blob", appHTMLRead(appTestURI, "", true), edited, false, "empty_before"},
		{"blank export", appHTMLRead(appTestURI, " \t\n", false), plain, false, "empty_before"},
		{"both omitted", "", "", false, ""},
		{"both empty", empty, empty, false, ""},
		{"client capabilities", plain, caps(edited, "{\"roots\":{}}"), false, "different_client_capabilities"},
		{"same capabilities", caps(plain, "{\"b\":1,\"a\":{}}"), caps(edited, "{\"a\":{},\"b\":1.0}"), true, ""},
		{"same read repeated", plain + "," + blob, edited, true, ""},
		{"partial read first", plain, empty + "," + edited, false, "ambiguous_after"},
		{"partial read last", plain, edited + "," + empty, false, "ambiguous_after"},
		{"partial earlier capture", empty + "," + plain + "," + plain, edited, false, "ambiguous_before"},
		{"all copies empty", plain, empty + "," + empty, false, "empty_after"},
		{"conflict", plain, edited + "," + plain, false, "ambiguous_after"},
		{"conflict reversed", plain, plain + "," + edited, false, "ambiguous_after"},
		{"conflict persists", edited + "," + plain + "," + edited, plain, false, "ambiguous_before"},
		{"different requests", plain, edited + "," + caps(edited, "{\"roots\":{}}"), false, "ambiguous_after"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := func(read string) string {
				if read == "" {
					return captureJSON(list)
				}
				return captureJSON(list, read)
			}
			r := appReport(t, snapshot(tc.now), snapshot(tc.old))
			d := r["diff"].(object)
			want := object{}
			if tc.changed {
				want["view"] = []any{"app.content"}
			}
			require.Equal(t, want, d["changed"])
			if tc.gap != "" {
				require.Equal(t, object{"view": tc.gap}, d["app_content_uncompared"])
			} else {
				require.NotContains(t, d, "app_content_uncompared")
			}
			require.NotContains(t, d, "app_policy_changes")
			out, err := json.Marshal(r)
			require.NoError(t, err)
			require.NotContains(t, string(out), fmt.Sprintf("%x", sha256.Sum256([]byte(html))))
			require.NotContains(t, string(out), base64.StdEncoding.EncodeToString([]byte(html)))
		})
	}
}

func TestInventoryAppContentBinding(t *testing.T) {
	const other = appTestURI + "-other"
	list := appListing(appTool("view", appTestURI), appTool("preview", appTestURI), appTool("export", other))
	original := appHTMLRead(appTestURI, "<html>never-print</html>", false)
	newRead := appHTMLRead(appTestURI, "<html>never-print v2</html>", false)
	unrelated := appHTMLRead(other, "<html>never-print</html>", false)
	before := captureJSON(list, original, unrelated)
	diff := appReport(t, captureJSON(list, unrelated, newRead), before)["diff"].(object)
	require.Equal(t, object{"view": []any{"app.content"}, "preview": []any{"app.content"}}, diff["changed"])
	now := strings.ReplaceAll(captureJSON(list, newRead, unrelated), "panel\"", "moved\"")
	moved := appReport(t, now, before)["diff"].(object)
	require.Equal(t, object{"view": []any{"_meta.ui.resourceUri"}, "preview": []any{"_meta.ui.resourceUri"}}, moved["changed"])
	require.NotContains(t, moved, "app_content_uncompared")

	noMeta := object{"uri": appTestURI, "mimeType": "text/html;profile=mcp-app", "text": "<html>never-print</html>"}
	first := captureJSON(list, appRead(appTestURI, noMeta), unrelated)
	noMeta["text"] = "<html>never-print v2</html>"
	next := captureJSON(list, appRead(appTestURI, noMeta), unrelated)
	require.Equal(t, diff["changed"], appReport(t, next, first)["diff"].(object)["changed"])
	appReport(t, strings.Replace(next, "reader", "other", 1), first, "context_mismatch")
	appReport(t, strings.Replace(next, "text/html;profile=mcp-app", "text/plain", 1), first, "invalid_app_resource")
	appReport(t, strings.Replace(next, "\"tools\":[", "\"nextCursor\":\"next\",\"tools\":[", 1), first, "missing_page")
}

func TestInventoryAppContentIndependentFields(t *testing.T) {
	tool := appTool("view", appTestURI)
	earlier := captureJSON(appListing(tool), appHTMLRead(appTestURI, "<html>never-print</html>", false))
	tool["_meta"].(object)["ui"].(object)["visibility"] = []string{"app"}
	item := appContent(appTestURI, object{"permissions": object{"camera": object{}}})
	item["text"] = "<html>never-print changed</html>"
	later := captureJSON(appListing(tool), appRead(appTestURI, item))
	d := appReport(t, later, earlier)["diff"].(object)
	require.Equal(t, object{"view": []any{"app.permissions", "app.content", "_meta.ui.visibility"}}, d["changed"])
	item["text"] = ""
	d = appReport(t, captureJSON(appListing(tool), appRead(appTestURI, item)), earlier)["diff"].(object)
	require.Equal(t, object{"view": []any{"app.permissions", "_meta.ui.visibility"}}, d["changed"])
	require.Equal(t, object{"view": "empty_after"}, d["app_content_uncompared"])
	require.Contains(t, d, "app_policy_changes")
	require.Contains(t, d, "tool_visibility_changes")
}

func TestInventoryAppContentLegacy(t *testing.T) {
	// An unversioned export has no required per-request client capabilities.
	list := appListing(appTool("view", appTestURI))
	snapshot := func(text string) string {
		msg := appRead(appTestURI, object{"uri": appTestURI, "mimeType": "text/html;profile=mcp-app", "text": text})
		return strings.ReplaceAll(captureJSON(list, msg), `"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`, `"_meta":{}`)
	}
	old := snapshot("<html>never-print</html>")
	now := snapshot("<html>never-print changed</html>")
	r := appReport(t, now, old)
	require.NotContains(t, r, "protocol_version")
	require.Equal(t, object{"view": []any{"app.content"}}, r["diff"].(object)["changed"])
	appReport(t, strings.Replace(now, "13:00:00", "13:00:00.0000000001", 1), old, "catalog_time_uncertain")
}

func TestInventoryAppContentRequested(t *testing.T) {
	win := strings.Replace(callWindow(callRequest(1, "1", "view"), callResponse(1, "1", "rpc_error"),
		callRequest(1, "2", "view"), callResponse(1, "2", "returned")),
		"\"version\":1", "\"version\":1,\"protocol_version\":\"2026-07-28\"", 1)
	list := appListing(appTool("view", appTestURI), appTool("View", appTestURI), appTool("preview", appTestURI))
	snapshot := func(day, html string) string {
		return strings.NewReplacer("10-01", day, "\"messages\":", "\"transport\":\"stdio\",\"messages\":").Replace(
			captureJSON(list, appHTMLRead(appTestURI, html, false)))
	}
	old := snapshot("09-30", "<html>never-print</html>")
	r := requestedCatalog(t, win, snapshot("10-01", "<html>changed</html>"), old)
	require.Equal(t, 2, r.Requests)
	require.Equal(t, map[string][]string{"view": {"app.content"}}, r.Catalog.RequestedDiff.Changed)
	missing := requestedCatalog(t, win, snapshot("10-01", ""), old)
	data, err := json.Marshal(missing.Catalog.RequestedDiff)
	require.NoError(t, err)
	var d object
	require.NoError(t, json.Unmarshal(data, &d))
	require.Empty(t, d["changed"])
	require.Equal(t, object{"view": "empty_after"}, d["app_content_uncompared"])
}
