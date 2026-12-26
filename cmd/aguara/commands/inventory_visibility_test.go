package commands

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryToolVisibilityCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	schema := filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json")
	const before = `{"client":"demo","server":"docs","scope":"demo","access_profile":"reader","captured_at":"2026-12-01T00:00:00Z",
		"messages":[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":1,"result":{"tools":[
			{"name":"publish","inputSchema":{"type":"object"},"_meta":{"ui":{"visibility":["app"]}}},
			{"name":"preview","inputSchema":{"type":"object"},"_meta":{"ui":{"resourceUri":"ui://private-marker/panel","visibility":["model"]}}},
			{"name":"empty","inputSchema":{"type":"object"},"_meta":{"ui":{"visibility":[]}}}
		]}}]}`
	after := strings.NewReplacer("12-01", "12-02", `,"_meta":{"ui":{"visibility":["app"]}}`, "").Replace(before)
	writeFiles(t, dir, map[string]string{
		"before": before, "after": after,
		"invalid": strings.Replace(after, `["model"]`, `["never-print"]`, 1),
	})
	for _, format := range []string{"terminal", "json"} {
		for _, file := range []string{"after", "invalid"} {
			out, err := runReport(t, "inventory", "--capture", filepath.Join(dir, file), "--compare-to", filepath.Join(dir, "before"), "--format", format)
			text := string(out)
			for _, hidden := range []string{dir, "private-marker", "never-print", "ui://", "No changes", "granted"} {
				require.NotContains(t, text, hidden)
			}
			if file == "invalid" {
				require.ErrorContains(t, err, "partial")
				require.NotContains(t, text, "Changed:")
				require.NotContains(t, text, `"diff"`)
			} else {
				require.NoError(t, err)
			}
			if format == "json" {
				requireNoUndocumented(t, schema, out)
				if file == "invalid" {
					require.Contains(t, text, "invalid_tool_visibility")
					continue
				}
				var r struct {
					Version    string `json:"schema_version"`
					Advertised struct {
						Visibility json.RawMessage `json:"tool_visibility"`
						Diff       struct {
							Changes json.RawMessage `json:"tool_visibility_changes"`
						}
					}
				}
				require.NoError(t, json.Unmarshal(out, &r))
				require.Equal(t, "1.14", r.Version)
				require.JSONEq(t, `{"preview":["model"],"empty":[]}`, string(r.Advertised.Visibility))
				require.JSONEq(t, `{"publish":{"before":["app"],"after":["model","app"],"after_default":true}}`, string(r.Advertised.Diff.Changes))
				continue
			}
			if file == "invalid" {
				require.Contains(t, text, "invalid tool visibility")
				continue
			}
			for _, line := range []string{
				"Changed: publish (_meta.ui.visibility)",
				"Tool visibility: app -> model, app (default)",
				"Tool visibility: model",
				"Tool visibility: empty list",
			} {
				require.Contains(t, text, line)
			}
		}
	}
}

func TestInventoryToolVisibilityRequestedCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	const old = `{"client":"demo-client","server":"docs-prod","scope":"docs-team","access_profile":"reviewer",
		"captured_at":"2026-12-01T09:00:00Z","transport":"streamable-http","messages":[
		{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
			"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}},
		{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[
			{"name":"publish","inputSchema":{"type":"object"}},
			{"name":"preview","inputSchema":{"type":"object"}}
		]}}]}`
	now := strings.NewReplacer("12-01", "12-02", `"name":`, `"_meta":{"ui":{"visibility":["app"]}},"name":`).Replace(old)
	writeFiles(t, dir, map[string]string{"before": old, "after": now, "calls": callsExample})
	args := []string{"inventory", "--calls", filepath.Join(dir, "calls"), "--capture", filepath.Join(dir, "after"), "--compare-to", filepath.Join(dir, "before")}
	out, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(out), "publish (1)  tool errors: 1")
	require.Contains(t, string(out), "Tool visibility: model, app (default) -> app")
	require.Contains(t, string(out), "Changed: publish (_meta.ui.visibility)")
	require.NotContains(t, string(out), "Changed: preview")
	raw, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json"), raw)
	require.NotContains(t, string(raw), "private-marker")
	require.NotContains(t, string(raw), `"tool_visibility"`)
	var report struct {
		Observed struct {
			Catalog struct {
				Diff json.RawMessage `json:"requested_diff"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(raw, &report))
	require.JSONEq(t, `{"compared_to":"2026-12-01T09:00:00Z","added":[],"removed":[],
		"changed":{"publish":["_meta.ui.visibility"]},
		"tool_visibility_changes":{"publish":{"before":["model","app"],"after":["app"],"before_default":true}}}`, string(report.Observed.Catalog.Diff))
}
