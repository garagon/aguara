package commands

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/schematest"
)

const callsExample = `{"version":1,"client":"demo-client","server":"docs-prod","scope":"docs-team","access_profile":"reviewer",
	"transport":"streamable-http","protocol_version":"2026-07-28",
	"started_at":"2026-12-02T08:59:59Z","ended_at":"2026-12-02T09:01:00Z","complete":true,
	"events":[
	  {"type":"tools/call","at":"2026-12-02T09:00:01Z","id":"private-marker","connection":1,"tool":"publish"},
	  {"type":"response","at":"2026-12-02T09:00:01Z","id":"private-marker","connection":1,"outcome":"tool_error"}
	]}`

func TestInventoryCallsCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	writeFiles(t, dir, map[string]string{
		"private-marker.json": callsExample,
		"partial.json":        strings.Replace(callsExample, "true", "false", 1),
		"payload.json":        strings.Replace(callsExample, `"outcome":`, `"content":"private-marker","outcome":`, 1),
		".claude.json":        `{"mcpServers":{"home-private":{"command":"cmd"}}}`,
	})
	path := filepath.Join(dir, "private-marker.json")
	catalog := absTestPath("../../../doc/examples/mcp-after.json")
	schema := absTestPath("../../../schema/inventory-report.schema.json")
	for _, format := range []string{"terminal", "json"} {
		raw, err := runReport(t, "inventory", "--calls", path, "--capture", catalog, "--format", format)
		require.NoError(t, err)
		for _, bad := range []string{"private-marker", "home-private", "accessToken", "ui://", "sample.invalid"} {
			require.NotContains(t, string(raw), bad)
		}
		if format == "json" {
			requireNoUndocumented(t, schema, raw)
			var report struct {
				Scope    string
				Observed json.RawMessage
			}
			require.NoError(t, json.Unmarshal(raw, &report))
			require.Equal(t, "calls", report.Scope)
			require.Contains(t, string(report.Observed), `"tool_errors": 1`)
			require.Contains(t, string(report.Observed), `"listed_without_request"`)
			require.NotContains(t, string(raw), `"advertised"`)
		} else {
			for _, want := range []string{"docs-prod", "Requests: 1", "Distinct tools: 1", "publish", "tool errors: 1", "Listed without a request: search"} {
				require.Contains(t, string(raw), want)
			}
		}
		data, err := runReport(t, "inventory", "--calls", filepath.Join(dir, "partial.json"), "--capture", catalog, "--format", format)
		require.ErrorContains(t, err, "partial")
		require.NotContains(t, string(data), "search")
		require.NotContains(t, string(data), "private-marker")
		if format == "json" {
			require.Contains(t, string(data), "incomplete_window")
			require.Contains(t, string(data), `"catalog_withheld": true`)
			requireNoUndocumented(t, schema, data)
		} else {
			require.Contains(t, string(data), "The exporter reported gaps")
			require.Contains(t, string(data), "Catalog comparison withheld")
		}
	}
	raw, err := runReport(t, "inventory", "--calls", path, "--format", "json")
	require.NoError(t, err)
	require.NotContains(t, string(raw), `"catalog"`)
	require.NotContains(t, string(raw), "catalog_withheld")
	out := filepath.Join(dir, "rejected.json")
	err = runCLI(t, "inventory", "--calls", filepath.Join(dir, "payload.json"), "--format", "json", "-o", out)
	requireUsageError(t, err)
	require.NotContains(t, err.Error(), "private-marker")
	require.NoFileExists(t, out)
}

func TestInventoryCallsCLIFlags(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"calls.json": callsExample, "list.json": "{}"})
	path, list := filepath.Join(dir, "calls.json"), filepath.Join(dir, "list.json")
	for _, args := range [][]string{
		{"--calls="}, {"--calls", path, "--capture="}, {"--calls", path, dir},
		{"--calls", path, "--docker-profile", list}, {"--calls", path, "--user-snapshots"},
		{"--calls", path, "--compare-to", list}, {"--calls", path, "--capture", list, "--compare-to", path},
	} {
		requireUsageError(t, runCLI(t, append([]string{"inventory"}, args...)...))
	}
	for _, out := range []string{path, list} {
		requireUsageError(t, runCLI(t, "inventory", "--calls", path, "--capture", list, "-o", out), "overwrite")
	}
	alias := filepath.Join(dir, "alias.json")
	if os.Link(path, alias) == nil {
		requireUsageError(t, runCLI(t, "inventory", "--calls", path, "-o", alias), "overwrite")
	}
	for input, want := range map[string]string{path: callsExample, list: "{}"} {
		got, err := os.ReadFile(input)
		require.NoError(t, err)
		require.Equal(t, want, string(got))
	}
}

func TestInventoryCallsDocumentedExample(t *testing.T) {
	calls := absTestPath("../../../doc/examples/mcp-calls.json")
	catalog := absTestPath("../../../doc/examples/mcp-after.json")
	input := schematest.Load(t, absTestPath("../../../schema/mcp-calls.schema.json"))
	data, err := os.ReadFile(calls)
	require.NoError(t, err)
	schematest.Validate(t, input, data)
	schematest.Validate(t, input, []byte(callsExample))
	out, err := runReport(t, "inventory", "--calls", calls, "--capture", catalog)
	require.NoError(t, err)
	for _, line := range []string{"Requests: 3  Distinct tools: 2", "search (2)  returned: 2", "archive (1)  RPC errors: 1", "Listed and requested: search", "Listed without a request: publish", "Requested but not listed: archive"} {
		require.Contains(t, string(out), line)
	}
	for _, bad := range []string{"unused", "unauthorized", "denied", "succeeded"} {
		require.NotContains(t, string(out), bad)
	}
}

func TestInventoryCallsRequestedDiffCLI(t *testing.T) {
	calls := absTestPath("../../../doc/examples/mcp-calls.json")
	current := absTestPath("../../../doc/examples/mcp-after.json")
	previous := absTestPath("../../../doc/examples/mcp-before.json")
	args := []string{"inventory", "--calls", calls, "--capture", current, "--compare-to", previous}
	raw, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
	var report struct {
		SchemaVersion string `json:"schema_version"`
		Observed      struct {
			Catalog map[string]json.RawMessage
		}
	}
	require.NoError(t, json.Unmarshal(raw, &report))
	require.JSONEq(t, `{"compared_to":"2026-12-01T09:00:00Z","added":[],"removed":[],
		"header_mapping_changes":{"search":{"added":{"count":2,"sensitive_names":1}}},
		"changed":{"search":["inputSchema","_meta.ui.resourceUri"]}}`, string(report.Observed.Catalog["requested_diff"]))
	require.Equal(t, "1.10", report.SchemaVersion)
	require.JSONEq(t, `["publish"]`, string(report.Observed.Catalog["listed_without_request"]))
	require.JSONEq(t, `["archive"]`, string(report.Observed.Catalog["requested_not_listed"]))

	out, err := runReport(t, args...)
	require.NoError(t, err)
	for _, line := range []string{
		"search (2)  returned: 2", "archive (1)  RPC errors: 1",
		"Listed without a request: publish", "Requested but not listed: archive",
		"Requested tools compared with 2026-12-01T09:00:00Z",
		"Changed: search (inputSchema, _meta.ui.resourceUri)",
		"HTTP header mappings added: 2 (1 sensitive name to review)",
	} {
		require.Contains(t, string(out), line)
	}
	for _, bad := range []string{"List cache scope", "cache_scope_change", "Added: publish", "Removed: archive", "accessToken", "Region", "x-mcp-header", "ui://", "sample.invalid", previous} {
		require.NotContains(t, string(out), bad)
		require.NotContains(t, string(raw), bad)
	}
	// An RPC or tool error still records a request. It does not imply success.
	win := filepath.Join(t.TempDir(), "calls.json")
	require.NoError(t, os.WriteFile(win, []byte(callsExample), 0600))
	out, err = runReport(t, "inventory", "--calls", win, "--capture", current, "--compare-to", previous)
	require.NoError(t, err)
	require.Contains(t, string(out), "publish (1)  tool errors: 1")
	require.Contains(t, string(out), "Newly listed: publish")
	require.NotContains(t, string(out), "Changed: search")
	require.NotContains(t, string(out), "HTTP header mappings")
	require.NotContains(t, string(out), "private-marker")
}

func TestInventoryCallsRequestedDiffLabels(t *testing.T) {
	dir := t.TempDir()
	current := absTestPath("../../../doc/examples/mcp-after.json")
	previous := absTestPath("../../../doc/examples/mcp-before.json")
	old, err := os.ReadFile(previous)
	require.NoError(t, err)
	noTools := strings.ReplaceAll(string(old), "2026-12-01", "2026-12-02")
	noTools = strings.Replace(noTools, `"search"`, `"other"`, 1)
	listing := filepath.Join(dir, "listing.json")
	require.NoError(t, os.WriteFile(listing, []byte(noTools), 0600))
	empty := callsExample[:strings.Index(callsExample, `"events":[`)] + `"events":[]}`
	for _, tc := range []struct{ name, events, capture, want string }{
		{"empty", empty, current, "No tool requests in this window."},
		{"neither", strings.Replace(callsExample, "publish", "unknown", 1), current, "No requested names in either listing."},
		{"removed", strings.Replace(callsExample, "publish", "search", 1), listing, "No longer listed: search"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			win := filepath.Join(t.TempDir(), "calls.json")
			require.NoError(t, os.WriteFile(win, []byte(tc.events), 0600))
			out, err := runReport(t, "inventory", "--calls", win, "--capture", tc.capture, "--compare-to", previous)
			require.NoError(t, err)
			require.Contains(t, string(out), tc.want)
			require.NotContains(t, string(out), "No changes")
		})
	}
}

func TestInventoryCallsBaselineGuardsCLI(t *testing.T) {
	dir := t.TempDir()
	source := absTestPath("../../../doc/examples/mcp-before.json")
	data, err := os.ReadFile(source)
	require.NoError(t, err)
	previous := filepath.Join(dir, "before.json")
	current := filepath.Join(dir, "after.json")
	calls := filepath.Join(dir, "calls.json")
	writeFiles(t, dir, map[string]string{
		"before.json": strings.Replace(string(data), "docs-prod", "private-marker", 1),
		"after.json":  strings.Replace(string(data), "2026-12-01", "2026-12-02", 1),
		"calls.json":  callsExample,
	})
	args := []string{"inventory", "--calls", calls, "--capture", current, "--compare-to", previous}
	for _, input := range []string{calls, current, previous} {
		requireUsageError(t, runCLI(t, append(args, "-o", input)...), "overwrite")
	}
	alias := filepath.Join(dir, "alias.json")
	if os.Link(previous, alias) == nil {
		requireUsageError(t, runCLI(t, append(args, "-o", alias)...), "overwrite")
	}
	requireUsageError(t, runCLI(t, "inventory", "--calls", calls, "--capture", current, "--compare-to="))
	for _, format := range []string{"json", "terminal"} {
		out, err := runReport(t, append(args, "--format", format)...)
		require.ErrorContains(t, err, "partial")
		require.NotContains(t, string(out), "private-marker")
		require.NotContains(t, string(out), "search")
		if format == "json" {
			requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), out)
			require.Contains(t, string(out), `"catalog_withheld": true`)
			require.Contains(t, string(out), `"context_mismatch"`)
			require.NotContains(t, string(out), `"catalog":`)
		} else {
			require.Contains(t, string(out), "Catalog comparison withheld")
			require.Contains(t, string(out), "different contexts")
			require.Contains(t, string(out), "publish (1)")
		}
	}
}

func TestInventoryCallsCLIIncomplete(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "window.json")
	body := strings.Replace(callsExample, `"id":"private-marker"`, `"id":42`, 1)
	body = strings.Replace(body, `"events":[`, `"events":[{"type":"notifications/tools/list_changed","at":"2026-12-02T09:00:01Z"},`, 1)
	schematest.Validate(t, schematest.Load(t, absTestPath("../../../schema/mcp-calls.schema.json")), []byte(body))
	writeFiles(t, dir, map[string]string{"window.json": body})
	raw, err := runReport(t, "inventory", "--calls", path, "--format", "json")
	require.ErrorContains(t, err, "partial")
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
	require.NotContains(t, string(raw), "catalog_withheld")
	for _, want := range []string{`"list_changed": true`, `"excluded_events": 1`, `"unanswered": 1`, `"tool_errors": 0`} {
		require.Contains(t, string(raw), want)
	}
	out, err := runReport(t, "inventory", "--calls", path)
	require.ErrorContains(t, err, "partial")
	require.Contains(t, string(out), "no response: 1")
	require.NotContains(t, string(out), "Catalog comparison")
	require.Contains(t, string(out), "list change")
	require.Contains(t, string(out), "excluded: 1")
	require.NotContains(t, string(out), "private-marker")
}

func TestInventoryCallsExplainMissingComparison(t *testing.T) {
	dir := t.TempDir()
	catalog := absTestPath("../../../doc/examples/mcp-after.json")
	for _, tc := range []struct{ key, sub, replacement, want string }{
		{"scope", "docs-team", "other-team", "different contexts"},
		{"protocol", `"protocol_version":"2026-07-28",`, "", "protocol"},
		{"window", "08:59:59", "09:00:01", "first request"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			writeFiles(t, dir, map[string]string{"calls.json": strings.Replace(callsExample, tc.sub, tc.replacement, 1)})
			out, err := runReport(t, "inventory", "--calls", filepath.Join(dir, "calls.json"), "--capture", catalog)
			require.ErrorContains(t, err, "partial")
			require.Contains(t, string(out), tc.want)
			require.Contains(t, string(out), "Catalog comparison withheld")
			require.Contains(t, string(out), "publish (1)")
			require.NotContains(t, string(out), "search")
		})
	}
}
