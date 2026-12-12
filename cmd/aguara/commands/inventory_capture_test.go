package commands

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryProtocolExamples(t *testing.T) {
	old := absTestPath("../../../doc/examples/mcp-before.json")
	now := absTestPath("../../../doc/examples/mcp-after.json")
	jsonReport, err := runReport(t, "inventory", "--capture", now, "--compare-to", old, "--format", "json")
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), jsonReport)
	data, err := runReport(t, "inventory", "--capture", now, "--compare-to", old)
	require.NoError(t, err)
	for _, want := range []string{"Added: publish", "Changed: search (inputSchema, _meta.ui.resourceUri)", "2026-07-28", "HTTP header parameters: 2 (1 sensitive name", "MCP App", "skills", "private"} {
		require.Contains(t, string(data), want)
	}
	for _, secret := range []string{"accessToken", "ui://", "Mcp-Param-", "sample.invalid"} {
		require.NotContains(t, string(data), secret)
		require.NotContains(t, string(jsonReport), secret)
	}
}

func TestInventoryAnnotationDiffCLI(t *testing.T) {
	dir := t.TempDir()
	before := `{"client":"codex","server":"reports","scope":"demo","access_profile":"reader",
		"captured_at":"2026-12-01T00:00:00Z","messages":[
		{"jsonrpc":"2.0","id":1,"method":"tools/list"},
		{"jsonrpc":"2.0","id":1,"result":{"tools":[
			{"name":"read","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"}},
			{"name":"report","annotations":{"openWorldHint":false},"inputSchema":{"type":"object"}}
		]}}]}`
	after := strings.NewReplacer("12-01", "12-02",
		`"readOnlyHint":true`, `"readOnlyHint":true,"idempotentHint":false`,
		`"openWorldHint":false`, `"title":"private-marker"`).Replace(before)
	mixed := strings.Replace(after, `"type":"object"`, `"type":"object","properties":{}`, 1)
	writeFiles(t, dir, map[string]string{"before.json": before, "after.json": after, "mixed.json": mixed})
	compare := func(file, format string) string {
		t.Helper()
		b, err := runReport(t, "inventory", "--capture", filepath.Join(dir, file),
			"--compare-to", filepath.Join(dir, "before.json"), "--format", format)
		require.NoError(t, err)
		require.NotContains(t, string(b), "private-marker")
		if format == "json" {
			requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), b)
		}
		return string(b)
	}
	text := compare("after.json", "terminal")
	require.NotContains(t, text, "Changed: read")
	require.Contains(t, text, "Changed: report (annotations)")
	require.Contains(t, text, "openWorldHint: false -> true (default)")
	require.Contains(t, text, "Equivalent annotations: read")
	require.Contains(t, compare("mixed.json", "terminal"), "Changed: read (inputSchema)")
	data := compare("mixed.json", "json")
	require.Contains(t, data, `"equivalent_annotations":`)
	require.Contains(t, data, `"before": "false"`)
	require.Contains(t, data, `"after": "default_true"`)
}

func TestInventoryCaptureCLI(t *testing.T) {
	dir := t.TempDir()
	first := `{
	  "client":"claude-code","server":"reports","scope":"demo","access_profile":"reader",
	  "captured_at":"2026-12-01T00:00:00Z",
	  "messages":[
	    {"jsonrpc":"2.0","id":1,"method":"tools/list"},
	    {"jsonrpc":"2.0","id":1,"result":{"tools":[
	     {"name":"read","description":"private-marker","inputSchema":{"type":"object"}},
	     {"name":"draft","inputSchema":{"type":"object"}}
	    ]}}
	  ]}`
	next := strings.NewReplacer("12-01", "12-02", "draft", "post", "private-marker", "private-marker-2").Replace(first)
	partial := strings.Replace(next, `"tools":[`, `"nextCursor":"private-marker","tools":[`, 1)
	writeFiles(t, dir, map[string]string{"previous.json": first, "current.json": next, "partial.json": partial})
	prev, cur, part := filepath.Join(dir, "previous.json"), filepath.Join(dir, "current.json"), filepath.Join(dir, "partial.json")
	schema := absTestPath("../../../schema/inventory-report.schema.json")
	t.Setenv("HOME", dir)
	writeFiles(t, dir, map[string]string{".claude.json": `{"mcpServers":{"not-in-this-report":{"command":"reader"}}}`})
	for _, format := range []string{"json", "terminal"} {
		data, err := runReport(t, "inventory", "--capture", cur, "--compare-to", prev, "--format", format)
		require.NoError(t, err)
		value := string(data)
		for _, secret := range []string{"private-marker", "not-in-this-report", dir} {
			require.NotContains(t, value, secret)
		}
		if format == "json" {
			requireNoUndocumented(t, schema, data)
			require.Contains(t, value, `"sources": []`)
			require.Contains(t, value, `"diff":`)
		} else {
			for _, want := range []string{"Advertised", "reports", "Added: post", "Removed: draft", "Changed: read (description)", "No calls"} {
				require.Contains(t, value, want)
			}
		}
	}
	data, err := runReport(t, "inventory", "--capture", part, "--compare-to", prev, "--format", "json")
	require.ErrorContains(t, err, "partial")
	requireNoUndocumented(t, schema, data)
	require.NotContains(t, string(data), `"diff"`)
	require.NotContains(t, string(data), "private-marker")
	require.Contains(t, string(data), "missing_page")
	data, err = runReport(t, "inventory", "--capture", cur, "--format", "json")
	require.NoError(t, err)
	require.NotContains(t, string(data), `"diff"`)
	requireUsageError(t, runCLI(t, "inventory", dir, "--capture", cur))
	requireUsageError(t, runCLI(t, "inventory", "--compare-to", prev))
	requireUsageError(t, runCLI(t, "inventory", "--capture="))
	requireUsageError(t, runCLI(t, "inventory", "--capture", cur, "--compare-to="))
	requireUsageError(t, runCLI(t, "inventory", "--capture", cur, "--compare-to", prev, "-o", prev), "overwrite")
	// Flags on the shared command tree must not leak into the default path.
	data, err = runReport(t, "inventory", "--format", "json")
	require.NoError(t, err)
	require.Contains(t, string(data), "not-in-this-report")
	require.NotContains(t, string(data), `"advertised"`)
}
