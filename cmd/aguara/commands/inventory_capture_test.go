package commands

import (
	"crypto/sha256"
	"fmt"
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
	require.Contains(t, string(data), "HTTP header mappings added: 2 (1 sensitive name to review)")
	require.Contains(t, string(jsonReport), `"header_mapping_changes"`)
	require.Contains(t, string(data), "List cache scope: private -> public")
	require.Contains(t, string(data), "Check that every caller should see the same list.")
	require.Contains(t, string(jsonReport), `"cache_scope_change"`)
	require.Contains(t, string(data), "Newly advertised capabilities: resources")
	require.Contains(t, string(data), "Newly advertised extensions: skills, tasks")
	require.Contains(t, string(jsonReport), `"discovery_changes"`)
	for _, want := range []string{"Added: publish", "Changed: search (inputSchema, _meta.ui.resourceUri)", "2026-07-28", "HTTP header parameters: 2 (1 sensitive name", "MCP App", "skills", "private"} {
		require.Contains(t, string(data), want)
	}
	for _, secret := range []string{"accessToken", "Region", "x-mcp-header", "ui://", "Mcp-Param-", "sample.invalid"} {
		require.NotContains(t, string(data), secret)
		require.NotContains(t, string(jsonReport), secret)
	}
}

func TestInventoryDiscoveryCLI(t *testing.T) {
	dir := t.TempDir()
	const request = `{"jsonrpc":"2.0","id":1,"method":"prompts/list","params":{"_meta":{
		"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	const list = request + `,{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","prompts":[]}}`
	const start = `{"client":"demo","server":"docs","scope":"team","access_profile":"reader","captured_at":"2026-12-01T00:00:00Z","messages":[`
	disco := strings.Replace(request, "prompts/list", "server/discover", 1) + `,
		{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private",
		"supportedVersions":["2026-07-28"],"capabilities":{"prompts":{},"logging":{},"extensions":{"io.modelcontextprotocol/tasks":{}}}}},`
	before := start + disco + list + "]}"
	now := strings.NewReplacer("12-01", "12-02", "logging", "resources", "tasks", "private-marker").Replace(before)
	different := strings.Replace(now, `clientCapabilities":{}`, `clientCapabilities":{"never-print":{}}`, 1)
	missing := strings.Replace(start, "12-01", "12-02", 1) + list + "]}"
	const note = "private-marker: draft the report."
	withNote := func(data, s string) string {
		return strings.Replace(data, `"supportedVersions":`, `"instructions":"`+s+`","supportedVersions":`, 1)
	}
	same := strings.Replace(before, "12-01", "12-02", 1)
	writeFiles(t, dir, map[string]string{
		"old": before, "new": now, "missing": missing, "different": different,
		"prior": withNote(before, note), "same": same, "draft": withNote(same, note),
		"publish": withNote(same, "never-print: publish the report."),
	})
	for _, tc := range []struct{ kind, before, after string }{
		{"added", "old", "draft"},
		{"changed", "prior", "publish"},
		{"removed", "prior", "same"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			args := []string{"inventory", "--capture", filepath.Join(dir, tc.after), "--compare-to", filepath.Join(dir, tc.before)}
			out, err := runReport(t, args...)
			require.NoError(t, err)
			report, err := runReport(t, append(args, "--format", "json")...)
			require.NoError(t, err)
			for _, hidden := range []string{dir, "private-marker", "never-print", fmt.Sprintf("%x", sha256.Sum256([]byte(note)))} {
				require.NotContains(t, string(out)+string(report), hidden)
			}
			require.Contains(t, string(out), "Server instructions: "+tc.kind)
			require.NotContains(t, string(out), "No changes")
			require.NotContains(t, string(out), "Changed:")
			require.Contains(t, string(report), `"instructions": "`+tc.kind+`"`)
			requireNoUndocumented(t, filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json"), report)
		})
	}
	for _, tc := range []struct {
		path, field string
		lines       []string
	}{
		{"new", "discovery_changes", []string{"Capabilities: prompts, resources", "Newly advertised capabilities: resources",
			"Capabilities no longer advertised: logging", "Extensions no longer advertised: tasks"}},
		{"missing", "missing_discovery", []string{"Only one capture includes server/discover"}},
		{"different", "different_client_capabilities", []string{"The client advertised different capabilities"}},
	} {
		args := []string{"inventory", "--capture", filepath.Join(dir, tc.path), "--compare-to", filepath.Join(dir, "old")}
		out, err := runReport(t, args...)
		require.NoError(t, err)
		for _, line := range tc.lines {
			require.Contains(t, string(out), line)
		}
		require.NotContains(t, string(out), "No changes")
		data, err := runReport(t, append(args, "--format", "json")...)
		require.NoError(t, err)
		require.Contains(t, string(data), tc.field)
		requireNoUndocumented(t, filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json"), data)
		for _, secret := range []string{"private-marker", "never-print"} {
			require.NotContains(t, string(data)+string(out), secret)
		}
	}
}

func TestInventoryListCacheScopeCLI(t *testing.T) {
	dir := t.TempDir()
	before := `{"client":"demo","server":"docs","scope":"team","access_profile":"reader",
		"captured_at":"2026-12-01T00:00:00Z","messages":[
		{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
			"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}},
		{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[]}}]}`
	after := strings.NewReplacer("12-01", "12-02", "private", "public").Replace(before)
	writeFiles(t, dir, map[string]string{"before": before, "after": after})
	args := []string{"inventory", "--capture", filepath.Join(dir, "after"), "--compare-to", filepath.Join(dir, "before")}
	out, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(out), "List cache scope: private -> public")
	require.NotContains(t, string(out), "No changes")
	require.NotContains(t, string(out), "Changed:")
	data, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	require.Contains(t, string(data), `"cache_scope_change"`)
	requireNoUndocumented(t, filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json"), data)

	private := strings.NewReplacer("12-02", "12-03", "public", "private", `"ttlMs":0`, `"ttlMs":3600000`).Replace(after)
	writeFiles(t, dir, map[string]string{"private": private})
	out, err = runReport(t, "inventory", "--capture", filepath.Join(dir, "private"), "--compare-to", filepath.Join(dir, "after"))
	require.NoError(t, err)
	require.Contains(t, string(out), "List cache scope: public -> private")
	require.Contains(t, string(out), "Page 1 cache hint: private, 3600000 ms")
	require.NotContains(t, string(out), "every caller")
}

func TestInventoryHeaderMappingCLI(t *testing.T) {
	dir := t.TempDir()
	before := `{"client":"demo","server":"reports","scope":"team","access_profile":"reader",
		"transport":"streamable-http","captured_at":"2026-12-01T00:00:00Z","messages":[
		{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
			"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}},
		{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private",
			"tools":[{"name":"view","inputSchema":{"type":"object","properties":{
				"account":{"type":"string","x-mcp-header":"private-marker"},
				"apiKey":{"type":"string","x-mcp-header":"OldLabel"},
				"password":{"type":"string","x-mcp-header":"OtherLabel"}
			}}}]}}]}`
	after := strings.NewReplacer("12-01", "12-02", "private-marker", "NewLabel",
		`,"x-mcp-header":"OldLabel"`, "", `,"x-mcp-header":"OtherLabel"`, "").Replace(before)
	writeFiles(t, dir, map[string]string{"before": before, "after": after})
	args := []string{"inventory", "--capture", filepath.Join(dir, "after"), "--compare-to", filepath.Join(dir, "before")}
	text, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(text), "HTTP header mappings removed: 2 (2 sensitive names to review)")
	require.Contains(t, string(text), "Parameters mapped to a different HTTP header: 1")
	require.NotContains(t, string(text), "mappings added")
	data, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	for _, marker := range []string{"private-marker", "apiKey", "password", "OldLabel", "NewLabel", "OtherLabel"} {
		require.NotContains(t, string(text), marker)
		require.NotContains(t, string(data), marker)
	}
}

func TestInventoryAppPolicyCLI(t *testing.T) {
	dir := t.TempDir()
	list := `{"client":"codex","server":"docs","scope":"demo","access_profile":"reader",
		"captured_at":"2026-12-01T00:00:00Z","messages":[
		{"jsonrpc":"2.0","id":1,"method":"tools/list"},
		{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"view","inputSchema":{"type":"object"},
			"_meta":{"ui":{"resourceUri":"ui://private-marker/view"}}}]}}`
	read := `,{"jsonrpc":"2.0","id":"app","method":"resources/read","params":{"uri":"ui://private-marker/view"}},
		{"jsonrpc":"2.0","id":"app","result":{"contents":[{"uri":"ui://private-marker/view",
			"mimeType":"text/html;profile=mcp-app","text":"<html>never-print</html>",
			"_meta":{"ui":{"permissions":{"camera":{}},"csp":{"connectDomains":["https://a.invalid"]}}}}]}}`
	before := list + read + "]}"
	after := strings.NewReplacer("12-01", "12-02", "camera", "microphone", "a.invalid", "b.invalid").Replace(before)
	writeFiles(t, dir, map[string]string{
		"before": before, "after": after, "missing": strings.Replace(list, "12-01", "12-02", 1) + "]}",
		"bad": strings.Replace(after, `"microphone":{}`, `"microphone":true`, 1),
	})
	compare := func(name, format string) string {
		t.Helper()
		b, err := runReport(t, "inventory", "--capture", filepath.Join(dir, name),
			"--compare-to", filepath.Join(dir, "before"), "--format", format)
		if name == "bad" {
			require.ErrorContains(t, err, "partial")
		} else {
			require.NoError(t, err)
		}
		if format == "json" {
			requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), b)
		}
		for _, hidden := range []string{"private-marker", "never-print", "ui://", ".invalid", dir} {
			require.NotContains(t, string(b), hidden)
		}
		return string(b)
	}
	out := compare("after", "terminal")
	for _, want := range []string{"MCP App", "Requested permissions: microphone", "CSP entries: connectDomains=1",
		"Changed: view (app.permissions, app.csp)", "New permission requests: microphone", "No longer requested: camera",
		"CSP lists changed: connectDomains"} {
		require.Contains(t, out, want)
	}
	data := compare("after", "json")
	require.Contains(t, data, `"schema_version": "1.12"`)
	require.Contains(t, data, `"app_policy_changes"`)
	require.Contains(t, data, `"app_policies"`)
	out = compare("missing", "terminal")
	require.Contains(t, out, "App policy not compared: view")
	require.NotContains(t, out, "No longer requested")
	require.Contains(t, compare("missing", "json"), `"app_policy_uncompared"`)
	require.NotContains(t, compare("bad", "json"), `"diff"`)
	require.Contains(t, compare("bad", "terminal"), "invalid app policy")
}

func TestInventoryAppPolicyExamples(t *testing.T) {
	old := absTestPath("../../../doc/examples/mcp-app-before.json")
	now := absTestPath("../../../doc/examples/mcp-app-after.json")
	b, err := runReport(t, "inventory", "--capture", now, "--compare-to", old)
	require.NoError(t, err)
	require.Contains(t, string(b), "Changed: view (app.permissions, app.csp)\n    New permission requests: microphone\n    CSP lists changed: connectDomains")
	require.NotContains(t, string(b), "example.invalid")
	require.NotContains(t, string(b), "ui://")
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
