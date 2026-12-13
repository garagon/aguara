package commands

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryInstructionsCLI(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	const first = `{"client":"demo","scope":"team","server":"library","access_profile":"reader","captured_at":"2026-12-02T09:00:00Z","messages":[
		{"jsonrpc":"2.0","id":1,"method":"prompts/list"},
		{"jsonrpc":"2.0","id":1,"result":{"prompts":[{"name":"review","description":"private-marker","arguments":[{"name":"private-marker","required":true}]}]}},
		{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"ask"}},
		{"jsonrpc":"2.0","id":2,"result":{"messages":[{"role":"user","content":{"type":"text","text":"private-marker"}}]}}
	]}`
	second := strings.NewReplacer("12-02", "12-03", `"required":true`, `"required":false`).Replace(first)
	partial := strings.Replace(second, `"prompts":[`, `"nextCursor":"private-marker","prompts":[`, 1)
	writeFiles(t, root, map[string]string{"first": first, "second": second, "partial": partial, ".claude.json": `{"mcpServers":{"never-print":{"command":"never-print"}}}`})
	prev := filepath.Join(root, "first")
	for _, file := range []string{"second", "partial"} {
		path := filepath.Join(root, file)
		for _, format := range []string{"terminal", "json"} {
			raw, err := runReport(t, "inventory", "--capture", path, "--compare-to", prev, "--format", format)
			if file == "partial" {
				require.ErrorContains(t, err, "partial")
			} else {
				require.NoError(t, err)
			}
			text := string(raw)
			for _, v := range []string{"private-marker", "never-print", "Advertised MCP tools", root, `"observed"`, `"advertised"`, `"tools"`} {
				require.NotContains(t, text, v)
			}
			if format == "json" {
				requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
				var out struct {
					Instructions map[string]any `json:"instructions"`
				}
				require.NoError(t, json.Unmarshal(raw, &out))
				require.Equal(t, "prompts", out.Instructions["kind"])
				require.Equal(t, file == "second", out.Instructions["diff"] != nil)
			} else {
				require.Contains(t, text, "MCP prompts")
				if file == "partial" {
					require.Contains(t, text, "partial")
					require.NotContains(t, text, "Removed:")
				} else {
					for _, v := range []string{"review", "0 required", "Received: ask", "Changed: review (arguments)"} {
						require.Contains(t, text, v)
					}
				}
			}
		}
	}
	requireUsageError(t, runCLI(t, "inventory", "--capture", prev, "-o", prev), "overwrite")
}

func TestInventoryInstructionsExamples(t *testing.T) {
	for _, tc := range []struct {
		file     string
		contains []string
	}{
		{"mcp-prompts.json", []string{"MCP prompts", "review", "Arguments: 1 (1 required)"}},
		{"mcp-skills.json", []string{"MCP skills", "review", "SKILL.md verified", "1/2 files match", "dynamic"}},
	} {
		path := absTestPath("../../../doc/examples/" + tc.file)
		raw, err := runReport(t, "inventory", "--capture", path)
		require.NoError(t, err)
		for _, v := range tc.contains {
			require.Contains(t, string(raw), v)
		}
		payload, err := runReport(t, "inventory", "--capture", path, "--format", "json")
		require.NoError(t, err)
		requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), payload)
		for _, v := range []string{"skill://", "sha256:", "Read the checklist", "notes.md", "private-marker"} {
			require.NotContains(t, string(raw), v)
			require.NotContains(t, string(payload), v)
		}

		calls := absTestPath("../../../doc/examples/mcp-calls.json")
		out, err := runReport(t, "inventory", "--calls", calls, "--capture", path)
		require.ErrorContains(t, err, "partial")
		require.Contains(t, string(out), "Catalog comparison withheld")
		require.Contains(t, string(out), "tools/list")
		require.Contains(t, string(out), "Requests: 3  Distinct tools: 2")
		require.NotContains(t, string(out), "Requested but not listed:")
	}
}

func TestInventoryInstructionsEmptyListing(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"empty": `{"client":"demo","scope":"workspace","server":"docs","access_profile":"reader","captured_at":"2026-12-02T09:00:00Z","messages":[
		{"jsonrpc":"2.0","id":1,"method":"prompts/list"},
		{"jsonrpc":"2.0","id":1,"result":{"prompts":[]}}
	]}`})
	raw, err := runReport(t, "inventory", "--capture", filepath.Join(dir, "empty"))
	require.NoError(t, err)
	require.Contains(t, string(raw), "Listed: 0")
	require.NotContains(t, string(raw), "No listing")
}
