package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/schematest"
)

func TestInventoryTaskCLI(t *testing.T) {
	schemas := filepath.Dir(discoverSchemaPath)
	examples := filepath.Join(filepath.Dir(schemas), "doc", "examples")
	example := filepath.Join(examples, "mcp-task-status.json")
	catalog := filepath.Join(examples, "mcp-after.json")
	input := schematest.Load(t, filepath.Join(schemas, "mcp-calls.schema.json"))
	output := filepath.Join(schemas, "inventory-report.schema.json")
	data, err := os.ReadFile(example)
	require.NoError(t, err)
	schematest.Validate(t, input, data)
	args := []string{"inventory", "--calls", example, "--capture", catalog}
	out, err := runReport(t, args...)
	require.NoError(t, err)
	for _, want := range []string{"Requests: 1  Distinct tools: 1", "publish (1)  tasks created: 1",
		"Last observed task states: completed with tool error: 1", "Listed and requested: publish"} {
		require.Contains(t, string(out), want)
	}
	for _, unwanted := range []string{"input required:", "working:", "succeeded", "09:00:20"} {
		require.NotContains(t, string(out), unwanted)
	}
	raw, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, output, raw)
	require.Contains(t, string(raw), `"schema_version": "1.13"`)
	require.Contains(t, string(raw), `"completed_with_error": 1`)
	require.Contains(t, string(raw), `"tool_errors": 0`)

	// Don't infer a pending or completed task from creation alone.
	dir := t.TempDir()
	creationOnly := strings.Replace(callsExample, `"tool_error"`, `"task_created"`, 1)
	writeFiles(t, dir, map[string]string{"created.json": creationOnly})
	raw, err = runReport(t, "inventory", "--calls", filepath.Join(dir, "created.json"), "--format", "json")
	require.NoError(t, err)
	requireNoUndocumented(t, output, raw)
	require.Contains(t, string(raw), `"tasks_created": 1`)
	require.NotContains(t, string(raw), "task_states")

	const status = `{"type":"task_status","at":"2026-12-02T09:00:02Z","id":"private-marker","connection":1,"status":"failed"}`
	for _, tc := range []struct{ name, outcome, events, issue, message string }{
		{"unmatched", "returned", status, "unmatched_task_status", "no matching task creation"},
		{"conflict", "task_created", status + "," + strings.Replace(status, "failed", "working", 1), "conflicting_task_status", "conflicting task states"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			body := strings.Replace(callsExample, "tool_error", tc.outcome, 1)
			writeFiles(t, dir, map[string]string{"calls.json": strings.Replace(body, "]}", ","+tc.events+"]}", 1)})
			for _, format := range []string{"json", "terminal"} {
				out, err := runReport(t, "inventory", "--calls", filepath.Join(dir, "calls.json"), "--capture", catalog, "--format", format)
				require.ErrorContains(t, err, "partial")
				require.NotContains(t, string(out), "private-marker")
				require.NotContains(t, string(out), "search")
				if format == "json" {
					requireNoUndocumented(t, output, out)
					require.Contains(t, string(out), tc.issue)
					require.Contains(t, string(out), `"catalog_withheld": true`)
				} else {
					require.Contains(t, string(out), tc.message)
					require.Contains(t, string(out), "Catalog comparison withheld.")
				}
			}
		})
	}
}
