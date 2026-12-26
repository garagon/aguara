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

func TestInventoryInputRetryCLI(t *testing.T) {
	schemas := filepath.Dir(discoverSchemaPath)
	examples := filepath.Join(filepath.Dir(schemas), "doc", "examples")
	example := filepath.Join(examples, "mcp-input-retry.json")
	current := filepath.Join(examples, "mcp-after.json")
	output := filepath.Join(schemas, "inventory-report.schema.json")
	data, err := os.ReadFile(example)
	require.NoError(t, err)
	schematest.Validate(t, schematest.Load(t, filepath.Join(schemas, "mcp-calls.schema.json")), data)
	args := []string{"inventory", "--calls", example, "--capture", current, "--compare-to", filepath.Join(examples, "mcp-before.json")}
	out, err := runReport(t, args...)
	require.NoError(t, err)
	for _, want := range []string{
		"Requests: 3  Distinct tools: 1", "publish (3)  returned: 1  tool errors: 1  input required: 1",
		"Included retries after a request for input (1)  tool errors: 1", "Newly listed: publish",
	} {
		require.Contains(t, string(out), want)
	}
	raw, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, output, raw)
	require.Contains(t, string(raw), `"schema_version": "1.14"`)
	var result struct {
		Observed struct {
			Tools []struct {
				Retries json.RawMessage `json:"input_retries"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(raw, &result))
	require.Len(t, result.Observed.Tools, 1)
	require.JSONEq(t, `{"requests":1,"returned":0,"tool_errors":1,"rpc_errors":0,
		"input_required":0,"tasks_created":0,"unanswered":0}`, string(result.Observed.Tools[0].Retries))
	require.NotContains(t, string(raw), "retry_of")

	dir := t.TempDir()
	unmatched := strings.Replace(string(data), `"retry_of":1`, `"retry_of":"private-marker"`, 1)
	writeFiles(t, dir, map[string]string{
		"unmatched.json": unmatched,
		"no-link.json":   strings.Replace(string(data), `, "retry_of":1`, "", 1),
		"payload.json":   strings.Replace(string(data), `"retry_of":1`, `"retry_of":1,"requestState":"private-marker"`, 1),
	})
	for _, format := range []string{"terminal", "json"} {
		raw, err := runReport(t, "inventory", "--calls", filepath.Join(dir, "unmatched.json"), "--capture", current, "--format", format)
		require.ErrorContains(t, err, "partial")
		require.NotContains(t, string(raw), "private-marker")
		require.NotContains(t, string(raw), "search")
		if format == "json" {
			requireNoUndocumented(t, output, raw)
			require.Contains(t, string(raw), `"unmatched_input_retry"`)
			require.Contains(t, string(raw), `"catalog_withheld": true`)
			require.NotContains(t, string(raw), "input_retries")
		} else {
			require.Contains(t, string(raw), "Requests: 3")
			require.Contains(t, string(raw), "Catalog comparison withheld.")
			require.Contains(t, string(raw), "no matching earlier request for input")
		}
	}
	raw, err = runReport(t, "inventory", "--calls", filepath.Join(dir, "no-link.json"), "--format", "json")
	require.NoError(t, err)
	require.NotContains(t, string(raw), "input_retries")
	target := filepath.Join(dir, "report.json")
	err = runCLI(t, "inventory", "--calls", filepath.Join(dir, "payload.json"), "--format", "json", "-o", target)
	requireUsageError(t, err)
	require.NotContains(t, err.Error(), "private-marker")
	require.NoFileExists(t, target)
}
