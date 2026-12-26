//go:build js && wasm

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"syscall/js"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReviewMCPApprovalsBrowser(t *testing.T) {
	example := func(file string) string {
		data, err := os.ReadFile("../../doc/examples/" + file)
		require.NoError(t, err)
		return strings.Replace(string(data), "demo-client", "codex", 1)
	}
	const settings = "[mcp_servers.docs-prod]\nurl='https://before.invalid/mcp'\ntools.search.approval_mode='approve'\n"
	input := map[string]any{
		"server": "docs-prod", "settings_scope": "project", "settings_file": ".codex/config.toml",
		"previous_settings": settings, "settings": strings.Replace(settings, "before", "after", 1),
		"previous_catalog": example("mcp-before.json"), "catalog": example("mcp-after.json"), "calls": example("mcp-calls.json"),
	}
	// Only the test owns the association between these synthetic inputs.
	binding := map[string]any{
		"version": 1, "client": "codex", "scope": "docs-team", "access_profile": "reviewer",
		"transport": "streamable-http", "protocol_version": "2026-07-28", "server": input["server"],
		"settings_scope": input["settings_scope"], "settings_file": input["settings_file"],
	}
	for _, key := range []string{"previous_settings", "settings", "previous_catalog", "catalog", "calls"} {
		binding[key+"_sha256"] = fmt.Sprintf("%x", sha256.Sum256([]byte(input[key].(string))))
	}
	data, err := json.Marshal(binding)
	require.NoError(t, err)
	call := func(args ...js.Value) js.Value { return reviewMCPApprovals(js.Undefined(), args).(js.Value) }
	parse := func(pending js.Value) map[string]any {
		r := awaitPromise(t, pending)
		require.False(t, r.rejected, "%v", r.value)
		var report map[string]any
		require.NoError(t, json.Unmarshal([]byte(r.value.String()), &report))
		for _, s := range []string{"before.invalid", "after.invalid", "sha256", `"events"`, `"id"`, `"connection"`, "x-mcp-header"} {
			require.NotContains(t, r.value.String(), s)
		}
		for key, value := range binding {
			if strings.HasSuffix(key, "_sha256") {
				require.NotContains(t, r.value.String(), value)
			}
		}
		return report
	}
	obj := js.ValueOf(input)
	encoder := js.Global().Get("TextEncoder").New()
	calls := encoder.Call("encode", input["calls"])
	proof := encoder.Call("encode", string(data))
	obj.Set("calls", calls)
	pending := call(obj, proof)
	calls.Call("fill", 0)
	proof.Call("fill", 0)
	report := parse(pending)
	require.Equal(t, "compared", report["status"])
	require.Equal(t, []any{map[string]any{
		"tool": "search", "requests": float64(2), "server_changes": []any{"origin"},
		"tool_changes": []any{"inputSchema", "_meta.ui.resourceUri"},
	}}, report["links"])
	observed := report["observed"].(map[string]any)
	require.Equal(t, float64(3), observed["requests"])
	require.Equal(t, []any{"archive"}, observed["catalog"].(map[string]any)["requested_not_listed"])

	obj.Set("calls", input["calls"])
	obj.Set("binding", string(data))
	separate := parse(call(obj))
	require.Equal(t, "missing_binding", separate["reason"])
	require.Equal(t, []any{}, separate["links"])
	require.Equal(t, observed, separate["observed"])
	obj.Set("calls", input["calls"].(string)+"\n")
	require.Equal(t, "revision_mismatch", parse(call(obj, js.ValueOf(string(data))))["reason"])
	inherited := js.Global().Get("Object").Call("create", obj)
	require.True(t, awaitPromise(t, call(inherited)).rejected)
	obj.Set("calls", js.Null())
	require.True(t, awaitPromise(t, call(obj)).rejected)
}
