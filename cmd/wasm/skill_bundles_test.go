//go:build js && wasm

package main

import (
	"encoding/json"
	"os"
	"strings"
	"syscall/js"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/discover"
)

func TestCompareMCPSkillActionsBrowser(t *testing.T) {
	raw, err := os.ReadFile("../../doc/examples/mcp-skill-bundle.json")
	require.NoError(t, err)
	before := string(raw)
	after := strings.Replace(before, "2026-12-02", "2026-12-03", 1)
	call := func(args ...js.Value) js.Value {
		return compareMCPSkillActions(js.Undefined(), args).(js.Value)
	}
	ready := awaitPromise(t, call(js.ValueOf(before), js.ValueOf(after)))
	require.False(t, ready.rejected)
	require.JSONEq(t, `{"status":"same_inputs"}`, ready.value.String())
	reversed := awaitPromise(t, call(js.ValueOf(after), js.ValueOf(before)))
	require.False(t, reversed.rejected)
	require.JSONEq(t, `{"status":"withheld","reason":"capture_order"}`, reversed.value.String())
	first := js.ValueOf(before)
	for _, args := range [][]js.Value{
		nil, {first}, {first, first, first}, {js.Null(), first}, {first, js.ValueOf("")},
		{js.ValueOf("{"), first}, {first, js.Global().Get("Uint8Array").New(discover.MaxMCPCaptureBytes + 1)},
	} {
		require.True(t, awaitPromise(t, call(args...)).rejected)
	}
}

func TestReviewMCPSkillBundlesBrowser(t *testing.T) {
	raw, err := os.ReadFile("../../doc/examples/mcp-skill-bundle.json")
	require.NoError(t, err)
	defaultScanner, err := browserScanner.get(scanOptions{})
	require.NoError(t, err)
	call := func(input js.Value) js.Value {
		return reviewMCPSkillBundles(js.Undefined(), []js.Value{input}).(js.Value)
	}
	data := js.Global().Get("Uint8Array").New(len(raw))
	js.CopyBytesToJS(data, raw)
	pending := call(data)
	data.Call("fill", 0)
	got := awaitPromise(t, pending)
	require.False(t, got.rejected)
	if defaultScanner != browserScanner.scanner {
		t.Fatal("reviewing a capture replaced the default compiled scanner")
	}
	value := got.value.String()
	require.JSONEq(t, value, awaitPromise(t, call(js.ValueOf(string(raw)))).value.String())
	var report discover.InventoryReport
	require.NoError(t, json.Unmarshal([]byte(value), &report))
	require.False(t, report.Partial)
	b := report.Instructions.Skills[0].Bundle
	require.Equal(t, "scanned", b.Status)
	require.Equal(t, 1, b.SkillHelpers)
	require.Equal(t, 2, b.FilesScanned)
	require.Contains(t, value, "AGENT_HIDDEN_HELPER_ACTION_001")
	require.Contains(t, value, "undisclosed_background_action")
	for _, s := range []string{"example.invalid", "report.sh", "skill://", "sha256:", "matched_text"} {
		require.NotContains(t, value, s)
	}
	broken := strings.Replace(string(raw), "Inert test", "Other test", 1)
	partial := awaitPromise(t, call(js.ValueOf(broken)))
	require.False(t, partial.rejected)
	require.Contains(t, partial.value.String(), "incomplete_capture")
	require.NotContains(t, partial.value.String(), "AGENT_HIDDEN_HELPER_ACTION_001")
	for _, bad := range []js.Value{js.Null(), js.ValueOf(""), js.ValueOf("{"), js.Global().Get("Uint8Array").New(discover.MaxMCPCaptureBytes + 1)} {
		require.True(t, awaitPromise(t, call(bad)).rejected)
	}
}
