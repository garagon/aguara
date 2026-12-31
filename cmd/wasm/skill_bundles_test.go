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

func TestCompareSkillBundlesBrowser(t *testing.T) {
	call := func(args ...js.Value) promiseResult {
		return awaitPromise(t, compareSkillBundles(js.Undefined(), args).(js.Value))
	}
	entry := map[string]any{"path": "SKILL.md", "content": "Read the summary."}
	valid := js.ValueOf([]any{entry})
	unchanged := call(valid, valid)
	require.False(t, unchanged.rejected)
	require.JSONEq(t, `{"status":"same_inputs"}`, unchanged.value.String())
	extra := js.ValueOf([]any{entry, map[string]any{"path": "private", "content": ""}})
	withheld := call(valid, extra)
	require.False(t, withheld.rejected)
	require.JSONEq(t, `{"status":"withheld","reason":"different_files"}`, withheld.value.String())

	read := false
	getter := js.FuncOf(func(js.Value, []js.Value) any {
		read = true
		return "private"
	})
	defer getter.Release()
	accessor := js.Global().Get("Object").Call("defineProperty", map[string]any{"path": "SKILL.md"}, "content", map[string]any{"get": getter})
	for _, args := range [][]js.Value{
		nil, {valid}, {valid, valid, js.Null()}, {js.Null(), valid}, {valid, js.ValueOf("private")},
		{js.ValueOf([]any{accessor}), valid}, {valid, js.ValueOf([]any{accessor})},
		{valid, js.ValueOf([]any{entry, entry})},
	} {
		got := call(args...)
		require.True(t, got.rejected)
		require.NotContains(t, got.value.String(), "private")
	}
	require.False(t, read)
}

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

func TestCompareSkillRevisionsBrowser(t *testing.T) {
	entry := map[string]any{"path": "SKILL.md", "content": "Review notes."}
	before := js.ValueOf([]any{entry, map[string]any{"path": "hidden.txt", "content": "private"}})
	after := js.ValueOf([]any{map[string]any{"path": "SKILL.md", "content": "Review summary."}})
	pending := compareSkillRevisions(js.Undefined(), []js.Value{before, after}).(js.Value)
	before.Index(0).Set("path", "other.md")
	out := awaitPromise(t, pending)
	require.False(t, out.rejected)
	var pair discover.SkillRevisionComparison
	require.NoError(t, json.Unmarshal([]byte(out.value.String()), &pair))
	require.Equal(t, "compared", pair.Status)
	require.Equal(t, "no_action_evidence", pair.Evidence)
	require.Equal(t, []discover.SkillFileChange{{Before: 1, After: 1}, {Before: 2}}, pair.Changes)
	require.Equal(t, 2, pair.Before.FilesScanned)
	require.Equal(t, 1, pair.After.FilesScanned)
	require.NotContains(t, out.value.String(), "private")
	invalid := js.ValueOf([]any{entry, entry})
	for _, args := range [][]js.Value{nil, {after}, {invalid, after}, {after, invalid}, {after, after, js.Null()}} {
		require.True(t, awaitPromise(t, compareSkillRevisions(js.Undefined(), args).(js.Value)).rejected)
	}
}

func TestCompareSkillRevisionsBrowserPartial(t *testing.T) {
	selection := func(entry, image string) js.Value {
		return js.ValueOf([]any{
			map[string]any{"path": "private.svg", "content": image},
			map[string]any{"path": "SKILL.md", "content": entry},
		})
	}
	before := selection("Local notes.", "first")
	for _, image := range []string{"first", "other"} {
		next := selection("Revised notes.", image)
		pending := compareSkillRevisions(js.Undefined(), []js.Value{before, next}).(js.Value)
		next.Index(0).Set("content", "mutated")
		out := awaitPromise(t, pending)
		require.False(t, out.rejected)
		raw := out.value.String()
		require.NotContains(t, raw, "private")
		require.NotContains(t, raw, image)
		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal([]byte(raw), &fields))
		require.JSONEq(t, `"withheld"`, string(fields["status"]))
		require.JSONEq(t, `"incomplete_scan"`, string(fields["reason"]))
		require.NotContains(t, fields, "evidence")
		require.JSONEq(t, `[{"before":2,"after":2}]`, string(fields["excluded_by_extension"]))
		if image == "first" {
			require.JSONEq(t, `{"evidence":"no_action_evidence"}`, string(fields["partial_comparison"]))
		} else {
			require.NotContains(t, fields, "partial_comparison")
		}
	}
}

func TestCompareMCPSkillRevisionsBrowser(t *testing.T) {
	raw, err := os.ReadFile("../../doc/examples/mcp-skill-bundle.json")
	require.NoError(t, err)
	old := js.ValueOf(string(raw))
	next := js.ValueOf(strings.Replace(string(raw), "2026-12-02", "2026-12-03", 1))
	call := func(args ...js.Value) promiseResult {
		return awaitPromise(t, compareMCPSkillRevisions(js.Undefined(), args).(js.Value))
	}
	require.JSONEq(t, `{"status":"same_inputs"}`, call(old, next).value.String())
	require.JSONEq(t, `{"status":"withheld","reason":"capture_order"}`, call(next, old).value.String())
	require.True(t, call(old).rejected)
	require.True(t, call(old, js.Null()).rejected)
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
