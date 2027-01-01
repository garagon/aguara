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

func TestCompareMCPToolCatalogsBrowser(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("../../doc/examples/" + name)
		require.NoError(t, err)
		return string(b)
	}
	a, b := read("mcp-before.json"), read("mcp-after.json")
	c := strings.Replace(b, "12-02", "12-03", 1)
	call := func(args ...js.Value) js.Value { return compareMCPToolCatalogs(js.Undefined(), args).(js.Value) }
	encoder := js.Global().Get("TextEncoder").New()
	view := func(s string) js.Value { return encoder.Call("encode", "!"+s+"!").Call("subarray", 1, -1) }
	previous, ref := view(b), view(a)
	pending := call(previous, js.ValueOf(c), ref)
	previous.Call("fill", 0)
	ref.Call("fill", 0)
	result := awaitPromise(t, pending)
	require.False(t, result.rejected, "%v", result.value)
	want, err := discover.CompareMCPToolCatalogs(t.Context(), []byte(b), []byte(c), []byte(a))
	require.NoError(t, err)
	data, err := json.Marshal(want)
	require.NoError(t, err)
	require.Equal(t, string(data), result.value.String())
	require.Contains(t, result.value.String(), `"sensitive_names":1`)
	require.Contains(t, result.value.String(), `"search":{"relation":"narrowed"}`)
	require.NotContains(t, result.value.String(), "accessToken")
	require.NotContains(t, result.value.String(), "sample.invalid")
	without := awaitPromise(t, call(js.ValueOf(b), js.ValueOf(c)))
	require.False(t, without.rejected)
	require.NotContains(t, without.value.String(), "reference")
	require.NotContains(t, without.value.String(), "sensitive_names")
	bad := awaitPromise(t, call(js.ValueOf(b), js.ValueOf(c), view("secret")))
	require.False(t, bad.rejected)
	require.Contains(t, bad.value.String(), "invalid_reference")
	require.NotContains(t, bad.value.String(), "secret")
}

func TestCompareMCPToolCatalogsBrowserInput(t *testing.T) {
	ok := js.ValueOf("{}")
	array := js.Global().Get("Uint8Array")
	large := array.New(discover.MaxMCPCaptureBytes)
	for _, args := range [][]js.Value{
		{ok}, {ok, ok, ok, ok}, {ok, ok, js.Null()}, {ok, ok, js.ValueOf("")},
		{ok, ok, array.New(discover.MaxMCPCaptureBytes + 1)}, {large, large, ok},
		{ok, js.Null()}, {ok, ok, js.ValueOf(map[string]any{})},
	} {
		got := awaitPromise(t, compareMCPToolCatalogs(js.Undefined(), args).(js.Value))
		require.True(t, got.rejected)
		require.True(t, got.value.InstanceOf(js.Global().Get("Error")))
		require.Contains(t, got.value.Get("message").String(), "MCP tool capture")
	}
}
