//go:build js && wasm

package main

import (
	"encoding/json"
	"os"
	"strings"
	"syscall/js"
	"testing"

	"github.com/garagon/aguara"
	"github.com/stretchr/testify/require"
)

func TestClassifyBundlePathsBrowser(t *testing.T) {
	data, err := os.ReadFile("testdata/bundle-paths.json")
	require.NoError(t, err)
	var cases []struct{ Path, Kind string }
	require.NoError(t, json.Unmarshal(data, &cases))
	paths, kinds := make([]any, len(cases)), make([]string, len(cases))
	for i, tc := range cases {
		paths[i], kinds[i] = tc.Path, tc.Kind
	}
	browserScanner = scannerCache{}
	call := func(values ...js.Value) any { return classifyBundlePaths(js.Undefined(), values) }
	input := js.ValueOf(paths)
	raw, ok := call(input).(string)
	require.True(t, ok)
	expected, err := json.Marshal(kinds)
	require.NoError(t, err)
	require.JSONEq(t, string(expected), raw)
	require.Equal(t, paths[0], input.Index(0).String())
	require.Nil(t, browserScanner.scanner, "path selection must not compile or scan")

	array := js.Global().Get("Array")
	obj := js.Global().Get("Object")
	getter := js.FuncOf(func(js.Value, []js.Value) any {
		t.Error("called a getter during path classification")
		return "private"
	})
	defer getter.Release()
	accessor := obj.Call("defineProperty", array.New(1), 0, map[string]any{"get": getter})
	inherited := obj.Call("setPrototypeOf", array.New(1), js.ValueOf([]any{"private"}))
	lone := js.Global().Get("String").Call("fromCharCode", 0xd800)
	for _, args := range [][]js.Value{
		nil, {input, input}, {js.Null()}, {js.ValueOf("private")}, {array.New()}, {array.New(1)},
		{array.New(aguara.MaxBundleFiles + 1)}, {accessor}, {inherited}, {js.ValueOf([]any{lone})},
		{js.ValueOf([]any{"SKILL.md", 1})}, {js.ValueOf([]any{map[string]any{"path": "private"}})},
		{js.ValueOf([]any{"SKILL.md", "../private"})}, {js.ValueOf([]any{"private", "PRIVATE"})},
		{js.ValueOf([]any{strings.Repeat("é", aguara.MaxBundlePathBytes/2+1)})},
	} {
		v, ok := call(args...).(js.Value)
		require.True(t, ok && v.InstanceOf(js.Global().Get("Error")))
		require.Equal(t, aguara.ErrInvalidBundle.Error(), v.Get("message").String())
	}
	require.Nil(t, browserScanner.scanner)
}
