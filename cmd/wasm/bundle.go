//go:build js && wasm

package main

import (
	"context"
	"encoding/json"
	"errors"
	"syscall/js"

	"github.com/garagon/aguara"
	"github.com/garagon/aguara/internal/scanner"
)

// aguaraClassifyBundlePaths([path, ...]) -> JSON string or Error.
func classifyBundlePaths(_ js.Value, args []js.Value) any {
	if len(args) != 1 || !js.Global().Get("Array").Call("isArray", args[0]).Bool() {
		return jsError(aguara.ErrInvalidBundle.Error())
	}
	count := args[0].Length()
	if count <= 0 || count > aguara.MaxBundleFiles {
		return jsError(aguara.ErrInvalidBundle.Error())
	}
	paths := make([]string, count)
	for i := range paths {
		p, ok := bundleText(ownValue(args[0], i), aguara.MaxBundlePathBytes)
		if !ok {
			return jsError(aguara.ErrInvalidBundle.Error())
		}
		paths[i] = p
	}
	kinds, err := aguara.ClassifyBundlePaths(paths)
	if err != nil {
		return jsError(aguara.ErrInvalidBundle.Error())
	}
	b, err := json.Marshal(kinds)
	if err != nil {
		return jsError(err.Error())
	}
	return string(b)
}

// aguaraScanBundle([{path, content}, ...], [options]) -> Promise<JSON>
func scanBundle(_ js.Value, args []js.Value) any {
	if len(args) == 0 {
		return jsError("aguaraScanBundle requires an array of files")
	}
	// Snapshot the selection before returning the Promise. Never retain the
	// caller's mutable array or consult it from the scanning goroutine.
	files, ok := bundleFiles(args[0])
	if !ok || (len(args) > 1 && !args[1].IsNull() && !args[1].IsUndefined() && args[1].Type() != js.TypeObject) {
		return js.Global().Get("Promise").Call("reject", jsError(aguara.ErrInvalidBundle.Error()))
	}
	opts := parseOptions(args, 1)
	return newPromise(func() (any, error) {
		sc, err := browserScanner.get(opts)
		if err != nil {
			return nil, err
		}
		r, err := sc.ScanBundle(context.Background(), files)
		var partial *aguara.IncompleteError
		if errors.As(err, &partial) {
			// JSON preserves complete:false, the failures and the usable findings.
			return partial.Result, nil
		}
		return r, err
	})
}

func bundleFiles(input js.Value) ([]aguara.BundleFile, bool) {
	if !js.Global().Get("Array").Call("isArray", input).Bool() {
		return nil, false
	}
	count := input.Length()
	if count <= 0 || count > aguara.MaxBundleFiles {
		return nil, false
	}
	files := make([]aguara.BundleFile, count)
	entries := make([]js.Value, count)
	for i := range files {
		item := ownValue(input, i)
		if item.Type() != js.TypeObject {
			return nil, false
		}
		path, ok := bundleText(ownValue(item, "path"), aguara.MaxBundlePathBytes)
		if !ok {
			return nil, false
		}
		entries[i], files[i].Path = item, path
	}
	if scanner.ValidateBundlePaths(files) != nil {
		return nil, false
	}
	remaining := aguara.MaxBundleBytes
	for i, item := range entries {
		content, ok := bundleContent(ownValue(item, "content"), min(remaining, aguara.MaxBundleFileBytes))
		if !ok {
			return nil, false
		}
		remaining -= len(content)
		files[i].Content = content
	}
	return files, true
}

// Accept data properties, not sparse entries, inherited values or getters.
func ownValue(obj js.Value, key any) js.Value {
	d := js.Global().Get("Object").Call("getOwnPropertyDescriptor", obj, key)
	if d.IsUndefined() {
		return d
	}
	return d.Get("value")
}

// Uint8Array retains arbitrary file bytes, including a view's offset and length.
func bundleContent(value js.Value, limit int) (string, bool) {
	if value.Type() == js.TypeString {
		return bundleText(value, limit)
	}
	if value.Type() != js.TypeObject || !js.Global().Get("ArrayBuffer").Call("isView", value).Bool() ||
		!value.InstanceOf(js.Global().Get("Uint8Array")) || value.Get("buffer").Get("detached").Truthy() {
		return "", false
	}
	n := value.Length()
	if n < 0 || n > limit {
		return "", false
	}
	if n == 0 {
		return "", true
	}
	content := make([]byte, n)
	if js.CopyBytesToGo(content, value) != n {
		return "", false
	}
	return string(content), true
}

func wellFormedString(value js.Value) bool {
	check := js.Global().Get("String").Get("prototype").Get("isWellFormed")
	return value.Type() == js.TypeString && check.Type() == js.TypeFunction && check.Call("call", value).Bool()
}

// UTF-16 length is a lower bound on UTF-8 bytes. Bound the copy into Go
// and reject lone surrogates before TextEncoder can silently replace them.
func bundleText(value js.Value, limit int) (string, bool) {
	if value.Type() != js.TypeString {
		return "", false
	}
	boxed := js.Global().Get("Object").Invoke(value)
	if boxed.Length() > limit || !wellFormedString(value) {
		return "", false
	}
	s := value.String()
	return s, len(s) <= limit
}
