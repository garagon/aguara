//go:build js && wasm

package main

import (
	"context"
	"syscall/js"

	"github.com/garagon/aguara/discover"
)

// aguaraCompareMCPToolCatalogs(previous, current[, reference]) -> Promise<JSON>
func compareMCPToolCatalogs(_ js.Value, args []js.Value) any {
	if len(args) < 2 || len(args) > 3 {
		return js.Global().Get("Promise").Call("reject", jsError("expected two or three MCP tool captures"))
	}
	// Copy the caller's selections before returning control to JavaScript.
	// Never infer a reference from fields in an untrusted capture.
	var inputs [3][]byte
	remaining := discover.MaxMCPReviewBytes
	for i, arg := range args {
		raw, ok := bundleContent(arg, min(remaining, discover.MaxMCPCaptureBytes))
		if !ok || len(raw) == 0 {
			return js.Global().Get("Promise").Call("reject", jsError("invalid MCP tool capture"))
		}
		inputs[i] = []byte(raw)
		remaining -= len(raw)
	}
	return newPromise(func() (any, error) {
		return discover.CompareMCPToolCatalogs(context.Background(), inputs[0], inputs[1], inputs[2])
	})
}
