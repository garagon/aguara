//go:build js && wasm

package main

import (
	"context"
	"syscall/js"

	"github.com/garagon/aguara"
	"github.com/garagon/aguara/discover"
)

// aguaraReviewMCPSkillBundles(capture) -> Promise<JSON>
func reviewMCPSkillBundles(_ js.Value, args []js.Value) any {
	if len(args) != 1 {
		return js.Global().Get("Promise").Call("reject", jsError("expected one MCP skill capture"))
	}
	raw, ok := bundleContent(args[0], discover.MaxMCPCaptureBytes)
	if !ok || len(raw) == 0 {
		return js.Global().Get("Promise").Call("reject", jsError("invalid MCP skill capture"))
	}
	return newPromise(func() (any, error) {
		return discover.ReviewMCPSkillBundles(context.Background(), []byte(raw), skillBundleScanner())
	})
}

// aguaraCompareMCPSkillActions(previous, current) -> Promise<JSON>
func compareMCPSkillActions(_ js.Value, args []js.Value) any {
	if len(args) != 2 {
		return js.Global().Get("Promise").Call("reject", jsError("expected two MCP skill captures"))
	}
	var inputs [2]string
	for i, arg := range args {
		raw, ok := bundleContent(arg, discover.MaxMCPCaptureBytes)
		if !ok || len(raw) == 0 {
			return js.Global().Get("Promise").Call("reject", jsError("invalid MCP skill capture"))
		}
		inputs[i] = raw
	}
	return newPromise(func() (any, error) {
		return discover.CompareMCPSkillActions(context.Background(), []byte(inputs[0]), []byte(inputs[1]), skillBundleScanner())
	})
}

// Resolve the scanner only after capture validation. Keep it for the
// duration of this request even if another caller changes the cache.
func skillBundleScanner() discover.SkillBundleScanner {
	var sc *aguara.Scanner
	return func(ctx context.Context, files []aguara.BundleFile) (*aguara.ScanResult, error) {
		if sc == nil {
			var err error
			sc, err = browserScanner.get(scanOptions{})
			if err != nil {
				return nil, err
			}
		}
		return sc.ScanBundle(ctx, files)
	}
}
