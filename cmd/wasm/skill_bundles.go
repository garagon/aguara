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
	return compareCaptures(args, discover.CompareMCPSkillActions)
}

// aguaraCompareMCPSkillRevisions(previous, current) -> Promise<JSON>
func compareMCPSkillRevisions(_ js.Value, args []js.Value) any {
	return compareCaptures(args, discover.CompareMCPSkillRevisions)
}

func compareCaptures[T any](args []js.Value, compare func(context.Context, []byte, []byte, discover.SkillBundleScanner) (*T, error)) any {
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
		return compare(context.Background(), []byte(inputs[0]), []byte(inputs[1]), skillBundleScanner())
	})
}

// aguaraCompareSkillBundles(previousFiles, currentFiles) -> Promise<JSON>
func compareSkillBundles(_ js.Value, args []js.Value) any {
	return compareSelections(args, discover.CompareSkillBundles)
}

// aguaraCompareSkillRevisions(previousFiles, currentFiles) -> Promise<JSON>
func compareSkillRevisions(_ js.Value, args []js.Value) any {
	return compareSelections(args, discover.CompareSkillRevisions)
}

func compareSelections[T any](args []js.Value, compare func(context.Context, []aguara.BundleFile, []aguara.BundleFile, discover.SkillBundleScanner) (*T, error)) any {
	if len(args) != 2 {
		return js.Global().Get("Promise").Call("reject", jsError("expected two skill bundles"))
	}
	// Copy both selections before returning control to the caller.
	var inputs [2][]aguara.BundleFile
	for i, arg := range args {
		files, ok := bundleFiles(arg)
		if !ok {
			return js.Global().Get("Promise").Call("reject", jsError(aguara.ErrInvalidBundle.Error()))
		}
		inputs[i] = files
	}
	return newPromise(func() (any, error) {
		return compare(context.Background(), inputs[0], inputs[1], skillBundleScanner())
	})
}

// Resolve the scanner only after input validation. Keep it for the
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
