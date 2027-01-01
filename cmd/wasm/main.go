//go:build js && wasm

package main

import (
	"context"
	"encoding/json"
	"sync"
	"syscall/js"

	"github.com/garagon/aguara"
)

// Reproducible builds with -buildvcs=false can embed the checkout
// identity at link time without depending on a separate version file.
var buildVersion, buildCommit string

func browserTool(info aguara.ToolInfo) aguara.ToolInfo {
	if buildVersion != "" && buildCommit != "" {
		info.Version, info.Commit = buildVersion, buildCommit
	}
	return info
}

func main() {
	js.Global().Set("aguaraScanContent", js.FuncOf(scanContent))
	js.Global().Set("aguaraScanContentAs", js.FuncOf(scanContentAs))
	js.Global().Set("aguaraClassifyBundlePaths", js.FuncOf(classifyBundlePaths))
	js.Global().Set("aguaraScanBundle", js.FuncOf(scanBundle))
	js.Global().Set("aguaraReviewMCPApprovals", js.FuncOf(reviewMCPApprovals))
	js.Global().Set("aguaraCompareMCPToolCatalogs", js.FuncOf(compareMCPToolCatalogs))
	js.Global().Set("aguaraReviewMCPSkillBundles", js.FuncOf(reviewMCPSkillBundles))
	js.Global().Set("aguaraCompareMCPSkillActions", js.FuncOf(compareMCPSkillActions))
	js.Global().Set("aguaraCompareSkillBundles", js.FuncOf(compareSkillBundles))
	js.Global().Set("aguaraCompareSkillRevisions", js.FuncOf(compareSkillRevisions))
	js.Global().Set("aguaraCompareMCPSkillRevisions", js.FuncOf(compareMCPSkillRevisions))
	js.Global().Set("aguaraListRules", js.FuncOf(listRules))
	js.Global().Set("aguaraExplainRule", js.FuncOf(explainRule))
	js.Global().Set("aguaraEngineManifest", js.FuncOf(engineManifest))
	js.Global().Set("aguaraVersion", js.FuncOf(version))
	select {}
}

// aguaraScanContent(content, filename, [options]) -> Promise<JSON>
func scanContent(this js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsError("aguaraScanContent requires 2 arguments: content, filename")
	}
	return scan(args[0], args[1], "", parseOptions(args, 2))
}

// aguaraScanContentAs(content, filename, toolName, [options]) -> Promise<JSON>
func scanContentAs(this js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsError("aguaraScanContentAs requires 3 arguments: content, filename, toolName")
	}
	return scan(args[0], args[1], args[2].String(), parseOptions(args, 3))
}

type scanOptions struct {
	minSeverity          aguara.Severity
	profile              aguara.ScanProfile
	patternSpans         bool
	sessionEvidence      bool
	skillHelperLocations bool
}

// Keep one compiled scanner per module, not one per possible option pair.
// Only construction is serialized; each scan gets its own request pipeline.
type scannerCache struct {
	mu      sync.Mutex
	opts    scanOptions
	scanner *aguara.Scanner
}

func (c *scannerCache) get(opts scanOptions) (*aguara.Scanner, error) {
	// Presentation is request-local and does not invalidate compiled rules.
	sc, err := c.compiled(scanOptions{minSeverity: opts.minSeverity, profile: opts.profile})
	if err != nil {
		return nil, err
	}
	if opts.patternSpans {
		sc = sc.WithPatternSpans()
	}
	if opts.sessionEvidence {
		sc = sc.WithSessionEvidence()
	}
	if opts.skillHelperLocations {
		sc = sc.WithSkillHelperLocations()
	}
	return sc, nil
}

func (c *scannerCache) compiled(opts scanOptions) (*aguara.Scanner, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.scanner != nil && c.opts == opts {
		return c.scanner, nil
	}
	sc, err := aguara.NewScanner(
		aguara.WithUntrustedTarget(),
		aguara.WithMinSeverity(opts.minSeverity),
		aguara.WithScanProfile(opts.profile),
	)
	if err != nil {
		return nil, err
	}
	c.opts, c.scanner = opts, sc
	return sc, nil
}

var browserScanner scannerCache

func scan(input, name js.Value, toolName string, opts scanOptions) js.Value {
	filename := name.String()
	content := input.String()
	if opts.skillHelperLocations && !wellFormedString(name) {
		opts.skillHelperLocations = false
	}
	if opts.patternSpans {
		// TextEncoder replaces lone surrogates. Still scan, without locations.
		opts.patternSpans = wellFormedString(input)
	}
	return newPromise(func() (any, error) {
		sc, err := browserScanner.get(opts)
		if err != nil {
			return nil, err
		}
		return sc.ScanContentAs(context.Background(), content, filename, toolName)
	})
}

// aguaraListRules() -> JSON string
func listRules(this js.Value, args []js.Value) any {
	rules := aguara.ListRules()
	b, err := json.Marshal(rules)
	if err != nil {
		return jsError(err.Error())
	}
	return string(b)
}

// aguaraExplainRule(ruleID) -> JSON string
func explainRule(this js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsError("aguaraExplainRule requires 1 argument: ruleID")
	}
	id := args[0].String()
	detail, err := aguara.ExplainRule(id)
	if err != nil {
		return jsError(err.Error())
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return jsError(err.Error())
	}
	return string(b)
}

// aguaraEngineManifest() -> JSON string. The browser accepts no custom
// rules or state directory. Scan profiles do not change its catalog.
func engineManifest(this js.Value, args []js.Value) any {
	m, err := aguara.Manifest()
	if err != nil {
		return jsError(err.Error())
	}
	m.Tool = browserTool(m.Tool)
	b, err := json.Marshal(m)
	if err != nil {
		return jsError(err.Error())
	}
	return string(b)
}

// aguaraVersion() -> module version or "dev" for an unversioned build.
func version(this js.Value, args []js.Value) any {
	return browserTool(aguara.ToolIdentity()).Version
}

// parseOptions extracts scan options from a JS object argument at the given index.
// Supported fields: minSeverity and profile (strings), patternSpans, sessionEvidence and
// skillHelperLocations (own boolean values).
func parseOptions(args []js.Value, idx int) scanOptions {
	var opts scanOptions
	if len(args) <= idx || args[idx].IsUndefined() || args[idx].IsNull() {
		return opts
	}
	obj := args[idx]
	if obj.Type() == js.TypeObject {
		v := ownValue(obj, "patternSpans")
		opts.patternSpans = v.Type() == js.TypeBoolean && v.Bool()
		v = ownValue(obj, "sessionEvidence")
		opts.sessionEvidence = v.Type() == js.TypeBoolean && v.Bool()
		v = ownValue(obj, "skillHelperLocations")
		opts.skillHelperLocations = v.Type() == js.TypeBoolean && v.Bool()
	}

	if sev := obj.Get("minSeverity"); !sev.IsUndefined() && !sev.IsNull() {
		switch sev.String() {
		case "low":
			opts.minSeverity = aguara.SeverityLow
		case "medium":
			opts.minSeverity = aguara.SeverityMedium
		case "high":
			opts.minSeverity = aguara.SeverityHigh
		case "critical":
			opts.minSeverity = aguara.SeverityCritical
		}
	}

	if profile := obj.Get("profile"); !profile.IsUndefined() && !profile.IsNull() {
		switch profile.String() {
		case "content-aware":
			opts.profile = aguara.ProfileContentAware
		case "minimal":
			opts.profile = aguara.ProfileMinimal
		}
	}

	return opts
}

// newPromise creates a JS Promise that runs fn in a goroutine and resolves with JSON.
func newPromise(fn func() (any, error)) js.Value {
	handler := js.FuncOf(func(_ js.Value, promiseArgs []js.Value) any {
		resolve := promiseArgs[0]
		reject := promiseArgs[1]

		go func() {
			result, err := fn()
			if err != nil {
				reject.Invoke(jsError(err.Error()))
				return
			}
			b, err := json.Marshal(result)
			if err != nil {
				reject.Invoke(jsError(err.Error()))
				return
			}
			resolve.Invoke(string(b))
		}()

		return nil
	})
	// Promise invokes its executor synchronously. The goroutine keeps the work
	// alive until it settles; the executor registration is no longer needed.
	defer handler.Release()

	return js.Global().Get("Promise").New(handler)
}

func jsError(msg string) js.Value {
	return js.Global().Get("Error").New(msg)
}
