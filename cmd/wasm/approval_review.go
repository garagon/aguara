//go:build js && wasm

package main

import (
	"context"
	"syscall/js"

	"github.com/garagon/aguara/discover"
)

// aguaraReviewMCPApprovals(input, [binding]) -> Promise<JSON>
func reviewMCPApprovals(_ js.Value, args []js.Value) any {
	if len(args) == 0 {
		return jsError("aguaraReviewMCPApprovals requires a review input")
	}
	// The binding belongs to the caller. Never read it from the input object.
	var binding []byte
	if len(args) > 1 && !args[1].IsNull() && !args[1].IsUndefined() {
		raw, ok := bundleContent(args[1], discover.MaxMCPBindingBytes)
		if !ok {
			return js.Global().Get("Promise").Call("reject", jsError("invalid MCP approval binding"))
		}
		binding = []byte(raw)
	}
	in, ok := approvalInput(args[0])
	if !ok {
		return js.Global().Get("Promise").Call("reject", jsError("invalid MCP approval review input"))
	}
	return newPromise(func() (any, error) {
		return discover.ReviewMCPApprovals(context.Background(), in, binding)
	})
}

// Copy all five documents before yielding to JS. Bound each copy as well
// as the total, including when a caller supplies views into one large buffer.
func approvalInput(obj js.Value) (discover.MCPApprovalInput, bool) {
	var in discover.MCPApprovalInput
	if obj.Type() != js.TypeObject {
		return in, false
	}
	for _, field := range []struct {
		key string
		dst *string
	}{
		{"settings_scope", &in.SettingsScope}, {"settings_file", &in.SettingsFile}, {"server", &in.Server},
	} {
		text, ok := bundleText(ownValue(obj, field.key), 128)
		if !ok {
			return in, false
		}
		*field.dst = text
	}
	remaining := discover.MaxMCPReviewBytes
	for _, field := range []struct {
		key   string
		dst   *[]byte
		limit int
	}{
		{"previous_settings", &in.PreviousSettings, discover.MaxMCPSettingsBytes},
		{"settings", &in.Settings, discover.MaxMCPSettingsBytes},
		{"previous_catalog", &in.PreviousCatalog, discover.MaxMCPCaptureBytes},
		{"catalog", &in.Catalog, discover.MaxMCPCaptureBytes},
		{"calls", &in.Calls, discover.MaxMCPCaptureBytes},
	} {
		raw, ok := bundleContent(ownValue(obj, field.key), min(field.limit, remaining))
		if !ok || len(raw) == 0 {
			return in, false
		}
		*field.dst = []byte(raw)
		remaining -= len(raw)
	}
	return in, true
}
