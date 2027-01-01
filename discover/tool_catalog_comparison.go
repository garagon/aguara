package discover

import (
	"bytes"
	"context"
	"errors"
	"slices"
)

// MCPToolCatalogComparison separates changes since the last observation
// from differences against an optional, caller-selected reference.
// Reappeared lists names in the reference and current listings but not
// the previous one. Matching names do not establish continuity or approval.
type MCPToolCatalogComparison struct {
	CapturedAt string               `json:"captured_at"`
	Previous   MCPToolCatalogDelta  `json:"previous"`
	Reference  *MCPToolCatalogDelta `json:"reference,omitempty"`
	Reappeared []string             `json:"reappeared,omitempty"`
}

// MCPToolCatalogDelta contains a Diff only for status "compared".
// A withheld comparison has a reason, not an empty set of changes.
type MCPToolCatalogDelta struct {
	Status       string                     `json:"status"`
	Reason       string                     `json:"reason,omitempty"`
	Diff         *CatalogDiff               `json:"diff,omitempty"`
	InputChanges map[string]ToolInputChange `json:"input_changes,omitempty"`
}

// CompareMCPToolCatalogs compares two in-memory tools/list captures, oldest
// first. Pass nil for reference unless the caller independently selected
// an earlier capture or the exact previous capture. Labels and timestamps
// check consistency, not identity, authorization or use. No state is saved.
func CompareMCPToolCatalogs(ctx context.Context, previous, current, reference []byte) (*MCPToolCatalogComparison, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(previous) == 0 || len(current) == 0 || reference != nil && len(reference) == 0 ||
		len(previous) > MaxMCPCaptureBytes || len(current) > MaxMCPCaptureBytes || len(reference) > MaxMCPCaptureBytes ||
		len(previous)+len(current)+len(reference) > MaxMCPReviewBytes {
		return nil, errors.New("invalid MCP tool capture size")
	}
	last, err := readToolCatalog(ctx, previous)
	if err != nil {
		return nil, err
	}
	now, err := readToolCatalog(ctx, current)
	if err != nil {
		return nil, err
	}
	out := &MCPToolCatalogComparison{CapturedAt: now.CapturedAt, Previous: now.since(last)}
	if reference != nil {
		base := last
		if !bytes.Equal(reference, previous) {
			base, err = readToolCatalog(ctx, reference)
		}
		var delta MCPToolCatalogDelta
		switch {
		case err != nil:
			delta = withheldCatalog("invalid_reference")
		case base != last && !base.at.Before(last.at):
			delta = withheldCatalog("reference_order")
		default:
			delta = now.since(base)
		}
		out.Reference = &delta
		if delta.Diff != nil && out.Previous.Diff != nil {
			for _, name := range out.Previous.Diff.Added {
				if _, exists := base.tools[name]; exists {
					out.Reappeared = append(out.Reappeared, name)
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

type toolCatalog struct {
	*capture
	listing listingContext
	inputs  map[string]object
}

func readToolCatalog(ctx context.Context, raw []byte) (*toolCatalog, error) {
	root, err := captureObject(ctx, raw)
	if err != nil {
		return nil, err
	}
	var t toolCatalog
	c, err := parseCaptureObject(ctx, root, captureReadOptions{compare: true, listing: &t.listing, toolReview: true})
	if err != nil {
		return nil, err
	}
	t.capture = c
	switch {
	case c.kind() != "tools":
		c.Issues = []string{"catalog_kind_mismatch"}
	case c.ProtocolVersion == "":
		c.issue("protocol_required")
	case c.Transport == "":
		c.issue("transport_required")
	case t.listing.different || t.listing.client == nil || c.discoveryClient != nil && *c.discoveryClient != *t.listing.client:
		c.issue("different_client_capabilities")
	case len(c.Issues) == 0:
		t.inputs = listedInputs(root)
	}
	return &t, nil
}

// Inspect only previously validated list responses, not a similarly named
// field on a discovery or resource response. Keep schemas out of reports.
func listedInputs(root object) map[string]object {
	messages, _ := root["messages"].([]any)
	schemas := make(map[string]object)
	for i := 0; i+1 < len(messages); i += 2 {
		request, _ := messages[i].(object)
		if request["method"] != "tools/list" {
			continue
		}
		response, _ := messages[i+1].(object)
		result, _ := response["result"].(object)
		items, _ := result["tools"].([]any)
		for _, raw := range items {
			entry, _ := raw.(object)
			name, _ := entry["name"].(string)
			schemas[name], _ = entry["inputSchema"].(object)
		}
	}
	return schemas
}

func withheldCatalog(reason string) MCPToolCatalogDelta {
	return MCPToolCatalogDelta{Status: "withheld", Reason: reason}
}

func (now *toolCatalog) since(base *toolCatalog) MCPToolCatalogDelta {
	if len(now.Issues) != 0 {
		return withheldCatalog(now.Issues[0])
	}
	if len(base.Issues) != 0 {
		return withheldCatalog(base.Issues[0])
	}
	if *now.listing.client != *base.listing.client {
		return withheldCatalog("different_client_capabilities")
	}
	// compare attaches a diff or an issue to its receiver. Give each
	// baseline its own result while sharing the read-only tool records.
	view := *now.capture
	view.compare(base.capture)
	if view.Diff == nil {
		return withheldCatalog(view.Issues[0])
	}
	out := MCPToolCatalogDelta{Status: "compared", Diff: view.Diff}
	for name, fields := range view.Diff.Changed {
		if slices.Contains(fields, "inputSchema") {
			if out.InputChanges == nil {
				out.InputChanges = make(map[string]ToolInputChange)
			}
			out.InputChanges[name] = compareToolInputs(base.inputs[name], now.inputs[name])
		}
	}
	return out
}
