package discover

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/garagon/aguara/internal/safefile"
)

// AdvertisedCatalog is one captured tools/list exchange, not a connection
// or a record of use. The caller supplies the context labels and timestamp.
type AdvertisedCatalog struct {
	Client           string                      `json:"client"`
	Scope            string                      `json:"scope"`
	Server           string                      `json:"server"`
	AccessProfile    string                      `json:"access_profile"`
	CapturedAt       string                      `json:"captured_at"`
	Transport        string                      `json:"transport,omitempty"`
	ProtocolVersion  string                      `json:"protocol_version,omitempty"`
	Capabilities     []string                    `json:"capabilities,omitempty"`
	Extensions       []string                    `json:"extensions,omitempty"`
	AppTools         []string                    `json:"app_tools,omitempty"`
	PageCache        []PageCache                 `json:"page_cache,omitempty"`
	HeaderParameters map[string]HeaderParameters `json:"header_parameters,omitempty"`
	Pages            int                         `json:"pages"`
	Tools            []string                    `json:"tools"`
	Issues           []string                    `json:"issues,omitempty"`
	Diff             *CatalogDiff                `json:"diff,omitempty"`
}

// CatalogDiff compares complete captures with matching context labels.
// Changed lists field names only, never the original descriptions or schemas.
// EquivalentAnnotations preserves structural differences that do not change
// the meaning of MCP's standard hints, separately from reviewable changes.
type CatalogDiff struct {
	ComparedTo            string                      `json:"compared_to"`
	Added                 []string                    `json:"added"`
	Removed               []string                    `json:"removed"`
	Changed               map[string][]string         `json:"changed"`
	HintChanges           map[string][]ToolHintChange `json:"hint_changes,omitempty"`
	EquivalentAnnotations []string                    `json:"equivalent_annotations,omitempty"`
}

const appReference = "_meta.ui.resourceUri"

var catalogFields = [...]string{"description", "inputSchema", "outputSchema", "annotations", appReference}

type toolFingerprint struct {
	fields      [len(catalogFields)][sha256.Size]byte
	annotations toolAnnotations
}

type capture struct {
	AdvertisedCatalog
	at time.Time
	// Check the original precision before joining a listing to a call window.
	rawTimestamp string
	tools        map[string]toolFingerprint
}

func (c *capture) issue(code string) {
	if !slices.Contains(c.Issues, code) {
		c.Issues = append(c.Issues, code)
	}
}

// InventoryCapture imports one local capture without consulting installed
// clients. An optional earlier capture enables a same-context comparison.
// A partial report retains the verified prefix but never reports a diff.
func InventoryCapture(ctx context.Context, path, previous string) (*InventoryReport, error) {
	current, err := loadCapture(ctx, path)
	if err != nil {
		return nil, err
	}
	if previous != "" {
		old, err := loadCapture(ctx, previous)
		if err != nil {
			return nil, fmt.Errorf("comparison capture: %w", err)
		}
		current.compare(old)
	}
	return &InventoryReport{Scope: "capture", Sources: []InventorySource{}, Partial: len(current.Issues) > 0, Advertised: &current.AdvertisedCatalog}, nil
}

func (c *capture) compare(old *capture) {
	if len(old.Issues) > 0 {
		c.issue("partial_baseline")
	}
	if c.Client != old.Client || c.Scope != old.Scope || c.Server != old.Server || c.AccessProfile != old.AccessProfile || c.Transport != old.Transport {
		c.issue("context_mismatch")
	}
	if c.ProtocolVersion != old.ProtocolVersion {
		c.issue("protocol_mismatch")
	}
	if !c.at.After(old.at) {
		c.issue("capture_order")
	}
	if len(c.Issues) > 0 {
		return
	}
	d := &CatalogDiff{ComparedTo: old.CapturedAt, Added: []string{}, Removed: []string{}, Changed: map[string][]string{}}
	for _, name := range c.Tools {
		prev, ok := old.tools[name]
		if !ok {
			d.Added = append(d.Added, name)
			continue
		}
		now := c.tools[name]
		for i, field := range catalogFields {
			changed := prev.fields[i] != now.fields[i]
			if field == "annotations" {
				changed = d.annotationsChanged(name, prev.annotations, now.annotations, changed)
			}
			if changed {
				d.Changed[name] = append(d.Changed[name], field)
			}
		}
	}
	for _, name := range old.Tools {
		if _, exists := c.tools[name]; !exists {
			d.Removed = append(d.Removed, name)
		}
	}
	c.Diff = d
}

func loadCapture(ctx context.Context, path string) (*capture, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := safefile.ReadRegular(path, false, 2<<20)
	if err != nil {
		return nil, errors.New("cannot read capture: expected a regular file up to 2 MiB")
	}
	root, err := captureObject(ctx, data)
	if err != nil {
		return nil, err
	}
	c := &capture{tools: make(map[string]toolFingerprint)}
	c.Client, _ = root["client"].(string)
	c.Server, _ = root["server"].(string)
	c.Scope, _ = root["scope"].(string)
	c.AccessProfile, _ = root["access_profile"].(string)
	if transport, provided := root["transport"]; provided {
		switch transport {
		case "stdio", "streamable-http":
			c.Transport = transport.(string)
		default:
			return nil, errors.New("transport must be stdio or streamable-http when provided")
		}
	}
	if !safeLabel(c.Client) || !safeLabel(c.Server) || !safeLabel(c.Scope) || !safeLabel(c.AccessProfile) {
		return nil, errors.New("expected non-sensitive client, server, scope and access_profile labels")
	}
	c.rawTimestamp, _ = root["captured_at"].(string)
	c.at, err = time.Parse(time.RFC3339Nano, c.rawTimestamp)
	if err != nil {
		return nil, errors.New("expected RFC 3339 captured_at")
	}
	c.CapturedAt = c.at.UTC().Format(time.RFC3339Nano)
	messages, ok := root["messages"].([]any)
	if !ok || len(messages) == 0 || len(messages) > 512 {
		return nil, errors.New("expected 1 to 512 messages from one tools/list exchange")
	}
	c.readMessages(messages)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.Tools = sortedKeys(c.tools)
	slices.Sort(c.AppTools)
	return c, nil
}

// Only accept a single ordered chain of request/response pairs. A response
// does not identify its method, so a result with a tools key alone is not
// sufficient. A cursor is an opaque string; "" and absence are distinct.
func (c *capture) readMessages(messages []any) {
	var pending any
	var cursor any
	seen := map[string]bool{}
	discovering := false
	for i, raw := range messages {
		m, _ := raw.(object)
		if m["jsonrpc"] != "2.0" {
			c.issue("unexpected_message")
			return
		}
		if m["method"] == "notifications/tools/list_changed" {
			c.issue("list_changed")
			return
		}
		_, hasMethod := m["method"]
		_, hasError := m["error"]
		_, hasResult := m["result"]
		if pending == nil {
			discovering = i == 0 && m["method"] == "server/discover"
			if c.Pages > 0 && cursor == nil || (!discovering && m["method"] != "tools/list") || hasResult || hasError {
				c.issue("unexpected_message")
				return
			}
			switch m["id"].(type) {
			case string, json.Number:
				pending = m["id"]
			default:
				c.issue("invalid_request")
				return
			}
			params, ok := m["params"].(object)
			if _, present := m["params"]; present && !ok {
				c.issue("invalid_request")
				return
			}
			if params["cursor"] != cursor {
				c.issue("cursor_mismatch")
				return
			}
			if !c.readProtocol(params, i == 0, discovering) {
				return
			}
			continue
		}
		result, _ := m["result"].(object)
		if hasMethod || hasError || m["id"] != pending || result == nil {
			c.issue("invalid_response")
			return
		}
		pending = nil
		if discovering {
			if !c.readDiscovery(result) {
				return
			}
			continue
		}
		if !c.complete(result) {
			return
		}
		tools, ok := result["tools"].([]any)
		if !ok {
			c.issue("invalid_response")
			return
		}
		if c.ProtocolVersion == currentMCP {
			cache, ok := cachePolicy(result)
			if !ok {
				c.issue("invalid_cache_metadata")
				return
			}
			c.PageCache = append(c.PageCache, cache)
		}
		c.Pages++
		for _, item := range tools {
			fields, _ := item.(object)
			c.addTool(fields)
		}
		cursor = result["nextCursor"]
		if cursor != nil {
			token, ok := cursor.(string)
			if !ok {
				c.issue("invalid_cursor")
				return
			}
			if seen[token] {
				c.issue("cursor_loop")
				return
			}
			seen[token] = true
		}
	}
	if pending != nil {
		c.issue("missing_response")
	} else if cursor != nil || c.Pages == 0 {
		c.issue("missing_page")
	}
}

func (c *capture) addTool(fields object) {
	name, _ := fields["name"].(string)
	input, _ := fields["inputSchema"].(object)
	if !safeLabel(name) || input["type"] != "object" {
		c.issue("invalid_tool")
		return
	}
	if _, duplicate := c.tools[name]; duplicate {
		c.issue("duplicate_tool")
		return
	}
	meta, _ := fields["_meta"].(object)
	ui, _ := meta["ui"].(object)
	uri, app := ui["resourceUri"]
	if app {
		raw, _ := uri.(string)
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "ui" || (u.Host == "" && u.Path == "") {
			c.issue("invalid_app_reference")
			return
		}
	}
	var fp toolFingerprint
	for i, key := range catalogFields {
		field, exists := fields[key]
		if key == appReference {
			field, exists = uri, app
		}
		if !exists {
			continue
		}
		_, isText := field.(string)
		obj, isObject := field.(object)
		textField := key == "description" || key == appReference
		if textField && !isText || !textField && !isObject {
			c.issue("invalid_tool")
			return
		}
		if key == "annotations" {
			if !fp.annotations.takeHints(obj) {
				c.issue("invalid_tool")
				return
			}
			if len(obj) == 0 {
				continue
			}
		}
		// encoding/json sorts object keys. Keep arrays in their original
		// order and preserve number literals. No schema or $ref evaluation.
		b, err := json.Marshal(field)
		if err != nil {
			c.issue("invalid_tool")
			return
		}
		fp.fields[i] = sha256.Sum256(b)
	}
	if c.Transport == "streamable-http" && c.ProtocolVersion == currentMCP {
		h, ok := headerMappings(input)
		if !ok {
			c.issue("invalid_header_mapping")
			return
		}
		if h.Count > 0 {
			if c.HeaderParameters == nil {
				c.HeaderParameters = make(map[string]HeaderParameters)
			}
			c.HeaderParameters[name] = h
		}
	}
	if app {
		c.AppTools = append(c.AppTools, name)
	}
	c.tools[name] = fp
}
