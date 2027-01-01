package discover

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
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
	AppPolicies      map[string]AppPolicy        `json:"app_policies,omitempty"`
	ToolVisibility   map[string][]string         `json:"tool_visibility,omitempty"`
	PageCache        []PageCache                 `json:"page_cache,omitempty"`
	HeaderParameters map[string]HeaderParameters `json:"header_parameters,omitempty"`
	Pages            int                         `json:"pages"`
	Tools            []string                    `json:"tools"`
	Issues           []string                    `json:"issues,omitempty"`
	Diff             *CatalogDiff                `json:"diff,omitempty"`
}

// CatalogDiff compares complete listings of one kind with matching context labels.
// Changed lists field names only, never the original descriptions or schemas.
// EquivalentAnnotations preserves structural differences that do not change
// the meaning of MCP's standard hints, separately from reviewable changes.
type CatalogDiff struct {
	ComparedTo            string                         `json:"compared_to"`
	Added                 []string                       `json:"added"`
	Removed               []string                       `json:"removed"`
	Changed               map[string][]string            `json:"changed"`
	CacheScopeChange      *CacheScopeChange              `json:"cache_scope_change,omitempty"`
	DiscoveryChanges      *DiscoveryChanges              `json:"discovery_changes,omitempty"`
	DiscoveryUncompared   string                         `json:"discovery_uncompared,omitempty"`
	HintChanges           map[string][]ToolHintChange    `json:"hint_changes,omitempty"`
	HeaderMappingChanges  map[string]HeaderMappingChange `json:"header_mapping_changes,omitempty"`
	EquivalentAnnotations []string                       `json:"equivalent_annotations,omitempty"`
	AppPolicyChanges      map[string]AppPolicyChange     `json:"app_policy_changes,omitempty"`
	AppPolicyUncompared   []string                       `json:"app_policy_uncompared,omitempty"`
	AppContentUncompared  map[string]string              `json:"app_content_uncompared,omitempty"`
	SkillBodiesUncompared map[string]string              `json:"skill_bodies_uncompared,omitempty"`

	// Only prompts listed in both captures can have comparable replies.
	PromptMessageChanges     map[string]PromptMessageChange `json:"prompt_message_changes,omitempty"`
	PromptMessagesUncompared map[string]string              `json:"prompt_messages_uncompared,omitempty"`

	// Only tools present in both listings can change their declared audience.
	ToolVisibilityChanges map[string]ToolVisibilityChange `json:"tool_visibility_changes,omitempty"`
}

const appReference = "_meta.ui.resourceUri"

var catalogFields = [...]string{"description", "inputSchema", "outputSchema", "annotations", appReference}

type toolFingerprint struct {
	fields      [len(catalogFields)][sha256.Size]byte
	annotations toolAnnotations
	headers     headerMappings
	app         *appResource
	visibility  []string // nil means omitted; an explicit empty list is distinct
}

type captureReadOptions struct {
	roots      map[string][]byte // Only an explicit skill scan retains documents.
	bundle     *skillBundleReads // Only a bundle review retains verified auxiliary bytes.
	compare    bool
	listing    *listingContext // Check the client capabilities across tool pages.
	toolReview bool            // Require self-contained requests for tool catalog comparisons.
}

type capture struct {
	AdvertisedCatalog
	at time.Time
	// Check the original precision before joining a listing to a call window.
	rawTimestamp string
	// Compare server/discover exchanges without retaining the instructions.
	discoveryClient       *[sha256.Size]byte
	discoveryInstructions *[sha256.Size]byte
	tools                 map[string]toolFingerprint
	apps                  map[string]*appResource
	instructions          *instructionReader
}

func (c *capture) issue(code string) {
	if !slices.Contains(c.Issues, code) {
		c.Issues = append(c.Issues, code)
	}
}

// InventoryCapture reads one local export without consulting installed clients.
// Tools populate Advertised; prompts and remote skills populate Instructions.
// An earlier listing can be compared only within the same family and context.
// Partial reports never contain a diff.
func InventoryCapture(ctx context.Context, path, previous string) (*InventoryReport, error) {
	reads := captureReadOptions{compare: previous != ""}
	current, err := readCapture(ctx, path, reads)
	if err != nil {
		return nil, err
	}
	if previous != "" {
		old, err := readCapture(ctx, previous, reads)
		if err != nil {
			return nil, fmt.Errorf("comparison capture: %w", err)
		}
		current.compare(old)
	}
	return current.report(), nil
}

func (c *capture) report() *InventoryReport {
	report := &InventoryReport{Scope: "capture", Sources: []InventorySource{}, Partial: len(c.Issues) > 0}
	if c.instructions != nil {
		report.Instructions = c.instructionReport()
	} else {
		report.Advertised = &c.AdvertisedCatalog
	}
	return report
}

func (c *capture) startDiff(old *capture) *CatalogDiff {
	if c.kind() != old.kind() {
		c.issue("catalog_kind_mismatch")
	}
	if c.instructions != nil && (c.Pages == 0 || old.Pages == 0) {
		c.issue("listing_required")
	}
	if c.instructions != nil || c.ProtocolVersion != "" || old.ProtocolVersion != "" || c.hasAppRead() || old.hasAppRead() {
		for _, ts := range []string{c.rawTimestamp, old.rawTimestamp} {
			if _, ok := callInstant(ts); !ok {
				c.issue("catalog_time_uncertain")
			}
		}
	}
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
		return nil
	}
	return &CatalogDiff{ComparedTo: old.CapturedAt, Added: []string{}, Removed: []string{}, Changed: map[string][]string{}}
}

func (c *capture) compare(old *capture) {
	d := c.startDiff(old)
	if d == nil {
		return
	}
	c.Diff = d
	d.compareDiscovery(old, c)
	// A list-wide declaration is not a change to any requested tool.
	if len(c.PageCache) > 0 && len(old.PageCache) > 0 {
		before, after := old.PageCache[0].CacheScope, c.PageCache[0].CacheScope
		if before != after {
			d.CacheScopeChange = &CacheScopeChange{Before: before, After: after}
		}
	}
	switch c.kind() {
	case "prompts":
		compareEntries(d, c.instructions.prompts, old.instructions.prompts, d.promptChanges)
	case "skills":
		compareEntries(d, c.instructions.listedSkills(), old.instructions.listedSkills(), d.skillChanges)
	default:
		compareEntries(d, c.tools, old.tools, d.toolChanges)
	}
}

func compareEntries[V any](d *CatalogDiff, now, old map[string]V, changes func(string, V, V) []string) {
	for _, name := range sortedKeys(now) {
		compareListed(d, name, now[name], old, changes)
	}
	for _, name := range sortedKeys(old) {
		if _, exists := now[name]; !exists {
			d.Removed = append(d.Removed, name)
		}
	}
}

func compareListed[V any](d *CatalogDiff, name string, now V, old map[string]V, changes func(string, V, V) []string) {
	prev, ok := old[name]
	if !ok {
		d.Added = append(d.Added, name)
	} else if fields := changes(name, now, prev); len(fields) > 0 {
		d.Changed[name] = fields
	}
}

func (d *CatalogDiff) toolChanges(name string, now, prev toolFingerprint) []string {
	var fields []string
	for i, field := range catalogFields {
		changed := prev.fields[i] != now.fields[i]
		if field == "inputSchema" && changed {
			d.compareHeaders(name, prev.headers, now.headers)
		}
		if field == "annotations" {
			changed = d.annotationsChanged(name, prev.annotations, now.annotations, changed)
		}
		if field == appReference && !changed && now.app != nil && prev.app != nil {
			fields = append(fields, d.compareApp(name, prev.app.policy, now.app.policy)...)
			if d.appContentChanged(name, prev.app, now.app) {
				fields = append(fields, "app.content")
			}
		}
		if changed {
			fields = append(fields, field)
		}
	}
	if d.visibilityChanged(name, prev.visibility, now.visibility) {
		fields = append(fields, "_meta.ui.visibility")
	}
	return fields
}

func readCapture(ctx context.Context, path string, reads captureReadOptions) (*capture, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := safefile.ReadRegular(path, false, MaxMCPCaptureBytes)
	if err != nil {
		return nil, errors.New("cannot read capture: expected a regular file up to 2 MiB")
	}
	return parseCapture(ctx, data, reads)
}

func parseCapture(ctx context.Context, data []byte, reads captureReadOptions) (*capture, error) {
	root, err := captureObject(ctx, data)
	if err != nil {
		return nil, err
	}
	return parseCaptureObject(ctx, root, reads)
}

func parseCaptureObject(ctx context.Context, root object, reads captureReadOptions) (*capture, error) {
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
	at, err := time.Parse(time.RFC3339Nano, c.rawTimestamp)
	if err != nil {
		return nil, errors.New("expected RFC 3339 captured_at")
	}
	c.at = at
	c.CapturedAt = c.at.UTC().Format(time.RFC3339Nano)
	messages, ok := root["messages"].([]any)
	if !ok || len(messages) == 0 || len(messages) > 512 {
		return nil, errors.New("expected 1 to 512 messages from one MCP capture")
	}
	c.readMessages(ctx, messages, reads)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.Tools = sortedKeys(c.tools)
	slices.Sort(c.AppTools)
	// Only a complete, unambiguous listing can bind resource reads to tools.
	if len(c.Issues) == 0 {
		for _, name := range c.AppTools {
			if p := c.tools[name].app.policy; p != nil {
				if c.AppPolicies == nil {
					c.AppPolicies = make(map[string]AppPolicy)
				}
				c.AppPolicies[name] = p.summary
			}
		}
	}
	return c, nil
}

func (c *capture) kind() string {
	if c.instructions != nil {
		return c.instructions.kind
	}
	return "tools"
}

// Only requests select the reader. A response alone cannot identify
// its method. An optional discovery pair must advertise the selected family.
func (c *capture) readMessages(ctx context.Context, messages []any, reads captureReadOptions) {
	first, _ := messages[0].(object)
	if first["method"] == "server/discover" && len(messages) > 2 {
		first, _ = messages[2].(object)
	}
	switch first["method"] {
	case "prompts/list", "prompts/get":
		c.instructions = newInstructionReader("prompts")
		c.instructions.reads = reads
	case "skills/list", "skills/get", "resources/read":
		if first["method"] == "resources/read" {
			params, _ := first["params"].(object)
			uri, _ := params["uri"].(string)
			if strings.HasPrefix(uri, "ui://") {
				c.issue("listing_required")
				return
			}
		}
		c.instructions = newInstructionReader("skills")
		c.instructions.reads = reads
	}

	kind := c.kind()
	var cursor any
	seen := map[string]bool{}
	reading := false
	for i := 0; i < len(messages); i += 2 {
		if ctx.Err() != nil {
			return
		}
		m, _ := messages[i].(object)
		method, _ := m["method"].(string)
		discovery := i == 0 && method == "server/discover"
		switch {
		case m["jsonrpc"] != "2.0":
			c.issue("unexpected_message")
			return
		case method == "notifications/"+kind+"/list_changed":
			c.issue("list_changed")
			return
		case discovery, method == kind+"/list" && !reading && (c.Pages == 0 || cursor != nil):
			// One optional discovery pair, then exactly one chain of pages.
		case c.instructions != nil && method == kind+"/get",
			method == "resources/read" && (kind == "skills" || kind == "tools" && c.Pages > 0):
			if cursor != nil {
				c.issue("missing_page")
				return
			}
			reading = true
		default:
			c.issue("unexpected_message")
			return
		}
		params, ok := c.request(m, cursor, i == 0, discovery, reads.toolReview)
		if !ok {
			return
		}
		// A resumed request may depend on input outside the captures.
		// Never retain the state or infer it from the response.
		if reads.toolReview || reads.bundle != nil && reads.compare && kind == "skills" {
			_, resumed := params["requestState"]
			_, answered := params["inputResponses"]
			if resumed || answered {
				c.issue("request_state")
				return
			}
		}
		if i+1 >= len(messages) {
			c.issue("missing_response")
			return
		}
		resp, _ := messages[i+1].(object)
		result := c.response(resp, m["id"])
		if result == nil {
			return
		}
		if discovery {
			if !c.readDiscovery(result, reads.compare) {
				return
			}
			continue
		}
		if !c.complete(result) {
			return
		}
		if reads.bundle != nil && kind == "skills" {
			reads.bundle.client.observe(params)
		}
		// A tool review includes the App policy returned by each read.
		// Approval reviews bind only the client on the listing itself.
		if reads.listing != nil && kind == "tools" && c.ProtocolVersion == currentMCP && (!reading || reads.toolReview) {
			reads.listing.observe(params)
		}
		if reading {
			if method != "prompts/get" && !c.checkCache(result, false) {
				return
			}
			var code string
			if c.instructions == nil {
				code = c.readApp(params, result, reads.compare)
			} else {
				code = c.instructions.receive(ctx, method, params, result)
			}
			if code != "" {
				c.issue(code)
			}
			continue
		}
		items, valid := result[kind].([]any)
		if !valid {
			c.issue("invalid_response")
			return
		}
		if !c.checkCache(result, true) {
			return
		}
		c.Pages++
		for _, item := range items {
			fields, _ := item.(object)
			if c.instructions == nil {
				c.addTool(fields)
			} else if code := c.instructions.add(fields); code != "" {
				c.issue(code)
			}
		}
		// Empty-string cursors still require a following page.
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
		} else if _, set := result["nextCursor"]; set && (c.instructions != nil || reads.toolReview) {
			c.issue("invalid_cursor")
			return
		}
	}
	if cursor != nil || c.Pages == 0 && !reading {
		c.issue("missing_page")
	}
}

func (c *capture) response(resp object, id any) object {
	result, valid := resp["result"].(object)
	_, hasMethod := resp["method"]
	_, hasError := resp["error"]
	switch {
	case resp["jsonrpc"] != "2.0":
		c.issue("unexpected_message")
	case resp["method"] == "notifications/"+c.kind()+"/list_changed":
		c.issue("list_changed")
	case hasMethod || resp["id"] != id:
		c.issue("invalid_response")
	case hasError && !valid && c.instructions != nil:
		c.issue("rpc_error")
	case hasError || !valid:
		c.issue("invalid_response")
	default:
		return result
	}
	return nil
}

func (c *capture) checkCache(result object, listPage bool) bool {
	if c.ProtocolVersion == "" {
		return true
	}
	cache, ok := cachePolicy(result)
	if !ok {
		c.issue("invalid_cache_metadata")
		return false
	}
	if listPage {
		// Freshness is per page, but every page must declare the same scope.
		// Keep the entries for review even if the list cannot be compared.
		if len(c.PageCache) > 0 && c.PageCache[0].CacheScope != cache.CacheScope {
			c.issue("inconsistent_cache_scope")
		}
		c.PageCache = append(c.PageCache, cache)
	}
	return true
}

func (c *capture) request(m object, cursor any, first, discovery, toolReview bool) (object, bool) {
	_, hasError := m["error"]
	_, hasResult := m["result"]
	if hasError || hasResult {
		c.issue("unexpected_message")
		return nil, false
	}
	strict := toolReview || c.instructions != nil || m["method"] == "resources/read"
	switch id := m["id"].(type) {
	case string:
	case json.Number:
		if strict {
			if _, err := id.Int64(); err != nil {
				c.issue("invalid_request")
				return nil, false
			}
		}
	default:
		c.issue("invalid_request")
		return nil, false
	}
	params, ok := m["params"].(object)
	if _, present := m["params"]; present && !ok {
		c.issue("invalid_request")
		return nil, false
	}
	if token, exists := params["cursor"]; token != cursor || exists && token == nil && strict {
		c.issue("cursor_mismatch")
		return nil, false
	}
	if !c.readProtocol(params, first, discovery) {
		return nil, false
	}
	if c.kind() == "skills" && c.ProtocolVersion != currentMCP {
		c.issue("unsupported_protocol")
		return nil, false
	}
	return params, true
}

// A skill file or app read must yield one content item for the requested URI.
// Decode binary data once. Text stays in the item until a consumer needs its bytes.
func capturedResource(uri string, result object) (object, []byte, string) {
	contents, _ := result["contents"].([]any)
	if len(contents) != 1 {
		return nil, nil, "invalid_resource"
	}
	item, _ := contents[0].(object)
	if uri == "" || item["uri"] != uri {
		return nil, nil, "resource_mismatch"
	}
	value, blob, ok := resourceValue(item)
	if !ok {
		return nil, nil, "invalid_resource"
	}
	if !blob {
		return item, nil, ""
	}
	data, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, nil, "invalid_resource"
	}
	return item, data, ""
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
	meta, metaOK := fields["_meta"].(object)
	if _, present := fields["_meta"]; present && !metaOK {
		c.issue("invalid_tool")
		return
	}
	ui, uiOK := meta["ui"].(object)
	if _, present := meta["ui"]; present && !uiOK {
		c.issue("invalid_tool")
		return
	}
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
	if raw, present := ui["visibility"]; present {
		v, ok := parseToolVisibility(raw)
		if !ok {
			c.issue("invalid_tool_visibility")
			return
		}
		fp.visibility = v
	}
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
		h, ok := fp.headerMappings(input)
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
		if c.apps == nil {
			c.apps = make(map[string]*appResource)
		}
		key := uri.(string)
		if c.apps[key] == nil {
			c.apps[key] = &appResource{}
		}
		fp.app = c.apps[key]
		c.AppTools = append(c.AppTools, name)
	}
	if fp.visibility != nil {
		if c.ToolVisibility == nil {
			c.ToolVisibility = make(map[string][]string)
		}
		c.ToolVisibility[name] = fp.visibility
	}
	c.tools[name] = fp
}
