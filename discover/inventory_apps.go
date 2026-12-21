package discover

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
)

// ToolVisibilityChange describes the audiences in two MCP Apps tool
// declarations, not permissions granted or the origin of a request.
type ToolVisibilityChange struct {
	Before        []string `json:"before"`
	After         []string `json:"after"`
	BeforeDefault bool     `json:"before_default,omitempty"`
	AfterDefault  bool     `json:"after_default,omitempty"`
}

// Visibility belongs to the tool, even when it has no UI resource or
// shares one with a different tool. Never copy arbitrary metadata out.
func parseToolVisibility(raw any) ([]string, bool) {
	items, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	var model, app bool
	for _, item := range items {
		switch item {
		case "model":
			model = true
		case "app":
			app = true
		default:
			return nil, false
		}
	}
	audience := make([]string, 0, 2)
	if model {
		audience = append(audience, "model")
	}
	if app {
		audience = append(audience, "app")
	}
	return audience, true
}

// Only an omitted declaration defaults to both audiences.
// https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx#visibility
func (d *CatalogDiff) visibilityChanged(name string, before, after []string) bool {
	if before == nil && after == nil {
		return false
	}
	change := ToolVisibilityChange{Before: before, After: after}
	if before == nil {
		change.Before, change.BeforeDefault = []string{"model", "app"}, true
	}
	if after == nil {
		change.After, change.AfterDefault = []string{"model", "app"}, true
	}
	if slices.Equal(change.Before, change.After) {
		return false
	}
	// The current catalog is also returned to callers. Keep its slices
	// independent from the comparison, even when sorted in place.
	if after != nil {
		change.After = slices.Clone(after)
	}
	if d.ToolVisibilityChanges == nil {
		d.ToolVisibilityChanges = make(map[string]ToolVisibilityChange)
	}
	d.ToolVisibilityChanges[name] = change
	return true
}

// AppPolicy summarizes the UI resource's requests, not host grants. CSP
// counts distinct entries per directive without exposing the destinations.
type AppPolicy struct {
	Permissions []string       `json:"permissions,omitempty"`
	CSP         map[string]int `json:"csp,omitempty"`
}

// AppPolicyChange compares two reads of the same tool's UI resource.
type AppPolicyChange struct {
	PermissionsAdded   []string `json:"permissions_added,omitempty"`
	PermissionsRemoved []string `json:"permissions_removed,omitempty"`
	CSPChanged         []string `json:"csp_changed,omitempty"`
}

// https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx
var appPermissions = [...]string{"camera", "clipboardWrite", "geolocation", "microphone"}
var appDirectives = [...]string{"baseUriDomains", "connectDomains", "frameDomains", "resourceDomains"}

// All tools that refer to the same URI share one read. No HTML, URLs or
// fingerprints are part of the public policy.
type appResource struct {
	read   bool
	policy *capturedPolicy
}

type capturedPolicy struct {
	summary AppPolicy
	lists   [len(appDirectives)][sha256.Size]byte
}

func (c *capture) readApp(params, result object) string {
	if c.Capabilities != nil && !slices.Contains(c.Capabilities, "resources") {
		return "capability_mismatch"
	}
	uri, _ := params["uri"].(string)
	app := c.apps[uri]
	if app == nil || !strings.HasPrefix(uri, "ui://") {
		return "unbound_resource"
	}
	item, _, issue := capturedResource(uri, result)
	if issue != "" {
		return issue
	}
	if item["mimeType"] != "text/html;profile=mcp-app" {
		return "invalid_app_resource"
	}
	p, issue := parseAppPolicy(item)
	if issue != "" {
		return issue
	}
	if app.read && !sameAppPolicy(app.policy, p) {
		return "ambiguous_app_policy"
	}
	app.read, app.policy = true, p
	return ""
}

func sameAppPolicy(a, b *capturedPolicy) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.lists == b.lists && slices.Equal(a.summary.Permissions, b.summary.Permissions)
}

// Only the content item's _meta.ui is evidence. Its absence means we do
// not know the policy; an explicit empty object requests no capabilities.
func parseAppPolicy(item object) (*capturedPolicy, string) {
	meta, ok := item["_meta"].(object)
	if _, exists := item["_meta"]; exists && !ok {
		return nil, "invalid_app_policy"
	}
	if _, exists := meta["ui"]; !exists {
		return nil, ""
	}
	ui, ok := meta["ui"].(object)
	if !ok {
		return nil, "invalid_app_policy"
	}
	p := &capturedPolicy{}
	if raw, present := ui["permissions"]; present {
		permissions, ok := raw.(object)
		if !ok {
			return nil, "invalid_app_policy"
		}
		for _, name := range sortedKeys(permissions) {
			if !slices.Contains(appPermissions[:], name) {
				return nil, "unsupported_app_policy"
			}
			if _, ok := permissions[name].(object); !ok {
				return nil, "invalid_app_policy"
			}
			p.summary.Permissions = append(p.summary.Permissions, name)
		}
	}
	if raw, present := ui["csp"]; present {
		directives, ok := raw.(object)
		if !ok {
			return nil, "invalid_app_policy"
		}
		for _, name := range sortedKeys(directives) {
			i := slices.Index(appDirectives[:], name)
			if i < 0 {
				return nil, "unsupported_app_policy"
			}
			list, ok := directives[name].([]any)
			if !ok {
				return nil, "invalid_app_policy"
			}
			values := make(map[string]bool)
			for _, entry := range list {
				value, ok := entry.(string)
				if !ok || strings.TrimSpace(value) == "" {
					return nil, "invalid_app_policy"
				}
				values[value] = true
			}
			if len(values) == 0 {
				continue
			}
			// Hash the set once, even if many tools share the resource.
			encoded, _ := json.Marshal(sortedKeys(values))
			p.lists[i] = sha256.Sum256(encoded)
			if p.summary.CSP == nil {
				p.summary.CSP = make(map[string]int)
			}
			p.summary.CSP[name] = len(values)
		}
	}
	return p, ""
}

func (d *CatalogDiff) compareApp(name string, before, after *capturedPolicy) []string {
	if sameAppPolicy(before, after) {
		return nil
	}
	if before == nil || after == nil {
		d.AppPolicyUncompared = append(d.AppPolicyUncompared, name)
		return nil
	}
	var fields []string
	var change AppPolicyChange
	for _, key := range appPermissions {
		had := slices.Contains(before.summary.Permissions, key)
		has := slices.Contains(after.summary.Permissions, key)
		if has && !had {
			change.PermissionsAdded = append(change.PermissionsAdded, key)
		} else if had && !has {
			change.PermissionsRemoved = append(change.PermissionsRemoved, key)
		}
	}
	if len(change.PermissionsAdded)+len(change.PermissionsRemoved) > 0 {
		fields = append(fields, "app.permissions")
	}
	for i, key := range appDirectives {
		if before.lists[i] != after.lists[i] {
			change.CSPChanged = append(change.CSPChanged, key)
		}
	}
	if len(change.CSPChanged) > 0 {
		fields = append(fields, "app.csp")
	}
	if d.AppPolicyChanges == nil {
		d.AppPolicyChanges = make(map[string]AppPolicyChange)
	}
	d.AppPolicyChanges[name] = change
	return fields
}
