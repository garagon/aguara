package discover

import (
	"encoding/json"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

var permissionPart = regexp.MustCompile(`^[A-Za-z0-9_.*-]{1,128}$`)

func safePermissionPart(v string) bool {
	return permissionPart.MatchString(v) && !plainHit(v) && !plainHit(strings.ReplaceAll(v, "*", ""))
}

func (s *InventorySource) permission(action, selector string) {
	if s.MCPPermissions == nil {
		s.MCPPermissions = make(map[string][]string)
	}
	s.MCPPermissions[action] = append(s.MCPPermissions[action], selector)
}

func (s *InventorySource) sortPermissions() {
	for action, names := range s.MCPPermissions {
		slices.Sort(names)
		s.MCPPermissions[action] = slices.Compact(names)
	}
}

// Only mcpAllowlist is in scope. Terminal allowlists and classifier
// instructions can contain arbitrary commands, paths and secrets.
func (s *InventorySource) cursorPermissions(root object) {
	raw, exists := root["mcpAllowlist"]
	if !exists {
		return
	}
	items, ok := raw.([]any)
	if !ok {
		s.issue("invalid_permissions")
		return
	}
	// An empty list overrides the editor's list, unlike an absent key.
	s.MCPPermissions = map[string][]string{"allow": {}}
	for _, item := range items {
		name, valid := item.(string)
		if !valid {
			s.issue("invalid_permissions")
			continue
		}
		server, tool, hasColon := strings.Cut(name, ":")
		if !hasColon {
			continue // ignored by the editor
		}
		if !safePermissionPart(server) || !safePermissionPart(tool) {
			s.issue("unsupported_selector")
			continue
		}
		s.permission("allow", strings.ToLower(name))
	}
	s.sortPermissions()
}

// Grok Terminal accepts both MCPTool(server__tool) and structured rules.
// Keep its syntax separate from the shared Cursor / Grok editor settings.
func (s *InventorySource) grokPermissions(p object) {
	for _, action := range []string{"allow", "ask", "deny"} {
		raw, exists := p[action]
		if !exists {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			s.issue("invalid_permissions")
			continue
		}
		for _, item := range items {
			name, valid := item.(string)
			switch {
			case !valid:
				s.issue("invalid_permissions")
			case name == "MCPTool":
				s.permission(action, "*")
			case strings.HasPrefix(name, "MCPTool("):
				pattern, closed := strings.CutSuffix(strings.TrimPrefix(name, "MCPTool("), ")")
				if !closed {
					s.issue("unsupported_selector")
					continue
				}
				s.grokSelector(action, pattern)
			}
		}
	}
	if raw, exists := p["rules"]; exists {
		rules, ok := raw.([]any)
		if !ok {
			s.issue("invalid_permissions")
		}
		for _, raw := range rules {
			rule, ok := raw.(object)
			tool, valid := rule["tool"].(string)
			if !ok || !valid {
				s.issue("invalid_permissions")
				continue
			}
			if tool != "mcp" && tool != "any" {
				continue
			}
			action, _ := rule["action"].(string)
			pattern := "*"
			if raw, present := rule["pattern"]; present {
				pattern, _ = raw.(string)
			}
			if tool == "any" && pattern != "*" {
				// A pattern for arbitrary tools is not an MCP identifier.
				continue
			}
			s.grokSelector(action, pattern)
		}
	}
	s.sortPermissions()
}

func (s *InventorySource) grokSelector(action, pattern string) {
	if action != "allow" && action != "deny" && action != "ask" {
		s.issue("invalid_permissions")
		return
	}
	if pattern != "*" {
		server, tool, ok := strings.Cut(pattern, "__")
		if !ok || !safePermissionPart(server) || !safePermissionPart(tool) || plainHit(pattern) {
			s.issue("unsupported_selector")
			return
		}
	}
	s.permission(action, pattern)
}

// OpenCode v2 reserves mcp.timeout for durations, not server toggles.
func openCodeTimeout(raw any) bool {
	fields, ok := raw.(object)
	if !ok {
		return false
	}
	for key, value := range fields {
		switch key {
		case "startup", "catalog", "execution":
		default:
			return false
		}
		n, ok := value.(json.Number)
		if !ok {
			return false
		}
		ms, err := n.Int64()
		if err != nil || ms < 1 || ms > 1<<53-1 {
			return false
		}
	}
	return true
}

// OpenCode v2 uses the last matching rule, not deny-first precedence.
// Only bind an action to a server declared in this file. A server named
// "a.b" is normalized to "a_b"; its tools can collide with those of "a".
func (s *InventorySource) openCodePermissions(root object) {
	raw, ok := root["permissions"]
	if !ok || len(s.Servers) == 0 {
		return
	}
	rules, ok := raw.([]any)
	if !ok {
		s.issue("invalid_permissions")
		return
	}
	servers := openCodeServers(s.Servers)
	names := sortedKeys(servers)

	// Walk backwards so broader later rules can discard earlier ones.
	// Only exact tools and server-wide wildcards have unambiguous scope.
	seen := make(map[string]bool)
	for i := len(rules) - 1; i >= 0; i-- {
		rule, _ := rules[i].(object)
		action, a := rule["action"].(string)
		resource, r := rule["resource"].(string)
		effect, e := rule["effect"].(string)
		if !a || !r || !e || (effect != "allow" && effect != "deny" && effect != "ask") {
			s.issue("invalid_permissions")
			continue
		}
		if s.PermissionFallback != "" {
			continue // shadowed, but still validate each rule's structure
		}
		// The resource value for a call is the single character "*".
		if resource == "" || strings.Trim(resource, "*?") != "" || strings.Count(resource, "?") > 1 {
			continue
		}
		action = openCodeName(action)
		switch action {
		case "external_directory", "generate_image", "opencode_list_mcp_resources", "opencode_read_mcp_resource":
			continue
		case "*":
			s.PermissionFallback = effect
			continue
		}
		if seen[action] {
			continue
		}
		prefix, matches := servers.prefix(action)
		if matches == 0 {
			// A wildcard in the server part could shadow a named tool.
			// Don't silently treat such a rule as unrelated.
			if i := strings.IndexAny(action, "*?"); i >= 0 {
				pos, _ := slices.BinarySearch(names, action[:i])
				if pos < len(names) && strings.HasPrefix(names[pos], action[:i]) {
					s.issue("unsupported_selector")
				}
			}
			continue
		}
		tool := action[len(prefix):]
		if matches != 1 || plainHit(action) || (tool != "*" && (!safeLabel(tool) || strings.Contains(tool, "."))) {
			s.issue("unsupported_selector")
			continue
		}
		if !seen[prefix+"*"] {
			s.permission(effect, action)
			seen[action] = true
		}
	}
	s.sortPermissions()
}

func openCodeName(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(name)
	}
	return name
}

type openCodePrefixes map[string]int

func openCodeServers(entries []Declaration) openCodePrefixes {
	m := make(openCodePrefixes, len(entries))
	for _, s := range entries {
		m[openCodeName(strings.ReplaceAll(s.Name, ".", "_"))+"_"]++
	}
	return m
}

func (m openCodePrefixes) prefix(action string) (string, int) {
	prefix, matches := "", 0
	for i := 0; i < len(action) && i <= 128; i++ {
		if action[i] == '_' && m[action[:i+1]] != 0 {
			prefix = action[:i+1]
			matches += m[prefix]
		}
	}
	return prefix, matches
}

// The input was reduced in rule order. A remaining named exception
// therefore takes precedence over the server rule and the global rule.
func (d *ApprovalDiff) compareOpenCode(spec sourceSpec, before, after InventorySource) {
	if len(before.MCPPermissions)+len(after.MCPPermissions) == 0 && before.PermissionFallback == after.PermissionFallback {
		return
	}
	a := indexSelectors(spec.client, before.MCPPermissions).actions
	b := indexSelectors(spec.client, after.MCPPermissions).actions
	a["*"], b["*"] = before.PermissionFallback, after.PermissionFallback
	active := make(openCodePrefixes)
	for _, entries := range [][]Declaration{before.Servers, after.Servers} {
		for _, s := range entries {
			if s.comparesTools() {
				active[openCodeName(strings.ReplaceAll(s.Name, ".", "_"))+"_"] = 1
			}
		}
	}
	if len(active) == 0 {
		return
	}
	resolve := func(actions map[string]string, selector, prefix string) (string, bool) {
		inherited := actions["*"]
		if wide := prefix + "*"; selector != wide && actions[wide] != "" {
			inherited = actions[wide]
		}
		if v := actions[selector]; v != "" {
			return v, v != inherited
		}
		return inherited, false
	}
	for _, selector := range approvalKeys(a, b) {
		if a[selector] == b[selector] {
			continue
		}
		if selector == "*" {
			d.Policies = append(d.Policies, PolicyChange{spec.client, spec.file, "permissions[*]", orUnspecified(a["*"]), orUnspecified(b["*"])})
			continue
		}
		prefix, n := active.prefix(selector)
		if n == 0 {
			continue
		}
		from, changedBefore := resolve(a, selector, prefix)
		to, changedAfter := resolve(b, selector, prefix)
		if changedBefore || changedAfter {
			d.change(ApprovalChange{Client: spec.client, File: spec.file, Selector: selector, Before: from, After: to})
		}
	}
}

func orUnspecified(value string) string {
	if value == "" {
		return "unspecified"
	}
	return value
}
