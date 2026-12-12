package discover

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"
)

type object = map[string]any

// parse returns local scopes for Claude Code or Copilot, never the
// project keys themselves. They can contain absolute paths or secrets.
func (s *InventorySource) parse(ctx context.Context, data []byte, comparing bool) []InventorySource {
	var root object
	switch s.Client {
	case "coderabbit":
		s.parsePolicy(data)
		return nil
	case "codex", "grok":
		if err := toml.Unmarshal(data, &root); err != nil {
			s.issue("invalid_toml")
			return nil
		}
		s.readMap(root, "mcp_servers")
		if s.Client == "grok" {
			s.grokPermissions(s.section(root, "permission"))
		}
		return nil
	default:
		if s.allowsJSONC() {
			data = inventoryJSONC(data)
		}
		// Reject duplicates in both modes: the last duplicate key could
		// otherwise replace a deny rule in the ordinary inventory.
		var err error
		root, err = captureObject(ctx, data)
		if err != nil {
			s.issue("invalid_json")
			return nil
		}
	}

	switch s.Client {
	case "copilot-cli":
		if isCopilotPermissions(s.File) {
			return s.copilotLocations(s.section(root, "locations"))
		}
		s.readMap(root, "mcpServers")
	case "devin", "antigravity":
		switch path.Base(s.File) {
		case "config.json", "config.local.json", "settings.json":
			// Devin migrates legacy mcpServers out of its main config
			// on startup. Report the original file, not a merged view.
			if s.Client == "devin" {
				s.readMap(root, "mcpServers")
			}
			s.mcpSelectors(s.section(root, "permissions"), comparing)
		default:
			s.readMap(root, "mcpServers")
		}
	case "cursor":
		if s.File == ".cursor/permissions.json" {
			s.cursorPermissions(root)
		} else {
			s.readMap(root, "mcpServers")
		}
	case "opencode":
		mcp := s.section(root, "mcp")
		// Older OpenCode configurations name servers directly under
		// mcp, including the legal name "servers".
		if candidate, exists := mcp["servers"]; exists {
			nested, _ := candidate.(object)
			_, cmd := nested["command"].([]any)
			_, url := nested["url"].(string)
			if !cmd && !url {
				// The direct and nested maps can name the same server.
				// Do not infer a removal by silently dropping either one.
				for key, value := range mcp {
					if key == "servers" || (key == "timeout" && openCodeTimeout(value)) {
						continue
					}
					s.issue("mixed_mcp_formats")
					break
				}
				s.readMap(mcp, "servers")
				s.openCodePermissions(root)
				return nil
			}
		}
		s.readMap(root, "mcp")
	case "vscode":
		s.readMap(root, "servers")
	case "claude-code":
		if s.File != ".claude.json" {
			s.mcpSelectors(s.section(root, "permissions"), comparing)
			return nil
		}
		s.readMap(root, "mcpServers")
		projects := s.section(root, "projects")
		var locals []InventorySource
		for _, key := range sortedKeys(projects) {
			p, ok := projects[key].(object)
			if !ok {
				s.issue("invalid_project")
				continue
			}
			if _, has := p["mcpServers"]; !has {
				continue
			}
			local := InventorySource{Client: s.Client, File: s.File, Scope: fmt.Sprintf("local-%d", len(locals)+1), Servers: []Declaration{}}
			local.readMap(p, "mcpServers")
			locals = append(locals, local)
		}
		return locals
	default:
		s.readMap(root, "mcpServers")
	}
	return nil
}

func (s *InventorySource) allowsJSONC() bool {
	switch s.Client {
	case "copilot-cli":
		return !isCopilotPermissions(s.File)
	case "shared-mcp", "vscode", "devin", "opencode":
		return true
	case "cursor":
		return s.File == ".cursor/permissions.json"
	default:
		return strings.HasSuffix(s.File, ".jsonc")
	}
}

func (s *InventorySource) section(root object, key string) object {
	v, present := root[key]
	if !present {
		return nil
	}
	out, ok := v.(object)
	if !ok {
		s.issue("invalid_section")
	}
	return out
}

// Server and tool identifiers are the only user-controlled strings in
// the report. Do not echo paths, command lines, endpoint URLs or parser errors.
var inventoryLabel = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)

func safeLabel(name string) bool {
	return inventoryLabel.MatchString(name) && !plainHit(name)
}

// Preserve the selectors, not a computed permission. No other permission
// strings can enter the report, in particular no shell or file patterns.
var claudeSelector = regexp.MustCompile(`^mcp__[a-zA-Z0-9_.*-]{1,256}$`)

func (s *InventorySource) mcpSelectors(permissions object, comparing bool) {
	for _, action := range []string{"allow", "ask", "deny"} {
		raw, exists := permissions[action]
		if !exists {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			s.issue("invalid_permissions")
			continue
		}
		for _, item := range items {
			name, ok := item.(string)
			if !ok {
				s.issue("invalid_permissions")
				continue
			}
			if s.Client == "antigravity" {
				if target, mcp := strings.CutPrefix(name, "mcp("); mcp {
					selector, closed := strings.CutSuffix(target, ")")
					server, tool, ok := strings.Cut(selector, "/")
					if !closed || (selector != "*" && (!ok || !safeLabel(server) || (tool != "*" && !safeLabel(tool)))) {
						s.issue("unsupported_selector")
						continue
					}
					s.permission(action, selector)
				}
				continue
			}
			// A global ask or deny covers MCP tools too. Keep its literal
			// spelling so it cannot be mistaken for an MCP-only declaration.
			if s.Client == "claude-code" && comparing && name == "*" && action != "allow" {
				s.permission(action, name)
				continue
			}
			rest, mcp := strings.CutPrefix(name, "mcp__")
			if !mcp {
				continue
			}
			server, tool, hasTool := strings.Cut(rest, "__")
			if s.Client == "devin" {
				if rest != "*" && (!hasTool || !safeLabel(server) || (tool != "*" && !safeLabel(tool)) || plainHit(name)) {
					s.issue("unsupported_selector")
					continue
				}
				s.permission(action, name)
				continue
			}
			// Only an allow glob after a literal mcp__server__ prefix
			// grants access. The shell-style server:* has no such prefix.
			if s.Client == "claude-code" && action == "allow" && !hasTool {
				if prefix, colon := strings.CutSuffix(rest, ":*"); colon && safeLabel(prefix) {
					s.IgnoredAllowGlobs++
					continue
				}
			}
			if !claudeSelector.MatchString(name) || plainHit(name) || plainHit(server) || plainHit(tool) ||
				server == "" || (hasTool && tool == "") {
				s.issue("unsupported_selector")
				continue
			}
			if s.Client == "claude-code" && action == "allow" && strings.Contains(server, "*") {
				s.IgnoredAllowGlobs++
				continue
			}
			s.permission(action, name)
		}
	}
	s.sortPermissions()
}

func (s *InventorySource) readMap(root object, key string) {
	entries := s.section(root, key)
	for _, name := range sortedKeys(entries) {
		fields, ok := entries[name].(object)
		if !ok {
			s.issue("invalid_server")
			continue
		}
		if s.Client == "opencode" && key == "mcp" && name == "timeout" && openCodeTimeout(fields) {
			continue
		}
		if s.Client == "opencode" && key == "mcp" && name != "timeout" && len(fields) == 1 {
			// The legacy direct map accepts exactly { "enabled": bool }
			// as an override. A nested v2 server still needs an endpoint.
			if enabled, ok := fields["enabled"].(bool); ok {
				if !safeLabel(name) {
					s.issue("label_withheld")
					continue
				}
				if s.ServerOverrides == nil {
					s.ServerOverrides = make(map[string]bool)
				}
				s.ServerOverrides[name] = enabled
				continue
			}
		}
		transport, valid := transportOf(s.Client, fields)
		if !valid {
			s.issue("invalid_endpoint")
			continue
		}
		if !safeLabel(name) {
			s.issue("label_withheld")
			name = "[withheld]"
		}
		entry := Declaration{Name: name, Transport: transport, State: "unspecified"}
		switch s.Client {
		case "codex", "grok":
			entry.State = s.state(fields, "enabled")
			if s.Client == "codex" {
				entry.Allow = s.names(fields, "enabled_tools")
				entry.Deny = s.names(fields, "disabled_tools")
				entry.DefaultApprovalMode = s.approvalMode(fields, "default_tools_approval_mode")
				tools := s.section(fields, "tools")
				for _, name := range sortedKeys(tools) {
					mode := s.approvalMode(s.section(tools, name), "approval_mode")
					if mode == "" {
						continue
					}
					if !safeLabel(name) {
						s.issue("label_withheld")
						continue
					}
					if entry.ToolApprovalModes == nil {
						entry.ToolApprovalModes = make(map[string]string)
					}
					entry.ToolApprovalModes[name] = mode
				}
			}
		case "kiro", "cline", "devin", "antigravity":
			entry.State = s.state(fields, "disabled")
			if s.Client != "cline" {
				entry.Deny = s.names(fields, "disabledTools")
			}
			if s.Client == "antigravity" {
				entry.Allow = s.names(fields, "enabledTools")
			}
			if s.Client == "kiro" || s.Client == "cline" {
				entry.AutoApprove = s.names(fields, "autoApprove")
			}
		case "copilot-cli", "shared-mcp":
			// tools in a shared .mcp.json describes Copilot CLI's filter.
			// It does not constrain another client reading the same file.
			entry.Allow = s.names(fields, "tools")
		case "opencode":
			if key == "servers" {
				entry.State = s.state(fields, "disabled")
			} else {
				entry.State = s.state(fields, "enabled")
			}
		}
		s.Servers = append(s.Servers, entry)
	}
}

func (s *InventorySource) approvalMode(fields object, key string) string {
	v, exists := fields[key]
	if !exists {
		return ""
	}
	mode, _ := v.(string)
	switch mode {
	case "auto", "prompt", "writes", "approve":
		return mode
	}
	s.issue("invalid_approval_mode")
	return ""
}

// Cline CLI nests the endpoint, but disabled and autoApprove stay on the
// server. Check the shape of private fields without adding them to reports.
func validClineTransport(server, transport object) bool {
	for _, k := range []string{"type", "command", "url"} {
		if _, mixed := server[k]; mixed {
			return false
		}
	}
	if raw, set := server["remoteConfigured"]; set {
		if _, ok := raw.(bool); !ok {
			return false
		}
	}
	var field string
	switch transport["type"] {
	case "stdio":
		field = "env"
		if raw, set := transport["cwd"]; set {
			if _, ok := raw.(string); !ok {
				return false
			}
		}
		if raw, set := transport["args"]; set {
			args, ok := raw.([]any)
			if !ok {
				return false
			}
			for _, arg := range args {
				if _, ok := arg.(string); !ok {
					return false
				}
			}
		}
	case "sse", "streamableHttp":
		field = "headers"
	default:
		return false
	}
	if raw, set := transport[field]; set {
		values, ok := raw.(object)
		if !ok {
			return false
		}
		for _, v := range values {
			if _, ok := v.(string); !ok {
				return false
			}
		}
	}
	return true
}

func transportOf(client string, f object) (string, bool) {
	if client == "cline" {
		if nested, ok := f["transport"].(object); ok {
			if !validClineTransport(f, nested) {
				return "", false
			}
			f = nested
		}
	}
	command, local := f["command"]
	endpoint, remote := f["url"]
	if client == "antigravity" {
		if alias, ok := f["serverUrl"]; ok {
			if remote {
				return "", false
			}
			endpoint, remote = alias, true
		}
	}
	if local == remote {
		return "", false
	}
	typeKey := "type"
	if client == "devin" {
		typeKey = "transport"
	}
	raw, present := f[typeKey]
	kind, valid := raw.(string)
	if present && (!valid || kind == "") {
		return "", false
	}
	if local {
		if client == "opencode" {
			args, ok := command.([]any)
			if !ok || len(args) == 0 || kind != "local" {
				return "", false
			}
			for _, arg := range args {
				if _, ok := arg.(string); !ok {
					return "", false
				}
			}
			command = args[0]
		}
		cmd, ok := command.(string)
		return "stdio", ok && strings.TrimSpace(cmd) != "" && (kind == "" || kind == "local" || kind == "stdio")
	}
	addr, ok := endpoint.(string)
	if !ok || (client == "opencode" && kind != "remote") {
		return "", false
	}
	parsed, err := url.Parse(addr)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", false
	}
	switch kind {
	case "streamableHttp":
		return "streamable-http", client == "cline"
	case "", "remote":
		return "remote", true
	case "http", "sse", "streamable-http":
		return kind, true
	}
	return "", false
}

func (s *InventorySource) state(f object, key string) string {
	value, has := f[key]
	if !has {
		return "unspecified"
	}
	b, ok := value.(bool)
	if !ok {
		s.issue("invalid_state")
		return "unknown"
	}
	if b == (key == "enabled") {
		return "enabled"
	}
	return "disabled"
}

func (s *InventorySource) names(f object, key string) []string {
	v, present := f[key]
	if !present {
		return nil
	}
	names, ok := v.([]any)
	if !ok {
		s.issue("invalid_filter")
		return nil
	}
	out := make([]string, 0, len(names))
	for _, item := range names {
		name, ok := item.(string)
		if !ok || (name != "*" && !safeLabel(name)) {
			s.issue("invalid_filter")
			return nil
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *InventorySource) parsePolicy(data []byte) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var file object
	var extra yaml.Node
	if decoder.Decode(&file) != nil || file == nil || decoder.Decode(&extra) != io.EOF {
		s.issue("invalid_yaml")
		return
	}
	mcp := s.section(s.section(file, "knowledge_base"), "mcp")
	if raw, exists := mcp["usage"]; exists {
		usage, _ := raw.(string)
		switch usage {
		case "enabled", "disabled", "auto":
			s.Usage = usage
		default:
			s.issue("invalid_policy")
		}
	}
	raw, exists := mcp["disabled_servers"]
	if !exists {
		return
	}
	names, ok := raw.([]any)
	if !ok {
		s.issue("invalid_policy")
		return
	}
	var excluded []string
	for _, name := range names {
		if v, ok := name.(string); !ok || strings.TrimSpace(v) == "" {
			s.issue("invalid_policy")
			return
		} else {
			excluded = append(excluded, v)
		}
	}
	slices.Sort(excluded)
	excluded = slices.Compact(excluded)
	s.DisabledServerCount = len(excluded)
	if len(excluded) > 0 {
		// Compare replaced labels even if the count stays the same. Never
		// expose repository-specific names or the digest in either output.
		encoded, _ := json.Marshal(excluded)
		s.disabledSet = sha256.Sum256(encoded)
	}
}
