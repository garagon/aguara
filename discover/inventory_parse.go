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

// Keep the readers for explicit tool approvals usable without linking the
// other clients' profile, policy and manifest readers into the browser.
func (s *InventorySource) readApprovalSettings(ctx context.Context, data []byte) bool {
	switch s.Client {
	case "codex":
		root := s.readTOMLServers(data)
		s.pluginSettings(s.section(root, "plugins"))
	case "kiro", "cline", "gitlab-duo":
		s.readMap(s.readJSONSettings(ctx, data), "mcpServers")
	default:
		return false
	}
	return true
}

func (s *InventorySource) readTOMLServers(data []byte) object {
	var root object
	if err := toml.Unmarshal(data, &root); err != nil {
		s.issue("invalid_toml")
		return nil
	}
	s.readMap(root, "mcp_servers")
	return root
}

func (s *InventorySource) readJSONSettings(ctx context.Context, data []byte) object {
	// A duplicate key could otherwise replace a deny rule.
	root, err := captureObject(ctx, data)
	if err != nil {
		s.issue("invalid_json")
		return nil
	}
	return root
}

// parse returns local scopes for Claude Code, T3 Code or Copilot, never the
// project keys themselves. They can contain absolute paths or secrets.
func (s *InventorySource) parse(ctx context.Context, data []byte, comparing bool) []InventorySource {
	if comparing {
		s.identities = make(map[string]serverIdentity)
	}
	if s.readApprovalSettings(ctx, data) {
		return nil
	}
	var root object
	switch s.Client {
	case "claude-subagent", "copilot-profile":
		s.readProfile(ctx, data)
		return nil
	case "goose":
		f := s.yamlSettings(ctx, data)
		if path.Base(s.File) == "permission.yaml" {
			s.goosePermissions(s.section(f, "user"))
		} else {
			s.readMap(f, "extensions")
		}
		return nil
	case "docker-mcp":
		if len(bytes.TrimSpace(data)) != 0 {
			s.dockerSettings(s.yamlSettings(ctx, data))
		}
		return nil
	case "coderabbit":
		s.parsePolicy(data)
		return nil
	case "grok":
		root = s.readTOMLServers(data)
		s.grokPermissions(s.section(root, "permission"))
		return nil
	default:
		if s.Client == "t3-code" || s.Client == "qwen-code" {
			data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
		}
		if s.allowsJSONC() {
			// Qwen strips comments but parses the rest as strict JSON.
			data = inventoryJSONC(data, s.Client != "qwen-code")
		}
		root = s.readJSONSettings(ctx, data)
		if root == nil {
			return nil
		}
	}

	switch s.Client {
	case "qwen-code":
		s.readMap(root, "mcpServers")
		s.qwenSelectors(s.section(root, "mcp"))
	case "amp":
		// This is a literal dotted key, not a nested map.
		s.readMap(root, "amp.mcpServers")
	case "t3-code":
		s.readMap(root, "mcpServers")
		return s.t3Projects(s.section(root, "projectSettingsOverrides"), comparing)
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
	case "shared-mcp", "vscode", "devin", "opencode", "t3-code", "qwen-code":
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

// Only short, non-secret labels belong in the report. Do not echo paths,
// command lines, endpoint URLs, instruction content or parser errors.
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
		if s.Client == "t3-code" && !validT3Name(name) {
			s.issue("invalid_server")
			continue
		}
		if s.Client == "goose" {
			switch fields["type"] {
			case "platform", "builtin", "frontend", "inline_python":
				continue
			}
		}
		if s.Client == "kimi-code" && s.Scope == "project" && s.inheritedKimi(name, fields) {
			continue
		}
		// Only legacy OpenCode and T3 project overrides can toggle
		// an inherited declaration without defining a new endpoint.
		canToggle := s.Client == "opencode" && key == "mcp" && name != "timeout" ||
			s.Client == "t3-code" && strings.HasPrefix(s.Scope, "project-")
		if canToggle && len(fields) == 1 {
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
		endpoint, valid := transportOf(s.Client, fields)
		if !valid {
			s.issue("invalid_endpoint")
			continue
		}
		if !safeLabel(name) {
			s.issue("label_withheld")
			name = "[withheld]"
		} else if s.identities != nil {
			id := endpoint.identity()
			if args, set := fields["args"]; set && endpoint.kind == "stdio" && !validArguments(args) {
				id.unresolved = true
			}
			s.identities[name] = id
		}
		entry := Declaration{Name: name, Transport: endpoint.kind, State: "unspecified"}
		if name != "[withheld]" && endpoint.kind == "stdio" {
			s.gateway(&entry, endpoint)
		}
		switch s.Client {
		case "gitlab-duo":
			s.duoApprovals(fields, &entry)
		case "qwen-code":
			entry.Allow = s.names(fields, "includeTools")
			entry.Deny = s.names(fields, "excludeTools")
			if trust := s.optionalBool(fields, "trust"); trust != nil && *trust {
				entry.DefaultApprovalMode = "trust_if_workspace_trusted"
			}
		case "kimi-code":
			entry.State = s.state(fields, "enabled")
			entry.Deferred = s.optionalBool(fields, "deferred")
			entry.Allow = s.names(fields, "enabledTools")
			entry.Deny = s.names(fields, "disabledTools")
		case "goose":
			entry.State = s.state(fields, "enabled")
			entry.Allow = s.names(fields, "available_tools")
		case "codex", "grok", "t3-code":
			entry.State = s.state(fields, "enabled")
			if s.Client == "codex" {
				s.codexTools(fields, &entry)
			}
		case "kiro", "cline", "devin", "antigravity", "factory-droid":
			entry.State = s.state(fields, "disabled")
			if s.Client != "cline" {
				entry.Deny = s.names(fields, "disabledTools")
			}
			if s.Client == "antigravity" || s.Client == "factory-droid" {
				entry.Allow = s.names(fields, "enabledTools")
			}
			if s.Client == "kiro" || s.Client == "cline" {
				entry.AutoApprove = s.names(fields, "autoApprove")
			}
		case "copilot-cli", "shared-mcp", "copilot-profile":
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
		if raw, set := transport["args"]; set && !validArguments(raw) {
			return false
		}
	case "sse", "streamableHttp":
		field = "headers"
	default:
		return false
	}
	return validStringMap(transport, field)
}

func validStringMap(fields object, key string) bool {
	raw, present := fields[key]
	if !present {
		return true
	}
	values, ok := raw.(object)
	if !ok {
		return false
	}
	for _, v := range values {
		if _, ok := v.(string); !ok {
			return false
		}
	}
	return true
}

// An endpoint is scoped to the parser. It must never be stored on a report.
type inventoryEndpoint struct {
	kind    string
	command string
	args    []any
	remote  *url.URL
}

func transportOf(client string, f object) (inventoryEndpoint, bool) {
	switch client {
	case "gitlab-duo", "qwen-code", "kimi-code", "goose", "claude-subagent", "copilot-profile", "codex-plugin":
		return clientEndpoint(client, f)
	case "t3-code":
		var valid bool
		f, valid = t3Transport(f)
		if !valid {
			return inventoryEndpoint{}, false
		}
	case "cline":
		if nested, ok := f["transport"].(object); ok {
			if !validClineTransport(f, nested) {
				return inventoryEndpoint{}, false
			}
			f = nested
		}
	}
	_, local := f["command"]
	endpoint, remote := f["url"]
	if client == "antigravity" {
		if alias, ok := f["serverUrl"]; ok {
			if remote {
				return inventoryEndpoint{}, false
			}
			endpoint, remote = alias, true
		}
	}
	if local == remote {
		return inventoryEndpoint{}, false
	}
	typeKey := "type"
	if client == "devin" || client == "amp" {
		typeKey = "transport"
	}
	raw, present := f[typeKey]
	kind, valid := raw.(string)
	if present && (!valid || kind == "") {
		return inventoryEndpoint{}, false
	}
	if local {
		return localEndpoint(client, kind, f)
	}
	addr, _ := endpoint.(string)
	return remoteEndpoint(client, kind, f, addr)
}

func localEndpoint(client, kind string, f object) (inventoryEndpoint, bool) {
	command := f["command"]
	argv, _ := f["args"].([]any)
	switch client {
	case "factory-droid", "amp", "warp", "t3-code":
		if args, present := f["args"]; (present || client == "warp") && !validArguments(args) {
			return inventoryEndpoint{}, false
		}
		if client != "t3-code" && !validStringMap(f, "env") {
			return inventoryEndpoint{}, false
		}
		if (client == "factory-droid" && kind == "local") || (client == "amp" && kind != "") {
			return inventoryEndpoint{}, false
		}
	case "opencode":
		args, ok := command.([]any)
		if !ok || len(args) == 0 || kind != "local" || !validArguments(args) {
			return inventoryEndpoint{}, false
		}
		command, argv = args[0], args[1:]
	}
	cmd, ok := command.(string)
	return inventoryEndpoint{kind: "stdio", command: cmd, args: argv},
		ok && strings.TrimSpace(cmd) != "" && (kind == "" || kind == "local" || kind == "stdio")
}

func remoteEndpoint(client, kind string, f object, addr string) (inventoryEndpoint, bool) {
	switch client {
	case "factory-droid", "amp", "warp":
		if !validStringMap(f, "headers") {
			return inventoryEndpoint{}, false
		}
	}
	switch client {
	case "factory-droid":
		if kind != "http" && kind != "sse" {
			return inventoryEndpoint{}, false
		}
	case "amp":
		if kind != "" && kind != "http" && kind != "sse" && kind != "http-first" {
			return inventoryEndpoint{}, false
		}
		if kind == "http-first" {
			kind = "remote" // negotiates; it does not select a specific transport
		}
	case "opencode":
		if kind != "remote" {
			return inventoryEndpoint{}, false
		}
	}
	parsed := parseServerURL(addr)
	if parsed == nil {
		return inventoryEndpoint{}, false
	}
	switch kind {
	case "streamableHttp":
		if client != "cline" {
			return inventoryEndpoint{}, false
		}
		kind = "streamable-http"
	case "", "remote":
		kind = "remote"
	case "http", "sse", "streamable-http":
	default:
		return inventoryEndpoint{}, false
	}
	return inventoryEndpoint{kind: kind, remote: parsed}, true
}

func parseServerURL(addr string) *url.URL {
	parsed, err := url.Parse(addr)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil
	}
	return parsed
}

func validArguments(value any) bool {
	args, ok := value.([]any)
	if !ok {
		return false
	}
	for _, arg := range args {
		if _, ok := arg.(string); !ok {
			return false
		}
	}
	return true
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
	return s.labels(f, key, func(name string) bool { return name == "*" || safeLabel(name) })
}

func (s *InventorySource) labels(f object, key string, valid func(string) bool) []string {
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
		if !ok || !valid(name) {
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
