package discover

import "strings"

// PluginSettings contains Codex policy, not installed plugins or server
// declarations. The same server name can occur under different plugins.
type PluginSettings struct {
	Enabled   *bool                     `json:"enabled,omitempty"`
	Overrides map[string]PluginOverride `json:"overrides,omitempty"`
}

// PluginOverride is scoped to one plugin/server pair in config.toml.
type PluginOverride struct {
	Enabled             *bool             `json:"enabled,omitempty"`
	Allow               []string          `json:"allow"`
	Deny                []string          `json:"deny"`
	DefaultApprovalMode string            `json:"default_approval_mode,omitempty"`
	ToolApprovalModes   map[string]string `json:"tool_approval_modes,omitempty"`
}

func (s *InventorySource) codexTools(fields object, d *Declaration) {
	d.Allow = s.names(fields, "enabled_tools")
	d.Deny = s.names(fields, "disabled_tools")
	d.DefaultApprovalMode = s.approvalMode(fields, "default_tools_approval_mode")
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
		if d.ToolApprovalModes == nil {
			d.ToolApprovalModes = make(map[string]string)
		}
		d.ToolApprovalModes[name] = mode
	}
}

func (s *InventorySource) pluginSettings(plugins object) {
	for _, label := range sortedKeys(plugins) {
		name, market, _ := strings.Cut(label, "@")
		if label != "_default" && (!safeLabel(name) || !safeLabel(market) || plainHit(label)) {
			s.issue("label_withheld")
			continue
		}
		fields := s.section(plugins, label)
		p := PluginSettings{Enabled: s.optionalBool(fields, "enabled")}
		servers := s.section(fields, "mcp_servers")
		for _, server := range sortedKeys(servers) {
			if label == "_default" || !safeLabel(server) {
				s.issue("invalid_server")
				continue
			}
			v := s.section(servers, server)
			var d Declaration
			s.codexTools(v, &d)
			if p.Overrides == nil {
				p.Overrides = make(map[string]PluginOverride)
			}
			p.Overrides[server] = PluginOverride{Enabled: s.optionalBool(v, "enabled"),
				Allow: d.Allow, Deny: d.Deny, DefaultApprovalMode: d.DefaultApprovalMode, ToolApprovalModes: d.ToolApprovalModes}
		}
		if p.Enabled != nil || len(p.Overrides) != 0 {
			if s.Plugins == nil {
				s.Plugins = make(map[string]PluginSettings)
			}
			s.Plugins[label] = p
		}
	}
}

// Use the same override/default precedence as direct Codex declarations.
// This temporary view is never added to the list of connections.
func (p PluginSettings) toolPolicy(name string) Declaration {
	v, ok := p.Overrides[name]
	if !ok {
		return Declaration{}
	}
	d := Declaration{Name: name, Allow: v.Allow, Deny: v.Deny, DefaultApprovalMode: v.DefaultApprovalMode, ToolApprovalModes: v.ToolApprovalModes}
	if p.Enabled != nil && !*p.Enabled || v.Enabled != nil && !*v.Enabled {
		d.State = "disabled"
	}
	return d
}

func (d *ApprovalDiff) comparePlugins(spec sourceSpec, old, now InventorySource) {
	if old.PluginMCPFile != now.PluginMCPFile {
		d.Policies = append(d.Policies, PolicyChange{spec.client, spec.file, "mcpServers", orUnspecified(old.PluginMCPFile), orUnspecified(now.PluginMCPFile)})
	}
	for _, plugin := range approvalKeys(old.Plugins, now.Plugins) {
		a, b := old.Plugins[plugin], now.Plugins[plugin]
		prefix := "plugins[" + plugin + "]"
		d.flag(spec, prefix+".enabled", a.Enabled, b.Enabled)
		// A plugin's explicit state overrides the in-file activation
		// default. Do not infer installation or merge other files.
		if a.Enabled == nil {
			a.Enabled = old.Plugins["_default"].Enabled
		}
		if b.Enabled == nil {
			b.Enabled = now.Plugins["_default"].Enabled
		}
		for _, name := range approvalKeys(a.Overrides, b.Overrides) {
			key := prefix + ".mcp_servers[" + name + "]."
			from, to := a.toolPolicy(name), b.toolPolicy(name)
			d.flag(spec, key+"enabled", a.Overrides[name].Enabled, b.Overrides[name].Enabled)
			if !from.comparesTools() && !to.comparesTools() {
				continue
			}
			d.selection(spec, key+"enabled_tools", from.Allow, to.Allow)
			d.selection(spec, key+"disabled_tools", from.Deny, to.Deny)
			d.codexApprovals(spec, name, plugin, from, to)
		}
	}
}
