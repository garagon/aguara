package discover

import (
	"cmp"
	"context"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
)

// ApprovalDiff compares two settings snapshots, not runtime access. Tool
// filters control exposure and are deliberately separate from approvals.
type ApprovalDiff struct {
	BaselineFiles         []string               `json:"baseline_files"`
	Changes               []ApprovalChange       `json:"changes"`
	Filters               []ToolFilterChange     `json:"filters"`
	Servers               []ServerStateChange    `json:"servers"`
	ServerIdentityChanges []ServerIdentityChange `json:"server_identity_changes,omitempty"`
	Policies              []PolicyChange         `json:"policies,omitempty"`
	Selections            []SelectionChange      `json:"selections,omitempty"`
}

// SelectionChange compares literal lists from a settings file. A pattern
// is not expanded against servers or tools in a different scope.
type SelectionChange struct {
	Client  string   `json:"client"`
	File    string   `json:"file"`
	Setting string   `json:"setting"`
	Before  []string `json:"before"`
	After   []string `json:"after"`
}

// PartialApprovalDiff contains changes only for files that could be
// compared in full. An empty change list says nothing about skipped files.
type PartialApprovalDiff struct {
	ComparedFiles []string `json:"compared_files"`
	SkippedFiles  []string `json:"skipped_files"`
	ApprovalDiff
}

// PolicyChange describes an explicit policy edit, not a per-tool grant.
type PolicyChange struct {
	Client  string `json:"client"`
	File    string `json:"file"`
	Setting string `json:"setting"`
	Before  string `json:"before"`
	After   string `json:"after"`
}

// ServerStateChange reports a declaration added or removed, or a change
// to a named server's disabled state, independently of tool approvals.
type ServerStateChange struct {
	Client   string `json:"client"`
	File     string `json:"file"`
	Server   string `json:"server"`
	Location string `json:"location,omitempty"`
	Before   string `json:"before"`
	After    string `json:"after"`
}

// ServerIdentityChange identifies which parts of a named declaration
// changed. Neither endpoint values nor reusable fingerprints are returned.
type ServerIdentityChange struct {
	Client            string   `json:"client"`
	File              string   `json:"file"`
	Server            string   `json:"server"`
	Location          string   `json:"location,omitempty"`
	Changed           []string `json:"changed"`
	RetainedApprovals []string `json:"retained_approvals,omitempty"`
}

// ApprovalChange identifies a server default, per-tool mode or MCP
// selector. An unspecified side is not a grant or a denial.
type ApprovalChange struct {
	Client   string `json:"client"`
	File     string `json:"file"`
	Server   string `json:"server,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Selector string `json:"selector,omitempty"`
	Location string `json:"location,omitempty"`
	Before   string `json:"before"`
	After    string `json:"after"`
}

// ToolFilterChange preserves the distinction between an omitted filter
// (nil) and an explicit empty list.
type ToolFilterChange struct {
	Client string   `json:"client"`
	File   string   `json:"file"`
	Server string   `json:"server"`
	Filter string   `json:"filter"`
	Before []string `json:"before"`
	After  []string `json:"after"`
}

// InventoryApprovals compares two copies of the same project. It never
// falls back to user settings or combines declarations across files.
func InventoryApprovals(ctx context.Context, current, previous string) (*InventoryReport, error) {
	return compareInventory(ctx, current, previous, "project")
}

// InventoryUserApprovals reads two explicit snapshots laid out like home
// directories. It never looks up the current user's home.
func InventoryUserApprovals(ctx context.Context, current, previous string) (*InventoryReport, error) {
	return compareInventory(ctx, current, previous, "user")
}

func compareInventory(ctx context.Context, current, previous, scope string) (*InventoryReport, error) {
	if current == "" || previous == "" {
		return nil, errors.New("approval comparison requires two explicit directories")
	}
	paths := approvalPaths(scope == "user")
	now, err := readInventory(ctx, current, scope, paths, true)
	if err != nil {
		return nil, err
	}
	defer now.clearComparisonKeys()
	old, err := readInventory(ctx, previous, scope, paths, true)
	if err != nil {
		return nil, err
	}
	paths = append(paths, profileComparisons(old, now)...)
	if scope == "project" {
		paths = append(paths, sourceSpec{"codex-plugin", portableManifest})
	}
	now.BaselineIssues = old.issuesByFile()
	currentIssues := now.issuesByFile()
	var compared, skipped []string
	d := newApprovalDiff()
	for _, spec := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		a, b := old.sourceFor(spec), now.sourceFor(spec)
		if a.File == "" && b.File == "" {
			continue
		}
		// A Copilot migration can change the filename without changing
		// any grants. Keep both physical paths for partial reports.
		spec.file = cmp.Or(b.File, a.File)
		files := []string{spec.file}
		if a.File != "" && a.File != spec.file {
			files = []string{a.File, spec.file}
		}
		// An unreadable file is not an absent declaration.
		if len(now.BaselineIssues[a.File])+len(currentIssues[b.File]) != 0 {
			skipped = append(skipped, files...)
			continue
		}
		if !d.compareFile(spec, a, b) {
			if now.ComparisonIssues == nil {
				now.ComparisonIssues = make(map[string][]string)
			}
			now.ComparisonIssues[spec.file] = []string{"selector_comparison_limit"}
			skipped = append(skipped, files...)
			continue
		}
		if spec.client == "t3-code" {
			d.compareT3Projects(spec, old.Sources, now.Sources)
		}
		compared = append(compared, files...)
		if a.File != "" {
			d.BaselineFiles = append(d.BaselineFiles, a.File)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now.Partial = now.Partial || old.Partial || len(skipped) != 0
	if !now.Partial {
		now.ApprovalDiff = d
	} else if len(compared) > 0 {
		now.PartialApprovalDiff = &PartialApprovalDiff{ComparedFiles: compared, SkippedFiles: skipped, ApprovalDiff: *d}
	}
	return now, nil
}

func (r *InventoryReport) issuesByFile() map[string][]string {
	if !r.Partial {
		return nil
	}
	issues := make(map[string][]string)
	for _, src := range r.Sources {
		if len(src.Issues) > 0 {
			issues[src.File] = append(issues[src.File], src.Issues...)
		}
	}
	return issues
}

func newApprovalDiff() *ApprovalDiff {
	return &ApprovalDiff{BaselineFiles: []string{}, Changes: []ApprovalChange{}, Filters: []ToolFilterChange{}, Servers: []ServerStateChange{}}
}

func (d *ApprovalDiff) compareFile(spec sourceSpec, a, b InventorySource) bool {
	// The selector budget can run out after producing some changes.
	// Commit all changes together or none of them.
	var file ApprovalDiff
	file.compareServers(spec, a, b)
	file.comparePolicy(spec, a, b)
	switch {
	case spec.client == "opencode":
		file.compareOpenCode(spec, a, b)
	case isCopilotPermissions(spec.file):
		file.compareCopilot(spec, a.savedLocations, b.savedLocations)
	default:
		if !file.compareSelectors(spec, a.MCPPermissions, b.MCPPermissions) {
			return false
		}
	}
	d.Changes = append(d.Changes, file.Changes...)
	d.Filters = append(d.Filters, file.Filters...)
	d.Servers = append(d.Servers, file.Servers...)
	d.ServerIdentityChanges = append(d.ServerIdentityChanges, file.ServerIdentityChanges...)
	d.Policies = append(d.Policies, file.Policies...)
	d.Selections = append(d.Selections, file.Selections...)
	return true
}

func (r *InventoryReport) sourceFor(spec sourceSpec) InventorySource {
	for _, src := range r.Sources {
		sameFile := src.File == spec.file || (spec.file == copilotPermissions && src.File == copilotLegacyPermissions) ||
			(spec.file == portableManifest && src.File == legacyManifest)
		if src.Client == spec.client && sameFile && src.Scope == r.Scope {
			return src
		}
	}
	return InventorySource{}
}

func (d *ApprovalDiff) change(c ApprovalChange) {
	if c.Before == c.After {
		return
	}
	c.Before = orUnspecified(c.Before)
	c.After = orUnspecified(c.After)
	d.Changes = append(d.Changes, c)
}

func approvalKeys[V any](old, now map[string]V) []string {
	keys := make(map[string]struct{}, len(old)+len(now))
	for k := range old {
		keys[k] = struct{}{}
	}
	for k := range now {
		keys[k] = struct{}{}
	}
	return sortedKeys(keys)
}

func (d *ApprovalDiff) comparePolicy(spec sourceSpec, a, b InventorySource) {
	for _, key := range approvalKeys(a.references, b.references) {
		from, was := a.references[key]
		to, is := b.references[key]
		if was && is && from != to {
			d.Policies = append(d.Policies, PolicyChange{spec.client, spec.file, key, "previous", "changed"})
		}
	}
	if spec.client == "codex" || spec.client == "codex-plugin" {
		d.comparePlugins(spec, a, b)
	}
	for _, key := range approvalKeys(a.Selections, b.Selections) {
		if strings.HasPrefix(key, gatewayPrefix) {
			continue // compared with the declaration that starts the gateway
		}
		d.selection(spec, b.scopedSetting(key), a.Selections[key], b.Selections[key])
	}
	add := func(setting, before, after string) {
		d.Policies = append(d.Policies, PolicyChange{spec.client, spec.file, setting, orUnspecified(before), orUnspecified(after)})
	}
	if spec.client == "opencode" || spec.client == "t3-code" {
		prefix := "mcp"
		if spec.client == "t3-code" {
			prefix = b.Scope + ".mcpServers"
		}
		override := func(v bool, present bool) string {
			if !present {
				return ""
			}
			return strconv.FormatBool(v)
		}
		for _, name := range approvalKeys(a.ServerOverrides, b.ServerOverrides) {
			from, wasSet := a.ServerOverrides[name]
			to, isSet := b.ServerOverrides[name]
			if from != to || wasSet != isSet {
				add(prefix+"["+name+"].enabled", override(from, wasSet), override(to, isSet))
			}
		}
	}
	if spec.client == "coderabbit" {
		if a.Usage != b.Usage {
			add("usage", a.Usage, b.Usage)
		}
		if a.disabledSet != b.disabledSet {
			add("disabled_servers", strconv.Itoa(a.DisabledServerCount), strconv.Itoa(b.DisabledServerCount))
		}
	}
	// An explicit empty editor list is not the same as no file override.
	if spec.client == "cursor" {
		from, to := a.MCPPermissions["allow"], b.MCPPermissions["allow"]
		if len(from)+len(to) == 0 && (from == nil) != (to == nil) {
			if from == nil {
				add("mcpAllowlist", "", "[]")
			} else {
				add("mcpAllowlist", "[]", "")
			}
		}
	}
}

func serversByName(entries []Declaration) map[string]Declaration {
	servers := make(map[string]Declaration, len(entries))
	for _, entry := range entries {
		servers[entry.Name] = entry
	}
	return servers
}

func (d *ApprovalDiff) compareServers(spec sourceSpec, old, now InventorySource) {
	before, after := serversByName(old.Servers), serversByName(now.Servers)
	if spec.client == "kimi-code" {
		for _, name := range approvalKeys(old.Inherited, now.Inherited) {
			from, to := old.kimiSettings(name, before[name]), now.kimiSettings(name, after[name])
			d.compareFlag(spec, name, "enabled", from.Enabled, to.Enabled)
			if from.Enabled != nil && !*from.Enabled && to.Enabled != nil && !*to.Enabled {
				continue
			}
			d.compareFlag(spec, name, "deferred", from.Deferred, to.Deferred)
			d.filter(spec, name, "enabledTools", from.Allow, to.Allow)
			d.filter(spec, name, "disabledTools", from.Deny, to.Deny)
		}
	}
	location := ""
	if now.projectKey != [32]byte{} {
		location = now.Scope
	}
	for _, name := range approvalKeys(before, after) {
		a, b := before[name], after[name]
		if a.Name == "" {
			a.State = "absent"
		}
		if b.Name == "" {
			b.State = "absent"
		}
		if a.Name == "" || b.Name == "" || (a.State == "disabled") != (b.State == "disabled") {
			d.Servers = append(d.Servers, ServerStateChange{Client: spec.client, File: spec.file,
				Server: name, Location: location, Before: a.State, After: b.State})
		}
		if !a.comparesTools() && !b.comparesTools() {
			continue
		}
		if a.Name != "" && b.Name != "" {
			changed := identityChanges(a.Transport, b.Transport, old.identities[name], now.identities[name])
			if a.DockerSource != b.DockerSource {
				changed = append(changed, "source")
			}
			if len(changed) > 0 {
				d.ServerIdentityChanges = append(d.ServerIdentityChanges, ServerIdentityChange{
					Client: spec.client, File: spec.file, Server: name, Location: location, Changed: changed,
					RetainedApprovals: retainedApprovals(spec.client, a, b),
				})
			}
		}
		filter := func(key string, from, to []string) {
			d.filter(spec, name, key, from, to)
		}
		if a.DockerGateway != "" || b.DockerGateway != "" {
			key := gatewayKey(name)
			if a.DockerGateway != b.DockerGateway {
				d.Policies = append(d.Policies, PolicyChange{spec.client, spec.file, now.scopedSetting(key + "mode"), orUnspecified(a.DockerGateway), orUnspecified(b.DockerGateway)})
			}
			for _, field := range []string{key + "servers", key + "tools"} {
				d.selection(spec, now.scopedSetting(field), old.Selections[field], now.Selections[field])
			}
		}
		_, wasInherited := old.Inherited[name]
		_, isInherited := now.Inherited[name]
		if wasInherited || isInherited {
			continue // already compared across both Kimi forms
		}
		switch spec.client {
		case "gitlab-duo":
			if a.DefaultApprovalMode == "" && b.DefaultApprovalMode == "" {
				d.autoApprove(spec, name, a, b)
			} else {
				// Switching to all tools does not revoke named approvals.
				d.change(ApprovalChange{Client: spec.client, File: spec.file, Server: name, Before: duoMode(a), After: duoMode(b)})
			}
		case "qwen-code":
			filter("includeTools", a.Allow, b.Allow)
			filter("excludeTools", a.Deny, b.Deny)
			d.change(ApprovalChange{Client: spec.client, File: spec.file, Server: name, Before: a.DefaultApprovalMode, After: b.DefaultApprovalMode})
		case "goose":
			filter("available_tools", a.Allow, b.Allow)
		case "codex":
			filter("enabled_tools", a.Allow, b.Allow)
			filter("disabled_tools", a.Deny, b.Deny)
		case "kiro", "cline":
			filter("disabledTools", a.Deny, b.Deny)
			d.autoApprove(spec, name, a, b)
		case "devin", "antigravity", "factory-droid", "kimi-code":
			d.compareFlag(spec, name, "deferred", a.Deferred, b.Deferred)
			filter("enabledTools", a.Allow, b.Allow)
			filter("disabledTools", a.Deny, b.Deny)
		case "copilot-cli", "shared-mcp", "copilot-profile", "docker-mcp":
			filter("tools", a.Allow, b.Allow)
		}
		if spec.client == "codex" {
			d.codexApprovals(spec, name, "", a, b)
		}
	}
}

// Keep only explicit, named approvals on both declarations. A default,
// wildcard or selector in another file cannot establish this relationship.
func retainedApprovals(client string, a, b Declaration) []string {
	if !a.comparesTools() || !b.comparesTools() || slices.Contains(a.Deny, "*") || slices.Contains(b.Deny, "*") {
		return nil
	}
	var retained []string
	switch client {
	case "codex":
		for tool, mode := range a.ToolApprovalModes {
			if mode == "approve" && b.ToolApprovalModes[tool] == "approve" && !a.excludesTool(tool) && !b.excludesTool(tool) {
				retained = append(retained, tool)
			}
		}
		slices.Sort(retained)
	case "kiro", "cline", "gitlab-duo":
		if client == "kiro" && (slices.Contains(a.AutoApprove, "*") || slices.Contains(b.AutoApprove, "*")) {
			return nil
		}
		// The parser sorts and deduplicates these lists.
		for _, tool := range a.AutoApprove {
			if _, found := slices.BinarySearch(b.AutoApprove, tool); found && tool != "*" && !a.excludesTool(tool) && !b.excludesTool(tool) {
				retained = append(retained, tool)
			}
		}
	}
	return retained
}

func (d *ApprovalDiff) codexApprovals(spec sourceSpec, name, location string, a, b Declaration) {
	// When the allowlist is exhaustive, every tool may already have
	// its own mode. Never report a default that applies to none of them.
	reportDefault := a.DefaultApprovalMode != b.DefaultApprovalMode &&
		(a.canUseDefault(b) || b.canUseDefault(a))
	if reportDefault {
		d.change(ApprovalChange{Client: spec.client, File: spec.file, Server: name, Location: location,
			Before: a.DefaultApprovalMode, After: b.DefaultApprovalMode})
	}
	for _, tool := range approvalKeys(a.ToolApprovalModes, b.ToolApprovalModes) {
		if a.excludesTool(tool) && b.excludesTool(tool) {
			continue
		}
		from, to := a.approvalFor(tool), b.approvalFor(tool)
		if reportDefault && from == a.DefaultApprovalMode && to == b.DefaultApprovalMode {
			continue // already covered by the server default
		}
		d.change(ApprovalChange{Client: spec.client, File: spec.file, Server: name, Location: location,
			Tool: tool, Before: from, After: to})
	}
}

func (d *ApprovalDiff) autoApprove(spec sourceSpec, name string, a, b Declaration) {
	// Only Kiro documents "*" as all tools. Do not expand a wildcard
	// into an invented list or report names that it already covers.
	allowed := func(s Declaration, tool string) string {
		_, exact := slices.BinarySearch(s.AutoApprove, tool)
		_, all := slices.BinarySearch(s.AutoApprove, "*")
		if exact || (all && spec.client == "kiro") {
			return "autoApprove"
		}
		return ""
	}
	namesFor := func(s Declaration) []string {
		if spec.client == "kiro" && slices.Contains(s.AutoApprove, "*") {
			return []string{"*"}
		}
		return s.AutoApprove
	}
	names := slices.Concat(namesFor(a), namesFor(b))
	slices.Sort(names)
	for _, tool := range slices.Compact(names) {
		if a.excludesTool(tool) && b.excludesTool(tool) {
			continue
		}
		d.change(ApprovalChange{Client: spec.client, File: spec.file, Server: name, Tool: tool, Before: allowed(a, tool), After: allowed(b, tool)})
	}
}

func (s Declaration) approvalFor(tool string) string {
	if m := s.ToolApprovalModes[tool]; m != "" {
		return m
	}
	return s.DefaultApprovalMode
}

func (s Declaration) comparesTools() bool {
	return s.Name != "" && s.State != "disabled"
}

func (s Declaration) canUseDefault(other Declaration) bool {
	if !s.comparesTools() {
		return false
	}
	if s.Allow == nil {
		return true
	}
	for _, name := range s.Allow {
		if _, denied := slices.BinarySearch(s.Deny, name); !denied &&
			s.ToolApprovalModes[name] == "" && other.ToolApprovalModes[name] == "" {
			return true
		}
	}
	return false
}

func (s Declaration) excludesTool(tool string) bool {
	if !s.comparesTools() {
		return true
	}
	_, enabled := slices.BinarySearch(s.Allow, tool)
	_, disabled := slices.BinarySearch(s.Deny, tool)
	return disabled || (s.Allow != nil && !enabled)
}

// A selector is compared in its own file. Never split a multi-part
// selector into a guessed server/tool pair: server names can contain "__".
type selectorIndex struct {
	client  string
	actions map[string]string
	globs   []string
}

func indexSelectors(client string, list map[string][]string) selectorIndex {
	r := selectorIndex{client: client, actions: make(map[string]string)}
	order := []string{"deny", "ask", "allow"}
	if client == "devin" || client == "goose" {
		// Within one Devin or Goose file an equally specific allow outranks ask.
		order = []string{"deny", "allow", "ask"}
	}
	for _, action := range order {
		for _, selector := range list[action] {
			for strings.Contains(selector, "**") {
				selector = strings.ReplaceAll(selector, "**", "*")
			}
			if client == "claude-code" {
				rest := strings.TrimPrefix(selector, "mcp__")
				switch {
				case selector == "*":
					selector = "mcp__*"
				case !strings.Contains(rest, "__") && !strings.Contains(rest, "*") && !strings.HasSuffix(rest, "_"):
					selector += "__*"
				}
			}
			if _, exists := r.actions[selector]; exists {
				continue
			}
			r.actions[selector] = action
			if strings.Contains(selector, "*") {
				r.globs = append(r.globs, selector)
			}
		}
	}
	return r
}

// Editor wildcards apply to the server and tool independently. For patterns
// nested inside patterns, require a known covering prefix, not a sample match.
func coversSelector(glob, selector string) bool {
	if glob == selector || glob == "*" {
		return true
	}
	if server, tool, ok := strings.Cut(glob, ":"); ok {
		s, t, valid := strings.Cut(selector, ":")
		return valid && coversSelector(server, s) && coversSelector(tool, t)
	}
	if strings.Contains(selector, "*") {
		prefix, ok := strings.CutSuffix(glob, "*")
		return ok && !strings.Contains(prefix, "*") && strings.HasPrefix(selector, prefix)
	}
	match, _ := path.Match(glob, selector)
	return match
}

// The second result says whether this selector contributes independently.
// A newly added deny for a server should not report every redundant tool.
func (r selectorIndex) action(selector string) (string, bool) {
	direct, fallback := r.actions[selector], ""
	for _, glob := range r.globs {
		if glob == selector || !coversSelector(glob, selector) {
			continue
		}
		candidate := r.actions[glob]
		if candidate == "deny" {
			return "deny", false
		}
		if r.client == "devin" {
			// A server-wide rule overrides an MCP-wide rule at this
			// level. A specific tool overrides either, except for deny.
			if glob != "mcp__*" || fallback == "" {
				fallback = candidate
			}
		} else if fallback != "ask" {
			fallback = candidate
		}
	}
	if direct == "" || direct == fallback || (r.client != "devin" && fallback == "ask" && direct == "allow") {
		return fallback, false
	}
	return direct, true
}

func (d *ApprovalDiff) compareSelectors(spec sourceSpec, old, now map[string][]string) bool {
	if len(old)+len(now) == 0 {
		return true
	}
	a, b := indexSelectors(spec.client, old), indexSelectors(spec.client, now)
	// Bound glob matching independently of the input byte limit. An
	// unchanged selector does not need checking against a changed wildcard:
	// the wildcard itself is the declaration to report.
	budget := 65536
	for _, selector := range approvalKeys(a.actions, b.actions) {
		if a.actions[selector] == b.actions[selector] {
			continue
		}
		budget -= len(a.globs) + len(b.globs)
		if budget < 0 {
			return false
		}
		before, directBefore := a.action(selector)
		after, directAfter := b.action(selector)
		if directBefore || directAfter {
			d.change(ApprovalChange{Client: spec.client, File: spec.file, Selector: selector,
				Before: before, After: after})
		}
	}
	return true
}
