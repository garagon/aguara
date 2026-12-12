package discover

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"
)

// ApprovalDiff compares two project snapshots, not runtime access. Tool
// filters control exposure and are deliberately separate from approvals.
type ApprovalDiff struct {
	BaselineFiles []string            `json:"baseline_files"`
	Changes       []ApprovalChange    `json:"changes"`
	Filters       []ToolFilterChange  `json:"filters"`
	Servers       []ServerStateChange `json:"servers"`
}

// ServerStateChange reports an explicit disable or the reversal of one
// on the same named Codex server, independently of its approval modes.
type ServerStateChange struct {
	Server string `json:"server"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// ApprovalChange identifies a Codex default (no Tool), per-tool mode, or
// Claude Code selector. An unspecified side is not a grant or a denial.
type ApprovalChange struct {
	Client   string `json:"client"`
	File     string `json:"file"`
	Server   string `json:"server,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Selector string `json:"selector,omitempty"`
	Before   string `json:"before"`
	After    string `json:"after"`
}

// ToolFilterChange preserves the distinction between an omitted filter
// (nil) and an explicit empty list.
type ToolFilterChange struct {
	Server string   `json:"server"`
	Filter string   `json:"filter"`
	Before []string `json:"before"`
	After  []string `json:"after"`
}

// InventoryApprovals reads only Codex and Claude Code project settings.
// The caller supplies two directories for the same project. Do not fall
// back to user settings or combine declarations across files.
func InventoryApprovals(ctx context.Context, current, previous string) (*InventoryReport, error) {
	if current == "" || previous == "" {
		return nil, errors.New("approval comparison requires two project directories")
	}
	paths := approvalPaths()
	now, err := readInventory(ctx, current, "project", paths, true)
	if err != nil {
		return nil, err
	}
	old, err := readInventory(ctx, previous, "project", paths, true)
	if err != nil {
		return nil, err
	}
	if old.Partial {
		now.Partial = true
		now.BaselineIssues = make(map[string][]string)
		for _, src := range old.Sources {
			if len(src.Issues) != 0 {
				now.BaselineIssues[src.File] = src.Issues
			}
		}
	}
	if now.Partial {
		return now, nil
	}

	d := &ApprovalDiff{
		BaselineFiles: []string{}, Changes: []ApprovalChange{},
		Filters: []ToolFilterChange{}, Servers: []ServerStateChange{},
	}
	for _, src := range old.Sources {
		d.BaselineFiles = append(d.BaselineFiles, src.File)
	}
	for _, spec := range paths {
		a, b := old.sourceFor(spec), now.sourceFor(spec)
		switch spec.client {
		case "codex":
			d.codex(spec, a.Servers, b.Servers)
		case "claude-code":
			if !d.claude(spec, a.MCPPermissions, b.MCPPermissions) {
				now.Partial = true
				now.ComparisonIssues = map[string][]string{spec.file: {"selector_comparison_limit"}}
				return now, nil
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now.ApprovalDiff = d
	return now, nil
}

func (r *InventoryReport) sourceFor(spec sourceSpec) InventorySource {
	for _, src := range r.Sources {
		if src.Client == spec.client && src.File == spec.file && src.Scope == r.Scope {
			return src
		}
	}
	return InventorySource{}
}

func (d *ApprovalDiff) change(c ApprovalChange) {
	if c.Before == c.After {
		return
	}
	if c.Before == "" {
		c.Before = "unspecified"
	}
	if c.After == "" {
		c.After = "unspecified"
	}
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

func codexServers(entries []Declaration) map[string]Declaration {
	servers := make(map[string]Declaration, len(entries))
	for _, entry := range entries {
		servers[entry.Name] = entry
	}
	return servers
}

func (d *ApprovalDiff) codex(spec sourceSpec, old, now []Declaration) {
	before, after := codexServers(old), codexServers(now)
	for _, name := range approvalKeys(before, after) {
		a, b := before[name], after[name]
		if a.Name != "" && b.Name != "" && (a.State == "disabled") != (b.State == "disabled") {
			d.Servers = append(d.Servers, ServerStateChange{name, a.State, b.State})
		}
		if !a.comparesTools() && !b.comparesTools() {
			continue
		}
		for _, f := range []ToolFilterChange{
			{name, "enabled_tools", a.Allow, b.Allow},
			{name, "disabled_tools", a.Deny, b.Deny},
		} {
			if (f.Before == nil) != (f.After == nil) || !slices.Equal(f.Before, f.After) {
				d.Filters = append(d.Filters, f)
			}
		}
		// When the allowlist is exhaustive, every tool may already have
		// its own mode. Never report a default that applies to none of them.
		reportDefault := a.DefaultApprovalMode != b.DefaultApprovalMode &&
			(a.canUseDefault(b) || b.canUseDefault(a))
		if reportDefault {
			d.change(ApprovalChange{Client: spec.client, File: spec.file, Server: name,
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
			d.change(ApprovalChange{Client: spec.client, File: spec.file, Server: name,
				Tool: tool, Before: from, After: to})
		}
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
type claudeRules struct {
	actions map[string]string
	globs   []string
}

func indexClaude(list map[string][]string) claudeRules {
	r := claudeRules{actions: make(map[string]string)}
	for _, action := range []string{"deny", "ask", "allow"} {
		for _, selector := range list[action] {
			for strings.Contains(selector, "**") {
				selector = strings.ReplaceAll(selector, "**", "*")
			}
			rest := strings.TrimPrefix(selector, "mcp__")
			switch {
			case selector == "*":
				selector = "mcp__*"
			case !strings.Contains(rest, "__") && !strings.Contains(rest, "*") && !strings.HasSuffix(rest, "_"):
				selector += "__*"
			}
			if _, exists := r.actions[selector]; exists {
				continue // deny, then ask, then allow
			}
			r.actions[selector] = action
			if strings.Contains(selector, "*") {
				r.globs = append(r.globs, selector)
			}
		}
	}
	return r
}

// The second result says whether this selector contributes independently.
// A newly added deny for a server should not report every redundant tool.
func (r claudeRules) action(selector string) (string, bool) {
	action := r.actions[selector]
	direct := action != ""
	for _, glob := range r.globs {
		if glob == selector {
			continue
		}
		candidate := r.actions[glob]
		if (candidate == "allow" && (action == "ask" || action == "deny")) || (candidate == "ask" && action == "deny") {
			continue
		}
		// Never match one pattern as if it were a literal tool. Only a
		// covering prefix can establish precedence over another pattern.
		if strings.Contains(selector, "*") {
			if prefix, ok := strings.CutSuffix(glob, "*"); !ok || strings.Contains(prefix, "*") || !strings.HasPrefix(selector, prefix) {
				continue
			}
		} else if ok, _ := path.Match(glob, selector); !ok {
			continue
		}
		action = candidate
		direct = false
		if action == "deny" {
			break
		}
	}
	return action, direct
}

func (d *ApprovalDiff) claude(spec sourceSpec, old, now map[string][]string) bool {
	a, b := indexClaude(old), indexClaude(now)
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
