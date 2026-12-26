package commands

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/garagon/aguara/discover"
	"github.com/garagon/aguara/internal/output"
)

const inventorySchemaVersion = "1.15"

func init() {
	cmd := &cobra.Command{
		Use:     "inventory [directory]",
		GroupID: groupScan,
		Short:   "Review MCP settings, tools, prompts, skills and recorded requests offline",
		Long: `Read supported user configuration files, or just the project directory given.
Settings show declarations and filters, not effective permissions or calls.
With a directory, --compare-to checks for changes to MCP approvals, filters,
server targets and policies across two copies of a project. For changed targets,
it also lists named tool approvals kept in the same file. Use --user-snapshots
with two explicit home-directory copies to compare user settings instead.
With --capture, inspect one local export of tools, prompts or remote skills.
With --scan-skills, also check captured SKILL.md documents with the built-in
rules. This scans the supplied reads only, not URLs or supporting files.
Use --scan-skill-bundles instead to check each static Skill with all its
captured files. Missing or ambiguous reads produce a partial inventory.
Tool listings show whether a tool declares visibility to the model, the app,
or both. Include captured app resources to review browser permission requests
and content security policies. No app is fetched or rendered.
Add --compare-to to compare listings, server instructions, capabilities,
cache scope and HTTP header mappings for the same client and access context.
Include prompts/get replies to compare message roles and content types in
order, not the text. Supply both copies of an app's HTML or a skill's
SKILL.md to compare content without rendering the app or scanning the skill.
With --calls, summarize tool requests, explicitly linked retries after
input was requested, and any recorded task states. Add --capture to
check which requested tools appeared in a listing from the same window.
With both files, --compare-to takes an earlier listing to show changes
only for the tool names the client requested.
With --docker-profile, inspect an exported Docker MCP profile or compare two
exports of the same profile. These file modes do not consult installed clients.
No recursive search, server startup, network access or project settings execution.
A partial inventory writes its report and exits 2. For settings comparisons,
it lists skipped files separately and shows changes only in files it could
compare in full.`,
		Args: cobra.MaximumNArgs(1),
		RunE: runInventory,
	}
	addFormatFlag(cmd, "terminal", "json")
	addOutputFlag(cmd)
	cmd.Flags().String("capture", "", "Read a local MCP tool, prompt or skill capture")
	cmd.Flags().Bool("scan-skills", false, "Scan SKILL.md reads in one local MCP skill capture")
	cmd.Flags().Bool("scan-skill-bundles", false, "Scan each static Skill with its supporting files from one MCP capture")
	cmd.Flags().String("calls", "", "Read a minimized MCP call export, optionally alongside --capture")
	cmd.Flags().String("docker-profile", "", "Read a local Docker MCP Toolkit profile export (YAML or JSON)")
	cmd.Flags().String("compare-to", "", "Earlier settings directory, MCP capture or Docker MCP profile export")
	cmd.Flags().Bool("user-snapshots", false, "Compare two explicit copies of user settings instead of project settings")
	rootCmd.AddCommand(cmd)
}

func runInventory(cmd *cobra.Command, args []string) error {
	var dir string
	if len(args) == 1 {
		if args[0] == "" {
			return errors.New("a project directory is required when passing a path")
		}
		dir = args[0]
	}
	var report *discover.InventoryReport
	var err error
	user, _ := cmd.Flags().GetBool("user-snapshots")
	docker := cmd.Flags().Changed("docker-profile")
	calls := cmd.Flags().Changed("calls")
	scanSkills, _ := cmd.Flags().GetBool("scan-skills")
	bundles, _ := cmd.Flags().GetBool("scan-skill-bundles")
	if scanSkills && bundles {
		return errors.New("choose either --scan-skills or --scan-skill-bundles")
	}
	if (scanSkills || bundles) && (!cmd.Flags().Changed("capture") || calls || docker || user || dir != "" || cmd.Flags().Changed("compare-to")) {
		return errors.New("--scan-skills and --scan-skill-bundles require a single skill capture supplied with --capture")
	}
	if calls && (docker || user || dir != "") {
		return errors.New("--calls accepts a call export and optional tool listings, not settings")
	}
	if docker && (user || cmd.Flags().Changed("capture") || dir != "") {
		return errors.New("--docker-profile requires a file and cannot be combined with a directory, --capture or --user-snapshots")
	}
	if user && (cmd.Flags().Changed("capture") || !cmd.Flags().Changed("compare-to") || dir == "") {
		return errors.New("--user-snapshots requires two explicit directories and cannot be combined with --capture")
	}
	if calls {
		path, _ := cmd.Flags().GetString("calls")
		var catalog, previous string
		if cmd.Flags().Changed("capture") {
			catalog, _ = cmd.Flags().GetString("capture")
		}
		if path == "" || (cmd.Flags().Changed("capture") && catalog == "") {
			return errors.New("--calls and --capture each require a file when supplied")
		}
		if cmd.Flags().Changed("compare-to") {
			previous, _ = cmd.Flags().GetString("compare-to")
			if previous == "" || catalog == "" {
				return errors.New("with --calls, use --capture for the current tool listing and --compare-to for the earlier one")
			}
		}
		if err := checkInventoryFiles(flagOutput, "call export or catalog", path, catalog, previous); err != nil {
			return err
		}
		report, err = discover.InventoryCallsWithBaseline(cmd.Context(), path, catalog, previous)
	} else if cmd.Flags().Changed("capture") || docker {
		mode, kind := "capture", "capture"
		if docker {
			mode, kind = "docker-profile", "Docker MCP profile"
		}
		current, _ := cmd.Flags().GetString(mode)
		if dir != "" || current == "" {
			return fmt.Errorf("--%s requires a file and cannot be combined with a project directory", mode)
		}
		var previous string
		if cmd.Flags().Changed("compare-to") {
			previous, _ = cmd.Flags().GetString("compare-to")
			if previous == "" {
				return fmt.Errorf("--compare-to requires an earlier %s file", kind)
			}
		}
		if err := checkInventoryFiles(flagOutput, kind, current, previous); err != nil {
			return err
		}
		if docker {
			report, err = discover.InventoryDockerProfile(cmd.Context(), current, previous)
		} else if scanSkills || bundles {
			report, err = scanSkillCapture(cmd.Context(), current, bundles)
		} else {
			report, err = discover.InventoryCapture(cmd.Context(), current, previous)
		}
	} else if cmd.Flags().Changed("compare-to") {
		previous, _ := cmd.Flags().GetString("compare-to")
		if dir == "" || previous == "" {
			return errors.New("--compare-to requires --capture or two explicit directories")
		}
		if flagOutput != "" {
			if err := checkInventoryOutput(flagOutput, user, dir, previous); err != nil {
				return err
			}
		}
		if user {
			report, err = discover.InventoryUserApprovals(cmd.Context(), dir, previous)
		} else {
			report, err = discover.InventoryApprovals(cmd.Context(), dir, previous)
		}
	} else {
		if flagOutput != "" {
			root := dir
			if dir == "" {
				root, err = os.UserHomeDir()
				if err != nil || root == "" {
					return errors.New("cannot locate the user's home directory")
				}
			}
			if err := checkInventoryOutput(flagOutput, dir == "", root); err != nil {
				return err
			}
		}
		report, err = discover.Inventory(cmd.Context(), dir)
	}
	if err != nil {
		return err
	}
	cmd.SilenceUsage = true
	if err := writeCommandReport(cmd, func(w io.Writer) error {
		if flagFormat == "json" {
			header := reportHeader(nil)
			header.SchemaVersion = inventorySchemaVersion
			return output.EncodeJSONReport(w, header, report)
		}
		if cmd.Flags().Changed("compare-to") && (dir != "" || docker) {
			_, err := io.WriteString(w, approvalText(report))
			return err
		}
		_, err := io.WriteString(w, inventoryText(report))
		return err
	}); err != nil {
		return err
	}
	if report.Partial {
		return errors.New("partial inventory: review the reported issues before relying on this report")
	}
	return nil
}

func checkInventoryFiles(output, kind string, inputs ...string) error {
	if output == "" {
		return nil
	}
	out, err := os.Stat(output)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("cannot check inventory output path")
	}
	for _, path := range inputs {
		if path == "" {
			continue
		}
		in, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("cannot check input %s", kind)
		}
		if os.SameFile(out, in) {
			return fmt.Errorf("output must not overwrite an input %s", kind)
		}
	}
	return nil
}

// Also protect a setting that does not exist yet. Resolve the parent inside
// the project root, not by following links from an untrusted checkout.
func checkInventoryOutput(output string, user bool, dirs ...string) error {
	parent, err := os.Stat(filepath.Dir(output))
	if err != nil {
		return err
	}
	files := discover.ApprovalFiles()
	if user {
		files = discover.UserApprovalFiles()
	}
	for _, dir := range dirs {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return err
		}
		for _, file := range files {
			profile := filepath.Base(file) == "*.md" && strings.EqualFold(filepath.Ext(output), ".md")
			if !profile && !strings.EqualFold(filepath.Base(output), filepath.Base(file)) {
				continue
			}
			folder, statErr := root.Stat(filepath.Dir(file))
			// If the parent escapes the root, do not write through that
			// parent even when all we could produce is a partial report.
			if (statErr != nil && !errors.Is(statErr, os.ErrNotExist)) ||
				(statErr == nil && os.SameFile(folder, parent)) {
				_ = root.Close()
				return errors.New("output must not overwrite an input configuration")
			}
		}
		_ = root.Close()
	}
	return nil
}

func approvalText(r *discover.InventoryReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MCP settings (%s)\n", r.Scope)
	b.WriteString("Changes by file, not effective permissions or observed tool calls.\n")
	for _, s := range r.Sources {
		if s.IgnoredAllowGlobs > 0 {
			fmt.Fprintf(&b, "  %s  %s  Ignored MCP allow patterns: %d (current)\n", inventoryClient(s.Client), s.File, s.IgnoredAllowGlobs)
		}
	}
	d := r.ApprovalDiff
	if r.Partial {
		if p := r.PartialApprovalDiff; p != nil {
			d = &p.ApprovalDiff
			n := len(p.ComparedFiles)
			fmt.Fprintf(&b, "Comparison incomplete: %d of %d files compared.\n", n, n+len(p.SkippedFiles))
			b.WriteString("Skipped:\n")
		} else {
			b.WriteString("Comparison withheld: incomplete settings.\n")
		}
		for _, file := range slices.Sorted(maps.Keys(r.BaselineIssues)) {
			fmt.Fprintf(&b, "  Earlier  %s: %s\n", file, strings.Join(r.BaselineIssues[file], ", "))
		}
		for _, file := range slices.Sorted(maps.Keys(r.ComparisonIssues)) {
			fmt.Fprintf(&b, "  Comparison  %s: %s\n", file, strings.Join(r.ComparisonIssues[file], ", "))
		}
		for _, s := range r.Sources {
			if len(s.Issues) > 0 {
				fmt.Fprintf(&b, "  Current  %s: %s\n", s.File, strings.Join(s.Issues, ", "))
			}
		}
		if r.PartialApprovalDiff == nil {
			return b.String()
		}
	}
	if len(d.BaselineFiles) == 0 && len(r.Sources) == 0 {
		fmt.Fprintf(&b, "No supported %s settings found in either directory.\n", r.Scope)
		return b.String()
	}
	if len(d.Changes)+len(d.Filters)+len(d.Servers)+len(d.ServerIdentityChanges)+len(d.Policies)+len(d.Selections) == 0 {
		if r.Partial {
			b.WriteString("The compared settings are unchanged. Skipped files remain unverified.\n")
		} else {
			b.WriteString("No changes to the compared approvals, filters, server declarations or policies.\n")
		}
	}
	if len(d.Changes) > 0 {
		b.WriteString("Tool approvals:\n")
	}
	for _, c := range d.Changes {
		target := c.Selector
		if c.Server != "" {
			target = c.Server + " / server default"
			if c.Tool != "" {
				target = c.Server + " / " + c.Tool
			}
		}
		if c.Location != "" {
			target = c.Location + "  " + target
		}
		fmt.Fprintf(&b, "  %s  %s  %s: %s -> %s\n", inventoryClient(c.Client), c.File, target, approvalLabel(c.Before), approvalLabel(c.After))
	}
	serverLabel := func(location, server string) string {
		if location != "" {
			return location + "  " + server
		}
		return server
	}
	if len(d.ServerIdentityChanges) != 0 {
		b.WriteString("Server identity changes:\n")
		for _, c := range d.ServerIdentityChanges {
			fields := strings.ReplaceAll(strings.Join(c.Changed, ", "), "entrypoint", "entry point")
			fmt.Fprintf(&b, "  %s  %s  %s: %s\n", inventoryClient(c.Client), c.File, serverLabel(c.Location, c.Server), fields)
			if tools := c.RetainedApprovals; len(tools) > 0 {
				const maxListed = 3
				fmt.Fprintf(&b, "    Still approved in this file: %s", strings.Join(tools[:min(len(tools), maxListed)], ", "))
				if len(tools) > maxListed {
					fmt.Fprintf(&b, ", +%d more (--format json)", len(tools)-maxListed)
				}
				b.WriteByte('\n')
			}
		}
	}
	if len(d.Servers) != 0 {
		b.WriteString("Server declarations:\n")
		for _, s := range d.Servers {
			fmt.Fprintf(&b, "  %s  %s  %s: ", inventoryClient(s.Client), s.File, serverLabel(s.Location, s.Server))
			switch {
			case s.Before == "absent":
				fmt.Fprintf(&b, "added (state: %s)\n", s.After)
			case s.After == "absent":
				fmt.Fprintf(&b, "removed (was: %s)\n", s.Before)
			default:
				fmt.Fprintf(&b, "%s -> %s\n", s.Before, s.After)
			}
		}
	}
	if len(d.Filters) != 0 {
		b.WriteString("Tool filters (not approvals):\n")
		for _, f := range d.Filters {
			client := inventoryClient(f.Client)
			if f.Client == "shared-mcp" {
				client = "Copilot CLI filter (shared file)"
			}
			fmt.Fprintf(&b, "  %s  %s  %s / %s: %s -> %s\n", client, f.File, f.Server, f.Filter, filterText(f.Before), filterText(f.After))
		}
	}
	if len(d.Selections) > 0 {
		b.WriteString("Server and tool selections (not approvals):\n")
		for _, c := range d.Selections {
			fmt.Fprintf(&b, "  %s  %s  %s: %s -> %s\n", inventoryClient(c.Client), c.File, c.Setting, filterText(c.Before), filterText(c.After))
		}
	}
	if len(d.Policies) > 0 {
		b.WriteString("Policy settings:\n")
		for _, p := range d.Policies {
			fmt.Fprintf(&b, "  %s  %s  %s: ", inventoryClient(p.Client), p.File, p.Setting)
			if p.Setting == "saved_mcp_locations" {
				fmt.Fprintf(&b, "unmatched locations with approvals (earlier: %s, current: %s)\n", p.Before, p.After)
			} else if p.Setting == "unmatched_mcp_projects" {
				fmt.Fprintf(&b, "unmatched projects with MCP settings (earlier: %s, current: %s)\n", p.Before, p.After)
			} else if p.Setting == "disabled_servers" && p.Before == p.After {
				fmt.Fprintf(&b, "excluded servers changed (count unchanged: %s)\n", p.After)
			} else {
				fmt.Fprintf(&b, "%s -> %s\n", p.Before, p.After)
			}
		}
	}
	if p := r.PartialApprovalDiff; p != nil {
		b.WriteString("Compared files:\n")
		for _, file := range p.ComparedFiles {
			fmt.Fprintf(&b, "  %s\n", file)
		}
	}
	return b.String()
}

func inventoryClient(client string) string {
	switch client {
	case "gitlab-duo":
		return "GitLab Duo"
	case "qwen-code":
		return "Qwen Code"
	case "kimi-code":
		return "Kimi Code"
	case "goose":
		return "Goose"
	case "claude-subagent":
		return "Claude Code subagent"
	case "copilot-profile":
		return "Copilot profile"
	case "codex-plugin":
		return "Codex plugin"
	case "docker-mcp":
		return "Docker MCP Toolkit"
	case "codex":
		return "Codex"
	case "claude-code":
		return "Claude Code"
	case "cursor":
		return "Cursor / Grok"
	case "grok":
		return "Grok Terminal"
	case "copilot-cli":
		return "Copilot CLI"
	case "shared-mcp":
		return "Shared MCP"
	case "vscode":
		return "VS Code"
	case "kiro":
		return "Kiro"
	case "cline":
		return "Cline"
	case "devin":
		return "Devin"
	case "antigravity":
		return "Antigravity"
	case "opencode":
		return "OpenCode"
	case "coderabbit":
		return "CodeRabbit"
	case "factory-droid":
		return "Factory Droid"
	case "t3-code":
		return "T3 Code"
	case "amp":
		return "Amp"
	case "warp":
		return "Warp"
	}
	return client
}

func filterText(names []string) string {
	if names == nil {
		return "unspecified"
	}
	return "[" + strings.Join(names, ", ") + "]"
}

func approvalLabel(value string) string {
	switch value {
	case "approve_all":
		return "all current and future tools"
	case "selected":
		return "named tools only"
	case "trust_if_workspace_trusted":
		return "skip confirmation in a trusted workspace"
	default:
		return value
	}
}

func writeProfileSettings(b *strings.Builder, s discover.InventorySource) {
	if s.PluginMCPFile != "" {
		fmt.Fprintf(b, "  MCP configuration: %s\n", s.PluginMCPFile)
	}
	for _, key := range slices.Sorted(maps.Keys(s.Selections)) {
		label := key
		switch key {
		case "mcpServers":
			label = "Referenced servers"
		case "apps":
			label = "Registered connections"
		case "tools", "disallowedTools":
			label = key + " (scoped selectors only)"
		}
		fmt.Fprintf(b, "  %s: %s\n", label, filterText(s.Selections[key]))
	}
	flag := func(key string, value *bool) {
		if value != nil {
			fmt.Fprintf(b, "    %s: %t\n", key, *value)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.Inherited)) {
		o := s.Inherited[name]
		fmt.Fprintf(b, "  Inherited server settings: %s\n", name)
		flag("enabled", o.Enabled)
		flag("deferred", o.Deferred)
		writeToolSettings(b, discover.Declaration{Allow: o.Allow, Deny: o.Deny}, false)
	}
	for _, key := range slices.Sorted(maps.Keys(s.Plugins)) {
		p := s.Plugins[key]
		fmt.Fprintf(b, "  Plugin settings: %s\n", key)
		flag("enabled", p.Enabled)
		for _, name := range slices.Sorted(maps.Keys(p.Overrides)) {
			o := p.Overrides[name]
			fmt.Fprintf(b, "  Server override: %s / %s\n", key, name)
			flag("enabled", o.Enabled)
			writeToolSettings(b, discover.Declaration{Allow: o.Allow, Deny: o.Deny, DefaultApprovalMode: o.DefaultApprovalMode, ToolApprovalModes: o.ToolApprovalModes}, false)
		}
	}
}

func writeToolSettings(b *strings.Builder, entry discover.Declaration, shared bool) {
	if entry.DefaultApprovalMode != "" {
		fmt.Fprintf(b, "    default approval: %s\n", approvalLabel(entry.DefaultApprovalMode))
	}
	for _, name := range slices.Sorted(maps.Keys(entry.ToolApprovalModes)) {
		fmt.Fprintf(b, "    approval (%s): %s\n", name, entry.ToolApprovalModes[name])
	}
	for _, filter := range []struct {
		label string
		names []string
	}{
		{"allow", entry.Allow}, {"deny", entry.Deny}, {"auto-approve", entry.AutoApprove},
	} {
		if filter.names != nil {
			value := strings.Join(filter.names, ", ")
			if len(filter.names) == 0 {
				value = "[]"
			}
			label := filter.label
			if label == "allow" && shared {
				label = "allow (Copilot CLI)"
			}
			fmt.Fprintf(b, "    %s: %s\n", label, value)
		}
	}
}

func inventoryText(r *discover.InventoryReport) string {
	if r.Observed != nil {
		return observedText(r.Observed)
	}
	if r.Advertised != nil {
		return advertisedText(r.Advertised)
	}
	if r.Instructions != nil {
		return instructionText(r.Instructions)
	}
	var b strings.Builder
	count := 0
	for _, s := range r.Sources {
		count += len(s.Servers)
	}
	status := ""
	if r.Partial {
		status = ", partial"
	}
	noun := "declarations"
	if count == 1 {
		noun = "declaration"
	}
	fmt.Fprintf(&b, "Agent inventory (%s%s): %d MCP %s\n", r.Scope, status, count, noun)
	b.WriteString("Tool availability and calls were not observed. Filters are declarations, not effective permissions.\n")
	if len(r.Sources) == 0 {
		b.WriteString("No supported configuration files found in this scope.\n")
	}
	for _, s := range r.Sources {
		fmt.Fprintf(&b, "\n%s  %s  [%s]\n", s.Client, s.File, s.Scope)
		writeProfileSettings(&b, s)
		if s.Client == "coderabbit" {
			fmt.Fprintln(&b, "  Repository policy only. Cloud connections are unknown.")
			if s.Usage != "" {
				fmt.Fprintf(&b, "  MCP usage: %s\n", s.Usage)
			}
			if s.DisabledServerCount > 0 {
				fmt.Fprintf(&b, "  Excluded server labels: %d\n", s.DisabledServerCount)
			}
		}
		if s.Client == "shared-mcp" {
			b.WriteString("  Shared format (Claude Code / Copilot). No client attribution.\n")
		}
		if s.Client == "cursor" {
			b.WriteString("  Shared format (Cursor / Grok). No client attribution.\n")
		}
		if s.PermissionFallback != "" {
			fmt.Fprintf(&b, "  Global permission fallback: %s\n", s.PermissionFallback)
		}
		if s.IgnoredAllowGlobs > 0 {
			fmt.Fprintf(&b, "  Ignored MCP allow patterns: %d (no literal server prefix)\n", s.IgnoredAllowGlobs)
		}
		for _, name := range slices.Sorted(maps.Keys(s.ServerOverrides)) {
			fmt.Fprintf(&b, "  Override: %s / enabled: %t\n", name, s.ServerOverrides[name])
		}
		for _, action := range []string{"allow", "ask", "deny"} {
			if selectors := s.MCPPermissions[action]; selectors != nil {
				value := strings.Join(selectors, ", ")
				if len(selectors) == 0 {
					value = "[]"
				}
				fmt.Fprintf(&b, "  MCP %s: %s\n", action, value)
			}
		}
		for _, entry := range s.Servers {
			fmt.Fprintf(&b, "  %s  %s  state: %s\n", entry.Name, entry.Transport, entry.State)
			if entry.Deferred != nil {
				fmt.Fprintf(&b, "    deferred: %t\n", *entry.Deferred)
			}
			if entry.DockerGateway != "" {
				fmt.Fprintf(&b, "    Docker MCP gateway: %s\n", entry.DockerGateway)
			}
			if entry.DockerSource != "" {
				fmt.Fprintf(&b, "    Docker source: %s\n", entry.DockerSource)
			}
			writeToolSettings(&b, entry, s.Client == "shared-mcp")
		}
		for _, code := range s.Issues {
			fmt.Fprintf(&b, "  Warning: %s\n", strings.ReplaceAll(code, "_", " "))
		}
	}
	return b.String()
}

func writeCallOutcomes(b *strings.Builder, o discover.CallOutcomes) {
	fmt.Fprintf(b, " (%d)", o.Requests)
	for _, item := range []struct {
		label string
		count int
	}{
		{"returned", o.Returned}, {"tool errors", o.ToolErrors}, {"RPC errors", o.RPCErrors},
		{"input required", o.InputRequired}, {"tasks created", o.TasksCreated}, {"no response", o.Unanswered},
	} {
		if item.count > 0 {
			fmt.Fprintf(b, "  %s: %d", item.label, item.count)
		}
	}
	b.WriteByte('\n')
}

func observedText(o *discover.ObservedCalls) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MCP requests: %s / %s  scope: %s  access profile: %s\n", o.Client, o.Server, o.Scope, o.AccessProfile)
	fmt.Fprintf(&b, "%s to %s  (%s)\n", o.StartedAt, o.EndedAt, o.Transport)
	if len(o.Issues) > 0 {
		b.WriteString("Partial report.")
		if o.CatalogWithheld {
			b.WriteString(" Catalog comparison withheld.")
		}
		b.WriteByte('\n')
		for _, code := range o.Issues {
			fmt.Fprintf(&b, "  %s\n", callIssueText(code))
		}
	}
	fmt.Fprintf(&b, "Requests: %d  Distinct tools: %d\n", o.Requests, len(o.Tools))
	if o.ExcludedEvents > 0 {
		fmt.Fprintf(&b, "Unmatched or ambiguous events excluded: %d\n", o.ExcludedEvents)
	}
	if o.ListChanged && !o.CatalogWithheld {
		b.WriteString("A tool list change was reported during this window.\n")
	}
	for _, t := range o.Tools {
		fmt.Fprintf(&b, "  %s", t.Name)
		writeCallOutcomes(&b, discover.CallOutcomes{
			Requests: t.Requests, Returned: t.Returned, ToolErrors: t.ToolErrors, RPCErrors: t.RPCErrors,
			InputRequired: t.InputRequired, TasksCreated: t.TasksCreated, Unanswered: t.Unanswered,
		})
		if t.InputRetries != nil {
			b.WriteString("    Included retries after a request for input")
			writeCallOutcomes(&b, *t.InputRetries)
		}
		if s := t.TaskStates; s != nil {
			b.WriteString("    Last observed task states:")
			sep := " "
			for _, item := range []struct {
				label string
				count int
			}{
				{"working", s.Working}, {"input required", s.InputRequired},
				{"completed without reported tool error", s.Completed}, {"completed with tool error", s.CompletedWithError},
				{"failed", s.Failed}, {"cancelled", s.Cancelled}, {"no reliable status", s.Unobserved},
			} {
				if item.count > 0 {
					fmt.Fprintf(&b, "%s%s: %d", sep, item.label, item.count)
					sep = ", "
				}
			}
			b.WriteByte('\n')
		}
	}
	if c := o.Catalog; c != nil {
		fmt.Fprintf(&b, "\nTool list at %s\n", c.CapturedAt)
		for _, group := range []struct {
			label string
			names []string
		}{
			{"Listed and requested", c.ListedAndRequested},
			{"Listed without a request", c.ListedWithoutRequest},
			{"Requested but not listed", c.RequestedNotListed},
		} {
			if len(group.names) > 0 {
				fmt.Fprintf(&b, "  %s: %s\n", group.label, strings.Join(group.names, ", "))
			}
		}
		if d := c.RequestedDiff; d != nil {
			fmt.Fprintf(&b, "\nRequested tools compared with %s\n", d.ComparedTo)
			switch {
			case o.Requests == 0:
				b.WriteString("  No tool requests in this window.\n")
			case len(c.ListedAndRequested) == 0 && len(d.Removed) == 0:
				b.WriteString("  No requested names in either listing.\n")
			default:
				writeCatalogChanges(&b, d, "requested tool", "Newly listed", "No longer listed")
			}
		}
	}
	b.WriteString("Requests in this export do not establish permissions or prove an external change.\n")
	return b.String()
}

func callIssueText(code string) string {
	switch code {
	case "missing_response":
		return "At least one request has no recorded response."
	case "ambiguous_id":
		return "An ID was reused on one connection. Export a distinct ID for each exchange."
	case "orphan_response":
		return "A response has no matching earlier request."
	case "unmatched_input_retry":
		return "A retry has no matching earlier request for input. Check the tool, connection and original request ID."
	case "unmatched_task_status":
		return "A task status has no matching task creation in this window."
	case "conflicting_task_status":
		return "The export contains conflicting task states after a terminal state. Affected tasks have no reliable status."
	case "incomplete_window":
		return "The exporter reported gaps in this window."
	case "context_mismatch":
		return "The files describe different contexts. Check client, server, scope, access profile and transport."
	case "partial_baseline":
		return "The earlier tool list is incomplete."
	case "capture_order":
		return "The --compare-to listing must be earlier than the --capture listing."
	case "protocol_mismatch":
		return "The protocol versions do not match."
	case "partial_catalog":
		return "The supplied tool list is incomplete."
	case "catalog_kind_mismatch":
		return "Compare tool requests with a tools/list capture, not a prompt or skill capture."
	case "catalog_time_uncertain":
		return "Use a capture timestamp with a valid UTC offset and at most nine fractional digits."
	case "catalog_outside_window":
		return "Supply a listing recorded inside the window no later than the first request."
	case "list_changed":
		return "The server reported a tool list change during this window."
	default:
		return strings.ReplaceAll(code, "_", " ")
	}
}

func instructionText(c *discover.InstructionCatalog) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MCP %s", c.Kind)
	if len(c.Issues) > 0 {
		b.WriteString(" (partial report)")
	}
	b.WriteByte('\n')
	writeCaptureContext(&b, c.Client, c.Server, c.Scope, c.AccessProfile, c.CapturedAt, c.Pages, c.ProtocolVersion, c.Transport)
	writeDiscovery(&b, c.Capabilities, c.Extensions)
	writePageCache(&b, c.PageCache)
	if c.Pages == 0 {
		b.WriteString("No listing in this capture.\n")
	} else if len(c.Issues) == 0 {
		listed := len(c.Prompts)
		for _, s := range c.Skills {
			if s.Listed {
				listed++
			}
		}
		if listed == 0 {
			b.WriteString("Listed: 0\n")
		}
	}
	if c.Kind == "prompts" {
		for _, p := range c.Prompts {
			fmt.Fprintf(&b, "  Listed: %s  Arguments: %d (%d required)\n", p.Name, p.Arguments, p.Required)
		}
		for _, name := range c.ReceivedPrompts {
			fmt.Fprintf(&b, "  Received: %s\n", name)
		}
		if len(c.ReceivedPrompts) > 0 {
			b.WriteString("Receipt does not prove the agent followed the prompt.\n")
		}
	} else {
		numbered := false
		for _, s := range c.Skills {
			source := "Direct lookup"
			if s.Listed {
				source = "Listed"
			}
			fmt.Fprintf(&b, "  %s: %s  SKILL.md %s", source, s.Name, strings.ReplaceAll(s.EntryStatus, "_", " "))
			if s.Dynamic {
				b.WriteString(" (dynamic, no digests)\n")
			} else {
				fmt.Fprintf(&b, "  %d/%d files match the manifest\n", s.VerifiedFiles, s.DeclaredFiles)
			}
			if s.Scan != nil {
				writeSkillScan(&b, s.Scan)
			}
			if s.Bundle != nil {
				writeSkillBundle(&b, s.Bundle, s.DeclaredFiles)
				numbered = numbered || len(s.Bundle.Findings) > 0
			}
		}
		if numbered {
			b.WriteString("File 1 is SKILL.md. Other files follow in URI byte order within each Skill.\n")
		}
		if len(c.Skills) > 0 {
			b.WriteString("A match does not establish safety or activation.\n")
		}
	}
	return catalogText(&b, c.Diff, c.Issues, strings.TrimSuffix(c.Kind, "s"))
}

func writeCaptureContext(b *strings.Builder, client, server, scope, profile, at string, pages int, protocol, transport string) {
	fmt.Fprintf(b, "%s / %s  scope: %s  access profile: %s\n", client, server, scope, profile)
	fmt.Fprintf(b, "Captured: %s  pages: %d\n", at, pages)
	if protocol != "" {
		fmt.Fprintf(b, "MCP: %s\n", protocol)
	}
	if transport != "" {
		fmt.Fprintf(b, "Transport: %s\n", transport)
	}
}

func writeDiscovery(b *strings.Builder, capabilities, extensions []string) {
	if len(capabilities) > 0 {
		fmt.Fprintf(b, "Capabilities: %s\n", strings.Join(capabilities, ", "))
	}
	if len(extensions) > 0 {
		fmt.Fprintf(b, "Extensions: %s\n", strings.Join(extensions, ", "))
	}
}

func writePageCache(b *strings.Builder, pages []discover.PageCache) {
	for i, hint := range pages {
		fmt.Fprintf(b, "Page %d cache hint: %s, %.0f ms\n", i+1, hint.CacheScope, hint.TTLMillis)
	}
}

func advertisedText(c *discover.AdvertisedCatalog) string {
	var b strings.Builder
	status := ""
	if len(c.Issues) > 0 {
		status = " (partial report)"
	}
	fmt.Fprintf(&b, "Advertised MCP tools%s: %d\n", status, len(c.Tools))
	writeCaptureContext(&b, c.Client, c.Server, c.Scope, c.AccessProfile, c.CapturedAt, c.Pages, c.ProtocolVersion, c.Transport)
	writeDiscovery(&b, c.Capabilities, c.Extensions)
	writePageCache(&b, c.PageCache)
	b.WriteString("No calls or effective permissions inferred. Context labels supplied by the capture.\n")
	for _, name := range c.Tools {
		fmt.Fprintf(&b, "  %s\n", name)
		if audience, ok := c.ToolVisibility[name]; ok {
			fmt.Fprintf(&b, "    Tool visibility: %s\n", visibilityText(audience, false))
		}
		if _, hasApp := slices.BinarySearch(c.AppTools, name); hasApp {
			b.WriteString("    MCP App reference\n")
			if p, ok := c.AppPolicies[name]; ok {
				writeAppPolicy(&b, p)
			}
		}
		writeHeaderCount(&b, "HTTP header parameters", c.HeaderParameters[name])
	}
	return catalogText(&b, c.Diff, c.Issues, "tool")
}

func visibilityText(audience []string, implicit bool) string {
	if len(audience) == 0 {
		return "empty list"
	}
	text := strings.Join(audience, ", ")
	if implicit {
		return text + " (default)"
	}
	return text
}

func writeHeaderCount(b *strings.Builder, label string, h discover.HeaderParameters) {
	if h.Count == 0 {
		return
	}
	fmt.Fprintf(b, "    %s: %d", label, h.Count)
	if h.SensitiveNames > 0 {
		noun := "sensitive names"
		if h.SensitiveNames == 1 {
			noun = "sensitive name"
		}
		fmt.Fprintf(b, " (%d %s to review)", h.SensitiveNames, noun)
	}
	b.WriteByte('\n')
}

func writeAppPolicy(b *strings.Builder, p discover.AppPolicy) {
	if len(p.Permissions) > 0 {
		fmt.Fprintf(b, "    Requested permissions: %s\n", strings.Join(p.Permissions, ", "))
	}
	if len(p.CSP) > 0 {
		var counts []string
		for _, key := range slices.Sorted(maps.Keys(p.CSP)) {
			counts = append(counts, fmt.Sprintf("%s=%d", key, p.CSP[key]))
		}
		fmt.Fprintf(b, "    CSP entries: %s\n", strings.Join(counts, ", "))
	}
	if len(p.Permissions)+len(p.CSP) == 0 {
		b.WriteString("    No permissions or CSP entries declared in the captured app metadata.\n")
	}
}

func catalogText(b *strings.Builder, d *discover.CatalogDiff, issues []string, kind string) string {
	if d != nil {
		fmt.Fprintf(b, "\nCompared with %s\n", d.ComparedTo)
		writeCatalogChanges(b, d, kind, "Added", "Removed")
	}
	for _, issue := range issues {
		fmt.Fprintf(b, "  Warning: %s\n", strings.ReplaceAll(issue, "_", " "))
	}
	return b.String()
}

func writeCatalogChanges(b *strings.Builder, d *discover.CatalogDiff, kind, added, removed string) {
	if change := d.DiscoveryChanges; change != nil {
		writeNames := func(label string, names []string) {
			if len(names) > 0 {
				fmt.Fprintf(b, "  %s: %s\n", label, strings.Join(names, ", "))
			}
		}
		writeNames("Newly advertised capabilities", change.CapabilitiesAdded)
		writeNames("Capabilities no longer advertised", change.CapabilitiesRemoved)
		writeNames("Newly advertised extensions", change.ExtensionsAdded)
		writeNames("Extensions no longer advertised", change.ExtensionsRemoved)
		if change.Instructions != "" {
			fmt.Fprintf(b, "  Server instructions: %s\n", change.Instructions)
		}
	}
	switch d.DiscoveryUncompared {
	case "missing_discovery":
		b.WriteString("  Server capabilities and instructions not compared. Only one capture includes server/discover.\n")
	case "different_client_capabilities":
		b.WriteString("  Server capabilities and instructions not compared. The client advertised different capabilities in the two requests.\n")
	}
	if change := d.CacheScopeChange; change != nil {
		fmt.Fprintf(b, "  List cache scope: %s -> %s\n", change.Before, change.After)
		if change.After == "public" {
			b.WriteString("    The server now allows shared caching. Check that every caller should see the same list.\n")
		} else {
			b.WriteString("    The server now limits cache reuse to the same authorization context.\n")
		}
	} else if d.DiscoveryChanges == nil && d.DiscoveryUncompared == "" &&
		len(d.Added)+len(d.Removed)+len(d.Changed) == 0 &&
		len(d.AppPolicyUncompared)+len(d.AppContentUncompared)+len(d.SkillBodiesUncompared)+len(d.PromptMessagesUncompared) == 0 {
		if len(d.EquivalentAnnotations) > 0 {
			b.WriteString("  Only the representation of tool annotations changed.\n")
		} else {
			fmt.Fprintf(b, "  No changes to the compared %s fields.\n", kind)
		}
	}
	for _, name := range d.Added {
		fmt.Fprintf(b, "  %s: %s\n", added, name)
	}
	for _, name := range d.Removed {
		fmt.Fprintf(b, "  %s: %s\n", removed, name)
	}
	for _, name := range slices.Sorted(maps.Keys(d.Changed)) {
		fmt.Fprintf(b, "  Changed: %s (%s)\n", name, strings.Join(d.Changed[name], ", "))
		if m, ok := d.PromptMessageChanges[name]; ok {
			fmt.Fprintf(b, "    Message %d: %s -> %s (total: %d -> %d)\n",
				m.FirstDifference, promptShapeText(m.Before), promptShapeText(m.After), m.BeforeCount, m.AfterCount)
		}
		if v, ok := d.ToolVisibilityChanges[name]; ok {
			fmt.Fprintf(b, "    Tool visibility: %s -> %s\n", visibilityText(v.Before, v.BeforeDefault), visibilityText(v.After, v.AfterDefault))
		}
		if h, ok := d.HeaderMappingChanges[name]; ok {
			writeHeaderCount(b, "HTTP header mappings added", h.Added)
			writeHeaderCount(b, "HTTP header mappings removed", h.Removed)
			writeHeaderCount(b, "Parameters mapped to a different HTTP header", h.Remapped)
		}
		for _, change := range d.HintChanges[name] {
			fmt.Fprintf(b, "    %s: %s -> %s\n", change.Hint, hintText(change.Before), hintText(change.After))
		}
		if p, ok := d.AppPolicyChanges[name]; ok {
			if len(p.PermissionsAdded) > 0 {
				fmt.Fprintf(b, "    New permission requests: %s\n", strings.Join(p.PermissionsAdded, ", "))
			}
			if len(p.PermissionsRemoved) > 0 {
				fmt.Fprintf(b, "    No longer requested: %s\n", strings.Join(p.PermissionsRemoved, ", "))
			}
			if len(p.CSPChanged) > 0 {
				fmt.Fprintf(b, "    CSP lists changed: %s\n", strings.Join(p.CSPChanged, ", "))
			}
		}
	}
	for _, name := range d.AppPolicyUncompared {
		fmt.Fprintf(b, "  App policy not compared: %s (metadata in only one capture)\n", name)
	}
	for _, name := range slices.Sorted(maps.Keys(d.AppContentUncompared)) {
		fmt.Fprintf(b, "  App content not compared: %s (%s)\n", name, readGapText(d.AppContentUncompared[name]))
	}
	for _, name := range slices.Sorted(maps.Keys(d.SkillBodiesUncompared)) {
		fmt.Fprintf(b, "  SKILL.md not compared: %s (%s)\n", name, readGapText(d.SkillBodiesUncompared[name]))
	}
	for _, name := range slices.Sorted(maps.Keys(d.PromptMessagesUncompared)) {
		fmt.Fprintf(b, "  Prompt messages not compared: %s (%s)\n", name, readGapText(d.PromptMessagesUncompared[name]))
	}
	if len(d.EquivalentAnnotations) > 0 {
		fmt.Fprintf(b, "  Equivalent annotations: %s\n", strings.Join(d.EquivalentAnnotations, ", "))
	}
}

func promptShapeText(m *discover.PromptMessageShape) string {
	if m == nil {
		return "absent"
	}
	return m.Role + " / " + m.ContentType
}

func readGapText(code string) string {
	switch code {
	case "missing_before":
		return "no read in earlier capture"
	case "missing_after":
		return "no read in current capture"
	case "empty_before":
		return "empty content in earlier capture"
	case "empty_after":
		return "empty content in current capture"
	case "ambiguous_before":
		return "conflicting reads in earlier capture"
	case "ambiguous_after":
		return "conflicting reads in current capture"
	case "different_client_capabilities":
		return "different client capabilities on the two reads"
	case "request_state":
		return "a request carried state from an earlier exchange"
	default:
		return "incomparable reads"
	}
}

func hintText(value string) string {
	if v, ok := strings.CutPrefix(value, "default_"); ok {
		return v + " (default)"
	}
	return strings.ReplaceAll(value, "_", " ")
}
