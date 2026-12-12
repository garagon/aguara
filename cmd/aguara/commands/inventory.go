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

func init() {
	cmd := &cobra.Command{
		Use:     "inventory [project-directory]",
		GroupID: groupScan,
		Short:   "Review MCP settings or compare captured tool catalogs offline",
		Long: `Read supported user configuration files, or just the project directory given.
Report declarations and explicit tool filters, not effective permissions or calls.
With a project directory, --compare-to reads only Codex and Claude Code tool
settings in two copies of the same project. The argument is the earlier directory.
With --capture, read only the supplied tools/list capture. Add --compare-to
to see changes from an earlier capture for the same client and access context.
No recursive search, server startup, network access or project settings execution.
A partial inventory writes its report and exits 2.`,
		Args: cobra.MaximumNArgs(1),
		RunE: runInventory,
	}
	addFormatFlag(cmd, "terminal", "json")
	addOutputFlag(cmd)
	cmd.Flags().String("capture", "", "Read a local tools/list capture instead of configuration files")
	cmd.Flags().String("compare-to", "", "Earlier project directory for tool approvals, or earlier capture with --capture")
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
	if cmd.Flags().Changed("capture") {
		current, _ := cmd.Flags().GetString("capture")
		if dir != "" || current == "" {
			return errors.New("--capture requires a file and cannot be combined with a project directory")
		}
		var previous string
		if cmd.Flags().Changed("compare-to") {
			previous, _ = cmd.Flags().GetString("compare-to")
			if previous == "" {
				return errors.New("--compare-to requires an earlier capture file")
			}
		}
		if flagOutput != "" {
			if out, statErr := os.Stat(flagOutput); statErr == nil {
				for _, path := range []string{current, previous} {
					if in, e := os.Stat(path); e == nil && os.SameFile(out, in) {
						return errors.New("output must not overwrite an input capture")
					}
				}
			}
		}
		report, err = discover.InventoryCapture(cmd.Context(), current, previous)
	} else if cmd.Flags().Changed("compare-to") {
		previous, _ := cmd.Flags().GetString("compare-to")
		if dir == "" || previous == "" {
			return errors.New("--compare-to requires --capture or two explicit project directories")
		}
		if flagOutput != "" {
			if err := checkApprovalOutput(flagOutput, dir, previous); err != nil {
				return err
			}
		}
		report, err = discover.InventoryApprovals(cmd.Context(), dir, previous)
	} else {
		report, err = discover.Inventory(cmd.Context(), dir)
	}
	if err != nil {
		return err
	}
	cmd.SilenceUsage = true
	if err := writeCommandReport(cmd, func(w io.Writer) error {
		if flagFormat == "json" {
			return output.EncodeJSONReport(w, reportHeader(nil), report)
		}
		if cmd.Flags().Changed("compare-to") && dir != "" {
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

// Also protect a setting that does not exist yet. Resolve the parent inside
// the project root, not by following links from an untrusted checkout.
func checkApprovalOutput(output string, dirs ...string) error {
	parent, err := os.Stat(filepath.Dir(output))
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return err
		}
		for _, file := range discover.ApprovalFiles() {
			if !strings.EqualFold(filepath.Base(output), filepath.Base(file)) {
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
	b.WriteString("Project MCP settings: Codex and Claude Code\n")
	b.WriteString("Changes by file, not effective permissions or observed tool calls.\n")
	if r.Partial {
		b.WriteString("Comparison withheld: incomplete project settings.\n")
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
		return b.String()
	}
	d := r.ApprovalDiff
	if len(d.BaselineFiles) == 0 && len(r.Sources) == 0 {
		b.WriteString("No Codex or Claude Code project settings found in either directory.\n")
		return b.String()
	}
	if len(d.Changes)+len(d.Filters)+len(d.Servers) == 0 {
		b.WriteString("No changes to the compared approval modes, selectors, server states or tool filters.\n")
	}
	for _, c := range d.Changes {
		target := c.Selector
		if c.Server != "" {
			target = c.Server + " / server default"
			if c.Tool != "" {
				target = c.Server + " / " + c.Tool
			}
		}
		fmt.Fprintf(&b, "  %s  %s: %s -> %s\n", c.File, target, c.Before, c.After)
	}
	if len(d.Servers) != 0 {
		b.WriteString("Codex server settings (.codex/config.toml):\n")
		for _, s := range d.Servers {
			fmt.Fprintf(&b, "  %s: %s -> %s\n", s.Server, s.Before, s.After)
		}
	}
	if len(d.Filters) != 0 {
		b.WriteString("Codex tool filters (.codex/config.toml), separate from approvals:\n")
		for _, f := range d.Filters {
			fmt.Fprintf(&b, "  %s / %s: %s -> %s\n", f.Server, f.Filter, filterText(f.Before), filterText(f.After))
		}
	}
	return b.String()
}

func filterText(names []string) string {
	if names == nil {
		return "unspecified"
	}
	return "[" + strings.Join(names, ", ") + "]"
}

func inventoryText(r *discover.InventoryReport) string {
	if r.Advertised != nil {
		return advertisedText(r.Advertised)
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
		for _, action := range []string{"allow", "ask", "deny"} {
			if selectors := s.MCPPermissions[action]; len(selectors) > 0 {
				fmt.Fprintf(&b, "  MCP %s: %s\n", action, strings.Join(selectors, ", "))
			}
		}
		for _, entry := range s.Servers {
			fmt.Fprintf(&b, "  %s  %s  state: %s\n", entry.Name, entry.Transport, entry.State)
			if entry.DefaultApprovalMode != "" {
				fmt.Fprintf(&b, "    default approval: %s\n", entry.DefaultApprovalMode)
			}
			for _, name := range slices.Sorted(maps.Keys(entry.ToolApprovalModes)) {
				fmt.Fprintf(&b, "    approval (%s): %s\n", name, entry.ToolApprovalModes[name])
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
					if label == "allow" && s.Client == "shared-mcp" {
						label = "allow (Copilot CLI)"
					}
					fmt.Fprintf(&b, "    %s: %s\n", label, value)
				}
			}
		}
		for _, code := range s.Issues {
			fmt.Fprintf(&b, "  Warning: %s\n", strings.ReplaceAll(code, "_", " "))
		}
	}
	return b.String()
}

func advertisedText(c *discover.AdvertisedCatalog) string {
	var b strings.Builder
	status := ""
	if len(c.Issues) > 0 {
		status = " (partial report)"
	}
	fmt.Fprintf(&b, "Advertised MCP tools%s: %d\n", status, len(c.Tools))
	fmt.Fprintf(&b, "%s / %s  scope: %s  access profile: %s\n", c.Client, c.Server, c.Scope, c.AccessProfile)
	fmt.Fprintf(&b, "Captured: %s  pages: %d\n", c.CapturedAt, c.Pages)
	if c.ProtocolVersion != "" {
		fmt.Fprintf(&b, "MCP: %s\n", c.ProtocolVersion)
	}
	if c.Transport != "" {
		fmt.Fprintf(&b, "Transport: %s\n", c.Transport)
	}
	if len(c.Capabilities) > 0 {
		fmt.Fprintf(&b, "Capabilities: %s\n", strings.Join(c.Capabilities, ", "))
	}
	if len(c.Extensions) > 0 {
		fmt.Fprintf(&b, "Extensions: %s\n", strings.Join(c.Extensions, ", "))
	}
	for i, hint := range c.PageCache {
		fmt.Fprintf(&b, "Page %d cache hint: %s, %g ms\n", i+1, hint.CacheScope, hint.TTLMillis)
	}
	b.WriteString("No calls or effective permissions inferred. Context labels supplied by the capture.\n")
	for _, name := range c.Tools {
		fmt.Fprintf(&b, "  %s\n", name)
		if _, hasApp := slices.BinarySearch(c.AppTools, name); hasApp {
			b.WriteString("    MCP App reference\n")
		}
		if h, ok := c.HeaderParameters[name]; ok {
			fmt.Fprintf(&b, "    HTTP header parameters: %d", h.Count)
			if h.SensitiveNames > 0 {
				label := "sensitive names"
				if h.SensitiveNames == 1 {
					label = "sensitive name"
				}
				fmt.Fprintf(&b, " (%d %s to review)", h.SensitiveNames, label)
			}
			b.WriteByte('\n')
		}
	}
	if d := c.Diff; d != nil {
		fmt.Fprintf(&b, "\nCompared with %s\n", d.ComparedTo)
		if len(d.Added)+len(d.Removed)+len(d.Changed) == 0 {
			if len(d.EquivalentAnnotations) > 0 {
				b.WriteString("  Only the representation of tool annotations changed.\n")
			} else {
				b.WriteString("  No changes to the compared tool fields.\n")
			}
		}
		for _, name := range d.Added {
			fmt.Fprintf(&b, "  Added: %s\n", name)
		}
		for _, name := range d.Removed {
			fmt.Fprintf(&b, "  Removed: %s\n", name)
		}
		for _, name := range slices.Sorted(maps.Keys(d.Changed)) {
			fmt.Fprintf(&b, "  Changed: %s (%s)\n", name, strings.Join(d.Changed[name], ", "))
			for _, change := range d.HintChanges[name] {
				fmt.Fprintf(&b, "    %s: %s -> %s\n", change.Hint, hintText(change.Before), hintText(change.After))
			}
		}
		if len(d.EquivalentAnnotations) > 0 {
			fmt.Fprintf(&b, "  Equivalent annotations: %s\n", strings.Join(d.EquivalentAnnotations, ", "))
		}
	}
	for _, issue := range c.Issues {
		fmt.Fprintf(&b, "  Warning: %s\n", strings.ReplaceAll(issue, "_", " "))
	}
	return b.String()
}

func hintText(value string) string {
	if v, ok := strings.CutPrefix(value, "default_"); ok {
		return v + " (default)"
	}
	return strings.ReplaceAll(value, "_", " ")
}
