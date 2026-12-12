package commands

import (
	"errors"
	"fmt"
	"io"
	"maps"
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
		Short:   "List MCP declarations and explicit tool filters without starting servers",
		Long: `Read supported user configuration files, or just the project directory given.
Report declarations and explicit tool filters, not effective permissions or calls.
No recursive search, server startup, network access or project settings execution.
A partial inventory writes its report and exits 2.`,
		Args: cobra.MaximumNArgs(1),
		RunE: runInventory,
	}
	addFormatFlag(cmd, "terminal", "json")
	addOutputFlag(cmd)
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
	report, err := discover.Inventory(cmd.Context(), dir)
	if err != nil {
		return err
	}
	cmd.SilenceUsage = true
	if err := writeCommandReport(cmd, func(w io.Writer) error {
		if flagFormat == "json" {
			return output.EncodeJSONReport(w, reportHeader(nil), report)
		}
		_, err := io.WriteString(w, inventoryText(report))
		return err
	}); err != nil {
		return err
	}
	if report.Partial {
		return errors.New("partial inventory: review the listed sources before relying on this report")
	}
	return nil
}

func inventoryText(r *discover.InventoryReport) string {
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
