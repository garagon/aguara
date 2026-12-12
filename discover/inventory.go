package discover

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/garagon/aguara/internal/safefile"
)

// InventoryReport describes either file declarations or an imported
// list of tools. Neither source proves a tool was invoked.
type InventoryReport struct {
	Scope            string              `json:"scope"`
	Partial          bool                `json:"partial"`
	Sources          []InventorySource   `json:"sources"`
	Advertised       *AdvertisedCatalog  `json:"advertised,omitempty"`
	ApprovalDiff     *ApprovalDiff       `json:"approval_diff,omitempty"`
	BaselineIssues   map[string][]string `json:"baseline_issues,omitempty"`
	ComparisonIssues map[string][]string `json:"comparison_issues,omitempty"`
}

// InventorySource identifies an on-disk configuration, not the clients
// that might load it. A shared .mcp.json appears once. Local project
// ordinals in a Claude user file are private to this report.
type InventorySource struct {
	Client  string        `json:"client"`
	File    string        `json:"file"`
	Scope   string        `json:"scope"`
	Servers []Declaration `json:"servers"`
	Issues  []string      `json:"issues,omitempty"`
	// Claude Code selectors are independent of any one declaration.
	MCPPermissions map[string][]string `json:"mcp_permissions,omitempty"`
	// CodeRabbit's repository policy does not enumerate cloud connections.
	Usage               string `json:"usage,omitempty"`
	DisabledServerCount int    `json:"disabled_server_count,omitempty"`
}

// Declaration records only the server label, transport and explicit
// configuration. Tool filters are not tool catalogs or proof of use.
// A nil filter means no readable explicit list, not permission to use all tools.
type Declaration struct {
	Name                string            `json:"name"`
	Transport           string            `json:"transport"`
	State               string            `json:"state"`
	Allow               []string          `json:"allow"`
	Deny                []string          `json:"deny"`
	AutoApprove         []string          `json:"auto_approve"`
	DefaultApprovalMode string            `json:"default_approval_mode,omitempty"`
	ToolApprovalModes   map[string]string `json:"tool_approval_modes,omitempty"`
}

type sourceSpec struct{ client, file string }

func approvalPaths() []sourceSpec {
	return []sourceSpec{
		{"codex", ".codex/config.toml"},
		{"claude-code", ".claude/settings.json"},
		{"claude-code", ".claude/settings.local.json"},
	}
}

// ApprovalFiles lists the relative paths read from each approval snapshot.
func ApprovalFiles() []string {
	var files []string
	for _, spec := range approvalPaths() {
		files = append(files, spec.file)
	}
	return files
}

func inventoryPaths(project bool) []sourceSpec {
	if project {
		return append(approvalPaths(), []sourceSpec{
			{"shared-mcp", ".mcp.json"},
			{"cursor", ".cursor/mcp.json"},
			{"grok", ".grok/config.toml"},
			{"copilot-cli", ".github/mcp.json"},
			{"vscode", ".vscode/mcp.json"},
			{"devin", ".devin/mcp_config.json"},
			{"devin", ".devin/mcp_config.local.json"},
			{"antigravity", ".agents/mcp_config.json"},
			{"opencode", "opencode.json"},
			{"opencode", "opencode.jsonc"},
			{"opencode", ".opencode/opencode.json"},
			{"opencode", ".opencode/opencode.jsonc"},
			{"kiro", ".kiro/settings/mcp.json"},
			{"coderabbit", ".coderabbit.yaml"},
		}...)
	}
	paths := []sourceSpec{
		{"codex", ".codex/config.toml"},
		{"claude-code", ".claude.json"},
		{"claude-code", ".claude/settings.json"},
		{"cursor", ".cursor/mcp.json"},
		{"grok", ".grok/config.toml"},
		{"copilot-cli", ".copilot/mcp-config.json"},
		{"antigravity", ".gemini/config/mcp_config.json"},
		{"opencode", ".config/opencode/opencode.json"},
		{"opencode", ".config/opencode/opencode.jsonc"},
		{"cline", ".cline/data/settings/cline_mcp_settings.json"},
		{"kiro", ".kiro/settings/mcp.json"},
	}
	devin, editor := ".config/devin/mcp_config.json", ".config/Code/User/"
	switch runtime.GOOS {
	case "darwin":
		editor = "Library/Application Support/Code/User/"
	case "windows":
		devin, editor = "AppData/Roaming/devin/mcp_config.json", "AppData/Roaming/Code/User/"
	}
	return append(paths, sourceSpec{"devin", devin}, sourceSpec{"cline", editor + "globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"})
}

const maxInventoryFile = 1 << 20

// Inventory reads only the selected directory's known project files, or
// only the user's standard locations when project is empty. It never
// traverses ancestors, reads paths from config, or starts a server.
func Inventory(ctx context.Context, project string) (*InventoryReport, error) {
	dir, scope := project, "project"
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return nil, errors.New("cannot locate the user's home directory")
		}
		dir, scope = home, "user"
	}
	return readInventory(ctx, dir, scope, inventoryPaths(project != ""), false)
}

func readInventory(ctx context.Context, dir, scope string, paths []sourceSpec, comparing bool) (*InventoryReport, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open inventory root: %w", err)
	}
	defer func() { _ = root.Close() }()
	report := &InventoryReport{Scope: scope, Sources: []InventorySource{}}
	for _, spec := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := safefile.ReadRegularIn(root, spec.file, maxInventoryFile)
		if errors.Is(err, fs.ErrNotExist) {
			if !comparing || !unresolvedParent(root, spec.file) {
				continue
			}
		}
		src := InventorySource{Client: spec.client, File: spec.file, Scope: scope, Servers: []Declaration{}}
		var locals []InventorySource
		switch {
		case errors.Is(err, safefile.ErrTooLarge):
			src.issue("too_large")
		case err != nil:
			src.issue("unreadable")
		case comparing && spec.client == "claude-code":
			// A duplicate key in either file could silently discard a deny.
			settings, err := captureObject(ctx, data)
			if err != nil {
				src.issue("invalid_json")
			} else {
				src.claudePermissions(src.section(settings, "permissions"), true)
			}
		default:
			locals = src.parse(data)
		}
		report.add(src)
		for _, local := range locals {
			report.add(local)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return report, nil
}

// Comparison files are exactly one directory below the supplied root.
// A dangling .codex or .claude link must not look like a removed file.
func unresolvedParent(root *os.Root, file string) bool {
	parent := filepath.Dir(file)
	if _, err := root.Stat(parent); err == nil {
		return false
	}
	_, err := root.Lstat(parent)
	return !errors.Is(err, fs.ErrNotExist)
}

func (r *InventoryReport) add(s InventorySource) {
	r.Partial = r.Partial || len(s.Issues) != 0
	r.Sources = append(r.Sources, s)
}

func (s *InventorySource) issue(code string) {
	if !slices.Contains(s.Issues, code) {
		s.Issues = append(s.Issues, code)
	}
}
