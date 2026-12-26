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

// InventoryReport keeps declarations, tools, instructions and recorded
// tool requests separate. Only a call export supplies request evidence.
type InventoryReport struct {
	Scope               string               `json:"scope"`
	Partial             bool                 `json:"partial"`
	Sources             []InventorySource    `json:"sources"`
	Advertised          *AdvertisedCatalog   `json:"advertised,omitempty"`
	Instructions        *InstructionCatalog  `json:"instructions,omitempty"`
	Observed            *ObservedCalls       `json:"observed,omitempty"`
	ApprovalDiff        *ApprovalDiff        `json:"approval_diff,omitempty"`
	PartialApprovalDiff *PartialApprovalDiff `json:"partial_approval_diff,omitempty"`
	BaselineIssues      map[string][]string  `json:"baseline_issues,omitempty"`
	ComparisonIssues    map[string][]string  `json:"comparison_issues,omitempty"`
}

// InventorySource identifies an on-disk configuration, not the clients
// that might load it. A shared .mcp.json appears once. Local project
// ordinals in user settings are private to this report.
type InventorySource struct {
	Client  string        `json:"client"`
	File    string        `json:"file"`
	Scope   string        `json:"scope"`
	Servers []Declaration `json:"servers"`
	Issues  []string      `json:"issues,omitempty"`
	// MCP selectors retain the syntax of their source format.
	MCPPermissions map[string][]string `json:"mcp_permissions,omitempty"`
	// Claude Code skips allow globs that do not name a literal MCP server.
	IgnoredAllowGlobs int `json:"ignored_allow_globs,omitempty"`
	// OpenCode and T3 Code can toggle an inherited server without an endpoint.
	ServerOverrides map[string]bool `json:"server_overrides,omitempty"`
	// Kimi project settings can refine an inherited connection without
	// declaring one. Keep those edits out of the server count.
	Inherited map[string]InheritedSettings `json:"inherited,omitempty"`
	// Selected names and patterns are not grants or resolved server lists.
	Selections    map[string][]string       `json:"selections,omitempty"`
	Plugins       map[string]PluginSettings `json:"plugins,omitempty"`
	PluginMCPFile string                    `json:"plugin_mcp_file,omitempty"`
	references    map[string][32]byte       // private app IDs and registry refs
	// OpenCode's all-action rule applies beyond MCP.
	PermissionFallback string `json:"permission_fallback,omitempty"`
	// CodeRabbit's repository policy does not enumerate cloud connections.
	Usage               string   `json:"usage,omitempty"`
	DisabledServerCount int      `json:"disabled_server_count,omitempty"`
	disabledSet         [32]byte // local equality check only, never exported
	savedLocations      []savedLocation
	identities          map[string]serverIdentity
	projectKey          [32]byte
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
	Deferred            *bool             `json:"deferred,omitempty"`
	DockerGateway       string            `json:"docker_gateway,omitempty"`
	DockerSource        string            `json:"docker_source,omitempty"`
}

type sourceSpec struct{ client, file string }

func approvalPaths(user bool) []sourceSpec {
	paths := inventoryPaths(!user)
	// Local project ordinals in .claude.json cannot be correlated safely.
	return slices.DeleteFunc(paths, func(s sourceSpec) bool { return s.file == ".claude.json" })
}

// ApprovalFiles lists relative paths protected when writing a project diff.
func ApprovalFiles() []string {
	return approvalFiles(false)
}

// UserApprovalFiles also protects .claude.json from output, even though
// its local project ordinals are deliberately excluded from comparisons.
func UserApprovalFiles() []string {
	return approvalFiles(true)
}

func approvalFiles(user bool) []string {
	var files []string
	for _, spec := range inventoryPaths(!user) {
		files = append(files, spec.file)
	}
	for _, spec := range profileDirs(user) {
		files = append(files, spec.file+"/*.md")
	}
	if user {
		// Protect both paths, including an inactive copy or a future fallback.
		files = append(files, copilotLegacyPermissions)
	} else {
		files = append(files, portableManifest, legacyManifest, "mcp.json", ".app.json")
	}
	return files
}

func inventoryPaths(project bool) []sourceSpec {
	return inventoryPathsForOS(project, runtime.GOOS)
}

func inventoryPathsForOS(project bool, platform string) []sourceSpec {
	if project {
		return []sourceSpec{
			{"codex", ".codex/config.toml"},
			{"claude-code", ".claude/settings.json"},
			{"claude-code", ".claude/settings.local.json"},
			{"shared-mcp", ".mcp.json"},
			{"cursor", ".cursor/mcp.json"},
			{"cursor", ".cursor/permissions.json"},
			{"grok", ".grok/config.toml"},
			{"copilot-cli", ".github/mcp.json"},
			{"vscode", ".vscode/mcp.json"},
			{"devin", ".devin/mcp_config.json"},
			{"devin", ".devin/mcp_config.local.json"},
			{"devin", ".devin/config.json"},
			{"devin", ".devin/config.local.json"},
			{"antigravity", ".agents/mcp_config.json"},
			{"opencode", "opencode.json"},
			{"opencode", "opencode.jsonc"},
			{"opencode", ".opencode/opencode.json"},
			{"opencode", ".opencode/opencode.jsonc"},
			{"kiro", ".kiro/settings/mcp.json"},
			{"factory-droid", ".factory/mcp.json"},
			{"warp", ".warp/.mcp.json"},
			{"amp", ".amp/settings.json"},
			{"amp", ".amp/settings.jsonc"},
			{"coderabbit", ".coderabbit.yaml"},
			{"gitlab-duo", ".gitlab/duo/mcp.json"},
			{"qwen-code", ".qwen/settings.json"},
			{"kimi-code", ".kimi-code/mcp.json"},
		}
	}
	paths := []sourceSpec{
		{"codex", ".codex/config.toml"},
		{"claude-code", ".claude.json"},
		{"claude-code", ".claude/settings.json"},
		{"cursor", ".cursor/mcp.json"},
		{"cursor", ".cursor/permissions.json"},
		{"grok", ".grok/config.toml"},
		{"copilot-cli", ".copilot/mcp-config.json"},
		{"copilot-cli", copilotPermissions},
		{"antigravity", ".gemini/config/mcp_config.json"},
		{"antigravity", ".gemini/antigravity-cli/settings.json"},
		{"opencode", ".config/opencode/opencode.json"},
		{"opencode", ".config/opencode/opencode.jsonc"},
		{"cline", ".cline/data/settings/cline_mcp_settings.json"},
		{"kiro", ".kiro/settings/mcp.json"},
		{"factory-droid", ".factory/mcp.json"},
		{"warp", ".warp/.mcp.json"},
		{"amp", ".config/amp/settings.json"},
		{"amp", ".config/amp/settings.jsonc"},
		{"t3-code", ".t3/userdata/settings.json"},
		{"qwen-code", ".qwen/settings.json"},
		{"kimi-code", ".kimi-code/mcp.json"},
	}
	duo, goose := ".gitlab/duo/mcp.json", ".config/goose/"
	devin, editor := ".config/devin/", ".config/Code/User/"
	switch platform {
	case "darwin":
		editor = "Library/Application Support/Code/User/"
	case "windows":
		duo, goose = "AppData/Roaming/GitLab/duo/mcp.json", "AppData/Roaming/Block/goose/config/"
		devin, editor = "AppData/Roaming/devin/", "AppData/Roaming/Code/User/"
	}
	return append(paths, sourceSpec{"devin", devin + "mcp_config.json"}, sourceSpec{"devin", devin + "config.json"},
		sourceSpec{"cline", editor + "globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"},
		sourceSpec{"gitlab-duo", duo}, sourceSpec{"goose", goose + "config.yaml"}, sourceSpec{"goose", goose + "permission.yaml"},
		sourceSpec{"docker-mcp", ".docker/mcp/registry.yaml"}, sourceSpec{"docker-mcp", ".docker/mcp/tools.yaml"})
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
	r, err := readInventory(ctx, dir, scope, inventoryPaths(project != ""), false)
	if r != nil {
		r.clearComparisonKeys()
	}
	return r, err
}

// Discard private equality keys even from in-memory reports and debug output.
func (r *InventoryReport) clearComparisonKeys() {
	for i := range r.Sources {
		r.Sources[i].savedLocations = nil
		r.Sources[i].disabledSet = [32]byte{}
		r.Sources[i].identities = nil
		r.Sources[i].references = nil
		r.Sources[i].projectKey = [32]byte{}
	}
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
		if spec.client == "shared-mcp" {
			report.readPlugin(ctx, root, data, err, comparing)
		}
		// Copilot CLI consults its older file only if the JSON file is
		// missing, never to recover from a read or parse error.
		if spec.file == copilotPermissions && errors.Is(err, fs.ErrNotExist) && !unresolvedParent(root, spec.file) {
			spec.file = copilotLegacyPermissions
			data, err = safefile.ReadRegularIn(root, spec.file, maxInventoryFile)
		}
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
		default:
			locals = src.parse(ctx, data, comparing)
		}
		report.add(src)
		for _, local := range locals {
			report.add(local)
		}
	}
	for _, spec := range profileDirs(scope == "user") {
		report.readProfiles(ctx, root, spec, comparing)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return report, nil
}

// A dangling link at any depth must not look like a removed file.
func unresolvedParent(root *os.Root, file string) bool {
	for parent := filepath.Dir(file); parent != "."; parent = filepath.Dir(parent) {
		if _, err := root.Stat(parent); err == nil {
			return false
		}
		if _, err := root.Lstat(parent); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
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
