package discover

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	claudeAgent  = ".claude/agents/auditor.md"
	copilotAgent = ".github/agents/review.agent.md"
)

func profileDoc(body string) string {
	return "---\nname: auditor\ndescription: private-marker\n" + body + "\n---\nprivate-marker\nmcpServers:\n  - invented\n"
}

func TestInventoryExtendedAgentProfiles(t *testing.T) {
	dir := inventoryHome(t)
	claude := profileDoc(`mcpServers:
  - docs
  - wiki:
      type: stdio
      command: node
      args: [private-marker.js]
tools: Read, Bash(private-marker), mcp__wiki__read
disallowedTools: [mcp__docs__write]`)
	copilot := profileDoc(`target: github-copilot
tools: [read, 'wiki/*', 'github/read']
mcp-servers:
  wiki:
    type: local
    command: private-marker
    args: []
    tools: ['*']
    env: {TOKEN: private-marker}`)
	inventoryFile(t, dir, claudeAgent, strings.ReplaceAll(claude, "\n", "\r\n"))
	inventoryFile(t, dir, copilotAgent, copilot)
	inventoryFile(t, dir, ".copilot/agents/other.md", copilot)
	for _, user := range []bool{true, false} {
		root, file := dir, copilotAgent
		if user {
			root, file = "", ".copilot/agents/other.md"
		}
		r, err := Inventory(t.Context(), root)
		require.NoError(t, err)
		require.False(t, r.Partial, "%+v", r)
		require.Len(t, r.Sources, 2)
		a, b := r.Sources[0], r.Sources[1]
		require.Equal(t, "claude-subagent", a.Client)
		require.Equal(t, claudeAgent, a.File)
		require.Equal(t, "copilot-profile", b.Client)
		require.Equal(t, file, b.File)
		for _, s := range r.Sources {
			require.Len(t, s.Servers, 1)
			require.Equal(t, "wiki", s.Servers[0].Name)
			require.Equal(t, "stdio", s.Servers[0].Transport)
		}
		require.Equal(t, []string{"*"}, b.Servers[0].Allow)
		raw := inventoryJSON(t, r)
		require.Contains(t, raw, `"mcpServers":["docs"]`)
		require.Contains(t, raw, `"tools":["mcp__wiki__read"]`)
		require.Contains(t, raw, `"disallowedTools":["mcp__docs__write"]`)
		require.Contains(t, raw, `"tools":["github/read","wiki/*"]`)
		require.NotContains(t, raw, "invented")
	}
}

func TestInventoryExtendedAgentComparisons(t *testing.T) {
	d := compareSettings(t, claudeAgent,
		profileDoc("mcpServers: [docs, {wiki: {command: old}}]"),
		profileDoc("mcpServers: [issues, {wiki: {command: new}}]"))
	requireIdentityFields(t, d, "command")
	require.Empty(t, d.Servers, "a reference does not declare a server")
	require.Empty(t, d.Changes)
	require.Contains(t, inventoryJSON(t, d), `"setting":"mcpServers","before":["docs"],"after":["issues"]`)
	d = compareSettings(t, copilotAgent,
		profileDoc("tools: 'read, wiki/read'\nmcp-servers: {wiki: {type: http, url: 'https://old.test', tools: [read]}}"),
		profileDoc("tools: []\nmcp-servers: {wiki: {type: http, url: 'https://new.test', tools: []}}"))
	requireIdentityFields(t, d, "origin")
	require.Contains(t, inventoryJSON(t, d), `"setting":"tools","before":["wiki/read"],"after":[]`)
	require.Len(t, d.Filters, 1)
	require.Empty(t, d.Changes)
	d = compareSettings(t, claudeAgent,
		profileDoc("mcpServers: [{wiki: {type: ws, url: 'wss://a.test'}}]"),
		profileDoc("mcpServers: [{wiki: {type: streamable-http, url: 'https://a.test'}}]"))
	requireIdentityFields(t, d, "transport,origin")
}

func TestInventoryExtendedAgentExplicitEmptyReferences(t *testing.T) {
	empty := profileDoc("mcpServers: []")
	withRef := profileDoc("mcpServers: [docs]")
	for _, pair := range [][2]string{{empty, withRef}, {withRef, empty}} {
		d := compareSettings(t, claudeAgent, pair[0], pair[1])
		require.Empty(t, d.Servers)
		require.Empty(t, d.Changes)
		require.Len(t, d.Selections, 1)
		require.Equal(t, "mcpServers", d.Selections[0].Setting)
		require.NotNil(t, d.Selections[0].Before)
		require.NotNil(t, d.Selections[0].After)
	}
	d := compareSettings(t, claudeAgent, profileDoc(""), empty)
	require.Len(t, d.Selections, 1)
	require.Nil(t, d.Selections[0].Before)
	require.Equal(t, []string{}, d.Selections[0].After)
	d = compareSettings(t, claudeAgent, profileDoc(""), profileDoc("mcpServers: [{wiki: {command: test}}]"))
	require.Len(t, d.Servers, 1)
	require.Empty(t, d.Selections, "an inline declaration does not also add a reference")
}

func TestInventoryExtendedAgentToolScope(t *testing.T) {
	dir := t.TempDir()
	inventoryFile(t, dir, claudeAgent, profileDoc("tools: Agent(one, mcp__nested__ignore, three), Read, mcp__real__read"))
	r, err := Inventory(t.Context(), dir)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 1)
	require.Equal(t, []string{"mcp__real__read"}, r.Sources[0].Selections["tools"])
}

func TestInventoryExtendedAgentNonSources(t *testing.T) {
	dir := t.TempDir()
	for file, body := range map[string]string{
		claudeAgent:                       "An example:\n" + profileDoc("mcpServers: [docs]"),
		copilotAgent:                      profileDoc("target: vscode\nmcp-servers: {fake: {type: local, command: ignored}}"),
		".claude/agents/nested/hidden.md": profileDoc("mcpServers: [hidden]"),
		".claude/agents/not.md.bak":       profileDoc("mcpServers: [hidden]"),
		".claude/agents/ordinary.md":      profileDoc("model: inherit"),
		".claude-plugin/agents/hidden.md": profileDoc("mcpServers: [hidden]"),
		".github/agents/example.md":       profileDoc("mcpServers: [wrongSpelling]"),
		".github/agents/README.md":        "# docs\n---\nmcp-servers: {}\n---",
	} {
		inventoryFile(t, dir, file, body)
	}
	r, err := Inventory(t.Context(), dir)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Empty(t, r.Sources)
}

func TestInventoryExtendedCopilotIncompleteServers(t *testing.T) {
	for _, item := range []string{
		"{type: local, command: x, tools: [read]}",
		"{type: stdio, command: x, args: []}",
		"{type: http, url: 'https://private-marker.test'}",
	} {
		before, after := t.TempDir(), t.TempDir()
		inventoryFile(t, before, copilotAgent, profileDoc("mcp-servers: {docs: {type: stdio, command: x, args: [], tools: [read]}}"))
		inventoryFile(t, after, copilotAgent, profileDoc("mcp-servers: {docs: "+item+"}"))
		r, err := InventoryApprovals(t.Context(), after, before)
		require.NoError(t, err)
		require.True(t, r.Partial, item)
		require.Nil(t, r.ApprovalDiff)
		require.Empty(t, r.BaselineIssues)
		inventoryJSON(t, r)
	}
}

func TestInventoryExtendedAgentLimits(t *testing.T) {
	for _, bad := range []string{
		"---\nname: test\nmcpServers: [docs]\n---\n",
		"---\nname: test\ndescription: test\nmcpServers: [docs]\n",
		profileDoc("mcpServers: {docs: {command: test}}"),
		profileDoc("mcpServers: [docs, {docs: {command: test}}]"),
		profileDoc("mcpServers: [{docs: {url: 'https://private-marker.test'}}]"),
		profileDoc("mcpServers: [docs]\nmcpServers: []"),
		profileDoc("mcpServers: [&ref docs, *ref]"),
		profileDoc("mcpServers: [docs]\ntools: [mcp__docs__bad/path]"),
		strings.Repeat("a", 129<<10),
	} {
		old, now := t.TempDir(), t.TempDir()
		inventoryFile(t, old, claudeAgent, profileDoc("mcpServers: [{docs: {command: x}}]"))
		inventoryFile(t, now, claudeAgent, bad)
		inventoryFile(t, now, copilotAgent, profileDoc("mcp-servers: {wiki: {type: stdio, command: y, args: [], tools: [read]}}"))
		r, err := InventoryApprovals(t.Context(), now, old)
		require.NoError(t, err)
		d := partialSettings(t, r, []string{copilotAgent}, []string{claudeAgent})
		require.Len(t, d.Servers, 1)
		require.Equal(t, "wiki", d.Servers[0].Server)
		inventoryJSON(t, r)
	}
}

func TestInventoryExtendedAgentDirectory(t *testing.T) {
	for _, failure := range []string{"link", "file-link", "unsafe", "limit", "bytes"} {
		t.Run(failure, func(t *testing.T) {
			old, now := t.TempDir(), t.TempDir()
			inventoryFile(t, old, claudeAgent, profileDoc("mcpServers: [{docs: {command: x}}]"))
			inventoryFile(t, now, duoFile, `{"mcpServers":{"wiki":{"type":"stdio","command":"y"}}}`)
			const dir = ".claude/agents"
			skipped := dir
			switch failure {
			case "bytes":
				body := profileDoc("mcpServers: [wiki]") + strings.Repeat("a", 120<<10)
				for i := range 9 {
					inventoryFile(t, now, fmt.Sprintf("%s/a%d.md", dir, i), body)
				}
			case "limit":
				for i := range 33 {
					inventoryFile(t, now, fmt.Sprintf("%s/a%d.md", dir, i), profileDoc("mcpServers: [wiki]"))
				}
			case "unsafe":
				inventoryFile(t, now, dir+"/private-marker bad.md", profileDoc("mcpServers: [wiki]"))
			default:
				if runtime.GOOS == "windows" {
					t.Skip("symlink privileges")
				}
				if failure == "file-link" {
					skipped = claudeAgent
				}
				link := filepath.Join(now, skipped)
				require.NoError(t, os.MkdirAll(filepath.Dir(link), 0700))
				require.NoError(t, os.Symlink(filepath.Join(old, skipped), link))
			}
			r, err := InventoryApprovals(t.Context(), now, old)
			require.NoError(t, err)
			d := partialSettings(t, r, []string{duoFile}, []string{skipped})
			require.Len(t, d.Servers, 1)
			require.Equal(t, "wiki", d.Servers[0].Server)
			inventoryJSON(t, r)
		})
	}
}
