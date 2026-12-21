package discover

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	codexSettings  = ".codex/config.toml"
	claudeSettings = ".claude/settings.json"
	claudeLocal    = ".claude/settings.local.json"
)

func compareSettings(t *testing.T, path, old, now string) *ApprovalDiff {
	t.Helper()
	before, after := t.TempDir(), t.TempDir()
	inventoryFile(t, before, path, old)
	inventoryFile(t, after, path, now)
	r, err := InventoryApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.False(t, r.Partial, "%+v", r)
	require.NotNil(t, r.ApprovalDiff)
	return r.ApprovalDiff
}

func TestInventoryApprovalCodex(t *testing.T) {
	const server = "[mcp_servers.docs]\ncommand='private-command'\n"
	const prompt = "default_tools_approval_mode='prompt'\n"
	const approve = "default_tools_approval_mode='approve'\n"
	const tool = "tools.publish.approval_mode="
	for _, tc := range []struct {
		name, old, now, tool, from, to string
	}{
		{"server default", prompt, approve, "", "prompt", "approve"},
		{"named tool", tool + "'prompt'", tool + "'approve'", "publish", "prompt", "approve"},
		{"added override", prompt, prompt + tool + "'writes'", "publish", "prompt", "writes"},
		{"removed override", prompt + tool + "'approve'", prompt, "publish", "approve", "prompt"},
		{"no implicit default", tool + "'auto'", "", "publish", "auto", "unspecified"},
		{"explicit auto not approve", "", tool + "'auto'", "publish", "unspecified", "auto"},
		{"same as fallback", prompt + tool + "'prompt'", prompt, "", "", ""},
		{"same override", prompt + tool + "'writes'", approve + tool + "'writes'", "", "prompt", "approve"},
		{"default shadowed by every override", "enabled_tools=['publish']\n" + prompt + tool + "'writes'", "enabled_tools=['publish']\n" + approve + tool + "'writes'", "", "", ""},
		{"only tool keeps its mode when dropping override", "enabled_tools=['publish']\n" + prompt + tool + "'approve'", "enabled_tools=['publish']\n" + approve, "", "", ""},
		{"only tool keeps its mode when adding override", "enabled_tools=['publish']\n" + prompt, "enabled_tools=['publish']\n" + approve + tool + "'prompt'", "", "", ""},
		{"default still applies to a second tool", "enabled_tools=['publish','search']\n" + prompt + tool + "'writes'", "enabled_tools=['publish','search']\n" + approve + tool + "'writes'", "", "prompt", "approve"},
		{"override for the only tool changed with default", "enabled_tools=['publish']\n" + prompt + tool + "'prompt'", "enabled_tools=['publish']\n" + approve + tool + "'approve'", "publish", "prompt", "approve"},
		{"disabled server", "enabled=false\n" + prompt, "enabled=false\n" + approve, "", "", ""},
		{"reactivated with a new default", "enabled=false\n" + prompt, "enabled=true\n" + approve, "", "prompt", "approve"},
		{"no active tools", "enabled_tools=[]\n" + prompt, "enabled_tools=[]\n" + approve, "", "", ""},
		{"only named tool excluded", "enabled_tools=['read']\ndisabled_tools=['read']\n" + prompt, "enabled_tools=['read']\ndisabled_tools=['read']\n" + approve, "", "", ""},
		{"explicitly denied", "disabled_tools=['publish']\n" + tool + "'auto'", "disabled_tools=['publish']\n" + tool + "'approve'", "", "", ""},
		{"not in enabled list", "enabled_tools=['read']\n" + tool + "'prompt'", "enabled_tools=['read']\n" + tool + "'approve'", "", "", ""},
		{"denied after enabled", "enabled_tools=['publish']\ndisabled_tools=['publish']\n" + tool + "'prompt'", "enabled_tools=['publish']\ndisabled_tools=['publish']\n" + tool + "'approve'", "", "", ""},
		{"empty enabled list", "enabled_tools=[]\n" + tool + "'prompt'", "enabled_tools=[]\n" + tool + "'approve'", "", "", ""},
		{"order only", "enabled_tools=['a','b','a']\n" + prompt, prompt + "enabled_tools=['b','a']", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := compareSettings(t, codexSettings, server+tc.old, server+tc.now)
			require.Empty(t, d.Filters)
			if tc.from == "" {
				require.Empty(t, d.Changes)
				return
			}
			require.Equal(t, []ApprovalChange{{Client: "codex", File: codexSettings, Server: "docs", Tool: tc.tool, Before: tc.from, After: tc.to}}, d.Changes)
		})
	}
}

func TestInventoryApprovalFiltersAreNotApprovals(t *testing.T) {
	const server = "[mcp_servers.docs]\ncommand='node'\n"
	d := compareSettings(t, codexSettings, server+"disabled_tools=['publish']", server+"enabled_tools=[]")
	require.Empty(t, d.Changes)
	require.Len(t, d.Filters, 2)
	require.Equal(t, "enabled_tools", d.Filters[0].Filter)
	require.Nil(t, d.Filters[0].Before)
	require.Equal(t, []string{}, d.Filters[0].After)
	require.Equal(t, "disabled_tools", d.Filters[1].Filter)
	require.Equal(t, []string{"publish"}, d.Filters[1].Before)
	require.Nil(t, d.Filters[1].After)

	for _, filter := range []string{"disabled_tools=['publish']", "enabled_tools=['search']"} {
		const tool = "tools.publish.approval_mode="
		d = compareSettings(t, codexSettings, server+filter+"\n"+tool+"'prompt'", server+tool+"'approve'")
		require.Len(t, d.Filters, 1)
		require.Len(t, d.Changes, 1)
		require.Equal(t, "publish", d.Changes[0].Tool)
		require.Equal(t, "prompt", d.Changes[0].Before)
		require.Equal(t, "approve", d.Changes[0].After)
	}
}

func TestInventoryApprovalClaude(t *testing.T) {
	const publish = "mcp__docs__publish"
	const all = "mcp__docs__*"
	for _, tc := range []struct {
		name, old, now, selector, from, to string
	}{
		{"ask to allow", `"ask":["mcp__docs__publish"]`, `"allow":["mcp__docs__publish"]`, publish, "ask", "allow"},
		{"new deny", "", `"deny":["mcp__docs__publish"]`, publish, "unspecified", "deny"},
		{"removed deny", `"deny":["mcp__docs__publish"]`, "", publish, "deny", "unspecified"},
		{"wildcard", `"ask":["mcp__docs__*"]`, `"deny":["mcp__docs__*"]`, all, "ask", "deny"},
		{"same server shorthand", `"allow":["mcp__docs"]`, `"allow":["mcp__docs__*"]`, "", "", ""},
		{"global equivalence", `"deny":["*"]`, `"deny":["mcp__*"]`, "", "", ""},
		{"global allow glob is ignored", "", `"allow":["mcp__*"]`, "", "", ""},
		{"server glob is ignored", `"allow":["mcp__doc*__publish"]`, "", "", "", ""},
		{"suffix is not a tool delimiter", "", `"allow":["mcp__docs_*","mcp__docs:*"]`, "", "", ""},
		{"valid allow beside ignored glob", "", `"allow":["mcp__docs_*","mcp__docs__publish"]`, publish, "unspecified", "allow"},
		{"ignored glob cannot mask revocation", `"allow":["mcp__docs__publish"]`, `"allow":["mcp__*"]`, publish, "allow", "unspecified"},
		{"tool glob is anchored", "", `"allow":["mcp__docs__get_*"]`, "mcp__docs__get_*", "unspecified", "allow"},
		{"ignored allow does not weaken ask", `"ask":["mcp__*"]`, `"allow":["mcp__*","mcp__docs__publish"],"ask":["mcp__*"]`, "", "", ""},
		{"deny across servers still applies", `"deny":["mcp__*__publish"]`, `"allow":["mcp__*","mcp__docs__publish"],"deny":["mcp__*__publish"]`, "", "", ""},
		{"new broad deny shadows new allow", "", `"deny":["mcp__docs__*"],"allow":["mcp__docs__publish"]`, all, "unspecified", "deny"},
		{"new redundant exact", "", `"allow":["mcp__docs__*","mcp__docs__publish"]`, all, "unspecified", "allow"},
		{"remove redundant exact", `"ask":["mcp__docs__*","mcp__docs__publish"]`, "", all, "ask", "unspecified"},
		{"narrow to wildcard", `"allow":["mcp__docs__publish"]`, `"allow":["mcp__docs__*"]`, all, "unspecified", "allow"},
		{"wildcard covering pattern", `"deny":["mcp__docs__*"]`, `"deny":["mcp__docs__*"],"allow":["mcp__docs__get_*"]`, "", "", ""},
		{"different prefix", `"deny":["mcp__docs__get_*"]`, `"deny":["mcp__docs__get_*"],"allow":["mcp__docs__publish"]`, publish, "unspecified", "allow"},
		{"deny exact restricts wildcard", `"allow":["mcp__docs__*"]`, `"allow":["mcp__docs__*"],"deny":["mcp__docs__publish"]`, publish, "allow", "deny"},
		{"ask outranks allow", `"allow":["mcp__docs__publish"]`, `"allow":["mcp__docs__publish"],"ask":["mcp__docs__publish"]`, publish, "allow", "ask"},
		{"non MCP", `"ask":["Bash(private)"]`, `"allow":["Read(private)"]`, "", "", ""},
		{"set semantics", `"allow":["mcp__docs__get_*","mcp__docs__publish"]`, `"allow":["mcp__docs__publish","mcp__docs__publish","mcp__docs__get_*"]`, "", "", ""},
		{"same deny", `"deny":["mcp__docs__publish"]`, `"allow":["mcp__docs__publish"],"deny":["mcp__docs__publish"]`, "", "", ""},
		{"same ask", `"ask":["mcp__docs__publish"]`, `"ask":["mcp__docs__publish"],"allow":["mcp__docs__publish"]`, "", "", ""},
		{"server deny", `"deny":["mcp__docs__*"]`, `"deny":["mcp__docs__*"],"allow":["mcp__docs__publish"]`, "", "", ""},
		{"global deny", `"deny":["mcp__*"]`, `"deny":["mcp__*"],"allow":["mcp__docs__publish"]`, "", "", ""},
		{"all tools ask", `"ask":["*"]`, `"ask":["*"],"allow":["mcp__docs__publish"]`, "", "", ""},
		{"prefix ask", `"ask":["mcp__docs__pub*"]`, `"ask":["mcp__docs__pub*"],"allow":["mcp__docs__publish"]`, "", "", ""},
		{"other permissions omitted", `"deny":["Bash(*)","Read(*)"]`, `"deny":["Bash(*)","Read(*)"],"allow":["mcp__docs__publish"]`, publish, "unspecified", "allow"},
		{"repeated stars", `"deny":["mcp__docs__**"]`, `"deny":["mcp__docs__*"]`, "", "", ""},
		{"broad rule hides redundant narrower rule", `"deny":["mcp__docs__*"]`, `"deny":["mcp__docs__*"],"ask":["mcp__docs__get_*"]`, "", "", ""},
		{"unrelated deny", `"deny":["mcp__docs2__*"]`, `"deny":["mcp__docs2__*"],"allow":["mcp__docs__publish"]`, publish, "unspecified", "allow"},
		{"ask to deny under allow", `"allow":["mcp__docs__*"],"ask":["mcp__docs__publish"]`, `"allow":["mcp__docs__*"],"deny":["mcp__docs__publish"]`, publish, "ask", "deny"},
		{"deny removed over allow", `"allow":["mcp__docs__publish"],"deny":["mcp__docs__publish"]`, `"allow":["mcp__docs__publish"]`, publish, "deny", "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := compareSettings(t, claudeSettings, `{"permissions":{`+tc.old+`}}`, `{"permissions":{`+tc.now+`}}`)
			require.Empty(t, d.Filters)
			if tc.selector == "" {
				require.Empty(t, d.Changes)
				return
			}
			require.Equal(t, []ApprovalChange{{Client: "claude-code", File: claudeSettings, Selector: tc.selector, Before: tc.from, After: tc.to}}, d.Changes)
		})
	}
}

func TestInventoryApprovalScopeAndIdentity(t *testing.T) {
	home, before, after := inventoryHome(t), t.TempDir(), t.TempDir()
	const selector = "mcp__docs__publish"
	inventoryFile(t, home, claudeSettings, `{"permissions":{"allow":["mcp__personal__private"]}}`)
	inventoryFile(t, before, claudeSettings, `{"permissions":{"ask":["mcp__docs__publish","Bash(private)"]}}`)
	inventoryFile(t, after, claudeLocal, `{"permissions":{"allow":["mcp__docs__publish"]}}`)
	inventoryFile(t, after, ".claude.json", `{"projects":{"/private":{}}}`)
	// User-only settings must not affect a project comparison.
	inventoryFile(t, before, ".cline/data/settings/cline_mcp_settings.json", `bad`)
	inventoryFile(t, after, ".copilot/mcp-config.json", `{"mcpServers":{"private":{"command":"private"}}}`)
	inventoryFile(t, before, codexSettings, `[mcp_servers.docs]
command = "private"
tools.read.approval_mode = 'prompt'
[mcp_servers.other]
command = "private"
tools.read.approval_mode = 'approve'`)
	inventoryFile(t, after, codexSettings, `[mcp_servers.other]
command = "private"
tools.read.approval_mode = 'prompt'
[mcp_servers.docs]
command = "private"
tools.read.approval_mode = 'approve'`)
	r, err := InventoryApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 2)
	require.Equal(t, "project", r.Scope)
	require.NotNil(t, r.ApprovalDiff)
	require.Equal(t, []ApprovalChange{
		{Client: "codex", File: codexSettings, Server: "docs", Tool: "read", Before: "prompt", After: "approve"},
		{Client: "codex", File: codexSettings, Server: "other", Tool: "read", Before: "approve", After: "prompt"},
		{Client: "claude-code", File: claudeSettings, Selector: selector, Before: "ask", After: "unspecified"},
		{Client: "claude-code", File: claudeLocal, Selector: selector, Before: "unspecified", After: "allow"},
	}, r.ApprovalDiff.Changes)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	for _, v := range []string{home, before, after, "private", "personal", "Bash("} {
		require.NotContains(t, string(b), v)
	}
	again, err := InventoryApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.Equal(t, r, again)
}

func TestInventoryApprovalClaudeIgnoredDoesNotHideSiblings(t *testing.T) {
	for _, file := range []string{claudeSettings, claudeLocal} {
		before, after := t.TempDir(), t.TempDir()
		const patterns = `{"permissions":{"allow":["mcp__*","mcp__notes_*","mcp__legacy:*","mcp__a__*","mcp__b__write","mcp__c__*"]}}`
		inventoryFile(t, after, file, patterns)
		for _, pair := range [][2]string{{after, before}, {before, after}} {
			r, err := InventoryApprovals(t.Context(), pair[0], pair[1])
			require.NoError(t, err)
			require.False(t, r.Partial)
			require.Len(t, r.ApprovalDiff.Changes, 3)
			for i, selector := range []string{"mcp__a__*", "mcp__b__write", "mcp__c__*"} {
				c := r.ApprovalDiff.Changes[i]
				require.Equal(t, selector, c.Selector)
				if pair[0] == after {
					require.Equal(t, "unspecified", c.Before)
					require.Equal(t, "allow", c.After)
				} else {
					require.Equal(t, "allow", c.Before)
					require.Equal(t, "unspecified", c.After)
				}
			}
		}
	}
}

func TestInventoryApprovalAmbiguousInput(t *testing.T) {
	for _, tc := range []struct{ file, body string }{
		{claudeSettings, `{"permissions":{"allow":["mcp__docs__read"],"allow":[]}}`},
		{claudeSettings, `{"permissions":{},"permissi\u006fns":{}}`},
		{claudeLocal, `{"permissions":{"allow":["mcp__*","mcp__docs__"]}}`},
		{claudeLocal, `{"permissions":{"allow":["mcp__docs__publish:*"]}}`},
		{claudeLocal, `{"permissions":{"allow":["mcp__private@domain_*"]}}`},
		{claudeLocal, `{"permissions":{"allow":["mcp__docs!"]}}`},
		{claudeLocal, `{"permissions":{"ask":["mcp__docs:*"]}}`},
		{claudeLocal, `{"permissions":{"deny":["mcp__private@domain__read"]}}`},
		{claudeSettings, `{"permissions":{"allow":[false]}}`},
		{claudeSettings, `{"permissions":false}`},
		{claudeSettings, `{"permissions":{}} {}`},
		{claudeSettings, strings.Repeat(" ", maxInventoryFile+1)},
		{codexSettings, "[mcp_servers.docs]\ncommand='node'\ntools.publish.approval_mode='private'"},
		{codexSettings, "[mcp_servers.docs]\ncommand='node'\nenabled_tools=false"},
		{codexSettings, "[mcp_servers.docs]\ncommand='node'\nenabled='private'"},
		{codexSettings, "[mcp_servers.docs]\ncommand='node'\ncommand='private'"},
		{codexSettings, "[mcp_servers.'private@domain']\ncommand='x'"},
	} {
		bad, good := t.TempDir(), t.TempDir()
		inventoryFile(t, bad, tc.file, tc.body)
		inventoryFile(t, good, claudeSettings, `{"permissions":{"ask":["mcp__docs__publish"]}}`)
		for _, pair := range [][2]string{{bad, good}, {good, bad}} {
			r, err := InventoryApprovals(t.Context(), pair[0], pair[1])
			require.NoError(t, err)
			require.True(t, r.Partial)
			require.Nil(t, r.ApprovalDiff)
			b, err := json.Marshal(r)
			require.NoError(t, err)
			require.NotContains(t, string(b), "private")
			require.NotContains(t, string(b), bad)
		}
	}
}

func TestInventoryApprovalBoundaries(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	for _, pair := range [][2]string{{"", dir}, {dir, ""}, {dir, filepath.Join(other, "missing")}} {
		_, err := InventoryApprovals(t.Context(), pair[0], pair[1])
		require.Error(t, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := InventoryApprovals(ctx, dir, other)
	require.ErrorIs(t, err, context.Canceled)
	if runtime.GOOS == "windows" {
		return
	}
	inventoryFile(t, other, claudeSettings, `{"permissions":{"allow":["mcp__private__publish"]}}`)
	require.NoError(t, os.Symlink(filepath.Join(other, ".claude"), filepath.Join(dir, ".claude")))
	r, err := InventoryApprovals(t.Context(), dir, t.TempDir())
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Nil(t, r.ApprovalDiff)

	// A dangling parent symlink is different from a project with no config.
	broken := t.TempDir()
	require.NoError(t, os.Symlink("missing", filepath.Join(broken, ".claude")))
	r, err = InventoryApprovals(t.Context(), broken, other)
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Nil(t, r.ApprovalDiff)

	inventoryFile(t, broken, codexSettings, "[mcp_servers.docs]\ncommand='x'\ntools.read.approval_mode='prompt'")
	for _, pair := range [][2]string{{broken, other}, {other, broken}} {
		r, err = InventoryApprovals(t.Context(), pair[0], pair[1])
		require.NoError(t, err)
		d := partialSettings(t, r, []string{codexSettings}, []string{claudeSettings, claudeLocal, ".claude/agents"})
		require.Len(t, d.Changes, 1)
		require.Equal(t, codexSettings, d.Changes[0].File)
	}
}

func TestInventoryApprovalSelectorBudget(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	var rules []string
	for i := 0; i < 260; i++ {
		rules = append(rules, "mcp__docs__read_"+strconv.Itoa(i)+"_*")
	}
	body, err := json.Marshal(map[string]any{"permissions": map[string]any{"allow": rules}})
	require.NoError(t, err)
	inventoryFile(t, before, claudeSettings, string(body))
	for _, pair := range [][2]string{{before, after}, {after, before}} {
		r, err := InventoryApprovals(t.Context(), pair[0], pair[1])
		require.NoError(t, err)
		require.True(t, r.Partial)
		require.Nil(t, r.ApprovalDiff)
		data, err := json.Marshal(r)
		require.NoError(t, err)
		require.Contains(t, string(data), "selector_comparison_limit")
	}
	r, err := InventoryApprovals(t.Context(), before, before)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.NotNil(t, r.ApprovalDiff)
	require.Empty(t, r.ApprovalDiff.Changes)
}

func TestInventoryApprovalCodexStates(t *testing.T) {
	const server = "[mcp_servers.docs]\ncommand='node'\ntools.publish.approval_mode='approve'\n"
	for _, tc := range []struct{ before, after, from, to string }{
		{"enabled=false", "enabled=true", "disabled", "enabled"},
		{"enabled=false", "", "disabled", "unspecified"},
		{"", "enabled=false", "unspecified", "disabled"},
		{"enabled=true", "", "", ""},
		{"enabled=true", "disabled_tools=['publish']", "", ""},
	} {
		d := compareSettings(t, codexSettings, server+tc.before, server+tc.after)
		require.Empty(t, d.Changes, "neither exposure nor state rewrites an approval")
		if tc.from == "" {
			require.Empty(t, d.Servers)
		} else {
			require.Len(t, d.Servers, 1)
			require.Equal(t, "docs", d.Servers[0].Server)
			require.Equal(t, tc.from, d.Servers[0].Before)
			require.Equal(t, tc.to, d.Servers[0].After)
		}
	}
}

// A partial result must never be mistaken for the complete approval_diff.
func partialSettings(t *testing.T, r *InventoryReport, compared, skipped []string) ApprovalDiff {
	t.Helper()
	require.True(t, r.Partial)
	require.Nil(t, r.ApprovalDiff)
	data, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(data), "private-marker")
	require.NotContains(t, string(data), `"approval_diff"`)
	var out struct {
		Partial *struct {
			ApprovalDiff
			Compared []string `json:"compared_files"`
			Skipped  []string `json:"skipped_files"`
		} `json:"partial_approval_diff"`
	}
	require.NoError(t, json.Unmarshal(data, &out))
	require.NotNil(t, out.Partial)
	require.Equal(t, compared, out.Partial.Compared)
	require.Equal(t, skipped, out.Partial.Skipped)
	return out.Partial.ApprovalDiff
}

func TestInventoryApprovalPartialIsolatesWholeFiles(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	inventoryFile(t, before, claudeLocal, `{"permissions":{"ask":["mcp__docs__publish"]}}`)
	inventoryFile(t, after, claudeLocal, `{"permissions":{"allow":["mcp__docs__publish"]}}`)
	inventoryFile(t, before, ".github/mcp.json", `{"mcpServers":{"docs":{"command":"private-marker","tools":["read"]}}}`)
	inventoryFile(t, after, ".vscode/mcp.json", `{"servers":{"docs":{"command":"private-marker"}}}`)
	inventoryFile(t, after, ".coderabbit.yaml", "knowledge_base:\n  mcp:\n    usage: disabled\n")
	inventoryFile(t, before, ".cursor/mcp.json", "{}")
	inventoryFile(t, after, ".cursor/mcp.json", "{}")
	forward, err := InventoryApprovals(t.Context(), after, before)
	require.NoError(t, err)
	reverse, err := InventoryApprovals(t.Context(), before, after)
	require.NoError(t, err)
	require.False(t, forward.Partial)
	require.False(t, reverse.Partial)
	require.Len(t, forward.ApprovalDiff.Changes, 1)
	require.Len(t, forward.ApprovalDiff.Filters, 1)
	require.Len(t, forward.ApprovalDiff.Servers, 2)
	require.Len(t, forward.ApprovalDiff.Policies, 1)

	// One valid server in an otherwise invalid file cannot be compared.
	// A problem in settings.json must not hide settings.local.json either.
	inventoryFile(t, before, codexSettings, "[mcp_servers.docs]\ncommand='x'\nenabled_tools=['read']\n")
	inventoryFile(t, after, codexSettings, "[mcp_servers.new]\ncommand='x'\ntools.read.approval_mode='approve'\n[mcp_servers.bad]\ncommand='x'\nenabled=123\n")
	// A target with retained approvals in a skipped file must also be withheld.
	inventoryFile(t, before, duoFile, `{"mcpServers":{"docs":{"type":"stdio","command":"old","approvedTools":["publish"]}}}`)
	inventoryFile(t, after, duoFile, `{"mcpServers":{"docs":{"type":"stdio","command":"new","approvedTools":["publish"]},"bad":{}}}`)
	inventoryFile(t, before, claudeSettings, `{"permissions":{"allow":false}}`)
	inventoryFile(t, after, claudeSettings, `{"permissions":{"deny":["mcp__docs__publish"]}}`)
	compared := []string{claudeLocal, ".cursor/mcp.json", ".github/mcp.json", ".vscode/mcp.json", ".coderabbit.yaml"}
	skipped := []string{codexSettings, claudeSettings, duoFile}
	for _, tc := range []struct {
		current, old, badBefore string
		want                    *ApprovalDiff
	}{
		{after, before, claudeSettings, forward.ApprovalDiff},
		{before, after, codexSettings, reverse.ApprovalDiff},
	} {
		r, err := InventoryApprovals(t.Context(), tc.current, tc.old)
		require.NoError(t, err)
		require.NotEmpty(t, r.BaselineIssues[tc.badBefore])
		require.Equal(t, *tc.want, partialSettings(t, r, compared, skipped))
	}
}

func TestInventoryApprovalPartialSelectorLimits(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const grok = ".grok/config.toml"
	const kiro = ".kiro/settings/mcp.json"
	var globs []string
	for i := range 260 {
		globs = append(globs, "docs__read_"+strconv.Itoa(i)+"_*")
	}
	inventoryFile(t, before, claudeSettings, `{"permissions":{"allow":["mcp__`+strings.Join(globs, `","mcp__`)+`"]}}`)
	inventoryFile(t, after, grok, "[mcp_servers.new]\ncommand='x'\n[permission]\nallow=['MCPTool("+strings.Join(globs, ")','MCPTool(")+")']")
	inventoryFile(t, after, kiro, `{"mcpServers":{"docs":{"command":"node","autoApprove":["read"]}}}`)
	r, err := InventoryApprovals(t.Context(), after, before)
	require.NoError(t, err)
	require.Equal(t, map[string][]string{claudeSettings: {"selector_comparison_limit"}, grok: {"selector_comparison_limit"}}, r.ComparisonIssues)
	d := partialSettings(t, r, []string{kiro}, []string{claudeSettings, grok})
	require.Equal(t, []string{}, d.BaselineFiles)
	require.Equal(t, []ToolFilterChange{}, d.Filters)
	require.Len(t, d.Servers, 1)
	require.Equal(t, kiro, d.Servers[0].File)
	require.Len(t, d.Changes, 1)
	require.Equal(t, kiro, d.Changes[0].File)
}

func TestInventoryApprovalPartialUserPrivacy(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	const cline = ".cline/data/settings/cline_mcp_settings.json"
	inventoryFile(t, before, copilotPermissions, `{"locations":{"/private-marker":{"tool_approvals":[]}}}`)
	inventoryFile(t, after, copilotPermissions, `{"locations":{"/private-marker":{"tool_approvals":[{"kind":"mcp","serverName":"docs","toolName":"read"}]}}}`)
	inventoryFile(t, after, ".claude.json", "invalid")
	inventoryFile(t, after, cline, `{"mcpServers":false}`)
	r, err := InventoryUserApprovals(t.Context(), after, before)
	require.NoError(t, err)
	d := partialSettings(t, r, []string{copilotPermissions}, []string{cline})
	require.Equal(t, []string{copilotPermissions}, d.BaselineFiles)
	require.Len(t, d.Changes, 1)
	require.Equal(t, "location-1", d.Changes[0].Location)
	require.Equal(t, "docs/read", d.Changes[0].Selector)
	for _, s := range r.Sources {
		require.Nil(t, s.savedLocations)
	}

	// Even a readable location must not be compared if another entry
	// makes the same settings file ambiguous.
	inventoryFile(t, before, copilotPermissions, `{"locations":{"/private-marker":{"tool_approvals":[]},"relative":{}}}`)
	inventoryFile(t, after, cline, `{"mcpServers":{"docs":{"command":"node","autoApprove":["publish"]}}}`)
	r, err = InventoryUserApprovals(t.Context(), after, before)
	require.NoError(t, err)
	d = partialSettings(t, r, []string{cline}, []string{copilotPermissions})
	require.Equal(t, []string{"invalid_location"}, r.BaselineIssues[copilotPermissions])
	require.Len(t, d.Changes, 1)
	require.Equal(t, cline, d.Changes[0].File)
	require.Empty(t, d.Policies)
}

// Eight valid action/selector pairs: a global wildcard can only ask or
// deny. Server-wide and individual rules support all three actions.
func TestInventoryApprovalClaudePrecedenceMatrix(t *testing.T) {
	const exact = "mcp__docs__publish"
	for mask := 0; mask < 256; mask++ {
		list := map[string][]string{}
		want := ""
		bit := 1
		for _, action := range []string{"allow", "ask", "deny"} {
			for _, selector := range []string{"mcp__*", "mcp__docs__*", exact} {
				if action == "allow" && selector == "mcp__*" {
					continue
				}
				if mask&bit != 0 {
					list[action] = append(list[action], selector)
					want = action
				}
				bit <<= 1
			}
		}
		got, _ := indexSelectors("claude-code", list).action(exact)
		require.Equal(t, want, got, "mask %08b", mask)
	}
}

// A tool override has priority over the server default. An equivalent
// addition or removal of an override must not be counted twice.
func TestInventoryApprovalCodexModeMatrix(t *testing.T) {
	modes := []string{"", "auto", "writes", "prompt", "approve"}
	makeEntry := func(base, override string) InventorySource {
		s := Declaration{Name: "docs", DefaultApprovalMode: base}
		if override != "" {
			s.ToolApprovalModes = map[string]string{"publish": override}
		}
		return InventorySource{Servers: []Declaration{s}}
	}
	value := func(base, override string) string {
		if override != "" {
			return override
		}
		if base == "" {
			return "unspecified"
		}
		return base
	}
	for _, old := range modes {
		for _, now := range modes {
			for _, a := range modes {
				for _, b := range modes {
					var d ApprovalDiff
					left, right := makeEntry(old, a), makeEntry(now, b)
					d.compareServers(sourceSpec{"codex", codexSettings}, left, right)
					require.Empty(t, d.ServerIdentityChanges)
					var retained []string
					if a == "approve" && b == "approve" {
						retained = []string{"publish"}
					}
					require.Equal(t, retained, retainedApprovals("codex", left.Servers[0], right.Servers[0]),
						"defaults %q -> %q, override %q -> %q", old, now, a, b)
					n := 0
					if old != now {
						n++
					}
					from, to := value(old, a), value(now, b)
					if from != to && (from != value(old, "") || to != value(now, "")) {
						n++
						require.Len(t, d.Changes, n)
						require.Equal(t, "publish", d.Changes[n-1].Tool)
						require.Equal(t, from, d.Changes[n-1].Before)
						require.Equal(t, to, d.Changes[n-1].After)
					}
					require.Len(t, d.Changes, n, "defaults %q -> %q, override %q -> %q", old, now, a, b)
				}
			}
		}
	}
}
