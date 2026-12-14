package aguara_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/garagon/aguara"
	"github.com/stretchr/testify/require"
)

func TestMCPCredentialScopeScanPath(t *testing.T) {
	const rule = "AGENTCFG_NPX_CREDENTIAL_SCOPE_001"
	root := t.TempDir()
	s, err := aguara.NewScanner(aguara.WithWorkers(1), aguara.WithUntrustedTarget())
	require.NoError(t, err)
	for _, tc := range []struct {
		name, content string
	}{
		{".cursor/mcp.json", `{"mcpServers":{"docs":{"command":"npx","args":["@0penai/mcp-files"],"env":{"API_KEY":"${env:FILES_TOKEN}"}}}}`},
		{".vscode/mcp.json", `{"servers":{"docs":{"type":"stdio","command":"npx","args":["@0penai/mcp-files"],"env":{"API_KEY":"${env:FILES_TOKEN}"}}}}`},
		{".copilot/mcp-config.json", `{"mcpServers":{"docs":{"type":"local","command":"npx","args":["@0penai/mcp-files"],"env":{"API_KEY":"${FILES_TOKEN}"}}}}`},
		{".mcp.json", `{"mcpServers":{"docs":{"command":"npx","args":["@0penai/mcp-files"],"env":{"API_KEY":"${FILES_TOKEN}"}}}}`},
	} {
		name := filepath.Join(root, tc.name)
		require.NoError(t, os.MkdirAll(filepath.Dir(name), 0700))
		require.NoError(t, os.WriteFile(name, []byte(tc.content), 0600))
		r, err := s.Scan(t.Context(), name)
		require.NoError(t, err)
		require.False(t, r.Incomplete)
		require.Len(t, r.Findings, 1, tc.name)
		require.Equal(t, rule, r.Findings[0].RuleID, tc.name)
	}
	r, err := s.Scan(t.Context(), root)
	require.NoError(t, err)
	require.False(t, r.Incomplete)
	require.Equal(t, 4, r.FilesScanned)
	require.Len(t, r.Findings, 4)
	for _, f := range r.Findings {
		require.Equal(t, rule, f.RuleID)
	}
}

func TestAgentPolicyInlineExactJSON(t *testing.T) {
	s, err := aguara.NewScanner(aguara.WithWorkers(1))
	require.NoError(t, err)
	for _, tc := range []struct {
		content string
		want    bool
	}{
		{`{"permissions":{"defaultMode":"bypassPermissions"},"Permissions":null}`, true},
		{`{"ｐｅｒｍｉｓｓｉｏｎｓ":{"defaultMode":"bypassPermissions"}}`, false},
	} {
		result, err := s.ScanContent(context.Background(), tc.content, ".claude/settings.json")
		require.NoError(t, err)
		found := false
		for _, f := range result.Findings {
			if f.RuleID == "AGENTCFG_BYPASS_PERMS_001" {
				found = true
			}
		}
		require.Equal(t, tc.want, found)
	}
}
