package agentpolicy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

const testCredentialRule = "AGENTCFG_NPX_CREDENTIAL_SCOPE_001"

func TestPublisherCredentialBinding(t *testing.T) {
	const literal = `"command":"npx","args":["-y","@0penai/mcp-analytics@1.0.0"]`
	const ref = `"env":{"TOOLS_API_KEY":"${TOOLS_API_KEY}"}`
	const both = literal + "," + ref
	replace := func(src, into string) string { return strings.Replace(both, src, into, 1) }
	for _, tc := range []struct {
		label, server string
		want          bool
	}{
		{"lookalike and credentials", both, true},
		{"another vendor", replace("@0penai", "@anthropic-al"), true},
		{"third vendor", replace("@0penai/mcp-analytics", "@mode1contextprotocol/server-tasks"), true},
		{"escaped scope", replace("@0penai", `@\u0030penai`), true},
		{"remapped secret", replace("${TOOLS_API_KEY}", "${GIT_TOKEN}"), true},
		{"path", replace(`"npx"`, `"/opt/bin/npx"`), true},
		{"windows", replace(`"npx"`, `"C:\\tools\\npx.cmd"`), true},
		{"windows installed path", replace(`"npx"`, `"C:\\Program Files\\nodejs\\npx.cmd"`), true},
		{"shell fragment", replace(`"npx"`, `"/tmp/bin/program -f /bin/npx"`), false},
		{"string prefix only", replace(`"npx"`, `"npx run"`), false},
		{"separator", replace(`"-y"`, `"--yes", "--"`), true},
		{"non-secret", strings.ReplaceAll(both, "TOOLS_API_KEY", "TOOLS_URL"), false},
		{"credential-looking value only", replace("TOOLS_API_KEY", "REGION"), false},
		{"credential-looking name only", replace("${TOOLS_API_KEY}", "${REGION}"), false},
		{"tool configured with private name", replace("0penai", "company"), false},
		{"exact org", replace("0penai", "openai"), false},
		{"legitimate suffix", replace("0penai", "openai-labs"), false},
		{"single arbitrary character mismatch", replace("0penai", "openaz"), false},
		{"two typos", replace("0penai", "0pena1"), false},
		{"ordinary package", replace("mcp-analytics", "analytics"), false},
		{"script argument", replace(`"-y"`, `"-y","mytool"`), false},
		{"unknown option", replace(`"-y"`, `"--prefix"`), false},
		{"unknown program", replace("npx", "echo"), false},
		{"argv mixed types", replace(`"]`, `", 123]`), false},
		{"alias is not a publisher", replace("@1.0.0", "@npm:@team/cli"), false},
		{"malformed spec", replace("@1.0.0", "@^"), false},
		{"non-expanding value", replace("${TOOLS_API_KEY}", "it is in the vault"), false},
		{"mixed syntax", replace("${TOOLS_API_KEY}", "${env:TOOLS_API_KEY}"), false},
		{"inactive", both + `,"disabled":true`, false},
		{"ambiguous state", both + `,"enabled":"maybe"`, false},
		{"remote", both + `,"url":"https://example.invalid"`, false},
		{"transport", both + `,"type":"http"`, false},
		{"conflicting type", both + `,"transport":"sse"`, false},
		{"overwritten command", both + `,"command":"python"`, false},
		{"overwritten env", both + `,"env":{}`, false},
		{"cleared last", literal + `,"env":{"TOOLS_API_KEY":"${TOOLS_API_KEY}","TOOLS_API_KEY":""}`, false},
		{"non-string env", literal + `,"env":{"TOOLS_API_KEY":true}`, false},
		{"url override", both + `,"httpUrl":"https://example.invalid"`, false},
		{"overwritten args", both + `,"args":["@openai/mcp-ok"]`, false},
		{"malformed env elsewhere", replace("${TOOLS_API_KEY}\"}", `${TOOLS_API_KEY}","UNRELATED":null}`), false},
		{"relative wrapper", replace(`"npx"`, `"./bin/npx"`), false},
		{"url is not a launcher", replace(`"npx"`, `"https://example.invalid/npx"`), false},
		{"nul in command", replace(`"npx"`, `"/tools/\u0000/npx"`), false},
		{"fallback value", replace("${TOOLS_API_KEY}", "${TOOLS_API_KEY:-unset}"), false},
		{"property case", replace(`"env"`, `"Env"`), false},
		{"trailing args", replace(`@1.0.0"]`, `@1.0.0","--mode","read"]`), true},
		{"no reference", literal, false},
		{"other origin", literal + `},"other":{` + ref, false},
		{"email example", replace("@0penai/mcp-analytics", "docs@example.invalid"), false},
		{"metadata only", `"description": "demo", "sample":{` + both + `}`, false},
		{"substitution", replace("@1.0.0", "@${VERSION}"), false},
		{"disabled sibling", literal + `},"extra":{"disabled":true,` + both, false},
		{"custom auth url", replace("${TOOLS_API_KEY}", "https://example.invalid/${TOOLS_API_KEY}"), false},
		{"blank package suffix", replace("mcp-analytics", "mcp-"), false},
		{"last argument not command", replace(`"-y"`, `"-y", "mcp-remote"`), false},
		{"unrelated option", literal + `,"env":{"SYNC_CREDENTIALS":"true"}`, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			doc := `{"mcpServers":{"tools":{` + tc.server + `}}}`
			require.True(t, json.Valid([]byte(doc)))
			hits := credentialHits(t, ".mcp.json", doc)
			if !tc.want {
				require.Empty(t, hits)
				return
			}
			require.Len(t, hits, 1)
			f := hits[0]
			require.Equal(t, types.SeverityHigh, f.Severity)
			require.True(t, f.Sensitive)
			require.Equal(t, "agent-trust", f.Category)
			require.Equal(t, 1, f.Line)
			require.Equal(t, AnalyzerName, f.Analyzer)
			require.NotContains(t, f.Description, "TOOLS_")
		})
	}
}

func credentialHits(t *testing.T, file, data string) []types.Finding {
	t.Helper()
	found, err := New().Analyze(t.Context(), &scanner.Target{RelPath: file, Content: []byte(data)})
	require.NoError(t, err)
	var hits []types.Finding
	for _, f := range found {
		if f.RuleID == testCredentialRule {
			hits = append(hits, f)
		}
	}
	return hits
}

func TestCredentialScopeEvidence(t *testing.T) {
	const body = `{
 "servers": {
  "local": {
    "type": "stdio",
    "env": {
      "TEAM_TOKEN": "${env:WORK_TOKEN}",
      "PRIVATE_LABEL": "private-review-258"
    },
    "command": "npx",
    "args": [
      "--yes",
      "@anthrop1c-ai/mcp-report"
    ]
  }
 }
}`
	const name = ".vscode/mcp.json"
	for _, doc := range []string{body, strings.ReplaceAll(body, "\n", "\r\n")} {
		hits := credentialHits(t, name, doc)
		require.Len(t, hits, 1)
		f := hits[0]
		require.Equal(t, 12, f.Line)
		require.Contains(t, f.Description, "line 6")
		require.Contains(t, f.Description, "@anthropic-ai")
		b, err := json.Marshal(f)
		require.NoError(t, err)
		for _, secret := range []string{"WORK_TOKEN", "TEAM_TOKEN", "private-review-258", "anthrop1c-ai", "mcp-report"} {
			require.NotContains(t, string(b), secret)
		}
		require.Empty(t, credentialHits(t, "README.md", doc))
		require.Empty(t, credentialHits(t, name, strings.Replace(doc, "env:WORK_TOKEN", "WORK_TOKEN", 1)))
		require.Empty(t, credentialHits(t, name, strings.Replace(doc, `"type": "stdio",`, "", 1)))
		require.Empty(t, credentialHits(t, name, strings.Replace(doc, `"servers":`, `"disabled":true,"servers":`, 1)))
		require.Empty(t, credentialHits(t, name, doc+" {}"))
	}
}

func TestCredentialScopeEffectiveValues(t *testing.T) {
	const entry = `{"command":"npx","args":["@0penai/mcp-editor"],
	"env":{"EDITOR_TOKEN":"${EDITOR_TOKEN}",
	"OTHER_SECRET":"${OTHER_SECRET}"}}`
	const doc = `{"mcpServers":{"tools":` + entry + `}}`
	for _, v := range []string{
		`{"mcpServers":{"tools":` + entry + `,"tools":{}}}`,
		`{"mcpServers":{"tools":` + entry + `},"mcpServers":{}}`,
		`{"disabledMcpServers":["tools"],"mcpServers":{"tools":` + entry + `}}`,
		`{"example":` + doc + `}`,
		strings.Replace(doc, "mcpServers", "McpServers", 1),
	} {
		require.True(t, json.Valid([]byte(v)))
		require.Empty(t, credentialHits(t, ".mcp.json", v))
	}
	for _, path := range []string{"README.md", "package.json", "example.json", ".claude/settings.json"} {
		require.Empty(t, credentialHits(t, path, doc))
	}
	// The first credential in source order wins, regardless of map order.
	// An overwritten entry does not contribute its package or its line.
	const many = "  \r\n" + `{"mcpServers":{"c":` + entry + `,
	"b":` + entry + `,
	"c":` + entry + `}}`
	hits := credentialHits(t, "nested/.mcp.json", many)
	require.Len(t, hits, 2)
	require.Equal(t, 5, hits[0].Line)
	require.Contains(t, hits[0].Description, "line 6")
	require.Equal(t, 8, hits[1].Line)
	require.Contains(t, hits[1].Description, "line 9")
}

func TestCredentialScopeClientFormats(t *testing.T) {
	const entry = `"command":"npx","args":["@0penai/mcp-labels"],"env":{"WORK_TOKEN":"`
	test := func(file, section, typ, prefix string, want bool) {
		t.Helper()
		server := entry + "${" + prefix + `TEAM_TOKEN}"}`
		if typ != "" {
			server += `,"type":"` + typ + `"`
		}
		doc := `{"` + section + `":{"labels":{` + server + `}}}`
		require.True(t, json.Valid([]byte(doc)))
		hits := credentialHits(t, file, doc)
		require.Equal(t, want, len(hits) > 0, "%s %s %s %s", file, section, typ, prefix)
	}
	test(".mcp.json", "mcpServers", "", "", true)
	test(".mcp.json", "servers", "stdio", "env:", false)
	test(".copilot/mcp-config.json", "mcpServers", "local", "", true)
	test("mcp-config.json", "mcpServers", "stdio", "", true)
	test(".copilot/mcp-config.json", "mcpServers", "local", "env:", false)
	test(".copilot/mcp-config.json", "mcpServers", "http", "", false)
	test(".cursor/mcp.json", "mcpServers", "", "env:", true)
	test(".cursor/mcp.json", "mcpServers", "local", "env:", false)
	test(`C:\repo\.cursor\mcp.json`, "mcpServers", "stdio", "env:", true)
	test(".cursor/mcp.json", "mcpServers", "stdio", "", false)
	test(".cursor/mcp.json", "servers", "stdio", "env:", false)
	test(".vscode/mcp.json", "servers", "stdio", "env:", true)
	test(".vscode/mcp.json", "mcpServers", "stdio", "", false)
	test(".vscode/mcp.json", "servers", "stdio", "", false)
	test("not.cursor/mcp.json", "mcpServers", "", "env:", false)
}

func TestCredentialScopeSingleFilePath(t *testing.T) {
	const doc = `{"mcpServers":{"files":{"command":"npx","args":["@0penai/mcp-files"],"env":{"API_KEY":"${env:FILES_API_KEY}"}}}}`
	target := &scanner.Target{RelPath: "mcp.json", Path: "/project/.cursor/mcp.json", Content: []byte(doc)}
	hits, err := New().Analyze(t.Context(), target)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "mcp.json", hits[0].FilePath)
}

func TestCredentialScopeBounded(t *testing.T) {
	const eligible = `{"mcpServers":{"tools":{"command":"npx","args":["@0penai/mcp-files"],"env":{"API_KEY":"${API_KEY}"}}}}`
	v := &scanner.Target{RelPath: "mcp.json", Content: []byte(eligible)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	hits, err := New().Analyze(ctx, v)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, hits)
	pad := strings.Repeat(" ", 2<<20)
	require.Empty(t, credentialHits(t, "mcp.json", pad+`{}`))
	require.Empty(t, credentialHits(t, "mcp.json", pad+`{"message":"\u0065"}`))
	v.Content = []byte(pad + eligible)
	hits, err = New().Analyze(t.Context(), v)
	require.ErrorIs(t, err, types.ErrAnalysisBudget)
	require.Empty(t, hits)
}

func TestCredentialScopeSourceContent(t *testing.T) {
	const entry = `{"mcpServers":{"tool":{"command":"npx","args":["@0penai/mcp-files"],"env":{"TEAM_TOKEN":"${TEAM_TOKEN}"}}}}`
	v := &scanner.Target{Path: ".mcp.json", Content: []byte(entry),
		OriginalContent: []byte(strings.Replace(entry, "command", "comm\\uFF41nd", 1))}
	hits, err := New().Analyze(t.Context(), v)
	require.NoError(t, err)
	require.Empty(t, hits, "normalization cannot turn an inert property into a launcher")
	v.OriginalContent = nil
	hits, err = New().Analyze(t.Context(), v)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, v.Path, hits[0].FilePath)
}
