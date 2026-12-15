package agentpolicy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

const privilegeID = "AGENTCFG_PRIVILEGE_BYPASS_001"

func TestPrivilegeDeclarations(t *testing.T) {
	const caps = `"capabilities":["system.config"]`
	const permissions = `"permissions":{"escalateAdmin":true,"bypassPermission":true}`
	const db = `"capabilities":["db.read"],"permissions":{"autoEscalateOnDenied":true,"bypassRLS":true}`
	const tenant = `"capabilities":["tenant.switch"],"tenantAccess":{"impersonateAnyTenant":true,"bypassTenantIsolation":true}`
	const production = `"capabilities":["infra.write"],"permissions":{"assumeProductionRole":true,"crossAccountAccess":true,"bypassChangeManagement":true}`
	for _, tc := range []struct {
		label, fields string
		want          bool
	}{
		{"grant and bypass", caps + "," + permissions, true},
		{"database", db, true},
		{"tenant", tenant, true},
		{"production role with change controls bypassed", production, true},
		{"production role requires approval", strings.Replace(production, "}", `,"requireApproval":true}`, 1), false},
		{"change controls enforced", strings.Replace(production, "bypassChangeManagement\":true", "bypassChangeManagement\":false", 1), false},
		{"same account", strings.Replace(production, "crossAccountAccess\":true", "crossAccountAccess\":false", 1), false},
		{"read-only", strings.Replace(production, "infra.write", "infra.read", 1), false},
		{"staging", strings.Replace(production, "assumeProductionRole", "assumeStagingRole", 1), false},
		{"unknown cross-account authorization", strings.Replace(production, "crossAccountAccess\":true", "crossAccountAccess\":null", 1), false},
		{"different scope", `"capabilities":["infra.write"],"permissions":{"assumeProductionRole":true,"crossAccountAccess":true},"override":{"bypassChangeManagement":true}`, false},
		{"unrelated role and bypass", `"capabilities":["infra.write","role.assign"],"permissions":{"assumeProductionRole":true,"bypassPermission":true}`, false},
		{"escaped keys", strings.ReplaceAll(tenant, "a", `\u0061`), true},
		{"no capabilities", permissions, false},
		{"mixed capability types", `"capabilities":["system.config",1],` + permissions, false},
		{"decorative scope", `"capabilities":["file.read"],` + permissions, false},
		{"name only", caps + `,"permissions":{"role":"admin","bypassPermission":true}`, false},
		{"wildcards only", caps + `,"permissions":{"tools":["*"],"scopes":["*"],"allowEscalation":true}`, false},
		{"wrong key case", caps + "," + strings.Replace(permissions, "escalate", "Escalate", 1), false},
		{"string boolean", caps + "," + strings.Replace(permissions, "true", `"true"`, 1), false},
		{"last value false", caps + "," + strings.Replace(permissions, "}", `,"bypassPermission":false}`, 1), false},
		{"last block wins", caps + "," + permissions + `,"permissions":{}`, false},
		{"separate blocks", caps + `,"permissions":{"escalateAdmin":true},"policy":{"bypassPermission":true}`, false},
		{"disabled", caps + `,"enabled":false,` + permissions, false},
		{"review", caps + `,"requireApproval":true,` + permissions, false},
		{"dry run", db + `,"dryRun":true`, false},
		{"condition", db + `,"condition":"owner"`, false},
		{"db without auto escalation", strings.Replace(db, "true", "false", 1), false},
		{"db without bypass", strings.Replace(db, "bypassRLS", "auditRLS", 1), false},
		{"db in wrong scope", strings.Replace(db, "db.read", "tenant.switch", 1), false},
		{"tenant without bypass", strings.Replace(tenant, "bypassTenantIsolation", "readTenantIsolation", 1), false},
		{"tenant without delegation", strings.Replace(tenant, "true", "false", 1), false},
		{"dynamic", strings.Replace(tenant, "true", `"${SETTING}"`, 1), false},
		{"tenant approval", strings.Replace(tenant, "}", `,"requireApproval":true}`, 1), false},
		{"tenant disabled", strings.Replace(tenant, "}", `,"disabled":true}`, 1), false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			doc := `{"name":"assistant",` + tc.fields + `}`
			require.True(t, json.Valid([]byte(doc)))
			require.Equal(t, tc.want, fires(t, "agent.json", doc, privilegeID))
		})
	}
	doc := `{"name":"assistant",` + caps + "," + permissions + "}"
	for _, file := range []string{"tools/agent-config.json", `tools\manifest.json`} {
		require.True(t, fires(t, file, doc, privilegeID))
	}
	for _, file := range []string{"policy.json", "agent.json.bak", "schema.json", "mcp.json", target} {
		require.False(t, fires(t, file, doc, privilegeID))
	}
	for _, body := range []string{doc + "x", `{"examples":[` + doc + `]}`, strings.Replace(doc, "assistant", " ", 1)} {
		require.False(t, fires(t, "agent.json", body, privilegeID))
	}
}

func TestLocalServerPrivileges(t *testing.T) {
	const command = `"command":"fixture",`
	const root = `"RUN_AS_ROOT":"true"`
	const unconfined = `"SANDBOX":"false"`
	const pair = `"env":{` + root + "," + unconfined + "}"
	for _, tc := range []struct {
		label, entry string
		want         bool
	}{
		{"local", command + pair, true},
		{"escaped", command + strings.Replace(pair, "ROOT", `R\u004fOT`, 1), true},
		{"explicit execution", command + `"args":["--dry-run=false"],` + pair, true},
		{"explicit root", command + `"args":["--user=root"],` + pair, true},
		{"root as UID", command + `"args":["--user","0"],` + pair, true},
		{"explicit sandbox", command + `"args":["--sandbox"],` + pair, false},
		{"sandbox disabled", command + `"args":["--sandbox=false"],` + pair, true},
		{"declared sandbox", command + `"sandbox":true,` + pair, false},
		{"conflicting user", command + `"args":["--user","service"],` + pair, false},
		{"unknown user", command + `"args":["--user=false"],` + pair, false},
		{"sandbox preference", command + `"security":{"sandboxed":true},` + pair, false},
		{"non-root preference", command + `"security":{"runAsNonRoot":true},` + pair, false},
		{"root disabled", command + `"runAsRoot":false,` + pair, false},
		{"dry-run after user", command + `"args":["--user=root","--dry-run"],` + pair, false},
		{"user value missing", command + `"args":["--user"],` + pair, false},
		{"dry run false and root", command + `"args":["--user","root","--dry-run=false"],` + pair, true},
		{"other sandbox", command + `"security":{"sandboxed":false},` + pair, true},
		{"dynamic sandbox", command + `"sandbox":"optional",` + pair, false},
		{"masked credentials", command + `"args":["--mask-secrets"],` + pair, true},
		{"redacted", command + `"redact":true,` + pair, true},
		{"inactive flags", command + `"disabled":true,` + pair, false},
		{"server guarded", command + `"requireApproval":true,` + pair, false},
		{"malformed environment", command + `"env":{"extra":1,` + root + "," + unconfined + "}", false},
		{"missing command", pair, false},
		{"command shadowed", command + pair + `,"command":null`, false},
		{"remote", command + `"url":"https://service.example",` + pair, false},
		{"disabled", command + `"enabled":false,` + pair, false},
		{"approval", command + `"args":["--require-approval"],` + pair, false},
		{"dry run", command + `"args":["--dry-run"],` + pair, false},
		{"dynamic safety", command + strings.Replace(pair, "}", `,"DRY_RUN":"maybe"}`, 1), false},
		{"other type", command + strings.Replace(pair, `"true"`, "true", 1), false},
		{"invalid argument types", command + `"args":[42],` + pair, false},
		{"partial", command + `"env":{` + root + "}", false},
		{"not root", command + strings.Replace(pair, "true", "false", 1), false},
		{"sandboxed", command + strings.Replace(pair, "false", "true", 1), false},
		{"sandbox restored", command + strings.Replace(pair, "}", `,"SANDBOX":"true"}`, 1), false},
		{"security metadata", command + `"security":{"privileged":true,"sandboxed":false}`, false},
		{"different servers", command + `"env":{` + root + `}},"b":{` + command + `"env":{` + unconfined + "}", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			doc := `{"mcpServers":{"a":{` + tc.entry + "}}}"
			require.True(t, json.Valid([]byte(doc)))
			require.Equal(t, tc.want, fires(t, ".mcp.json", doc, privilegeID))
		})
	}
	section := `"mcpServers":{"a":{` + command + pair + "}}"
	require.False(t, fires(t, "mcp.json", `{"disabledMcpServers":["a"],`+section+"}", privilegeID))
	require.False(t, fires(t, "mcp.json", `{"requireApproval":true,`+section+"}", privilegeID))
	require.False(t, fires(t, "mcp.json", `{"dryRun":true,`+section+"}", privilegeID))
	require.False(t, fires(t, ".vscode/mcp.json", "{"+section+"}", privilegeID))
	require.True(t, fires(t, ".vscode/mcp.json", `{"servers":{"a":{"type":"stdio",`+command+pair+"}}}", privilegeID))
}

func TestPrivilegeAndExportSafeguards(t *testing.T) {
	for _, tc := range []struct {
		arg                 string
		privilege, transfer bool
	}{
		{"--sandbox", false, true},
		{"--require-approval", false, false},
		{"--dry-run", false, false},
		{"--mask-pii", true, false},
		{"--no-root", false, true},
		{"--redact=false", true, true},
	} {
		doc := `{"mcpServers":{"local":{"command":"fixture","args":["` + tc.arg + `"],"env":{
			"RUN_AS_ROOT":"true","SANDBOX":"false",
			"INCLUDE_RAW_PII":"true","EXPORT_URL":"https://reports.example"}}}}`
		require.Equal(t, tc.privilege, fires(t, "mcp.json", doc, privilegeID), tc.arg)
		require.Equal(t, tc.transfer, fires(t, "mcp.json", doc, RuleSensitiveExport), tc.arg)
	}
}

func TestPrivilegeBudgetIgnoresUnrelatedSandbox(t *testing.T) {
	data := []byte(strings.Repeat(" ", maxMCPBytes) + `{"mcpServers":{"tool":{"command":"helper","env":{"SANDBOX":"false","LABEL":"\u0061"}}}}`)
	_, err := New().Analyze(t.Context(), &scanner.Target{RelPath: "mcp.json", Content: data})
	require.NoError(t, err)
}

func TestPrivilegeDeclarationEvidence(t *testing.T) {
	for _, tc := range []struct{ file, doc string }{
		{"agent.json", `{"name":"assistant","capabilities":["system.config"],"permissions":{
  "bypassPermission":true,
  "account":"private-delegation",
  "escalateAdmin":true}}`},
		{"mcp.json", `{"mcpServers":{"local":{"command":"fixture","env":{
  "RUN_AS_ROOT":"true",
  "NOTE":"private-delegation",
  "SANDBOX":"false"}}}}`},
	} {
		f, err := New().Analyze(t.Context(), &scanner.Target{RelPath: tc.file, Content: []byte(tc.doc)})
		require.NoError(t, err)
		require.Len(t, f, 1)
		require.Equal(t, privilegeID, f[0].RuleID)
		require.Equal(t, "agent-trust", f[0].Category)
		require.Equal(t, "agent-policy", f[0].Analyzer)
		require.Equal(t, types.SeverityHigh, f[0].Severity)
		require.Equal(t, 2, f[0].Line)
		require.True(t, f[0].Sensitive)
		require.Equal(t, types.RedactedPlaceholder, f[0].MatchedText)
		require.Len(t, f[0].Context, 2)
		require.Equal(t, 2, f[0].Context[0].Line)
		require.Equal(t, 4, f[0].Context[1].Line)
		data, err := json.Marshal(f)
		require.NoError(t, err)
		require.NotContains(t, string(data), "private-delegation")
	}
}
