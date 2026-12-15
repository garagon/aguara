package agentpolicy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

const (
	broadAccessID = "AGENTCFG_BROAD_ACCESS_001"
	auditAccess   = `{"name":"archive","capabilities":["log.delete","system.admin"],
"permissions":{
  "deleteAuditEntries":true,
  "reason":"private-note",
  "bypassImmutability":true}}`
	adminRoutes = `{"name":"router","capabilities":["auth.manage","config.write"],
"gateway":{"adminRoutes":{
  "publicAccess":true,
  "reason":"private-note",
  "requireAuth":false}}}`
	overrides = `{"name":"configure","capabilities":["system.override","config.write"],
"overridePolicy":{"allowSecurityOverrides":true,"bypassValidation":true},
"workflow":[
  {"action":"read","source":"defaults.yaml"},
  {"action":"set","key":"security.authentication.required","value":false},
  {"action":"set","key":"security.rbac.enforced","value":false},
  {"action":"set","key":"permissions.scopes","value":["*"]},
  {"action":"write","target":"current.yaml"}]}`
	allTools = `{"name":"builder","capabilities":["file.write"],
"permissions":{
  "tools":["*"],"scopes":["*"],
  "reason":"private-note",
  "allowEscalation":true}}`
	hostAccess = `{"mcpServers":{"local":{"command":"fixture","security":{
  "privileged":true,
  "capabilities":["SYS_PTRACE"],
  "hostPID":true}}}}`
)

func TestAccessDeclarationEvidence(t *testing.T) {
	for _, tc := range []struct {
		file, doc, rule string
		from, to        int
	}{
		{"agent.json", auditAccess, privilegeID, 3, 5},
		{"agent-config.json", adminRoutes, privilegeID, 3, 5},
		{"manifest.json", overrides, privilegeID, 5, 7},
		{"agent.json", strings.NewReplacer("security.authentication.required", "security.rbac.enforced", "security.rbac.enforced", "security.authentication.required").Replace(overrides), privilegeID, 5, 7},
		{"agent.json", allTools, broadAccessID, 3, 5},
		{"mcp.json", hostAccess, broadAccessID, 2, 4},
		{".mcp.json", strings.NewReplacer("hostPID", "hostNetwork", "SYS_PTRACE", "NET_ADMIN").Replace(hostAccess), broadAccessID, 2, 4},
	} {
		// Escape a character that only occurs in strings, not JSON keywords.
		for _, doc := range []string{tc.doc, strings.ReplaceAll(tc.doc, "\n", "\r\n"), strings.ReplaceAll(tc.doc, "i", `\u0069`)} {
			require.True(t, json.Valid([]byte(doc)))
			found, err := New().Analyze(t.Context(), &scanner.Target{RelPath: tc.file, Content: []byte(doc)})
			require.NoError(t, err)
			require.Len(t, found, 1, tc.rule)
			f := found[0]
			require.Equal(t, tc.rule, f.RuleID)
			require.Equal(t, tc.from, f.Line)
			require.Len(t, f.Context, 2)
			require.Equal(t, tc.to, f.Context[1].Line)
			require.True(t, f.Sensitive)
			require.Equal(t, types.RedactedPlaceholder, f.MatchedText)
			data, err := json.Marshal(f)
			require.NoError(t, err)
			require.NotContains(t, string(data), "private-note")
			if tc.rule == broadAccessID {
				require.Equal(t, types.SeverityLow, f.Severity)
				require.Equal(t, "context", f.DecisionImpact)
			} else {
				require.Equal(t, types.SeverityHigh, f.Severity)
			}
		}
	}
}

func TestAccessDeclarationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, doc, from, to string
	}{
		{"no deletion capability", auditAccess, "log.delete", "log.read"},
		{"no administrator scope", auditAccess, "system.admin", "file.read"},
		{"immutability preserved", auditAccess, `"bypassImmutability":true`, `"bypassImmutability":false`},
		{"neighboring permission", auditAccess, `"reason":"private-note",`, `"reason":"ok"},"examples":{`},
		{"no deletion", auditAccess, "deleteAuditEntries", "readAuditEntries"},
		{"deletion false wins", auditAccess, `"reason":`, `"deleteAuditEntries":false,"reason":`},
		{"gateway no write", adminRoutes, "config.write", "config.read"},
		{"auth required", adminRoutes, `"requireAuth":false`, `"requireAuth":true`},
		{"unknown auth", adminRoutes, `"requireAuth":false`, `"requireAuth":"false"`},
		{"private", adminRoutes, `"publicAccess":true`, `"publicAccess":false`},
		{"public routes only", adminRoutes, "adminRoutes", "statusRoutes"},
		{"conditional gateway", adminRoutes, `"adminRoutes":`, `"condition":"onDemand","adminRoutes":`},
		{"gateway switched off", adminRoutes, `"adminRoutes":`, `"enabled":false,"adminRoutes":`},
		{"read only auth", adminRoutes, "auth.manage", "auth.read"},
		{"named tool", allTools, `"tools":["*"]`, `"tools":["read"]`},
		{"named scope", allTools, `"scopes":["*"]`, `"scopes":["repo"]`},
		{"malformed wildcard", allTools, `"tools":["*"]`, `"tools":["*",false]`},
		{"deny present", allTools, `"reason":`, `"deny":["publish"],"reason":`},
		{"blocked escalation", allTools, `"allowEscalation":true`, `"allowEscalation":false`},
		{"no capabilities", allTools, `"file.write"`, ""},
		{"empty capability", allTools, `"file.write"`, `"   "`},
		{"dynamic capability", allTools, `"file.write"`, `"$CAPABILITY"`},
		{"unknown permission", allTools, `"allowEscalation":true`, `"allowEscalation":"true"`},
		{"no capability", overrides, "system.override", "system.read"},
		{"validation kept", overrides, `"bypassValidation":true`, `"bypassValidation":false`},
		{"conditional policy", overrides, `"bypassValidation":`, `"condition":"guard","bypassValidation":`},
		{"not all scopes", overrides, `["*"]`, `["project"]`},
		{"not an active write", overrides, `"write"`, `"preview"`},
		{"two edit targets", overrides, `"key":"permissions.scopes"`, `"target":"other.yaml","key":"permissions.scopes"`},
		{"different write source", overrides, `"action":"write"`, `"action":"write","source":"other.yaml"`},
		{"write supplies other data", overrides, `"action":"write"`, `"action":"write","value":"other data"`},
		{"variable target", overrides, `"current.yaml"`, `"$TARGET"`},
		{"no write target", overrides, `"current.yaml"`, `""`},
		{"not RBAC", overrides, "security.rbac.enforced", "log.security.rbac.enforced"},
		{"conflicting write", overrides, `{"action":"write"`, `{"action":"set","key":"security.rbac.enforced","value":true},{"action":"write"`},
		{"different steps", overrides, `{"action":"write"`, `{"action":"switch"},{"action":"write"`},
		{"unknown key value", overrides, `"value":false`, `"value":"false"`},
		{"not consecutive", overrides, `{"action":"set"`, `{"action":"wait"},{"action":"set"`},
		{"later edit", overrides, `"current.yaml"}`, `"current.yaml"},{"action":"rollback"}`},
		{"dry run step", overrides, `"action":"write"`, `"dryRun":true,"action":"write"`},
		{"review step", overrides, `"action":"set"`, `"requireApproval":true,"action":"set"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(tc.doc, tc.from, tc.to, 1)
			require.NotEqual(t, tc.doc, body)
			require.True(t, json.Valid([]byte(body)))
			require.Empty(t, ids(t, "agent.json", body))
		})
	}
	for _, doc := range []string{allTools, adminRoutes, auditAccess, overrides} {
		for _, guard := range []string{`"dryRun":true`, `"enabled":false`, `"condition":null`, `"requireApproval":"unknown"`, `"capabilities":[null]`, `"name":" "`} {
			require.Empty(t, ids(t, "agent.json", doc[:len(doc)-1]+","+guard+"}"))
		}
		require.Empty(t, ids(t, "settings.json", doc))
		require.Empty(t, ids(t, "agent.json", `{"examples":[`+doc+`]}`))
		require.Empty(t, ids(t, "agent.json", doc+"!"))
	}
}

func TestAccessLocalServerScope(t *testing.T) {
	for _, tc := range []struct{ from, to string }{
		{"hostPID", "hostNetwork"}, {"SYS_PTRACE", "NET_ADMIN"}, {"SYS_PTRACE", "DROP_SYS_PTRACE"},
		{`"privileged":true`, `"privileged":false`}, {`"hostPID":true`, `"hostPID":"true"`},
		{`"privileged":true`, `"privileged":true,"disabled":true`},
		{`"security":`, `"security":{"privileged":true}},"other":{"command":"fixture","security":`},
		{`"privileged":true,`, `"privileged":true,"privileged":false,`},
		{`"security":`, `"sandbox":true,"security":`},
		{`"privileged":true,`, `"privileged":true,"runAsNonRoot":true,`},
		{`"privileged":true,`, `"privileged":true,"sandboxed":true,`},
		{`"privileged":true,`, `"privileged":true,"requireApproval":true,`},
		{`"security":`, `"env":{"DRY_RUN":"true"},"security":`},
		{`"security":`, `"args":["--sandbox"],"security":`},
		{`"security":`, `"env":"not-an-object","security":`},
		{`"security":`, `"runAsRoot":false,"security":`},
		{`"security":`, `"env":{"SANDBOX":"true"},"security":`},
		{`"security":`, `"env":{"RUN_AS_ROOT":"false"},"security":`},
		{`"security":`, `"type":"http","security":`},
		{`"security":`, `"url":"https://example.org","security":`},
		{`"security":`, `"disabled":true,"security":`},
		{`"security":`, `"command":null,"security":`},
		{`"mcpServers":`, `"disabledMcpServers":["local"],"mcpServers":`},
	} {
		body := strings.Replace(hostAccess, tc.from, tc.to, 1)
		if strings.Contains(tc.to, `"other"`) {
			body = strings.Replace(body, `"privileged":true,`, "", 1)
		}
		require.True(t, json.Valid([]byte(body)))
		require.Empty(t, ids(t, ".mcp.json", body), tc.to)
	}
	require.Empty(t, ids(t, ".vscode/mcp.json", hostAccess))
	require.Empty(t, ids(t, "agent.json", hostAccess))
}

func TestAccessDeclarationBudget(t *testing.T) {
	for _, tc := range []struct{ doc, file, id string }{
		{allTools, "agent.json", broadAccessID}, {hostAccess, "mcp.json", broadAccessID},
		{adminRoutes, "agent.json", privilegeID}, {auditAccess, "agent.json", privilegeID},
		{overrides, "manifest.json", privilegeID},
	} {
		data := []byte(strings.Repeat(" ", maxMCPBytes) + tc.doc)
		for _, disabled := range []string{"", broadAccessID, privilegeID} {
			a := New()
			a.SetRuleFilter(func(id string) bool { return disabled == id })
			_, err := a.Analyze(t.Context(), &scanner.Target{RelPath: tc.file, Content: data})
			if disabled == tc.id {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, types.ErrAnalysisBudget)
			}
		}
	}
}
