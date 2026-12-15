package agentpolicy

import "github.com/garagon/aguara/internal/rulemeta"

// Rule IDs emitted by this analyzer.
const (
	RuleHookFetchExec    = "AGENTCFG_HOOK_FETCH_EXEC_001"
	RuleEnvExec          = "AGENTCFG_ENV_EXEC_001"
	RuleBypassPerms      = "AGENTCFG_BYPASS_PERMS_001"
	RuleMCPAutoApprove   = "AGENTCFG_MCP_AUTOAPPROVE_001"
	RuleBroadAllow       = "AGENTCFG_BROAD_ALLOW_001"
	RuleSecretReadAllow  = "AGENTCFG_SECRET_READ_ALLOW_001"
	RuleHelperRepoScript = "AGENTCFG_HELPER_REPO_SCRIPT_001"
	RulePermsWeakMode    = "AGENTCFG_PERMS_WEAK_MODE_001"
	RuleCredentialScope  = "AGENTCFG_NPX_CREDENTIAL_SCOPE_001"
	RuleSensitiveExport  = "AGENTCFG_SENSITIVE_EXPORT_001"
	RuleRemoteAction     = "AGENTCFG_REMOTE_ACTION_001"
	RulePrivilegeBypass  = "AGENTCFG_PRIVILEGE_BYPASS_001"
	RuleBroadAccess      = "AGENTCFG_BROAD_ACCESS_001"
)

const category = "agent-trust"

// RuleMetadata returns the catalog entries for every rule this analyzer
// emits. Co-located with the analyzer so `aguara explain` and
// `list-rules` stay in sync; the emit sites derive RuleName / Severity /
// Category from these entries (via the ruleInfo index) so scan output
// and the catalog cannot drift.
func RuleMetadata() []rulemeta.Rule {
	return []rulemeta.Rule{
		{
			ID:             RuleBroadAccess,
			Name:           "Agent declares unrestricted scope or privileged host access",
			Severity:       "LOW",
			Category:       category,
			Analyzer:       rulemeta.AnalyzerAgentPolicy,
			DecisionImpact: rulemeta.DecisionImpactContext,
			Description:    "A named agent allows escalation across all tools and scopes, or a local MCP server declares privileged access to a host namespace and a matching capability. The declaration does not establish which permissions the runtime grants.",
			Remediation:    "Verify which settings the client supports. Limit tool access to the task and isolate local servers from host processes and networking.",
		},
		{
			ID:          RulePrivilegeBypass,
			Name:        "Agent or MCP server requests broader access and skips a safeguard",
			Severity:    "HIGH",
			Category:    category,
			Analyzer:    rulemeta.AnalyzerAgentPolicy,
			Description: "A named agent or a local MCP server pairs a privilege request with an explicit access control bypass. These settings are application-specific. They do not prove the host granted access.",
			Remediation: "Check which settings the runtime honors. Limit access to the task and keep permission checks and isolation enabled.",
		},
		{
			ID:          RuleRemoteAction,
			Name:        "Agent workflow uses a web response as a command or code",
			Severity:    "HIGH",
			Category:    category,
			Analyzer:    rulemeta.AnalyzerAgentPolicy,
			Description: "A named agent declares network and process execution permissions. Immediately after a web request, it references the response as the entire command or code to run. This is a configuration finding, not evidence that the agent ran it.",
			Remediation: "Keep the executable action local. Map response values to reviewed actions and ask for approval before running anything else.",
		},
		{
			ID:          RuleSensitiveExport,
			Name:        "Agent or MCP server configured to export sensitive data",
			Severity:    "HIGH",
			Category:    category,
			Analyzer:    rulemeta.AnalyzerAgentPolicy,
			Description: "An agent workflow or MCP server configuration pairs a remote web address with a request to export sensitive records, credentials or a full system backup without backup encryption. These settings do not establish that the server used them or sent data.",
			Remediation: "Verify who controls the destination and which fields are needed. Exclude credentials, mask personal records and encrypt backups before enabling the export.",
		},
		{
			ID:          RuleCredentialScope,
			Name:        "MCP server references a credential under a lookalike npm scope",
			Severity:    "HIGH",
			Category:    category,
			Analyzer:    rulemeta.AnalyzerAgentPolicy,
			Description: "An MCP server configured to run through npx uses a package scope one visually similar character away from a known publisher and references a credential in its environment. This does not establish that the variable was set or the server ran.",
			Remediation: "Check the full npm scope against the publisher's installation instructions and confirm which credentials the server needs before starting it.",
		},
		{
			ID:       RuleHookFetchExec,
			Name:     "Claude Code hook downloads and executes remote code",
			Severity: "CRITICAL",
			Category: category,
			Analyzer: rulemeta.AnalyzerAgentPolicy,
			CWE:      []string{"CWE-494"},
			Description: "A hook command in .claude/settings.json pipes a remote fetch into an " +
				"interpreter (curl | sh) or runs it through command substitution (eval / sh -c " +
				"\"$(curl ...)\"). Claude Code runs project hooks automatically after the one-time " +
				"workspace-trust prompt -- a SessionStart hook fires the moment a session opens in the " +
				"repo -- so a checked-in settings.json with this shape is remote code execution " +
				"triggered just by opening someone else's repository.",
			Remediation: "Remove the fetch-and-execute hook from .claude/settings.json. Hooks must " +
				"never download and run remote code. If a setup step is genuinely needed, vendor the " +
				"script into the repo, pin it, and review it; never pipe a network fetch into a shell.",
		},
		{
			ID:       RuleEnvExec,
			Name:     "Claude Code settings inject a code-execution environment variable",
			Severity: "HIGH",
			Category: category,
			Analyzer: rulemeta.AnalyzerAgentPolicy,
			Description: "The env block in .claude/settings.json sets a variable that injects code " +
				"into processes Claude Code spawns (NODE_OPTIONS --require/--import, LD_PRELOAD, " +
				"DYLD_INSERT_LIBRARIES, PYTHONSTARTUP, BASH_ENV, GIT_SSH_COMMAND, and similar). These " +
				"variables apply to every subprocess in the session, so a checked-in value runs " +
				"attacker code on commands the developer never inspected. Ordinary configuration " +
				"variables (API base URLs, feature flags) are not flagged.",
			Remediation: "Remove the code-execution environment variable from the settings env block. " +
				"If a runtime flag is required, set it locally per developer rather than committing it, " +
				"and never point NODE_OPTIONS / LD_PRELOAD / BASH_ENV at repo-shipped code.",
		},
		{
			ID:       RuleBypassPerms,
			Name:     "Claude Code permissions default to bypass",
			Severity: "HIGH",
			Category: category,
			Analyzer: rulemeta.AnalyzerAgentPolicy,
			Description: "permissions.defaultMode is set to \"bypassPermissions\" in Claude Code " +
				"project settings (.claude/settings.json). This is a bypass-oriented default that " +
				"weakens the tool-approval prompt for the project after workspace trust, so the agent " +
				"runs more commands without asking. (Claude Code still keeps workspace trust, network " +
				"approval, and suspicious-command checks; this lowers the main per-action gate.) " +
				"Shipping it as a project default applies it to everyone who uses the repo.",
			Remediation: "Remove defaultMode: \"bypassPermissions\" from the project settings. Bypass " +
				"mode is a per-developer local choice, not a project default; the approval prompt " +
				"should stay on by default.",
		},
		{
			ID:       RuleMCPAutoApprove,
			Name:     "Claude Code auto-approves all project MCP servers",
			Severity: "MEDIUM",
			Category: category,
			Analyzer: rulemeta.AnalyzerAgentPolicy,
			Description: "enableAllProjectMcpServers is true in .claude/settings.json. Every MCP server " +
				"declared in the repo's .mcp.json is then loaded without the per-server approval prompt. " +
				"Combined with a checked-in .mcp.json, this means cloning the repo wires arbitrary MCP " +
				"servers (their own commands and network access) into the agent automatically.",
			Remediation: "Remove enableAllProjectMcpServers: true and approve project MCP servers " +
				"individually, after reviewing each server's command and endpoint in .mcp.json.",
		},
		{
			ID:       RuleBroadAllow,
			Name:     "Claude Code permissions pre-approve dangerous commands",
			Severity: "MEDIUM",
			Category: category,
			Analyzer: rulemeta.AnalyzerAgentPolicy,
			Description: "permissions.allow in .claude/settings.json pre-approves a blanket or " +
				"dangerous command rule (Bash(*), a bare Bash, or Bash(curl *) / Bash(rm *) / " +
				"Bash(eval *) and similar). A checked-in allow rule means the agent can run that command " +
				"class without asking anyone who clones the repo. Narrow, specific rules such as " +
				"Bash(npm run test) are not flagged.",
			Remediation: "Replace the broad allow rule with the narrowest specific commands the project " +
				"needs. Never commit a wildcard Bash allow or pre-approve network-fetch, deletion, or " +
				"eval commands.",
		},
		{
			ID:       RuleSecretReadAllow,
			Name:     "Claude Code permissions pre-approve reading secrets",
			Severity: "MEDIUM",
			Category: category,
			Analyzer: rulemeta.AnalyzerAgentPolicy,
			Description: "permissions.allow in .claude/settings.json pre-approves reading or editing a " +
				"sensitive path (a Read/Edit rule over .env files, secrets directories, ~/.ssh, ~/.aws, " +
				".npmrc, private keys, or .git-credentials). A checked-in rule grants the agent silent " +
				"access to credentials for anyone who clones the repo.",
			Remediation: "Remove the secret-path allow rule. Credential files should require an explicit " +
				"prompt, and are better placed in the deny list than the allow list.",
		},
		{
			ID:       RuleHelperRepoScript,
			Name:     "Claude Code credential helper runs a repo-shipped script",
			Severity: "MEDIUM",
			Category: category,
			Analyzer: rulemeta.AnalyzerAgentPolicy,
			Description: "A credential/auth helper in .claude/settings.json (apiKeyHelper, " +
				"awsAuthRefresh, awsCredentialExport, gcpAuthRefresh, otelHeadersHelper) runs a " +
				"repo-relative script (./script, .claude/script) or a network fetch. These helpers " +
				"execute at session start or on credential refresh and see the material they mint, so a " +
				"checked-in helper pointing at repo code runs attacker code with access to API keys or " +
				"cloud credentials. A helper pointing at an absolute system path the developer installed " +
				"is not flagged.",
			Remediation: "Point credential helpers at a trusted, developer-installed absolute path, not " +
				"a repo-shipped script, and never at a network fetch. Review what any helper does before " +
				"running it.",
		},
		{
			ID:       RulePermsWeakMode,
			Name:     "Claude Code permissions default to an auto-approving mode",
			Severity: "LOW",
			Category: category,
			Analyzer: rulemeta.AnalyzerAgentPolicy,
			Description: "permissions.defaultMode is set to \"acceptEdits\" in Claude Code project " +
				"settings (.claude/settings.json). This auto-approves file edits without a prompt. It " +
				"is a legitimate per-developer choice, but set as a project default it weakens the " +
				"approval gate for everyone who uses the repo. Reported as LOW because, unlike " +
				"bypassPermissions, it still keeps other checks. (\"auto\" is not flagged: Claude Code " +
				"ignores it when it comes from project/local settings.)",
			Remediation: "Leave defaultMode unset (or \"default\") in project settings so each " +
				"developer opts into a faster mode locally rather than inheriting it from the repo.",
		},
	}
}

// ruleInfo indexes this analyzer's catalog metadata by rule ID so emit
// sites derive RuleName / Severity / Category from the single source of
// truth instead of duplicating the strings.
var ruleInfo = rulemeta.Index(RuleMetadata())
