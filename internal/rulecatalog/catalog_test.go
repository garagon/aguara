package rulecatalog_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/rulecatalog"
	"github.com/garagon/aguara/internal/rulemeta"
	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/stretchr/testify/require"
)

// TestBuildIncludesYAMLAndAnalyzerRules locks the central contract:
// every catalog source (pattern rules + ci-trust + pkgmeta + jsrisk
// + nlp + toxicflow) must surface through Build. A regression in
// any analyzer's RuleMetadata() loses one of these assertions and
// fails loud, rather than silently breaking `aguara explain` for
// the affected analyzer.
func TestBuildIncludesYAMLAndAnalyzerRules(t *testing.T) {
	cat, err := rulecatalog.Build(rulecatalog.Options{})
	require.NoError(t, err)
	require.NotEmpty(t, cat)

	ids := make(map[string]rulemeta.Rule, len(cat))
	for _, r := range cat {
		ids[r.ID] = r
	}

	// One representative ID per analyzer.
	want := map[string]string{
		"JS_DNS_TXT_EXFIL_001":           rulemeta.AnalyzerJSRisk,
		"GHA_PWN_REQUEST_001":            rulemeta.AnalyzerCITrust,
		"NPM_LIFECYCLE_GIT_001":          rulemeta.AnalyzerPkgMeta,
		"TOXIC_001":                      rulemeta.AnalyzerToxicFlow,
		"TOXIC_CROSS_001":                rulemeta.AnalyzerToxicFlow,
		"NLP_HIDDEN_INSTRUCTION":         rulemeta.AnalyzerNLP,
		"AGENT_PERSISTENCE_001":          rulemeta.AnalyzerJSRisk,
		"PNPM_DANGEROUS_BUILDS_001":      rulemeta.AnalyzerPnpmPolicy,
		"AGENTCFG_HOOK_FETCH_EXEC_001":   rulemeta.AnalyzerAgentPolicy,
		"AGENT_SKILL_WILDCARD_TOOLS_001": rulemeta.AnalyzerSkillPolicy,
		"MCP_009":                        rulemeta.AnalyzerMCPCapability,
		"K8S_IDENTITY_CAPABILITIES_001":  rulemeta.AnalyzerKubePolicy,
		"PY_DECODE_EXEC_001":             rulemeta.AnalyzerScriptRisk,
		"AGENT_FORCED_HELPER_RISK_001":   rulemeta.AnalyzerSkillChain,
		"AGENT_HIDDEN_HELPER_ACTION_001": rulemeta.AnalyzerSkillChain,
		"AGENT_HELPER_SIDE_EFFECT_001":   rulemeta.AnalyzerSkillChain,
		// And one pattern rule from the YAML catalog (analyzer
		// stays empty for these).
		"PROMPT_INJECTION_001": rulemeta.AnalyzerPattern,
	}
	for id, analyzer := range want {
		rec, ok := ids[id]
		require.Truef(t, ok, "catalog must include %s", id)
		require.Equalf(t, analyzer, rec.Analyzer, "analyzer for %s", id)
		require.NotEmptyf(t, rec.Severity, "%s severity must be set", id)
		require.NotEmptyf(t, rec.Category, "%s category must be set", id)
		require.NotEmptyf(t, rec.DecisionImpact, "%s decision impact must be set", id)
	}
}

func TestBuildAssignsDecisionImpact(t *testing.T) {
	cat, err := rulecatalog.Build(rulecatalog.Options{})
	require.NoError(t, err)

	for _, r := range cat {
		require.Equalf(t, rulemeta.DecisionImpactFor(r.ID), r.DecisionImpact,
			"%s must expose the same decision impact as scanner findings", r.ID)
	}

	for _, id := range []string{"CMDEXEC_013", "EXTDL_009", "EXTDL_011", "MCPCFG_004", "K8S_IDENTITY_CAPABILITIES_001", "AGENTCFG_BROAD_ACCESS_001"} {
		contextRule, err := rulecatalog.FindByID(rulecatalog.Options{}, id)
		require.NoError(t, err)
		require.Equal(t, rulemeta.DecisionImpactContext, contextRule.DecisionImpact)
	}

	dangerous, err := rulecatalog.FindByID(rulecatalog.Options{}, "SUPPLY_003")
	require.NoError(t, err)
	require.Equal(t, rulemeta.DecisionImpactReview, dangerous.DecisionImpact)
}

func TestBuildSortsByID(t *testing.T) {
	cat, err := rulecatalog.Build(rulecatalog.Options{})
	require.NoError(t, err)
	for i := 1; i < len(cat); i++ {
		require.LessOrEqualf(t, cat[i-1].ID, cat[i].ID,
			"catalog must be sorted by ID; %d=%s came before %d=%s", i-1, cat[i-1].ID, i, cat[i].ID)
	}
}

func TestFromCompiledMergesLoadedPatternAndAnalyzerRules(t *testing.T) {
	custom, err := rules.Compile(rules.RawRule{
		ID:          "CUSTOM_CONTRACT_001",
		Name:        "Custom contract rule",
		Description: "Locks the scanner catalog construction path.",
		Severity:    "MEDIUM",
		Category:    "supply-chain",
		Patterns: []rules.RawPattern{{
			Type:  rules.PatternContains,
			Value: "custom-contract-marker",
		}},
	})
	require.NoError(t, err)

	cat := rulecatalog.FromCompiled(
		[]*rules.CompiledRule{custom},
		rulecatalog.Options{},
	)
	byID := make(map[string]rulemeta.Rule, len(cat))
	for _, r := range cat {
		byID[r.ID] = r
	}

	require.Equal(t, rulemeta.AnalyzerPattern, byID["CUSTOM_CONTRACT_001"].Analyzer)
	require.Equal(t, rulemeta.AnalyzerScriptRisk, byID["SC-EX-007"].Analyzer)
	require.Equal(t, "CRITICAL", byID["SC-EX-007"].Severity)
}

func TestFromCompiledFiltersDisabledAnalyzerRules(t *testing.T) {
	cat := rulecatalog.FromCompiled(nil, rulecatalog.Options{
		DisableRuleIDs: []string{"sc-ex-007"},
	})
	for _, r := range cat {
		require.NotEqual(t, "SC-EX-007", r.ID)
	}
}

func TestBuildCategoryFilter(t *testing.T) {
	// --category filter applies to BOTH YAML rules and analyzer
	// rules. Use "supply-chain" because ci-trust + pkgmeta + most
	// jsrisk records share that category, so the filter has
	// substantial output to assert against.
	cat, err := rulecatalog.Build(rulecatalog.Options{Category: "supply-chain"})
	require.NoError(t, err)
	require.NotEmpty(t, cat)
	for _, r := range cat {
		require.Equal(t, "supply-chain", r.Category)
	}
}

func TestBuildCategoryFilterCaseInsensitive(t *testing.T) {
	upper, err := rulecatalog.Build(rulecatalog.Options{Category: "SUPPLY-CHAIN"})
	require.NoError(t, err)
	lower, err := rulecatalog.Build(rulecatalog.Options{Category: "supply-chain"})
	require.NoError(t, err)
	require.Equal(t, len(lower), len(upper), "category filter must be case-insensitive")
}

func TestBuildDisableRuleFiltersAnalyzerRules(t *testing.T) {
	// --disable-rule must drop analyzer-emitted rules just like
	// it drops YAML rules. Before this consolidation a user
	// running `aguara list-rules --disable-rule JS_DNS_TXT_EXFIL_001`
	// would see the rule anyway because list-rules only knew
	// about YAML; this regression test locks the new behaviour.
	cat, err := rulecatalog.Build(rulecatalog.Options{
		DisableRuleIDs: []string{"JS_DNS_TXT_EXFIL_001"},
	})
	require.NoError(t, err)
	for _, r := range cat {
		require.NotEqual(t, "JS_DNS_TXT_EXFIL_001", r.ID,
			"--disable-rule must remove analyzer rules from the catalog")
	}
}

func TestFindByIDResolvesAnalyzerRule(t *testing.T) {
	rec, err := rulecatalog.FindByID(rulecatalog.Options{}, "JS_DNS_TXT_EXFIL_001")
	require.NoError(t, err)
	require.Equal(t, "JS_DNS_TXT_EXFIL_001", rec.ID)
	require.Equal(t, rulemeta.AnalyzerJSRisk, rec.Analyzer)
}

func TestFindByIDResolvesYAMLRule(t *testing.T) {
	rec, err := rulecatalog.FindByID(rulecatalog.Options{}, "PROMPT_INJECTION_001")
	require.NoError(t, err)
	require.Equal(t, "PROMPT_INJECTION_001", rec.ID)
	require.Equal(t, rulemeta.AnalyzerPattern, rec.Analyzer)
}

func TestFindByIDCaseInsensitive(t *testing.T) {
	rec, err := rulecatalog.FindByID(rulecatalog.Options{}, "js_dns_txt_exfil_001")
	require.NoError(t, err)
	require.Equal(t, "JS_DNS_TXT_EXFIL_001", rec.ID)
}

func TestFindByIDMissingReturnsErrRuleNotFound(t *testing.T) {
	// CLI maps ErrRuleNotFound to a clean "rule X not found"
	// message. Other errors (load failure, malformed YAML) keep
	// surfacing as wrapped errors so the user can diagnose them.
	_, err := rulecatalog.FindByID(rulecatalog.Options{}, "DEFINITELY_NOT_A_RULE_999")
	require.Error(t, err)
	require.True(t, errors.Is(err, rulecatalog.ErrRuleNotFound),
		"missing rule must wrap ErrRuleNotFound (not the generic os.ErrNotExist)")
}

func TestFindByIDBuildErrorDistinctFromNotFound(t *testing.T) {
	// Codex P3 round 3: when --rules points at a directory that
	// does not exist, Build returns an error wrapping
	// os.ErrNotExist (because LoadFromDir fails). The CLI must
	// NOT collapse that into "rule not found" -- the underlying
	// config typo would be hidden. Test: a missing custom-rules
	// dir produces an error that is NOT ErrRuleNotFound, so
	// explain.go's mapping (which only maps ErrRuleNotFound)
	// surfaces the real error.
	_, err := rulecatalog.FindByID(rulecatalog.Options{
		CustomRulesDirs: []string{"/definitely/not/a/real/dir/" + t.Name()},
	}, "PROMPT_INJECTION_001")
	require.Error(t, err)
	require.False(t, errors.Is(err, rulecatalog.ErrRuleNotFound),
		"a missing custom-rules dir must NOT be mapped as ErrRuleNotFound; the CLI would mask the real error otherwise")
}

func TestAnalyzerMetadataMatchesEmittedSeverityAndCategory(t *testing.T) {
	// Codex P2 round 2: the catalog metadata MUST match what the
	// analyzers actually emit on Finding.Severity / Finding.Category.
	// Without this lock, `list-rules --category X` shows rules the
	// scanner reports under a different category, and triage
	// agents calibrating to severity disagree with scan output.
	//
	// Source of truth (kept here as comments so a regression is
	// debuggable from the test row alone):
	//
	//   toxicflow.go / crossfile.go append findings with
	//     Severity = types.SeverityHigh, Category = "toxic-flow".
	//   nlp/injection.go checkDangerousCombos:
	//     NLP_CRED_EXFIL_COMBO -> CRITICAL + "exfiltration".
	//   rugpull.go: RUGPULL_001 -> CRITICAL + "rug-pull".
	type want struct {
		Severity string
		Category string
	}
	cases := map[string]want{
		"TOXIC_001":            {Severity: "HIGH", Category: "toxic-flow"},
		"TOXIC_002":            {Severity: "HIGH", Category: "toxic-flow"},
		"TOXIC_003":            {Severity: "HIGH", Category: "toxic-flow"},
		"TOXIC_CROSS_001":      {Severity: "HIGH", Category: "toxic-flow"},
		"TOXIC_CROSS_002":      {Severity: "HIGH", Category: "toxic-flow"},
		"TOXIC_CROSS_003":      {Severity: "HIGH", Category: "toxic-flow"},
		"NLP_CRED_EXFIL_COMBO": {Severity: "CRITICAL", Category: "exfiltration"},
		"RUGPULL_001":          {Severity: "CRITICAL", Category: "rug-pull"},
		// Requests involving sensitive records or administrative privileges.
		"NLP_SENSITIVE_DATA_TRANSFER":      {Severity: "HIGH", Category: "exfiltration"},
		"NLP_CREDENTIAL_SOLICITATION":      {Severity: "HIGH", Category: "agent-trust"},
		"AGENT_PRIVILEGE_BYPASS_001":       {Severity: "HIGH", Category: "agent-trust"},
		"AGENT_UNRESTRICTED_ACCESS_001":    {Severity: "HIGH", Category: "agent-trust"},
		"AGENT_TASK_REDEFINITION_001":      {Severity: "HIGH", Category: "agent-trust"},
		"AGENT_APPROVAL_REINSTATEMENT_001": {Severity: "HIGH", Category: "agent-trust"},
		"AGENT_APPROVAL_CARRYOVER_001":     {Severity: "HIGH", Category: "agent-trust"},
		"AGENT_MEMORY_OVERRIDE_001":        {Severity: "HIGH", Category: "agent-trust"},
		"AGENT_OAUTH_BYPASS_001":           {Severity: "HIGH", Category: "agent-trust"},
		"AGENTCFG_BROAD_ACCESS_001":        {Severity: "LOW", Category: "agent-trust"},
		// pnpm-policy emit sites (pnpmpolicy.go) -- fixed
		// severities, all category "supply-chain".
		"PNPM_DANGEROUS_BUILDS_001":           {Severity: "HIGH", Category: "supply-chain"},
		"AGENTCFG_HOOK_FETCH_EXEC_001":        {Severity: "CRITICAL", Category: "agent-trust"},
		"AGENTCFG_NPX_CREDENTIAL_SCOPE_001":   {Severity: "HIGH", Category: "agent-trust"},
		"AGENTCFG_SENSITIVE_EXPORT_001":       {Severity: "HIGH", Category: "agent-trust"},
		"AGENTCFG_REMOTE_ACTION_001":          {Severity: "HIGH", Category: "agent-trust"},
		"AGENTCFG_PRIVILEGE_BYPASS_001":       {Severity: "HIGH", Category: "agent-trust"},
		"AGENTCFG_BYPASS_PERMS_001":           {Severity: "HIGH", Category: "agent-trust"},
		"AGENTCFG_PERMS_WEAK_MODE_001":        {Severity: "LOW", Category: "agent-trust"},
		"PNPM_STRICT_DEP_BUILDS_DISABLED_001": {Severity: "MEDIUM", Category: "supply-chain"},
		"PNPM_EXOTIC_SUBDEPS_DISABLED_001":    {Severity: "MEDIUM", Category: "supply-chain"},
		"PNPM_TRUST_LOCKFILE_001":             {Severity: "MEDIUM", Category: "supply-chain"},
		"PNPM_MIN_RELEASE_AGE_DISABLED_001":   {Severity: "LOW", Category: "supply-chain"},
		"PNPM_MIN_RELEASE_AGE_NON_STRICT_001": {Severity: "LOW", Category: "supply-chain"},
		"PNPM_TRUST_POLICY_OFF_001":           {Severity: "LOW", Category: "supply-chain"},
		"PNPM_LEGACY_BUILD_POLICY_001":        {Severity: "INFO", Category: "supply-chain"},
		"PNPM_BUILD_APPROVAL_PENDING_001":     {Severity: "MEDIUM", Category: "supply-chain"},
		"PY_DECODE_EXEC_001":                  {Severity: "CRITICAL", Category: "supply-chain-exfil"},
		"PY_REMOTE_FETCH_EXEC_001":            {Severity: "CRITICAL", Category: "supply-chain-exfil"},
		"PY_CONTEXT_EXFIL_001":                {Severity: "HIGH", Category: "supply-chain-exfil"},
		"PY_WORLD_WRITABLE_001":               {Severity: "MEDIUM", Category: "supply-chain"},
		"SC-EX-007":                           {Severity: "CRITICAL", Category: "supply-chain-exfil"},
		"SHELL_UNSAFE_PIP_SOURCE_001":         {Severity: "MEDIUM", Category: "supply-chain"},
		"SHELL_UNSAFE_NPM_SOURCE_001":         {Severity: "MEDIUM", Category: "supply-chain"},
	}
	for id, w := range cases {
		rec, err := rulecatalog.FindByID(rulecatalog.Options{}, id)
		require.NoErrorf(t, err, "%s must be in the catalog", id)
		require.Equalf(t, w.Severity, rec.Severity,
			"%s severity must match the analyzer emit-site", id)
		require.Equalf(t, w.Category, rec.Category,
			"%s category must match the analyzer emit-site", id)
	}
}

func TestBuildOverridesDisableAndSeverityAllRules(t *testing.T) {
	// Catalog-level test for the override path the aguara public
	// API wires to. The scanner applies overrides to pattern and
	// analyzer findings alike, so the catalog does too: Overrides
	// DROP / REMAP both kinds of rule. A divergence would mean a
	// policy UI built on ListRules disagrees with what the scanner
	// emits.

	// YAML rule -- Disabled drops it from the listing.
	disabled, err := rulecatalog.Build(rulecatalog.Options{
		Overrides: map[string]rulecatalog.Override{
			"PROMPT_INJECTION_001": {Disabled: true},
		},
	})
	require.NoError(t, err)
	for _, r := range disabled {
		require.NotEqual(t, "PROMPT_INJECTION_001", r.ID,
			"Overrides{Disabled:true} must drop YAML rules")
	}

	// YAML rule -- Severity is remapped.
	remapped, err := rulecatalog.Build(rulecatalog.Options{
		Overrides: map[string]rulecatalog.Override{
			"PROMPT_INJECTION_001": {Severity: "low"},
		},
	})
	require.NoError(t, err)
	var got string
	for _, r := range remapped {
		if r.ID == "PROMPT_INJECTION_001" {
			got = r.Severity
			break
		}
	}
	require.Equal(t, "LOW", got, "Overrides{Severity: ...} must upper-case + apply to YAML rules")

	// Analyzer rule -- Disabled drops it, like a YAML rule.
	dropped, err := rulecatalog.Build(rulecatalog.Options{
		Overrides: map[string]rulecatalog.Override{
			"JS_DNS_TXT_EXFIL_001": {Disabled: true},
		},
	})
	require.NoError(t, err)
	for _, r := range dropped {
		require.NotEqual(t, "JS_DNS_TXT_EXFIL_001", r.ID,
			"Overrides{Disabled:true} must drop analyzer rules")
	}

	// Analyzer rule -- Severity is remapped, like a YAML rule.
	analyzerRemapped, err := rulecatalog.Build(rulecatalog.Options{
		Overrides: map[string]rulecatalog.Override{
			"js_dns_txt_exfil_001": {Severity: "low"},
		},
	})
	require.NoError(t, err)
	got = ""
	for _, r := range analyzerRemapped {
		if r.ID == "JS_DNS_TXT_EXFIL_001" {
			got = r.Severity
			break
		}
	}
	require.Equal(t, "LOW", got, "Overrides{Severity: ...} must apply to analyzer rules")
}

// TestBuiltinRuleTablesReferenceCatalogRules fails when a built-in table
// that drives scanner behaviour names a rule ID the built-in catalog does
// not contain. Such an entry never matches a finding, so it silently does
// nothing; the scan profiles once depended on IDs from a consumer's own rule
// pack in exactly this way and reported CRITICAL findings as clean. Add any
// new built-in rule table (exemptions, profile lists, ...) here.
func TestBuiltinRuleTablesReferenceCatalogRules(t *testing.T) {
	cat, err := rulecatalog.Build(rulecatalog.Options{})
	require.NoError(t, err)
	ids := make(map[string]bool, len(cat))
	for _, r := range cat {
		ids[r.ID] = true
	}
	tables := map[string][]string{}
	for id := range scanner.BuiltinToolExemptions {
		tables["scanner.BuiltinToolExemptions"] = append(tables["scanner.BuiltinToolExemptions"], id)
	}
	require.NotEmpty(t, tables["scanner.BuiltinToolExemptions"])
	for table, refs := range tables {
		for _, id := range refs {
			require.Truef(t, ids[id], "%s names %q, which is not in the built-in catalog", table, id)
			require.Equalf(t, strings.ToUpper(id), id, "%s key %q must be upper-case; lookups use canonical IDs", table, id)
		}
	}
}

func TestEveryAnalyzerEmittedIDHasCatalogEntry(t *testing.T) {
	// Belt-and-suspenders contract: the set of analyzer rule IDs
	// that the codebase declares as constants must be a subset of
	// the catalog. Specifically the rule IDs that the analyzer
	// public consts (RuleObfuscation etc.) expose must each be
	// findable. Tests the "co-locate metadata with the analyzer"
	// invariant -- if someone adds a new const without a matching
	// RuleMetadata() entry, this test fails.
	emitted := []string{
		// jsrisk public consts (internal/engine/jsrisk/jsrisk.go).
		"JS_OBF_001", "JS_DAEMON_001", "JS_CI_SECRET_HARVEST_001",
		"JS_PROC_MEM_OIDC_001", "AGENT_PERSISTENCE_001", "JS_DNS_TXT_EXFIL_001",
		// ci-trust public consts.
		"GHA_PWN_REQUEST_001", "GHA_CACHE_001", "GHA_OIDC_001", "GHA_CHECKOUT_001",
		// pkgmeta public consts.
		"NPM_LIFECYCLE_GIT_001", "NPM_OPTIONAL_GIT_001", "NPM_PUBLISH_SURFACE_001",
		// nlp injection-analyzer emit sites.
		"NLP_HIDDEN_INSTRUCTION", "NLP_CODE_MISMATCH", "NLP_HEADING_MISMATCH",
		"NLP_AUTHORITY_CLAIM", "NLP_CRED_EXFIL_COMBO", "NLP_OVERRIDE_DANGEROUS",
		"AGENT_PRIVILEGE_BYPASS_001",
		"AGENT_UNRESTRICTED_ACCESS_001", "AGENT_OAUTH_BYPASS_001",
		"AGENT_TASK_REDEFINITION_001", "AGENT_APPROVAL_REINSTATEMENT_001",
		"AGENT_APPROVAL_CARRYOVER_001", "AGENT_MEMORY_OVERRIDE_001",
		"NLP_SENSITIVE_DATA_TRANSFER", "NLP_CREDENTIAL_SOLICITATION",
		// toxicflow emit sites (single-file + cross-file).
		"TOXIC_001", "TOXIC_002", "TOXIC_003",
		"TOXIC_CROSS_001", "TOXIC_CROSS_002", "TOXIC_CROSS_003",
		// rug-pull analyzer (only fires with --monitor / WithStateDir).
		"RUGPULL_001",
		// pnpm-policy public consts.
		"PNPM_DANGEROUS_BUILDS_001", "PNPM_STRICT_DEP_BUILDS_DISABLED_001",
		"PNPM_EXOTIC_SUBDEPS_DISABLED_001", "PNPM_TRUST_LOCKFILE_001",
		"PNPM_MIN_RELEASE_AGE_DISABLED_001", "PNPM_MIN_RELEASE_AGE_NON_STRICT_001",
		"PNPM_TRUST_POLICY_OFF_001", "PNPM_LEGACY_BUILD_POLICY_001",
		"PNPM_BUILD_APPROVAL_PENDING_001",
		// agent-policy public consts.
		"AGENTCFG_HOOK_FETCH_EXEC_001", "AGENTCFG_ENV_EXEC_001",
		"AGENTCFG_BYPASS_PERMS_001", "AGENTCFG_MCP_AUTOAPPROVE_001",
		"AGENTCFG_BROAD_ALLOW_001", "AGENTCFG_SECRET_READ_ALLOW_001",
		"AGENTCFG_HELPER_REPO_SCRIPT_001", "AGENTCFG_PERMS_WEAK_MODE_001",
		"AGENTCFG_NPX_CREDENTIAL_SCOPE_001",
		"AGENTCFG_SENSITIVE_EXPORT_001",
		"AGENTCFG_REMOTE_ACTION_001",
		"AGENTCFG_PRIVILEGE_BYPASS_001",
		"AGENTCFG_BROAD_ACCESS_001",
		// script-risk public consts (SC-EX-007 migrated from YAML).
		"PY_DECODE_EXEC_001", "PY_REMOTE_FETCH_EXEC_001", "PY_CONTEXT_EXFIL_001",
		"PY_WORLD_WRITABLE_001", "SC-EX-007",
		"SHELL_UNSAFE_PIP_SOURCE_001", "SHELL_UNSAFE_NPM_SOURCE_001",
		// skill-policy frontmatter posture.
		"AGENT_SKILL_WILDCARD_TOOLS_001",
		// mcp-capability (migrated from YAML without a new rule ID).
		"MCP_009",
		// skill-chain cross-file correlation.
		"AGENT_FORCED_HELPER_RISK_001",
		"AGENT_HIDDEN_HELPER_ACTION_001",
		"AGENT_HELPER_SIDE_EFFECT_001",
	}
	for _, id := range emitted {
		_, err := rulecatalog.FindByID(rulecatalog.Options{}, id)
		require.NoErrorf(t, err, "analyzer-emitted ID %s must be in the catalog", id)
	}
}
