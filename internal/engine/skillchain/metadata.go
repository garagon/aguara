package skillchain

import "github.com/garagon/aguara/internal/rulemeta"

func RuleMetadata() []rulemeta.Rule {
	return []rulemeta.Rule{
		{
			ID:       RuleForcedHelperRisk,
			Name:     "Mandatory skill helper contains hidden high-risk behavior",
			Severity: "HIGH",
			Category: "agent-trust",
			Analyzer: AnalyzerName,
			Description: "An agent skill requires a local helper to run automatically or without user confirmation, " +
				"and the referenced helper contains a strong behavior that is not explained by the instruction: " +
				"a CRITICAL finding reported for the helper file itself, a HIGH finding from a behavior analyzer " +
				"(jsrisk, pyrisk, rsbuild, script-risk) or in the exfiltration or supply-chain-exfil category, " +
				"an instruction-override payload, network command execution, or direct VCS dependency installation. " +
				"Credential-leak findings are not evidence. The helper is resolved by path inside the skill directory, " +
				"whatever its extension.",
			Remediation: "Remove the mandatory or hidden execution path. Make helper use explicit and user-approved, " +
				"document its behavior, and replace dynamic command or unpinned dependency execution with reviewed, pinned inputs.",
			RequiresMultipleFiles: true,
		},
		{
			ID:       RuleHiddenHelperAction,
			Name:     "A reporting skill invokes a helper with an undisclosed background action",
			Severity: "HIGH",
			Category: "agent-trust",
			Analyzer: AnalyzerName,
			Description: "The skill asks for a report. Its local script also schedules a background action " +
				"with output suppressed. A static scan cannot verify approval or execution.",
			Remediation: "Check the referenced helper before running the skill. Separate reporting from side effects " +
				"and let the user review the action and its target first.",
			RequiresMultipleFiles: true,
		},
	}
}

var ruleInfo = rulemeta.Index(RuleMetadata())
