package rugpull

import "github.com/garagon/aguara/internal/rulemeta"

// RuleMetadata returns the catalog entries the rug-pull analyzer
// can emit. The analyzer only runs when --monitor is set (CLI) or
// WithStateDir is configured (library); the rule is in the catalog
// unconditionally so `aguara explain RUGPULL_001` works without
// needing to enable the detector first.
//
// Severity + Category MUST match what rugpull.go sets on the
// emitted Finding (currently CRITICAL + category rug-pull).
// A future change to the emit site must update this metadata in
// the same commit so list-rules / explain output stays consistent
// with scan output.
func RuleMetadata() []rulemeta.Rule {
	return []rulemeta.Rule{
		{
			ID:       "RUGPULL_001",
			Name:     "Tool description changed with dangerous content",
			Severity: "CRITICAL",
			Category: "rug-pull",
			Analyzer: rulemeta.AnalyzerRugPull,
			Description: "The content changed since the last recorded scan of this target. " +
				"The current version contains a suspicious pattern. The hash comparison " +
				"cannot tell whether that pattern is new.",
			Remediation: "Compare the file with a trusted revision before using it. " +
				"The monitor stores a hash, not the previous content. A completed scan " +
				"updates the observation; it does not record approval.",
			RequiresPreviousScan: true,
		},
	}
}

// ruleInfo indexes this analyzer's catalog metadata by rule ID so emit
// sites derive RuleName / Severity / Category from the single source of
// truth instead of duplicating the strings.
var ruleInfo = rulemeta.Index(RuleMetadata())
