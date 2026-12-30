// Package engine is the single source of truth for the default
// analyzer set. Every entry point that builds a scanner (the CLI's
// scan command and both library constructors in the root package)
// registers the same analyzers in the same pipeline order through
// RegisterDefaults, and the rule catalog (explain / list-rules)
// aggregates every analyzer's metadata through RuleMetadata.
//
// Before this package existed, adding one analyzer meant editing four
// registration sites plus the catalog by hand, and a missed site meant
// the CLI and the library silently disagreed about what a scan runs.
// Now an analyzer is added exactly once, here.
//
// Two analyzers intentionally stay caller-wired and are NOT part of
// RegisterDefaults:
//
//   - the pattern matcher, because it is built from compiled YAML rules
//     (and the library path reuses a pre-compiled matcher, the
//     expensive part: regex + Aho-Corasick automaton);
//   - rug-pull, because it only joins when the caller provides a state
//     store (--monitor on the CLI, WithStateDir in the library).
//
// Their metadata is still aggregated here (rug-pull through
// RuleMetadata; pattern rules come from the YAML catalog, not from an
// analyzer).
package engine

import (
	"github.com/garagon/aguara/internal/engine/agentpolicy"
	"github.com/garagon/aguara/internal/engine/ci"
	"github.com/garagon/aguara/internal/engine/jsrisk"
	"github.com/garagon/aguara/internal/engine/kubepolicy"
	"github.com/garagon/aguara/internal/engine/mcpcapability"
	"github.com/garagon/aguara/internal/engine/nlp"
	"github.com/garagon/aguara/internal/engine/npmpolicy"
	"github.com/garagon/aguara/internal/engine/pkgmeta"
	"github.com/garagon/aguara/internal/engine/pnpmpolicy"
	"github.com/garagon/aguara/internal/engine/pyrisk"
	"github.com/garagon/aguara/internal/engine/rsbuild"
	"github.com/garagon/aguara/internal/engine/rugpull"
	"github.com/garagon/aguara/internal/engine/scriptrisk"
	"github.com/garagon/aguara/internal/engine/skillchain"
	"github.com/garagon/aguara/internal/engine/skillpolicy"
	"github.com/garagon/aguara/internal/engine/toxicflow"
	"github.com/garagon/aguara/internal/rulemeta"
	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

// DefaultAnalyzers returns fresh instances of the stateless analyzers
// every scan runs, in pipeline order. The order is part of the
// contract: ci-trust runs before toxicflow so its chain findings can be
// deduped and correlated alongside leaf signals, and the slice runs
// after the caller-registered pattern matcher and before the optional
// rug-pull analyzer.
func DefaultAnalyzers() []scanner.Analyzer {
	return defaultAnalyzers(toxicflow.New())
}

func defaultAnalyzers(flow *toxicflow.Analyzer) []scanner.Analyzer {
	return []scanner.Analyzer{
		ci.New(),
		mcpcapability.New(),
		kubepolicy.New(),
		pkgmeta.New(),
		jsrisk.New(),
		pyrisk.New(),
		rsbuild.New(),
		npmpolicy.New(),
		pnpmpolicy.New(),
		agentpolicy.New(),
		skillpolicy.New(),
		scriptrisk.New(),
		nlp.NewInjectionAnalyzer(),
		flow,
	}
}

// DefaultOptions configures fresh analyzer instances for a single scan.
type DefaultOptions struct {
	Overrides       map[string]rules.RuleOverride
	SessionEvidence bool
}

// RegisterDefaults registers the default analyzer set plus the
// cross-file correlation accumulator on s. Callers register the pattern
// matcher before this and the optional rug-pull analyzer after it.
func RegisterDefaults(s *scanner.Scanner, options ...DefaultOptions) {
	var opts DefaultOptions
	if len(options) != 0 {
		opts = options[0]
	}
	flows := toxicflow.NewCrossFileAnalyzer()
	for _, a := range defaultAnalyzers(flows.FileAnalyzer()) {
		if analyzer, ok := a.(*nlp.InjectionAnalyzer); ok {
			analyzer.SessionEvidence = opts.SessionEvidence
		}
		if analyzer, ok := a.(interface{ SetRuleFilter(func(string) bool) }); ok {
			analyzer.SetRuleFilter(s.IsRuleDisabled)
		}
		if a.Name() == rulemeta.AnalyzerMCPCapability && s.IsRuleDisabled(mcpcapability.RuleCapabilityEscalation) {
			continue
		}
		// MCP_009 migrated from a pattern rule and applies its override
		// inside the analyzer. Other analyzers' overrides are applied to
		// their findings by the scanner (SetSeverityOverrides and the
		// disabled-rule filter); the result for MCP_009 is the same.
		if a.Name() == rulemeta.AnalyzerMCPCapability && opts.Overrides != nil {
			a = mcpcapability.NewWithOverride(opts.Overrides[mcpcapability.RuleCapabilityEscalation])
		}
		s.RegisterAnalyzer(a)
	}
	s.SetCrossFileAccumulator(crossFileGroup{Analyzer: skillchain.New(), flows: flows})
}

// RuleMetadata returns the catalog entries for every analyzer-emitted
// rule, including rug-pull (whose analyzer is registered conditionally
// at runtime but whose rule is always explainable). Pattern-matcher
// rules are not listed here; they come from the compiled YAML catalog.
func RuleMetadata() []rulemeta.Rule {
	var out []rulemeta.Rule
	out = append(out, ci.RuleMetadata()...)
	out = append(out, mcpcapability.RuleMetadata()...)
	out = append(out, kubepolicy.RuleMetadata()...)
	out = append(out, pkgmeta.RuleMetadata()...)
	out = append(out, jsrisk.RuleMetadata()...)
	out = append(out, pyrisk.RuleMetadata()...)
	out = append(out, rsbuild.RuleMetadata()...)
	out = append(out, npmpolicy.RuleMetadata()...)
	out = append(out, pnpmpolicy.RuleMetadata()...)
	out = append(out, agentpolicy.RuleMetadata()...)
	out = append(out, skillpolicy.RuleMetadata()...)
	out = append(out, scriptrisk.RuleMetadata()...)
	out = append(out, skillchain.RuleMetadata()...)
	out = append(out, nlp.RuleMetadata()...)
	out = append(out, toxicflow.RuleMetadata()...)
	out = append(out, rugpull.RuleMetadata()...)
	return out
}

// Only skill-chain needs the scanner's content and finding callbacks.
// Toxic flow has already collected each file's capabilities in Analyze.
type crossFileGroup struct {
	*skillchain.Analyzer
	flows *toxicflow.CrossFileAnalyzer
}

var (
	_ scanner.CrossFileSourceAccumulator = crossFileGroup{}
	_ scanner.CrossFileFindingObserver   = crossFileGroup{}
	_ scanner.CrossFileReporter          = crossFileGroup{}
)

func (g crossFileGroup) Reset() {
	g.flows.Reset()
	g.Analyzer.Reset()
}

func (g crossFileGroup) Finalize() []types.Finding {
	return append(g.flows.Finalize(), g.Analyzer.Finalize()...)
}

// FinalizeWithCoverage reports input scopes before finding suppression.
// A disabled rule still follows the usual post-processing path.
func (g crossFileGroup) FinalizeWithCoverage(disabled, present func(string) bool, locateHelpers bool, observe types.SkillTargetObserver) ([]types.Finding, types.CrossFileCoverage) {
	flows := g.flows.Finalize()
	helpers, coverage := g.Analyzer.FinalizeWithCoverage(disabled, present, locateHelpers, observe)
	if g.flows.Enabled(disabled) {
		coverage.FlowDirectories, coverage.SkippedFlowDirectories = g.flows.DirectoryCounts()
		if coverage.Status == "disabled" {
			coverage.Status = "no_scope"
		}
	}
	if coverage.FlowDirectories > 0 || coverage.SkillHelpers > 0 {
		coverage.Status = "evaluated"
	}
	return append(flows, helpers...), coverage
}
