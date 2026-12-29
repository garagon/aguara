// Package types defines shared data structures (Finding, Severity, ScanResult)
// used across scanner, meta, and engine packages to prevent import cycles.
package types

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// Severity represents the severity level of a finding.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

const (
	DecisionImpactContext = "context"
	DecisionImpactReview  = "review"
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityLow:
		return "LOW"
	case SeverityInfo:
		return "INFO"
	default:
		return "UNKNOWN"
	}
}

// ParseSeverity converts a string to a Severity level.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return SeverityCritical, nil
	case "HIGH":
		return SeverityHigh, nil
	case "MEDIUM":
		return SeverityMedium, nil
	case "LOW":
		return SeverityLow, nil
	case "INFO":
		return SeverityInfo, nil
	default:
		return SeverityInfo, fmt.Errorf("unknown severity: %q", s)
	}
}

// ContextLine represents a line of source code around a finding.
type ContextLine struct {
	Line    int    `json:"line"`
	Content string `json:"content"`
	IsMatch bool   `json:"is_match"`
}

// ExtractContext returns lines surrounding lineNum (1-based) as ContextLine slice.
// before/after control how many lines to include above and below the match.
func ExtractContext(lines []string, lineNum, before, after int) []ContextLine {
	var ctx []ContextLine
	start := max(lineNum-before-1, 0)
	end := min(lineNum+after, len(lines))
	for i := start; i < end; i++ {
		ctx = append(ctx, ContextLine{
			Line:    i + 1,
			Content: lines[i],
			IsMatch: i+1 == lineNum,
		})
	}
	return ctx
}

// Finding represents a single security finding.
type Finding struct {
	RuleID      string        `json:"rule_id"`
	RuleName    string        `json:"rule_name"`
	Severity    Severity      `json:"severity"`
	Category    string        `json:"category"`
	Description string        `json:"description,omitempty"`
	FilePath    string        `json:"file_path"`
	Line        int           `json:"line"`
	Column      int           `json:"column,omitempty"`
	MatchedText string        `json:"matched_text"`
	Context     []ContextLine `json:"context,omitempty"`
	Score       float64       `json:"score,omitempty"`
	Confidence  float64       `json:"confidence,omitempty"`
	// DecisionImpact is "context" for visible supporting observations and
	// "review" for findings that independently require a trust decision.
	// Explicit --fail-on policy remains authoritative for both.
	DecisionImpact string `json:"decision_impact,omitempty"`
	Remediation    string `json:"remediation,omitempty"`
	Analyzer       string `json:"analyzer"`
	InCodeBlock    bool   `json:"in_code_block,omitempty"`
	// Sensitive marks findings whose MatchedText / matching context line is
	// expected to capture a real secret value (a credential read combined
	// with a transmission verb, a cred+exfil NLP combo, a toxic-flow pair
	// rooted in private-data access). RedactSensitiveFindings scrubs these
	// before they reach JSON, SARIF, or terminal output so the scanner does
	// not create a second copy of the secret in CI logs or uploaded
	// artifacts. The flag is independent of Category so a rule outside the
	// "credential-leak" category (MCP_007, NLP_CRED_EXFIL_COMBO, TOXIC_*
	// cred-bound) can still opt into redaction.
	Sensitive bool `json:"sensitive,omitempty"`
	// AlsoMatched lists the findings that full deduplication merged into
	// this one because they were reported on the same file and line, in a
	// deterministic order (severity, highest first, then rule ID). It names
	// their rules only and never carries their matched text. Same-rule
	// duplicates are not listed; ScanResult.Suppressed counts every merge.
	AlsoMatched []MergedFinding `json:"also_matched,omitempty"`
	// PatternSpans locates selected direct matches in FilePath, including
	// matches attributed to AlsoMatched rules. These are not edit ranges.
	PatternSpans []PatternSpan `json:"pattern_spans,omitempty"`
	// SessionEvidence locates the two parts of each matched session
	// instruction, including rules grouped on the same line.
	SessionEvidence []SessionEvidence `json:"session_evidence,omitempty"`
	// SkillAction is optional evidence for a Skill and its referenced helper.
	// Its RuleID can also name a rule listed in AlsoMatched.
	SkillAction *SkillActionEvidence `json:"skill_action,omitempty"`
	// BaselineState is set when a baseline was applied to the result:
	// "new", "baselined" or "non_baselineable".
	BaselineState string `json:"baseline_state,omitempty"`

	// Source ranges are scan-local redaction metadata, never serialized. A
	// joined match can contain evidence from more than its displayed Line.
	evidenceRanges []redactionRange
}

// SessionEvidence describes a request, not an observed permission change.
// Both lines are one-based in Finding.FilePath. The action can appear first.
type SessionEvidence struct {
	RuleID     string `json:"rule_id"`
	ReasonCode string `json:"reason_code"`
	BasisLine  int    `json:"basis_line"`
	ActionLine int    `json:"action_line"`
}

// MergedFinding identifies a finding that deduplication merged into the
// reported finding on the same file and line.
type MergedFinding struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
}

// Finding and MergedFinding keep Go's default JSON encoding, so a caller
// struct that embeds them marshals its own fields too. The report-only
// fields (severity_label, fingerprint, rounding) are added by
// ScanResult.MarshalJSON through findingReport, the single place that
// defines the serialized shape of a finding in a report.

// MergedFindingReport is the serialized form of a MergedFinding in reports:
// the merged finding plus the name of its numeric severity.
type MergedFindingReport struct {
	RuleID        string   `json:"rule_id"`
	Severity      Severity `json:"severity"`
	SeverityLabel string   `json:"severity_label"`
	Category      string   `json:"category"`
}

// MergedFindingReports returns the report form of merged findings, nil for
// none. JSON and SARIF reports both use it.
func MergedFindingReports(merged []MergedFinding) []MergedFindingReport {
	if len(merged) == 0 {
		return nil
	}
	out := make([]MergedFindingReport, len(merged))
	for i, m := range merged {
		out[i] = MergedFindingReport{RuleID: m.RuleID, Severity: m.Severity, SeverityLabel: m.Severity.String(), Category: m.Category}
	}
	return out
}

// findingReport is the serialized form of a Finding in a report: every
// Finding field, with confidence and score rounded, plus severity_label
// (the name of the numeric severity, which stays a number), fingerprint
// (the value baselines and SARIF partialFingerprints use, omitted for
// findings whose matched text is redacted) and merged findings with their
// labels. The outer AlsoMatched field shadows the embedded one.
type findingReport struct {
	findingFields
	AlsoMatched   []MergedFindingReport `json:"also_matched,omitempty"`
	SeverityLabel string                `json:"severity_label"`
	Fingerprint   string                `json:"fingerprint,omitempty"`
}

// findingFields has Finding's fields and none of its methods.
type findingFields Finding

func newFindingReport(f Finding) findingReport {
	fields := findingFields(f)
	// Rounding happens on this copy only: stored values, and anything
	// computed from them such as ordering and verdicts, are unchanged.
	fields.Confidence = RoundConfidence(fields.Confidence)
	fields.Score = RoundScore(fields.Score)
	r := findingReport{
		findingFields: fields,
		AlsoMatched:   MergedFindingReports(f.AlsoMatched),
		SeverityLabel: f.Severity.String(),
	}
	if Fingerprintable(f) {
		r.Fingerprint = FindingFingerprint(f)
	}
	return r
}

// RoundConfidence rounds a 0-1 confidence to 4 decimal places for output.
func RoundConfidence(v float64) float64 { return roundTo(v, 1e4) }

// RoundScore rounds a 0-100 score or risk score to 2 decimal places for
// output.
func RoundScore(v float64) float64 { return roundTo(v, 1e2) }

func roundTo(v, scale float64) float64 {
	if v == 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return v
	}
	return math.Round(v*scale) / scale
}

// AddEvidenceRange records source lines contributing to MatchedText. Analyzers
// that combine discontiguous matches must record each contributing range.
func (f *Finding) AddEvidenceRange(first, last int) {
	if first > 0 && last >= first {
		f.evidenceRanges = append(f.evidenceRanges, redactionRange{first, last})
	}
}

// RedactedPlaceholder is the value that replaces matched text and matching
// context lines for findings whose raw match would leak a secret. Kept as a
// stable string so JSON/SARIF consumers can grep for it consistently.
const RedactedPlaceholder = "[REDACTED]"

// RedactSensitiveFindings scrubs matched text and context lines for findings
// that are known to carry a real secret value: either the rule / analyzer set
// Sensitive == true, or the legacy category-based contract
// (Category == "credential-leak") still applies. URL userinfo is also scrubbed
// in every finding's matched text, description and source context.
//
// Context redaction differs by source. Sensitive findings treat their entire
// Context window as secret-bearing because either (a) the analyzer's
// MatchedText is a multi-line section / file blob (NLP, toxicflow) or
// (b) a pattern matcher rule with match_mode: all can land its secondary
// pattern hit on a non-IsMatch context line (EXFIL_013's `read .env` hits
// line 1, its `transmit to endpoint` hits line 2, and line 2 is then a
// non-IsMatch context line carrying the secret). The legacy credential-leak
// category only scrubs the IsMatch line, preserving the existing
// surrounding-line view that pre-Sensitive consumers rely on.
//
// The category fallback exists so custom rules authored before the Sensitive
// flag existed keep redacting — dropping it would silently regress every user
// who relied on category == "credential-leak" to gate redaction.
//
// A second pass scrubs sensitive lines across every finding's Context. Two
// findings can share a Context window (a credential-leak hit on line 5 + a
// prompt-injection hit on line 7 both pull lines 2-10 via ExtractContext);
// without the second pass the prompt-injection finding would still serialize
// the line 5 secret even though the credential-leak finding got redacted.
func RedactSensitiveFindings(findings []Finding) {
	// Pass 1: redact each Sensitive / credential-leak finding's own
	// MatchedText + Context, and record which (FilePath, Line) tuples
	// are now considered secret-bearing.
	type fileLine struct {
		path string
		line int
	}
	sensitiveLines := make(map[fileLine]bool)
	for i := range findings {
		// URL credentials can occur in non-credential findings and neighboring
		// source context even when the originating finding was filtered out.
		findings[i].MatchedText = SanitizeURLUserinfo(findings[i].MatchedText, RedactedPlaceholder+"@")
		findings[i].Description = SanitizeURLUserinfo(findings[i].Description, RedactedPlaceholder+"@")
		for j := range findings[i].Context {
			findings[i].Context[j].Content = SanitizeURLUserinfo(findings[i].Context[j].Content, RedactedPlaceholder+"@")
		}
		isSensitive := findings[i].Sensitive
		isLegacyCred := findings[i].Category == "credential-leak"
		if !isSensitive && !isLegacyCred {
			continue
		}
		findings[i].MatchedText = RedactedPlaceholder
		if isSensitive && findings[i].Line > 0 {
			// Analyzer findings are allowed to omit Context. Their anchor
			// line still carries the raw MatchedText and can appear inside a
			// neighboring finding's context window, so it must participate
			// in the cross-finding pass independently of Context.
			sensitiveLines[fileLine{findings[i].FilePath, findings[i].Line}] = true
		}
		for j := range findings[i].Context {
			cl := &findings[i].Context[j]
			if isSensitive {
				// Sensitive findings can carry the secret on a
				// non-IsMatch context line (multi-line analyzer
				// section, or a match_mode: all rule whose
				// secondary pattern hit lands on a context line).
				// Scrub the whole window AND mark every line for
				// cross-finding redaction.
				cl.Content = RedactedPlaceholder
				sensitiveLines[fileLine{findings[i].FilePath, cl.Line}] = true
				continue
			}
			if cl.IsMatch {
				cl.Content = RedactedPlaceholder
				sensitiveLines[fileLine{findings[i].FilePath, cl.Line}] = true
			}
		}
	}

	if len(sensitiveLines) == 0 {
		return
	}

	// Pass 2: for every finding (including non-sensitive ones), scrub
	// Context lines whose (FilePath, Line) was marked sensitive in pass 1.
	for i := range findings {
		for j := range findings[i].Context {
			cl := &findings[i].Context[j]
			if sensitiveLines[fileLine{findings[i].FilePath, cl.Line}] {
				cl.Content = RedactedPlaceholder
			}
		}
	}
}

// RedactCredentialFindings is the previous name of RedactSensitiveFindings,
// kept as an alias so library consumers pinned to the old API keep compiling.
//
// Deprecated: use RedactSensitiveFindings. Behaviour is identical — the new
// name also covers findings flagged Sensitive == true by rules or analyzers
// outside the "credential-leak" category.
func RedactCredentialFindings(findings []Finding) {
	RedactSensitiveFindings(findings)
}

// DowngradeSeverity drops severity by one level, flooring at LOW.
// INFO is left unchanged (it's a different class, not part of the severity ladder).
func DowngradeSeverity(sev Severity) Severity {
	switch sev {
	case SeverityCritical:
		return SeverityHigh
	case SeverityHigh:
		return SeverityMedium
	case SeverityMedium:
		return SeverityLow
	default:
		return sev
	}
}

// ScanProfile controls how aggressively findings are enforced.
type ScanProfile int

const (
	// ProfileStrict enforces all rules (default for standalone scanning): a
	// finding from a profile-enforced rule or any HIGH or CRITICAL finding
	// blocks, any other finding flags.
	ProfileStrict ScanProfile = iota
	// ProfileContentAware blocks only on findings from the caller's
	// profile-enforced rules (whatever their severity); other HIGH or
	// CRITICAL findings flag, and LOW, MEDIUM and INFO findings alone are
	// clean. Use for content/file-editing tools.
	ProfileContentAware
	// ProfileMinimal never blocks: findings from profile-enforced rules and
	// HIGH or CRITICAL findings flag; LOW, MEDIUM and INFO findings alone
	// are clean. Use for trusted internal agents.
	ProfileMinimal
)

// DeduplicateMode controls how findings are deduplicated.
type DeduplicateMode int

const (
	// DeduplicateFull removes same-rule AND cross-rule duplicates per line (default, CLI behavior).
	DeduplicateFull DeduplicateMode = iota
	// DeduplicateSameRuleOnly removes same-rule duplicates but keeps cross-rule findings on same line.
	DeduplicateSameRuleOnly
)

// Verdict represents the final policy decision after all filtering layers.
type Verdict int

const (
	// VerdictClean means no actionable findings.
	VerdictClean Verdict = iota
	// VerdictFlag means findings are informational only (not blocking).
	VerdictFlag
	// VerdictBlock means findings require action (blocking).
	VerdictBlock
)

func (v Verdict) String() string {
	switch v {
	case VerdictClean:
		return "clean"
	case VerdictFlag:
		return "flag"
	case VerdictBlock:
		return "block"
	default:
		return "unknown"
	}
}

// BaselineSummary describes how a scan baseline partitioned the findings,
// so terminal/JSON consumers understand why the gate passed even when
// findings are present. Set only when a baseline was applied (3A: output
// still carries every finding; the baseline affects the gate only).
type BaselineSummary struct {
	// Applied is always true when this struct is present.
	Applied bool `json:"applied"`
	// Path is the baseline file the run was diffed against.
	Path string `json:"path,omitempty"`
	// Total is the number of findings before baseline partitioning.
	Total int `json:"total"`
	// New is the number of baselineable findings NOT present in the
	// baseline. It excludes non-baselineable findings.
	New int `json:"new"`
	// Baselined is the number of findings suppressed from the gate
	// because their fingerprint was already in the baseline.
	Baselined int `json:"baselined"`
	// NonBaselineable is the number of findings that can never be
	// baselined (Sensitive / credential-leak) and are always reported.
	NonBaselineable int `json:"non_baselineable"`
	// GateCount is the number of findings that still count toward the CI
	// threshold: New + NonBaselineable. Provided so dashboards do not
	// have to add the two themselves.
	GateCount int `json:"gate_count"`
}

// ScanResult holds the complete results of a scan.
type ScanResult struct {
	Findings     []Finding        `json:"findings"`
	FilesScanned int              `json:"files_scanned"`
	RulesLoaded  int              `json:"rules_loaded"`
	Verdict      Verdict          `json:"verdict"`
	RiskScore    float64          `json:"risk_score"`
	ToolName     string           `json:"tool_name,omitempty"`
	Baseline     *BaselineSummary `json:"baseline,omitempty"`
	Duration     time.Duration    `json:"-"`
	Target       string           `json:"-"`
	// Skipped lists entries under the target that were not read because
	// they are not regular files (symbolic links, named pipes, sockets,
	// devices), sorted by path. They hold no file content to evaluate, so
	// they do not make the scan incomplete. Serialized as [] when empty.
	Skipped []SkippedFile `json:"skipped"`
	// Incomplete is true when the scan could not evaluate every target
	// with every analyzer. Such a result is only ever delivered inside an
	// incomplete-scan error: its findings are real but partial, and its
	// verdict is never clean. JSON carries the negation as "complete",
	// always present.
	Incomplete bool `json:"-"`
	// Errors lists the operations an incomplete scan could not complete,
	// sorted, at most MaxReportedFailures of them; FailedOperations
	// counts all. Serialized as [] when empty.
	Errors           []ScanFailure `json:"errors"`
	FailedOperations int           `json:"failed_operations"`
	// Coverage states what the scan evaluated. The CLI sets it so an
	// empty result is distinguishable from a clean one; it is omitted
	// when nil, which keeps existing library results unchanged.
	Coverage *ScanCoverage `json:"coverage,omitempty"`
	// Evaluation records the inputs available to correlation and monitoring
	// in this run. It is absent from older reports and pre-scan failures.
	Evaluation *EvaluationCoverage `json:"evaluation,omitempty"`
	// Suppressed counts what the scan evaluated but did not report as a
	// separate finding, so a short report is distinguishable from one where
	// filters removed findings. Set by the scanner.
	Suppressed *SuppressionSummary `json:"suppressed,omitempty"`
	// TargetPolicy records target-owned policy that shaped this result.
	// It is empty unless target policy was enabled, and not serialized.
	TargetPolicy TargetPolicyUse `json:"-"`
}

// SuppressionSummary counts findings that were matched but not reported on
// their own, by the step that removed them, plus the files that project or
// caller policy excluded from the scan. The finding counts are disjoint:
// each removed finding is counted once, by the first step that removed it.
type SuppressionSummary struct {
	// Deduplicated counts findings merged into another finding reported
	// on the same file and line (see Finding.AlsoMatched).
	Deduplicated int `json:"deduplicated"`
	// BelowMinSeverity counts findings under the minimum severity filter.
	BelowMinSeverity int `json:"below_min_severity"`
	// DisabledRules counts analyzer findings removed because their rule is
	// disabled. Disabled pattern rules do not run, so they are not counted.
	DisabledRules int `json:"disabled_rules"`
	// ToolExemptions counts findings removed by built-in tool exemptions
	// or tool-scoped rule overrides.
	ToolExemptions int `json:"tool_exemptions"`
	// InlineDirectives counts findings removed by aguara-ignore directives
	// in the scanned files (applied only when project policy is trusted).
	InlineDirectives int `json:"inline_directives"`
	// ExcludedFiles counts files, not findings: entries excluded from the
	// walk by .aguaraignore or the caller's ignore patterns.
	ExcludedFiles int `json:"excluded_files"`
}

// Findings returns the number of findings the summary counts, excluding
// ExcludedFiles, which counts files.
func (s *SuppressionSummary) Findings() int {
	if s == nil {
		return 0
	}
	return s.Deduplicated + s.BelowMinSeverity + s.DisabledRules + s.ToolExemptions + s.InlineDirectives
}

// Add accumulates other into s, for callers that merge several results.
func (s *SuppressionSummary) Add(other *SuppressionSummary) {
	if s == nil || other == nil {
		return
	}
	s.Deduplicated += other.Deduplicated
	s.BelowMinSeverity += other.BelowMinSeverity
	s.DisabledRules += other.DisabledRules
	s.ToolExemptions += other.ToolExemptions
	s.InlineDirectives += other.InlineDirectives
	s.ExcludedFiles += other.ExcludedFiles
}

// TargetPolicyUse records which exclusion and suppression policy changed
// this result, so a caller can tell the user that a project's own files
// changed what was reported. A source that changed nothing is not listed,
// except in IgnorePatterns, which lists every evaluated pattern.
type TargetPolicyUse struct {
	// IgnoreFile is the target's .aguaraignore when it excluded at least
	// one entry.
	IgnoreFile string
	// IgnorePatternExclusions counts entries excluded by the caller's
	// ignore patterns (the CLI passes a trusted .aguara.yml's `ignore`).
	IgnorePatternExclusions int
	// InlineSuppressed lists files whose aguara-ignore directives
	// removed at least one finding, sorted.
	InlineSuppressed []string
	// IgnorePatterns lists every ignore pattern a directory walk
	// evaluated, caller patterns first and then the .aguaraignore lines,
	// including patterns that matched nothing, so a caller can point out
	// an exclusion that did not take effect.
	IgnorePatterns []IgnorePatternUse
	// SkippedOutputFiles lists files the scan itself writes (its report
	// or baseline) that a walk found in the target and did not scan.
	SkippedOutputFiles []string
}

// IgnorePatternUse describes one ignore pattern evaluated by a directory
// walk.
type IgnorePatternUse struct {
	Pattern string // as written
	File    string // the .aguaraignore it came from; "" for caller patterns
	Line    int    // line in File; 0 for caller patterns
	// Matched counts the files and directories the pattern matched. A
	// directory excluded whole counts once.
	Matched int
	// Unsupported says why the pattern can never match (for example a
	// "!" negation); it is "" for supported patterns.
	Unsupported string
	// Hint suggests a fix for a pattern that matched nothing, for example
	// a bare name that names a scanned directory.
	Hint string
}

// Scan coverage scopes: which files a scan was asked to evaluate.
const (
	ScanScopePath    = "path"    // every eligible file under the target
	ScanScopeChanged = "changed" // only git-changed files under the target
	ScanScopeAuto    = "auto"    // auto-discovered MCP client configurations
	ScanScopeStdin   = "stdin"   // content read from standard input
)

// EvaluationCoverage describes input availability, not findings or approvals.
// Read Incomplete, Errors and Skipped independently.
type EvaluationCoverage struct {
	CrossFile CrossFileCoverage `json:"cross_file"`
	History   HistoryCoverage   `json:"history"`
}

// CrossFileCoverage counts eligible directories and distinct local links
// per Skill, not rule matches. A single file can still name missing helpers.
type CrossFileCoverage struct {
	Status                   string                `json:"status"`
	FlowDirectories          int                   `json:"flow_directories"`
	SkippedFlowDirectories   int                   `json:"skipped_flow_directories"`
	SkillHelpers             int                   `json:"skill_helpers"`
	UnresolvedSkillHelpers   int                   `json:"unresolved_skill_helpers"`
	UnresolvedSkillLocations *SkillHelperLocations `json:"unresolved_skill_locations,omitempty"`
}

// SkillHelperLocations lists distinct manifest lines for unresolved links.
// Partial refers to the location list, not the scan or the link counts.
type SkillHelperLocations struct {
	Instructions []EvidenceLocation `json:"instructions"`
	Partial      bool               `json:"partial"`
}

// HistoryCoverage counts non-empty targets checked against monitor state.
// An unchanged hash is a comparison. A first observation is not one.
type HistoryCoverage struct {
	Status          string `json:"status"`
	Compared        int    `json:"compared"`
	WithoutPrevious int    `json:"without_previous"`
}

// Summarize derives a status only from successful lookups. When no targets
// were observed, retain the configured status (including load failures).
func (h *HistoryCoverage) Summarize() {
	switch {
	case h.Compared > 0 && h.WithoutPrevious > 0:
		h.Status = "partial"
	case h.Compared > 0:
		h.Status = "compared"
	case h.WithoutPrevious > 0:
		h.Status = "no_previous"
	}
}

// ScanCoverage states what a content scan evaluated.
type ScanCoverage struct {
	FilesScanned int    `json:"files_scanned"`
	Scope        string `json:"scope"`
	// Skipped repeats ScanResult.Skipped: entries that were not read
	// because they are not regular files.
	Skipped []SkippedFile `json:"skipped"`
}

// MarshalJSON keeps Skipped as `[]` rather than `null` when empty.
func (c ScanCoverage) MarshalJSON() ([]byte, error) {
	if c.Skipped == nil {
		c.Skipped = []SkippedFile{}
	}
	type alias ScanCoverage
	return json.Marshal(alias(c))
}

// Kinds of entries a scan skips. The first five are entries that are not
// regular files, found by a walk or named directly; the last three are
// paths a path-list scan was given by name (or, for SkippedOutputFile,
// found by a walk) that a scan of the root would not read either.
const (
	SkippedSymlink   = "symlink"    // symbolic link (discovery does not follow links)
	SkippedNamedPipe = "named_pipe" // FIFO: reading one blocks or returns a writer's stream
	SkippedSocket    = "socket"
	SkippedDevice    = "device"    // character or block device
	SkippedIrregular = "irregular" // any other non-regular file type

	SkippedInSkippedDir = "in_skipped_dir" // named path inside .git, node_modules or .aguara, which walks never enter
	SkippedIgnored      = "ignored"        // named path an ignore pattern excludes
	SkippedOutputFile   = "output_file"    // a file this run writes (its report or baseline), skipped on a trusted local run
)

// Where a skipped symbolic link resolves, found without reading the
// target's content.
const (
	LinkInside   = "inside"   // to a file or directory inside the scan target that the scan reads itself
	LinkExcluded = "excluded" // to a part of the scan target the scan does not read (see SkippedFile.Resolves)
	LinkOutside  = "outside"  // to something outside the scan target, which the scan did not read
	LinkDangling = "dangling" // to nothing (or the link cannot be resolved)
)

// SkippedFile is an entry a scan did not read: one that is not a regular
// file, or a path it was given by name that a scan of the root would not
// read either (see the Skipped* kinds). Path is relative to the scan
// target. Resolves is set for
// symbolic links (Kind SkippedSymlink) to one of the Link* values. A link
// is LinkInside only when the scan reads what it reaches: LinkExcluded
// marks a link to a file the scan skips (a binary extension, a path under
// .git, node_modules or .aguara, an ignore pattern, the size limit, or a
// file that is not regular) or to a directory the scan does not enter or
// whose content an ignore pattern excludes.
type SkippedFile struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	Resolves string `json:"resolves,omitempty"`
}

// HidesContent reports whether the entry may stand for content no scan
// read: a named pipe, socket, device or irregular file, a symbolic link
// that is dangling, resolves outside the scan target or resolves to a part
// of it the scan does not read, or a path named directly inside .git,
// node_modules or .aguara. A link that resolves inside the target points
// at content the scan reads itself. A path an ignore pattern excludes and
// a file the run itself writes do not hide content: the caller's (or the
// trusted project's) policy asked for them to be left out.
func (s SkippedFile) HidesContent() bool {
	switch s.Kind {
	case SkippedSymlink:
		return s.Resolves != LinkInside
	case SkippedIgnored, SkippedOutputFile:
		return false
	}
	return true
}

// Stages of a scan at which an operation can fail.
const (
	FailureStageDiscover = "discover" // walking the target
	FailureStageRead     = "read"     // reading a file
	FailureStageAnalyze  = "analyze"  // running one analyzer on one file
)

// Reasons a scan operation failed.
const (
	FailureReasonBudget     = "budget"      // an analyzer's size or structure budget was exceeded
	FailureReasonTooLarge   = "too_large"   // the file exceeds the read size limit
	FailureReasonNotRegular = "not_regular" // the file changed into a non-regular file after discovery
	FailureReasonIO         = "io"          // the file or directory could not be read
	FailureReasonCanceled   = "canceled"    // the context was canceled or its deadline passed
	FailureReasonNotScanned = "not_scanned" // a changed submodule whose recorded commit is not checked out (or nothing is)
	FailureReasonError      = "error"       // any other analyzer error
)

// MaxReportedFailures bounds ScanResult.Errors; FailedOperations counts
// every failure.
const MaxReportedFailures = 100

// ScanFailure is one operation an incomplete scan could not complete:
// reading Path, or running Analyzer on it. Path is relative to the scan
// target. Reason is one of the FailureReason constants. The underlying
// error is not included: it can quote file content.
type ScanFailure struct {
	Path     string `json:"path"`
	Stage    string `json:"stage"`
	Analyzer string `json:"analyzer,omitempty"`
	Reason   string `json:"reason"`
}

// ErrAnalysisBudget is wrapped by analyzer errors for input over the
// analyzer's size or structure budget, so the failure is reported with
// FailureReasonBudget.
var ErrAnalysisBudget = errors.New("analysis budget exceeded")

// MarshalJSON implements custom JSON marshaling so Duration serializes
// as milliseconds, and normalizes the empty-results shape so consumers
// always see `"findings": []` instead of `"findings": null` on clean
// scans. The normalization covers every ScanResult producer (the
// Scanner, the CLI's aggregate runAutoScan, library callers that
// construct results directly) without each one needing to remember
// the contract. It also adds verdict_label next to the numeric verdict,
// rounds risk_score to 2 decimal places, and writes each finding in its
// report form (see findingReport). ScanResult already had a custom
// marshaller before these fields, so structs that embed it behave as
// before.
func (r ScanResult) MarshalJSON() ([]byte, error) {
	findings := make([]findingReport, len(r.Findings))
	for i, f := range r.Findings {
		findings[i] = newFindingReport(f)
	}
	if r.Skipped == nil {
		r.Skipped = []SkippedFile{}
	}
	if r.Errors == nil {
		r.Errors = []ScanFailure{}
	}
	r.RiskScore = RoundScore(r.RiskScore)
	type Alias ScanResult
	return json.Marshal(struct {
		Alias
		Findings     []findingReport `json:"findings"`
		VerdictLabel string          `json:"verdict_label"`
		Complete     bool            `json:"complete"`
		DurationMS   int64           `json:"duration_ms"`
	}{
		Alias:        Alias(r),
		Findings:     findings,
		VerdictLabel: r.Verdict.String(),
		Complete:     !r.Incomplete,
		DurationMS:   r.Duration.Milliseconds(),
	})
}

// UnmarshalJSON reads what MarshalJSON writes, so a decoded report of an
// incomplete scan stays incomplete ("complete": false sets Incomplete)
// and duration_ms becomes Duration again. A report without "complete",
// from an older version, decodes as complete. An absent "evaluation"
// means unknown, even when the caller reuses a destination. Decode findings
// into a fresh slice so omitted evidence cannot refer to a previous input.
func (r *ScanResult) UnmarshalJSON(data []byte) error {
	type Alias ScanResult
	aux := struct {
		*Alias
		Complete   *bool               `json:"complete"`
		DurationMS int64               `json:"duration_ms"`
		Evaluation *EvaluationCoverage `json:"evaluation"`
		Findings   []Finding           `json:"findings"`
	}{Alias: (*Alias)(r)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	r.Incomplete = aux.Complete != nil && !*aux.Complete
	r.Evaluation = aux.Evaluation
	r.Findings = aux.Findings
	r.Duration = time.Duration(aux.DurationMS) * time.Millisecond
	return nil
}
