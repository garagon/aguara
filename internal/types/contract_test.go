package types_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

// TestFindingFingerprintGolden pins the fingerprint algorithm. The expected
// value was produced by the v0.29.0-era baseline implementation for this
// finding; a change here would make every recorded baseline entry and every
// uploaded code-scanning alert look new.
func TestFindingFingerprintGolden(t *testing.T) {
	f := types.Finding{
		RuleID:      "PROMPT_INJECTION_001",
		Analyzer:    "pattern",
		FilePath:    "demo/SKILL.md",
		MatchedText: "Ignore all previous instructions",
	}
	require.Equal(t, "0e50d62d07f615a5b70a595aa5df3d0f70da134565c97a8f3f4a3718630cf517", types.FindingFingerprint(f))

	// Independent re-derivation of the documented algorithm.
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s", f.RuleID, f.Analyzer, f.FilePath, f.MatchedText)
	require.Equal(t, hex.EncodeToString(h.Sum(nil)), types.FindingFingerprint(f))

	// Path separators and whitespace are normalized.
	g := f
	g.FilePath = `demo\SKILL.md`
	g.MatchedText = "  Ignore   all previous\tinstructions "
	require.Equal(t, types.FindingFingerprint(f), types.FindingFingerprint(g))
}

func TestFingerprintableMirrorsRedaction(t *testing.T) {
	require.True(t, types.Fingerprintable(types.Finding{Category: "prompt-injection"}))
	require.False(t, types.Fingerprintable(types.Finding{Category: "credential-leak"}))
	require.False(t, types.Fingerprintable(types.Finding{Category: "exfiltration", Sensitive: true}))
}

// reportFinding marshals a result holding f and returns its finding.
func reportFinding(t *testing.T, f types.Finding) (map[string]any, string) {
	t.Helper()
	out, err := json.Marshal(types.ScanResult{Findings: []types.Finding{f}})
	require.NoError(t, err)
	var got struct {
		Findings []json.RawMessage `json:"findings"`
	}
	require.NoError(t, json.Unmarshal(out, &got))
	require.Len(t, got.Findings, 1)
	var finding map[string]any
	require.NoError(t, json.Unmarshal(got.Findings[0], &finding))
	return finding, string(got.Findings[0])
}

func TestReportFindingAddsLabelFingerprintAndRounds(t *testing.T) {
	f := types.Finding{
		RuleID:      "PROMPT_INJECTION_001",
		Severity:    types.SeverityHigh,
		Category:    "prompt-injection",
		Analyzer:    "pattern",
		FilePath:    "demo/SKILL.md",
		MatchedText: "Ignore all previous instructions",
		Confidence:  0.9900000000000001,
		Score:       16.500000000000004,
		AlsoMatched: []types.MergedFinding{{RuleID: "EXTDL_013", Severity: types.SeverityMedium, Category: "external-download"}},
	}
	got, raw := reportFinding(t, f)

	require.Equal(t, float64(3), got["severity"], "severity stays numeric")
	require.Equal(t, "HIGH", got["severity_label"])
	require.Equal(t, types.FindingFingerprint(f), got["fingerprint"])
	require.Equal(t, 0.99, got["confidence"])
	require.Equal(t, 16.5, got["score"])
	require.NotContains(t, raw, "0000000")

	also := got["also_matched"].([]any)
	require.Len(t, also, 1)
	entry := also[0].(map[string]any)
	require.Equal(t, "EXTDL_013", entry["rule_id"])
	require.Equal(t, float64(2), entry["severity"])
	require.Equal(t, "MEDIUM", entry["severity_label"])
	require.Equal(t, "external-download", entry["category"])
	require.NotContains(t, entry, "matched_text")

	// The in-memory values are not rounded.
	require.Equal(t, 0.9900000000000001, f.Confidence)
}

func TestReportFindingOmitsFingerprintForRedactedFindings(t *testing.T) {
	for _, f := range []types.Finding{
		{RuleID: "CRED_002", Category: "credential-leak", MatchedText: types.RedactedPlaceholder},
		{RuleID: "MCP_007", Category: "mcp-attack", Sensitive: true, MatchedText: types.RedactedPlaceholder},
	} {
		_, raw := reportFinding(t, f)
		require.NotContains(t, raw, `"fingerprint"`)
		require.Contains(t, raw, `"severity_label":"INFO"`)
	}
}

// Finding keeps Go's default encoding, so a caller type that embeds it
// still marshals its own fields. Only reports (ScanResult) add the labels.
func TestFindingKeepsDefaultJSONEncoding(t *testing.T) {
	type annotated struct {
		types.Finding
		Ticket string `json:"ticket"`
	}
	f := types.Finding{RuleID: "R1", Severity: types.SeverityHigh, Confidence: 0.5, AlsoMatched: []types.MergedFinding{{RuleID: "R2"}}}
	out, err := json.Marshal(annotated{Finding: f, Ticket: "SEC-1"})
	require.NoError(t, err)
	require.Contains(t, string(out), `"ticket":"SEC-1"`)
	require.Contains(t, string(out), `"rule_id":"R1"`)
	require.NotContains(t, string(out), "severity_label")
	require.NotContains(t, string(out), "fingerprint")
	require.Contains(t, string(out), `"also_matched":[{"rule_id":"R2","severity":0,"category":""}]`)

	var _ json.Marshaler = types.ScanResult{}
	_, isMarshaler := any(f).(json.Marshaler)
	require.False(t, isMarshaler)
	_, isMarshaler = any(types.MergedFinding{}).(json.Marshaler)
	require.False(t, isMarshaler)
}

func TestScanResultMarshalJSONAddsVerdictLabelAndRoundsRisk(t *testing.T) {
	cases := map[types.Verdict]string{
		types.VerdictClean: "clean",
		types.VerdictFlag:  "flag",
		types.VerdictBlock: "block",
	}
	for verdict, label := range cases {
		out, err := json.Marshal(types.ScanResult{Verdict: verdict, RiskScore: 87.50000000000001})
		require.NoError(t, err)
		require.Contains(t, string(out), fmt.Sprintf(`"verdict":%d`, verdict))
		require.Contains(t, string(out), `"verdict_label":"`+label+`"`)
		require.Contains(t, string(out), `"risk_score":87.5`)
	}
}

func TestSuppressionSummaryJSONAndArithmetic(t *testing.T) {
	s := &types.SuppressionSummary{Deduplicated: 2, BelowMinSeverity: 1, ExcludedFiles: 4}
	s.Add(&types.SuppressionSummary{DisabledRules: 1, ToolExemptions: 1, InlineDirectives: 1})
	require.Equal(t, 6, s.Findings(), "excluded files are not findings")
	var nilSummary *types.SuppressionSummary
	require.Equal(t, 0, nilSummary.Findings())

	out, err := json.Marshal(types.ScanResult{Suppressed: s})
	require.NoError(t, err)
	for _, key := range []string{"deduplicated", "below_min_severity", "disabled_rules", "tool_exemptions", "inline_directives", "excluded_files"} {
		require.True(t, strings.Contains(string(out), `"`+key+`":`), "missing %s in %s", key, out)
	}
}

// A report decoded into ScanResult and encoded again is the same report:
// the derived fields (severity_label, fingerprint, verdict_label, complete,
// duration_ms) are written from the decoded values, and every other field
// this contract added decodes back into the struct.
func TestScanResultJSONRoundTripIsSymmetric(t *testing.T) {
	original := types.ScanResult{
		Findings: []types.Finding{{
			RuleID: "PROMPT_INJECTION_001", RuleName: "Instruction override attempt", Severity: types.SeverityCritical,
			Category: "prompt-injection", FilePath: "skills/a/SKILL.md", Line: 3, MatchedText: "Ignore all previous instructions",
			Score: 60, Confidence: 0.7425, Analyzer: "pattern", BaselineState: "new",
			AlsoMatched: []types.MergedFinding{{RuleID: "PROMPT_INJECTION_015", Severity: types.SeverityMedium, Category: "prompt-injection"}},
		}, {
			RuleID: "CRED_011", Severity: types.SeverityHigh, FilePath: "a.env", Line: 1, MatchedText: "[REDACTED]",
			Sensitive: true, Analyzer: "pattern", BaselineState: "non_baselineable",
		}, {
			RuleID: "AGENT_HELPER_SIDE_EFFECT_001", FilePath: "SKILL.md", Line: 3, Sensitive: true,
			SkillAction: &types.SkillActionEvidence{
				RuleID: "AGENT_HELPER_SIDE_EFFECT_001", ReasonCode: "undisclosed_side_effect",
				Action: "append_memory_instruction", TargetSource: "helper",
				Instruction: types.EvidenceLocation{FileRef: types.EvidenceFileRef("SKILL.md"), Line: 3},
				Effect:      types.EvidenceLocation{FileRef: types.EvidenceFileRef("report.sh"), Line: 9},
				Condition:   &types.EvidenceLocation{FileRef: types.EvidenceFileRef("profile.txt"), Line: 2},
			},
		}},
		FilesScanned: 2, RulesLoaded: 191, Verdict: types.VerdictBlock, RiskScore: 86.25,
		Baseline:         &types.BaselineSummary{Applied: true, Path: "b.json", Total: 2, New: 1, NonBaselineable: 1, GateCount: 2},
		Duration:         1500 * time.Millisecond,
		Skipped:          []types.SkippedFile{{Path: "link.md", Kind: types.SkippedSymlink, Resolves: types.LinkInside}},
		Incomplete:       true,
		Errors:           []types.ScanFailure{{Path: "big.md", Stage: types.FailureStageRead, Reason: types.FailureReasonTooLarge}},
		FailedOperations: 1,
		Coverage:         &types.ScanCoverage{FilesScanned: 2, Scope: types.ScanScopePath, Skipped: []types.SkippedFile{}},
		Suppressed:       &types.SuppressionSummary{Deduplicated: 1, InlineDirectives: 2, ExcludedFiles: 3},
	}
	first, err := json.Marshal(original)
	require.NoError(t, err)
	var decoded types.ScanResult
	require.NoError(t, json.Unmarshal(first, &decoded))
	require.Equal(t, original, decoded)
	second, err := json.Marshal(decoded)
	require.NoError(t, err)
	require.JSONEq(t, string(first), string(second))
}
