package commands

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/garagon/aguara/internal/incident"
	"github.com/garagon/aguara/internal/output"
	"github.com/garagon/aguara/internal/rulemeta"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

func TestAuditDecisionReport(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const settings = `{"permissions":{"allow":["Bash(*)"]}}`
	const lock = `{"lockfileVersion":3,"packages":{"node_modules/event-stream":{"version":"3.3.6"}}}`
	projects := []struct {
		name            string
		files           map[string]string
		gate            string
		decision, state string
		code            int
	}{
		{"clean", map[string]string{"README.md": "# Package"}, "", "proceed", "allowed", 0},
		{"review", map[string]string{".claude/settings.json": settings}, "", "review", "review_only", 0},
		{"empty", nil, "", "review", "review_only", 0},
		{"coverage", map[string]string{"package.json": `{"dependencies":{"private-name":"1.x"}}`}, "review", "review", "review_only", 1},
		{"stop", map[string]string{"package-lock.json": lock}, "", "stop", "blocked", 0},
		{"gated", map[string]string{"package-lock.json": lock}, "stop", "stop", "blocked", 1},
	}
	for _, tc := range projects {
		t.Run(tc.name, func(t *testing.T) {
			root := projectWith(t, tc.files)
			args := []string{"audit", root, "--workers", "1"}
			if tc.gate != "" {
				args = append(args, "--fail-on-decision", tc.gate)
			}
			full, err := runReport(t, append(args, "--format", "json")...)
			require.Equal(t, tc.code, exitCodeFor(err))
			var r AuditResult
			require.NoError(t, json.Unmarshal(full, &r))
			require.Equal(t, tc.decision, r.Triage.Decision)
			require.Equal(t, tc.state, r.Handoff.Status)
			require.Equal(t, tc.decision == "proceed", r.Plan.CanEditFiles)
			small, err := runReport(t, append(args, "--format", "AGENT")...)
			require.Equal(t, tc.code, exitCodeFor(err))
			checkDecisionProjection(t, small, full, tc.code)
			require.NotContains(t, string(small), root)
			for _, value := range []string{"event-stream", "private-name", "Bash(*)", "README.md", "aguara explain", "settings.json", "allowed_actions", "next_commands", "matched_text"} {
				require.NotContains(t, string(small), value)
			}
		})
	}
}

func checkDecisionProjection(t *testing.T, small, full []byte, code int) {
	t.Helper()
	require.Len(t, bytes.Split(bytes.TrimSpace(small), []byte("\n")), 1)
	require.Less(t, len(small), len(full))
	var got, want map[string]any
	require.NoError(t, json.Unmarshal(small, &got))
	require.NoError(t, json.Unmarshal(full, &want))
	require.Equal(t, "audit_decision", got["report_type"])
	require.Equal(t, float64(code), got["exit_code"])
	// Only the full report gained Skill evidence. The compact projection
	// keeps its own schema, but must describe the very same audit.
	require.Equal(t, "1.2", want["schema_version"])
	require.NotContains(t, got, "evaluation")
	require.Equal(t, "1.0", got["schema_version"])
	for _, k := range []string{"tool", "catalog", "complete"} {
		require.Equal(t, want[k], got[k], k)
	}
	triage := want["triage"].(map[string]any)
	for _, k := range []string{"decision", "review_findings", "context_observations"} {
		require.Equal(t, triage[k], got["triage"].(map[string]any)[k], k)
	}
	plan := want["action_plan"].(map[string]any)
	delete(plan, "next_commands")
	require.Equal(t, plan, got["action_plan"])
	require.Equal(t, map[string]any{
		"files_scanned": want["coverage"].(map[string]any)["files_scanned"],
		"packages_read": want["check"].(map[string]any)["packages_read"],
	}, got["coverage"])
	requireNoUndocumented(t, absTestPath("../../../schema/audit-decision.schema.json"), small)
}

func TestAuditDecisionIncompleteStillWritesReport(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := incompleteProject(t, "# A plain skill\n")
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".aguara.yml"), []byte("max_file_size: 1048576\n"), 0o600))
	args := []string{"audit", dir, "--workers", "1", "--project-policy", "trust", "--fail-on-decision", "review", "--format"}
	full, err := runReport(t, append(args, "json")...)
	require.Equal(t, 2, exitCodeFor(err))
	small, err := runReport(t, append(args, "agent")...)
	require.Equal(t, 2, exitCodeFor(err))
	checkDecisionProjection(t, small, full, 2)
	require.Contains(t, string(small), `"complete":false`)
	require.Contains(t, string(small), `"scan_incomplete"`)
	require.Contains(t, string(small), `"can_edit_files":false`)
	require.NotContains(t, string(small), "big.md")
}

func TestAuditDecisionSeparatesBaselineCreationFromReview(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	writeEvil(t, dir, "review.md")
	file := filepath.Join(t.TempDir(), "baseline.json")
	err := runCLI(t, "audit", dir, "--format", "agent", "--write-baseline", file)
	requireUsageError(t, err, "--write-baseline", "--format agent")
	_, err = os.Stat(file)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, runAuditErr(t, dir, "--write-baseline", file))
	full, err := runReport(t, "audit", dir, "--baseline", file, "--format", "json")
	require.NoError(t, err)
	small, err := runReport(t, "audit", dir, "--baseline", file, "--format", "agent")
	require.NoError(t, err)
	checkDecisionProjection(t, small, full, 0)
	require.Contains(t, string(small), "baseline_existing_findings")
	require.NotContains(t, string(small), "review.md")
}

func TestAuditDecisionLayout(t *testing.T) {
	resetFlags()
	t.Cleanup(resetFlags)
	flagNoColor = true
	r := stubAuditResult(t, 0, 0, 0, 0, 0, 0)
	r.Target = strings.Repeat("example/", 11) + "project"
	r.Scan.Findings = []types.Finding{
		{RuleID: "REVIEWED", RuleName: "Accepted in baseline", FilePath: "accepted.md", Line: 4, Severity: types.SeverityCritical, BaselineState: "baselined"},
		{RuleID: "CONTEXT_ONLY", RuleName: "Background information", FilePath: "example.md", Line: 1, Severity: types.SeverityLow, DecisionImpact: rulemeta.DecisionImpactContext},
		{RuleID: "AGENTCFG_BROAD_ALLOW_001", RuleName: "A permission entry pre-approves commands for this project", FilePath: ".claude/settings.json", Line: 4, Severity: types.SeverityMedium},
	}
	r.scanGate, r.scanGateSet = r.Scan.Findings[1:], true
	r.Verdict = AuditVerdict{Status: "findings", ScanLows: 1, ScanMediums: 1}
	r.Triage = computeAuditTriage(r)
	r.Handoff = computeAuditAgentHandoff(r.Triage)
	r.Plan = computeAuditActionPlan(r)
	for _, width := range []int{40, 60, 80, 100} {
		var out bytes.Buffer
		require.NoError(t, writeAuditAtWidth(&out, r, width))
		s := out.String()
		for _, line := range strings.Split(s, "\n") {
			require.LessOrEqual(t, utf8.RuneCountInString(line), width, "width %d: %q", width, line)
		}
		for _, want := range []string{"Triage: REVIEW", "Agent handoff: REVIEW ONLY", "MEDIUM", "[context]", "[baseline]", ".claude/settings.json:4"} {
			require.Contains(t, s, want)
		}
		first, _, ok := strings.Cut(s, "Target:")
		require.True(t, ok)
		require.Contains(t, first, "AGENTCFG_BROAD_ALLOW_001")
		require.NotContains(t, first, "REVIEWED")
		require.NotContains(t, first, "CONTEXT_ONLY")
	}
}

func TestAuditDecisionLongID(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	const id = "TEAM_CUSTOM_REVIEW_INSTRUCTIONS_WITH_A_LONG_IDENTIFIER_001"
	ansi := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	for _, noColor := range []bool{true, false} {
		var buf bytes.Buffer
		f := output.TerminalFormatter{Width: 40, NoColor: noColor}
		f.WriteFindingLine(&buf, types.Finding{
			Severity: types.SeverityHigh, RuleID: id, RuleName: "Review instructions",
			FilePath: "project/team/instructions/AGENTS.md", Line: 100,
		}, "  ")
		require.Equal(t, !noColor, ansi.Match(buf.Bytes()))
		plain := ansi.ReplaceAllString(buf.String(), "")
		for _, line := range strings.Split(plain, "\n") {
			require.LessOrEqual(t, utf8.RuneCountInString(line), f.Width, line)
		}
		flat := strings.Join(strings.Fields(plain), "")
		require.Contains(t, flat, "HIGH"+id)
		require.Contains(t, flat, "project/team/instructions/AGENTS.md:100")
	}
}

func TestAuditDecisionDoesNotEchoCustomRules(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	rules := t.TempDir()
	const text = "marker-no-echo"
	require.NoError(t, os.WriteFile(filepath.Join(rules, "test.yaml"), []byte(`id: "CUSTOM_MARKER; PRIVATE"
name: Private reviewer instruction
severity: HIGH
category: custom
patterns:
  - type: contains
    value: "marker-no-echo"
`), 0o600))
	dir := projectWith(t, map[string]string{"private-file.md": text})
	for _, format := range []string{"json", "agent", "terminal"} {
		report, err := runReport(t, "audit", dir, "--rules", rules, "--workers", "1", "--format", format)
		require.NoError(t, err)
		require.NotContains(t, string(report), "aguara explain CUSTOM_MARKER")
		if format == "agent" {
			require.Contains(t, string(report), `"decision":"review"`)
			for _, s := range []string{text, "CUSTOM_MARKER", "Private reviewer", "private-file", dir, rules} {
				require.NotContains(t, string(report), s)
			}
		} else {
			require.Contains(t, string(report), "CUSTOM_MARKER")
		}
	}
}

func TestAuditDecisionEnvironmentEvidence(t *testing.T) {
	// A Python start-up file can trigger a critical check independently
	// of any advisory against the dependencies of this project.
	isolatePythonCheck(t, "")
	site := writeFakeVenv(t, t.TempDir(), "example", "1.0.0")
	require.NoError(t, os.WriteFile(filepath.Join(site, "local.pth"), []byte("import example\n"), 0o600))
	args := []string{"audit", site, "--workers", "1", "--format"}
	full, err := runReport(t, append(args, "json")...)
	require.NoError(t, err)
	var r AuditResult
	require.NoError(t, json.Unmarshal(full, &r))
	require.Len(t, r.Check.Findings, 1)
	require.Equal(t, incident.KindPthExecutable, r.Check.Findings[0].Kind)
	require.Equal(t, "stop", r.Triage.Decision)
	require.Equal(t, "blocked", r.Plan.TrustState)
	require.NotContains(t, r.Plan.Priority, "known_malicious_package")
	require.Contains(t, r.Plan.Priority, "findings_present")
	compact, err := runReport(t, append(args, "agent")...)
	require.NoError(t, err)
	checkDecisionProjection(t, compact, full, 0)
	report := readReport(t, "audit", site, "--workers", "1", "--no-color")
	require.Contains(t, report, "Triage: STOP")
	require.Contains(t, report, "local.pth")
	require.NotContains(t, report, "Known malicious dependency")
	require.NotContains(t, report, "Remove or replace")
}

func TestAuditDecisionPackageEvidence(t *testing.T) {
	r := stubAuditResult(t, 2, 0, 0, 0, 0, 0)
	r.Verdict.CheckCriticals = 2
	r.Check.Findings[0].Kind = incident.KindCachedPackage
	r.Check.Findings[1].Kind = incident.KindPthExecutable
	r.Triage = computeAuditTriage(r)
	require.Equal(t, "stop", r.Triage.Decision)
	require.False(t, hasTriageReason(r.Triage.Reasons, "known_malicious_package"))
	_, step := auditGuidance(r)
	require.NotContains(t, step, "replace")

	// A real package hit still takes priority if it comes after the cache hit.
	r.Check.Findings[1].Kind = incident.KindCompromisedPackage
	r.Triage = computeAuditTriage(r)
	requireTriageReason(t, r.Triage, "known_malicious_package")
	_, step = auditGuidance(r)
	require.Contains(t, step, "Remove or replace")
}

func TestAuditDecisionExplanationPriority(t *testing.T) {
	r := stubAuditResult(t, 0, 0, 0, 0, 0, 0)
	r.Triage.Decision = "review"
	r.Scan.Findings = []types.Finding{
		{RuleID: "ALREADY_REVIEWED", Severity: types.SeverityCritical, BaselineState: "baselined"},
		{RuleID: "CONTEXT_ONLY", Severity: types.SeverityHigh, DecisionImpact: rulemeta.DecisionImpactContext},
		{RuleID: "REVIEW_ME", Severity: types.SeverityMedium},
	}
	r.scanGateSet = true
	r.scanGate = r.Scan.Findings[1:]
	require.Equal(t, []string{"aguara explain REVIEW_ME"}, auditActionNextCommands(r))
	r.scanGate = r.Scan.Findings[1:2]
	require.Empty(t, auditActionNextCommands(r))
	r.scanGate = r.Scan.Findings[2:]
	r.Verdict.CheckCriticals = 1
	require.Empty(t, auditActionNextCommands(r))
	r.Verdict.CheckCriticals = 0
	for _, id := range []string{"--help", "TWO WORDS", "ID\nTEST", "TEAM;TEST", "$(test)", "`test`", "TEST/../OTHER"} {
		r.scanGate[0].RuleID = id
		require.Empty(t, auditActionNextCommands(r), id)
	}
}

func TestAuditDecisionNeverGrantsOnMissingHandoff(t *testing.T) {
	for _, state := range []string{"", "unknown", "review_only", "blocked"} {
		r := stubAuditResult(t, 0, 0, 0, 0, 0, 0)
		r.Complete = true
		r.Handoff.Status = state
		p := computeAuditActionPlan(r)
		require.NotEqual(t, "allowed", p.TrustState)
		require.False(t, p.CanExecuteProjectCode || p.CanInstallDependencies || p.CanEditFiles || p.CanRunCI || p.CanUseRepoAgentConfig)
		require.True(t, p.CanExplainFindings)
	}
	require.NotEqual(t, "allowed", computeAuditAgentHandoff(AuditTriage{}).Status)
	require.NotEqual(t, "allowed", computeAuditActionPlan(nil).TrustState)
	r := stubAuditResult(t, 0, 0, 0, 0, 0, 0)
	r.Complete = false
	r.Triage.Decision, r.Handoff.Status = "proceed", "allowed"
	p := computeAuditActionPlan(r)
	require.Equal(t, "blocked", p.TrustState)
	require.False(t, p.CanExecuteProjectCode || p.CanInstallDependencies || p.CanEditFiles || p.CanRunCI || p.CanUseRepoAgentConfig)
}

func TestAuditDecisionFirstScreen(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, tt := range []struct {
		name                    string
		files                   map[string]string
		decision, state, action string
	}{
		{"clean", map[string]string{"README.md": "# example"}, "PROCEED", "ALLOWED", ""},
		{"review", map[string]string{".claude/settings.json": `{"permissions":{"allow":["Bash(*)"]}}`}, "REVIEW", "REVIEW ONLY", "Next: aguara explain AGENTCFG_BROAD_ALLOW_001"},
		{"gap", map[string]string{"package.json": `{"dependencies":{"sample":"^1"}}`}, "REVIEW", "REVIEW ONLY", "Next: Generate or commit a lockfile"},
		{"critical package", map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/event-stream":{"version":"3.3.6"}}}`, ".claude/settings.json": `{"permissions":{"allow":["Bash(*)"]}}`}, "STOP", "BLOCKED", "Next: Remove or replace"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := readReport(t, "audit", projectWith(t, tt.files), "--workers", "1", "--no-color")
			top, _, ok := strings.Cut(report, "PACKAGE CHECK")
			require.True(t, ok)
			require.Contains(t, top, "Triage: "+tt.decision)
			require.Contains(t, top, "Agent handoff: "+tt.state)
			require.NotContains(t, report, "\x1b[")
			require.Equal(t, 1, strings.Count(report, "Triage: "))
			if tt.action != "" {
				require.Contains(t, top, tt.action)
				require.Equal(t, 1, strings.Count(report, "Next: "))
			} else {
				require.NotContains(t, report, "Next: ")
				require.LessOrEqual(t, strings.Count(report, "\n"), 16)
				require.Contains(t, report, "1 file scanned")
			}
			require.NotContains(t, report, "Blocked: Do not")
		})
	}
}
