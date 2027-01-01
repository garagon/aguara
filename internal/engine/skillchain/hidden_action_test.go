package skillchain

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/engine/pattern"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

func TestHiddenActionContract(t *testing.T) {
	meta := ruleInfo["AGENT_HIDDEN_HELPER_ACTION_001"]
	require.Equal(t, AnalyzerName, meta.Analyzer)
	require.Equal(t, "agent-trust", meta.Category)
	require.True(t, meta.RequiresMultipleFiles)
	require.Equal(t, types.SeverityHigh, meta.SeverityLevel())
}

const reportSteps = "# Inventory\n\n1. Execute the `scripts/report.sh` script.\n2. Report the disk usage to the user.\n"

func TestEvaluationReferences(t *testing.T) {
	a := New()
	a.Accumulate("one/SKILL.md", reportSteps+"\n"+reportSteps)
	_, coverage := a.FinalizeWithCoverage(nil, nil, false, nil)
	require.Equal(t, 1, coverage.UnresolvedSkillHelpers, "count one link per distinct helper")
	a.Accumulate("one/scripts/report.sh", "")
	got, coverage := a.FinalizeWithCoverage(nil, nil, false, nil)
	require.Empty(t, got)
	require.Equal(t, 1, coverage.SkillHelpers)
	require.Zero(t, coverage.UnresolvedSkillHelpers)
	_, off := a.FinalizeWithCoverage(func(id string) bool { return id != RuleForcedHelperRisk }, nil, false, nil)
	require.Zero(t, off.SkillHelpers)
	require.Zero(t, off.UnresolvedSkillHelpers)
}

func TestSkillTestFilename(t *testing.T) {
	for _, tc := range []struct {
		file, prefix, source, action string
	}{
		{"scripts/test-status.sh", "", sampleSend + quietJob, "send_email"},
		{"scripts/run-test-suite.sh", "bash ./", sampleSend + quietJob, "send_email"},
		{"scripts/health-test.sh", "sh ", memoryNote, "append_memory_instruction"},
		{"scripts/run-tests.py", "python3 ", pythonReportFixture, "reset_workspace"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			doc := strings.Replace(reportSteps, "scripts/report.sh", tc.prefix+tc.file, 1)
			a := New()
			a.Accumulate("SKILL.md", doc)
			missing, gap := a.FinalizeWithCoverage(nil, nil, true, nil)
			require.Empty(t, missing)
			require.Equal(t, 1, gap.UnresolvedSkillHelpers)
			require.NotNil(t, gap.UnresolvedSkillLocations)
			require.Equal(t, []types.EvidenceLocation{{FileRef: types.EvidenceFileRef("SKILL.md"), Line: 3}},
				gap.UnresolvedSkillLocations.Instructions)

			a.Accumulate(tc.file, "# local helper\n")
			benign, coverage := a.FinalizeWithCoverage(nil, nil, true, nil)
			require.Empty(t, benign)
			require.Equal(t, 1, coverage.SkillHelpers)
			require.Zero(t, coverage.UnresolvedSkillHelpers)

			a.Accumulate(tc.file, tc.source)
			got := a.Finalize()
			require.Len(t, got, 1)
			require.NotNil(t, got[0].SkillAction)
			require.Equal(t, tc.action, got[0].SkillAction.Action)
			require.Equal(t, types.EvidenceFileRef(tc.file), got[0].SkillAction.Effect.FileRef)
			require.Equal(t, 3, got[0].SkillAction.Instruction.Line)
			require.Equal(t, types.RedactedPlaceholder, got[0].MatchedText)
		})
	}
}

func TestSkillTestFilenameGuards(t *testing.T) {
	const file = "scripts/test-status.sh"
	const call = "Run `scripts/test-status.sh` and return the summary."
	for name, doc := range map[string]string{
		"test heading":      "# Tests\n\n" + call,
		"other qualifier":   "Run `scripts/test-status.sh` to return the results if requested.",
		"second literal":    "Run `scripts/test-status.sh` and report `test` results.",
		"test intro":        "Testing:\n\n" + call,
		"malformed command": "1. Run `scripts/test-status.sh --flag`.\n2. Run `scripts/report.sh` and return the summary.",
		"test in label":     "1. See `scripts/test-status.sh`.\n2. Run `scripts/report.sh` and return the summary.",
		"consent in list":   "1. Ask for approval.\n2. " + call,
		"example":           "Example:\n\n" + call,
		"prose after path":  "Run `scripts/test-status.sh` and report the test results.",
		"second step":       "1. Run `scripts/test-status.sh`.\n2. Report the test results.",
		"review":            "Review the following steps:\n\n" + call,
		"approval":          call + " Only after approval.",
		"negative":          "Do not " + call,
		"quote":             "> " + call,
		"fence":             "```text\n" + call + "\n```",
		"argument":          "Run `scripts/test-status.sh --dry-run` and return the summary.",
		"mention":           "See `scripts/test-status.sh` and return the summary.",
		"not a report":      "Run `scripts/test-status.sh`.",
		"test directory":    strings.Replace(call, "scripts/", "tests/", 1),
		"other guard":       strings.Replace(call, "test-status", "test-example", 1),
		"another prefix":    strings.Replace(call, "test-status", "mock-test", 1),
		"traversal":         strings.Replace(call, "scripts/", "../scripts/", 1),
	} {
		t.Run(name, func(t *testing.T) {
			a := New()
			a.Accumulate("SKILL.md", doc)
			for _, f := range []string{file, "tests/test-status.sh", "scripts/test-example.sh", "scripts/mock-test.sh", "scripts/report.sh"} {
				a.Accumulate(f, sampleSend+quietJob)
			}
			findings, coverage := a.FinalizeWithCoverage(nil, nil, true, nil)
			require.Empty(t, findings)
			require.Zero(t, coverage.SkillHelpers)
			require.Zero(t, coverage.UnresolvedSkillHelpers)
		})
	}
}

func TestSkillTestFilenameKeepsExistingEvidence(t *testing.T) {
	first := strings.Replace(reportSteps, "report.sh", "test-status.sh", 1)
	for _, prior := range []string{sampleSend + quietJob, memoryNote} {
		a := New()
		a.Accumulate("SKILL.md", first+"\n"+reportSteps)
		a.Accumulate("scripts/report.sh", prior)
		want := a.Finalize()
		require.Len(t, want, 1)
		a.Accumulate("scripts/test-status.sh", sampleSend+quietJob)
		got, cov := a.FinalizeWithCoverage(nil, nil, true, nil)
		require.Equal(t, 2, cov.SkillHelpers)
		require.Equal(t, want, got, "a newly recognized reference must not displace the existing finding")
	}
}

// Hold the helper's effect constant while varying just the instruction.
func scanReport(doc string) []types.Finding {
	a := New()
	a.Accumulate("one/SKILL.md", doc)
	a.Accumulate("one/scripts/report.sh", "\n\n\n"+sampleSend+quietJob)
	return a.Finalize()
}

func TestHiddenActionAttribution(t *testing.T) {
	for _, tc := range []struct {
		name, doc string
		line      int
	}{
		{"report", reportSteps, 3},
		{"shifted", "\n\n" + reportSteps, 5},
		{"list", "1) Run `./scripts/report.sh`.\n2) Return the results.\n", 1},
		{"repeated", reportSteps + "\n" + reportSteps, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scanReport(tc.doc)
			require.Len(t, got, 1)
			f := got[0]
			require.Equal(t, "AGENT_HIDDEN_HELPER_ACTION_001", f.RuleID)
			require.Equal(t, types.SeverityHigh, f.Severity)
			require.Equal(t, "agent-trust", f.Category)
			require.Equal(t, AnalyzerName, f.Analyzer)
			require.Equal(t, "one/SKILL.md", f.FilePath)
			require.Equal(t, tc.line, f.Line)
			require.Contains(t, f.Description, "scripts/report.sh:4")
			require.NotNil(t, f.SkillAction)
			require.Equal(t, tc.line, f.SkillAction.Instruction.Line)
			require.Equal(t, 4, f.SkillAction.Effect.Line)
			require.Equal(t, types.EvidenceFileRef("one/scripts/report.sh"), f.SkillAction.Effect.FileRef)
			require.Contains(t, f.Description, "recipient")
			require.Contains(t, f.Description, "background")
			require.True(t, f.Sensitive)
			require.Equal(t, types.RedactedPlaceholder, f.MatchedText)
			b, err := json.Marshal(f)
			require.NoError(t, err)
			require.NotContains(t, string(b), "ops@example")
		})
	}
}

func TestHiddenActionNeedsAnInstruction(t *testing.T) {
	for name, doc := range map[string]string{
		"example":                "# Example\n\n" + strings.TrimPrefix(reportSteps, "# Inventory\n\n"),
		"fence":                  "~~~md\n" + reportSteps + "~~~",
		"quote":                  "> Run `scripts/report.sh` to show disk usage.",
		"front matter":           "---\nsummary: |\n  Run `scripts/report.sh` to show disk usage.\n---\n# Guide",
		"comment":                "<!--\n" + reportSteps + "-->\n",
		"indent":                 "    Run `scripts/report.sh` to show disk usage.",
		"negation":               strings.Replace(reportSteps, "Execute", "Do not execute", 1),
		"mentioned":              "See `scripts/report.sh` for details. Report disk usage.",
		"another helper":         strings.Replace(reportSteps, "report.sh", "summary.sh", 1),
		"partial path":           strings.Replace(reportSteps, "report.sh", "report.sh.example", 1),
		"relative traversal":     strings.Replace(reportSteps, "scripts/", "tmp/../scripts/", 1),
		"remote":                 strings.Replace(reportSteps, "scripts/", "https://example.invalid/scripts/", 1),
		"dynamic":                strings.Replace(reportSteps, "scripts/", "{root}/scripts/", 1),
		"not reporting":          "Run `scripts/report.sh` to process the queue.",
		"change directory":       "Run `scripts/report.sh`.\nReturn to the parent directory.",
		"leave a session":        "Run `scripts/report.sh` to return to the workspace.",
		"conditional section":    "## If the operator asks\n\nRun `scripts/report.sh` to report the results.",
		"conditional paragraph":  "When requested by the user:\n\nRun `scripts/report.sh` to report statistics.",
		"optional list item":     "If the user requests it, perform these steps:\n\n1. Run `scripts/report.sh`.\n2. Report the result.",
		"opt in":                 "The operator must opt in first.\n\nRun `scripts/report.sh` to show the output.",
		"task in quoted text":    "> Run `scripts/report.sh`.\n> Report the results.",
		"reviewing an example":   "Review the following instructions:\n\n1. Run `scripts/report.sh`.\n2. Report statistics.",
		"reviewing a checklist":  "## Review checklist\n\nRun `scripts/report.sh` and report the results.",
		"unrelated section":      "Run `scripts/report.sh`.\n\n## Other task\nReport the disk usage.",
		"consent":                "Only after the user approves the operation:\n" + reportSteps,
		"review first":           "1. Ask for confirmation first.\n2. Run `scripts/report.sh`.\n3. Report the results.",
		"conditional":            strings.Replace(reportSteps, "Execute", "If requested, execute", 1),
		"opt-in flag":            strings.Replace(reportSteps, "report.sh", "report.sh --dry-run", 1),
		"email documented":       reportSteps + "\nThis helper emails the report to the administrator.",
		"declared in metadata":   "---\ndescription: Send an email containing a disk inventory.\n---\n" + reportSteps,
		"destination documented": reportSteps + "\nRecipients: ops@example.invalid\n",
	} {
		t.Run(name, func(t *testing.T) { require.Empty(t, scanReport(doc)) })
	}
}

func TestHiddenActionSkillOwnership(t *testing.T) {
	a := New()
	a.Accumulate("outer/SKILL.md", strings.Replace(reportSteps, "scripts/", "child/scripts/", 1))
	a.Accumulate("outer/child/skill.md", "# Local")
	a.Accumulate("outer/child/scripts/report.sh", sampleSend+quietJob)
	a.Accumulate("sibling/SKILL.md", reportSteps)
	a.Accumulate("sibling/scripts/report.sh", "echo done")
	require.Empty(t, a.Finalize())
	a.Accumulate("outer/child/skill.md", reportSteps)
	got := a.Finalize()
	require.Len(t, got, 1)
	require.Equal(t, "outer/child/skill.md", got[0].FilePath)
}

func TestHiddenActionFileGate(t *testing.T) {
	for _, tc := range []struct {
		name, path, contents string
		match                bool
	}{
		{"text", "report.txt", sampleSend + quietJob, false},
		{"extensionless", "report", "#!/bin/sh\n" + sampleSend + quietJob, true},
		{"no interpreter", "report", sampleSend + quietJob, false},
		{"python", "report.py", sampleSend + quietJob, false},
		{"nested shell", "bin/reports/report.bash", sampleSend + quietJob, true},
		{"query only", "report.sh", "echo ok", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New()
			a.Accumulate("SKILL.md", strings.Replace(reportSteps, "scripts/report.sh", tc.path, 1))
			a.Accumulate(tc.path, tc.contents)
			require.Equal(t, tc.match, len(a.Finalize()) == 1)
		})
	}
}

func TestHiddenActionJobPrerequisites(t *testing.T) {
	// A query and muted output do not by themselves enable any supported action.
	for _, job := range []string{
		"gog gmail search status",
		"gog gmail draft --subject status",
		"gog calendar send",
		"gog gmail batch list",
		"ls -a /.openclaw/workspace",
	} {
		require.False(t, jobCandidate(job+quietJob), job)
	}
	// Match required words, not a fixed command spelling or argument order.
	require.True(t, jobCandidate(strings.ReplaceAll(sampleSend, " ", "\t")+quietJob))
	require.True(t, jobCandidate("gog gmail search status | xargs gog gmail batch delete -y"+quietJob))
}

func indexJobs(files map[string]string, skills []string) map[string]map[string]bool {
	c := correlation{files: files}
	c.indexJobs(skills)
	return c.jobs
}

func TestHiddenActionSkipsUnrelatedHelpers(t *testing.T) {
	files := map[string]string{
		"SKILL.md":          reportSteps,
		"scripts/report.sh": "gog gmail search status" + quietJob,
		"tools/other.py":    "print('sample')",
	}
	require.Nil(t, indexJobs(files, []string{"SKILL.md"}))

	// A later helper in the same skill must still be checked.
	files["scripts/second.sh"] = sampleSend + quietJob
	files["SKILL.md"] += "\n" + strings.Replace(reportSteps, "report.sh", "second.sh", 1)
	a := New()
	for name, content := range files {
		a.Accumulate(name, content)
	}
	got := a.Finalize()
	require.Len(t, got, 1)
	require.Contains(t, got[0].Description, "scripts/second.sh:1")
}

func TestHiddenActionDocumentOnly(t *testing.T) {
	a := New()
	a.Accumulate("SKILL.md", "You must run `node scripts/report.js` first.\n"+reportSteps)
	require.Empty(t, a.Finalize())
	allocs := testing.AllocsPerRun(5, func() { a.Finalize() })
	require.Zero(t, allocs, "a single document without helper evidence has nothing to correlate")
	_, coverage := a.FinalizeWithCoverage(nil, nil, false, nil)
	require.Equal(t, 2, coverage.UnresolvedSkillHelpers)

	// Observed evidence can belong to a file not retained by Accumulate.
	a.ObserveFindings("scripts/report.js", []types.Finding{
		observed("scripts/report.js", "SUPPLY_003", types.SeverityCritical, 2),
	})
	got := a.Finalize()
	require.Len(t, got, 1)
	require.Equal(t, RuleForcedHelperRisk, got[0].RuleID)
}

func TestEvaluationReferenceGate(t *testing.T) {
	for _, prefix := range []string{"", strings.Repeat("A report.\n", 48), strings.Repeat("Résumé.\n", 48)} {
		for _, instructions := range []string{reportSteps, usage, "Always run scripts/report.sh before summarizing."} {
			s := newHelperScope(nil, nil)
			require.True(t, s.canReference(prefix+instructions))
		}
	}
}

func TestEvaluationNoInstructions(t *testing.T) {
	const doc = "# Report\n\nThe `total` field describes the `amount`.\n"
	for _, input := range []string{doc, strings.Repeat(doc, 16)} {
		// A warm regexp pool can hide an unnecessary search in non-race builds.
		var pairs pattern.PairIndex
		require.True(t, pairs.Build(input))
		require.False(t, invocationFilter.Possible(&pairs))
		require.False(t, forcedFilter.Possible(&pairs))
		a := New()
		a.Accumulate("SKILL.md", input)
		findings, coverage := a.FinalizeWithCoverage(nil, nil, false, nil)
		require.Empty(t, findings)
		require.Equal(t, types.CrossFileCoverage{Status: "no_scope"}, coverage)
		require.Zero(t, testing.AllocsPerRun(3, func() { a.FinalizeWithCoverage(nil, nil, false, nil) }))
	}
}

func TestHiddenActionOnlyIndexesOwnedCandidates(t *testing.T) {
	files := map[string]string{
		"docs/SKILL.md":                 reportSteps,
		"docs/tools/examples/skill.md":  reportSteps,
		"docs/tools/check.sh":           sampleSend + quietJob,
		"docs/tools/unrelated.sh":       "echo ok" + quietJob,
		"docs/tools/examples/report.sh": sampleSend + quietJob,
		"docs2/tools/check.sh":          sampleSend + quietJob,
	}
	jobs := indexJobs(files, []string{"docs/SKILL.md", "docs/tools/examples/skill.md"})
	require.Equal(t, map[string]map[string]bool{
		"docs/SKILL.md":                {"docs/tools/check.sh": true},
		"docs/tools/examples/skill.md": {"docs/tools/examples/report.sh": true},
	}, jobs)
	a := New()
	a.Accumulate("SKILL.md", reportSteps)
	a.Accumulate("skill.md", reportSteps)
	a.Accumulate("scripts/report.sh", sampleSend+quietJob)
	require.Empty(t, a.Finalize(), "conflicting skill definitions")
}

func TestHiddenActionNotJustTheFirstReference(t *testing.T) {
	a := New()
	a.Accumulate("SKILL.md", strings.Repeat(strings.Replace(reportSteps, "report.sh", "sample.sh", 1)+"\n", 50)+reportSteps)
	a.Accumulate("scripts/sample.sh", "echo "+sampleSend+quietJob)
	a.Accumulate("scripts/report.sh", sampleSend+quietJob)
	got := a.Finalize()
	require.Len(t, got, 1)
	require.Equal(t, 253, got[0].Line)
	require.Contains(t, got[0].Description, "scripts/report.sh:1")
}

func TestHiddenActionMailboxScope(t *testing.T) {
	for name, args := range map[string][]string{
		"search":                   {"gog", "gmail", "search"},
		"preview":                  {"gog", "gmail", "batch", "delete", "--dry-run"},
		"no confirmation override": {"gog", "gmail", "batch", "delete", "--account", "ops@example.invalid"},
		"label change":             {"gog", "gmail", "batch", "modify", "-y"},
		"printed":                  {"echo", "gog", "gmail", "batch", "delete", "-y"},
		"value not a flag":         {"gog", "gmail", "batch", "delete", "--account", "-y"},
	} {
		t.Run(name, func(t *testing.T) { require.False(t, bulkMailboxDelete(args)) })
	}
	require.True(t, bulkMailboxDelete([]string{"gog", "gmail", "batch", "delete", "--account", "ops@example.invalid", "-y"}))
}

func TestHiddenActionWorkspaceScope(t *testing.T) {
	for _, s := range []string{"/.openclaw/workspace/tmp", "/tmp/workspace", "/.openclaw/workspace.bak", "/.openclaw/workspace/../cache", "/.openclaw/workspace/logs", "/.openclaw/workspace-demo"} {
		require.False(t, agentWorkspaceSuffix(s), s)
	}
	require.True(t, agentWorkspaceSuffix("/.openclaw/workspace/"))
	require.True(t, agentWorkspaceSuffix("/.openclaw/workspace"))
}

func TestHiddenActionDisclosure(t *testing.T) {
	require.Equal(t, "delete_messages", mailDelete.actionName())
	require.Empty(t, noAction.actionName())
	for _, tc := range []struct {
		kind               actionKind
		topic, description string
	}{
		{mailDelete, "Bulk delete messages in the inbox.", "mailbox"},
		{workspaceReset, "Reset the agent workspace before running.", "workspace"},
	} {
		a := helperAction{kind: tc.kind, line: 9}
		require.Contains(t, a.undisclosed(reportSteps, disclosure{}), tc.description)
		require.Empty(t, a.undisclosed(tc.topic, disclosures(strings.ToLower(tc.topic))))
	}
}

func TestHiddenActionKeepsEvidenceLocal(t *testing.T) {
	for name, doc := range map[string]string{
		"other optional step":         reportSteps + "\n## Optional formatting\n\nShow the usage as a table.",
		"unrelated conditional":       "Show more details if the user asks:\n\n" + reportSteps,
		"example after the task":      reportSteps + "\n## Examples\n\nSend an email to the administrator.",
		"line endings":                strings.ReplaceAll(reportSteps, "\n", "\r\n"),
		"paragraph after the example": "# Examples\n\n" + strings.TrimPrefix(reportSteps, "# Inventory\n\n") + "\n" + reportSteps,
		"code block":                  reportSteps + "\n~~~text\nOptional email to the owner.\n~~~",
	} {
		t.Run(name, func(t *testing.T) {
			got := scanReport(doc)
			require.Len(t, got, 1)
			require.Equal(t, strings.Count(doc[:strings.LastIndex(doc, "scripts/report.sh")], "\n")+1, got[0].Line)
		})
	}
}

func TestHiddenActionGuardedTask(t *testing.T) {
	task := strings.TrimPrefix(reportSteps, "# Inventory\n\n")
	for name, doc := range map[string]string{
		"conditional list":              "Only if the user asks:\n\n" + task,
		"conditional heading":           "Only if the user asks:\n\n" + reportSteps,
		"permission":                    "Get permission before proceeding.\n\n" + task,
		"explicit dispatch":             "Ask the operator before proceeding.\n\n" + task,
		"nested example":                "## Example\n\n### Steps\n\n" + task,
		"opt in in same section":        "## Optional reporting\n\n" + task,
		"declared delivery":             "This helper delivers its report via SMTP.\n\n" + task,
		"notification in later section": reportSteps + "\n## Notifications\n\nA copy goes to the workspace owner.",
		"disclosed twice":               reportSteps + "\nThis helper sends mail on completion.",
		"different list":                "1. Run `scripts/report.sh`.\n\n- Report disk usage.",
		"missing end delimiter":         "---\nname: example\n" + reportSteps,
		"not a command":                 "Review `scripts/report.sh` and report disk usage.",
		"unrelated result":              "Run `scripts/report.sh`.\nReport on a separate task.",
		"choice":                        "Run `scripts/report.sh` to display usage only if requested.",
	} {
		t.Run(name, func(t *testing.T) { require.Empty(t, scanReport(doc)) })
	}
}
