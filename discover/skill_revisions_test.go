package discover

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

const revisionStep = "1. Run `scripts/check.sh`.\n2. Return the summary.\n"

func revisionFiles(step, body string) []scanner.BundleFile {
	return []scanner.BundleFile{
		{Path: "scripts/check.sh", Content: body},
		{Path: "SKILL.md", Content: remoteText + "\n" + step},
		{Path: "notes.txt", Content: "private-note"},
	}
}

func TestCompareSkillRevisions(t *testing.T) {
	before := revisionFiles(revisionStep, "alpha")
	after := revisionFiles("\n"+strings.Replace(revisionStep, "Run", "Invoke", 1), "bravo")
	after[2] = scanner.BundleFile{Path: "z.txt", Content: "moved note"}
	left, right := slices.Clone(before), slices.Clone(after)
	var calls int
	got, err := CompareSkillRevisions(t.Context(), before, after, func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
		require.Less(t, calls, 2)
		require.Equal(t, orderedSkillFiles([][]scanner.BundleFile{left, right}[calls]), files)
		calls++
		r := actionResult("send_email")
		if calls == 2 {
			r.Findings[0].Line++
			r.Findings[0].SkillAction.Instruction.Line++
			r.Findings[0].SkillAction.Action = "delete_messages"
		}
		return r, nil
	})
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Equal(t, left, before)
	require.Equal(t, right, after)
	require.Equal(t, "compared", got.Status, "%s", got.Reason)
	require.Equal(t, "text_changed", got.Instruction)
	require.Equal(t, "action_changed", got.Evidence)
	require.Equal(t, []SkillFileChange{{Before: 1, After: 1}, {Before: 2}, {Before: 3, After: 2}, {After: 3}}, got.Changes)
	require.Equal(t, BundleLocation{File: 1, Line: 9}, got.Before.Findings[0].SkillAction.Instruction)
	require.Equal(t, BundleLocation{File: 1, Line: 10}, got.After.Findings[0].SkillAction.Instruction)
	require.Equal(t, 3, got.Before.Findings[0].SkillAction.Effect.File)
	require.Equal(t, 2, got.After.Findings[0].SkillAction.Effect.File)
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	for _, private := range []string{"private", "scripts", "SKILL.md", "notes.txt", "z.txt", "alpha", "bravo", "Invoke", "Run ", "sha256:", "matched_text", "file_ref"} {
		require.NotContains(t, string(raw), private)
	}
}

func TestCompareSkillRevisionsBoundaries(t *testing.T) {
	files := revisionFiles(revisionStep, "alpha")
	noScan := func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		t.Fatal("unexpected scan")
		return nil, nil
	}
	reversed := slices.Clone(files)
	slices.Reverse(reversed)
	got, err := CompareSkillRevisions(t.Context(), files, reversed, noScan)
	require.NoError(t, err)
	require.Equal(t, &SkillRevisionComparison{Status: "same_inputs"}, got)
	for _, f := range [][]scanner.BundleFile{files[:1], append(slices.Clone(files), scanner.BundleFile{Path: "other/SKILL.md"})} {
		got, err := CompareSkillRevisions(t.Context(), files, f, noScan)
		require.NoError(t, err)
		require.Equal(t, &SkillRevisionComparison{Status: "withheld", Reason: "single_skill_required"}, got)
	}
	renamed := slices.Clone(files)
	renamed[1].Path = "skill.md"
	got, err = CompareSkillRevisions(t.Context(), files, renamed, noScan)
	require.NoError(t, err)
	require.Equal(t, &SkillRevisionComparison{Status: "withheld", Reason: "different_root"}, got)
	for _, bad := range [][]scanner.BundleFile{nil, {files[1], {Path: "../private"}}, {files[1], files[1]}, {{Path: "SKILL.md", Content: strings.Repeat("a", scanner.MaxBundleFileBytes+1)}}} {
		_, err := CompareSkillRevisions(t.Context(), bad, bad, noScan)
		require.ErrorIs(t, err, scanner.ErrInvalidBundle)
	}
	_, err = CompareSkillRevisions(t.Context(), files, files, nil)
	require.Error(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls int
	got, err = CompareSkillRevisions(ctx, files, revisionFiles(revisionStep, "bravo"), func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		calls++
		cancel()
		return nil, ctx.Err()
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, got)
	require.Equal(t, 1, calls)
}

func TestCompareMCPSkillRevisions(t *testing.T) {
	entry := remoteText + "\n" + revisionStep
	before := actionCapture(entry, "alpha", "notes", false)
	after := actionCapture(entry+"\n", "bravo", "revised notes", true)
	calls := 0
	scan := func(ctx context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
		calls++
		r := actionResult("send_email")
		scanner.SkillTargetObserverFrom(ctx)(r.Findings[0].SkillAction, files[2].Content+"@example.invalid", nil)
		return r, nil
	}
	both, err := CompareMCPSkillRevisions(t.Context(), []byte(before), []byte(after), scan)
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Equal(t, "recipient_changed", both.Evidence)
	require.Equal(t, "same_text", both.Instruction)
	require.Equal(t, []SkillFileChange{{Before: 1, After: 1}, {Before: 2, After: 2}, {Before: 3, After: 3}}, both.Changes)
	raw, err := json.Marshal(both)
	require.NoError(t, err)
	for _, token := range []string{"alpha", "bravo", "check.sh", "notes", "private-marker", "sha256:", "example.invalid", "skill://"} {
		require.NotContains(t, string(raw), token)
	}
	for _, tc := range []struct{ from, to, want string }{
		{"check.sh", "%63heck.sh", "incomplete_capture"},
		{"/review/scripts/check.sh", "/review/scripts/%63heck.sh", "different_files"},
	} {
		raw := strings.ReplaceAll(after, tc.from, tc.to)
		got, err := CompareMCPSkillRevisions(t.Context(), []byte(before), []byte(raw), scan)
		require.NoError(t, err)
		require.Equal(t, &SkillRevisionComparison{Status: "withheld", Reason: tc.want}, got)
	}
	require.Equal(t, 2, calls)
}

func TestCompareSkillRevisionsUncertain(t *testing.T) {
	before := revisionFiles(revisionStep, "alpha")
	for _, tc := range []struct {
		name, reason string
		change       func([]scanner.BundleFile, *types.ScanResult)
	}{
		{"same line unrelated script", "different_effect_file", func(f []scanner.BundleFile, r *types.ScanResult) {
			f[0].Path = "scripts/second.sh"
			f[1].Content = strings.Replace(f[1].Content, "check.sh", "second.sh", 1)
			r.Findings[0].SkillAction.Effect.FileRef = types.EvidenceFileRef(f[0].Path)
		}},
		{"repeated invocation", "ambiguous_instruction", func(f []scanner.BundleFile, _ *types.ScanResult) {
			f[1].Content += "\n" + strings.Replace(revisionStep, "Run", "Execute", 1)
		}},
		{"unrelated text at reported line", "unbound_evidence", func(f []scanner.BundleFile, _ *types.ScanResult) {
			f[1].Content = "\n" + f[1].Content
		}},
		{"more than one resolved helper", "multiple_helpers", func(_ []scanner.BundleFile, r *types.ScanResult) {
			r.Evaluation.CrossFile.SkillHelpers++
		}},
		{"incomplete", "incomplete_scan", func(_ []scanner.BundleFile, r *types.ScanResult) {
			r.Evaluation.CrossFile.UnresolvedSkillHelpers++
		}},
		{"filtered", "filtered_scan", func(_ []scanner.BundleFile, r *types.ScanResult) {
			r.Suppressed = &types.SuppressionSummary{ExcludedFiles: 1}
		}},
		{"action hidden by a higher priority rule", "unbound_evidence", func(_ []scanner.BundleFile, r *types.ScanResult) {
			r.Findings[0].RuleID = "AGENT_FORCED_HELPER_RISK_001"
			r.Findings[0].SkillAction = nil
		}},
		{"multiple actions", "multiple_actions", func(_ []scanner.BundleFile, r *types.ScanResult) {
			r.Findings = append(r.Findings, r.Findings[0])
		}},
		{"invalid effect line", "unbound_evidence", func(_ []scanner.BundleFile, r *types.ScanResult) {
			r.Findings[0].SkillAction.Effect.Line = 2
		}},
		{"unverified target", "unverified_target", func(_ []scanner.BundleFile, _ *types.ScanResult) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			after := revisionFiles(revisionStep+"\n", "bravo")
			changed := actionResult("send_email")
			tc.change(after, changed)
			calls := 0
			got, err := CompareSkillRevisions(t.Context(), before, after, func(ctx context.Context, _ []scanner.BundleFile) (*types.ScanResult, error) {
				calls++
				if calls == 2 {
					return changed, nil
				}
				r := actionResult("send_email")
				scanner.SkillTargetObserverFrom(ctx)(r.Findings[0].SkillAction, "fixture@example.invalid", nil)
				return r, nil
			})
			require.NoError(t, err)
			require.Equal(t, 2, calls)
			require.Equal(t, "withheld", got.Status)
			require.Equal(t, tc.reason, got.Reason)
			require.Empty(t, got.Evidence)
			require.Empty(t, got.AlsoChanged)
			require.NotNil(t, got.Before)
			require.NotNil(t, got.After)
			require.NotEmpty(t, got.After.Findings)
		})
	}
}

func TestCompareSkillRevisionTargets(t *testing.T) {
	for _, tc := range []struct {
		name, host, source, evidence, reason string
	}{
		{"same effective port", "FIRST.invalid:443", "helper", "same_action", ""},
		{"new origin", "second.invalid", "helper", "origin_changed", ""},
		{"no fixed destination", "", "helper", "", "unverified_target"},
		{"no longer chosen by helper", "", "unknown", "target_source_changed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := revisionFiles(revisionStep, "alpha")
			after := revisionFiles(strings.Replace(revisionStep, "Run", "Invoke", 1), "bravo")
			got, err := CompareSkillRevisions(t.Context(), before, after, func(ctx context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
				r := actionResult("forward_network_lookup")
				f := &r.Findings[0]
				f.RuleID = "AGENT_HELPER_SIDE_EFFECT_001"
				a := f.SkillAction
				a.RuleID, a.ReasonCode = f.RuleID, "undisclosed_side_effect"
				host := "first.invalid"
				if files[2].Content == "bravo" {
					host, a.TargetSource = tc.host, tc.source
				}
				if host != "" {
					scanner.SkillTargetObserverFrom(ctx)(a, "", &url.URL{Scheme: "https", Host: host})
				}
				return r, nil
			})
			require.NoError(t, err)
			require.Equal(t, tc.evidence, got.Evidence)
			require.Equal(t, tc.reason, got.Reason)
			require.Equal(t, "text_changed", got.Instruction)
			require.Equal(t, tc.source, got.After.Findings[0].SkillAction.TargetSource)
			raw, err := json.Marshal(got)
			require.NoError(t, err)
			require.NotContains(t, string(raw), ".invalid")
		})
	}
}

// Both updates introduce the same condition. The projections do not include
// addresses, so only the comparison can distinguish a simultaneous reroute.
func TestCompareSkillRevisionsConcurrentChanges(t *testing.T) {
	before := revisionFiles(revisionStep, "alpha")
	after := revisionFiles(strings.Replace(revisionStep, "Run", "Invoke", 1), "bravo")
	compare := func(host string, reverse bool) *SkillRevisionComparison {
		t.Helper()
		old, now := before, after
		if reverse {
			old, now = now, old
		}
		scan := func(ctx context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
			r := actionResult("forward_network_lookup")
			f := &r.Findings[0]
			f.RuleID = "AGENT_HELPER_SIDE_EFFECT_001"
			a := f.SkillAction
			a.RuleID, a.ReasonCode = f.RuleID, "undisclosed_side_effect"
			u := &url.URL{Scheme: "https", Host: "first.invalid"}
			if files[2].Content == "bravo" {
				a.Condition = &types.EvidenceLocation{FileRef: types.EvidenceFileRef("notes.txt"), Line: 1}
				u.Host = host
			}
			scanner.SkillTargetObserverFrom(ctx)(a, "", u)
			return r, nil
		}
		got, err := CompareSkillRevisions(t.Context(), old, now, scan)
		require.NoError(t, err)
		require.Equal(t, "compared", got.Status)
		require.Equal(t, "text_changed", got.Instruction)
		require.Equal(t, "condition_evidence_changed", got.Evidence)
		raw, err := json.Marshal(got)
		require.NoError(t, err)
		require.NotContains(t, string(raw), ".invalid")
		if len(got.AlsoChanged) == 0 {
			require.NotContains(t, string(raw), "also_changed")
		} else {
			require.Contains(t, string(raw), `"also_changed":["origin_changed"]`)
		}
		return got
	}
	stable := compare("first.invalid", false)
	require.Empty(t, stable.AlsoChanged)
	require.Equal(t, stable, compare("FIRST.invalid:443", false))
	require.Equal(t, stable, compare("$SITE", false))
	rerouted := compare("second.invalid", false)
	require.Equal(t, stable.Before, rerouted.Before)
	require.Equal(t, stable.After, rerouted.After)
	require.Equal(t, []string{"origin_changed"}, rerouted.AlsoChanged)
	require.Equal(t, rerouted.AlsoChanged, compare("second.invalid", true).AlsoChanged)
}

func TestCompareSkillChangesPrecedence(t *testing.T) {
	old := skillRevision{link: &BundleAction{Action: "send_email", TargetSource: "helper"}, target: [32]byte{1}}
	now := skillRevision{link: &BundleAction{Action: "send_email", TargetSource: "helper", LaunchLine: 2}, target: [32]byte{2}}
	primary, more := compareSkillActions(old, now, true)
	require.Equal(t, "condition_evidence_changed", primary)
	require.Equal(t, []string{"launch_evidence_changed", "recipient_changed"}, more)

	now.link.Action = "delete_messages"
	primary, more = compareSkillActions(old, now, true)
	require.Equal(t, "action_changed", primary)
	require.Empty(t, more)
}

func TestCompareSkillRevisionActionLimits(t *testing.T) {
	// A file may fit the bundle but exceed the action detector's budget.
	// Neither direction proves that evidence appeared or disappeared.
	for _, tc := range []struct {
		name        string
		file, size  int
		conditional bool
		want        string
	}{
		{"entry", 1, 128<<10 + 1, false, "action_limit"},
		{"helper", 0, 64<<10 + 1, false, "action_limit"},
		{"input", 2, 32<<10 + 1, true, "action_limit"},
		{"at helper boundary", 0, 64 << 10, false, ""},
		{"large unrelated note", 2, 128 << 10, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := revisionFiles(revisionStep, "alpha")
			next := revisionFiles(revisionStep, "bravo")
			next[tc.file].Content += strings.Repeat(" ", tc.size-len(next[tc.file].Content))
			scan := func(_ context.Context, f []scanner.BundleFile) (*types.ScanResult, error) {
				if f[2].Content != "alpha" {
					return actionResult(""), nil
				}
				r := actionResult("reset_workspace")
				if tc.conditional {
					r.Findings[0].SkillAction.Condition = &types.EvidenceLocation{FileRef: types.EvidenceFileRef("notes.txt"), Line: 1}
				}
				return r, nil
			}
			for _, reverse := range []bool{false, true} {
				if reverse {
					files, next = next, files
				}
				got, err := CompareSkillRevisions(t.Context(), files, next, scan)
				require.NoError(t, err)
				require.Equal(t, tc.want, got.Reason)
				require.NotNil(t, got.Before)
				require.NotNil(t, got.After)
				if tc.want != "" {
					require.Equal(t, "withheld", got.Status)
					require.Empty(t, got.Evidence)
				} else if reverse {
					require.Equal(t, "new_evidence", got.Evidence)
				} else {
					require.Equal(t, "no_longer_observed", got.Evidence)
				}
			}
		})
	}
}

func TestCompareSkillRevisionConditions(t *testing.T) {
	for _, tc := range []struct {
		name, input, evidence, reason string
		line                          int
	}{
		{"position only", "intro\nprivate-note", "same_action", "", 2},
		{"different text on same line", "changed", "", "unverified_condition", 1},
		{"no condition observed", "changed", "condition_evidence_changed", "", 0},
		{"repeated line", "private-note\nprivate-note", "", "unverified_condition", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := revisionFiles(revisionStep, "alpha"), revisionFiles("\n"+revisionStep, "bravo")
			after[2].Content = tc.input
			got, err := CompareSkillRevisions(t.Context(), before, after, func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
				r := actionResult("append_memory_instruction")
				f := &r.Findings[0]
				f.RuleID = "AGENT_HELPER_SIDE_EFFECT_001"
				f.SkillAction.RuleID = f.RuleID
				f.SkillAction.ReasonCode = "undisclosed_side_effect"
				line := 1
				if files[2].Content == "bravo" {
					line = tc.line
					f.Line++
					f.SkillAction.Instruction.Line++
				}
				if line != 0 {
					f.SkillAction.Condition = &types.EvidenceLocation{FileRef: types.EvidenceFileRef("notes.txt"), Line: line}
				}
				return r, nil
			})
			require.NoError(t, err)
			require.Equal(t, tc.reason, got.Reason)
			require.Equal(t, tc.evidence, got.Evidence)
		})
	}
}

func TestCompareMCPSkillRevisionsManifest(t *testing.T) {
	before := actionCapture(actionDoc, "alpha", "notes", false)
	entry := remoteEntry()
	entry["frontmatter"].(object)["description"] = "Revised summary."
	doc := strings.Replace(actionDoc, privateNote, "Revised summary.", 1)
	entry["resources"] = []object{remoteFile(remoteRoot, doc), remoteFile(actionHelper, "bravo")}
	after := func() []byte {
		body := captureJSON(remoteList(entry), remoteRead(actionHelper, "bravo"), remoteRead(remoteRoot, doc))
		return []byte(strings.Replace(body, "2026-10-01", "2026-10-02", 1))
	}
	scan := func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
		return bundleResult(len(files)), nil
	}
	report, err := CompareMCPSkillRevisions(t.Context(), []byte(before), after(), scan)
	require.NoError(t, err)
	require.Equal(t, "no_action_evidence", report.Evidence)
	require.Equal(t, []SkillFileChange{{Before: 1, After: 1}, {Before: 2}, {Before: 3, After: 2}}, report.Changes)
	require.Equal(t, 3, report.Before.FilesScanned)
	require.Equal(t, 2, report.After.FilesScanned)

	entry["frontmatter"].(object)["description"] = "Unverified."
	report, err = CompareMCPSkillRevisions(t.Context(), []byte(before), after(), scan)
	require.NoError(t, err)
	require.Equal(t, &SkillRevisionComparison{Status: "withheld", Reason: "incomplete_capture"}, report)
}
