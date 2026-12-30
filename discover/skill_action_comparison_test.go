package discover

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

const (
	actionDoc    = remoteText + "\nReview the summary.\nCheck the total.\n"
	actionHelper = "skill://private-marker/review/scripts/check.sh"
	actionRule   = "AGENT_HIDDEN_HELPER_ACTION_001"
)

func actionCapture(doc, helper, note string, later bool) string {
	entry := remoteEntry()
	files := []object{remoteFile(remoteRoot, doc), remoteFile(actionHelper, helper), remoteFile(notesURI, note)}
	reads := []string{remoteRead(remoteRoot, doc), remoteRead(actionHelper, helper), remoteRead(notesURI, note)}
	// Order is deliberately different on the wire. The stable position of
	// the helper is 3, not its position in either message array.
	if later {
		files[0], files[1] = files[1], files[0]
		reads[0], reads[1] = reads[1], reads[0]
	}
	entry["resources"] = files
	body := captureJSON(append([]string{remoteList(entry)}, reads...)...)
	if later {
		body = strings.Replace(body, "2026-10-01", "2026-10-02", 1)
	}
	return body
}

func compareActions(t *testing.T, old, now string, scan SkillBundleScanner) *MCPSkillActionComparison {
	t.Helper()
	report, err := CompareMCPSkillActions(t.Context(), []byte(old), []byte(now), scan)
	require.NoError(t, err)
	require.NotNil(t, report)
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	for _, token := range []string{privateNote, "never-print", "alpha", "bravo", "skill://", "sha256:", "SKILL.md", "check.sh", "notes.txt", "matched_text", "file_ref", "Read the notes"} {
		require.NotContains(t, string(raw), token)
	}
	return report
}

func TestCompareMCPSkillActionsBinding(t *testing.T) {
	before := actionCapture(actionDoc, "alpha", "stable", false)
	after := actionCapture(actionDoc, "bravo", "stable", true)
	replace := func(doc, from, to string) string {
		require.Contains(t, doc, from)
		return strings.ReplaceAll(doc, from, to)
	}
	dropRead := func(doc string) string {
		var data object
		require.NoError(t, json.Unmarshal([]byte(doc), &data))
		data["messages"] = data["messages"].([]any)[:6]
		b, err := json.Marshal(data)
		require.NoError(t, err)
		return string(b)
	}
	newRoot := replace(after, "skill://private-marker/", "skill://new/")
	entry := remoteEntry()
	entry["resources"] = "dynamic"
	other := remoteEntry()
	other["uri"] = "skill://private-marker/other/SKILL.md"
	other["frontmatter"].(object)["name"] = "other"
	other["resources"] = "dynamic"
	get := instructionPair("skills/get", object{"uri": remoteRoot}, object{"skill": entry})
	discovery := discoveryPair(object{"resources": object{}, "extensions": object{"io.modelcontextprotocol/skills": object{}}})
	withDiscovery := func(body, pair string) string {
		return strings.Replace(body, `"messages":[`, `"messages":[`+pair+",", 1)
	}
	prior := withDiscovery(before, discovery)
	for _, tc := range []struct{ name, a, b, reason string }{
		{"different server", before, replace(after, "wiki", "other"), "context_mismatch"},
		{"different profile", before, replace(after, "reader", "editor"), "context_mismatch"},
		{"different scope", before, replace(after, "project-a", "project-b"), "context_mismatch"},
		{"different client", before, replace(after, "codex", "other"), "context_mismatch"},
		{"different transport", before, replace(after, `"scope"`, `"transport":"stdio","scope"`), "context_mismatch"},
		{"same instant", before, replace(after, "10-02", "10-01"), "capture_order"},
		{"reversed", after, before, "capture_order"},
		{"same name new URI", before, newRoot, "different_root"},
		{"renamed file", before, replace(after, "check.sh", "other.sh"), "different_files"},
		{"same decoded path", before, replace(after, "check.sh", "%63heck.sh"), "different_files"},
		{"different step text", before, actionCapture(actionDoc+"More.", "bravo", "stable", true), "entry_changed"},
		{"line endings", before, actionCapture(strings.ReplaceAll(actionDoc, "\r\n", "\n"), "bravo", "stable", true), "entry_changed"},
		{"two changed files", before, actionCapture(actionDoc, "bravo", "changed", true), "multiple_file_changes"},
		{"partial baseline", dropRead(before), after, "missing_reads"},
		{"partial current", before, dropRead(after), "missing_reads"},
		{"wrong hash", before, replace(after, "bravo", "alpha"), "incomplete_capture"},
		{"wrong size", replace(before, "alpha", "longer"), after, "incomplete_capture"},
		{"capability mismatch", before, replace(after, `clientCapabilities":{}`, `clientCapabilities":{"roots":{}}`), "different_client_capabilities"},
		{"mixed capabilities", before, strings.Replace(after, `clientCapabilities":{}`, `clientCapabilities":{"roots":{}}`, 1), "different_client_capabilities"},
		{"resumed list", before, strings.Replace(after, `"params":{`, `"params":{"requestState":"never-print",`, 1), "request_state"},
		{"resumed discovery", prior, withDiscovery(after, replace(discovery, `"params":{`, `"params":{"requestState":null,`)), "request_state"},
		{"missing discovery", prior, after, "missing_discovery"},
		{"server guidance changed", prior, withDiscovery(after, replace(discovery, privateNote, "other")), "discovery_changed"},
		{"discovery client", before, withDiscovery(after, replace(discovery, `clientCapabilities":{}`, `clientCapabilities":{"roots":{}}`)), "different_client_capabilities"},
		{"resumed read", replace(before, `"method":"resources/read","params":{`, `"method":"resources/read","params":{"inputResponses":{},`), after, "request_state"},
		{"direct lookup", captureJSON(get), after, "listing_required"},
		{"dynamic", captureJSON(remoteList(entry)), after, "dynamic"},
		{"two Skills", captureJSON(remoteList(entry, other)), after, "single_skill_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			noScan := func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
				t.Fatal("unbound input reached the scanner")
				return nil, nil
			}
			got := compareActions(t, tc.a, tc.b, noScan)
			require.Equal(t, &MCPSkillActionComparison{Status: "withheld", Reason: tc.reason}, got)
			switch tc.reason {
			case "entry_changed", "multiple_file_changes", "different_files":
				// Whole revisions may change paths, entry text and file count.
				// URI aliases have a separate revision test.
			default:
				change, err := CompareMCPSkillRevisions(t.Context(), []byte(tc.a), []byte(tc.b), noScan)
				require.NoError(t, err)
				require.Equal(t, &SkillRevisionComparison{Status: "withheld", Reason: tc.reason}, change)
			}
		})
	}
}

func actionResult(action string) *types.ScanResult {
	r := bundleResult(3)
	r.Evaluation.CrossFile.Status = "evaluated"
	r.Evaluation.CrossFile.SkillHelpers = 1
	if action != "" {
		r.Findings = []types.Finding{{
			RuleID: actionRule, FilePath: "SKILL.md", Line: 9, Severity: types.SeverityHigh, MatchedText: "never-print",
			SkillAction: &types.SkillActionEvidence{
				RuleID: actionRule, ReasonCode: "undisclosed_background_action", Action: action, TargetSource: "helper",
				Instruction: types.EvidenceLocation{FileRef: types.EvidenceFileRef("SKILL.md"), Line: 9},
				Effect:      types.EvidenceLocation{FileRef: types.EvidenceFileRef("scripts/check.sh"), Line: 1},
			},
		}}
	}
	return r
}

func TestCompareMCPSkillActionsEvidence(t *testing.T) {
	before := actionCapture(actionDoc, "alpha\nsecond", "stable", false)
	after := actionCapture(actionDoc, "bravo\nsecond", "stable", true)
	same := actionCapture(actionDoc, "alpha\nsecond", "stable", true)
	unchanged := compareActions(t, before, same, func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		t.Fatal("unchanged inputs should not be scanned")
		return nil, nil
	})
	require.Equal(t, &MCPSkillActionComparison{Status: "same_inputs"}, unchanged)

	const mail = "send_email"
	for _, tc := range []struct {
		name, old, now, want string
		edit                 func(*types.SkillActionEvidence)
	}{
		{"new evidence", "", mail, "new_evidence", nil},
		{"changed class", mail, "delete_messages", "action_changed", nil},
		{"line only", mail, mail, "same_action", func(a *types.SkillActionEvidence) { a.Effect.Line++ }},
		{"no longer seen", mail, "", "no_longer_observed", nil},
		{"no evidence", "", "", "no_action_evidence", nil},
		{"target attribution", mail, mail, "target_source_changed", func(a *types.SkillActionEvidence) { a.TargetSource = "unknown" }},
		{"input branch", mail, mail, "condition_evidence_changed", func(a *types.SkillActionEvidence) {
			a.Condition = &types.EvidenceLocation{FileRef: types.EvidenceFileRef("notes.txt"), Line: 1}
		}},
		{"background launch", mail, mail, "launch_evidence_changed", func(a *types.SkillActionEvidence) { a.LaunchLine = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			got := compareActions(t, before, after, func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
				require.Len(t, files, 3)
				require.Equal(t, []string{"alpha\nsecond", "bravo\nsecond"}[n], files[2].Content)
				r := actionResult([]string{tc.old, tc.now}[n])
				if n == 1 && tc.edit != nil {
					tc.edit(r.Findings[0].SkillAction)
				}
				n++
				return r, nil
			})
			require.Equal(t, 2, n)
			require.Equal(t, "compared", got.Status)
			require.Empty(t, got.Reason)
			require.Equal(t, tc.want, got.Evidence)
			require.Equal(t, 3, got.ChangedFile)
			for i, side := range []*SkillBundleScan{got.Before, got.After} {
				require.NotNil(t, side)
				require.Equal(t, "scanned", side.Status)
				want := []string{tc.old, tc.now}[i]
				if want == "" {
					require.Empty(t, side.Findings)
				} else {
					require.Len(t, side.Findings, 1)
					require.Equal(t, want, side.Findings[0].SkillAction.Action)
					require.Equal(t, got.ChangedFile, side.Findings[0].SkillAction.Effect.File)
				}
			}
		})
	}
}

func TestCompareMCPSkillActionsOrigin(t *testing.T) {
	before := actionCapture(actionDoc, "alpha", "stable", false)
	after := actionCapture(actionDoc, "bravo", "stable", true)
	original := &url.URL{Scheme: "https", Host: "first.invalid", Path: "/report"}
	for _, tc := range []struct {
		name string
		next *url.URL
		want string
	}{
		{"host", &url.URL{Scheme: "https", Host: "second.invalid"}, "origin_changed"},
		{"scheme", &url.URL{Scheme: "http", Host: "first.invalid"}, "origin_changed"},
		{"port", &url.URL{Scheme: "https", Host: "first.invalid:8443"}, "origin_changed"},
		{"case and default port", &url.URL{Scheme: "https", Host: "FIRST.invalid:443"}, "same_action"},
		{"absolute name", &url.URL{Scheme: "https", Host: "first.invalid.:443"}, "same_action"},
		{"path only", &url.URL{Scheme: "https", Host: "first.invalid", Path: "/other"}, "same_action"},
		{"query and fragment", &url.URL{Scheme: "https", Host: "first.invalid", RawQuery: "page=2", Fragment: "index"}, "same_action"},
		{"unknown", nil, "same_action"},
		{"variable", &url.URL{Scheme: "https", Host: "$SITE"}, "same_action"},
		{"missing host", &url.URL{Scheme: "https", Host: ":443"}, "same_action"},
		{"empty label", &url.URL{Scheme: "https", Host: "second..invalid"}, "same_action"},
		{"invalid port zero", &url.URL{Scheme: "https", Host: "second.invalid:0"}, "same_action"},
		{"ambiguous host", &url.URL{Scheme: "https", Host: "second*.invalid"}, "same_action"},
		{"invalid port", &url.URL{Scheme: "https", Host: "second.invalid:65536"}, "same_action"},
		{"non HTTP", &url.URL{Scheme: "file", Host: "second.invalid"}, "same_action"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := func(ctx context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
				r := actionResult("forward_network_lookup")
				f := &r.Findings[0]
				f.RuleID = "AGENT_HELPER_SIDE_EFFECT_001"
				f.SkillAction.RuleID = f.RuleID
				f.SkillAction.ReasonCode = "undisclosed_side_effect"
				u := original
				if files[2].Content == "bravo" {
					u = tc.next
				}
				if u != nil {
					scanner.SkillTargetObserverFrom(ctx)(f.SkillAction, "", u)
				}
				return r, nil
			}
			got := compareActions(t, before, after, scan)
			require.Equal(t, "compared", got.Status)
			require.Equal(t, tc.want, got.Evidence)
			files := func(body string) []scanner.BundleFile {
				return []scanner.BundleFile{{Path: "notes.txt", Content: "stable"},
					{Path: "scripts/check.sh", Content: body}, {Path: "SKILL.md", Content: actionDoc}}
			}
			local, err := CompareSkillBundles(t.Context(), files("alpha"), files("bravo"), scan)
			require.NoError(t, err)
			require.Equal(t, got, local)
			raw, err := json.Marshal(got)
			require.NoError(t, err)
			require.NotContains(t, string(raw), ".invalid")
		})
	}
}

func TestCompareMCPSkillActionsUnboundTarget(t *testing.T) {
	before := actionCapture(actionDoc, "alpha", "stable", false)
	after := actionCapture(actionDoc, "bravo", "stable", true)
	for _, tc := range []string{"unrelated", "ambiguous", "configurable"} {
		t.Run(tc, func(t *testing.T) {
			got := compareActions(t, before, after, func(ctx context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
				r := actionResult("send_email")
				a := r.Findings[0].SkillAction
				observe := scanner.SkillTargetObserverFrom(ctx)
				switch tc {
				case "unrelated":
					other := *a
					a = &other
				case "ambiguous":
					observe(a, "other@example.invalid", nil)
				case "configurable":
					a.TargetSource = "unknown"
				}
				observe(a, files[2].Content+"@example.invalid", nil)
				return r, nil
			})
			require.Equal(t, "same_action", got.Evidence)
		})
	}
}

func TestCompareMCPSkillActionsGrouped(t *testing.T) {
	before := actionCapture(actionDoc, "alpha", "stable", false)
	after := actionCapture(actionDoc, "bravo", "stable", true)
	got := compareActions(t, before, after, func(ctx context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
		r := actionResult("send_email")
		r.Suppressed = &types.SuppressionSummary{Deduplicated: 1}
		scanner.SkillTargetObserverFrom(ctx)(r.Findings[0].SkillAction, files[2].Content+"@example.invalid", nil)
		r.Findings[0].RuleID = "OTHER_001"
		r.Findings[0].AlsoMatched = []types.MergedFinding{{RuleID: actionRule, Severity: types.SeverityHigh}}
		return r, nil
	})
	require.Equal(t, "recipient_changed", got.Evidence)
	require.Len(t, got.After.Findings, 2)
	for _, f := range got.After.Findings {
		require.Equal(t, f.RuleID == actionRule, f.SkillAction != nil)
	}
}

func TestCompareMCPSkillActionsUnrelatedEdit(t *testing.T) {
	before := actionCapture(actionDoc, "alpha", "note", false)
	after := actionCapture(actionDoc, "alpha", "edited", true)
	got := compareActions(t, before, after, func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		return actionResult("send_email"), nil
	})
	require.Equal(t, 2, got.ChangedFile)
	require.Equal(t, "withheld", got.Status)
	require.Equal(t, "different_effect_file", got.Reason)
	require.Empty(t, got.Evidence)
	for _, side := range []*SkillBundleScan{got.Before, got.After} {
		require.Len(t, side.Findings, 1)
		require.Equal(t, 3, side.Findings[0].SkillAction.Effect.File)
	}
}

func TestCompareMCPSkillActionsLocations(t *testing.T) {
	before := actionCapture(actionDoc, "alpha\nnext", "input\nsecond", false)
	after := actionCapture(actionDoc, "bravo\nnext", "input\nsecond", true)
	for _, tc := range []struct {
		name, want string
		condition  string
	}{
		{"helper lines moved", "same_action", "scripts/check.sh"},
		{"different input line", "condition_evidence_changed", "notes.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			got := compareActions(t, before, after, func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
				r := actionResult("send_email")
				a := r.Findings[0].SkillAction
				n++
				a.LaunchLine = n
				a.Effect.Line = n
				a.Condition = &types.EvidenceLocation{FileRef: types.EvidenceFileRef(tc.condition), Line: n}
				return r, nil
			})
			require.Equal(t, tc.want, got.Evidence)
			require.Equal(t, 1, got.Before.Findings[0].SkillAction.LaunchLine)
			require.Equal(t, 2, got.After.Findings[0].SkillAction.LaunchLine)
		})
	}
}

func TestCompareMCPSkillActionsGaps(t *testing.T) {
	before := actionCapture(actionDoc, "alpha", "stable", false)
	after := actionCapture(actionDoc, "bravo", "stable", true)
	for _, tc := range []struct {
		name, reason string
		edit         func(*types.ScanResult)
	}{
		{"unresolved", "incomplete_scan", func(r *types.ScanResult) { r.Evaluation.CrossFile.UnresolvedSkillHelpers++ }},
		{"incomplete", "incomplete_scan", func(r *types.ScanResult) { r.Incomplete = true }},
		{"filtered", "filtered_scan", func(r *types.ScanResult) { r.Suppressed = &types.SuppressionSummary{BelowMinSeverity: 1} }},
		{"invalid condition", "unbound_evidence", func(r *types.ScanResult) {
			r.Findings[0].SkillAction.Condition = &types.EvidenceLocation{FileRef: types.EvidenceFileRef("notes.txt"), Line: 2}
		}},
		{"unrecognized origin", "unbound_evidence", func(r *types.ScanResult) {
			r.Findings[0].RuleID = "OTHER_001"
			r.Findings[0].SkillAction.RuleID = "OTHER_001"
		}},
		{"no helper", "unbound_evidence", func(r *types.ScanResult) { r.Evaluation.CrossFile.SkillHelpers = 0 }},
		{"missing evidence", "unbound_evidence", func(r *types.ScanResult) { r.Findings[0].SkillAction = nil }},
		{"higher priority", "unbound_evidence", func(r *types.ScanResult) {
			r.Findings[0].RuleID = "AGENT_FORCED_HELPER_RISK_001"
			r.Findings[0].SkillAction = nil
		}},
		{"unrelated file", "different_effect_file", func(r *types.ScanResult) {
			r.Findings[0].SkillAction.Effect.FileRef = types.EvidenceFileRef("notes.txt")
		}},
		{"invalid effect", "unbound_evidence", func(r *types.ScanResult) { r.Findings[0].SkillAction.Effect.Line++ }},
		{"invalid launch", "unbound_evidence", func(r *types.ScanResult) { r.Findings[0].SkillAction.LaunchLine = 2 }},
		{"different step", "different_step", func(r *types.ScanResult) {
			r.Findings[0].Line++
			r.Findings[0].SkillAction.Instruction.Line++
		}},
		{"ambiguous", "multiple_actions", func(r *types.ScanResult) { r.Findings = append(r.Findings, r.Findings[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			got := compareActions(t, before, after, func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
				r := actionResult("send_email")
				n++
				if n == 2 {
					tc.edit(r)
				}
				return r, nil
			})
			require.Equal(t, "withheld", got.Status)
			require.Equal(t, tc.reason, got.Reason)
			require.Empty(t, got.Evidence)
			require.Len(t, got.Before.Findings, 1)
			require.NotEmpty(t, got.After.Findings)
		})
	}
}

func TestCompareMCPSkillActionsErrors(t *testing.T) {
	a := []byte(actionCapture(actionDoc, "alpha", "stable", false))
	b := []byte(actionCapture(actionDoc, "bravo", "stable", true))
	fail := func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		t.Fatal("unexpected scan")
		return nil, nil
	}
	for _, bad := range [][]byte{nil, []byte("{"), []byte(`{"client":"never-print","client":"bad"}`), make([]byte, MaxMCPCaptureBytes+1)} {
		report, err := CompareMCPSkillActions(t.Context(), a, bad, fail)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "never-print")
		require.Nil(t, report)
	}
	_, err := CompareMCPSkillActions(t.Context(), a, b, nil)
	require.Error(t, err)
	_, err = CompareMCPSkillActions(t.Context(), []byte(captureJSON(listRequest, firstResult)), []byte("{"), fail)
	require.Error(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := 0
	out, err := CompareMCPSkillActions(ctx, a, b, func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		n++
		cancel()
		return nil, ctx.Err()
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, out)
	require.Equal(t, 1, n)
	n = 0
	report := compareActions(t, string(a), string(b), func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		n++
		if n == 1 {
			return nil, errors.New("never-print")
		}
		return actionResult("send_email"), nil
	})
	require.Equal(t, "incomplete_scan", report.Reason)
	require.Empty(t, report.Evidence)
	require.Len(t, report.After.Findings, 1)

	n = 0
	partial := compareActions(t, string(a), string(b), func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		n++
		if n == 1 {
			return nil, &scanner.IncompleteError{Result: actionResult("send_email")}
		}
		return actionResult("delete_messages"), nil
	})
	require.Equal(t, "withheld", partial.Status)
	require.Equal(t, "incomplete_scan", partial.Reason)
	require.Empty(t, partial.Evidence)
	require.Equal(t, "incomplete", partial.Before.Status)
	require.Equal(t, "scanned", partial.After.Status)
	require.Equal(t, "send_email", partial.Before.Findings[0].SkillAction.Action)
	require.Equal(t, "delete_messages", partial.After.Findings[0].SkillAction.Action)
}
