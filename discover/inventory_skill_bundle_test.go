package discover

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

const notesURI = "skill://private-marker/review/notes.txt"

func bundleResult(n int) *types.ScanResult {
	return &types.ScanResult{FilesScanned: n, Evaluation: &types.EvaluationCoverage{CrossFile: types.CrossFileCoverage{Status: "no_scope"}}}
}

func TestReviewMCPSkillBundles(t *testing.T) {
	const helper = "skill://private-marker/review/bin/check.sh"
	const content = "# private-marker\r\n"
	entry := remoteEntry()
	entry["resources"] = []object{remoteFile(notesURI, "A note."), remoteFile(helper, content), remoteFile(remoteRoot, remoteText)}
	read := instructionPair("resources/read", object{"uri": helper}, object{"contents": []object{
		{"uri": helper, "blob": base64.StdEncoding.EncodeToString([]byte(content))},
	}})
	get := instructionPair("skills/get", object{"uri": remoteRoot}, object{"skill": entry})
	for _, first := range []string{remoteList(entry), get} {
		body := captureJSON(first, read, remoteRead(remoteRoot, remoteText), remoteRead(notesURI, "A note."), read)
		calls := 0
		report, err := ReviewMCPSkillBundles(t.Context(), []byte(body), func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
			calls++
			require.Equal(t, []scanner.BundleFile{
				{Path: "SKILL.md", Content: remoteText},
				{Path: "bin/check.sh", Content: content},
				{Path: "notes.txt", Content: "A note."},
			}, files)
			res := bundleResult(len(files))
			res.Evaluation.CrossFile.Status = "evaluated"
			res.Evaluation.CrossFile.SkillHelpers = 1
			res.Findings = []types.Finding{{
				RuleID: "TEST_001", Severity: 3, FilePath: "bin/check.sh", Line: 1,
				Description: privateNote, MatchedText: content, AlsoMatched: []types.MergedFinding{{RuleID: "TEST_002", Severity: 2}},
			}}
			return res, nil
		})
		require.NoError(t, err)
		require.Equal(t, 1, calls)
		require.False(t, report.Partial)
		s := report.Instructions.Skills[0]
		require.Equal(t, first != get, s.Listed)
		require.Nil(t, s.Scan)
		require.Equal(t, 3, s.VerifiedFiles)
		require.NotNil(t, s.Bundle)
		require.Equal(t, "scanned", s.Bundle.Status)
		require.Equal(t, 3, s.Bundle.FilesScanned)
		require.Equal(t, 1, s.Bundle.SkillHelpers)
		require.Len(t, s.Bundle.Findings, 2)
		require.Equal(t, 2, s.Bundle.Findings[0].File)
		require.Equal(t, "TEST_002", s.Bundle.Findings[1].RuleID)
		raw, err := json.Marshal(report)
		require.NoError(t, err)
		for _, token := range []string{privateNote, "sha256:", "skill://", "check.sh", "notes.txt", "A note.", "matched_text"} {
			require.NotContains(t, string(raw), token)
		}
	}
}

func TestReviewMCPSkillBundlesRejectUnbound(t *testing.T) {
	root := remoteRead(remoteRoot, remoteText)
	note := remoteRead(notesURI, "A note.")
	list := remoteList(remoteEntry())
	dynamic := remoteEntry()
	dynamic["resources"] = "dynamic"
	withPath := func(path string) string {
		entry := remoteEntry()
		uri := strings.TrimSuffix(remoteRoot, "SKILL.md") + path
		entry["resources"] = []object{remoteFile(remoteRoot, remoteText), remoteFile(notesURI, "A note."), remoteFile(uri, "x")}
		return captureJSON(remoteList(entry), root, note, remoteRead(uri, "x"))
	}
	for _, tc := range []struct{ name, body, status string }{
		{"listing only", captureJSON(list), "missing_reads"},
		{"no helper", captureJSON(list, root), "missing_reads"},
		{"no root", captureJSON(list, note), "missing_reads"},
		{"header only", captureJSON(remoteList(dynamic), root), "dynamic"},
		{"conflicting read", captureJSON(list, root, note, remoteRead(notesURI, "X note."), note), "incomplete_capture"},
		{"unrelated read", captureJSON(list, root, note, remoteRead(notesURI+".bak", "A note.")), "incomplete_capture"},
		{"mixed clients", captureJSON(list, root, strings.Replace(note, `clientCapabilities":{}`, `clientCapabilities":{"roots":{}}`, 1)), "incomplete_capture"},
		{"alias", withPath("Notes.txt"), "ambiguous"},
		{"encoded duplicate", withPath("%6Eotes.txt"), "ambiguous"},
		{"overlong relative name", withPath(strings.Repeat("d/", 520) + "index"), "ambiguous"},
		{"nested entry", withPath("sub/SKILL.md"), "ambiguous"},
		{"path collision", withPath("notes.txt/data"), "ambiguous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := ReviewMCPSkillBundles(t.Context(), []byte(tc.body), func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
				t.Fatal("unbound bundle reached the scanner")
				return nil, nil
			})
			require.NoError(t, err)
			require.True(t, out.Partial)
			require.NotEmpty(t, out.Instructions.Issues)
			require.Equal(t, tc.status, out.Instructions.Skills[0].Bundle.Status)
			require.Zero(t, out.Instructions.Skills[0].Bundle.FilesScanned)
		})
	}
}

func TestReviewMCPSkillBundlesIsolation(t *testing.T) {
	const child = "skill://private-marker/review/check/SKILL.md"
	const childText = "---\nname: check\ndescription: private-marker\n---\n"
	nested := object{"uri": child, "frontmatter": object{"name": "check", "description": privateNote}, "resources": []object{remoteFile(child, childText)}}
	for _, tc := range []struct{ name, rel, want string }{
		{"below other root", "check/data", "ambiguous"},
		{"encoded child", "%63heck/data", "ambiguous"},
		{"case alias of child", "Check/data", "ambiguous"},
		{"case alias in parent", "CHECK/data", "ambiguous"},
		{"sibling", "checker/data", "scanned"},
		{"same relative name", "other/SKILL.md", "ambiguous"},
		{"canonical space", "two%20words.txt", "scanned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := strings.TrimSuffix(remoteRoot, "SKILL.md") + tc.rel
			entry := remoteEntry()
			entry["resources"] = []object{remoteFile(remoteRoot, remoteText), remoteFile(file, "example")}
			data := captureJSON(remoteList(entry, nested), remoteRead(file, "example"), remoteRead(child, childText), remoteRead(remoteRoot, remoteText))
			count := 0
			out, err := ReviewMCPSkillBundles(t.Context(), []byte(data), func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
				count++
				if files[0].Content == childText {
					require.Len(t, files, 1)
				} else {
					require.Equal(t, "scanned", tc.want)
					require.Len(t, files, 2)
					require.Equal(t, strings.ReplaceAll(tc.rel, "%20", " "), files[1].Path)
				}
				return bundleResult(len(files)), nil
			})
			require.NoError(t, err)
			require.Equal(t, tc.want != "scanned", out.Partial)
			rows := out.Instructions.Skills
			require.Equal(t, "scanned", rows[0].Bundle.Status)
			require.Equal(t, tc.want, rows[1].Bundle.Status)
			if out.Partial {
				require.Equal(t, 1, count)
			} else {
				require.Equal(t, 2, count)
			}
		})
	}
	parent := remoteEntry()
	parent["resources"] = []object{remoteFile(remoteRoot, remoteText), remoteFile(child, childText)}
	shared := captureJSON(remoteList(parent, nested), remoteRead(remoteRoot, remoteText), remoteRead(child, childText))
	r, err := ReviewMCPSkillBundles(t.Context(), []byte(shared), func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		t.Fatal("resource shared by two manifests")
		return nil, nil
	})
	require.NoError(t, err)
	require.True(t, r.Partial)
	for _, s := range r.Instructions.Skills {
		require.Equal(t, "ambiguous", s.Bundle.Status)
	}
}

func TestReviewMCPSkillBundlesEvidence(t *testing.T) {
	data := []byte(captureJSON(remoteList(remoteEntry()), remoteRead(remoteRoot, remoteText), remoteRead(notesURI, "A note.")))
	loc := func(name string, line int) types.EvidenceLocation {
		return types.EvidenceLocation{FileRef: types.EvidenceFileRef(name), Line: line}
	}
	for _, tc := range []string{"merged", "orphan", "wrong instruction", "other condition", "outside helper"} {
		t.Run(tc, func(t *testing.T) {
			out, err := ReviewMCPSkillBundles(t.Context(), data, func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
				r := bundleResult(2)
				condition := loc("notes.txt", 1)
				a := &types.SkillActionEvidence{RuleID: "TEST_002", ReasonCode: "undisclosed_side_effect", Action: "send_email", TargetSource: "helper",
					Instruction: loc("SKILL.md", 7), Effect: loc("notes.txt", 1), Condition: &condition, LaunchLine: 1}
				switch tc {
				case "orphan":
					a.RuleID = "UNRELATED"
				case "wrong instruction":
					a.Instruction.Line = 6
				case "other condition":
					condition = loc("not-in-this-skill", 1)
				case "outside helper":
					a.Effect = loc("another", 1)
				}
				r.Findings = []types.Finding{{RuleID: "CMDEXEC_013", FilePath: "SKILL.md", Line: 7, Severity: 3, SkillAction: a, AlsoMatched: []types.MergedFinding{{RuleID: "TEST_002", Severity: 2}}}}
				return r, nil
			})
			require.NoError(t, err)
			require.Equal(t, tc != "merged", out.Partial)
			fs := out.Instructions.Skills[0].Bundle.Findings
			require.Len(t, fs, 2)
			require.Nil(t, fs[0].SkillAction)
			require.Equal(t, "context", fs[0].DecisionImpact)
			require.Equal(t, "review", fs[1].DecisionImpact)
			if tc == "merged" {
				a := fs[1].SkillAction
				require.NotNil(t, a)
				require.Equal(t, BundleLocation{File: 1, Line: 7}, a.Instruction)
				require.Equal(t, BundleLocation{File: 2, Line: 1}, a.Effect)
				require.Equal(t, &a.Effect, a.Condition)
				require.Equal(t, 1, a.LaunchLine)
			} else {
				require.Nil(t, fs[1].SkillAction)
			}
		})
	}
}

func TestReviewMCPSkillBundlesOrder(t *testing.T) {
	data := []byte(captureJSON(remoteList(remoteEntry()), remoteRead(remoteRoot, remoteText), remoteRead(notesURI, "A note.")))
	for _, total := range []int{3, maxSkillFindings, maxSkillFindings + 1} {
		t.Run(fmt.Sprint(total), func(t *testing.T) {
			review := func(merged bool) []SkillBundleFinding {
				report, err := ReviewMCPSkillBundles(t.Context(), data, func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
					res := bundleResult(len(files))
					top := types.Finding{RuleID: "TOP_001", Severity: 4, FilePath: "SKILL.md", Line: 1}
					low := types.Finding{RuleID: "LOW_001", Severity: 1, FilePath: "SKILL.md", Line: 1}
					if merged {
						top.AlsoMatched = []types.MergedFinding{{RuleID: low.RuleID, Severity: low.Severity}}
					}
					res.Findings = append(res.Findings, top)
					for i := range total - 2 {
						res.Findings = append(res.Findings, types.Finding{
							RuleID: fmt.Sprintf("HIGH_%03d", i), Severity: 3, FilePath: "notes.txt", Line: 1,
						})
					}
					if !merged {
						res.Findings = append(res.Findings, low)
					}
					return res, nil
				})
				require.NoError(t, err)
				require.Equal(t, total > maxSkillFindings, report.Partial)
				if report.Partial {
					require.Contains(t, report.Instructions.Issues, "skill_findings_limit")
				}
				return report.Instructions.Skills[0].Bundle.Findings
			}
			plain, grouped := review(false), review(true)
			require.Len(t, grouped, min(total, maxSkillFindings))
			require.Equal(t, "TOP_001", grouped[0].RuleID)
			require.Equal(t, "HIGH_000", grouped[1].RuleID)
			if total > maxSkillFindings {
				require.Equal(t, 3, grouped[maxSkillFindings-1].Severity)
			}
			require.Equal(t, plain, grouped)
		})
	}
}

func TestReviewMCPSkillBundlesPartial(t *testing.T) {
	data := []byte(captureJSON(remoteList(remoteEntry()), remoteRead(remoteRoot, remoteText), remoteRead(notesURI, "A note.")))
	for _, tc := range []string{"failure", "skipped", "unresolved", "uncounted", "unknown coverage", "too many", "unknown file"} {
		t.Run(tc, func(t *testing.T) {
			report, err := ReviewMCPSkillBundles(t.Context(), data, func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
				res := bundleResult(2)
				f := types.Finding{RuleID: "TEST_001", Severity: 3, FilePath: "SKILL.md", Line: 1}
				res.Findings = []types.Finding{f}
				switch tc {
				case "failure":
					return nil, &scanner.IncompleteError{Result: res}
				case "skipped":
					res.FilesScanned--
				case "unresolved":
					res.Evaluation.CrossFile.UnresolvedSkillHelpers = 1
					res.Evaluation.CrossFile.UnresolvedSkillLocations = &types.SkillHelperLocations{
						Instructions: []types.EvidenceLocation{{FileRef: types.EvidenceFileRef("SKILL.md"), Line: 1}},
					}
				case "uncounted":
					res.Evaluation = nil
				case "unknown coverage":
					res.Evaluation.CrossFile.Status = ""
				case "too many":
					for range maxSkillFindings {
						res.Findings = append(res.Findings, f)
					}
				case "unknown file":
					f.FilePath = "not-supplied"
					res.Findings = append(res.Findings, f)
				}
				return res, nil
			})
			require.NoError(t, err)
			require.True(t, report.Partial)
			b := report.Instructions.Skills[0].Bundle
			require.Equal(t, "incomplete", b.Status)
			if tc == "unresolved" {
				raw, err := json.Marshal(b)
				require.NoError(t, err)
				require.Equal(t, 1, b.UnresolvedSkillHelpers)
				require.NotContains(t, string(raw), "unresolved_skill_locations")
				require.NotContains(t, string(raw), types.EvidenceFileRef("SKILL.md"))
			}
			n := 1
			if tc == "too many" {
				n = maxSkillFindings
			}
			require.Len(t, b.Findings, n)
			require.Equal(t, "TEST_001", b.Findings[0].RuleID)
		})
	}
	out, err := ReviewMCPSkillBundles(t.Context(), data, func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		return nil, errors.New(privateNote)
	})
	require.NoError(t, err)
	require.True(t, out.Partial)
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	require.NotContains(t, string(raw), privateNote)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out, err = ReviewMCPSkillBundles(ctx, data, func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		cancel()
		return bundleResult(2), nil
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, out)
}

func TestReviewMCPSkillBundlesLimits(t *testing.T) {
	scan := func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
		return bundleResult(len(files)), nil
	}
	_, err := ReviewMCPSkillBundles(t.Context(), []byte(captureJSON(listRequest, firstResult)), scan)
	require.Error(t, err)
	_, err = ReviewMCPSkillBundles(t.Context(), make([]byte, MaxMCPCaptureBytes+1), scan)
	require.Error(t, err)
	_, err = ReviewMCPSkillBundles(t.Context(), []byte(captureJSON(remoteList())), nil)
	require.Error(t, err)
	for _, tc := range []struct{ count, size, want int }{
		{1, maxSkillScanBytes, 1}, {1, maxSkillScanBytes + 1, 0}, {5, maxSkillScanBytes, 4}, {17, 100, 16},
	} {
		var entries []object
		pairs := []string{""}
		for i := range tc.count {
			name := fmt.Sprintf("review-%02d", tc.count-i)
			uri := "skill://host/" + name + "/SKILL.md"
			root := "---\nname: " + name + "\ndescription: text\n---\n"
			body := root + strings.Repeat("a", tc.size-len(root))
			entries = append(entries, object{"uri": uri, "frontmatter": object{"name": name, "description": "text"}, "resources": []object{remoteFile(uri, body)}})
			pairs = append(pairs, remoteRead(uri, body))
		}
		pairs[0] = remoteList(entries...)
		data := []byte(captureJSON(pairs...))
		out, err := ReviewMCPSkillBundles(t.Context(), data, scan)
		require.NoError(t, err)
		require.Equal(t, tc.want < tc.count, out.Partial)
		for i, s := range out.Instructions.Skills {
			if i < tc.want {
				require.Equal(t, "scanned", s.Bundle.Status)
			} else {
				require.Equal(t, "limit", s.Bundle.Status)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = ReviewMCPSkillBundles(ctx, data, scan)
		require.ErrorIs(t, err, context.Canceled)
	}
}

func TestReviewMCPSkillBundlesBudgetIsolation(t *testing.T) {
	const last = "skill://private-marker/summary/SKILL.md"
	const text = "---\nname: summary\ndescription: summary\n---\n"
	next := object{"uri": last, "frontmatter": object{"name": "summary", "description": "summary"}, "resources": []object{remoteFile(last, text)}}
	for _, tc := range []struct {
		files, bytes int
		first, last  string
	}{
		{40, 0, "scanned", "scanned"},
		{41, 0, "limit", "scanned"},
		{2, maxCaptureScanBytes - len(remoteText), "scanned", "limit"},
		{2, maxCaptureScanBytes - len(remoteText) + 1, "limit", "scanned"},
	} {
		entry := remoteEntry()
		resources := []object{remoteFile(remoteRoot, remoteText)}
		pairs := []string{"", remoteRead(last, text), remoteRead(remoteRoot, remoteText)}
		for i := 1; i < tc.files; i++ {
			uri := fmt.Sprintf("%s-%d", notesURI, i)
			data := strings.Repeat("x", tc.bytes)
			resources = append(resources, remoteFile(uri, data))
			pairs = append(pairs, remoteRead(uri, data))
		}
		entry["resources"] = resources
		pairs[0] = remoteList(next, entry)
		out, err := ReviewMCPSkillBundles(t.Context(), []byte(captureJSON(pairs...)), func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
			if files[0].Content == remoteText {
				require.Equal(t, "scanned", tc.first)
				require.Len(t, files, tc.files)
			} else {
				require.Equal(t, "scanned", tc.last)
				require.Equal(t, text, files[0].Content)
			}
			return bundleResult(len(files)), nil
		})
		require.NoError(t, err)
		require.Equal(t, tc.first == "limit" || tc.last == "limit", out.Partial)
		require.Len(t, out.Instructions.Skills, 2)
		require.Equal(t, tc.first, out.Instructions.Skills[0].Bundle.Status)
		require.Equal(t, tc.last, out.Instructions.Skills[1].Bundle.Status)
	}
}
