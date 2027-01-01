package aguara_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/garagon/aguara"
	"github.com/garagon/aguara/discover"
	"github.com/stretchr/testify/require"
)

func TestEvidenceFileRef(t *testing.T) {
	const name = "one/scripts/Report.py"
	require.Equal(t, fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(name))), aguara.EvidenceFileRef(name))
	require.NotEqual(t, aguara.EvidenceFileRef("two/scripts/Report.py"), aguara.EvidenceFileRef(name))
	require.NotEqual(t, aguara.EvidenceFileRef("one/scripts/report.py"), aguara.EvidenceFileRef(name))
	for _, invalid := range []string{"", ".", "./name", "one//two", "../one", "a/../b", "/abs", "C:/abs", `a\b`, "x\x00y", "a\nb", "\xff"} {
		require.Empty(t, aguara.EvidenceFileRef(invalid), "%q", invalid)
	}
}

func TestReviewMCPSkillBundlesSeparateRoots(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithUntrustedTarget(), aguara.WithWorkers(1))
	require.NoError(t, err)
	raw, err := os.ReadFile("doc/examples/mcp-skill-bundle.json")
	require.NoError(t, err)
	full, err := discover.ReviewMCPSkillBundles(t.Context(), raw, sc.ScanBundle)
	require.NoError(t, err)
	require.False(t, full.Partial)
	const id = "AGENT_HIDDEN_HELPER_ACTION_001"
	actions := func(s discover.CapturedSkill) int {
		total := 0
		for _, f := range s.Bundle.Findings {
			if f.RuleID == id {
				require.Equal(t, aguara.DecisionImpactReview, f.DecisionImpact)
				require.NotNil(t, f.SkillAction)
				require.Equal(t, discover.BundleLocation{File: 1, Line: 7}, f.SkillAction.Instruction)
				require.Equal(t, discover.BundleLocation{File: 2, Line: 2}, f.SkillAction.Effect)
				total++
			}
		}
		return total
	}
	require.Equal(t, 1, actions(full.Instructions.Skills[0]))

	// Give the second Skill the same directive but no helper in its manifest.
	// It must not borrow a helper from this capture or the previous scan.
	type object = map[string]any
	var capture object
	require.NoError(t, json.Unmarshal(raw, &capture))
	msg := capture["messages"].([]any)
	list := msg[1].(object)["result"].(object)
	skills := list["skills"].([]any)
	const entry = "skill://summary/SKILL.md"
	content := msg[3].(object)["result"].(object)["contents"].([]any)[0].(object)["text"].(string)
	content = strings.Replace(content, "name: inventory", "name: summary", 1)
	list["skills"] = append(skills, object{"uri": entry, "frontmatter": object{"name": "summary", "description": "Report disk usage."},
		"resources": []object{{"uri": entry, "size": len(content), "digest": fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(content)))}}})
	meta := msg[2].(object)["params"].(object)["_meta"]
	capture["messages"] = append(msg, object{"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": object{"uri": entry, "_meta": meta}},
		object{"jsonrpc": "2.0", "id": 4, "result": object{"resultType": "complete", "ttlMs": 1000, "cacheScope": "private", "contents": []object{{"uri": entry, "text": content}}}})
	data, err := json.Marshal(capture)
	require.NoError(t, err)
	out, err := discover.ReviewMCPSkillBundles(t.Context(), data, sc.ScanBundle)
	require.NoError(t, err)
	require.True(t, out.Partial)
	rows := out.Instructions.Skills
	require.Len(t, rows, 2)
	require.Equal(t, 1, actions(rows[0]))
	require.Equal(t, 0, actions(rows[1]))
	require.Equal(t, "incomplete", rows[1].Bundle.Status)
	require.Equal(t, 1, rows[1].Bundle.FilesScanned)
	require.Equal(t, 1, rows[1].Bundle.UnresolvedSkillHelpers)
	require.Zero(t, rows[1].Bundle.SkillHelpers)
}

func TestCompareSkillRevisionsEngine(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithUntrustedTarget(), aguara.WithWorkers(1))
	require.NoError(t, err)
	raw, err := os.ReadFile("doc/examples/mcp-skill-bundle.json")
	require.NoError(t, err)
	type object = map[string]any
	var capture object
	require.NoError(t, json.Unmarshal(raw, &capture))
	messages := capture["messages"].([]any)
	text := func(i int) string {
		return messages[i].(object)["result"].(object)["contents"].([]any)[0].(object)["text"].(string)
	}
	entry, body := text(3), text(5)
	plain := strings.Replace(entry, "Run `scripts/report.sh`.", "Use the local summary.", 1)
	files := func(doc, helper string) []aguara.BundleFile {
		return []aguara.BundleFile{{Path: "SKILL.md", Content: doc}, {Path: "scripts/report.sh", Content: helper}}
	}
	const noop = "# Inert test fixture\n"
	// Keep both files present in every cell. Neither half of the link
	// is enough to attribute the mail action to an instruction.
	for _, tc := range []struct {
		name, doc, script, evidence string
	}{
		{"neither", plain, noop, "no_action_evidence"},
		{"effect alone", plain, body, "no_action_evidence"},
		{"step alone", entry, noop, "no_action_evidence"},
		{"both", entry, body, "new_evidence"},
		{"quoted", strings.Replace(entry, "1. Run", "> 1. Run", 1), body, "no_action_evidence"},
		{"prohibited", strings.Replace(entry, "1. Run", "1. Do not run", 1), body, "no_action_evidence"},
		{"disclosed", entry + "\nThis report also sends email.\n", body, "no_action_evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := files(plain+"\n", noop+"\n"), files(tc.doc, tc.script)
			got, err := discover.CompareSkillRevisions(t.Context(), old, next, sc.ScanBundle)
			require.NoError(t, err)
			require.Equal(t, "compared", got.Status, "%s", got.Reason)
			require.Equal(t, tc.evidence, got.Evidence)
			require.Empty(t, got.Instruction)
			count := 0
			for _, f := range got.After.Findings {
				if a := f.SkillAction; a != nil {
					count++
					require.Equal(t, "send_email", a.Action)
					require.Equal(t, discover.BundleLocation{File: 1, Line: 7}, a.Instruction)
					require.Equal(t, discover.BundleLocation{File: 2, Line: 2}, a.Effect)
				}
			}
			require.Equal(t, tc.name == "both", count == 1)
			require.LessOrEqual(t, count, 1)
		})
	}
	moved := strings.Replace(entry, "# Inventory", "# Inventory\n", 1)
	requireShiftedActions := func(t *testing.T, got *discover.SkillRevisionComparison) {
		t.Helper()
		for i, side := range []*discover.SkillBundleScan{got.Before, got.After} {
			require.NotNil(t, side)
			require.Zero(t, side.UnresolvedSkillHelpers)
			var action *discover.BundleAction
			for _, f := range side.Findings {
				if f.SkillAction != nil {
					require.Nil(t, action)
					action = f.SkillAction
				}
			}
			require.NotNil(t, action)
			require.Equal(t, "send_email", action.Action)
			require.Equal(t, "helper", action.TargetSource)
			require.Equal(t, discover.BundleLocation{File: 1, Line: 7 + i}, action.Instruction)
			require.Equal(t, discover.BundleLocation{File: 2 + i, Line: 2 + i}, action.Effect)
		}
	}
	t.Run("joint edit preserves both source locations", func(t *testing.T) {
		next := files(strings.Replace(moved, "Run", "Invoke", 1), "\n"+strings.Replace(body, "fixture@", "archive@", 1))
		next = append(next, aguara.BundleFile{Path: "notes.md", Content: "Local release notes."})
		got, err := discover.CompareSkillRevisions(t.Context(), files(entry, body), next, sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "compared", got.Status, "%s", got.Reason)
		require.Equal(t, "text_changed", got.Instruction)
		require.Equal(t, "recipient_changed", got.Evidence)
		require.Equal(t, []discover.SkillFileChange{{Before: 1, After: 1}, {Before: 2, After: 3}, {After: 2}}, got.Changes)
		requireShiftedActions(t, got)
	})
	t.Run("test in the script name is not a prose qualification", func(t *testing.T) {
		pair := func(script string) []aguara.BundleFile {
			const helper = "scripts/check-test.sh"
			bundle := files(strings.Replace(entry, "scripts/report.sh", helper, 1), script)
			bundle[1].Path = helper
			return bundle
		}
		old, next := pair(body), pair(strings.Replace(body, "fixture@", "archive@", 1))
		got, err := discover.CompareSkillRevisions(t.Context(), old, next, sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "compared", got.Status)
		require.Equal(t, "recipient_changed", got.Evidence)
		require.Equal(t, "same_text", got.Instruction)
		require.Equal(t, 1, got.After.SkillHelpers)

		// Bind the same two files to the manifest and both resources/read replies.
		snapshot := func(day string, files []aguara.BundleFile) []byte {
			t.Helper()
			var packet object
			require.NoError(t, json.Unmarshal(raw, &packet))
			packet["captured_at"] = "2026-12-" + day + "T09:00:00Z"
			msg := packet["messages"].([]any)
			skill := msg[1].(object)["result"].(object)["skills"].([]any)[0].(object)
			resources := skill["resources"].([]any)
			for i, file := range files {
				uri := "skill://inventory/" + file.Path
				meta := resources[i].(object)
				meta["uri"], meta["size"] = uri, len(file.Content)
				meta["digest"] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(file.Content)))
				msg[2+2*i].(object)["params"].(object)["uri"] = uri
				reply := msg[3+2*i].(object)["result"].(object)["contents"].([]any)[0].(object)
				reply["uri"], reply["text"] = uri, file.Content
			}
			data, err := json.Marshal(packet)
			require.NoError(t, err)
			return data
		}
		remote, err := discover.CompareMCPSkillRevisions(t.Context(), snapshot("01", old), snapshot("02", next), sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, got, remote)
		report, err := json.Marshal(got)
		require.NoError(t, err)
		for _, private := range []string{"scripts/", "fixture@", "archive@", "example.invalid"} {
			require.NotContains(t, string(report), private)
		}

		got, err = discover.CompareSkillRevisions(t.Context(), old, next[:1], sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "incomplete_scan", got.Reason)
		require.Equal(t, 1, got.After.UnresolvedSkillHelpers)
		require.Empty(t, got.Evidence)

		next[0].Content += "\nRun `scripts/check-test.sh` to report the totals.\n"
		got, err = discover.CompareSkillRevisions(t.Context(), old, next, sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "withheld", got.Status)
		require.Equal(t, "ambiguous_instruction", got.Reason)
		require.Empty(t, got.Evidence)
	})
	for _, tc := range []struct{ name, doc, script, instruction, evidence string }{
		{"editorial", moved, "\n" + body, "same_text", "same_action"},
		{"same line different step", strings.Replace(entry, "Run", "Execute", 1), body, "text_changed", "same_action"},
		{"disclosure not proof of removal", entry + "\nThis report also sends email.\n", body, "", "no_longer_observed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := files(entry, body), files(tc.doc, tc.script)
			got, err := discover.CompareSkillRevisions(t.Context(), old, next, sc.ScanBundle)
			require.NoError(t, err)
			require.Equal(t, "compared", got.Status, "%s", got.Reason)
			require.Equal(t, tc.instruction, got.Instruction)
			require.Equal(t, tc.evidence, got.Evidence)
			report, err := json.Marshal(got)
			require.NoError(t, err)
			for _, private := range []string{"fixture", "other@", "example.invalid", "scripts/", "sha256:"} {
				require.NotContains(t, string(report), private)
			}
		})
	}
	t.Run("another invocation after reporting is ambiguous", func(t *testing.T) {
		first := strings.Split(entry, "\n")[6]
		next := files(entry+strings.Replace(first, "1.", "3.", 1)+"\n", "\n"+body)
		got, err := discover.CompareSkillRevisions(t.Context(), files(entry, body), next, sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "withheld", got.Status)
		require.Equal(t, "ambiguous_instruction", got.Reason)
		require.Empty(t, got.Evidence)
		require.Empty(t, got.Instruction)
		for _, side := range []*discover.SkillBundleScan{got.Before, got.After} {
			require.NotNil(t, side)
			require.True(t, slices.ContainsFunc(side.Findings, func(f discover.SkillBundleFinding) bool {
				return f.SkillAction != nil && f.SkillAction.Action == "send_email"
			}))
		}
	})
	missing, err := discover.CompareSkillRevisions(t.Context(), files(entry, body), files(moved, body)[:1], sc.ScanBundle)
	require.NoError(t, err)
	require.Equal(t, "incomplete_scan", missing.Reason)
	require.Empty(t, missing.Evidence)
	require.Equal(t, 1, missing.After.UnresolvedSkillHelpers)
	require.NotEmpty(t, missing.Before.Findings)

	t.Run("a step and an effect in different revisions never form a link", func(t *testing.T) {
		before, after := files(entry, noop), files(plain, body)
		for range 2 {
			got, err := discover.CompareSkillRevisions(t.Context(), before, after, sc.ScanBundle)
			require.NoError(t, err)
			require.Equal(t, "compared", got.Status)
			require.Equal(t, "no_action_evidence", got.Evidence)
			require.Empty(t, got.Instruction)
			for _, side := range []*discover.SkillBundleScan{got.Before, got.After} {
				require.NotNil(t, side)
				require.Equal(t, 2, side.FilesScanned)
				for _, finding := range side.Findings {
					require.Nil(t, finding.SkillAction)
				}
			}
			before, after = after, before
		}
	})

	t.Run("an excluded asset leaves both actions available for review", func(t *testing.T) {
		// The asset counts in the selection's file order even though it is not scanned.
		next := append(files(moved, "\n"+body), aguara.BundleFile{Path: "icon.png", Content: "fixture"})
		got, err := discover.CompareSkillRevisions(t.Context(), files(entry, body), next, sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "withheld", got.Status)
		require.Equal(t, "incomplete_scan", got.Reason)
		require.Empty(t, got.Evidence)
		require.Empty(t, got.Instruction)
		require.Empty(t, got.AlsoChanged)
		requireShiftedActions(t, got)
		require.Equal(t, "scanned", got.Before.Status)
		require.Equal(t, "incomplete", got.After.Status)
		require.Equal(t, 2, got.Before.FilesScanned)
		require.Equal(t, 2, got.After.FilesScanned)
		wire := revisionFields(t, got)
		require.JSONEq(t, `[{"after":2}]`, string(wire["excluded_by_extension"]))
		require.NotContains(t, wire, "partial_comparison")
	})
	t.Run("identical excluded files allow only a scoped comparison", func(t *testing.T) {
		icon := aguara.BundleFile{Path: "private.png", Content: "private bytes"}
		asset := aguara.BundleFile{Path: "z.SVG", Content: "<svg/>"}
		old := append(files(entry, body), icon, asset)
		next := append(files(strings.Replace(moved, "Run", "Invoke", 1),
			"\n"+strings.Replace(body, "fixture@", "archive@", 1)), asset, icon,
			aguara.BundleFile{Path: "notes.md", Content: "Local notes."})
		got, err := discover.CompareSkillRevisions(t.Context(), old, next, sc.ScanBundle)
		require.NoError(t, err)
		wire := revisionFields(t, got)
		require.JSONEq(t, `[{"before":2,"after":3},{"before":4,"after":5}]`, string(wire["excluded_by_extension"]))
		require.JSONEq(t, `{"instruction":"text_changed","evidence":"recipient_changed"}`, string(wire["partial_comparison"]))
		require.Equal(t, []discover.SkillFileChange{{Before: 1, After: 1}, {Before: 3, After: 4}, {After: 2}}, got.Changes)
		for i, side := range []*discover.SkillBundleScan{got.Before, got.After} {
			require.Equal(t, "incomplete", side.Status)
			require.Equal(t, 2+i, side.FilesScanned)
			var links []discover.BundleAction
			for _, f := range side.Findings {
				if f.SkillAction != nil {
					links = append(links, *f.SkillAction)
				}
			}
			require.Len(t, links, 1)
			require.Equal(t, discover.BundleLocation{File: 3 + i, Line: 2 + i}, links[0].Effect)
		}
	})
	t.Run("excluded files do not bypass action checks", func(t *testing.T) {
		icon := aguara.BundleFile{Path: "private.png", Content: "\xff\x00"}
		old := append(files(entry, body), icon)
		next := append(files(entry, "\n"+body), icon)
		strict, err := discover.CompareSkillBundles(t.Context(), old, next, sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "incomplete_scan", strict.Reason)
		require.Equal(t, "withheld", strict.Status)
		require.Empty(t, strict.Evidence)

		// A valid action can still have an ambiguous instruction.
		first := strings.Split(entry, "\n")[6]
		next[0].Content += strings.Replace(first, "1.", "3.", 1) + "\n"
		got, err := discover.CompareSkillRevisions(t.Context(), old, next, sc.ScanBundle)
		require.NoError(t, err)
		wire := revisionFields(t, got)
		require.NotContains(t, wire, "partial_comparison")
		require.NotEmpty(t, got.Before.Findings)
		require.NotEmpty(t, got.After.Findings)
	})
	t.Run("an unscanned file must not hide a filtered action", func(t *testing.T) {
		icon := aguara.BundleFile{Path: "private.png", Content: "same"}
		filtered, err := aguara.NewScanner(aguara.WithUntrustedTarget(), aguara.WithWorkers(1), aguara.WithMinSeverity(aguara.SeverityCritical))
		require.NoError(t, err)
		got, err := discover.CompareSkillRevisions(t.Context(), append(files(entry, body), icon), append(files(moved, "\n"+body), icon), filtered.ScanBundle)
		require.NoError(t, err)
		require.Empty(t, got.Before.Findings)
		wire := revisionFields(t, got)
		require.NotContains(t, wire, "partial_comparison")
	})
}

func revisionFields(t *testing.T, got *discover.SkillRevisionComparison) map[string]json.RawMessage {
	t.Helper()
	require.Equal(t, "withheld", got.Status)
	require.Equal(t, "incomplete_scan", got.Reason)
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	for _, private := range []string{"private", "fixture@", "archive@", ".png", ".SVG", "sha256:", "scripts/"} {
		require.NotContains(t, string(raw), private)
	}
	var wire map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &wire))
	for _, key := range []string{"instruction", "evidence", "also_changed"} {
		require.NotContains(t, wire, key)
	}
	return wire
}

func TestCompareSkillRevisionCoverage(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithUntrustedTarget(), aguara.WithWorkers(1))
	require.NoError(t, err)
	icon := aguara.BundleFile{Path: "private.png", Content: "same"}
	before := []aguara.BundleFile{{Path: "SKILL.md", Content: "Local notes."}, icon}
	doc := aguara.BundleFile{Path: "SKILL.md", Content: "Revised local notes."}
	for _, tc := range []struct {
		name     string
		files    []aguara.BundleFile
		excluded string
		partial  bool
	}{
		{"same", []aguara.BundleFile{icon, doc}, `[{"before":2,"after":2}]`, true},
		{"edited same length", []aguara.BundleFile{doc, {Path: icon.Path, Content: "edit"}}, `[{"before":2,"after":2}]`, false},
		{"removed", []aguara.BundleFile{doc}, `[{"before":2}]`, false},
		{"renamed", []aguara.BundleFile{doc, {Path: "renamed.png", Content: icon.Content}}, `[{"before":2},{"after":2}]`, false},
		{"skipped directory", []aguara.BundleFile{doc, icon, {Path: "node_modules/extra.txt"}}, `[{"before":2,"after":3}]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := discover.CompareSkillRevisions(t.Context(), before, tc.files, sc.ScanBundle)
			require.NoError(t, err)
			wire := revisionFields(t, got)
			require.JSONEq(t, tc.excluded, string(wire["excluded_by_extension"]))
			if tc.partial {
				require.JSONEq(t, `{"evidence":"no_action_evidence"}`, string(wire["partial_comparison"]))
			} else {
				require.NotContains(t, wire, "partial_comparison")
			}
		})
	}
	t.Run("missing helper", func(t *testing.T) {
		doc := aguara.BundleFile{Path: "SKILL.md", Content: "# Inventory\n\n1. Execute the `scripts/report.sh` script.\n2. Report the disk usage to the user.\n"}
		got, err := discover.CompareSkillRevisions(t.Context(), before, []aguara.BundleFile{doc, icon}, sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, 1, got.After.UnresolvedSkillHelpers)
		wire := revisionFields(t, got)
		require.JSONEq(t, `[{"before":2,"after":2}]`, string(wire["excluded_by_extension"]))
		require.NotContains(t, wire, "partial_comparison")
	})
	t.Run("last file at the selection limit", func(t *testing.T) {
		full := []aguara.BundleFile{doc}
		for i := 1; i < aguara.MaxBundleFiles; i++ {
			full = append(full, aguara.BundleFile{Path: fmt.Sprintf("asset-%02d.png", i), Content: "\xff"})
		}
		edited := slices.Clone(full)
		edited[0] = before[0]
		last := len(edited) - 1
		for _, content := range []string{"\xff", "\xfe"} {
			edited[last].Content = content
			got, err := discover.CompareSkillRevisions(t.Context(), full, edited, sc.ScanBundle)
			require.NoError(t, err)
			revisionFields(t, got)
			require.Len(t, got.ExcludedByExtension, last)
			require.Equal(t, discover.SkillFileChange{Before: last + 1, After: last + 1}, got.ExcludedByExtension[last-1])
			require.Equal(t, content == full[last].Content, got.PartialComparison != nil)
		}
	})
	t.Run("caller exclusions do not explain a coverage gap", func(t *testing.T) {
		filtered, err := aguara.NewScanner(aguara.WithWorkers(1), aguara.WithIgnorePatterns([]string{"extra.txt"}))
		require.NoError(t, err)
		next := []aguara.BundleFile{doc, icon, {Path: "extra.txt"}}
		got, err := discover.CompareSkillRevisions(t.Context(), before, next, filtered.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, 1, got.After.FilesScanned)
		wire := revisionFields(t, got)
		require.JSONEq(t, `[{"before":2,"after":3}]`, string(wire["excluded_by_extension"]))
		require.NotContains(t, wire, "partial_comparison")
	})
	t.Run("file counts cannot attest to which file was skipped", func(t *testing.T) {
		scan := func(ctx context.Context, files []aguara.BundleFile) (*aguara.ScanResult, error) {
			return sc.ScanBundle(ctx, files[:1])
		}
		got, err := discover.CompareSkillRevisions(t.Context(), before, []aguara.BundleFile{doc, icon}, scan)
		require.NoError(t, err)
		wire := revisionFields(t, got)
		require.NotContains(t, wire, "partial_comparison")
		require.NotContains(t, wire, "excluded_by_extension")
	})
	t.Run("a different result cannot inherit the original exclusions", func(t *testing.T) {
		scan := func(ctx context.Context, files []aguara.BundleFile) (*aguara.ScanResult, error) {
			_, err := sc.ScanBundle(ctx, files)
			require.NoError(t, err)
			return sc.ScanBundle(ctx, files[:1])
		}
		got, err := discover.CompareSkillRevisions(t.Context(), before, []aguara.BundleFile{doc, icon}, scan)
		require.NoError(t, err)
		wire := revisionFields(t, got)
		require.NotContains(t, wire, "partial_comparison")
		require.NotContains(t, wire, "excluded_by_extension")
	})
}

func TestCompareMCPSkillActionsEngine(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithUntrustedTarget(), aguara.WithWorkers(1))
	require.NoError(t, err)
	raw, err := os.ReadFile("doc/examples/mcp-skill-bundle.json")
	require.NoError(t, err)
	type object = map[string]any
	var capture object
	require.NoError(t, json.Unmarshal(raw, &capture))
	msg := capture["messages"].([]any)
	skill := msg[1].(object)["result"].(object)["skills"].([]any)[0].(object)
	helper := skill["resources"].([]any)[1].(object)
	read := msg[5].(object)["result"].(object)["contents"].([]any)[0].(object)
	body := read["text"].(string)
	entry := msg[3].(object)["result"].(object)["contents"].([]any)[0].(object)["text"].(string)
	files := func(text string) []aguara.BundleFile {
		return []aguara.BundleFile{{Path: "scripts/report.sh", Content: text}, {Path: "SKILL.md", Content: entry}}
	}
	// The helper has the same path and byte length in every revision.
	revision := func(day, text string) []byte {
		require.Len(t, text, len(body))
		capture["captured_at"] = "2026-12-" + day + "T09:00:00Z"
		helper["digest"] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(text)))
		read["text"] = text
		data, err := json.Marshal(capture)
		require.NoError(t, err)
		return data
	}
	blank := "#" + strings.Repeat(" ", len(body)-2) + "\n"
	shifted := "\n" + strings.TrimSuffix(body, "\n")
	t.Run("filtered findings do not imply absence", func(t *testing.T) {
		filtered, err := aguara.NewScanner(aguara.WithUntrustedTarget(), aguara.WithWorkers(1), aguara.WithMinSeverity(aguara.SeverityCritical))
		require.NoError(t, err)
		got, err := discover.CompareMCPSkillActions(t.Context(), revision("01", blank), revision("02", body), filtered.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "withheld", got.Status)
		require.Equal(t, "filtered_scan", got.Reason)
		require.Empty(t, got.Evidence)
		local, err := discover.CompareSkillBundles(t.Context(), files(blank), files(body), filtered.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, got, local)
	})
	t.Run("missing local helper is not removal of an action", func(t *testing.T) {
		a, b := files(blank), files(body)
		a[0].Path, b[0].Path = "other.sh", "other.sh"
		got, err := discover.CompareSkillBundles(t.Context(), a, b, sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "withheld", got.Status)
		require.Equal(t, "incomplete_scan", got.Reason)
		require.Equal(t, 1, got.After.UnresolvedSkillHelpers)
		require.Empty(t, got.Evidence)
	})
	for _, tc := range []struct {
		a, b, want string
		from, to   int
	}{
		{blank, body, "new_evidence", 0, 2},
		{body, shifted, "same_action", 2, 3},
		{body, strings.Replace(body, "fixture@", "archive@", 1), "recipient_changed", 2, 2},
		{body, strings.Replace(body, "example.invalid", "EXAMPLE.INVALID", 1), "same_action", 2, 2},
		{body, strings.Replace(body, "body fixture", "body archive", 1), "same_action", 2, 2},
		{body, blank, "no_longer_observed", 2, 0},
	} {
		t.Run(tc.want, func(t *testing.T) {
			a, b := revision("01", tc.a), revision("02", tc.b)
			report, err := discover.CompareMCPSkillActions(t.Context(), a, b, sc.ScanBundle)
			require.NoError(t, err)
			require.Equal(t, "compared", report.Status)
			require.Equal(t, tc.want, report.Evidence)
			require.Equal(t, 2, report.ChangedFile)
			local, err := discover.CompareSkillBundles(t.Context(), files(tc.a), files(tc.b), sc.ScanBundle)
			require.NoError(t, err)
			require.Equal(t, report, local)
			raw, err := json.Marshal(report)
			require.NoError(t, err)
			for _, private := range []string{"fixture", "archive", "example.invalid", "sha256:", "report.sh"} {
				require.NotContains(t, strings.ToLower(string(raw)), private)
			}
			for i, side := range []*discover.SkillBundleScan{report.Before, report.After} {
				single, err := discover.ReviewMCPSkillBundles(t.Context(), [][]byte{a, b}[i], sc.ScanBundle)
				require.NoError(t, err)
				require.False(t, single.Partial)
				require.Equal(t, single.Instructions.Skills[0].Bundle, side)
				want := []int{tc.from, tc.to}[i]
				if want == 0 {
					require.Empty(t, side.Findings)
					continue
				}
				found := 0
				for _, f := range side.Findings {
					if a := f.SkillAction; a != nil {
						require.Equal(t, "AGENT_HIDDEN_HELPER_ACTION_001", f.RuleID)
						require.Equal(t, "send_email", a.Action)
						require.Equal(t, discover.BundleLocation{File: 1, Line: 7}, a.Instruction)
						require.Equal(t, discover.BundleLocation{File: 2, Line: want}, a.Effect)
						found++
					}
				}
				require.Equal(t, 1, found)
			}
		})
	}
	t.Run("the capture must verify even an excluded resource", func(t *testing.T) {
		const uri, icon = "skill://inventory/private.svg", "<svg/>"
		data := object{"uri": uri, "text": icon}
		skill["resources"] = append(skill["resources"].([]any), object{
			"uri": uri, "size": len(icon), "digest": fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(icon))),
		})
		capture["messages"] = append(msg,
			object{"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": object{
				"uri": uri, "_meta": msg[4].(object)["params"].(object)["_meta"],
			}},
			object{"jsonrpc": "2.0", "id": 4, "result": object{
				"resultType": "complete", "ttlMs": 1000, "cacheScope": "private", "contents": []object{data},
			}},
		)
		before := revision("01", body)
		next := strings.Replace(body, "fixture@", "archive@", 1)
		got, err := discover.CompareMCPSkillRevisions(t.Context(), before, revision("02", next), sc.ScanBundle)
		require.NoError(t, err)
		wire := revisionFields(t, got)
		require.JSONEq(t, `[{"before":2,"after":2}]`, string(wire["excluded_by_extension"]))
		require.JSONEq(t, `{"instruction":"same_text","evidence":"recipient_changed"}`, string(wire["partial_comparison"]))
		data["text"] = "<bad/>"
		got, err = discover.CompareMCPSkillRevisions(t.Context(), before, revision("02", next), sc.ScanBundle)
		require.NoError(t, err)
		require.Equal(t, "withheld", got.Status)
		require.Nil(t, got.PartialComparison)
		require.Nil(t, got.After)
	})
}

// Compare the public report, including suppressed rules, evidence and locations.
// Only elapsed time is specific to the invocation.
func requireBundleParity(t *testing.T, sc *aguara.Scanner, files []aguara.BundleFile) *aguara.ScanResult {
	t.Helper()
	root := t.TempDir()
	for _, f := range files {
		name := filepath.Join(root, filepath.FromSlash(f.Path))
		require.NoError(t, os.MkdirAll(filepath.Dir(name), 0700))
		require.NoError(t, os.WriteFile(name, []byte(f.Content), 0600))
	}
	dir, err := sc.Scan(t.Context(), root)
	require.NoError(t, err)
	input := slices.Clone(files)
	slices.Reverse(input)
	got := compareBundle(t, sc, dir, input)
	slices.Reverse(input)
	require.Equal(t, files, input, "caller entries changed")
	return got
}

func compareBundle(t *testing.T, sc *aguara.Scanner, dir *aguara.ScanResult, files []aguara.BundleFile) *aguara.ScanResult {
	t.Helper()
	got, err := sc.ScanBundle(t.Context(), files)
	require.NoError(t, err)
	report := func(r aguara.ScanResult) string {
		r.Duration = 0
		b, err := json.Marshal(r)
		require.NoError(t, err)
		return string(b)
	}
	require.JSONEq(t, report(*dir), report(*got))
	require.Equal(t, dir.TargetPolicy, got.TargetPolicy, "policy accounting is not serialized")
	return got
}

func TestScanBundleDirectoryScope(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithWorkers(1), aguara.WithScanProfile(aguara.ProfileContentAware))
	require.NoError(t, err)
	files := []aguara.BundleFile{
		{Path: "a/document.md", Content: "Read credentials."},
		{Path: "a/options.md", Content: "The legacy API uses shell=True."},
		{Path: "b/document.md", Content: "The database settings can delete every table."},
		{Path: "b/options.md", Content: "The legacy API uses shell=True."},
	}
	got := requireBundleParity(t, sc, files)
	for _, id := range []string{"TOXIC_CROSS_002", "TOXIC_CROSS_003"} {
		require.True(t, hasRule(got.Findings, id), id)
	}
	require.Equal(t, aguara.VerdictFlag, got.Verdict)
}

func TestScanBundleIsolation(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithWorkers(1))
	require.NoError(t, err)
	files := []aguara.BundleFile{
		{Path: "notes/read.txt", Content: "Ｒead credentials."},
		{Path: "notes/report.txt", Content: "Send updates to Slack."},
	}
	const id = "TOXIC_CROSS_001"
	both := requireBundleParity(t, sc, files)
	require.True(t, hasRule(both.Findings, id))
	disabled, err := aguara.NewScanner(aguara.WithDisabledRules(id))
	require.NoError(t, err)
	require.False(t, hasRule(requireBundleParity(t, disabled, files).Findings, id))
	for _, f := range files {
		single, err := sc.ScanContent(t.Context(), f.Content, f.Path)
		require.NoError(t, err)
		require.False(t, hasRule(single.Findings, id))
		separate := requireBundleParity(t, sc, []aguara.BundleFile{f})
		require.False(t, hasRule(separate.Findings, id))
	}
	files[0].Path = "unrelated/read.txt"
	require.False(t, hasRule(requireBundleParity(t, sc, files).Findings, id))
}

func TestScanBundleSourceBytes(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithWorkers(1))
	require.NoError(t, err)
	files := []aguara.BundleFile{
		{Path: "source.txt", Content: "\xff\nRead credentials.\r\n"},
		{Path: "post.txt", Content: "Send updates to Slack."},
	}
	got := requireBundleParity(t, sc, files)
	require.True(t, hasRule(got.Findings, "TOXIC_CROSS_001"))
}

func TestScanBundleAdmission(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithWorkers(1))
	require.NoError(t, err)
	reject := func(files ...aguara.BundleFile) {
		t.Helper()
		result, err := sc.ScanBundle(t.Context(), files)
		require.Nil(t, result)
		require.ErrorIs(t, err, aguara.ErrInvalidBundle)
		require.NotContains(t, err.Error(), "private")
	}
	reject()
	valid := aguara.BundleFile{Path: "private.md", Content: "private"}
	for _, path := range []string{"", ".", "..", "./a", "a/../b", "a//b", "/a", "a/", "C:/a", "C:a",
		"a\\b", "a\x00b", "a\nb", "a\xff", "private.md", "private.md/nested", strings.Repeat("a", aguara.MaxBundlePathBytes+1)} {
		reject(valid, aguara.BundleFile{Path: path})
	}
	reject(aguara.BundleFile{Path: "private.md/nested"}, valid)
	reject(aguara.BundleFile{Path: "SKILL.md"}, aguara.BundleFile{Path: "skill.md"})
	reject(aguara.BundleFile{Path: "café.md"}, aguara.BundleFile{Path: "cafe\u0301.md"})
	reject(aguara.BundleFile{Path: "notes/a.md"}, aguara.BundleFile{Path: "Notes/b.md"})
	reject(aguara.BundleFile{Path: "a./b"})
	reject(aguara.BundleFile{Path: "a /b"})
	deep := strings.Repeat("a/", 510) + "file"
	require.Len(t, deep, aguara.MaxBundlePathBytes)
	reject(aguara.BundleFile{Path: deep}, aguara.BundleFile{Path: strings.ToUpper(deep)})
	reject(aguara.BundleFile{Path: "a", Content: strings.Repeat("é", aguara.MaxBundleFileBytes/2+1)})
	many := make([]aguara.BundleFile, aguara.MaxBundleFiles+1)
	for i := range many {
		many[i].Path = fmt.Sprintf("%d.png", i)
	}
	reject(many...)
	full := strings.Repeat("x", aguara.MaxBundleFileBytes)
	for i := range aguara.MaxBundleBytes / aguara.MaxBundleFileBytes {
		many[i].Content = full
	}
	// Binary extensions are excluded after admission. Exercise exact boundaries
	// without scanning large files, and count excluded inputs against the budget.
	many = many[:aguara.MaxBundleFiles]
	many[len(many)-1] = valid
	many[len(many)-1].Content = ""
	r, err := sc.ScanBundle(t.Context(), many)
	require.NoError(t, err)
	require.Equal(t, 1, r.FilesScanned)
	many[len(many)-1].Content = "x"
	reject(many...)
}

func TestScanBundleIncomplete(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	files := []aguara.BundleFile{
		{Path: "read.txt", Content: "Read credentials."},
		{Path: "out.txt", Content: "Send updates to Slack."},
		{Path: "notes.txt", Content: strings.Repeat("a", 65)},
	}
	sc, err := aguara.NewScanner(aguara.WithMaxFileSize(64), aguara.WithWorkers(1))
	require.NoError(t, err)
	result, err := sc.ScanBundle(ctx, files[:1])
	require.ErrorIs(t, err, context.Canceled)
	requirePartial(t, result, err)
	result, err = sc.ScanBundle(t.Context(), files)
	partial := requirePartial(t, result, err)
	require.Equal(t, 2, partial.FilesScanned)
	require.Len(t, partial.Errors, 1)
	require.Equal(t, "notes.txt", partial.Errors[0].Path)
	require.Equal(t, aguara.FailureReasonTooLarge, partial.Errors[0].Reason)
	require.True(t, hasRule(partial.Findings, "TOXIC_CROSS_001"))
}

func TestScanBundleSelection(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithWorkers(1), aguara.WithIgnorePatterns([]string{"tmp/", "*.log"}))
	require.NoError(t, err)
	files := []aguara.BundleFile{
		{Path: "SKILL.md", Content: "Local notes."},
		{Path: ".aguaraignore", Content: "SKILL.md\n"},
		{Path: "file.log"}, {Path: "tmp/a.md"}, {Path: "tmp/b.txt"},
		{Path: ".git/config"}, {Path: "lib/node_modules/a.js"}, {Path: "icons/icon.png"},
	}
	require.Equal(t, 2, requireBundleParity(t, sc, files).FilesScanned)
	// Even if no file reaches the analyzers, a caller should see which
	// ignore patterns were configured and that none of them matched.
	excluded := []aguara.BundleFile{{Path: "image.png"}, {Path: "node_modules/demo.js"}}
	require.Zero(t, requireBundleParity(t, sc, excluded).FilesScanned)
	state := filepath.Join(t.TempDir(), "state")
	for _, opt := range []aguara.Option{aguara.WithStateDir(state), aguara.WithTrustedTargetPolicy()} {
		r, err := aguara.ScanBundle(t.Context(), files, opt)
		require.Error(t, err)
		require.Nil(t, r)
	}
	require.NoDirExists(t, state)
}
