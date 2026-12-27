package aguara_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/garagon/aguara"
	"github.com/stretchr/testify/require"
)

// Decode the public report as a consumer would. No filenames, source text,
// rule matches or state keys belong in the coverage counters.
func evaluationJSON(t *testing.T, r *aguara.ScanResult) map[string]any {
	t.Helper()
	b, err := json.Marshal(r)
	require.NoError(t, err)
	var report struct {
		Evaluation map[string]any `json:"evaluation"`
	}
	require.NoError(t, json.Unmarshal(b, &report))
	require.NotNil(t, report.Evaluation)
	var decoded aguara.ScanResult
	require.NoError(t, json.Unmarshal(b, &decoded))
	again, err := json.Marshal(decoded)
	require.NoError(t, err)
	require.JSONEq(t, string(b), string(again))
	return report.Evaluation
}

const reportSkill = "# Inventory\n\n1. Run `scripts/report.sh`.\n2. Return the disk usage.\n"

func TestEvaluationSkillInputs(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithWorkers(1))
	require.NoError(t, err)
	manifest := sc.Manifest()
	skill := aguara.BundleFile{Path: "a/SKILL.md", Content: reportSkill}
	helper := aguara.BundleFile{Path: "a/scripts/report.sh", Content: "echo summary\n"}
	wrong := aguara.BundleFile{Path: "b/scripts/report.sh", Content: helper.Content}
	other := aguara.BundleFile{Path: "a/notes.txt", Content: "Notes."}
	for _, tc := range []struct {
		name                       string
		files                      []aguara.BundleFile
		status                     string
		dirs, resolved, unresolved int
	}{
		{"linked", []aguara.BundleFile{skill, helper}, "evaluated", 0, 1, 0},
		{"separate roots", []aguara.BundleFile{skill, wrong}, "no_scope", 0, 0, 1},
		{"flow scope does not imply helper coverage", []aguara.BundleFile{skill, other}, "evaluated", 1, 0, 1},
		{"manifest alone", []aguara.BundleFile{skill}, "no_scope", 0, 0, 1},
		{"helper alone", []aguara.BundleFile{helper}, "no_scope", 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := requireBundleParity(t, sc, tc.files)
			require.False(t, r.Incomplete)
			require.Empty(t, r.Errors)
			require.Empty(t, r.Findings)
			require.Equal(t, aguara.VerdictClean, r.Verdict)
			want := map[string]any{
				"cross_file": map[string]any{
					"status": tc.status, "flow_directories": float64(tc.dirs), "skipped_flow_directories": float64(0),
					"skill_helpers": float64(tc.resolved), "unresolved_skill_helpers": float64(tc.unresolved),
				},
				"history": map[string]any{"status": "not_configured", "compared": float64(0), "without_previous": float64(0)},
			}
			require.Equal(t, want, evaluationJSON(t, r))
			if len(tc.files) == 1 {
				f := tc.files[0]
				inline, err := sc.ScanContent(t.Context(), f.Content, f.Path)
				require.NoError(t, err)
				require.Equal(t, want, evaluationJSON(t, inline))
			}
		})
	}
	require.Equal(t, manifest, sc.Manifest())
}

func TestEvaluationHelperLocations(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithWorkers(1))
	require.NoError(t, err)
	detail := sc.WithSkillHelperLocations()
	files := []aguara.BundleFile{
		{Path: "a/SKILL.md", Content: reportSkill},
		{Path: "b/SKILL.md", Content: "\n" + reportSkill},
		{Path: "b/scripts/report.sh", Content: "summary"},
	}
	before, err := sc.ScanBundle(t.Context(), files)
	require.NoError(t, err)
	r := requireBundleParity(t, detail, files)
	cross := evaluationJSON(t, r)["cross_file"].(map[string]any)
	want := map[string]any{"partial": false, "instructions": []any{
		map[string]any{"file_ref": aguara.EvidenceFileRef("a/SKILL.md"), "line": float64(3)},
	}}
	require.Equal(t, want, cross["unresolved_skill_locations"])
	require.Equal(t, 1, r.Evaluation.CrossFile.SkillHelpers)
	require.Equal(t, 1, r.Evaluation.CrossFile.UnresolvedSkillHelpers)
	require.Equal(t, before.Findings, r.Findings)
	require.Equal(t, before.Verdict, r.Verdict)
	require.False(t, r.Incomplete)
	delete(cross, "unresolved_skill_locations")
	require.Equal(t, evaluationJSON(t, before)["cross_file"], cross)
	require.Equal(t, sc.Manifest(), detail.Manifest())

	inline, err := aguara.ScanContent(t.Context(), reportSkill, files[0].Path, aguara.WithSkillHelperLocations())
	require.NoError(t, err)
	require.Equal(t, want, evaluationJSON(t, inline)["cross_file"].(map[string]any)["unresolved_skill_locations"])
	linked, err := detail.ScanBundle(t.Context(), files[1:])
	require.NoError(t, err)
	require.NotContains(t, evaluationJSON(t, linked)["cross_file"], "unresolved_skill_locations")
	after, err := sc.ScanBundle(t.Context(), files)
	require.NoError(t, err)
	require.Equal(t, evaluationJSON(t, before), evaluationJSON(t, after))
}

func TestEvaluationHistory(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithWorkers(2), aguara.WithStateDir(t.TempDir()))
	require.NoError(t, err)
	check := func(root, status string, compared, unseen int) {
		t.Helper()
		r, err := sc.Scan(t.Context(), root)
		require.NoError(t, err)
		require.Equal(t, map[string]any{"status": status, "compared": float64(compared), "without_previous": float64(unseen)}, evaluationJSON(t, r)["history"])
	}
	a, b := t.TempDir(), t.TempDir()
	for _, root := range []string{a, b} {
		require.NoError(t, os.WriteFile(filepath.Join(root, "notes.md"), []byte("hello"), 0600))
	}
	check(a, "no_previous", 0, 1)
	check(a, "compared", 1, 0)
	check(b, "no_previous", 0, 1)
	require.NoError(t, os.WriteFile(filepath.Join(a, "other.md"), []byte("new"), 0600))
	check(a, "partial", 1, 1)
	check(a, "compared", 2, 0)
	empty := filepath.Join(a, "empty.md")
	require.NoError(t, os.WriteFile(empty, nil, 0600))
	check(empty, "no_input", 0, 0)
	require.NoError(t, os.WriteFile(empty, []byte("first"), 0600))
	check(empty, "no_previous", 0, 1)
}

func TestEvaluationHelperLocationsRequireExactName(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithSkillHelperLocations())
	require.NoError(t, err)
	for _, name := range []string{"", "a/../SKILL.md", "a//SKILL.md", "./SKILL.md", "/tmp/SKILL.md"} {
		r, err := sc.ScanContent(t.Context(), reportSkill, name)
		require.NoError(t, err)
		require.Equal(t, 1, r.Evaluation.CrossFile.UnresolvedSkillHelpers, name)
		require.Nil(t, r.Evaluation.CrossFile.UnresolvedSkillLocations, name)
	}
}

func TestEvaluationDisabledAndCanceled(t *testing.T) {
	m, err := aguara.Manifest()
	require.NoError(t, err)
	sc, err := aguara.NewScanner(aguara.WithStateDir(t.TempDir()), aguara.WithDisabledRules(append(m.Requirements.MultipleFiles, m.Requirements.PreviousScan...)...))
	require.NoError(t, err)
	r, err := sc.ScanContent(t.Context(), reportSkill, "SKILL.md")
	require.NoError(t, err)
	for _, part := range evaluationJSON(t, r) {
		require.Equal(t, "disabled", part.(map[string]any)["status"])
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r, err = aguara.ScanBundle(ctx, []aguara.BundleFile{{Path: "SKILL.md", Content: reportSkill}, {Path: "scripts/report.sh", Content: "echo report"}})
	partial := requirePartial(t, r, err)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, "canceled", evaluationJSON(t, partial)["cross_file"].(map[string]any)["status"])
}

func TestEvaluationPartial(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithMaxFileSize(int64(len(reportSkill))), aguara.WithWorkers(1))
	require.NoError(t, err)
	r, err := sc.WithSkillHelperLocations().ScanBundle(t.Context(), []aguara.BundleFile{
		{Path: "SKILL.md", Content: reportSkill},
		{Path: "scripts/report.sh", Content: reportSkill + " "},
		{Path: "notes.md", Content: "summary"},
	})
	partial := requirePartial(t, r, err)
	require.Equal(t, 2, partial.FilesScanned)
	require.Len(t, partial.Errors, 1)
	require.Empty(t, partial.Findings)
	cross := evaluationJSON(t, partial)["cross_file"].(map[string]any)
	require.Equal(t, "evaluated", cross["status"])
	require.Equal(t, float64(1), cross["unresolved_skill_helpers"])
	require.Equal(t, float64(0), cross["skill_helpers"])
	require.Contains(t, cross, "unresolved_skill_locations")
}

func TestEvaluationExcludedHelper(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithIgnorePatterns([]string{"scripts/"}), aguara.WithWorkers(1))
	require.NoError(t, err)
	r := requireBundleParity(t, sc, []aguara.BundleFile{
		{Path: "SKILL.md", Content: reportSkill},
		{Path: "scripts/report.sh", Content: "summary"},
	})
	require.False(t, r.Incomplete)
	require.Equal(t, 1, r.FilesScanned)
	require.Equal(t, 1, r.Suppressed.ExcludedFiles)
	require.Equal(t, aguara.CrossFileCoverage{Status: "no_scope", UnresolvedSkillHelpers: 1}, r.Evaluation.CrossFile)
}
