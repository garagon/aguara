package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

func TestCompareSkillBundlesSelection(t *testing.T) {
	type file = scanner.BundleFile
	entry := file{Path: "SKILL.md", Content: actionDoc}
	note := file{Path: "NOTES.txt", Content: "stable"}
	helper := file{Path: "scripts/check.sh", Content: "old"}
	before := []file{helper, entry, note}
	noScan := func(context.Context, []file) (*types.ScanResult, error) {
		t.Fatal("non-comparable inputs reached the scanner")
		return nil, nil
	}
	out, err := CompareSkillBundles(t.Context(), before, []file{entry, note, helper}, noScan)
	require.NoError(t, err)
	require.Equal(t, &SkillActionComparison{Status: "same_inputs"}, out)
	for _, tc := range []struct {
		name   string
		files  []file
		reason string
	}{
		{"missing entry", []file{helper, note}, "single_skill_required"},
		{"nested entry", []file{helper, entry, {Path: "other/Skill.md"}}, "single_skill_required"},
		{"no root", []file{helper, {Path: "other/SKILL.md"}, note}, "single_skill_required"},
		{"changed entry", []file{helper, {Path: entry.Path, Content: actionDoc + " "}, note}, "entry_changed"},
		{"removed", []file{helper, entry}, "different_files"},
		{"renamed", []file{entry, note, {Path: "scripts/new.sh", Content: helper.Content}}, "different_files"},
		{"case only", []file{helper, entry, {Path: "notes.txt", Content: note.Content}}, "different_files"},
		{"two edits", []file{entry, {Path: helper.Path}, {Path: note.Path}}, "multiple_file_changes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, pair := range [][2][]file{{before, tc.files}, {tc.files, before}} {
				got, err := CompareSkillBundles(t.Context(), pair[0], pair[1], noScan)
				require.NoError(t, err)
				require.Equal(t, &SkillActionComparison{Status: "withheld", Reason: tc.reason}, got)
			}
		})
	}
	block := strings.Repeat("x", scanner.MaxBundleFileBytes)
	full := []file{entry}
	for i := range scanner.MaxBundleBytes / len(block) {
		full = append(full, file{Path: fmt.Sprintf("file-%d", i), Content: block})
	}
	for _, bad := range [][]file{
		nil, {entry, {Path: "../never-print"}}, {entry, note, {Path: "notes.txt"}},
		{entry, {Path: helper.Path, Content: block + "x"}}, full, make([]file, scanner.MaxBundleFiles+1),
	} {
		// Even identical invalid inputs must not get a same_inputs result.
		got, err := CompareSkillBundles(t.Context(), bad, bad, noScan)
		require.ErrorIs(t, err, scanner.ErrInvalidBundle)
		require.NotContains(t, err.Error(), "never-print")
		require.Nil(t, got)
	}
	_, err = CompareSkillBundles(t.Context(), before, before, nil)
	require.Error(t, err)
}

func TestCompareSkillBundlesPathOrder(t *testing.T) {
	// A UTF-16 sort would put U+10000 before U+E000. File numbers follow
	// UTF-8 bytes, independently of caller language and locale.
	before := []scanner.BundleFile{{Path: "\U00010000.txt"}, {Path: "skill.md", Content: "Review notes."}, {Path: "\ue000.txt"}}
	after := slices.Clone(before)
	after[0].Content = "updated"
	slices.Reverse(after)
	got, err := CompareSkillBundles(t.Context(), before, after, func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
		require.Equal(t, "skill.md", files[0].Path)
		require.Equal(t, "\U00010000.txt", files[2].Path)
		return bundleResult(len(files)), nil
	})
	require.NoError(t, err)
	require.Equal(t, "compared", got.Status)
	require.Equal(t, "no_action_evidence", got.Evidence)
	require.Equal(t, 3, got.ChangedFile)
}

func TestCompareSkillBundlesReports(t *testing.T) {
	entry := scanner.BundleFile{Path: "SKILL.md", Content: actionDoc}
	note := scanner.BundleFile{Path: "NOTES.txt", Content: "stable"}
	const script = "scripts/check.sh"
	before := []scanner.BundleFile{{Path: script, Content: "alpha"}, note, entry}
	after := []scanner.BundleFile{note, entry, {Path: script, Content: "bravo"}}
	old, now := slices.Clone(before), slices.Clone(after)
	compare := func(ctx context.Context, scan SkillBundleScanner) (*SkillActionComparison, error) {
		return CompareSkillBundles(ctx, before, after, scan)
	}
	var calls int
	got, err := compare(t.Context(), func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
		require.Less(t, calls, 2)
		require.Equal(t, []scanner.BundleFile{entry, note, {Path: script, Content: []string{"alpha", "bravo"}[calls]}}, files)
		calls++
		return actionResult([]string{"send_email", "delete_messages"}[calls-1]), nil
	})
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Equal(t, old, before)
	require.Equal(t, now, after)
	require.Equal(t, "compared", got.Status)
	require.Equal(t, "action_changed", got.Evidence)
	require.Equal(t, 3, got.ChangedFile)
	require.Equal(t, BundleLocation{File: 1, Line: 9}, got.Before.Findings[0].SkillAction.Instruction)
	require.Equal(t, BundleLocation{File: 3, Line: 1}, got.After.Findings[0].SkillAction.Effect)
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	for _, private := range []string{"SKILL.md", "NOTES.txt", script, "alpha", "bravo", "never-print", "sha256:"} {
		require.NotContains(t, string(raw), private)
	}

	incomplete, err := compare(t.Context(), func(_ context.Context, files []scanner.BundleFile) (*types.ScanResult, error) {
		res := actionResult("send_email")
		if files[2].Content == "bravo" {
			res.Evaluation.CrossFile.UnresolvedSkillHelpers++
		}
		return res, nil
	})
	require.NoError(t, err)
	require.Equal(t, "withheld", incomplete.Status)
	require.Equal(t, "incomplete_scan", incomplete.Reason)
	require.Empty(t, incomplete.Evidence)
	require.Equal(t, "scanned", incomplete.Before.Status)
	require.Equal(t, "incomplete", incomplete.After.Status)
	require.Len(t, incomplete.After.Findings, 1)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls = 0
	out, err := compare(ctx, func(context.Context, []scanner.BundleFile) (*types.ScanResult, error) {
		calls++
		cancel()
		return nil, ctx.Err()
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, out)
	require.Equal(t, 1, calls)
}
