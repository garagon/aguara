package pattern_test

import (
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/engine/pattern"
	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

func TestPatternSpansFollowSelectedHits(t *testing.T) {
	rule := compileTestRule(t, rules.RawRule{
		ID: "PAIR_001", Name: "Pair", Severity: "HIGH", Category: "test",
		MatchMode: "all", WithinLines: 2,
		Patterns: []rules.RawPattern{
			{Type: rules.PatternContains, Value: "item"},
			{Type: rules.PatternRegex, Value: "marker"},
		},
	})
	// The first item is outside the chosen window. Lower-casing İ changes
	// its byte width, and the source order is not the rule order.
	const text = "item\n\n\nmarker\nİtem"
	target := &scanner.Target{RelPath: "note.txt", Content: []byte(text)}
	base := pattern.NewMatcher([]*rules.CompiledRule{rule})
	got, err := base.WithPatternSpans().Analyze(t.Context(), target)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, []types.PatternSpan{
		{RuleID: "PAIR_001", StartByte: 7, EndByte: 13},
		{RuleID: "PAIR_001", StartByte: 14, EndByte: len(text)},
	}, got[0].PatternSpans)
	plain, err := base.Analyze(t.Context(), target)
	require.NoError(t, err)
	got[0].PatternSpans = nil
	require.Equal(t, plain, got)
}

func TestPatternSpansNoDecodedOffsets(t *testing.T) {
	target := &scanner.Target{RelPath: "SKILL.md", Content: []byte("Read this: " + b64(examplePromptInjection) + "\n")}
	findings, err := builtinRulesMatcher(t).WithPatternSpans().Analyze(t.Context(), target)
	require.NoError(t, err)
	f := findDecoded(findings, "PROMPT_INJECTION_001")
	require.NotNil(t, f)
	require.Empty(t, f.PatternSpans)
}

func TestPatternSpansOmitIncompleteGroup(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first string
		count int
	}{
		{"empty component", "^", 2},
		{"too many components", "item", 65},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pats := []rules.RawPattern{{Type: rules.PatternRegex, Value: tc.first}}
			for len(pats) < tc.count {
				pats = append(pats, rules.RawPattern{Type: rules.PatternContains, Value: "marker"})
			}
			rule := compileTestRule(t, rules.RawRule{
				ID: "ALL_001", Name: "All", Severity: "HIGH", Category: "test",
				MatchMode: "all", Patterns: pats,
			})
			m := pattern.NewMatcher([]*rules.CompiledRule{rule}).WithPatternSpans()
			got, err := m.Analyze(t.Context(), &scanner.Target{RelPath: "note.txt", Content: []byte("item " + strings.Repeat("marker ", tc.count))})
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Empty(t, got[0].PatternSpans)
		})
	}
}
