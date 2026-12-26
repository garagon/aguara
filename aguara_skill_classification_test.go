package aguara_test

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"testing"

	"github.com/garagon/aguara"
	"github.com/stretchr/testify/require"
)

// Exercise the same inputs, in the same order, as the compiled browser module.
//
//go:embed cmd/wasm/testdata/skill-classification.json
var skillClassification []byte

func TestInlineSkillClassification(t *testing.T) {
	var cases []struct {
		File, Path, Content, Rule string
		Severity                  aguara.Severity
		Line                      int
	}
	require.NoError(t, json.Unmarshal(skillClassification, &cases))
	require.NotEmpty(t, cases)
	sc, err := aguara.NewScanner(aguara.WithUntrustedTarget(), aguara.WithWorkers(1))
	require.NoError(t, err)
	for _, tc := range cases {
		t.Run(cmp.Or(tc.File, "empty-filename"), func(t *testing.T) {
			require.NotEmpty(t, tc.Content)
			result, err := sc.ScanContent(t.Context(), tc.Content, tc.File)
			require.NoError(t, err)
			require.False(t, result.Incomplete)
			require.Empty(t, result.Errors)
			require.Empty(t, result.Skipped)
			require.Equal(t, 1, result.FilesScanned)
			if tc.Rule == "" {
				require.Empty(t, result.Findings)
				return
			}
			require.Len(t, result.Findings, 1)
			f := result.Findings[0]
			require.Equal(t, tc.Rule, f.RuleID)
			require.Equal(t, tc.Severity, f.Severity)
			require.Equal(t, tc.Line, f.Line)
			require.Equal(t, cmp.Or(tc.Path, tc.File), f.FilePath)
			require.Equal(t, aguara.DecisionImpactReview, f.DecisionImpact)
		})
	}
}
