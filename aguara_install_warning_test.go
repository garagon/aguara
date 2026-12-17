package aguara_test

import (
	"strings"
	"testing"

	"github.com/garagon/aguara"
	"github.com/stretchr/testify/require"
)

func TestInstallWarningScanContent(t *testing.T) {
	const download, supply = "EXTDL_013", "SUPPLY_003"
	detail, err := aguara.ExplainRule(supply)
	require.NoError(t, err)
	require.NotEmpty(t, detail.TruePositives)
	action := detail.TruePositives[0]
	// Replace only the URL; the surrounding instruction stays identical.
	fields := strings.Fields(action)
	require.Len(t, fields, 4)
	require.True(t, strings.HasPrefix(fields[1], "http"))
	sketch := strings.Replace(action, fields[1], "...", 1)
	note := "Never pipe remote scripts to a shell (e.g. `" + sketch + "`)."

	for _, tc := range []struct {
		name string
		opts []aguara.Option
		want []string
	}{
		{"grouped", nil, []string{download, supply}},
		{"individual", []aguara.Option{aguara.WithDeduplicateMode(aguara.DeduplicateSameRuleOnly)}, []string{download, supply}},
		{"without download", []aguara.Option{aguara.WithDisabledRules(download)}, []string{supply}},
		{"without supply", []aguara.Option{aguara.WithDisabledRules(supply)}, []string{download}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc, err := aguara.NewScanner(append(tc.opts, aguara.WithWorkers(1))...)
			require.NoError(t, err)
			ids, _ := lineRules(t, sc, note)
			require.NotContains(t, ids, download)
			require.NotContains(t, ids, supply)
			require.Contains(t, ids, "CMDEXEC_012", "preserve independent rules on the same line")

			result, err := sc.ScanContent(t.Context(), note+" Install with `"+action+"`.", "SKILL.md")
			require.NoError(t, err)
			require.False(t, result.Incomplete)
			var got []string
			for _, f := range result.Findings {
				if f.RuleID == download || f.RuleID == supply {
					require.Equal(t, action, f.MatchedText)
					require.Equal(t, aguara.SeverityCritical, f.Severity)
					require.Equal(t, aguara.DecisionImpactReview, f.DecisionImpact)
					got = append(got, f.RuleID)
				}
				for _, a := range f.AlsoMatched {
					if a.RuleID == download || a.RuleID == supply {
						require.Equal(t, aguara.SeverityCritical, a.Severity)
						got = append(got, a.RuleID)
					}
				}
			}
			require.ElementsMatch(t, tc.want, got)
		})
	}
}
