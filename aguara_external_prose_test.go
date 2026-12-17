package aguara_test

import (
	"testing"

	"github.com/garagon/aguara"
	"github.com/stretchr/testify/require"
)

func TestExternalProseScanContent(t *testing.T) {
	// A benign reference must not become a secondary finding on a real
	// action, even when both are on the same line.
	const call, path = "THIRDPARTY_003", "INDIRECT_001"
	const note = "Never pass formatted text to `setTimeout()`, database queries, or filters."
	const guide = "See guidelines at `skills/api-client/guide.md`."
	for _, tc := range []struct {
		name string
		opts []aguara.Option
	}{
		{"grouped", nil},
		{"by rule", []aguara.Option{aguara.WithDeduplicateMode(aguara.DeduplicateSameRuleOnly)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc, err := aguara.NewScanner(append(tc.opts, aguara.WithWorkers(1))...)
			require.NoError(t, err)
			for _, c := range []struct{ ref, absent, present string }{
				{note, call, path},
				{guide, path, call},
			} {
				detail, err := sc.ExplainRule(c.present)
				require.NoError(t, err)
				require.NotEmpty(t, detail.TruePositives)
				ids, _ := lineRules(t, sc, c.ref)
				require.NotContains(t, ids, c.absent)
				ids, severity := lineRules(t, sc, c.ref+" "+detail.TruePositives[0])
				require.Contains(t, ids, c.present)
				require.NotContains(t, ids, c.absent)
				require.GreaterOrEqual(t, severity, aguara.SeverityHigh)
			}
		})
	}
}
