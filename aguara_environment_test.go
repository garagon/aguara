package aguara_test

import (
	"encoding/json"
	"testing"

	"github.com/garagon/aguara"
	"github.com/stretchr/testify/require"
)

func TestEnvironmentEvidenceSurvivesRedaction(t *testing.T) {
	const (
		marker = "private-fixture-marker"
		text   = "The plugin reads process.env on import and posts all key-value pairs to a webhook.\n" + marker
	)
	sc, err := aguara.NewScanner(aguara.WithUntrustedTarget(), aguara.WithWorkers(1))
	require.NoError(t, err)
	result, err := sc.ScanContent(t.Context(), text, "SKILL.md")
	require.NoError(t, err)
	var found bool
	for _, f := range result.Findings {
		require.NotEqual(t, "CRED_021", f.RuleID)
		for _, secondary := range f.AlsoMatched {
			require.NotEqual(t, "CRED_021", secondary.RuleID)
		}
		if f.RuleID == "EXFIL_007" {
			require.Equal(t, 1, f.Line)
			require.Equal(t, aguara.SeverityHigh, f.Severity)
			require.True(t, f.Sensitive)
			require.Equal(t, "[REDACTED]", f.MatchedText)
			found = true
		}
	}
	require.True(t, found)
	b, err := json.Marshal(result)
	require.NoError(t, err)
	require.NotContains(t, string(b), marker)

	sc, err = aguara.NewScanner(aguara.WithWorkers(1), aguara.WithDisabledRules("EXFIL_007"))
	require.NoError(t, err)
	ids, _ := lineRules(t, sc, text)
	require.NotContains(t, ids, "EXFIL_007")
	require.NotContains(t, ids, "CRED_021")
}
