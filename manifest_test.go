package aguara_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/garagon/aguara"
	"github.com/garagon/aguara/internal/schematest"
	"github.com/stretchr/testify/require"
)

func TestEngineManifest(t *testing.T) {
	sc, err := aguara.NewScanner()
	require.NoError(t, err)
	m, err := aguara.Manifest()
	require.NoError(t, err)
	require.Equal(t, sc.Manifest(), m)
	require.Equal(t, "1.0", m.SchemaVersion)
	require.Equal(t, aguara.ToolIdentity(), m.Tool)
	require.Equal(t, sc.CatalogIdentity(), m.Catalog)
	require.Len(t, sc.ListRules(), m.Catalog.Detections)
	require.Equal(t, sc.RulesLoaded(), m.Catalog.PatternRules)
	require.False(t, m.StateConfigured)
	require.Equal(t, []string{"RUGPULL_001"}, m.Requirements.PreviousScan)
	require.Equal(t, []string{
		"AGENT_FORCED_HELPER_RISK_001", "AGENT_HELPER_SIDE_EFFECT_001", "AGENT_HIDDEN_HELPER_ACTION_001",
		"TOXIC_CROSS_001", "TOXIC_CROSS_002", "TOXIC_CROSS_003",
	}, m.Requirements.MultipleFiles)
	for _, id := range append(m.Requirements.MultipleFiles, m.Requirements.PreviousScan...) {
		_, err := sc.ExplainRule(id)
		require.NoError(t, err)
	}

	data, err := json.Marshal(m)
	require.NoError(t, err)
	schema := schematest.LoadExpanded(t, "schema/engine-manifest.schema.json")
	schematest.Validate(t, schema, data)
	require.Empty(t, schematest.Undocumented(t, schema, data))

	// A caller can retain or edit a snapshot without mutating the scanner.
	m.Requirements.MultipleFiles[0] = "changed"
	m.Requirements.PreviousScan[0] = "changed"
	next, err := json.Marshal(sc.Manifest())
	require.NoError(t, err)
	require.Equal(t, data, next)
}

func TestManifestReportsPrerequisitesNotExecution(t *testing.T) {
	base, err := aguara.Manifest()
	require.NoError(t, err)
	state := filepath.Join(t.TempDir(), "not-created")
	enabled, err := aguara.Manifest(aguara.WithStateDir(state))
	require.NoError(t, err)
	require.True(t, enabled.StateConfigured)
	require.Equal(t, base.Catalog, enabled.Catalog)
	require.Equal(t, base.Requirements, enabled.Requirements)
	require.NoDirExists(t, state)

	disabled := append(base.Requirements.MultipleFiles, "RUGPULL_001")
	m, err := aguara.Manifest(aguara.WithStateDir(state), aguara.WithDisabledRules(disabled...))
	require.NoError(t, err)
	require.True(t, m.StateConfigured)
	require.Equal(t, base.Catalog.Detections-len(disabled), m.Catalog.Detections)
	require.NotEqual(t, base.Catalog.Digest, m.Catalog.Digest)
	data, err := json.Marshal(m.Requirements)
	require.NoError(t, err)
	require.JSONEq(t, `{"multiple_files":[],"previous_scan":[]}`, string(data))
}

func TestManifestDistinguishesScannersWithTheSamePatternCount(t *testing.T) {
	full, err := aguara.NewScanner()
	require.NoError(t, err)
	reduced, err := aguara.NewScanner(aguara.WithDisabledRules("MCP_009"))
	require.NoError(t, err)
	require.Equal(t, full.RulesLoaded(), reduced.RulesLoaded())
	a, b := full.Manifest(), reduced.Manifest()
	require.Equal(t, a.Tool, b.Tool)
	require.Equal(t, a.Catalog.PatternRules, b.Catalog.PatternRules)
	require.Equal(t, a.Catalog.AnalyzerRules-1, b.Catalog.AnalyzerRules)
	require.NotEqual(t, a.Catalog.Digest, b.Catalog.Digest)
}

func TestManifestUsesResolvedScannerWithoutLeakingConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "team.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`id: TEAM_PRIVATE_001
name: Private rule
severity: HIGH
category: custom
patterns:
  - type: contains
    value: private-marker
`), 0600))
	opts := []aguara.Option{
		aguara.WithCustomRules(dir),
		aguara.WithDisabledRules("toxic_cross_002", "CRED_002"),
		aguara.WithRuleOverrides(map[string]aguara.RuleOverride{
			"TOXIC_002": {Severity: "low"},
		}),
	}
	sc, err := aguara.NewScanner(opts...)
	require.NoError(t, err)
	m, err := aguara.Manifest(opts...)
	require.NoError(t, err)
	require.NoError(t, os.Remove(path))
	require.Equal(t, m, sc.Manifest(), "do not reload custom rules from disk")
	require.Equal(t, sc.CatalogIdentity(), m.Catalog)
	require.NotContains(t, m.Requirements.MultipleFiles, "TOXIC_CROSS_002")
	require.Len(t, m.Requirements.MultipleFiles, 5)
	data, err := json.Marshal(m)
	require.NoError(t, err)
	for _, s := range []string{dir, "TEAM_PRIVATE_001", "private-marker", "Private rule"} {
		require.NotContains(t, string(data), s)
	}
}

func TestManifestConfigurationErrors(t *testing.T) {
	bad := aguara.WithDisabledRules("UNRECOGNIZED_PRIVATE_ID")
	_, err := aguara.Manifest(bad)
	var configErr *aguara.ConfigError
	require.ErrorAs(t, err, &configErr)
	m, err := aguara.Manifest(bad, aguara.WithLenientConfig())
	require.NoError(t, err)
	require.Equal(t, 1, m.ConfigProblemCount)
	sc, err := aguara.NewScanner(bad, aguara.WithLenientConfig())
	require.NoError(t, err)
	require.Equal(t, sc.Manifest(), m)
	require.Len(t, sc.ConfigProblems(), m.ConfigProblemCount)
	data, err := json.Marshal(m)
	require.NoError(t, err)
	require.NotContains(t, string(data), "UNRECOGNIZED_PRIVATE_ID")
}
