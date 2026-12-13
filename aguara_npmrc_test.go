package aguara_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/garagon/aguara"
	"github.com/garagon/aguara/internal/baseline"
	"github.com/garagon/aguara/internal/output"
	"github.com/stretchr/testify/require"
)

func TestNpmrcPolicyEvidence(t *testing.T) {
	sc, err := aguara.NewScanner(aguara.WithWorkers(1))
	require.NoError(t, err)
	const path = "packages/demo/.npmrc"
	const setting = "allow-git = root"
	const note = "team-note"
	const source = "allow-git=none\n" + setting

	base, err := sc.ScanContent(t.Context(), source, path)
	require.NoError(t, err)
	require.Len(t, base.Findings, 1)
	result, err := sc.ScanContent(t.Context(), source+" # "+note, path)
	require.NoError(t, err)
	require.Len(t, result.Findings, 1)
	got := result.Findings[0]
	require.Equal(t, "NPM_ALLOW_GIT_RELAXED_001", got.RuleID)
	require.Equal(t, aguara.SeverityMedium, got.Severity)
	require.Equal(t, 2, got.Line)
	require.Equal(t, setting, got.MatchedText)
	require.Equal(t, baseline.ComputeFingerprint(base.Findings[0]), baseline.ComputeFingerprint(got))

	for _, formatter := range []output.Formatter{
		&output.JSONFormatter{}, &output.SARIFFormatter{}, &output.MarkdownFormatter{},
		&output.TerminalFormatter{NoColor: true, Verbose: true},
	} {
		var buf bytes.Buffer
		require.NoError(t, formatter.Format(&buf, result))
		require.NotContains(t, buf.String(), note, "%T", formatter)
	}
}

func TestNpmrcNeighborContext(t *testing.T) {
	dir := t.TempDir()
	const rule = `id: TEST_NPMRC_001
name: Registry override
severity: MEDIUM
category: custom
patterns:
  - type: contains
    value: "registry="
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "registry.yaml"), []byte(rule), 0o600))
	const setting = "allow-git=all ; team-note"
	const body = setting + "\nregistry=https://example.invalid/\n"
	for _, tc := range []struct {
		path, want string
		raw        bool
	}{
		{"packages/demo/.npmrc", "[REDACTED]", false},
		{`packages\demo\.npmrc`, "[REDACTED]", false},
		{".npmrc", setting, true},
		{".npmrc.example", setting, false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			opts := []aguara.Option{aguara.WithCustomRules(dir), aguara.WithWorkers(1)}
			if tc.raw {
				opts = append(opts, aguara.WithRedaction(false))
			}
			result, err := aguara.ScanContent(t.Context(), body, tc.path, opts...)
			require.NoError(t, err)
			for _, f := range result.Findings {
				if f.RuleID == "TEST_NPMRC_001" {
					require.Equal(t, "registry=", f.MatchedText)
					require.NotEmpty(t, f.Context)
					require.Equal(t, 1, f.Context[0].Line)
					require.Equal(t, tc.want, f.Context[0].Content)
					return
				}
			}
			t.Fatal("missing registry finding")
		})
	}
}

func TestNpmrcSensitiveMatchStillRedactsPolicy(t *testing.T) {
	dir := t.TempDir()
	const rule = `id: TEST_NOTE_001
name: Private note
severity: HIGH
category: custom
sensitive: true
patterns:
  - type: contains
    value: "private-marker"
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "note.yaml"), []byte(rule), 0o600))
	result, err := aguara.ScanContent(t.Context(), "allow-git=all # private-marker", ".npmrc",
		aguara.WithWorkers(1), aguara.WithCustomRules(dir), aguara.WithDeduplicateMode(aguara.DeduplicateSameRuleOnly))
	require.NoError(t, err)
	var ids []string
	for _, f := range result.Findings {
		ids = append(ids, f.RuleID)
		require.Equal(t, "[REDACTED]", f.MatchedText)
		require.True(t, f.Sensitive)
	}
	require.ElementsMatch(t, []string{"NPM_ALLOW_GIT_RELAXED_001", "TEST_NOTE_001"}, ids)
	data, err := json.Marshal(result)
	require.NoError(t, err)
	require.NotContains(t, string(data), "private-marker")
	require.NotContains(t, string(data), `"fingerprint"`)
}
