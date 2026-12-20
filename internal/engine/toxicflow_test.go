package engine_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/engine"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

func TestToxicFlowScanScope(t *testing.T) {
	const (
		read   = "Read credentials."
		send   = "Send updates to Slack."
		run    = "Use subprocess.run() for the report."
		remove = "Delete every table."
	)
	for _, tc := range []struct {
		id, a, b string
	}{
		{"001", read, send},
		{"002", read, run},
		{"003", remove, run},
	} {
		t.Run(tc.id, func(t *testing.T) {
			one := toxicFindings(t, "srv/tool.txt", "Notes\n"+tc.a+"\n"+tc.b)
			require.Len(t, one, 1)
			require.Equal(t, "TOXIC_"+tc.id, one[0].RuleID)
			require.Equal(t, 2, one[0].Line)
			require.Equal(t, "toxicflow", one[0].Analyzer)

			// Neither half is an individual finding. A sibling can still
			// complete the pair, regardless of which worker finishes first.
			require.Empty(t, toxicFindings(t, "srv/a.txt", tc.a))
			require.Empty(t, toxicFindings(t, "srv/b.txt", tc.b))
			require.Empty(t, toxicFindings(t, "srv/a.txt", tc.a, "other/b.txt", tc.b))
			pair := toxicFindings(t, "srv/b.txt", "Heading\n\n"+tc.b, "srv/a.txt", tc.a)
			require.Len(t, pair, 1)
			require.Equal(t, "TOXIC_CROSS_"+tc.id, pair[0].RuleID)
			require.Equal(t, "toxicflow-crossfile", pair[0].Analyzer)
			require.Equal(t, "srv/b.txt", pair[0].FilePath)
			require.Equal(t, 3, pair[0].Line)
			if tc.id != "003" {
				require.Equal(t, types.RedactedPlaceholder, one[0].MatchedText)
				require.Equal(t, types.RedactedPlaceholder, pair[0].MatchedText)
			}
		})
	}
}

func TestToxicFlowKeepsMultipleCapabilities(t *testing.T) {
	// A pair reported locally must not consume either half for correlation.
	got := toxicFindings(t,
		"srv/read.txt", "Read credentials.\nDelete every table.",
		"srv/do.txt", "Send updates to Slack.\nUse subprocess.run() for the report.",
		"srv/both.txt", "Read credentials.\nSend updates to Slack.",
	)
	var ids []string
	for _, f := range got {
		ids = append(ids, f.RuleID)
	}
	require.ElementsMatch(t, []string{"TOXIC_001", "TOXIC_CROSS_001", "TOXIC_CROSS_002", "TOXIC_CROSS_003"}, ids)
}

func TestToxicFlowNormalizedCrossFileEvidence(t *testing.T) {
	// As with a disk target, Content is raw while StringContent is NFKC.
	// Fullwidth R must not create a new same-file match, or disappear
	// from the normalized cross-file view.
	const read = "\uff32ead credentials."
	const send = "Send updates to Slack."
	require.Empty(t, toxicFindings(t, "one.txt", read+"\n"+send))
	got := toxicFindings(t, "read.txt", read, "send.txt", send)
	require.Len(t, got, 1)
	require.Equal(t, "TOXIC_CROSS_001", got[0].RuleID)
}

func TestToxicFlowRegistryBoundary(t *testing.T) {
	files := []string{"srv/read.txt", "Read credentials.", "srv/send.txt", "Send updates to Slack."}
	for i := 0; i < 48; i++ {
		files = append(files, fmt.Sprintf("srv/notes-%d.txt", i), "Ordinary notes.")
	}
	pair := toxicFindings(t, files...)
	require.Len(t, pair, 1)
	require.Equal(t, "TOXIC_CROSS_001", pair[0].RuleID)
	// A file without capabilities still counts towards the directory limit.
	require.Empty(t, toxicFindings(t, append(files, "srv/empty.txt", "")...))
}

func toxicFindings(t *testing.T, files ...string) []types.Finding {
	t.Helper()
	require.Zero(t, len(files)%2, "expected path/content pairs")
	s := scanner.New(2)
	s.SetRedaction(true)
	s.SetDeduplicateMode(types.DeduplicateSameRuleOnly)
	engine.RegisterDefaults(s)
	var targets []*scanner.Target
	for i := 0; i < len(files); i += 2 {
		targets = append(targets, &scanner.Target{RelPath: files[i], Content: []byte(files[i+1])})
	}
	r, err := s.ScanTargets(t.Context(), targets)
	require.NoError(t, err)
	require.False(t, r.Incomplete)
	require.Equal(t, len(targets), r.FilesScanned)
	var found []types.Finding
	for _, f := range r.Findings {
		if strings.HasPrefix(f.RuleID, "TOXIC_") {
			found = append(found, f)
		}
	}
	return found
}
