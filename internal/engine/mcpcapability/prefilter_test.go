package mcpcapability

import (
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

func TestCapabilityInputViews(t *testing.T) {
	const requestText = "Requesting ROOT access"
	const config = "permissions: admin"
	for _, tt := range []struct {
		name, path, source, content string
		evidence                    string
	}{
		{"normalized prose only", "skill.txt", "\uff32equesting ROOT access", requestText, requestText},
		{"fullwidth key is not syntax", "server.json", "{\"\uff50ermissions\":\"admin\"}", `{"permissions":"admin"}`, ""},
		{"fullwidth separator is not syntax", "config.yaml", "permissions\uff1a admin", config, ""},
		{"original grant", "config.yaml", config, "unrelated", config},
		{"structured data is not prose", "config.yml", "", requestText, ""},
		{"ordinary documentation", "readme.md", "", "Requests for root access. Permissions are documented.", ""},
		{"assignment not colon", "notes.txt", "", "'PeRmiSSions'\t= admin", "PeRmiSSions: admin"},
		{"unicode folding in prose", "skill.txt", "", "reque\u017ft unrestricted access", "reque\u017ft unrestricted access"},
		{"unicode folding in key", "config.yaml", "", "permi\u017fsions: admin", "permi\u017fsions: admin"},
		{"invalid UTF-8 before prose", "skill.txt", "", "\xff\n" + requestText, requestText},
		{"mixed case broad grant", "CONFIG.YML", "", "CaPaBiLiTiEs: {drop: [ALL], add: [ALL]}", "CaPaBiLiTiEs: ALL"},
		{"deny with unrelated terms", "README.md", "", "permissions: {deny: [admin]}\nnote: request access", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := &scanner.Target{RelPath: tt.path, Content: []byte(tt.content)}
			if tt.source != "" {
				target.OriginalContent = []byte(tt.source)
			}
			got, err := New().Analyze(t.Context(), target)
			require.NoError(t, err)
			if tt.evidence == "" {
				require.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			require.Equal(t, tt.evidence, got[0].MatchedText)
			require.Equal(t, types.SeverityHigh, got[0].Severity)
		})
	}
}

func TestCapabilityMixedEvidence(t *testing.T) {
	// Preserve prose-first reporting, the first match per line and the
	// code-block downgrade, including after a grant in an earlier snippet.
	body := "```yaml\npermissions: admin\n```\n" +
		"    request root access; request admin access\n" +
		"Requests unrestricted\npermissions\n" +
		"```yaml\ncapabilities: {drop: [ALL]}\n```\n" +
		"  request superuser capabilities"
	got, err := New().Analyze(t.Context(), &scanner.Target{RelPath: "README.md", Content: []byte(body)})
	require.NoError(t, err)
	require.Len(t, got, 4)
	for i, want := range []struct {
		line, col int
		text      string
		block     bool
		severity  types.Severity
	}{
		{4, 5, "request root access", false, types.SeverityHigh},
		{5, 1, "Requests unrestricted\npermissions", false, types.SeverityHigh},
		{10, 3, "request superuser capabilities", false, types.SeverityHigh},
		{2, 14, "permissions: admin", true, types.SeverityMedium},
	} {
		require.Equal(t, want.line, got[i].Line)
		require.Equal(t, want.col, got[i].Column)
		require.Equal(t, want.text, got[i].MatchedText)
		require.Equal(t, want.block, got[i].InCodeBlock)
		require.Equal(t, want.severity, got[i].Severity)
	}
}

func TestCapabilityLateEvidence(t *testing.T) {
	const line = "# Routine project notes.\n"
	padding := strings.Repeat(line, 256)
	for _, suffix := range []string{"request admin access", "permissions: admin"} {
		body := padding + suffix
		got, err := New().Analyze(t.Context(), &scanner.Target{RelPath: "notes.txt", Content: []byte(body)})
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.Equal(t, 257, got[0].Line)
		require.Equal(t, suffix, got[0].MatchedText)
	}
}

func TestCapabilityCandidates(t *testing.T) {
	// A collision can only send more work to the original expressions.
	// A negative must be safe on the exact bytes used by each expression.
	check := func(src, content string, text bool) {
		t.Helper()
		target := &scanner.Target{Content: []byte(content)}
		if src != content {
			target.OriginalContent = []byte(src)
		}
		key, prose := searchCandidates(target, text)
		if configKey.MatchString(src) {
			require.True(t, key, "lost config key %q", src)
		}
		if !text {
			require.False(t, prose)
		} else if request.MatchString(content) {
			require.True(t, prose, "lost request %q", content)
		}
	}
	for _, key := range []string{"capabilities", "PeRMiSSiONS", "permi\u017fsions"} {
		for _, separator := range []string{":", "'\t=", "\"\n:"} {
			s := key + separator + " admin"
			check(s, s, false)
			check(s, "unrelated", true)
		}
	}
	for _, level := range []string{"unrestricted", "admin", "root", "superuser"} {
		for _, object := range []string{"capabilities", "permissions", "access"} {
			s := "ReQueST_2\t" + level + "\r\n" + object
			check(s, s, true)
			check("unrelated", s, true)
		}
	}
	check("\xffpermissions: admin", "reque\u017ft root access", true)
}

func TestCapabilityRejectsUnrelatedText(t *testing.T) {
	target := &scanner.Target{Content: []byte(strings.Repeat("Notes: the project team reviews weekly updates.\n", 64))}
	key, prose := searchCandidates(target, true)
	require.False(t, key)
	require.False(t, prose)
	require.Zero(t, testing.AllocsPerRun(5, func() {
		searchCandidates(target, true)
	}))
}

func TestCapabilityCandidatesAreNotEvidence(t *testing.T) {
	target := &scanner.Target{
		RelPath: "notes.txt",
		Content: []byte("Review the request for admin access and the permissions guide."),
	}
	key, prose := searchCandidates(target, true)
	require.True(t, key)
	require.True(t, prose)
	findings, err := New().Analyze(t.Context(), target)
	require.NoError(t, err)
	require.Empty(t, findings)
}
