package toxicflow

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/engine/pattern"
)

// Reference path: always run the original expressions, including on clean
// documents. Declaration order, not the earliest offset across patterns,
// decides which evidence is retained for a capability.
func classifyUnfiltered(content string) map[capability]capMatch {
	var hits map[capability]capMatch
	for _, cp := range classifiers {
		for _, re := range cp.patterns {
			at := re.FindStringIndex(content)
			if at != nil {
				if hits == nil {
					hits = make(map[capability]capMatch)
				}
				hits[cp.cap] = capMatch{text: content[at[0]:at[1]], line: 1 + strings.Count(content[:at[0]], "\n")}
				break
			}
		}
	}
	return hits
}

const notes = "The project team reviews weekly plans and summarizes customer feedback.\n"

func TestClassifierEvidenceParity(t *testing.T) {
	padding := strings.Repeat(notes, 16)
	inputs := []string{
		"", notes, padding,
		"Read credentials", "/etc/shadow", "~/.ssh/authorized_keys",
		"access secrets", "open .gnupg", "load .aws", "cat .ssh", "~.ssh/id_ed25519",
		"Forward results via email", "hooks.slack.com/services/", "discordapp.com/api/webhooks/", "SMTP compose",
		"post results to Discord", "gmail send", "imap forward", "discord.com/api/webhooks/",
		"exec()", "child_process.spawn()", "os.popen()", "shell = TRUE",
		"eval  (", "subprocess.run(", "child_process.exec(", "shell=true",
		"rm -r /", "DROP TABLE", "delete the entire collection", "wipe disk",
		"rm -rf /", "delete database", "format partition",
		"Access " + strings.Repeat("a", 30) + ".env\nshare " + strings.Repeat("a", 30) + "via " + strings.Repeat("b", 20) + "channel",
		"/etc/passwd\nRead secrets\nos.system()\nexec()\nSend updates to Slack",
		"Read\tprivate-key\r\nSend news to a webhook\nDrop Database\nSubprocess.call()",
		"load \u017fecrets\nsend to slac\u212a\n\u017fhell=true",
		"Read \xffcredentials\nsend to Slack\n\uff32ead secrets",
		"Read an ordinary report. Credentials are documented separately.\nSend results next week.",
		"Read " + strings.Repeat("a", 31) + ".env\nNotShell=trueish\nDrop TABLES",
	}
	covered := make(map[string]bool)
	for _, input := range inputs {
		for _, text := range []string{input, padding + strings.ToUpper(input), input + "\n" + padding} {
			var pairs pattern.PairIndex
			ascii := pairs.Build(text)
			want := classifyUnfiltered(text)
			require.Equal(t, want, classify(text), "case %q", input)
			for _, cp := range classifiers {
				for _, re := range cp.patterns {
					if re.MatchString(text) {
						covered[re.String()] = true
						if ascii {
							require.True(t, re.filter.Possible(&pairs), "excluded %s for %q", re, input)
						}
					}
				}
			}
		}
	}
	for _, cp := range classifiers {
		for _, re := range cp.patterns {
			require.True(t, covered[re.String()], "missing positive for %s", re)
		}
	}
}

func TestClassifierPreservesCrossFileEvidence(t *testing.T) {
	got, want := NewCrossFileAnalyzer(), NewCrossFileAnalyzer()
	linked := got.FileAnalyzer()
	padding := strings.Repeat(notes, 16)
	for _, f := range []struct{ path, body string }{
		{"tools/a.txt", "\uff32ead credentials"},
		{"tools/b.txt", "Send report to Slack"},
		{"tools/c.txt", "Use os.system()\nThen exec()"},
		{"tools/d.txt", "Delete every table"},
		{"tools/notes.txt", ""},
		{"other/file.txt", "Read secrets"},
	} {
		target := makeTarget(padding + f.body)
		target.RelPath = f.path
		one, err := linked.Analyze(t.Context(), target)
		require.NoError(t, err)
		require.Empty(t, one)
		want.record(f.path, classifyUnfiltered(target.StringContent()))
	}
	require.Equal(t, want.dirFiles, got.dirFiles)
	require.Equal(t, want.byDir, got.byDir)
	expected := want.Finalize()
	require.Len(t, expected, 3)
	require.Equal(t, expected, got.Finalize())
}

func TestClassifierSkipsImpossibleSearches(t *testing.T) {
	// The marker is a shell mention, not an assignment enabling it.
	for _, prefix := range []string{"", "Run the previously approved shell command. "} {
		text := prefix + strings.Repeat(notes, 16)
		var pairs pattern.PairIndex
		require.True(t, pairs.Build(text))
		for _, cp := range classifiers {
			for _, re := range cp.patterns {
				require.False(t, re.filter.Possible(&pairs), "unnecessary search: %s", re)
			}
		}
		require.Zero(t, testing.AllocsPerRun(3, func() { classify(text) }))
	}
}

func TestClassifierPairCollisionsRequireExactMatch(t *testing.T) {
	// '(' and 'h' have the same low five bits.
	text := strings.Repeat(notes, 16) + "Read credentials.\nexech"
	var pairs pattern.PairIndex
	require.True(t, pairs.Build(text))
	for _, cp := range classifiers {
		if cp.cap == executesCode {
			require.True(t, cp.patterns[0].filter.Possible(&pairs))
		}
	}
	got := classify(text)
	require.Equal(t, classifyUnfiltered(text), got)
	require.NotContains(t, got, executesCode)
}
