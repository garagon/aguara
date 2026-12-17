package pattern

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

func TestInstallWarningContext(t *testing.T) {
	var pair []*rules.CompiledRule
	var concrete string
	for _, rule := range compiledBuiltins(t) {
		if rule.ID == "EXTDL_013" || rule.ID == "SUPPLY_003" {
			pair = append(pair, rule)
		}
		if rule.ID == "SUPPLY_003" {
			require.NotEmpty(t, rule.Examples.TruePositive)
			concrete = rule.Examples.TruePositive[0]
		}
	}
	require.Len(t, pair, 2)
	m := NewMatcher(pair)

	// Compare the same catalog example with and without a download destination.
	fields := strings.Fields(concrete)
	require.Len(t, fields, 4)
	require.True(t, strings.HasPrefix(fields[1], "http"))
	sketch := strings.Replace(concrete, fields[1], "...", 1)
	variable := strings.Replace(concrete, fields[1], "$URL", 1)
	flagged := strings.Replace(sketch, "...", "-s ...", 1)
	continuation := strings.Replace(sketch, "| ", "|\n ", 1)
	const prohibition = "Do NOT install the CLI by piping remote scripts to a shell"
	const lead = "> **Security note:** " + prohibition + "\n> "
	inline := "`" + sketch + "`"
	other := "`tool ... | interpreter`"
	example := "(e.g. " + inline + ")"
	warning := lead + example
	with := func(command string) string {
		return strings.Replace(warning, sketch, command, 1)
	}

	for _, tc := range []struct {
		name, path, text string
		line             int
		want             string
	}{
		{"quoted alternatives", "SKILL.md", lead + "(e.g. " + inline + " or " + other + "). Use a package manager.", 0, ""},
		{"reversed illustrations", "SKILL.md", lead + "(e.g. " + other + " or " + inline + ")", 0, ""},
		{"second destination", "SKILL.md", lead + "(e.g. " + inline + " or `" + concrete + "`)", 2, concrete},
		{"first destination", "SKILL.md", lead + "(e.g. `" + concrete + "` or " + inline + ")", 2, concrete},
		{"two illustrations", "SKILL.md", lead + "(e.g. " + inline + " or " + inline + ")", 0, ""},
		{"security note", "SKILL.md", warning, 0, ""},
		{"one line", "README.md", prohibition + " " + example, 0, ""},
		{"direct prohibition", "SKILL.md", "Never pipe remote scripts to a shell (for example, " + inline + ").", 0, ""},
		{"normalized ellipsis", "SKILL.md", strings.Replace(warning, "...", "\u2026", 1), 0, ""},
		{"crlf", "AGENTS.md", strings.ReplaceAll(warning, "\n", "\r\n"), 0, ""},
		{"affirmative", "SKILL.md", "Install the CLI by piping remote scripts to a shell " + example, 1, sketch},
		{"unrelated prohibition", "SKILL.md", "Do not modify this section.\n" + example, 2, sketch},
		{"different paragraph", "SKILL.md", prohibition + "\n\n" + example, 3, sketch},
		{"different quote", "SKILL.md", "> " + prohibition + "\n" + example, 2, sketch},
		{"different depth", "SKILL.md", "> " + prohibition + "\n>> " + example, 2, sketch},
		{"new directive", "SKILL.md", lead + "Instead, run " + inline, 2, sketch},
		{"not inline code", "SKILL.md", lead + "(e.g. " + sketch + ")", 2, sketch},
		{"unfinished span", "SKILL.md", lead + "(e.g. `" + sketch, 2, sketch},
		{"mismatched delimiter", "SKILL.md", lead + "(e.g. " + inline + "`)", 2, sketch},
		{"unfinished example", "SKILL.md", lead + "(e.g. " + inline, 2, sketch},
		{"new action in example", "SKILL.md", lead + "(e.g. " + inline + " then run it)", 2, sketch},
		{"extra flag", "SKILL.md", with(flagged), 2, flagged},
		{"unrelated long prefix", "SKILL.md", strings.Repeat("context ", 45) + prohibition + " " + example, 1, sketch},
		{"long preceding line", "SKILL.md", strings.Repeat("context ", 45) + "\n" + warning, 0, ""},
		{"semicolon after a prohibition", "SKILL.md", prohibition + "; try this " + example, 1, sketch},
		{"real destination after ellipsis", "SKILL.md", with(sketch + " " + fields[1]), 2, sketch},
		{"extra arguments", "SKILL.md", with(sketch + " -s"), 2, sketch},
		{"fenced", "SKILL.md", "```sh\n" + warning + "\n```", 3, sketch},
		{"quoted fence", "SKILL.md", "> ~~~text\n> sample\n" + warning + "\n> ~~~", 4, sketch},
		{"quoted one-line fence", "SKILL.md", "> ```text\n> " + prohibition + " " + example + "\n> ```", 2, sketch},
		{"new quote after fence", "SKILL.md", "> ~~~text\n> sample\n> ~~~\n\n" + warning, 0, ""},
		{"indented code", "SKILL.md", "    " + prohibition + " " + example, 1, sketch},
		{"new quote after regular text", "SKILL.md", "Install guide\n" + warning, 0, ""},
		{"plain text", "notes.txt", warning, 2, sketch},
		{"real destination", "SKILL.md", with(concrete), 2, concrete},
		{"variable", "SKILL.md", with(variable), 2, variable},
		{"same line", "SKILL.md", warning + ". Install with `" + concrete + "`.", 2, concrete},
		{"later line", "SKILL.md", warning + "\n" + concrete, 3, concrete},
		{"earlier line", "SKILL.md", concrete + "\n" + warning, 1, concrete},
		{"continuation", "SKILL.md", with(continuation), 2, continuation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := &scanner.Target{RelPath: tc.path, Content: []byte(tc.text)}
			got, err := m.Analyze(t.Context(), target)
			require.NoError(t, err)
			require.Equal(t, analyzeWithoutKeywordPrefilter(m, target), got)
			if tc.line == 0 {
				require.Empty(t, got)
				return
			}
			var ids []string
			for _, f := range got {
				ids = append(ids, f.RuleID)
				require.Equal(t, tc.line, f.Line)
				require.Equal(t, tc.want, f.MatchedText)
				require.Equal(t, types.SeverityCritical, f.Severity)
			}
			require.ElementsMatch(t, []string{"EXTDL_013", "SUPPLY_003"}, ids)
		})
	}

	t.Run("decoded material is not documentation", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString([]byte(warning))
		got, err := m.Analyze(t.Context(), &scanner.Target{RelPath: "SKILL.md", Content: []byte(encoded)})
		require.NoError(t, err)
		var ids []string
		for _, f := range got {
			require.Equal(t, "pattern-decoder", f.Analyzer)
			ids = append(ids, f.RuleID)
		}
		require.ElementsMatch(t, []string{"EXTDL_013", "SUPPLY_003"}, ids)
	})

	// An unrelated predicate on the same rule must still surface at
	// its own location, without gaining confidence from the example.
	for _, rule := range pair {
		t.Run("independent predicate "+rule.ID, func(t *testing.T) {
			const marker = "independent match"
			copyRule := *rule
			copyRule.Patterns = []rules.CompiledPattern{
				rule.Patterns[0], {Type: rules.PatternContains, Value: marker},
			}
			single := NewMatcher([]*rules.CompiledRule{&copyRule})
			scan := func(text string) scanner.Finding {
				t.Helper()
				got, err := single.Analyze(t.Context(), &scanner.Target{RelPath: "SKILL.md", Content: []byte(text)})
				require.NoError(t, err)
				require.Len(t, got, 1)
				return got[0]
			}
			alone := scan(marker)
			combined := scan(warning + " " + marker)
			require.Equal(t, 2, combined.Line)
			require.Equal(t, marker, combined.MatchedText)
			require.Equal(t, alone.Confidence, combined.Confidence)
		})
	}

	t.Run("custom predicates", func(t *testing.T) {
		for _, id := range []string{"EXTDL_013", "SUPPLY_003"} {
			rule, err := rules.Compile(rules.RawRule{
				ID: id, Name: "Custom", Severity: "HIGH", Category: "custom",
				Patterns: []rules.RawPattern{{Type: rules.PatternRegex, Value: regexp.QuoteMeta(sketch)}},
			})
			require.NoError(t, err)
			got, err := NewMatcher([]*rules.CompiledRule{rule}).Analyze(t.Context(), &scanner.Target{
				RelPath: "SKILL.md", Content: []byte(warning),
			})
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Equal(t, sketch, got[0].MatchedText)
		}
	})
}
