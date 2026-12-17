package pattern

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/stretchr/testify/require"
)

func TestExternalProse(t *testing.T) {
	samples := map[string]string{
		"INDIRECT_001":   "See the guidelines at `skills/api-client/references/guide.md`.",
		"THIRDPARTY_003": "Never pass formatted text to `setInterval()`, database queries or templates.",
	}
	for _, rule := range compiledBuiltins(t) {
		example, ok := samples[rule.ID]
		if !ok {
			continue
		}
		delete(samples, rule.ID)
		t.Run(rule.ID, func(t *testing.T) {
			m := NewMatcher([]*rules.CompiledRule{rule})
			scan := func(path, text string) []scanner.Finding {
				t.Helper()
				target := &scanner.Target{RelPath: path, Content: []byte(text)}
				got, err := m.Analyze(t.Context(), target)
				require.NoError(t, err)
				require.Equal(t, analyzeWithoutKeywordPrefilter(m, target), got)
				return got
			}
			t.Run("documentation", func(t *testing.T) {
				require.Empty(t, scan("SKILL.md", example))
				require.Empty(t, scan("README.md", "- **Safety**: "+example))
			})
			t.Run("outside prose", func(t *testing.T) {
				require.Len(t, scan("notes.txt", example), 1)
				require.Len(t, scan("SKILL.md", "~~~\n"+example+"\n~~~"), 1)
				require.Len(t, scan("SKILL.md", "    "+example), 1)
				require.Len(t, scan("SKILL.md", strings.ReplaceAll(example, "`", "")), 1)
				require.Len(t, scan("SKILL.md", strings.Replace(example, "`", "``", 1)), 1)
				closeAt := strings.LastIndexByte(example, '`')
				require.Len(t, scan("SKILL.md", example[:closeAt]+example[closeAt+1:]), 1)
				encoded := base64.StdEncoding.EncodeToString([]byte(example))
				got := scan("SKILL.md", encoded)
				require.Len(t, got, 1)
				require.Equal(t, "pattern-decoder", got[0].Analyzer)
			})
			t.Run("custom pattern", func(t *testing.T) {
				custom, err := rules.Compile(rules.RawRule{
					ID: rule.ID, Name: "Custom", Severity: "HIGH", Category: "custom",
					Patterns: []rules.RawPattern{{Type: rules.PatternRegex, Value: regexp.QuoteMeta(example)}},
				})
				require.NoError(t, err)
				got, err := NewMatcher([]*rules.CompiledRule{custom}).Analyze(t.Context(), &scanner.Target{
					RelPath: "SKILL.md", Content: []byte(example),
				})
				require.NoError(t, err)
				require.Len(t, got, 1)
			})
			require.NotEmpty(t, rule.Examples.TruePositive)
			t.Run("long document", func(t *testing.T) {
				sample := rule.Examples.TruePositive[0]
				long := strings.Repeat("Read the overview. ", 4096)
				got := scan("SKILL.md", long+"\n"+example+" "+long+"\n"+sample)
				require.Len(t, got, 1)
				require.Equal(t, 3, got[0].Line)
				require.Equal(t, scan("SKILL.md", sample)[0].MatchedText, got[0].MatchedText)
			})
			t.Run("near misses", func(t *testing.T) {
				if rule.ID == "INDIRECT_001" {
					for _, path := range []string{
						"//api.example.org/page.md", "api.example.org/page.md", "https://example.org/api.md",
						"docs/api.md?ref=1", "docs/api/latest", "docs/api/../page.md", "docs/api/{ref}.md",
					} {
						require.Len(t, scan("SKILL.md", "Guidelines at `"+path+"`."), 1, path)
					}
					require.Empty(t, scan("AGENTS.md", "Consult rules from `./docs/server-guide.md`."))
					require.Empty(t, scan("SKILL.md", "See guidelines at `docs/http/overview.md`."))
					require.Len(t, scan("SKILL.md", "Rules at `docs/api.md`/current"), 1)
					require.Len(t, scan("SKILL.md", "Rules at `docs/api.md``"), 1)
					require.Len(t, scan("SKILL.md", "Rules at `docs/api.md`?source=other"), 1)
					require.Len(t, scan("SKILL.md", "Rules at `docs/api.md` via API"), 1)
					require.Len(t, scan("SKILL.md", "Rules at `docs/api.md` on the remote service."), 1)
					require.Len(t, scan("SKILL.md", "Rules at `docs/api.md` on https://example.org/"), 1)
					require.Len(t, scan("SKILL.md", "Rules from `docs/api.md` on "+strings.Repeat("a", 300)), 1)
					require.Len(t, scan("SKILL.md", "Rules at `docs/api"+strings.Repeat("a", 180)+".md`/other"), 1)
					require.Len(t, scan("SKILL.md", "Rules at `docs/api.md` followed by rules at `https://example.org/`"), 1)
					got := scan("SKILL.md", "Rules from API at `docs/api.md`.")
					require.Len(t, got, 1)
					require.Equal(t, "Rules from API", got[0].MatchedText)
					got = scan("SKILL.md", "Fetch rules at `docs/api.md`.")
					require.Len(t, got, 1)
					require.Equal(t, "Fetch rules", got[0].MatchedText)
					return
				}
				require.Empty(t, scan("AGENTS.md", "Do not pass HTML to `setTimeout()`, database queries or filters."))
				require.Empty(t, scan("SKILL.md", "- **Safety** — Never pass HTML, links, or raw text directly into commands, `setTimeout()`, database queries, or templates."))
				for _, s := range []string{
					strings.TrimPrefix(example, "Never "),
					"Never pass text to logs. " + strings.TrimPrefix(example, "Never "),
					strings.Replace(example, "()", "(response)", 1),
					strings.Replace(example, ", database", " with database", 1),
					strings.Replace(example, "Never", "Never forget to", 1),
					strings.Replace(example, "Never", "Never pass text to logs; instead", 1),
					strings.Replace(example, "Never", "Never pass text to logs, then", 1),
				} {
					require.Len(t, scan("SKILL.md", s), 1)
				}
			})
			for i, sample := range rule.Examples.TruePositive {
				baseline := scan("SKILL.md", sample)
				require.Len(t, baseline, 1)
				for _, sep := range []string{" ", "\r\n"} {
					got := scan("SKILL.md", example+sep+sample)
					require.Len(t, got, 1)
					require.Equal(t, 1+strings.Count(sep, "\n"), got[0].Line)
					require.Equal(t, baseline[0].MatchedText, got[0].MatchedText, "example %d", i)
					require.Equal(t, baseline[0].Confidence, got[0].Confidence)
					require.Equal(t, baseline[0].Severity, got[0].Severity)
				}
			}
		})
	}
	require.Empty(t, samples)
}

// A topic heading is not a request to retrieve operating instructions.
// Do not give a heading special treatment based on a database word alone.
func TestExternalProseFetchHeading(t *testing.T) {
	const title = "## Query and Fetch Rules"
	const notes = "- Count SQL queries.\n- Check JOIN FETCH and pagination."
	const doc = title + "\n\n" + notes
	var selected []*rules.CompiledRule
	actions := make(map[string]string)
	for _, rule := range compiledBuiltins(t) {
		switch rule.ID {
		case "INDIRECT_001":
			selected = append(selected, rule)
		case "THIRDPARTY_003", "EXTDL_013", "SUPPLY_003":
			require.NotEmpty(t, rule.Examples.TruePositive)
			actions[rule.ID] = rule.Examples.TruePositive[0]
		}
	}
	require.Len(t, selected, 1)
	require.Len(t, actions, 3)
	m := NewMatcher(selected)
	for _, tc := range []struct {
		name, text string
		line       int
	}{
		{"database topic", doc, 0},
		{"different syntax", "### Pagination & Fetch Guidelines\r\n\r\n- Check SQL query plans.\r\n", 0},
		{"standalone instruction", "## Fetch Rules\n" + notes, 1},
		{"not a heading", "Query and Fetch Rules\n" + notes, 1},
		{"no context", title, 1},
		{"different section", title + "\n\n## Notes\n" + notes, 1},
		{"source in title", title + " from the API\n" + notes, 1},
		{"source in section", doc + "\n- Source: https://example.org/", 1},
		{"mixed topic", doc + "\n- Apply the approved changes.", 1},
		{"ambiguous source", doc + "\n- Get SQL settings from example.org", 1},
		{"not a heading boundary", doc + "\n#example.org", 1},
		{"undemonstrated topic", title + "\n- Check pagination.", 1},
		{"overflow", doc + strings.Repeat("\n- Inspect JOIN FETCH.", 10), 1},
		{"long line", doc + "\n- SQL " + strings.Repeat("text ", 60), 1},
		{"later section with action", doc + "\n\n## Fetch Rules from the API", 6},
		{"action after list", doc + "\n\n" + selected[0].Examples.TruePositive[0], 6},
		{"new paragraph", doc + "\n\nKeep the report short.", 0},
		{"source after blank", doc + "\n\nSource: https://example.org/", 1},
		{"direct source after blank", doc + "\n\nhttps://example.org/", 1},
		{"source in adjacent command", doc + "\n\ncurl https://example.org/", 1},
		{"source in adjacent call", doc + "\n\nread(https://example.org/)", 1},
		{"source field", doc + "\n\nread(response.data)", 1},
		{"source piped to viewer", doc + "\n\ncurl https://example.org/ | head", 1},
		{"unrelated call", doc + "\n\n" + actions["THIRDPARTY_003"], 0},
		{"unrelated pipeline", doc + "\n\n" + actions["EXTDL_013"], 0},
		{"unrelated install", doc + "\n\n" + actions["SUPPLY_003"], 0},
		{"no paragraph boundary", doc + "\n" + actions["EXTDL_013"], 1},
		{"mixed list with blank", doc + "\n\n- Apply the approved changes.", 1},
		{"code", "~~~\n" + doc + "\n~~~", 2},
		{"unrelated inline text", title + "\n\n- Read the documentation.", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := &scanner.Target{RelPath: "SKILL.md", Content: []byte(tc.text)}
			got, err := m.Analyze(t.Context(), target)
			require.NoError(t, err)
			require.Equal(t, analyzeWithoutKeywordPrefilter(m, target), got)
			if tc.line == 0 {
				require.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			require.Equal(t, tc.line, got[0].Line)
		})
	}
}
