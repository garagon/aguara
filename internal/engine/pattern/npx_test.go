package pattern_test

import (
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/engine/pattern"
	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/stretchr/testify/require"
)

func TestNPXVersionPins(t *testing.T) {
	const cmd = `"command":"npx"`
	const pinned = `{` + cmd + `,"args":["-y","@scope/tool@1.2.3"]}`
	const floating = `{` + cmd + `,"args":["@scope/tool"]}`
	const add = "claude mcp add docs -- npx "
	config := func(args string) string {
		return `{` + cmd + `,"args":[` + args + `]}`
	}
	for _, tc := range []struct {
		name, file, input string
		line              int // zero means no version warning
	}{
		{"scoped", "mcp.json", pinned, 0},
		{"plain", "mcp.json", config(`"server@0.0.1"`), 0},
		{"options and server args", "mcp.json", config(`"--yes","--","@example/mcp@1.2.3-beta.1+build.5","--stdio","latest"`), 0},
		{"separator", "mcp.json", config(`"--","server@v1.2.3"`), 0},
		{"escaped package", "mcp.json", config(`"tool\u00401.2.3"`), 0},
		{"args first", "config.json", "{\r\n  \"args\": [\"server@1.2.3\"],\r\n  " + cmd + "\r\n}", 0},
		{"server map", "settings.json", `{"servers":{"docs":` + pinned + `}}`, 0},
		{"unpinned", "mcp.json", floating, 1},
		{"tag", "mcp.json", config(`"@scope/server@latest"`), 1},
		{"range", "mcp.json", config(`"tool@^1.2.3"`), 1},
		{"partial", "mcp.json", config(`"tool@1.2"`), 1},
		{"wildcard", "mcp.json", config(`"tool@1.x"`), 1},
		{"out of range number", "mcp.json", config(`"tool@9007199254740992.2.3"`), 1},
		{"invalid suffix", "mcp.json", config(`"tool@1.2.3+build?"`), 1},
		{"invalid scope", "mcp.json", config(`"@scope@1.2.3"`), 1},
		{"normalized version", "mcp.json", config("\"tool@\uff11.2.3\""), 1},
		{"wrong case", "mcp.json", `{"command":"NPX","args":["tool@1.2.3"]}`, 1},
		{"options not argv", "mcp.json", `{` + cmd + `,"args":{"value":["tool@1.2.3"]}}`, 1},
		{"conflicting spelling", "mcp.json", `{` + cmd + `,"args":["tool@1.2.3"],"Args":["tool"]}`, 1},
		{"nested without pin", "mcp.json", `{"a":{"args":["dummy@1.2.3"]},"b":` + floating + `}`, 1},
		{"deeply nested", "mcp.json", strings.Repeat("[", 72) + pinned + strings.Repeat("]", 72), 1},
		{"dynamic", "mcp.json", config(`"tool@${VERSION}"`), 1},
		{"not a registry name", "mcp.json", config(`"owner/project@1.2.3"`), 1},
		{"version in data", "mcp.json", config(`"tool","other@1.2.3"`), 1},
		{"unknown flag", "mcp.json", config(`"--package","other@1.2.3","tool"`), 1},
		{"invalid argument", "mcp.json", config(`"tool@1.2.3",false`), 1},
		{"no args", "mcp.json", `{` + cmd + `}`, 1},
		{"duplicate args", "mcp.json", `{` + cmd + `,"args":["tool"],"args":["tool@1.2.3"]}`, 1},
		{"duplicate command", "mcp.json", `{` + cmd + `,` + cmd + `,"args":["tool@1.2.3"]}`, 1},
		{"nested args", "mcp.json", `{` + cmd + `,"nested":{"args":["tool@1.2.3"]}}`, 1},
		{"different servers", "mcp.json", `{"a":{` + cmd + `},"b":{"args":["tool@1.2.3"]}}`, 1},
		{"same line", "mcp.json", `[` + pinned + `,` + floating + `]`, 1},
		{"only second line", "mcp.json", "[" + pinned + ",\n" + floating + "]", 2},
		{"outer pin", "mcp.json", `{"args":["a@1.2.3"],` + cmd + ",\n" + `"nested":` + floating + `}`, 2},
		{"incomplete JSON", "mcp.json", strings.TrimSuffix(pinned, "}"), 1},
		{"second JSON value", "mcp.json", pinned + " {}", 1},
		{"nonstandard snippet", "README.md", `'command': 'npx', 'args': ['tool']`, 1},
		{"fenced example", "SKILL.md", "Install:\n```json\n" + pinned + "\n```\n", 0},
		{"fenced neighbors", "README.md", "~~~json\r\n" + pinned + "\r\n~~~\r\n~~~json\r\n" + floating + "\r\n~~~", 5},
		{"other content", "SKILL.md", "```json\n" + pinned + "\n```\n" + floating, 4},
		{"unclosed example", "README.md", "```json\n" + pinned, 2},
		{"fragment split between examples", "SKILL.md", "```json\n{" + cmd + ",\n```\n```json\n\"args\":[\"tool@1.2.3\"]}\n```", 2},
		{"not markdown", "mcp.json", "```json\n" + pinned + "\n```\n", 2},
		{"inline add example", "SKILL.md", "Use `" + add + "tool@1.2.3`.", 0},
		{"inline add version expansion", "SKILL.md", "Use `" + add + "tool@1.2.3$SUFFIX`.", 1},
		{"unpaired shell backtick", "setup.txt", add + "tool@1.2.3`suffix`", 1},
		{"literal command", "SKILL.md", add + "tool@1.2.3", 0},
		{"quoted package", "setup.txt", add + `-y '@scope/tool@1.2.3' --stdio`, 0},
		{"quoted range", "setup.txt", add + `"tool@~1.2.3"`, 1},
		{"inline markdown", "README.md", "Install with " + add + `--yes "docs@2.4.1" --stdio`, 0},
		{"two same line", "setup.txt", add + "tool@1.2.3 && " + add + "tool", 1},
		{"unterminated quote", "setup.txt", add + `"tool@1.2.3`, 1},
		{"two separators", "setup.txt", add + "-- -- tool@1.2.3", 1},
		{"only selector", "setup.txt", add + "--yes", 1},
		{"argument is not package", "SKILL.md", add + "tool other@1.2.3", 1},
		{"unknown switch", "setup.txt", add + "--config other@1.2.3 tool", 1},
		{"suffix expansion", "SKILL.md", add + "tool@1.2.3$SUFFIX", 1},
		{"separate line", "SKILL.md", add + "\nother@1.2.3", 1},
		{"both commands", "SKILL.md", add + "tool@1.2.3\n" + add + "tool", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := builtinRulesMatcher(t).Analyze(t.Context(), &scanner.Target{RelPath: tc.file, Content: []byte(tc.input)})
			require.NoError(t, err)
			var lines []int
			for _, f := range got {
				if f.RuleID == "MCPCFG_001" {
					lines = append(lines, f.Line)
				}
			}
			if tc.line == 0 {
				require.Empty(t, lines)
			} else {
				require.Equal(t, []int{tc.line}, lines)
			}
		})
	}
}

func TestNPXCustomPatternUnchanged(t *testing.T) {
	rule := compileTestRule(t, rules.RawRule{
		ID: "MCPCFG_001", Name: "All npx commands", Severity: "LOW", Category: "mcp-config", MatchMode: "any",
		Patterns: []rules.RawPattern{{Type: rules.PatternRegex, Value: `"command":"npx"`}},
	})
	got, err := pattern.NewMatcher([]*rules.CompiledRule{rule}).Analyze(t.Context(), &scanner.Target{
		RelPath: "mcp.json", Content: []byte(`{"command":"npx","args":["server@1.2.3"]}`),
	})
	require.NoError(t, err)
	require.Len(t, got, 1)
}
