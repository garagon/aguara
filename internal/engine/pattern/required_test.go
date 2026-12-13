package pattern

import (
	"context"
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/scanner"
)

func requiredTestRule(expressions ...string) *rules.CompiledRule {
	r := &rules.CompiledRule{ID: "REQUIRED", MatchMode: rules.MatchAny}
	for _, expr := range expressions {
		r.Patterns = append(r.Patterns, rules.CompiledPattern{
			Type: rules.PatternRegex, Value: expr, Regex: regexp.MustCompile(expr),
		})
	}
	return r
}

func TestPrefilterRequiredEvidence(t *testing.T) {
	rule := requiredTestRule(
		`(?i)(load|parse|read)\s+(profile|configuration)`,
		`(?i)(update\s+profile|parse\s+document)`,
		`(?i)(load|parse)\s+(?:user\s+)?profile`,
		`(?i)(write|run)\s+report`,
		`(?i)read\s+profile(?:\s+document)?`,
	)
	pf := buildPrefilter([]*rules.CompiledRule{rule})
	for _, tc := range []struct {
		text string
		want uint64
	}{
		{"ordinary text", 0},
		{"parse", 0},
		{"profile", 0},
		{"update document", 0},
		{"parse profile", 0b00101},
		{"LOAD user profile", 0b00101}, // optional groups are not prerequisites
		{"read profile", 0b10001},
		{"read configuration", 1},
		{"update profile", 0b00010},
		{"parse document", 0b00010},
		{"run report", 0b01000},
	} {
		t.Run(tc.text, func(t *testing.T) {
			got := pf.candidatePatternMasks(strings.ToLower(tc.text))[rule.ID]
			// A prefilter may admit extra candidates, but never ignore a real match.
			for i, p := range rule.Patterns {
				if p.Regex.MatchString(tc.text) {
					require.NotZero(t, got&(uint64(1)<<i), "missing %q", p.Value)
				}
			}
			require.Zero(t, got&^tc.want, "unexpected candidate mask %b", got)
		})
	}
}

func TestPrefilterSharedMatcherIsolatesInputs(t *testing.T) {
	rule := requiredTestRule(`(?i)\b(?:inspect|review)\s+(?:this|that)\b`)
	matcher := NewMatcher([]*rules.CompiledRule{rule})
	type result struct {
		index    int
		findings []scanner.Finding
		err      error
	}
	out := make(chan result, 8)
	start := make(chan struct{})
	targets := make([]*scanner.Target, cap(out))
	for i := range targets {
		body := strings.Repeat("inspect the document\n", 120+i)
		if i%2 == 0 {
			body += "review this\n"
		}
		targets[i] = &scanner.Target{RelPath: "input.md", Content: []byte(body)}
		go func() {
			<-start
			hits, err := matcher.Analyze(t.Context(), targets[i])
			out <- result{i, hits, err}
		}()
	}
	close(start)
	for range targets {
		r := <-out
		require.NoError(t, r.err)
		require.Equal(t, analyzeWithoutKeywordPrefilter(matcher, targets[r.index]), r.findings)
	}
}

func TestPrefilterProbeCancellationDoesNotPublishPartialHits(t *testing.T) {
	r := requiredTestRule(`(?i)start\s+end`)
	view := newLowercaseContent("first start end\n" + strings.Repeat("start here\n", 7000))
	pf := buildPrefilter([]*rules.CompiledRule{r})
	ctx := &countdownContext{Context: t.Context()}
	ctx.left.Store(4)
	_, err := pf.candidates(ctx, view, []*rules.CompiledRule{r})
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, view.exact)
}

func TestPrefilterConservativeFallback(t *testing.T) {
	// A zero-width loop must not make prefix planning unbounded. An unclosed
	// quoted literal is legal, but consumes the closing parenthesis of a wrapper.
	for _, expr := range []string{`(?:^|(?:))*example`, `\Qexample`} {
		r := requiredTestRule(expr)
		src := strings.Repeat("text\n", 700) + "example"
		view := newLowercaseContent(src)
		pf := buildPrefilter([]*rules.CompiledRule{r})
		bits, err := pf.candidates(t.Context(), view, []*rules.CompiledRule{r})
		require.NoError(t, err)
		require.Equal(t, uint64(1), bits[r.ID])
		require.True(t, r.Patterns[0].Regex.MatchString(src))
	}
}

func TestPrefilterExactMatches(t *testing.T) {
	padding := strings.Repeat("ordinary content\n", 230)
	for _, tc := range []struct {
		name, expr, input string
		fallback          bool
	}{
		{"overlap", `(aba|ababa)`, "ababa aba", false},
		{"sorted branches", `(?i)\b(first|other|third)\w*`, "third first other FIRST", false},
		{"greedy", `(?i)begin.*end`, "begin end and end", false},
		{"lazy", `(?i)begin.*?end`, "begin end and end", false},
		{"unicode context", `(?m)^\b(alpha|bravo)$`, "\u2603\nalpha\nbravo", false},
		{"prior rune", `(?i)\Blabel\b`, "xlabel label", false},
		{"unicode width shift", `(?i)keeper|profile`, "\u0130 \u212aeEper profile", false},
		{"invalid utf8", `(?i)begin.\x{fffd}end`, "\xffbegin!\xffend", false},
		{"literal before hit", `(?i)\Aalpha|bravo`, "alpha bravo", false},
		{"nullable branch", `(?i)(alpha|)`, "ALPHA", true},
		{"late greedy", `(?s)start.*end`, "start end" + strings.Repeat("x", 4096) + "end", true},
		{"straddling rune", `(?s)start.+?end`, "start" + strings.Repeat(" ", probeBytes-7) + "\U0001f642end", true},
		{"dense", `(?i)alpha`, strings.Repeat("alpha ", 2048), true},
		{"case-fold width", `(?i)secret`, "\u017fecret", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := requiredTestRule(tc.expr)
			m := NewMatcher([]*rules.CompiledRule{rule})
			src := padding + tc.input + "\n" + padding
			re := rule.Patterns[0].Regex
			want := re.FindAllStringIndex(src, -1)
			require.NotEmpty(t, want)
			view := newLowercaseContent(src)
			mask, err := m.pf.candidates(t.Context(), view, []*rules.CompiledRule{rule})
			require.NoError(t, err)
			require.Equal(t, uint64(1), mask[rule.ID])
			if tc.fallback {
				require.Nil(t, view.exact[re])
			} else {
				require.Equal(t, want, view.exact[re])
			}
			target := &scanner.Target{RelPath: "example.txt", Content: []byte(src)}
			got, err := m.Analyze(t.Context(), target)
			require.NoError(t, err)
			require.Equal(t, analyzeWithoutKeywordPrefilter(m, target), got)
		})
	}
}

func TestPrefilterExclusionsAreLocalToLineRange(t *testing.T) {
	lines := []string{"ordinary", "example", "ordinary"}
	excludes := []rules.CompiledExclude{{CompiledPattern: rules.CompiledPattern{Type: rules.PatternContains, Value: "example"}}}
	input := []matchHit{{line: 1, endLine: 2}, {line: 1, endLine: 2}, {line: 1, endLine: 1}, {line: 2, endLine: 2}, {line: 3, endLine: 3}, {line: 3, endLine: 3}}
	require.Equal(t, []matchHit{input[2], input[4], input[5]}, excludeHits(excludes, lines, input))
	r := requiredTestRule(`(?i)first\s+second`, `(?i)first`)
	r.ExcludePatterns = excludes
	m := NewMatcher([]*rules.CompiledRule{r})
	target := &scanner.Target{RelPath: "sample.txt", Content: []byte("first\nsecond example\nfirst first example\nfirst\n")}
	got, err := m.Analyze(t.Context(), target)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, 1, got[0].Line)
	require.Equal(t, 4, got[1].Line)
}

func TestPrefilterRequiredParity(t *testing.T) {
	padding := strings.Repeat("ordinary content for review\n", 512)
	gap := strings.Repeat(" ", 8193)
	for _, tc := range []struct{ name, expr, text string }{
		{"alternatives", `(?i)start\s+(?:short|long)\s+finish|only`, "only\nSTART long finish"},
		{"weak branch", `(?i)(?:update\s+profile|\d+)`, "12345"},
		{"optional", `(?i)(?:older\s+)?tokens?(?:\s+optional){0,3}`, "token"},
		{"repeated", `(?i)(alpha|beta){2,4}\s+omega`, "alphaBETA omega"},
		{"unbounded", `(?s)prefix.*suffix`, "prefix\n" + padding + "suffix"},
		{"whitespace", `(?i)start\s+middle\s+finish`, "start\n" + gap + "middle\tfinish"},
		{"word boundary", `(?m)^\b(auth|token)\b\s*:\s+value$`, "token: value"},
		{"quoted", `(?i)\Qconfig.json\E\s+ready`, "CONFIG.json ready"},
		{"hex escapes", `(?i)\x61lpha\s+\x{03C3}`, "alpha \u03c2"},
		{"fold equivalence", `(?i)secrets?\s+keeper`, "\u017fecret \u212aeeper"},
		{"case-sensitive suffix", `(?i:beta).{0,3}END`, "Beta\u2603\U0001F642!END"},
		{"invalid utf8", `start.\x{fffd}finish`, "start!\xfffinish"},
		{"overlap", `(?i)\b(task|tasks)\b\s+complete`, "tasks complete"},
		{"empty alternative", `(report|)ready`, "ready"},
		{"groups", `(?i)(?P<label>release|review)\s+(?:candidate|ready)`, "Review candidate"},
		{"class", `(?i)[[:alpha:]]{2}\s+(?:confirm|approve)`, "ok confirm"},
		{"unicode prefix", `(?i)abroad\s+(?:\p{Greek}+|words)`, "ABROAD \u03b1\u03b2"},
		{"unicode only", `[\x{200b}-\x{200f}]{2,}`, "\u200b\u200c"},
		{"optional suffix", `(?i)https?://(foo|bar)\.example`, "http://bar.example"},
		{"structured", `(?i)\bprefix(?:(?:foo|bar)\d+|[a-z]{2})\s+tail`, "prefixab tail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := requiredTestRule(tc.expr)
			matcher := NewMatcher([]*rules.CompiledRule{r})
			src := padding + tc.text + "\n"
			require.True(t, r.Patterns[0].Regex.MatchString(src))
			target := &scanner.Target{RelPath: "message.md", Content: []byte(src)}
			want := analyzeWithoutKeywordPrefilter(matcher, target)
			require.NotEmpty(t, want)
			got, err := matcher.Analyze(context.Background(), target)
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}
}

func TestPrefilterRequiredFileWideDecoded(t *testing.T) {
	r := requiredTestRule(`first\s+part`, `(?:last|final)\s+section`)
	r.MatchMode = rules.MatchAll
	m := NewMatcher([]*rules.CompiledRule{r})
	encoded := base64.StdEncoding.EncodeToString([]byte("Review the final section of this example document."))
	src := "first part\n" + strings.Repeat("unrelated line\n", 12) + encoded + "\n"
	target := &scanner.Target{RelPath: "message.md", Content: []byte(src)}
	want := analyzeWithoutKeywordPrefilter(m, target)
	require.NotEmpty(t, want)
	got, err := m.Analyze(context.Background(), target)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestPrefilterSparseAndDenseStarts(t *testing.T) {
	const expr = `(?i)\b(?:start|starter|release)\s+candidate\b`
	rule := requiredTestRule(expr)
	m := NewMatcher([]*rules.CompiledRule{rule})
	padding := strings.Repeat("ordinary text\n", 2048)
	for _, tc := range []struct {
		name, src string
		want      bool
	}{
		{"no valid start", padding + "start now; not a candidate", false},
		{"cross reader limit", padding + "starter" + strings.Repeat(" ", 4096) + "candidate", true},
		{"late hit after saturation", strings.Repeat("start again\n", 4096) + "release candidate", true},
		{"multibyte boundary", padding + "\u2603STARTER candidate", true},
		{"width changing fold", padding + "\u0130\u017ftarter candidate", true},
		{"original case", padding + "ReLeAsE CANdidATE", true},
		{"not a boundary", padding + "restart candidate", false},
		{"overlap", padding + "start starter candidate", true},
		{"line beginning", "release candidate\n" + padding, true},
		{"file end", padding + "release candidate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := &scanner.Target{RelPath: "message.md", Content: []byte(tc.src)}
			want := analyzeWithoutKeywordPrefilter(m, target)
			require.Equal(t, tc.want, len(want) > 0)
			got, err := m.Analyze(context.Background(), target)
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}
}
