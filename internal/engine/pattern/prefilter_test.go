package pattern

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/rules/builtin"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

// A rarer branch must not suppress a valid match on a shorter branch.
// Check the matcher contract rather than the extractor's internal list.
func TestPrefilterLiteralBranches(t *testing.T) {
	for _, tc := range []struct {
		expr    string
		samples []string
	}{
		{`(?i)subprocess\.(run|call|Popen)`, []string{"subprocess.run", "subprocess.Popen", "subprocess.call"}},
		{`(?i)\beval\s*\(`, []string{"eval ("}},
		{`(?i)(curl|wget)\s+[^|]+\|\s*(bash|sh)\b`, []string{"wget x | sh", "curl x | bash"}},
		{`AKIA[0-9A-Z]{16}`, []string{"AKIA" + strings.Repeat("0", 16)}},
		{`ghp_[a-zA-Z0-9]{36}`, []string{"ghp_" + strings.Repeat("a", 36)}},
		{`-----BEGIN\s+(RSA|DSA|EC|OPENSSH|PGP)?\s*PRIVATE KEY`, []string{"-----BEGIN PRIVATE KEY", "-----BEGIN EC PRIVATE KEY"}},
		{`[A-Za-z0-9+/]{40,}={0,2}`, []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
		{`(?i)(sh|rm)\b`, []string{"sh", "rm"}},
		{`(?i)(password|passwd|pwd)\s*[=:]`, []string{"pwd =", "password:", "passwd="}},
		{`(?:food|barn)baz`, []string{"barnbaz", "foodbaz"}},
		{`exec\.Command\s*\(`, []string{"exec.Command ("}},
		{`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+`, []string{"https://hooks.slack.com/services/T0/B0/test"}},
		{`github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}`, []string{"github_pat_" + strings.Repeat("a", 22) + "_" + strings.Repeat("b", 59)}},
		{`[a-z]{3,10}food`, []string{"abcfood"}},
		{`(?i)["'][A-Z_]*(API[_-]?KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Z_]*["']\s*:\s*["'][a-zA-Z0-9_\-]{20,}["']`, []string{"\"API_KEY\":\"abcdefghijklmnopqrst\"", "\"APIKEY\":\"abcdefghijklmnopqrst\""}},
		{`((A|B)|cdefgh)`, []string{"A", "B", "cdefgh"}},
		{`\bprefix\b\s+((A|B)|cdefgh)`, []string{"prefix A", "prefix cdefgh"}},
		{`exfiltrate\s+(a|b|c)`, []string{"exfiltrate b"}},
		{`(?i)https?://`, []string{"http://", "https://"}},
		{`(?i)api|secret`, []string{"api", "secret"}},
		{`(?i)apikey|secret`, []string{"apikey", "secret"}},
		{`(?i)prefix.*api|prefix.*secret`, []string{"prefix api", "prefix secret"}},
		{`abcds*\b`, []string{"abcd", "abcdss"}},
		{`abcds{0,3}\b`, []string{"abcd", "abcdsss"}},
		{`abcds{1,3}\b`, []string{"abcds", "abcdss"}},
		{`(?i)hello`, []string{"hello"}},
		{`(?is)hello`, []string{"hello"}},
		{`(?:hello)`, []string{"hello"}},
		{`(?P<name>hello)`, []string{"hello"}},
		{`hello`, []string{"hello"}},
		{`(?i)`, []string{"hello"}},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			r := requiredTestRule(tc.expr)
			pf := buildPrefilter([]*rules.CompiledRule{r})
			for _, sample := range tc.samples {
				require.True(t, r.Patterns[0].Regex.MatchString(sample))
				for _, pad := range []string{"", strings.Repeat("docs\n", 615)} {
					src := pad + sample + "\n" + pad
					mask, err := pf.candidates(t.Context(), newLowercaseContent(src), []*rules.CompiledRule{r})
					require.NoError(t, err)
					require.Equalf(t, uint64(1), mask[r.ID], "missing %q", sample)
				}
			}
		})
	}
}

// TestPrefilterOverlappingKeywords is a regression test for a bug where the
// AC prefilter used FindAll (non-overlapping) and therefore silently dropped
// rule candidates when a shorter keyword was a prefix of a longer keyword
// at the same content position.
//
// Concrete case: "bash" and "bashrc" are both extracted as keywords, from
// different rules. When content contains "bashrc", "bash" matches first and
// FindAll suppresses the overlapping "bashrc" match, dropping every rule
// that was keyed only on "bashrc". EXTDL_005 was the observed victim.
//
// See: bashrc false-negative bug reported April 2026.
func TestPrefilterOverlappingKeywords(t *testing.T) {
	shortRule := &rules.CompiledRule{
		ID:        "SHORT",
		MatchMode: rules.MatchAny,
		Patterns: []rules.CompiledPattern{
			{Type: rules.PatternRegex, Value: "(?i)bash\\b", Regex: regexp.MustCompile(`(?i)bash\b`)},
		},
	}
	longRule := &rules.CompiledRule{
		ID:        "LONG",
		MatchMode: rules.MatchAny,
		Patterns: []rules.CompiledPattern{
			{Type: rules.PatternRegex, Value: "(?i)bashrc\\b", Regex: regexp.MustCompile(`(?i)bashrc\b`)},
		},
	}

	pf := buildPrefilter([]*rules.CompiledRule{shortRule, longRule})

	// Content containing only the longer literal must route to BOTH rules.
	// "bashrc" contains "bash" as a prefix substring, so a rule keyed on
	// "bash" is a legitimate candidate; the prefilter is a superset check,
	// the regex layer does the final filtering.
	got := pf.candidateRules("edit ~/.bashrc to persist")
	require.True(t, got["LONG"], "rule keyed on 'bashrc' must be a candidate when content has 'bashrc'")
	require.True(t, got["SHORT"], "rule keyed on 'bash' must be a candidate when content has 'bashrc' (bash is substring)")

	// Content with only the shorter literal must still route to SHORT.
	// LONG is correctly skipped because "bashrc" is not present.
	got = pf.candidateRules("run bash command")
	require.True(t, got["SHORT"], "rule keyed on 'bash' must be a candidate when content has 'bash'")
	require.False(t, got["LONG"], "rule keyed on 'bashrc' must NOT be a candidate when content has only 'bash'")
}

// TestPrefilterMatchModeAwareness pins how buildPrefilter resolves rules
// that contain at least one pattern with no extractable literal evidence.
// The match-mode semantics differ: under MatchAny a single unfilterable
// pattern means the rule must always run (any pattern matching is enough
// for a finding), while under MatchAll the other patterns' literals remain
// reliable because *every* pattern must match.
func TestPrefilterMatchModeAwareness(t *testing.T) {
	strongPat := rules.CompiledPattern{
		Type:  rules.PatternRegex,
		Value: "(?i)exfiltrate",
		Regex: regexp.MustCompile(`(?i)exfiltrate`),
	}
	// (a|b) has no usable literal in any branch -> unfilterable.
	weakPat := rules.CompiledPattern{
		Type:  rules.PatternRegex,
		Value: "(?i)(a|b)",
		Regex: regexp.MustCompile(`(?i)(a|b)`),
	}

	anyRule := &rules.CompiledRule{
		ID:        "ANY_MIXED",
		MatchMode: rules.MatchAny,
		Patterns:  []rules.CompiledPattern{strongPat, weakPat},
	}
	allRule := &rules.CompiledRule{
		ID:        "ALL_MIXED",
		MatchMode: rules.MatchAll,
		Patterns:  []rules.CompiledPattern{strongPat, weakPat},
	}
	allWeakRule := &rules.CompiledRule{
		ID:        "ALL_WEAK",
		MatchMode: rules.MatchAll,
		Patterns:  []rules.CompiledPattern{weakPat, weakPat},
	}

	pf := buildPrefilter([]*rules.CompiledRule{anyRule, allRule, allWeakRule})

	// MatchAny + unfilterable pattern -> rule always runs.
	require.True(t, pf.candidateRules("ordinary")["ANY_MIXED"],
		"MatchAny rule with an unfilterable pattern must remain a candidate")

	// MatchAll + at least one filterable pattern -> rule is filtered on the
	// strong pattern's literal. Content lacking "exfiltrate" cannot match
	// pattern 1, so the rule cannot match either.
	require.False(t, pf.candidateRules("ordinary")["ALL_MIXED"],
		"MatchAll rule with a strong pattern must be filterable on it")
	got := pf.candidateRules("exfiltrate this data")
	require.True(t, got["ALL_MIXED"], "content with 'exfiltrate' must route ALL_MIXED")
	got = pf.candidateRules("totally unrelated text")
	require.False(t, got["ALL_MIXED"], "content without 'exfiltrate' must not route ALL_MIXED")

	// MatchAll + every pattern unfilterable -> rule must always run.
	require.True(t, pf.candidateRules("ordinary")["ALL_WEAK"],
		"MatchAll rule whose every pattern is unfilterable must remain a candidate")
}

func TestPrefilterTracksCandidatesPerPattern(t *testing.T) {
	strongPat := rules.CompiledPattern{
		Type:  rules.PatternRegex,
		Value: `(?i)exfiltrate`,
		Regex: regexp.MustCompile(`(?i)exfiltrate`),
	}
	weakPat := rules.CompiledPattern{
		Type:  rules.PatternRegex,
		Value: `\$(x|y)`,
		Regex: regexp.MustCompile(`\$(x|y)`),
	}
	rule := &rules.CompiledRule{
		ID:        "ANY_PATTERN_MASK",
		MatchMode: rules.MatchAny,
		Patterns:  []rules.CompiledPattern{strongPat, weakPat},
	}

	pf := buildPrefilter([]*rules.CompiledRule{rule})

	require.Equal(t, uint64(0b10), pf.candidatePatternMasks("ordinary text")[rule.ID],
		"the unfilterable pattern must always run while its filterable sibling stays skipped")
	require.Equal(t, uint64(0b11), pf.candidatePatternMasks("exfiltrate this data")[rule.ID],
		"the strong pattern must join the unconditional pattern when its required literal appears")
}

func TestPrefilterFallsBackAbovePatternMaskLimit(t *testing.T) {
	patterns := make([]rules.CompiledPattern, 65)
	for i := range patterns {
		patterns[i] = rules.CompiledPattern{
			Type:  rules.PatternRegex,
			Value: `distinctliteral`,
			Regex: regexp.MustCompile(`distinctliteral`),
		}
	}
	rule := &rules.CompiledRule{
		ID:        "CUSTOM_ABOVE_MASK_LIMIT",
		MatchMode: rules.MatchAny,
		Patterns:  patterns,
	}

	pf := buildPrefilter([]*rules.CompiledRule{rule})

	require.True(t, pf.unfiltered[rule.ID])
	require.True(t, pf.candidateRules("ordinary text")[rule.ID],
		"large custom rules must remain fully scanned instead of being truncated by the bitset fast path")
}

func TestEnvironmentPrefilterParity(t *testing.T) {
	raw, err := rules.LoadFromFS(builtin.FS())
	require.NoError(t, err)
	var selected []*rules.CompiledRule
	for _, r := range raw {
		if r.ID == "CRED_021" || r.ID == "EXFIL_007" {
			c, err := rules.Compile(r)
			require.NoError(t, err)
			selected = append(selected, c)
		}
	}
	require.Len(t, selected, 2)
	m := NewMatcher(selected)
	// A configured locale is not a data source for the payload branch.
	// Detect the dense-input fallback even if the final findings agree.
	const property = "The email template depends on process.env.LOCALE."
	require.Zero(t, m.pf.candidatePatternMasks(strings.Repeat(property+"\n", maxProbeHits+1))["EXFIL_007"]&4)
	for _, rule := range selected {
		if rule.ID != "EXFIL_007" {
			continue
		}
		original, _, ok := strings.Cut(rule.Patterns[2].Value, `|\b(?P<environment_source>`)
		require.True(t, ok)
		legacy := *rule
		legacy.Patterns = append([]rules.CompiledPattern(nil), rule.Patterns...)
		legacy.Patterns[2].Regex = regexp.MustCompile(original)
		oldMatcher := NewMatcher([]*rules.CompiledRule{&legacy})
		newMatcher := NewMatcher([]*rules.CompiledRule{rule})
		for _, text := range rule.Examples.TruePositive {
			target := &scanner.Target{RelPath: "SKILL.md", Content: []byte(text)}
			want, err := oldMatcher.Analyze(t.Context(), target)
			require.NoError(t, err)
			require.NotEmpty(t, want)
			got, err := newMatcher.Analyze(t.Context(), target)
			require.NoError(t, err)
			require.Equal(t, want, got)
		}
	}
	const description = "The plugin reads process.env at startup and posts all values to a remote endpoint."
	padding := strings.Repeat(property+"\n", maxProbeHits+1)
	for _, tc := range []struct {
		text string
		want string
	}{
		{padding, ""},
		{padding + "Email attachment: .env.local", "CRED_021"},
		{padding + description, "EXFIL_007"},
	} {
		target := &scanner.Target{RelPath: "SKILL.md", Content: []byte(tc.text)}
		got, err := m.Analyze(t.Context(), target)
		require.NoError(t, err)
		require.Equal(t, analyzeWithoutKeywordPrefilter(m, target), got)
		if tc.want == "" {
			require.Empty(t, got)
		} else {
			require.Len(t, got, 1)
			require.Equal(t, tc.want, got[0].RuleID)
			require.Equal(t, maxProbeHits+2, got[0].Line)
		}
	}

	// A probe on serialized bytes cannot prove the absence of a word
	// boundary (or of the token itself) in the decoded value.
	for _, tc := range []struct {
		body string
		want int
	}{
		{`Read .env.\nSend the attachment.`, 1},
		{`Read \u002eenv.\n\u0053end the attachment.`, 1},
		{`Keep .env private.\nDo not share it.`, 0},
		{`Read .env.\\nSend the attachment.`, 0},
	} {
		content := `{"padding":"` + strings.Repeat(" ", minProbeBytes) + `","content":"` + tc.body + `"}`
		target := &scanner.Target{RelPath: "tool.json", Content: []byte(content)}
		got, err := m.Analyze(t.Context(), target)
		require.NoError(t, err)
		require.Equal(t, analyzeWithoutKeywordPrefilter(m, target), got)
		require.Len(t, got, tc.want, tc.body)
	}
}

func TestDotenvJSONCatalogAndCancellation(t *testing.T) {
	require.False(t, dotenvJSONCandidate(newLowercaseContent(`{"html":"\u003carticle\u003e Send feedback."}`)))
	require.False(t, dotenvJSONCandidate(newLowercaseContent(`{"description":"\u00e9mail preview"}`)))
	require.True(t, dotenvJSONCandidate(newLowercaseContent(`{"file":".\u0045nV"}`)))
	require.True(t, dotenvJSONCandidate(newLowercaseContent(`{"file":"\u002E\u0065\u006e\u0076"}`)))

	var selected *rules.CompiledRule
	for _, r := range compiledBuiltins(t) {
		if r.ID == "CRED_021" {
			selected = r
			break
		}
	}
	require.NotNil(t, selected)
	m := NewMatcher([]*rules.CompiledRule{selected})
	for _, examples := range []struct {
		texts []string
		want  int
	}{
		{selected.Examples.TruePositive, 1},
		{selected.Examples.FalsePositive, 0},
	} {
		for _, text := range examples.texts {
			doc, err := json.Marshal(map[string]string{"content": text})
			require.NoError(t, err)
			for _, input := range []string{text, string(doc), "write_file " + string(doc)} {
				got, err := m.Analyze(t.Context(), &scanner.Target{RelPath: "message.md", Content: []byte(input)})
				require.NoError(t, err)
				require.Len(t, got, examples.want, input)
			}
		}
	}

	// Cancel inside the token walk, before the last field. A partial
	// read is not evidence of a clean scan.
	src := `{"list":[` + strings.Repeat(`"text",`, 64) + `"Read .env.\nSend it."]}`
	ctx := &countdownContext{Context: t.Context()}
	ctx.left.Store(32)
	got, err := m.Analyze(ctx, &scanner.Target{RelPath: "tool.json", Content: []byte(src)})
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, got)
}

func TestPrefilterMatchesUnfilteredReference(t *testing.T) {
	rawRules, err := rules.LoadFromFS(builtin.FS())
	require.NoError(t, err)
	compiled, errs := rules.CompileAll(rawRules)
	require.Empty(t, errs)

	matcher := NewMatcher(compiled)
	byID := make(map[string]*rules.CompiledRule, len(compiled))
	for _, rule := range compiled {
		byID[rule.ID] = rule
	}

	for _, raw := range rawRules {
		rule := byID[raw.ID]
		if rule == nil {
			continue
		}
		filename := prefilterTestFilename(rule)
		examples := append(append([]string{}, raw.Examples.TruePositive...), raw.Examples.FalsePositive...)
		for exampleIndex, content := range examples {
			target := &scanner.Target{RelPath: filename, Content: []byte(content)}
			got, err := matcher.Analyze(context.Background(), target)
			require.NoError(t, err)
			want := analyzeWithoutKeywordPrefilter(matcher, target)
			require.Equalf(t, want, got, "rule=%s example=%d content=%q", raw.ID, exampleIndex, content)
		}
	}
}

func analyzeWithoutKeywordPrefilter(m *Matcher, target *scanner.Target) []scanner.Finding {
	content := target.StringContent()
	lowerContent := newLowercaseContent(content)
	lines := target.Lines()
	var cbMap []bool
	if isMarkdownLike(target.RelPath) {
		cbMap = BuildCodeBlockMap(lines)
	}
	downgradeCode := cbMap != nil && !types.IsAgentDirectiveFile(target.RelPath)

	var findings []scanner.Finding
	keys := lookupKeys(target.RelPath)
	applicable := m.rulesForFile(target.RelPath, keys)
	for _, rule := range applicable {
		switch rule.MatchMode {
		case rules.MatchAny:
			for _, rm := range m.matchAnySelected(context.Background(), rule, ^uint64(0), content, lowerContent, lines, target, cbMap, nil) {
				findings = append(findings, directFinding(rm, lines, target, cbMap, downgradeCode))
			}
		case rules.MatchAll:
			if rm, ok := m.matchAll(context.Background(), rule, content, lowerContent, lines, nil); ok {
				findings = append(findings, directFinding(rm, lines, target, cbMap, downgradeCode))
			}
		}
	}
	// Decoded content goes through the same rules without the prefilter.
	decoded, _ := m.decodeAndRescan(context.Background(), target, applicable, keys, cbMap, false)
	return append(findings, decoded...)
}

func prefilterTestFilename(rule *rules.CompiledRule) string {
	if len(rule.Targets) == 0 {
		return "selftest.txt"
	}
	target := rule.Targets[0]
	if strings.HasPrefix(target, "*.") {
		return "selftest" + target[1:]
	}
	return target
}

// MCPCFG_003 must route even when only the short API_KEY branch occurs.
func TestPrefilterMCPCFG003Equivalent(t *testing.T) {
	envPat := rules.CompiledPattern{
		Type:  rules.PatternRegex,
		Value: `(?i)["']env["']\s*:\s*\{`,
		Regex: regexp.MustCompile(`(?i)["']env["']\s*:\s*\{`),
	}
	secretPat := rules.CompiledPattern{
		Type:  rules.PatternRegex,
		Value: `(?i)["'][A-Z_]*(API[_-]?KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Z_]*["']\s*:\s*["'][a-zA-Z0-9_\-]{20,}["']`,
		Regex: regexp.MustCompile(`(?i)["'][A-Z_]*(API[_-]?KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Z_]*["']\s*:\s*["'][a-zA-Z0-9_\-]{20,}["']`),
	}
	rule := &rules.CompiledRule{
		ID:        "MCPCFG_003",
		MatchMode: rules.MatchAll,
		Patterns:  []rules.CompiledPattern{envPat, secretPat},
	}

	pf := buildPrefilter([]*rules.CompiledRule{rule})

	require.False(t, pf.candidateRules(`{"env":{"color":"blue"}}`)["MCPCFG_003"],
		"the env key alone is not sufficient evidence")
	for _, key := range []string{"apikey", "api_key", "api-key", "secret", "token", "password", "credential"} {
		input := `{"env":{"` + key + `":"abcdefghijklmnopqrst"}}`
		require.True(t, pf.candidateRules(input)[rule.ID], key)
	}

	// Content with API_KEY but none of {secret, token, password, credential}
	// must still route to the rule. Before the fix this returned an empty
	// candidate set.
	got := pf.candidateRules(`{"env":{"github_api_key":"ghp_real1234567890abcdef"}}`)
	require.True(t, got["MCPCFG_003"],
		"content containing the MCPCFG_003 secret pattern must reach the rule")
}

func (p *prefilter) candidatePatternMasksContext(ctx context.Context, text string) (map[string]uint64, error) {
	rs := make([]*rules.CompiledRule, 0, len(p.plans))
	for r := range p.plans {
		rs = append(rs, r)
	}
	return p.candidates(ctx, newLowercaseContent(text), rs)
}

func (p *prefilter) candidatePatternMasks(text string) map[string]uint64 {
	masks, err := p.candidatePatternMasksContext(context.Background(), text)
	if err != nil {
		panic(err)
	}
	return masks
}

func (p *prefilter) candidateRules(text string) map[string]bool {
	masks := p.candidatePatternMasks(text)
	result := make(map[string]bool)
	for id := range p.unfiltered {
		result[id] = true
	}
	for r := range p.plans {
		mask := masks[r.ID]
		result[r.ID] = mask != 0 && (r.MatchMode != rules.MatchAll || mask == p.allPatterns[r.ID])
	}
	return result
}
