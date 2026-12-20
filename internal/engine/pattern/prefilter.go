package pattern

import (
	"cmp"
	"context"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/garagon/aguara/internal/rules"
)

// The prefilter only rejects impossible matches. It first checks required
// literals. For sparse starts in large files it can also finish the exact
// regexp search; all other cases use the ordinary whole-input matcher.
type prefilter struct {
	words       []string
	plans       map[*rules.CompiledRule][]patternPlan
	allPatterns map[string]uint64
	unfiltered  map[string]bool
}

type patternPlan struct {
	required *requirement
	original *regexp.Regexp
	probe    func() *regexp.Regexp
	starts   []int
}

const nonASCIILiteral = -1

type requirement struct {
	keyword  int
	any      bool
	children []*requirement
}

func (r *requirement) possible(has func(int) bool) bool {
	if len(r.children) == 0 {
		return has(r.keyword)
	}
	for _, c := range r.children {
		if c.possible(has) == r.any {
			return r.any
		}
	}
	return !r.any
}

type keywordIndex map[string]int

func (kw keywordIndex) add(s string) int {
	if i, ok := kw[s]; ok {
		return i
	}
	i := len(kw)
	kw[s] = i
	return i
}

// Restrict the index to ASCII literals; non-ASCII portions can have
// multiple case-fold equivalents that do not lower to the same rune.
func asciiLiteral(re *syntax.Regexp) string {
	if len(re.Rune) < 2 {
		return ""
	}
	for _, r := range re.Rune {
		if r >= utf8.RuneSelf {
			return ""
		}
	}
	return strings.ToLower(string(re.Rune))
}

// Parse the same language as regexp.Compile. An optional subtree has no
// prerequisites. In a sequence its siblings still constrain the match;
// in an alternation even one unconstrained branch makes the union free.
func (kw keywordIndex) required(re *syntax.Regexp) *requirement {
	switch re.Op {
	case syntax.OpLiteral:
		if s := asciiLiteral(re); s != "" {
			return &requirement{keyword: kw.add(s)}
		}
	case syntax.OpCharClass:
		if len(re.Rune) > 0 && re.Rune[0] >= utf8.RuneSelf {
			return &requirement{keyword: nonASCIILiteral}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return kw.required(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return kw.required(re.Sub[0])
		}
	case syntax.OpConcat, syntax.OpAlternate:
		alt := re.Op == syntax.OpAlternate
		var children []*requirement
		for _, sub := range re.Sub {
			node := kw.required(sub)
			if node == nil {
				if alt {
					return nil
				}
				continue
			}
			children = append(children, node)
		}
		switch len(children) {
		case 0:
			return nil
		case 1:
			return children[0]
		}
		return &requirement{any: alt, children: children}
	}
	return nil
}

// starts follows only the first few literal instructions. Go may factor
// alternatives like "reply|respond" into "re" + "ply|spond"; indexing just
// "re" would force a check at almost every word in ordinary prose.
// If any path has no usable start (or expansion gets expensive), give up.
func (kw keywordIndex) starts(re *syntax.Regexp) []int {
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return nil
	}
	var out []string
	const maxPrefixBytes = 5
	budget := 256 // Bound branches as well as zero-width cycles.
	var walk func(uint32, string) bool
	walk = func(pc uint32, word string) bool {
		budget--
		if budget < 0 {
			return false
		}
		inst := &prog.Inst[pc]
		if len(word) < maxPrefixBytes {
			switch inst.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				return walk(inst.Out, word) && walk(inst.Arg, word)
			case syntax.InstCapture, syntax.InstNop, syntax.InstEmptyWidth:
				return walk(inst.Out, word)
			case syntax.InstRune, syntax.InstRune1:
				if len(inst.Rune) == 1 && inst.Rune[0] < utf8.RuneSelf {
					return walk(inst.Out, word+string(inst.Rune[0]))
				}
				// Two singleton ranges, e.g. the two JSON/config quote types.
				if len(word) == 0 && len(inst.Rune) == 4 && inst.Rune[3] < utf8.RuneSelf &&
					inst.Rune[0] == inst.Rune[1] && inst.Rune[2] == inst.Rune[3] {
					return walk(inst.Out, string(inst.Rune[0])) && walk(inst.Out, string(inst.Rune[2]))
				}
			}
		}
		if len(word) < 2 {
			return false
		}
		out = append(out, strings.ToLower(word))
		return true
	}
	if !walk(uint32(prog.Start), "") {
		return nil
	}
	var ids []int
	for _, word := range out {
		id := kw.add(word)
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

func buildPrefilter(compiled []*rules.CompiledRule) *prefilter {
	kw := make(keywordIndex)
	p := &prefilter{
		plans:       make(map[*rules.CompiledRule][]patternPlan, len(compiled)),
		allPatterns: make(map[string]uint64, len(compiled)),
		unfiltered:  make(map[string]bool),
	}
	for _, rule := range compiled {
		n := len(rule.Patterns)
		if n > 64 {
			p.unfiltered[rule.ID] = true
			continue
		}
		p.allPatterns[rule.ID] = (uint64(1) << n) - 1
		plans := make([]patternPlan, n)
		for i, pat := range rule.Patterns {
			switch pat.Type {
			case rules.PatternRegex:
				// This predicate sees a masked copy, not the original source.
				if pat.Regex != nil && !usesPrivilegeWordView(rule, pat) {
					plans[i] = kw.regexPlan(pat.Regex)
				}
			case rules.PatternContains:
				if len(pat.Value) >= 2 {
					plans[i].required = &requirement{keyword: kw.add(foldLongS(pat.Value))}
				}
			}
		}
		p.plans[rule] = plans
	}
	p.words = kw.words()
	return p
}

func (kw keywordIndex) words() []string {
	words := make([]string, len(kw))
	for word, i := range kw {
		words[i] = word
	}
	return words
}

func (kw keywordIndex) regexPlan(expr *regexp.Regexp) patternPlan {
	re, err := syntax.Parse(expr.String(), syntax.Perl)
	if err != nil {
		return patternPlan{}
	}
	plan := patternPlan{required: kw.required(re)}
	if plan.required == nil {
		return plan
	}
	prefix := kw.starts(re)
	if len(prefix) == 0 {
		return plan
	}
	// One preceding rune preserves ^, \A, \b and \B at the proposed
	// start. A start at byte zero goes through the ordinary matcher.
	// Compile on demand. Most rules never need a start probe in a
	// given process; concurrent readers share only the immutable regexp.
	plan.original = expr
	plan.starts = prefix
	plan.probe = sync.OnceValue(func() *regexp.Regexp {
		probe, _ := regexp.Compile(`\A(?s:.)(?:` + expr.String() + `)`)
		return probe // nil: keep the original whole-input search
	})
	return plan
}

// These budgets bound speculative work, never the matching input.
// Exhausting any one falls back to the normal whole-text search.
const (
	probeCheckEvery = 32
	minProbeBytes   = 2048
	probeBytes      = 320
	maxProbes       = 8192
	maxProbeHits    = 512
)

// searchState lives for one input. Cache the first occurrence rather
// than materializing (potentially thousands of) hits for common words.
type searchState struct {
	words    []string
	firstPos []int
	text     string
	lower    *lowercaseContent
	reader   strings.Reader
	nonASCII bool
}

// firstPos stores -1 for absent, 0 for unknown, and offset+1 for present.
func (s *searchState) first(id int) int {
	if s.firstPos[id] == 0 {
		pos := strings.Index(s.text, s.words[id])
		if pos < 0 {
			s.firstPos[id] = -1
		} else {
			s.firstPos[id] = pos + 1
		}
	}
	if s.firstPos[id] < 0 {
		return -1
	}
	return s.firstPos[id] - 1
}

func (s *searchState) possible(ctx context.Context, plan *patternPlan) bool {
	if plan.required == nil {
		return true
	}
	if !plan.required.possible(func(id int) bool {
		if id == nonASCIILiteral {
			return s.nonASCII
		}
		return s.first(id) >= 0
	}) {
		return false
	}
	if plan.probe == nil || len(s.text) < minProbeBytes || len(s.text) != len(s.lower.text) {
		return true
	}
	probe := plan.probe()
	if probe == nil {
		return true
	}
	return s.probeStarts(ctx, plan, probe)
}

// probeStarts may reject a pattern only after ruling out every start. It
// publishes hits only after all branches have been completely examined.
func (s *searchState) probeStarts(ctx context.Context, plan *patternPlan, probe *regexp.Regexp) bool {
	var hits [][]int
	limit := min(len(s.text)/32, maxProbes)
	for _, id := range plan.starts {
		for off := s.first(id); off >= 0; {
			if limit == 0 || limit%probeCheckEvery == 0 && ctx.Err() != nil {
				return true
			}
			limit--
			pos := s.lower.originalOffset(off)
			if pos == 0 {
				return true
			}
			start := pos
			_, width := utf8.DecodeLastRuneInString(s.lower.source[:pos])
			pos -= width
			s.reader.Reset(s.lower.source[pos:min(len(s.lower.source), pos+probeBytes)])
			loc := probe.FindReaderIndex(&s.reader)
			// Do not trust a failure, a greedy match or an end assertion at a
			// synthetic EOF, including the bytes of a possibly truncated rune.
			if pos+probeBytes < len(s.lower.source) && s.reader.Len() < utf8.UTFMax {
				return true
			}
			if loc != nil {
				loc[0] = start
				loc[1] += pos
				hits = append(hits, loc)
				if len(hits) > maxProbeHits {
					return true
				}
			}
			// Advance one byte, not one word: prefixes may overlap.
			next := strings.Index(s.text[off+1:], s.words[id])
			if next < 0 {
				break
			}
			off += 1 + next
		}
	}
	if len(hits) == 0 {
		return false
	}
	// Different alternatives can start at the same offset or overlap.
	// The full anchored regexp already chose its leftmost-first match;
	// restore FindAll order and drop starts inside the previous match.
	slices.SortFunc(hits, func(a, b []int) int { return cmp.Compare(a[0], b[0]) })
	end, j := 0, 0
	for _, loc := range hits {
		if loc[0] >= end {
			hits[j] = loc
			end = loc[1]
			j++
		}
	}
	if s.lower.exact == nil {
		s.lower.exact = make(map[*regexp.Regexp][][]int)
	}
	s.lower.exact[plan.original] = hits[:j]
	return true
}

func (p *prefilter) candidates(ctx context.Context, lower *lowercaseContent, applicable []*rules.CompiledRule) (map[string]uint64, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	masks := make(map[string]uint64, len(applicable))
	s := searchState{
		nonASCII: strings.IndexFunc(lower.source, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0,
		words:    p.words,
		firstPos: make([]int, len(p.words)),
		text:     foldLongS(lower.text),
		lower:    lower,
	}
	for _, rule := range applicable {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		plans, ok := p.plans[rule]
		if !ok {
			masks[rule.ID] = (uint64(1) << len(rule.Patterns)) - 1
			continue
		}
		var bits uint64
		for i := range plans {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if s.possible(ctx, &plans[i]) {
				bits |= 1 << i
			}
		}
		if bits != 0 {
			masks[rule.ID] |= bits
		}
	}
	return masks, ctx.Err()
}

// U+017F folds to ASCII s in regexp but does not lowercase to it.
// U+212A already lowercases to k. A length change disables start probes.
func foldLongS(text string) string { return strings.ReplaceAll(text, "\u017f", "s") }
