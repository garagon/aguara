package pattern

import (
	"regexp"
	"regexp/syntax"
	"unicode/utf8"
)

// PairIndex is a 128-byte presence table for adjacent ASCII bytes. The low
// five bits fold A-Z and a-z together. Other collisions only admit extra
// candidates; a set bit is never proof of a match.
type PairIndex [32]uint32

// Build resets the index for one input. If any byte is non-ASCII, callers
// must run all expressions: Unicode simple folding can introduce ASCII hits.
func (p *PairIndex) Build(text string) bool {
	return buildPairs(p, text)
}

// BuildBytes has the same fallback contract as Build, without copying the input.
func (p *PairIndex) BuildBytes(text []byte) bool {
	return buildPairs(p, text)
}

func buildPairs[T string | []byte](p *PairIndex, text T) bool {
	*p = PairIndex{}
	for i := 0; i < len(text); i++ {
		if text[i] >= utf8.RuneSelf {
			return false
		}
		if i > 0 {
			p[text[i-1]&31] |= 1 << (text[i] & 31)
		}
	}
	return true
}

func (p *PairIndex) contains(word string) bool {
	for i := 1; i < len(word); i++ {
		if p[word[i-1]&31]&(1<<(word[i]&31)) == 0 {
			return false
		}
	}
	return true
}

// PairFilter checks the same required literals as the pattern matcher,
// without allocating a lowercased copy or recording match positions.
type PairFilter struct {
	required *requirement
	words    []string
}

// CompilePairFilter prepares a conservative filter for an expression.
func CompilePairFilter(expr *regexp.Regexp) PairFilter {
	re, err := syntax.Parse(expr.String(), syntax.Perl)
	if err != nil {
		return PairFilter{}
	}
	kw := make(keywordIndex)
	required := kw.required(re)
	return PairFilter{required: required, words: kw.words()}
}

// Possible is false only when an obligatory literal cannot occur.
func (f PairFilter) Possible(p *PairIndex) bool {
	return f.required == nil || f.required.possible(func(id int) bool {
		return id != nonASCIILiteral && p.contains(f.words[id])
	})
}
