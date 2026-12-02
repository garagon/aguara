package jsrisk

import (
	"context"
	"math"
)

// The legacy reading.
//
// This file keeps the lexer of the last release (v0.29.0) unchanged but for
// its names and a context check every walkCheckEvery bytes, which stops a
// canceled pass early: legacyStrip and legacyInteriors are its two walkers and
// legacyRegexContext its regex-versus-division decision. It has no brace
// tracking (a slash after any `}` is a division), no resynchronisation at
// line breaks and no hashbang line; a `!` before a slash in a TypeScript
// file is read as a postfix non-null assertion as it was then.
//
// The analyzer runs it next to the brace-aware reading (jsLexer.shadow):
// every lexical pass is read both ways and, when any pass differs, the
// rules run again on the legacy reading and their findings are merged into
// the new reading's by rule and line, keeping the more severe of two
// (Analyzer.Analyze, withLegacyFindings). Whatever the new classifier
// decides, a file is never analyzed with less than the last release saw.
// Like the new reading, each pass is linear in its buffer: one forward
// paren stack, a look back over the whitespace and the keyword-length word
// before each slash (steps counts that work; TestLegacyLexerWorkIsLinear).

// legacyRegexContext answers the regex-versus-division question for one
// walker pass of the legacy reading, with a forward paren stack that keeps
// the matching of a `)` linear (restarts counts the times it was rebuilt).
type legacyRegexContext struct {
	buf        []byte
	typescript bool
	cursor     int     // next byte not yet consumed by the paren stack
	open32     []int32 // unmatched '(' offsets, used when buf fits in int32
	open       []int   // unmatched '(' offsets, used for larger buffers

	// The last ')' asked about. A walker can ask about the same ')' again
	// after blanking a regex literal behind it; the answer is reused.
	memoClose   int
	memoMatched bool
	memoKeyword string
	memoStart   int

	restarts int // times a question went backwards and the stack was rebuilt
	steps    int // bytes looked back over and stack operations (tests bound it)

	ctx context.Context // the analysis context, nil for none
}

func newLegacyRegexContext(buf []byte) *legacyRegexContext {
	return &legacyRegexContext{buf: buf, memoClose: -1}
}

// canceled reports whether the pass's context is done; the walkers ask
// every walkCheckEvery bytes, as the new reading's do.
func (r *legacyRegexContext) canceled() bool {
	return r.ctx != nil && r.ctx.Err() != nil
}

func (r *legacyRegexContext) regexStartsAt(i int) bool {
	content := r.buf
	j := i - 1
	for j >= 0 {
		r.steps++
		c := content[j]
		if c == ' ' || c == '\t' || c == '\r' {
			j--
			continue
		}
		break
	}
	if j < 0 {
		return true
	}
	c := content[j]
	if c == '!' && r.typescript && r.bangIsNonNullAssertion(j) {
		return false
	}
	if jsRegexLiteralStartingChars[c] {
		return true
	}
	// `)` preceding the `/` can be either:
	//   - the closing of a function call: `f() / x` is division;
	//   - the closing of a control-flow header: `if (x) /regex/`
	//     is a regex literal. Find the matching `(` and inspect the
	//     keyword before it. `if`, `while`, `for`, `switch`, `catch`
	//     signal control-flow. An unmatched `)` reads as division.
	if c == ')' {
		keyword, _, matched := r.parenHeader(j)
		if !matched {
			return false
		}
		switch keyword {
		case "if", "while", "for", "switch", "catch":
			return true
		}
		return false
	}
	// Identifier / keyword preceding the `/`. Walk back over
	// identifier characters and check against a small list of
	// keywords whose syntactic position can precede a regex literal.
	if !isJSIdentifierByte(c) {
		return false
	}
	switch keywordEndingAt(content, j+1) {
	case "return", "typeof", "instanceof", "in", "delete",
		"void", "new", "throw", "yield", "await", "case", "do":
		return true
	}
	return false
}

// bangIsNonNullAssertion reports whether the `!` at position bang is a
// TypeScript postfix non-null assertion (`total! / n`, `xs[0]! / 2`,
// `f()! / 2`), after which a `/` is division. It is consulted for
// TypeScript targets only. The `!` must touch the end of an operand: an
// identifier that is not a keyword after which an expression starts, a
// `]`, or a `)` that does not close a statement header. Everything else
// keeps the logical-negation reading, so a regex literal after it stays a
// regex literal: `return!/re/`, `export default!/re/`, `if (x)!/re/`,
// `for await (const x of y)!/re/`, `=> !/re/`, `label: !/re/`, an operator
// or a comma before the `!`, and a `!` separated from the operand by a
// space or a line break.
func (r *legacyRegexContext) bangIsNonNullAssertion(bang int) bool {
	if bang == 0 {
		return false
	}
	c := r.buf[bang-1]
	switch {
	case c == ']':
		return true
	case c == ')':
		keyword, start, matched := r.parenHeader(bang - 1)
		if !matched {
			return false
		}
		switch keyword {
		case "if", "while", "for", "switch", "catch", "with":
			return false
		case "await":
			// `for await (...)` is a loop header; `await (p)!` is an operand.
			if keywordBefore(r.buf, start) == "for" {
				return false
			}
		}
		return true
	case isJSIdentifierByte(c):
		switch keywordEndingAt(r.buf, bang) {
		case "return", "typeof", "instanceof", "in", "of", "delete", "void", "new",
			"throw", "yield", "await", "case", "default", "do", "else":
			return false
		}
		return true
	}
	return false
}

// parenHeader returns the keyword-length identifier before the `(` that
// matches the `)` at closeParen ("" when there is none), the offset where
// that identifier starts, and whether a matching `(` exists.
func (r *legacyRegexContext) parenHeader(closeParen int) (keyword string, start int, matched bool) {
	if closeParen == r.memoClose {
		return r.memoKeyword, r.memoStart, r.memoMatched
	}
	open := r.matchingOpen(closeParen)
	start = open
	if open >= 0 {
		matched = true
		// Skip whitespace back to the token before the `(`.
		k := open - 1
		for k >= 0 && (r.buf[k] == ' ' || r.buf[k] == '\t' || r.buf[k] == '\r' || r.buf[k] == '\n') {
			k--
			r.steps++
		}
		if k >= 0 {
			keyword = keywordEndingAt(r.buf, k+1)
			start = k + 1 - len(keyword)
		}
	}
	r.memoClose, r.memoMatched, r.memoKeyword, r.memoStart = closeParen, matched, keyword, start
	return keyword, start, matched
}

// matchingOpen returns the offset of the `(` matching the `)` at
// closeParen, or -1. It consumes buf up to closeParen, so the bytes before
// closeParen must be final.
func (r *legacyRegexContext) matchingOpen(closeParen int) int {
	if closeParen < r.cursor {
		// Not reached by the walkers, which ask in increasing order. Start
		// over so the answer stays exact.
		r.cursor, r.open32, r.open = 0, r.open32[:0], r.open[:0]
		r.restarts++
	}
	small := len(r.buf) <= math.MaxInt32
	for ; r.cursor < closeParen; r.cursor++ {
		r.steps++
		switch r.buf[r.cursor] {
		case '(':
			if small {
				r.open32 = append(r.open32, int32(r.cursor))
			} else {
				r.open = append(r.open, r.cursor)
			}
		case ')':
			if small && len(r.open32) > 0 {
				r.open32 = r.open32[:len(r.open32)-1]
			} else if !small && len(r.open) > 0 {
				r.open = r.open[:len(r.open)-1]
			}
		}
	}
	switch {
	case small && len(r.open32) > 0:
		return int(r.open32[len(r.open32)-1])
	case !small && len(r.open) > 0:
		return r.open[len(r.open)-1]
	default:
		return -1
	}
}

// legacyInteriors is the legacy reading of jsStringInteriorsWith: the
// sorted, non-overlapping interiors of the string literals in content.
// Callers use jsLexer.interiors on a legacy lexer.
func legacyInteriors(content []byte, classifier func([]byte) *legacyRegexContext) [][2]int {
	regex := classifier(content)
	var out [][2]int
	const (
		stCode = iota
		stStringSingle
		stStringDouble
		stStringTemplate
		stLineComment
		stBlockComment
		stRegex
		stRegexCharClass
	)
	state := stCode
	n := len(content)
	startInterior := -1
	var templateStack []int
	for i := 0; i < n; i++ {
		if i%walkCheckEvery == 0 && regex.canceled() {
			break
		}
		switch state {
		case stCode:
			if content[i] == '/' && i+1 < n {
				switch content[i+1] {
				case '/':
					state = stLineComment
					i++
					continue
				case '*':
					state = stBlockComment
					i++
					continue
				}
				if regex.regexStartsAt(i) {
					state = stRegex
					continue
				}
			}
			if len(templateStack) > 0 {
				// Inside a ${...} expression of an outer template
				// literal. Track brace depth so the matching `}`
				// transitions back to stStringTemplate.
				switch content[i] {
				case '{':
					templateStack[len(templateStack)-1]++
				case '}':
					templateStack[len(templateStack)-1]--
					if templateStack[len(templateStack)-1] == 0 {
						templateStack = templateStack[:len(templateStack)-1]
						state = stStringTemplate
						startInterior = i + 1
						continue
					}
				}
			}
			switch content[i] {
			case '\'':
				state = stStringSingle
				startInterior = i + 1
			case '"':
				state = stStringDouble
				startInterior = i + 1
			case '`':
				state = stStringTemplate
				startInterior = i + 1
			}
		case stStringSingle:
			if content[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if content[i] == '\'' {
				if startInterior >= 0 && i > startInterior {
					out = append(out, [2]int{startInterior, i})
				}
				startInterior = -1
				state = stCode
			}
		case stStringDouble:
			if content[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if content[i] == '"' {
				if startInterior >= 0 && i > startInterior {
					out = append(out, [2]int{startInterior, i})
				}
				startInterior = -1
				state = stCode
			}
		case stStringTemplate:
			if content[i] == '\\' && i+1 < n {
				i++
				continue
			}
			// `${...}` interpolation expressions inside a template
			// literal execute as code at evaluation time. Close
			// the current string-interior segment before the `${`
			// and push a templateDepth entry so the walker can
			// resume the template state when the matching closing
			// `}` is found. The interior of `${...}` is walked
			// with the full state machine (strings, comments,
			// regex) so nested strings inside the expression are
			// still recorded as string interiors.
			if content[i] == '$' && i+1 < n && content[i+1] == '{' {
				if startInterior >= 0 && i > startInterior {
					out = append(out, [2]int{startInterior, i})
				}
				startInterior = -1
				templateStack = append(templateStack, 1)
				state = stCode
				i++ // skip `{`
				continue
			}
			if content[i] == '`' {
				if startInterior >= 0 && i > startInterior {
					out = append(out, [2]int{startInterior, i})
				}
				startInterior = -1
				state = stCode
			}
		case stLineComment:
			if content[i] == '\n' {
				state = stCode
			}
		case stBlockComment:
			if content[i] == '*' && i+1 < n && content[i+1] == '/' {
				i++
				state = stCode
			}
		case stRegex:
			if content[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if content[i] == '[' {
				state = stRegexCharClass
				continue
			}
			if content[i] == '/' {
				state = stCode
				for i+1 < n {
					f := content[i+1]
					if (f >= 'a' && f <= 'z') || (f >= 'A' && f <= 'Z') {
						i++
						continue
					}
					break
				}
			}
		case stRegexCharClass:
			if content[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if content[i] == ']' {
				state = stRegex
			}
		}
	}
	return out
}

// legacyStrip is the legacy reading of stripJSCommentsWith: a copy of
// content with comments and regex literal bodies blanked, line breaks
// kept. The classifier reads the copy being blanked. Callers use
// jsLexer.strip on a legacy lexer.
func legacyStrip(content []byte, classifier func([]byte) *legacyRegexContext) []byte {
	out := make([]byte, len(content))
	copy(out, content)
	regex := classifier(out)
	const (
		stCode = iota
		stStringSingle
		stStringDouble
		stStringTemplate
		stLineComment
		stBlockComment
		stRegex
		stRegexCharClass
	)
	state := stCode
	n := len(out)
	var templateStack []int
	for i := 0; i < n; i++ {
		if i%walkCheckEvery == 0 && regex.canceled() {
			break
		}
		switch state {
		case stCode:
			if out[i] == '/' && i+1 < n {
				switch out[i+1] {
				case '/':
					state = stLineComment
					out[i] = ' '
					out[i+1] = ' '
					i++
					continue
				case '*':
					state = stBlockComment
					out[i] = ' '
					out[i+1] = ' '
					i++
					continue
				}
				if regex.regexStartsAt(i) {
					state = stRegex
					out[i] = ' '
					continue
				}
			}
			if len(templateStack) > 0 {
				switch out[i] {
				case '{':
					templateStack[len(templateStack)-1]++
				case '}':
					templateStack[len(templateStack)-1]--
					if templateStack[len(templateStack)-1] == 0 {
						templateStack = templateStack[:len(templateStack)-1]
						state = stStringTemplate
						continue
					}
				}
			}
			switch out[i] {
			case '\'':
				state = stStringSingle
			case '"':
				state = stStringDouble
			case '`':
				state = stStringTemplate
			}
		case stStringSingle:
			if out[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if out[i] == '\'' {
				state = stCode
			}
		case stStringDouble:
			if out[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if out[i] == '"' {
				state = stCode
			}
		case stStringTemplate:
			if out[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if out[i] == '$' && i+1 < n && out[i+1] == '{' {
				templateStack = append(templateStack, 1)
				state = stCode
				i++ // skip `{`
				continue
			}
			if out[i] == '`' {
				state = stCode
			}
		case stLineComment:
			if out[i] == '\n' {
				state = stCode
				continue
			}
			out[i] = ' '
		case stBlockComment:
			if out[i] == '*' && i+1 < n && out[i+1] == '/' {
				out[i] = ' '
				out[i+1] = ' '
				i++
				state = stCode
				continue
			}
			if out[i] != '\n' {
				out[i] = ' '
			}
		case stRegex:
			if out[i] == '\\' && i+1 < n {
				if out[i+1] != '\n' {
					out[i+1] = ' '
				}
				out[i] = ' '
				i++
				continue
			}
			if out[i] == '[' {
				state = stRegexCharClass
				out[i] = ' '
				continue
			}
			if out[i] == '/' {
				state = stCode
				out[i] = ' '
				for i+1 < n {
					f := out[i+1]
					if (f >= 'a' && f <= 'z') || (f >= 'A' && f <= 'Z') {
						out[i+1] = ' '
						i++
						continue
					}
					break
				}
				continue
			}
			if out[i] != '\n' {
				out[i] = ' '
			}
		case stRegexCharClass:
			if out[i] == '\\' && i+1 < n {
				if out[i+1] != '\n' {
					out[i+1] = ' '
				}
				out[i] = ' '
				i++
				continue
			}
			if out[i] == ']' {
				state = stRegex
				out[i] = ' '
				continue
			}
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	return out
}
