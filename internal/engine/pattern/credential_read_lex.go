package pattern

import (
	"context"
	"strings"
)

type pyToken struct {
	text        string
	start, line int
	pair        int // matching delimiter index; -1 for unmatched or other tokens
}

func (c *credentialScan) scan(ctx context.Context, src string, base, line int, outer *pyReadScope) {
	var tokens []pyToken
	var stack []int
	// Release input in bounded windows even for giant generated lists.
	// The overlap keeps ordinary reads that cross a cut. Never use a
	// partial statement as a variable assignment.
	const window, overlap = 4096, 256
	partial := false
	scope := &pyReadScope{parent: outer, indent: -1}
	indent := 0
	flush := func() {
		if len(tokens) == 0 {
			return
		}
		if partial || outer != nil {
			c.reads(tokens, scope)
		} else {
			scope = c.statement(tokens, scope, indent)
		}
		tokens = tokens[:0]
		stack = stack[:0]
		partial = false
	}
	lineStart := 0
	for pos := 0; pos < len(src); {
		if ctx.Err() != nil {
			return
		}
		start := pos
		b := src[pos]
		pos++
		switch b {
		case ' ', '\t', '\r', '\f':
			continue
		case '#':
			if n := strings.IndexByte(src[pos:], '\n'); n >= 0 {
				pos += n
			} else {
				pos = len(src)
			}
			continue
		case '\n':
			if len(stack) == 0 {
				flush()
			}
			line++
			lineStart = pos
			continue
		case ';':
			if len(stack) == 0 {
				flush()
				continue
			}
		case '\\':
			if pos < len(src) && src[pos] == '\r' {
				pos++
			}
			if pos < len(src) && src[pos] == '\n' {
				pos++
				line++
				lineStart = pos
				continue
			}
		case '"', '\'':
			var field func(int, int)
			if outer == nil && pyFormatPrefix(tokens, base+start) {
				last, fieldLine := start, line
				field = func(a, b int) {
					fieldLine += strings.Count(src[last:a], "\n")
					last = a
					c.scan(ctx, src[a:b], base+a, fieldLine, scope)
				}
			}
			pos = pyStringEnd(src, start, field)
		default:
			if pyNameByte(b) {
				for pos < len(src) && pyNameByte(src[pos]) {
					pos++
				}
			}
		}
		if len(tokens) == 0 && start >= lineStart && strings.TrimSpace(src[lineStart:start]) == "" {
			indent = start - lineStart
			// Formatted string expressions can be scanned before flush.
			if outer == nil {
				scope = scope.atIndent(indent)
			}
		}
		if len(tokens) == window {
			c.reads(tokens, scope)
			partial = true
			cut := window - overlap
			tokens = tokens[:copy(tokens, tokens[cut:])]
			stack = stack[:0]
			for i, old := range tokens {
				tokens[i].pair = max(-1, old.pair-cut)
				if old.pair < 0 && (old.text == "(" || old.text == "[" || old.text == "{") {
					stack = append(stack, i)
				}
			}
		}
		t := pyToken{text: src[start:pos], start: base + start, line: line, pair: -1}
		switch b {
		case '(', '[', '{':
			stack = append(stack, len(tokens))
		case ')', ']', '}':
			if n := len(stack); n > 0 {
				k := stack[n-1]
				stack = stack[:n-1]
				if opening := tokens[k].text; opening == "(" && b == ')' || opening == "[" && b == ']' || opening == "{" && b == '}' {
					t.pair = k
					tokens[k].pair = len(tokens)
				}
			}
		case '\'', '"':
			if n := strings.Count(t.text, "\n"); n > 0 {
				line += n
				lineStart = start + strings.LastIndexByte(t.text, '\n') + 1
			}
		}
		tokens = append(tokens, t)
		// An inline loop body can start with an assignment. Process it like
		// the first statement on the next line, in the new loop context.
		if b == ':' && len(stack) == 0 && !partial && tokens[0].text == "for" {
			flush()
		}
	}
	flush()
}

func pyNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b >= 0x80
}

// Scan executable replacement fields, not the prose around them. The
// caller only recurses once. Nested literals, doubled braces and formatting
// directives are not extra statements.
func pyField(src string, start int) (exprEnd, end int) {
	depth := 0
	for i := start; i < len(src); i++ {
		switch src[i] {
		case '"', '\'':
			i = pyStringEnd(src, i, nil) - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				if src[i] != '}' {
					return 0, 0
				}
				if exprEnd == 0 {
					exprEnd = i
				}
				return exprEnd, i + 1
			}
			depth--
		case ':':
			if depth == 0 && exprEnd == 0 {
				exprEnd = i
			}
		}
	}
	return 0, 0
}

func pyStringEnd(src string, start int, field func(int, int)) int {
	q := src[start]
	triple := start+2 < len(src) && src[start+1] == q && src[start+2] == q
	pos := start + 1
	if triple {
		pos += 2
	}
	for pos < len(src) {
		switch src[pos] {
		case '\\':
			pos++
			if pos < len(src) {
				pos++
			}
		case '{':
			pos++
			if field == nil {
				continue
			}
			if pos < len(src) && src[pos] == '{' {
				pos++
				continue
			}
			// A malformed brace must not rescan the remaining file on every line.
			const maxField = 4096
			a, b := pyField(src[:pos+min(maxField, len(src)-pos)], pos)
			if b == 0 {
				field = nil
				continue
			}
			field(pos, a)
			pos = b
		case q:
			if !triple {
				return pos + 1
			}
			if pos+2 < len(src) && src[pos+1] == q && src[pos+2] == q {
				return pos + 3
			}
			pos++
		case '\n':
			if !triple {
				return pos
			}
			pos++
		default:
			pos++
		}
	}
	return pos
}

func pyQuoted(text string) bool { return text[0] == '\'' || text[0] == '"' }

func pyNextArg(t []pyToken, i, end int) int {
	for i < end && t[i].text != "," {
		if t[i].pair > i {
			i = t[i].pair
		}
		i++
	}
	return i
}

func pyFormatPrefix(t []pyToken, start int) bool {
	if len(t) == 0 {
		return false
	}
	prefix := t[len(t)-1]
	if prefix.start+len(prefix.text) == start && len(prefix.text) <= 2 {
		switch strings.ToLower(prefix.text) {
		case "f", "fr", "rf":
			return true
		}
	}
	return false
}
