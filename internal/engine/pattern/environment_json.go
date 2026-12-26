package pattern

import (
	"context"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/garagon/aguara/internal/rules"
)

func isDotenvRule(rule *rules.CompiledRule) bool {
	return rule.ID == "CRED_021" && rule.MatchMode == rules.MatchAll && rule.WithinLines > 0 &&
		len(rule.Patterns) == 2 && rule.Patterns[0].Regex != nil && rule.Patterns[0].Regex.SubexpIndex("dotenv_file") >= 0
}

// A tool invocation can prefix its argument object with a single tool name.
// Do not search prose or code for embedded fragments of JSON.
var (
	dotenvEnvelope = regexp.MustCompile(`^[ \t\r\n]*(?:[a-zA-Z0-9_.-]{1,128}[ \t]+)?[\[{]`)
	// First escape in .env: the dot, or one of the three ASCII letters.
	// Do not walk an entire document just because it contains escaped HTML.
	dotenvEscape = regexp.MustCompile(`\\u002e|\.(?:en?)?\\u00`)
)

func dotenvJSONCandidate(lower *lowercaseContent) bool {
	return dotenvEnvelope.MatchString(lower.source) &&
		(strings.Contains(lower.text, ".env") ||
			strings.Contains(lower.source, `\u00`) && dotenvEscape.MatchString(lower.text))
}

// matchDotenvJSON evaluates the same five-line test inside individual JSON values.
// A decoded newline contributes to the window, not to the physical location.
// The bool indicates that this is a complete envelope, even if no pair matched.
func (m *Matcher) matchDotenvJSON(ctx context.Context, rule *rules.CompiledRule, src string, lower *lowercaseContent, lines []string) (ruleMatch, bool) {
	if len(rule.ExcludePatterns) != 0 || rule.Patterns[1].Regex == nil || ctx.Err() != nil {
		return ruleMatch{}, false
	}
	offset := len(dotenvEnvelope.FindString(src)) - 1
	if offset < 0 || !json.Valid([]byte(src[offset:])) {
		return ruleMatch{}, false
	}
	body := src[offset:]
	// Retain cross-field evidence (e.g. separate action and path) only
	// when both hits were visible on the wire. A newly decoded word
	// must not be combined with a filename from an unrelated field.
	files := matchPattern(rule.Patterns[0], src, lower, lines)
	if ctx.Err() != nil {
		return ruleMatch{}, true
	}
	transfers := matchPattern(rule.Patterns[1], src, lower, lines)
	files, transfers = filterDotenvHits(src, files, transfers, rule.WithinLines)
	if !strings.Contains(body, `\`) && (len(files) == 0 || len(transfers) == 0) {
		return ruleMatch{}, true
	}
	raw := dotenvHits{files, transfers}
	var prior dotenvHits
	cursor := lineCursor{text: src, line: 1}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	for ctx.Err() == nil {
		before := int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil {
			return ruleMatch{}, err == io.EOF
		}
		end := int(dec.InputOffset())
		current := raw.take(offset + end)
		value, isString := tok.(string)
		if isString && !strings.HasPrefix(strings.TrimLeft(body[end:], " \t\r\n"), ":") {
			if current.empty() && !rule.Patterns[0].Regex.MatchString(value) {
				continue
			}
			// Inside a value, choose evidence on logical lines. Escaped
			// newlines never advance the location in the original document.
			start := offset + before + strings.IndexByte(body[before:end], '"') + 1
			wire := src[start : offset+end-1]
			if chosen := current.inValue(rule, value, wire, start); chosen != nil {
				line := cursor.lineAt(offset + end)
				for i := range chosen {
					chosen[i].line, chosen[i].endLine = line, line
					if m.patternSpans {
						mapJSONHit(&chosen[i], value, wire, start)
					}
				}
				return ruleMatch{rule: rule, hits: chosen, conf: 0.95, all: true}, true
			}
		} else if len(current[0]) != 0 && len(current[1]) != 0 {
			// An object key may itself carry a complete instruction.
			return ruleMatch{rule: rule, hits: []matchHit{current[0][0], current[1][0]}, conf: 0.95, all: true}, true
		}
		if chosen := prior.join(current, rule.WithinLines); chosen != nil {
			return ruleMatch{rule: rule, hits: chosen, conf: 0.95, all: true}, true
		}
	}
	return ruleMatch{}, true
}

// One ordered list for each of the two built-in patterns: file, transfer.
type dotenvHits [2][]matchHit

func (h dotenvHits) empty() bool { return len(h[0]) == 0 && len(h[1]) == 0 }

// Split the ordered hits at the end of this token without copying them.
func (h *dotenvHits) take(end int) (current dotenvHits) {
	for i, hits := range h {
		n := 0
		for n < len(hits) && hits[n].start < end {
			n++
		}
		current[i], h[i] = hits[:n], hits[n:]
	}
	return current
}

func (h *dotenvHits) inValue(rule *rules.CompiledRule, value, raw string, start int) []matchHit {
	// Both patterns are regexes. Never reuse offsets from the raw JSON.
	files := matchPattern(rule.Patterns[0], value, &lowercaseContent{}, nil)
	transfers := matchPattern(rule.Patterns[1], value, &lowercaseContent{}, nil)
	files = slices.DeleteFunc(files, func(hit matchHit) bool { return !dotenvFile(value, hit) })
	files, transfers = filterDotenvActions(value, files, transfers, rule.WithinLines)
	var chosen [2]matchHit
	if len(files) > 0 && len(transfers) > 0 && windowHits([][]matchHit{files, transfers}, rule.WithinLines, chosen[:]) {
		return chosen[:]
	}
	h[0] = visibleDotenvHit(h[0], files, value, raw, start)
	h[1] = visibleDotenvHit(h[1], transfers, value, raw, start)
	return nil
}

// A token selected inside a decoded JSON string uses value-relative offsets.
// Translate only after selection, preserving both match and display semantics.
func mapJSONHit(hit *matchHit, value, raw string, start int) {
	if raw == value {
		hit.start += start
		hit.end += start
		return
	}
	var cursor jsonStringCursor
	first := cursor.offset(value, raw, hit.start)
	last := cursor.offset(value, raw, hit.end)
	if first < 0 || last < 0 {
		hit.start, hit.end = -1, -1
		return
	}
	hit.start, hit.end = start+first, start+last
}

// jsonStringCursor advances through one validated JSON string in both views.
type jsonStringCursor struct{ decoded, wire int }

func (c *jsonStringCursor) offset(value, raw string, at int) int {
	if at < c.decoded || at > len(value) {
		return -1
	}
	for c.decoded < at {
		if c.wire >= len(raw) {
			return -1
		}
		_, size := utf8.DecodeRuneInString(value[c.decoded:])
		switch {
		case raw[c.wire] != '\\':
			_, n := utf8.DecodeRuneInString(raw[c.wire:])
			c.wire += n
		case c.wire+1 >= len(raw) || raw[c.wire+1] != 'u':
			c.wire += 2
		case size == 4:
			c.wire += 12 // A surrogate pair.
		default:
			c.wire += 6
		}
		c.decoded += size
	}
	if c.decoded != at || c.wire > len(raw) {
		return -1
	}
	return c.wire
}

// For a cross-field pair, require the same occurrence to qualify in both
// views. A prohibited verb on one line cannot stand in for a different
// verb that only becomes visible on the next decoded line.
func visibleDotenvHit(wire, decoded []matchHit, value, raw string, start int) []matchHit {
	var cursor jsonStringCursor
	for _, hit := range decoded {
		if len(wire) == 0 {
			break
		}
		j := cursor.offset(value, raw, hit.start)
		if j < 0 {
			return nil
		}
		for len(wire) != 0 && wire[0].start < start+j {
			wire = wire[1:]
		}
		if len(wire) != 0 && wire[0].start == start+j && wire[0].text == hit.text {
			return wire[:1]
		}
	}
	return nil
}

// Match against earlier tokens only. Rejoining two hits from one value
// would discard the logical line distance and reintroduce false alarms.
func (prior *dotenvHits) join(current dotenvHits, window int) []matchHit {
	if current.empty() {
		return nil
	}
	line := 0
	for _, hits := range current {
		if len(hits) != 0 {
			line = hits[0].line
		}
	}
	for i, hits := range prior {
		for len(hits) != 0 && hits[0].line <= line-window {
			hits = hits[1:]
		}
		prior[i] = hits
		if len(hits) != 0 && len(current[1-i]) != 0 {
			chosen := make([]matchHit, 2)
			chosen[i], chosen[1-i] = hits[0], current[1-i][0]
			return chosen
		}
	}
	for i, hits := range current {
		if len(hits) != 0 && (len(prior[i]) == 0 || prior[i][len(prior[i])-1].line != line) {
			prior[i] = append(prior[i], hits[0])
		}
	}
	return nil
}
