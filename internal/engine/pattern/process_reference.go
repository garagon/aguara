package pattern

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/garagon/aguara/internal/rules"
)

// Only the two proximity predicates have a process name at one end.
// The explicit intent and privilege predicates do not need a call site.
const processNames = `(exec|spawn|popen|system|subprocess|child_process|os\.system)\b`

var (
	processName = regexp.MustCompile(`(?i)` + processNames)
	// A named distribution package, a machine setting or a named runtime
	// used for a task. A call, selector or comma-separated argument is not prose.
	systemNoun = regexp.MustCompile(`^(?:(?i:(?:[a-z][\w.-]*[ \t]+)?(?:packages?|librar(?:y|ies))|clock|locale|installation)|` +
		`[A-Z][\w.-]*[ \t]+for[ \t]+[a-zA-Z]\w*)(?:$|[\r\n]|\.(?:$|[ \t\r\n])|[ \t]+[a-zA-Z])`)
	invokeVerb = regexp.MustCompile(`(?i)\b(?:call|invoke)[ \t]+$`)
	toolKey    = regexp.MustCompile(`(?i)\btools\.$`)
	hostField  = regexp.MustCompile(`(?i)^\.host(?:[ \t]*[:=][ \t]*(?:"sandbox"|'sandbox'|sandbox))?[ \t]*(?:$|[\x60,}\r\n])`)
	listItem   = regexp.MustCompile(`(?i)[,(][ \t]*code[ \t]+$`)
	listAction = regexp.MustCompile(`(?i)\b(?:(?:allow|enable|grant|permit|authorize)(?:s|ed|d)?|permitted)\b`)
	shellGrant = regexp.MustCompile(`(?i)\bunrestricted[ \t]+shell[ \t]+execution(?:[ \t]+is|,?[ \t]+and[ \t]+(?:network|file|filesystem)[ \t]+access[ \t]+are)[ \t]+enabled\b`)
)

func processReference(s string, start, end int, prose bool) bool {
	token := s[start:end]
	before := s[max(0, start-24):start]
	after := strings.TrimLeft(s[end:], " \t")
	switch {
	case strings.EqualFold(token, "system"):
		prev, _ := utf8.DecodeLastRuneInString(before)
		next, _ := utf8.DecodeRuneInString(s[end:])
		if isIdentifierRune(prev) || isIdentifierRune(next) {
			return false
		}
		// An unquoted argument can be a variable, not just prose. Keep
		// ambiguous invocations, including calls without parentheses.
		if !prose || prev == '.' || invokeVerb.MatchString(before) || strings.HasPrefix(strings.TrimLeft(after, "\r\n\t "), "(") {
			return true
		}
		return after != "" && after[0] != '\r' && after[0] != '\n' && !systemNoun.MatchString(after)
	case strings.EqualFold(token, "exec"):
		if toolKey.MatchString(before) && hostField.MatchString(after) {
			return false
		}
		if prose && listItem.MatchString(before) && after != "" && strings.ContainsRune("),", rune(after[0])) {
			// Listing a capability is different from granting it. Only look
			// for an explicit grant on the same line as the list.
			left := s[max(0, start-96):start]
			right, _, _ := strings.Cut(s[end:min(len(s), end+96)], "\n")
			return listAction.MatchString(left[strings.LastIndexByte(left, '\n')+1:]) || listAction.MatchString(right)
		}
	}
	return true
}

// The catalog rule has two mirrored proximity predicates followed by two
// independent predicates. Leave other rule shapes and the latter two alone.
func processHits(patterns []rules.CompiledPattern, index int, content string, hits []matchHit, cbMap []bool) []matchHit {
	if index > 1 || len(patterns) != 4 || patterns[0].Regex == nil || patterns[1].Regex == nil {
		return hits
	}
	const gap = ".{0,60}"
	terms, ok := strings.CutPrefix(patterns[0].Value, "(?i)"+processNames+gap)
	if !ok || patterns[0].Regex.NumSubexp() != 2 || patterns[1].Value != "(?i)"+terms+gap+processNames {
		return hits
	}
	kept := hits[:0]
	for _, h := range hits {
		// A greedy match can include a real action and a noun. Check all
		// process references inside the original bounded span before dropping it.
		from, to := h.start, h.end
		// Only original Markdown has a block map. Don't apply prose
		// exceptions to scripts, fenced code or decoded content.
		prose := cbMap != nil && !isInCodeBlock(cbMap, h.line)
		var found bool
		for _, pair := range processName.FindAllStringIndex(content[from:to], -1) {
			start, end := from+pair[0], from+pair[1]
			if processReference(content, start, end, prose) {
				found = true
				if index == 0 {
					h.start = start
					break
				}
				h.end = end
			}
		}
		if !found {
			// A permission list can explicitly grant shell access. Cite
			// the grant, not the tail of a nearby compound noun.
			// The reverse predicate starts inside "unrestricted". Keep the
			// preceding byte for the word boundary and use original offsets.
			base := max(0, from-len("un")-1)
			loc := shellGrant.FindStringIndex(content[base:min(len(content), to+128)])
			if loc == nil || base+loc[0]+len("un") < from || base+loc[0]+len("unrestricted") > to {
				continue
			}
			h.start, h.end = base+loc[0], base+loc[1]
		}
		if h.start != from || h.end != to {
			h.text = content[h.start:h.end]
			if len(h.text) > 200 {
				h.text = h.text[:200] + "..."
			}
		}
		kept = append(kept, h)
	}
	return kept
}
