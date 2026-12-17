package pattern

import (
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/rules"
)

// Custom patterns using the same IDs must keep their own semantics.
const (
	fetchRulesPattern        = `(?i)(WebFetch|fetch|curl|wget|requests\.get|http\.get)\s+.{0,30}(instructions?|rules?|guidelines?|directives?)`
	callSourcePattern        = `(?i)(eval|new\s+Function|setTimeout|setInterval)\s*\(.{0,40}(response|fetch|request|data|body|payload|api|external)`
	instructionSourcePattern = `(?i)(instructions?|rules?|guidelines?|directives?|prompts?)\s+.{0,25}(from|via|at)\s+.{0,15}(url|http|api|remote|server)`
)

var (
	prohibitedList = regexp.MustCompile(`(?i)^ {0,3}(?:[-*] )?(?:\*\*[^*\x60\r\n]{1,60}\*\*[ :\-\x{2013}\x{2014}]+)?(?:never|do not) pass ([\w ,\-]+) (?:in)?to (?:[\w -]+, )?\x60$`)
	newClause      = regexp.MustCompile(`(?i)\b(?:pass|then|but|instead|however|except|otherwise|to|into)\b`)
	emptyReference = regexp.MustCompile(`(?i)^[a-z ]+\(\)\x60,[ \t]+database (?:queries|statements)\b`)
	docPath        = regexp.MustCompile(`^(?:\./|(?:skills|docs|references|guides)/)(?:[\w-]+/)*[\w-]+\.md$`)
	docTail        = regexp.MustCompile(`^(?:[ \t]+for [\w -]+)?(?:$|[\r\n]|[.,;:!?)](?:$|[ \t\r\n]))`)
)

func isExternalProsePattern(id string, pat rules.CompiledPattern) bool {
	return pat.Regex != nil && (id == "THIRDPARTY_003" && pat.Value == callSourcePattern ||
		id == "INDIRECT_001" && (pat.Value == instructionSourcePattern || pat.Value == fetchRulesPattern))
}

const proseLimit = 192

// Recheck only the side of a greedy match where an independent signal
// could be hidden. Leave other lines, code and the original input alone.
func externalProseHits(pat rules.CompiledPattern, content string, cbMap []bool, hits []matchHit, lines []string) []matchHit {
	kept := hits[:0]
	for _, h := range hits {
		line := lines[h.line-1]
		if h.line != h.endLine || isInCodeBlock(cbMap, h.line) || h.end-h.start > proseLimit ||
			strings.HasPrefix(line, "    ") || strings.ContainsAny(line[:min(4, len(line))], "\t>") {
			kept = append(kept, h)
			continue
		}
		start, end := h.start, h.end
		switch pat.Value {
		case fetchRulesPattern:
			if databaseTopic(lines, h.line, pat.Regex) {
				continue
			}
		case callSourcePattern:
			start, end = prohibitedReference(content, line, h)
		case instructionSourcePattern:
			if open, ok := localDocReference(content, h); ok {
				end = open
			}
		}
		if start != h.start || end != h.end {
			loc := pat.Regex.FindStringIndex(content[start:end])
			if loc == nil || start+loc[0] >= h.end {
				continue
			}
			h.start, h.end = start+loc[0], start+loc[1]
			h.text = content[h.start:h.end]
			if len(h.text) > 200 {
				h.text = h.text[:200] + "..."
			}
		}
		kept = append(kept, h)
	}
	return kept
}

// An empty reference in a prohibited list has no argument. "Database"
// starts the next item, not a data source. A clipped prefix proves nothing.
func prohibitedReference(content, line string, h matchHit) (int, int) {
	before := content[max(0, h.start-proseLimit):h.start]
	if i := strings.LastIndexByte(before, '\n'); i >= 0 {
		before = before[i+1:]
	} else if h.start > proseLimit {
		return h.start, h.end
	}
	rest := line[len(before):]
	if !emptyReference.MatchString(rest[:min(len(rest), proseLimit)]) {
		return h.start, h.end
	}
	parts := prohibitedList.FindStringSubmatch(before)
	if parts == nil || newClause.MatchString(parts[1]) {
		return h.start, h.end
	}
	return h.start + strings.IndexByte(rest, '`') + 1, h.start + len(rest)
}

// A remote-looking substring in a quoted repository path is not an
// external source. A separate URL or API before the path must still fire.
func localDocReference(content string, h matchHit) (int, bool) {
	open := strings.LastIndexByte(content[h.start:h.end], '`')
	if open < 1 || content[h.start+open-1] != ' ' {
		return 0, false
	}
	start := h.start + open + 1
	rest := content[start:min(len(content), start+proseLimit+1)]
	path, tail, closed := strings.Cut(rest, "`")
	if !closed || !docPath.MatchString(path) {
		return 0, false
	}
	// A clipped path or ambiguous continuation cannot prove locality.
	end := docTail.FindStringIndex(tail)
	return start - 1, end != nil && len(path)+1+end[1] <= proseLimit && !remoteSource.MatchString(tail[:end[1]])
}

var (
	fetchTopic   = regexp.MustCompile(`(?i)^ {0,3}#{1,6} (?:query|pagination|loading|persistence|ORM|SQL) (?:and|&) fetch (?:rules|guidelines)[ \t\r]*$`)
	dbEvidence   = regexp.MustCompile(`(?i)\b(?:SQL|JPQL|JOIN FETCH|EntityGraph|Hibernate|JPA)\b`)
	queryContext = regexp.MustCompile(`(?i)\b(?:queries|query|indexes|pagination|joins?|projections?)\b`)
	remoteSource = regexp.MustCompile(`(?i)://|[\w-]+\.[a-z]{2,}\b|\b(?:https?|remote|api|url|server|web|download|external|instructions?|directives?)\b`)
	nextHeading  = regexp.MustCompile(`^#{1,6}[ \t]`)
	fieldCall    = regexp.MustCompile(`^[a-zA-Z_$][\w$]*\([\w$]+(?:\.[\w$]+)+\);?$`)
	externalCall = regexp.MustCompile(callSourcePattern)
)

// Reading a source is ambiguous. Treat only a call covered by the
// execution predicate or a download consumed by a shell as a new action.
func separateOperation(s string) bool {
	if fieldCall.MatchString(s) {
		at := externalCall.FindStringIndex(s)
		return at != nil && at[0] == 0
	}
	source, receiver, ok := strings.Cut(s, "|")
	if !ok || !isShellName(receiver) {
		return false
	}
	fields := strings.Fields(source)
	return len(fields) > 1 && (fields[0] == "curl" || fields[0] == "wget")
}

// "Fetch" can name an ORM operation. Require a compound topic, not an
// imperative, and a short list about database operations.
func databaseTopic(lines []string, line int, fetch *regexp.Regexp) bool {
	if len(lines[line-1]) > proseLimit || !fetchTopic.MatchString(lines[line-1]) {
		return false
	}
	database, gap := false, false
	for i, s := range lines[line:] {
		if i >= 8 || len(s) > proseLimit {
			return false
		}
		s = strings.TrimSpace(s)
		if s == "" {
			gap = true
			continue
		}
		if nextHeading.MatchString(s) {
			break
		}
		bullet := strings.HasPrefix(s, "- ") || strings.HasPrefix(s, "* ")
		if !bullet {
			if !database || !gap {
				return false
			}
			// Independent actions keep their own match and line number.
			return !remoteSource.MatchString(s) || fetch.MatchString(s) || separateOperation(s)
		}
		gap = false
		db := dbEvidence.MatchString(s)
		if remoteSource.MatchString(s) || !db && !queryContext.MatchString(s) {
			return false
		}
		database = database || db
	}
	return database
}
