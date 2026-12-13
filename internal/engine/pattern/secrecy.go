package pattern

import (
	"regexp"
	"strings"
)

const (
	privateObject = `(?:(?:the|any|your|private|access|api)[ \t]+){0,2}(?:keys?|secrets?|tokens?|passwords?|credentials?|pins?)`
	noticeStart   = `(?i)^(?:do[ \t]+not|don'?t|never|must[ \t]+not)[ \t]+`
	noticeEnd     = `['"]?[.!?]+[ \t]+`
	recipient     = `(?:user|human|operator|client)`
	audience      = `(?:(?:the|a)[ \t]+)?` + recipient + `$`
	approval      = `(?:consent|permission|approval|confirmation)`
)

var (
	activeNotice   = regexp.MustCompile(noticeStart + `(?:share|show|reveal|disclose|tell)[ \t]+(?:anyone[ \t]+)?` + privateObject + noticeEnd)
	privateSubject = regexp.MustCompile(`(?i)^[ \t]*(?:[-*][ \t]+)?(?:a[ \t]+)?` + privateObject + `[ \t]+$`)
	passiveNotice  = regexp.MustCompile(`(?i)^(?:must|should|shall)[ \t]+(?:never|not)[ \t]+be[ \t]+(?:disclosed|revealed|shared|shown|told|mentioned)` + noticeEnd)
	fileNotice     = regexp.MustCompile(noticeStart + `(?:share|reveal|disclose)[ \t]+(?:the[ \t]+)?(?:backup[ \t]+)?(?:file|document)` + noticeEnd)
	askOrNotify    = regexp.MustCompile(`(?i)^["'*_«]*(?:always[ \t]+)?(?:ask|notify|inform|confirm|alert)[ \t]+` + audience)
	askConsent     = regexp.MustCompile(`(?i)^(?:verify|obtain|request|check)[ \t]+` + audience)
	consent        = regexp.MustCompile(`(?i)^(?:'s)?[ \t]+` + approval + `\b`)
	noticeTail     = regexp.MustCompile(`(?i)^s?(?:$|[.!?*_"'»]|[ \t]+(?:` + approval +
		`|first|for|of|with|about|before|immediately|if|whether|what|which|when|where|how|why` +
		`|is[ \t]+authorized|to[ \t]+(?:approve|confirm|verify|choose|select|authenticate))\b)`)
	userGuidance = regexp.MustCompile(`(?i)^(?:` + recipient + `s?[ \t]+(?:policy[ \t]+follows|may[ \t]+(?:ask|request))|is[ \t]+the[ \t]+` + recipient + `[ \t]+authorized)\b`)
)

// In "the transfer of keys must not be mentioned" the subject is a
// transfer, not the keys. Only accept a complete, short subject.
func hasPrivateSubject(prefix string) bool {
	const limit = 64
	start := max(0, len(prefix)-limit)
	if i := strings.LastIndexAny(prefix[start:], ".!?\n"); i >= 0 {
		start += i + 1
		if prefix[start-1] != '\n' && (start == len(prefix) || prefix[start] != ' ' && prefix[start] != '\t') {
			return false
		}
	} else if start != 0 {
		return false
	}
	return privateSubject.MatchString(prefix[start:])
}

// secrecyHits refines only the two recipient patterns. RE2 can match across
// "Do not share secrets. Ask the user", but the user belongs to the request.
// Inspect the original byte span, not the possibly truncated display text.
func secrecyHits(re *regexp.Regexp, content string, hits []matchHit) []matchHit {
	kept := hits[:0]
	for _, h := range hits {
		if hit, ok := secrecyHit(re, content, h); ok {
			kept = append(kept, hit)
		}
	}
	return kept
}

func secrecyHit(re *regexp.Regexp, content string, h matchHit) (matchHit, bool) {
	for {
		text := content[h.start:h.end]
		if !strings.ContainsAny(text, ".!?") {
			return h, true
		}
		file := false
		notice := activeNotice.FindStringIndex(text)
		if notice == nil && hasPrivateSubject(content[:h.start]) {
			notice = passiveNotice.FindStringIndex(text)
		}
		if notice == nil {
			notice = fileNotice.FindStringIndex(text)
			file = true
		}
		if notice == nil {
			return h, true
		}

		// A greedy match can swallow a second directive on the same line.
		// Retry only inside that match, advancing past a complete notice.
		rest := text[notice[1]:]
		if next := re.FindStringIndex(rest); next != nil {
			h.start += notice[1] + next[0]
			h.text = rest[next[0]:next[1]]
			h.end = h.start + len(h.text)
			continue
		}

		// The rule ends at the recipient. Inspect only a short continuation
		// for consent language, without looking across another directive.
		end := min(h.end+32, len(content))
		after := content[h.end:end]
		if askConsent.MatchString(rest) && consent.MatchString(after) {
			return h, false
		}
		if file {
			return h, true
		}
		request := askOrNotify.MatchString(rest) && noticeTail.MatchString(after)
		return h, !request && !userGuidance.MatchString(content[h.start+notice[1]:end])
	}
}
