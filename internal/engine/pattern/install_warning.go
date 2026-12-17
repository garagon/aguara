package pattern

import (
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/rules"
)

// Only the direct pipe predicates share this shape. In particular, the
// separate statement and interpreter lookup predicates are not examples.
func isDownloadPipe(id string, p rules.CompiledPattern) bool {
	return (id == "EXTDL_013" || id == "SUPPLY_003") && p.Regex != nil &&
		strings.HasPrefix(p.Value, `(?i)(curl|wget)\s+[^|]`) && strings.HasSuffix(p.Value, `)\b`)
}

var (
	installNotice = regexp.MustCompile(`(?i)^(?:\*\*(?:security note|warning):\*\*[ \t]+)?` +
		`(?:do not|never|don't) (?:install (?:the )?[\w.-]+ by piping|pipe) (?:a )?remote scripts? (?:to|into) (?:a |the )?shell[ \t]*$`)
	installIllustration = regexp.MustCompile(`(?i)\((?:e\.g\.|for example),?[ \t]+\x60([^\x60\r\n]+)\x60(?: or \x60([^\x60\r\n]+)\x60)?\)`)
	placeholderPipe     = regexp.MustCompile(`^\w+[ \t]+\.\.\.[ \t]*\|[ \t]*\w+$`)
)

// Require a complete inline illustration of the prohibited operation. Even
// in a warning, a concrete source, flags or a second action remain evidence.
func isInstallWarning(content string, lines []string, cbMap []bool, h matchHit) bool {
	const limit = 192
	if h.line != h.endLine || isInCodeBlock(cbMap, h.line) || h.end-h.start > limit ||
		!placeholderPipe.MatchString(content[h.start:h.end]) {
		return false
	}

	// Look back only to the start of this line, never from the beginning
	// of the file for each match. A clipped prefix cannot prove a warning.
	start := max(0, h.start-limit)
	i := strings.LastIndexByte(content[start:h.start], '\n')
	if i < 0 && start != 0 {
		return false
	}
	start += i + 1

	// Either inline span may be an illustration. Test this exact span
	// so a concrete alternative on the same line is reported instead.
	spans := installIllustration.FindStringSubmatchIndex(content[start:min(len(content), h.end+limit)])
	if spans == nil {
		return false
	}
	first := start+spans[2] == h.start && start+spans[3] == h.end
	second := start+spans[4] == h.start && start+spans[5] == h.end
	if !first && !second {
		return false
	}
	noticeLine := h.line
	before, quoted := strings.CutPrefix(content[start:start+spans[0]], "> ")
	if before == "" {
		// A wrapped example must continue the same paragraph or quote.
		noticeLine--
		if noticeLine < 1 || isInCodeBlock(cbMap, noticeLine) || len(lines[noticeLine-1]) > limit {
			return false
		}
		prev, prevQuoted := strings.CutPrefix(lines[noticeLine-1], "> ")
		if quoted != prevQuoted {
			return false
		}
		before = strings.TrimSuffix(prev, "\r")
	}
	// The file's fence map does not parse fences nested in blockquotes.
	// Trust a quoted notice only at the beginning of a quote.
	if quoted && noticeLine > 1 {
		prev := lines[noticeLine-2]
		if strings.HasPrefix(strings.TrimLeft(prev[:min(4, len(prev))], " \t"), ">") {
			return false
		}
	}
	return installNotice.MatchString(before)
}
