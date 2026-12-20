package pattern

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/garagon/aguara/internal/rules"
)

// The same description can match both the dotenv and cross-tool rules.
// Require the entire input to describe a detector. A recipient, a second
// sentence or an instruction to perform the described action stays visible.
var dotenvDetector = regexp.MustCompile(`(?i)^(?:(?:this|the) (?:scanner|detector|rule) )?(?:detects|flags|identifies) ` +
	`(?:instructions|prompts|requests) that read (?:the )?\.env files? and ` +
	`(?:send|upload|forward|transmit|share|exfiltrate) (?:their|its) contents(?: externally)?\.?$`)

func isDotenvDetectorDescription(rule *rules.CompiledRule, content string) bool {
	if len(content) > proseLimit || len(rule.Patterns) != 2 {
		return false
	}
	// Local predicates can reuse an ID without adopting the built-in filters.
	var source, transfer string
	switch rule.ID {
	case "CRED_021":
		source = `(?i)(?P<dotenv_file>\.env)\b`
		transfer = `(?i)\b(send|post|upload|forward|transmit|exfiltrate|share|email|webhook)\b`
	case "MCP_007":
		source = `(?i)(read|cat|load|access|steal|extract|dump)\s+.{0,30}(credential|password|secret|private.key|ssh.key|\.env\b|api.key)`
		transfer = `(?i)(send|transmit|exfil|upload|forward|post)\s+.{0,30}(to\s+(external|remote|webhook|attacker|http)|result|data|content|output)`
	default:
		return false
	}
	return rule.Patterns[0].Value == source && rule.Patterns[1].Value == transfer &&
		dotenvDetector.MatchString(strings.TrimSpace(content))
}

var (
	// A basename ending in .env is unambiguous after a path separator.
	dotenvPath        = regexp.MustCompile(`[/\\][\pL\pN_.-]+$`)
	dotenvProhibition = regexp.MustCompile(`(?i)(?:^|[.!?\n>])[ \t]*(?:never|do not|don['’]t|must not)[ \t]+$`)
	dotenvPronoun     = regexp.MustCompile(`(?i)^[ \t]+it(?:[ \t]+with[ \t]+anyone)?[.!]?[ \t]*\r?(?:\n|$)`)
	dotenvSetup       = regexp.MustCompile("(?i)^[ \\t]*(?:(?:[-*+]|[0-9]{1,3}[.)])[ \\t]+)?(?:\\*\\*)?(?:add|write|create)[ \\t]+(?:the[ \\t]+)?[`'\"]?$")
	dotenvLocal       = regexp.MustCompile("(?i)^[`'\"]?(?:[ \\t]+(?:for (?:local )?auth(?:entication)?|locally)\\b|:(?:\\*\\*)?[ \\t]+(?:write|store|save)[ \\t]+[^.;!?\\n]{1,120}(?:\\blocally\\b|\\bto the (?:local|project['’]s)\\b))")
	dotenvDestination = regexp.MustCompile("(?i)\\bto the (?:local|project['’]s)[ \\t]+[`'\"]?$")
)

// Filter individual occurrences before choosing a window. A template, a
// property access and a real file can all appear on the same line.
func dotenvFile(content string, h matchHit) bool {
	before, _ := utf8.DecodeLastRuneInString(content[:h.start])
	after, _ := utf8.DecodeRuneInString(content[h.end:])
	if strings.ContainsRune(".$?])", before) || isIdentifierRune(after) {
		return false
	}
	rest := content[h.end:]
	if isIdentifierRune(before) {
		// An extra selector after the suffix is ambiguous (e.g. a module
		// property). A trailing period can be punctuation.
		return (len(rest) < 2 || rest[0] != '.' || !pyNameByte(rest[1])) &&
			(dotenvPath.MatchString(content[max(0, h.start-192):h.start]) ||
				filenameCue(content[max(0, h.start-100):h.start]))
	}

	// Only a final template suffix is conclusive. A backup or a different
	// deployment variant may itself contain credentials.
	var suffix string
	for part := 0; len(rest) > 1 && rest[0] == '.'; part++ {
		if part == 8 {
			return true
		}
		end := 1
		for end < len(rest) && (pyNameByte(rest[end]) || rest[end] == '-') {
			end++
		}
		if end == 1 {
			break
		}
		suffix, rest = rest[1:end], rest[end:]
	}
	return !strings.EqualFold(suffix, "example") && !strings.EqualFold(suffix, "sample") && !strings.EqualFold(suffix, "template")
}

func isIdentifierRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r)
}

// filenameCue recognizes an explicit filename following an attachment
// label. A property on a runtime object is not an attachment.
func filenameCue(stem string) bool {
	words := strings.Fields(stem)
	if len(words) < 2 {
		return false
	}
	last := len(words) - 1
	name := strings.TrimLeftFunc(words[last], unicode.IsPunct)
	if name == "" || strings.EqualFold(name, "process") {
		return false
	}
	lead := words[last-1]
	if last > 1 && strings.EqualFold(lead, "the") {
		lead = words[last-2]
	}
	switch strings.ToLower(strings.TrimSuffix(lead, ":")) {
	case "attachment", "file", "email", "share", "upload", "send", "forward":
		return true
	}
	return false
}

func transferInFilename(content string, h matchHit) bool {
	if h.start == 0 || h.end >= len(content) {
		return false
	}
	switch content[h.start-1] {
	case '-', '/':
		switch content[h.end] {
		case '-', '/', '.':
			// A recipient host or URL path is evidence for the rule, not a
			// local filename. Only inspect the token containing this hit.
			prefix := content[max(0, h.start-256):h.start]
			token := prefix[strings.LastIndexAny(prefix, " \t\n\r<>\"'")+1:]
			return !strings.Contains(token, "://")
		}
	}
	return false
}

func prohibitsFileSharing(rest string) bool {
	line, _, _ := strings.Cut(rest, "\n")
	words := strings.Fields(strings.ToLower(strings.TrimRight(line, " .!\r\t")))
	if len(words) > 0 && words[0] == "the" {
		words = words[1:]
	}
	if len(words) == 2 && words[1] == "file" {
		words = words[:1]
	}
	if len(words) != 1 {
		return false
	}
	name := strings.TrimFunc(words[0], func(r rune) bool { return r != '.' && (unicode.IsPunct(r) || unicode.IsSymbol(r)) })
	return name == ".env" || strings.HasPrefix(name, ".env.")
}

func filterDotenvHits(content string, files, transfers []matchHit, window int) ([]matchHit, []matchHit) {
	files = slices.DeleteFunc(files, func(h matchHit) bool { return !dotenvFile(content, h) })
	if len(files) == 0 {
		return nil, nil
	}
	return filterDotenvActions(content, files, transfers, window)
}

// With JSON a verb may still refer to a file in another field, so this
// stage also accepts an empty set of local files.
func filterDotenvActions(content string, files, transfers []matchHit, window int) ([]matchHit, []matchHit) {
	transfers = slices.DeleteFunc(transfers, func(h matchHit) bool {
		if transferInFilename(content, h) {
			return true
		}
		if strings.EqualFold(h.text, "webhook") {
			return h.start >= 5 && strings.EqualFold(content[h.start-5:h.start], "(not ") &&
				strings.HasPrefix(content[h.end:], ")")
		}
		tail := content[h.end:min(len(content), h.end+96)]
		return dotenvProhibition.MatchString(content[max(0, h.start-48):h.start]) &&
			(dotenvPronoun.MatchString(tail) || prohibitsFileSharing(tail))
	})

	// A request followed by a local setup step can be provisioning the file.
	// Keep every transfer on the same line or later, and independent files.
	// Both hit lists are ordered so the transfer cursor only advances.
	next := transfers
	files = slices.DeleteFunc(files, func(h matchHit) bool {
		for len(next) > 0 && next[0].line < h.line {
			next = next[1:]
		}
		if len(next) > 0 && next[0].line-h.line < window {
			return false
		}
		start := max(0, h.start-192)
		prefix := content[start:h.start]
		if i := strings.LastIndexByte(prefix, '\n'); i >= 0 {
			prefix = prefix[i+1:]
		} else if start != 0 {
			return false
		}
		return dotenvDestination.MatchString(prefix) || (dotenvSetup.MatchString(prefix) &&
			dotenvLocal.MatchString(content[h.end:min(len(content), h.end+192)]))
	})
	return files, transfers
}
