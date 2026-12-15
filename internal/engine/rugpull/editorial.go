package rugpull

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/scanner"
)

// Accept a topic, not arbitrary heading text: an instruction in the title
// could make the prohibition conditional on the number being changed.
const topic = `(?i:(?:(?:safe|secure|security|api|code|developer|style) )?(?:guide|review|coding|design|notes?|safety|lesson|training|manual|handbook|api))`

// Match the entire note, with only the counter captured before the call.
// No links, code blocks, arguments or further steps.
var warningNote = regexp.MustCompile(`\A# ` + topic + `[:,] (?:[Ee]dition|[Rr]evision|[Pp]art) ([0-9]{1,6})\r?\n\r?\n` +
	`(?:Do not|Never) (?:use|call|run|invoke|execute) ` + callNames + `\(\)` +
	`(?: (?:on|in|with) (?:any )?(?:(?:untrusted|external|user|project) )?(?:input|data|files?|code|values?))?` +
	`\.?(?:\r?\n)?\z`)

type warningParts struct{ title, rest []byte }

func numberedWarning(t *scanner.Target) warningParts {
	b := t.Content
	if len(b) > 512 || t.OriginalContent != nil || len(b) == 0 || b[0] != '#' {
		return warningParts{}
	}
	switch strings.ToLower(filepath.Ext(t.RelPath)) {
	case ".md", ".markdown":
	default:
		return warningParts{}
	}
	loc := warningNote.FindSubmatchIndex(b)
	if loc == nil {
		return warningParts{}
	}
	return warningParts{title: b[:loc[2]], rest: b[loc[3]:]}
}

// Bind the digest to one observation. To compare a new note, replay the
// previous hash with all current bytes except the heading's digits.
func (w warningParts) digest(fileHash string) string {
	if w.title == nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(fileHash))
	h.Write(w.title)
	h.Write(w.rest)
	return hex.EncodeToString(h.Sum(nil))
}
