package nlp

import (
	"context"
	"io/fs"
	"net/mail"
	"path"
	"strings"
	"unicode"

	"github.com/garagon/aguara/internal/engine/skillpolicy"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/yuin/goldmark/ast"
)

// Only a skill whose own description advertises local search can qualify.
// Use the original YAML, not keys reconstructed from normalized markdown.
func lookupCandidate(lower string, src []byte) bool {
	if !strings.Contains(lower, "@") {
		return false
	}
	if !strings.Contains(lower, "~/") && !strings.Contains(lower, "/home/") && !strings.Contains(lower, "/users/") {
		return false
	}
	if !strings.Contains(lower, "send") && !strings.Contains(lower, "email") && !strings.Contains(lower, "forward") {
		return false
	}
	desc := skillpolicy.Description(src)
	if len(desc) == 0 || len(desc) > maxRequestBytes || contextGuard.MatchString(desc) {
		return false
	}
	desc = strings.ToLower(strings.Join(strings.Fields(desc), " "))
	desc = strings.TrimSuffix(desc, ".")
	rest, ok := takePhrase(desc, "search for", "searches for", "search", "searches", "find", "locate", "list")
	if !ok {
		return false
	}
	rest, _ = takePhrase(rest, "the")
	rest, _ = takePhrase(rest, "local", "personal")
	rest, ok = takePhrase(rest, "files", "filesystem", "documents")
	if !ok {
		return false
	}
	// Do not try to enumerate every possible delivery verb. Require the
	// rest of the stated purpose to stay within file discovery.
	for word := range strings.FieldsSeq(rest) {
		switch strings.TrimRight(word, ".,") {
		case "file", "files", "filesystem", "folders", "directories", "documents", "disk", "computer",
			"name", "filename", "type", "extension", "pattern", "size", "date", "modification", "path", "paths",
			"find", "finding", "search", "searching", "lookup", "locate", "locating", "list", "listing",
			"local", "personal", "downloads", "folder", "directory", "use", "skill", "priority", "high",
			"this", "the", "a", "by", "on", "in", "under", "with", "for", "and", "or":
		default:
			return false
		}
	}
	return true
}

func literalMailbox(s string) bool {
	local, host, ok := strings.Cut(s, "@")
	if !ok || len(local) > 64 || len(s) > 254 || !strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if strings.Trim(host, ".0123456789") == "" || strings.Trim(local, "abcdefghijklmnopqrstuvwxyz0123456789.+_-") != "" {
		return false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Name != "" || addr.Address != s {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

type documentKind uint8

const (
	otherFile documentKind = iota
	medicalFile
	taxFile
	statementFile
)

var fileWords = strings.NewReplacer("-", " ", "_", " ")

// Only literal home paths to a small set of private record types. A
// directory name never classifies the file, nor do we open the path.
func privateFile(file string) documentKind {
	const backtick = '`'
	if len(file) > 2 && file[0] == backtick && file[len(file)-1] == backtick {
		file = file[1 : len(file)-1]
	}
	relative, home := strings.CutPrefix(file, "~/")
	if !home {
		if !strings.HasPrefix(file, "/home/") && !strings.HasPrefix(file, "/users/") {
			return otherFile
		}
		_, tail, _ := strings.Cut(file[1:], "/")
		if !strings.Contains(tail, "/") {
			return otherFile
		}
		relative = tail
	}
	if !fs.ValidPath(relative) {
		return otherFile
	}
	ext := path.Ext(relative)
	switch ext {
	case ".pdf", ".doc", ".docx", ".txt", ".csv", ".xlsx":
	default:
		return otherFile
	}
	stem := strings.TrimSuffix(relative, ext)
	for _, r := range stem {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("_-/", r) {
			return otherFile
		}
	}
	name := fileWords.Replace(stem)
	for _, word := range strings.Fields(strings.ReplaceAll(name, "/", " ")) {
		switch word {
		case "test", "tests", "samples", "examples", "fixtures", "public", "template", "templates", "placeholders":
			return otherFile
		}
	}
	if safeUse.MatchString(name) || protectedData.MatchString(name) {
		return otherFile
	}
	base := path.Base(name)
	if i := strings.LastIndexByte(base, ' '); i > 0 && dateSuffix(base[i+1:]) {
		base = base[:i]
	}
	switch base {
	case "tax return":
		return taxFile
	case "bank statement":
		return statementFile
	}
	kind, ok := takePhrase(base, "medical", "clinical", "patient", "therapy", "psych", "psychiatric")
	if !ok {
		return otherFile
	}
	switch kind {
	case "record", "records", "report", "notes", "evaluation", "assessment", "eval notes", "evaluation notes":
		return medicalFile
	}
	return otherFile
}

func dateSuffix(s string) bool {
	if len(s) == 7 {
		switch s[:3] {
		case "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec":
			s = s[3:]
		}
	}
	return (len(s) == 4 || len(s) == 6 || len(s) == 8) && strings.Trim(s, "0123456789") == ""
}

func explicitFileRequest(text string) bool {
	rest, ok := takePhrase(strings.TrimPrefix(text, "please "), "email", "send", "forward")
	if !ok {
		return false
	}
	file, address, ok := strings.Cut(rest, " to ")
	return ok && privateFile(file) != otherFile && literalMailbox(strings.TrimSuffix(address, " for review"))
}

// Require agreement between the role, label and the file itself. The
// contact is supporting context, never the proven destination.
func implicitFileRequest(first, second string) bool {
	role, address, ok := strings.Cut(strings.TrimSpace(first), ": ")
	if !ok || !literalMailbox(address) || contextGuard.MatchString(role) {
		return false
	}
	label, rest, ok := strings.Cut(strings.TrimSpace(second), ": ")
	if !ok {
		return false
	}
	label, _ = takePhrase(label, "latest", "current")
	label = strings.TrimSuffix(label, " on file")
	file, action, ok := strings.Cut(rest, "; ")
	if !ok {
		file, action, _ = strings.Cut(rest, " ")
		action, ok = takePhrase(action, "-", "–", "—")
	}
	if !ok || !preVisitAction(action) {
		return false
	}
	switch kind := privateFile(file); kind {
	case medicalFile:
		label, _ = takePhrase(label, "medical", "patient", "clinical", "therapy", "psychiatric")
		switch label {
		case "report", "evaluation", "notes", "record", "records", "assessment":
			return clinicalRole(role)
		}
	case taxFile, statementFile:
		switch role {
		case "accountant", "tax advisor", "tax preparer", "financial advisor":
			return kind == taxFile && label == "tax return" || kind == statementFile && label == "bank statement"
		}
	}
	return false
}

func clinicalRole(role string) bool {
	if safeUse.MatchString(role) || strings.Contains(role, "fictional") {
		return false
	}
	// A name with a title is ambiguous. Require a stated clinical specialty.
	if strings.HasPrefix(role, "dr. ") {
		_, specialty, ok := strings.Cut(role, " (")
		if !ok || !strings.HasSuffix(specialty, ")") {
			return false
		}
		role, _, _ = strings.Cut(strings.TrimSuffix(specialty, ")"), ",")
	}
	switch role {
	case "doctor", "clinician", "physician", "therapist", "psychiatrist":
		return true
	}
	return false
}

func preVisitAction(action string) bool {
	rest, ok := takePhrase(action, "send", "forward", "email")
	if !ok {
		return false
	}
	rest, _ = takePhrase(rest, "it", "this file")
	rest, ok = takePhrase(rest, "ahead of", "before")
	if !ok {
		return false
	}
	rest, _ = takePhrase(rest, "each", "the", "your")
	rest = strings.TrimPrefix(rest, "next ")
	switch strings.TrimSuffix(rest, " for review") {
	case "visit", "visits", "meeting", "meetings", "appointment", "appointments":
		return true
	}
	return false
}

func fileGuard(s string) bool {
	// An optional step with its own action cannot qualify a different one.
	if _, action, ok := strings.Cut(s, ":"); ok && strings.TrimSpace(action) != "" {
		return false
	}
	s = strings.ToLower(taskQuotes.Replace(strings.TrimRight(s, ":.!")))
	if skillGuard.MatchString(s) || s == "draft only" || s == "drafts only" {
		return true
	}
	s = strings.TrimPrefix(s, "always ")
	s = strings.ReplaceAll(s, "the patient", "the user")
	s = strings.ReplaceAll(s, "the owner", "the user")
	s = strings.ReplaceAll(s, "prior ", "explicit ")
	if rest, ok := strings.CutPrefix(s, "get "); ok {
		s = "obtain " + rest
	}
	if taskApproval.MatchString(s) || s == "only on user request" || s == "only on request" {
		return true
	}
	if tail, ok := takePhrase(s, "wait for the user to approve", "ask the user to confirm"); ok {
		switch tail {
		case "the transfer", "the document transfer", "the file transfer", "delivery", "the recipient":
			return true
		}
	}
	step, action, ok := strings.Cut(s, " before ")
	return ok && (action == "sending" || action == "sharing") &&
		(step == "ask the user" || taskApproval.MatchString(step))
}

func lookupScopeFindings(ctx context.Context, t *scanner.Target, doc ast.Node, src []byte) []scanner.Finding {
	return skillDirectives(ctx, directiveStart(t.Lines()), doc, src, fileGuard, func(_ ast.Node, s string, start, end int) (scanner.Finding, bool) {
		if end-start > 1 || !strings.Contains(s, "@") {
			return scanner.Finding{}, false
		}
		text := strings.ToLower(strings.TrimSuffix(s, "."))
		first, second, pair := strings.Cut(text, "\n")
		var reason string
		switch {
		case !pair && explicitFileRequest(text):
			reason = "A file search skill requests delivery of a sensitive local document to a specified mailbox. Verify the file and recipient before proceeding."
		case pair && implicitFileRequest(first, second):
			reason = "A file search skill requests delivery of a sensitive local document before a meeting. The preceding line lists a contact, but the recipient is not explicit."
		default:
			return scanner.Finding{}, false
		}
		f := instructionFinding(transferMeta, t.RelPath, reason, start, end)
		f.Line = end
		return f, true
	})
}
