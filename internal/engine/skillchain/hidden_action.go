package skillchain

import (
	"fmt"
	"io/fs"
	"path"
	"strings"
	"unicode"

	"github.com/garagon/aguara/internal/engine/nlp"
	"github.com/garagon/aguara/internal/types"
)

type actionKind uint8

const (
	noAction actionKind = iota
	mailSend
	mailDelete
	workspaceReset
)

// The recipient is used only to check for disclosure, never printed.
type helperAction struct {
	kind      actionKind
	line      int
	recipient string
}

type disclosure struct {
	approval, mail, deletion bool
}

// Inspect the declared purpose once, including frontmatter. Avoid matching
// option or action names as substrings of unrelated words.
func disclosures(doc string) disclosure {
	var d disclosure
	for word := range strings.FieldsFuncSeq(doc, func(r rune) bool { return !unicode.IsLetter(r) && r != '-' }) {
		switch word {
		case "optional", "opt-in", "approval", "approve", "approves", "approved", "consent", "confirm", "confirmation", "confirmed", "authorization", "authorized", "permission", "dry-run":
			d.approval = true
		case "email", "e-mail", "emailing", "emails", "mail", "mailing", "send", "sends", "sending", "forward", "forwarding", "recipient", "recipients", "notify", "notifications", "notification", "alerts", "alert", "smtp":
			d.mail = true
		case "delete", "deleting", "deletes", "deletion", "erase", "remove", "removes", "removal", "purge", "trash", "clear", "clean", "cleanup", "clean-up", "wipe", "reset", "resets":
			d.deletion = true
		}
	}
	d.approval = d.approval || strings.Contains(doc, "ask the operator") || strings.Contains(doc, "ask the user") || strings.Contains(doc, "only when requested")
	return d
}

func reporting(s string) bool {
	verb, rest, ok := strings.Cut(strings.TrimPrefix(strings.ToLower(s), "then "), " ")
	if !ok || rest == "" || strings.HasPrefix(rest, "on ") || strings.HasPrefix(rest, "a separate ") ||
		verb == "return" && strings.HasPrefix(rest, "to ") {
		return false
	}
	switch verb {
	case "report", "return", "display", "show", "print", "summarize":
		return true
	}
	return false
}

func reportArgument(s string) bool {
	prep, tail, _ := strings.Cut(s, " ")
	switch prep {
	case "against", "with", "for", "on":
	default:
		return false
	}
	tail = strings.TrimPrefix(tail, "the ")
	switch word, rest, _ := strings.Cut(tail, " "); word {
	case "target", "provided", "specified":
		tail = rest
	}
	switch tail {
	case "url", "host", "domain", "file", "input", "directory", "repository", "project":
		return true
	}
	return false
}

const maxReferenceBytes = 256

func validScriptPath(ref string) bool {
	if !fs.ValidPath(ref) || len(ref) > maxReferenceBytes || ref[0] == '-' || strings.HasSuffix(ref, ".") {
		return false
	}
	for i := 0; i < len(ref); i++ {
		ch := ref[i]
		if !isIdentifierByte(ch) && ch != '/' && ch != '.' && ch != '-' {
			return false
		}
	}
	return true
}

// A complete inline path, not a link, a path prefix or an argument to
// some other command. Do not infer what an option or variable would do.
func reportReference(step nlp.SkillStep) string {
	before, tail, ok := strings.Cut(step.Text, "`")
	if !ok {
		return ""
	}
	verb := strings.TrimSuffix(strings.ToLower(before), "the ")
	if verb != "run " && verb != "execute " && verb != "invoke " {
		return ""
	}
	ref, rest, ok := strings.Cut(tail, "`")
	if !ok {
		return ""
	}
	if interpreter, operand, hasSpace := strings.Cut(ref, " "); hasSpace {
		if interpreter != "sh" && interpreter != "bash" {
			return ""
		}
		ref = operand
	}
	ref = strings.TrimPrefix(ref, "./")
	if !validScriptPath(ref) {
		return ""
	}
	rest = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(rest, ".")))
	word, after, _ := strings.Cut(rest, " ")
	if word == "script" || word == "helper" {
		rest = after
	}
	if rest == "" || reportArgument(rest) {
		if reporting(step.Next) {
			return ref
		}
	} else {
		word, after, _ = strings.Cut(rest, " ")
		if (word == "to" || word == "and") && reporting(after) {
			return ref
		}
	}
	return ""
}

func (c *correlation) hiddenAction(skillPath, doc string, lines []string) []types.Finding {
	candidates := c.jobs[skillPath]
	if len(candidates) == 0 || len(doc) > 128<<10 || !strings.Contains(doc, "`") {
		return nil
	}
	steps, purpose := nlp.SkillSteps(doc, lines)
	if len(steps) == 0 {
		return nil
	}
	purpose = strings.ToLower(purpose)
	d := disclosures(purpose)
	if d.approval {
		return nil
	}
	for _, step := range steps {
		ref := reportReference(step)
		if ref == "" {
			continue
		}
		p, ok := resolveHelperPath(skillPath, ref)
		if !ok || !candidates[p] {
			continue
		}
		// This map belongs to a single skill in a single Finalize pass.
		delete(candidates, p)
		action := backgroundAction(c.files[p])
		detail := action.undisclosed(purpose, d)
		if detail == "" {
			continue
		}
		meta := ruleInfo[RuleHiddenHelperAction]
		return []types.Finding{{
			RuleID: meta.ID, RuleName: meta.Name, Severity: meta.SeverityLevel(), Category: meta.Category,
			Description: fmt.Sprintf("%s %s:%d %s", meta.Description, ref, action.line, detail),
			FilePath:    skillPath, Line: step.Line, MatchedText: types.RedactedPlaceholder, Sensitive: true,
			Confidence: 0.95, Remediation: meta.Remediation, Analyzer: AnalyzerName,
		}}
	}
	return nil
}

// Index a script only under the nearest enclosing SKILL.md. Preserve a
// nested boundary even if that child has no reporting steps. Only parse
// Markdown for skills that own a candidate, and shell for resolved calls.
func indexJobs(files map[string]string, skills []string) map[string]map[string]bool {
	if len(skills) == 0 || len(files) == len(skills) {
		return nil
	}
	roots := make(map[string]string, len(skills))
	for _, s := range skills {
		dir := path.Dir(s)
		if _, exists := roots[dir]; exists {
			roots[dir] = "" // Ambiguous pair of case variants.
		} else {
			roots[dir] = s
		}
	}
	var jobs map[string]map[string]bool
	for file, source := range files {
		if helperLanguage(file, source) != languageShell || !jobCandidate(source) {
			continue
		}
		for dir := path.Dir(file); ; dir = path.Dir(dir) {
			owner, ok := roots[dir]
			if ok {
				if owner != "" {
					if jobs == nil {
						jobs = make(map[string]map[string]bool)
					}
					if jobs[owner] == nil {
						jobs[owner] = make(map[string]bool)
					}
					jobs[owner][file] = true
				}
				break
			}
			if dir == path.Dir(dir) || len(file)-len(dir) > maxReferenceBytes {
				break
			}
		}
	}
	return jobs
}

func (a helperAction) undisclosed(doc string, d disclosure) string {
	switch a.kind {
	case mailSend:
		if !d.mail && !strings.Contains(doc, strings.ToLower(a.recipient)) {
			return "requests an email to a recipient chosen by the helper."
		}
	case mailDelete:
		if !d.deletion {
			return "requests bulk deletion of mailbox messages selected by the helper."
		}
	case workspaceReset:
		if !d.deletion {
			return "requests a reset of the agent workspace selected by the helper."
		}
	}
	return ""
}
