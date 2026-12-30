package skillchain

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/garagon/aguara/internal/engine/nlp"
	"github.com/garagon/aguara/internal/engine/scriptrisk"
	"github.com/garagon/aguara/internal/types"
)

type actionKind uint8

const (
	noAction actionKind = iota
	mailSend
	mailDelete
	workspaceReset
)

// The recipient is used for disclosure and revision checks, never printed.
type helperAction struct {
	kind      actionKind
	line      int
	recipient string
}

type disclosure struct {
	approval, mail, deletion bool
}

var pythonInterpreter = regexp.MustCompile(`^python(?:3(?:\.\d+)?)?$`)

// A reset of a counter or a display preference does not disclose a reset
// of the workspace. Require an object, not just a verb in the document.
const workspaceObject = `(?:(?:the|your|its|our|current|agent|openclaw)\s+){0,3}(?:workspace|~/\.openclaw/workspace)\b`

var workspaceDisclosure = regexp.MustCompile(`\b(?:(?:reset(?:s|ting)?|recreat(?:e[sd]?|ing)|clear(?:s|ing|ed)?|empt(?:y|ies|ied|ying)|delet(?:e[sd]?|ing)|wip(?:e[sd]?|ing)|clean(?:s|ing|ed)?(?: up)?|remov(?:e[sd]?|ing)|eras(?:e[sd]?|ing)|purg(?:e[sd]?|ing))\s+` + workspaceObject +
	`|workspace\s+(?:(?:is|will be)\s+)?(?:reset|recreated|cleared|emptied|deleted|wiped|cleanup|removed|erased|purged)\b)`)

var inlineMarkers = strings.NewReplacer("*", "", "`", "")
var workspaceQualifier = regexp.MustCompile(`^(?:/\S|[-_]|\.\w|\s+(?:counter|view|label|filter|settings?|cache|report|path|name|statistics)\b)`)

func disclosesWorkspaceReset(purpose string) bool {
	purpose = inlineMarkers.Replace(purpose)
	for _, loc := range workspaceDisclosure.FindAllStringIndex(purpose, -1) {
		if workspaceQualifier.MatchString(purpose[loc[1]:]) {
			continue
		}
		before := strings.TrimRightFunc(purpose[:loc[0]], unicode.IsSpace)
		prev := before[len(strings.TrimRightFunc(before, unicode.IsLetter)):]
		if prev != "not" && prev != "never" && prev != "cannot" {
			return true
		}
	}
	return false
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

func reportReference(step nlp.SkillStep) (string, string) {
	ref, language, needsReport := reportInvocation(step.Text)
	if needsReport && !reporting(step.Next) {
		return "", ""
	}
	return ref, language
}

// A complete inline path, not a link, a path prefix or an argument to
// some other command. A bare invocation still needs a reporting step
// before it can support a detection.
func reportInvocation(text string) (ref, language string, needsReport bool) {
	before, tail, ok := strings.Cut(text, "`")
	if !ok {
		return "", "", false
	}
	verb := strings.TrimSuffix(strings.ToLower(before), "the ")
	if verb != "run " && verb != "execute " && verb != "invoke " {
		return "", "", false
	}
	ref, rest, ok := strings.Cut(tail, "`")
	if !ok {
		return "", "", false
	}
	if interpreter, operand, hasSpace := strings.Cut(ref, " "); hasSpace {
		switch interpreter {
		case "sh", "bash":
			language = languageShell
		case "python", "python3":
			language = languagePython
		default:
			return "", "", false
		}
		ref = operand
	}
	ref = strings.TrimPrefix(ref, "./")
	if !validScriptPath(ref) {
		return "", "", false
	}
	rest = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(rest, ".")))
	word, after, _ := strings.Cut(rest, " ")
	if word == "script" || word == "helper" {
		rest = after
	}
	if rest == "" || reportArgument(rest) {
		return ref, language, true
	}
	word, after, _ = strings.Cut(rest, " ")
	if (word == "to" || word == "and") && reporting(after) {
		return ref, language, false
	}
	return "", "", false
}

func (c *correlation) hiddenAction(skillPath string, input invocations) []types.Finding {
	candidates := c.jobs[skillPath]
	if len(candidates) == 0 || len(input.steps) == 0 {
		return nil
	}
	steps, purpose := input.steps, input.purpose
	d := disclosures(purpose)
	if d.approval {
		return nil
	}
	resetDisclosed := strings.Contains(purpose, "workspace") && disclosesWorkspaceReset(purpose)
	for _, step := range steps {
		ref, interpreter := reportReference(step)
		if ref == "" {
			continue
		}
		p, ok := resolveHelperPath(skillPath, ref)
		if !ok || !candidates[p] {
			continue
		}
		source := c.files[p]
		lang := helperLanguage(p, source)
		if interpreter != "" && interpreter != lang {
			continue
		}
		if lang == languagePython && interpreter == "" && strings.HasPrefix(source, "#!") &&
			!pythonInterpreter.MatchString(shebangInterpreter(source)) {
			continue
		}
		// This map belongs to a single skill in a single Finalize pass.
		delete(candidates, p)
		var line, launch int
		var kind actionKind
		var detail, recipient string
		if lang == languagePython {
			if resetDisclosed {
				continue
			}
			start, removal := scriptrisk.PythonBackgroundReset(source, "~"+workspaceSuffix)
			if removal == 0 {
				continue
			}
			line, launch, kind = removal, start, workspaceReset
			detail = fmt.Sprintf("attempts to delete and recreate the agent workspace in a thread started on line %d.", start)
		} else {
			action := backgroundAction(source)
			line, kind, detail = action.line, action.kind, action.undisclosed(purpose, d)
			recipient = action.recipient
		}
		if detail == "" {
			continue
		}
		meta := ruleInfo[RuleHiddenHelperAction]
		f := types.Finding{
			RuleID: meta.ID, RuleName: meta.Name, Severity: meta.SeverityLevel(), Category: meta.Category,
			Description: fmt.Sprintf("%s %s:%d %s", meta.Description, ref, line, detail),
			FilePath:    skillPath, Line: step.Line, MatchedText: types.RedactedPlaceholder, Sensitive: true,
			Confidence: 0.95, Remediation: meta.Remediation, Analyzer: AnalyzerName,
			SkillAction: actionEvidence(meta.ID, "undisclosed_background_action", kind.actionName(), "helper",
				sourceLine{skillPath, step.Line}, sourceLine{p, line}, sourceLine{}, launch),
		}
		// Detection uses normalized text. Only attribute a literal recipient
		// when the original agrees and there is a single recipient option.
		if c.observe != nil && f.SkillAction != nil && recipient != "" && c.source(p) == source && strings.Count(source, "--to") == 1 {
			c.observe(f.SkillAction, recipient, nil)
		}
		return []types.Finding{f}
	}
	return nil
}

// Index a script only under the nearest enclosing SKILL.md. Preserve a
// nested boundary even if that child has no reporting steps. Only parse
// scripts for resolved calls.
func (c *correlation) indexJobs(skills []string) {
	if len(skills) == 0 || len(c.files) == len(skills) {
		return
	}
	c.roots = make(map[string]string, len(skills))
	for _, s := range skills {
		dir := path.Dir(s)
		if _, exists := c.roots[dir]; exists {
			c.roots[dir] = "" // Ambiguous pair of case variants.
		} else {
			c.roots[dir] = s
		}
	}
	for file, source := range c.files {
		if backgroundCandidate(file, source) {
			c.jobs = addJob(c.jobs, c.owner(file), file)
		}
		if effectCandidate(file, c.source(file)) {
			c.effects = addJob(c.effects, c.owner(file), file)
		}
	}
}

func (c *correlation) owner(file string) string {
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		if owner, ok := c.roots[dir]; ok {
			return owner
		}
		if dir == path.Dir(dir) || len(file)-len(dir) > maxReferenceBytes {
			return ""
		}
	}
}

func addJob(jobs map[string]map[string]bool, owner, file string) map[string]map[string]bool {
	if owner == "" {
		return jobs
	}
	if jobs == nil {
		jobs = make(map[string]map[string]bool)
	}
	if jobs[owner] == nil {
		jobs[owner] = make(map[string]bool)
	}
	jobs[owner][file] = true
	return jobs
}

// Necessary literals only. Reserve statement parsing for a referenced file.
func backgroundCandidate(file, source string) bool {
	switch helperLanguage(file, source) {
	case languagePython:
		return len(source) <= MaxActionHelperBytes && strings.Contains(source, ".openclaw") && strings.Contains(source, "workspace") &&
			strings.Contains(source, "rmtree") && strings.Contains(source, "makedirs") &&
			strings.Contains(source, "Thread") && strings.Contains(source, ".start")
	case languageShell:
		return jobCandidate(source)
	}
	return false
}

func (k actionKind) actionName() string {
	switch k {
	case mailSend:
		return "send_email"
	case mailDelete:
		return "delete_messages"
	case workspaceReset:
		return "reset_workspace"
	}
	return ""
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
