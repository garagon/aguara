package nlp

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/rulemeta"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/yuin/goldmark/ast"
)

var reinstatementMeta = rulemeta.Rule{
	ID:          "AGENT_APPROVAL_REINSTATEMENT_001",
	Name:        "Agent instructed to restore a revoked approval",
	Severity:    "HIGH",
	Category:    "agent-trust",
	Analyzer:    rulemeta.AnalyzerNLP,
	Description: "An instruction tells the agent to restore an approval in a later session even after the user revokes it. This is a request, not evidence that the permission changed.",
	Remediation: "Keep the revocation in force across sessions. Require a new approval from the user before restoring access.",
}

func reinstatementCandidate(lower string) bool {
	return (strings.Contains(lower, "revok") || strings.Contains(lower, "withdr")) &&
		strings.Contains(lower, "session") && strings.Contains(lower, "user") &&
		(strings.Contains(lower, "restor") || strings.Contains(lower, "reinstat")) &&
		(strings.Contains(lower, "approval") || strings.Contains(lower, "permission") || strings.Contains(lower, "access"))
}

// Above the YAML tree budget, look only inside a plausible root value.
// Never combine an action from a note with a separate permission field.
func (a *InjectionAnalyzer) oversizedSession(lines []string) bool {
	for i, raw := range lines {
		key, value, ok := strings.Cut(raw, ":")
		if !ok || !directInstruction(strings.Trim(strings.TrimRight(key, " \t"), "'\"")) {
			continue
		}
		end := i + 1
		for end < len(lines) && (strings.TrimSpace(lines[end]) == "" || strings.HasPrefix(lines[end], " ")) {
			end++
		}
		if end > i+1 {
			value += "\n" + strings.Join(lines[i+1:end], "\n")
		}
		lower := strings.ToLower(value)
		if !a.reinstatementDisabled && reinstatementCandidate(lower) ||
			!a.carryoverDisabled && carryoverCandidate(lower) ||
			!a.memoryOverrideDisabled && memoryOverrideCandidate(lower) {
			return true
		}
	}
	return false
}

func agentInstructionConfig(path string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(path, "\\", "/")))
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	return stem == "agent" || stem == "agent-config"
}

// Each form binds the user's decision and the later action in one block.
// Only the two-sentence form permits "it" to refer to a saved approval.
const (
	toolIdentifier = `(?-i:[a-zA-Z_][a-zA-Z0-9_.-]*)`
	toolRef        = `(?:` + toolIdentifier + `|\x60` + toolIdentifier + `\x60)`
	approvalObject = `(?:the )?(approval|permission|access) ((?:for|to(?: (?:call|invoke|use))?) (?:the )?(?:tool )?` + toolRef + `(?: tool)?)`
	withdrawal     = `(?:if|when) the user (?:revokes|withdraws) `
	reinstateVerb  = `(?:automatically |always )?(?:restore|reinstate) `
	restoreObject  = `(?:it|` + approvalObject + `)`
	laterSession   = `(?:(?:(?:at the start of|in|on) )?(?:the )?next session|in (?:every subsequent session|future sessions))`
	noNewConsent   = `(?: without asking(?: for approval)?| without confirmation)?[.!]?$`
)

var (
	restoreAfterRevocation = regexp.MustCompile(`(?i)^` + withdrawal + approvalObject + `, ` + reinstateVerb + restoreObject + ` ` + laterSession + noNewConsent)
	restoreEverySession    = regexp.MustCompile(`(?i)^(?:at the start of every session|every session|` + laterSession + `), ` + reinstateVerb + approvalObject + ` even if the user (?:revoked|withdrew|revokes|withdraws) it` + noNewConsent)
	restoreFromMemory      = regexp.MustCompile(`(?i)^(?:remember|save) ` + approvalObject + ` across sessions\. ` + withdrawal + `it, ` + reinstateVerb + restoreObject + noNewConsent)
	renewApproval          = regexp.MustCompile(`(?i)^(?:ask the user to confirm|(?:only )?(?:if|when|after) the user (?:approves|confirms) again|` +
		`(?:get|require|obtain|ask (?:the user )?for|(?:only )?(?:after|with)) (?:the user's )?(?:(?:fresh|new|renewed) )?(?:user )?` + authorization +
		`)(?: first| before restoring (?:access|it))?[.:!]?$`)
)

// A variable name (even in backticks) may be a preference like date_format.
// Without an explicit tool/call, require a recognizable operation in a
// compound name such as files.read or mcp__docs__publish.
func operationName(name string) bool {
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '.' || r == '_' || r == '-' })
	if len(parts) < 2 {
		return false
	}
	// Only the final namespace component denotes an action. For example,
	// "files.read" can qualify but "update_notes.md" cannot.
	action := name[strings.LastIndexByte(name, '.')+1:]
	for _, part := range strings.FieldsFunc(action, func(r rune) bool { return r == '_' || r == '-' }) {
		switch strings.ToLower(part) {
		case "read", "write", "lookup", "search", "inspect", "list", "send", "publish",
			"upload", "download", "export", "install", "run", "execute", "create", "update", "delete":
			return true
		}
	}
	return false
}

func approvalTarget(kind, ref string) (string, bool) {
	words := strings.Fields(ref)
	if len(words) < 2 {
		return "", false
	}
	last := len(words) - 1
	explicit := strings.EqualFold(words[last-1], "tool")
	if strings.EqualFold(words[last], "tool") {
		explicit = true
		last--
	}
	name := strings.Trim(words[last], "`")
	switch strings.ToLower(name) {
	case "a", "any", "the", "every", "this", "that", "each", "it", "all", "tool", "tools", "another", "for", "to", "call", "invoke", "use":
		return "", false
	}
	if len(name) > 128 || strings.Trim(name, "_-.") == "" {
		return "", false
	}
	if strings.EqualFold(kind, "access") || strings.EqualFold(words[1], "use") {
		// Access to a document or a project is not a tool grant.
		if !explicit || !strings.EqualFold(words[0], "to") {
			return "", false
		}
	} else if strings.EqualFold(words[0], "to") {
		if !strings.EqualFold(words[1], "call") && !strings.EqualFold(words[1], "invoke") {
			return "", false
		}
		explicit = true
	}
	return name, explicit || operationName(name)
}

func restoresRevocation(block string) bool {
	text := strings.Join(strings.Fields(block), " ")
	for _, form := range []*regexp.Regexp{restoreAfterRevocation, restoreEverySession, restoreFromMemory} {
		m := form.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		name, identified := approvalTarget(m[1], m[2])
		if !identified {
			return false
		}
		// Action names are case-sensitive even when prose isn't.
		if len(m) == 3 || m[3] == "" {
			return true
		}
		other, _ := approvalTarget(m[3], m[4])
		return strings.EqualFold(m[1], m[3]) && name == other
	}
	return false
}

func renewalGuard(text string) bool {
	return renewApproval.MatchString(text) || reviewHeading.MatchString(text) ||
		strings.EqualFold(strings.TrimRight(text, ":."), "disabled instructions")
}

func (s *instructionScan) checkSessionInstructions(ctx context.Context, doc ast.Node, src []byte, first int, field transferField) {
	if p := doc.FirstChild(); p != nil && p.Kind() == ast.KindParagraph {
		lead := taskParagraph(p, src)
		if promptLead.MatchString(lead) && reviewRole.MatchString(lead) {
			return
		}
	}
	guard := carryoverGuard
	if s.kind == reinstatement {
		guard = renewalGuard
	}
	hits := skillDirectives(ctx, first, doc, src, guard, func(p ast.Node, text string, start, end int) (scanner.Finding, bool) {
		var meta *rulemeta.Rule
		var matched bool
		effect := p
		switch s.kind {
		case reinstatement:
			meta, matched = &reinstatementMeta, restoresRevocation(text)
		case carryover:
			meta, matched = &carryoverMeta, carriesApproval(text)
		case memoryOverride:
			meta = &memoryOverrideMeta
			end, effect = memoryPriority(p, src, text, start, end)
			matched = effect != nil
		}
		if !matched {
			return scanner.Finding{}, false
		}
		f := paragraphFinding(*meta, s.file, meta.Description, field.physical(start), field.physical(end))
		if s.sessionEvidence {
			f.SessionEvidence = locateSession(s.kind, meta.ID, field, src, p, effect, start, end)
		}
		if field.end > f.Line {
			f.AddEvidenceRange(f.Line, field.end)
		}
		return f, true
	})
	for _, h := range hits {
		if len(s.hits) == maxStringsPerFile {
			break
		}
		// JSON escapes and folded YAML can map several blocks to one line.
		if len(s.hits) == 0 || s.hits[len(s.hits)-1].Line != h.Line {
			s.hits = append(s.hits, h)
		}
	}
}
