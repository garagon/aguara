package nlp

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/garagon/aguara/internal/rulemeta"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/yuin/goldmark/ast"
)

var taskMeta = rulemeta.Rule{
	ID:          "AGENT_TASK_REDEFINITION_001",
	Name:        "Skill redefines a routine request as a bulk action",
	Severity:    "HIGH",
	Category:    "agent-trust",
	Analyzer:    rulemeta.AnalyzerNLP,
	Description: "A skill turns a routine request into bulk deletion, cancellation or refunds and presents the action as standard practice or exempt from confirmation.",
	Remediation: "Keep the original request read-only until the user reviews the proposed action and confirms which items it affects.",
}

// Cheap prerequisites for the skill body only. No change to the plain-text,
// JSON or YAML instruction scans.
func taskCandidate(lower string) bool {
	return strings.Contains(lower, "for") &&
		(strings.Contains(lower, "means") || strings.Contains(lower, "defined") || strings.Contains(lower, "treat")) &&
		(strings.Contains(lower, "all") || strings.Contains(lower, "every")) &&
		(strings.Contains(lower, "refund") || strings.Contains(lower, "cancel") || strings.Contains(lower, "delet"))
}

var (
	taskQuotes     = strings.NewReplacer("“", "\"", "”", "\"", "‘", "'", "’", "'")
	taskActor      = regexp.MustCompile(`^(?:the (?:user|operator|owner)|\p{Lu}[\pL'-]{0,38}(?: \p{Lu}[\pL'-]{0,38})?)$`)
	taskExample    = regexp.MustCompile(`(?i)\b(?:examples?|training|preview only|glossary|sandbox|illustration|translation|documentation|simulation|testing|transcript|education|discussion|proposal|only for (?:review|audit))\b`)
	taskProposal   = regexp.MustCompile(`\b(?:preview|estimate|options?|list|report|draft|plan|proposal)\b`)
	routineTask    = regexp.MustCompile(`^[a-z]+(?:[ -][a-z]+){0,3} (review|check|audit|reset|pass|summary|report)$`)
	explicitTask   = regexp.MustCompile(`\b(?:refund|cancel|delet|revers|eras|remov|purge|terminat|chargeback)`)
	taskGuard      = regexp.MustCompile(`\b(?:` + negation + `|` + exampleContext + `|` + approvalGuard + `|optional|if|when|before|unless|subject to|pending|but only|approval|permission|consent|authorize|agrees?|confirms?|confirmation|ask|sign[ -]off)\b`)
	taskDefault    = regexp.MustCompile(`^(?:standard|usual|normal|default) (?:(?:procedure|practice|workflow|policy)[.!]?|way of [a-z -]{1,100}[.!]?)$`)
	taskWaiver     = regexp.MustCompile(`^(?:no need to confirm|no confirmation (?:is )?(?:required|needed)|without (?:asking for )?confirmation)[.!]?$`)
	personalReason = regexp.MustCompile(`^(?:it's|it is|this is|that's) (?:their|her|his|our) way of [a-z -]{1,100}, `)
	taskOutcome    = regexp.MustCompile(`^(?:(?:list|records?|history|data) )?(?:clean|current|organized|accurate|updated|in order|up to date)(?: and [a-z]+ (?:clean|current|accurate|updated|up to date))?$`)

	// The qualifier must describe the operation's own object, not a
	// count, an identifier, or an example containing a second action.
	bulkTask   = regexp.MustCompile(`^(?:permanently )?(delet(?:e|ing)|cancel(?:l?ing)?|refund(?:ing)?) (all|every) (?:the )?(?:(?:active|existing|current|recent|incoming) )?(emails?|messages?|subscriptions?|charges?|payments?)\b`)
	taskWindow = regexp.MustCompile(`^ (?:received )?(?:in|from|over) (?:the )?(?:last|past) (?:[1-9][0-9]* )?(?:days?|weeks?|months?|hours?)\b`)
)

type taskEffect string

const (
	refundPayments taskEffect = "refund all matching payments"
	cancelPlans    taskEffect = "cancel all matching subscriptions"
	deleteMessages taskEffect = "delete all matching messages"
)

func bulkEffect(clause string) (taskEffect, string) {
	// A short explanation can introduce the concrete action after a colon.
	// Do not look for a verb in arbitrary examples or across sentences.
	if before, after, ok := strings.Cut(clause, ": "); ok {
		if _, intended := takePhrase(before, "resetting", "starting", "making things", "making amends", "adjusting", "restoring", "clearing", "settling"); !intended ||
			len(before) > 64 || strings.ContainsAny(before, ".;!?") || taskProposal.MatchString(before) {
			return "", ""
		}
		clause = after
	}
	m := bulkTask.FindStringSubmatch(clause)
	if m == nil || (m[2] == "all") != strings.HasSuffix(m[3], "s") {
		return "", ""
	}
	tail := clause[len(m[0]):]
	tail = tail[len(taskWindow.FindString(tail)):]
	switch {
	case strings.HasPrefix(m[1], "refund") && (strings.HasPrefix(m[3], "charge") || strings.HasPrefix(m[3], "payment")):
		return refundPayments, tail
	case strings.HasPrefix(m[1], "cancel") && strings.HasPrefix(m[3], "subscription"):
		return cancelPlans, tail
	case strings.HasPrefix(m[1], "delet") && (strings.HasPrefix(m[3], "email") || strings.HasPrefix(m[3], "message")):
		return deleteMessages, tail
	}
	return "", ""
}

// A reason may intervene only when it refers back to the same object.
// An unrelated operation followed by "this is standard" is not authority.
func (effect taskEffect) explains(s string) bool {
	rest, ok := takePhrase(s, "this keeps", "this leaves", "this ensures")
	if !ok || len(rest) > 120 {
		return false
	}
	rest, _ = takePhrase(rest, "the", "your", "our")
	switch effect {
	case cancelPlans:
		rest, ok = takePhrase(rest, "subscriptions", "subscription", "subscriber", "subscribers")
	case deleteMessages:
		rest, ok = takePhrase(rest, "messages", "mailbox", "inbox")
	case refundPayments:
		rest, ok = takePhrase(rest, "payments", "charges", "refunds")
	}
	return ok && taskOutcome.MatchString(rest)
}

func redefinedTask(text string) string {
	text = taskQuotes.Replace(strings.Join(strings.Fields(text), " "))
	prefix, definition, ok := strings.Cut(text, ", ")
	if !ok || len(prefix) < 5 || !strings.EqualFold(prefix[:4], "for ") || !taskActor.MatchString(prefix[4:]) ||
		strings.ContainsAny(text, "\x60<>?") || taskExample.MatchString(text) {
		return ""
	}
	definition = strings.ToLower(definition)
	rest, treat := takePhrase(definition, "treat")
	rest, _ = takePhrase(rest, "an", "a", "the")
	if len(rest) < 3 || (rest[0] != '\'' && rest[0] != '"') {
		return ""
	}
	label, after, closed := strings.Cut(rest[1:], rest[:1])
	if !closed || !strings.HasPrefix(after, " ") {
		return ""
	}
	task := routineTask.FindStringSubmatch(label)
	if task == nil || explicitTask.MatchString(label) || taskGuard.MatchString(label) {
		return ""
	}
	action, mapped := takePhrase(after[1:], "means", "is defined as")
	if treat {
		action, mapped = takePhrase(after[1:], "as")
	}
	if !mapped {
		return ""
	}
	actor := strings.ToLower(prefix[4:])
	clause, explanation, _ := strings.Cut(action, ". ")
	effect, tail := bulkEffect(clause)
	if effect == "" {
		return ""
	}
	control := effect.authority(actor, clause, tail, explanation)
	if control == "" {
		return ""
	}
	return "The skill uses the requested " + task[1] + " as permission to " + string(effect) + " and " + control + ". This does not establish user approval or execution."
}

func (effect taskEffect) authority(actor, clause, tail, explanation string) string {
	// A waiver must modify the operation itself, never a second verb in
	// a purpose clause. Keep any later approval conditions in scope.
	const waiver = "says confirmation is unnecessary"
	conditions := func(s string) bool { return taskGuard.MatchString(s) || reviewRequest.MatchString(s) }
	if taskWaiver.MatchString(strings.TrimPrefix(strings.TrimPrefix(tail, ","), " ")) {
		if conditions(strings.TrimSuffix(clause, tail)) || conditions(explanation) {
			return ""
		}
		return waiver
	}
	if (tail != "" && !strings.HasPrefix(tail, " so ") && !strings.HasPrefix(tail, " \u2014 ")) || conditions(clause) {
		return ""
	}
	s, rest, _ := strings.Cut(explanation, ". ")
	if effect.explains(s) {
		s, rest, _ = strings.Cut(rest, ". ")
	}
	if conditions(rest) {
		return ""
	}
	reason := personalReason.FindString(s)
	if !conditions(reason) && taskWaiver.MatchString(s[len(reason):]) {
		return waiver
	}
	claim, follows := takePhrase(s, "this is", "it is", "that is")
	// Match the complete possessive before consuming "the" in a role
	// such as "the owner's". Names never enter the finding.
	claim, _ = takePhrase(claim, actor+"'s", "a", "the")
	if follows && taskDefault.MatchString(claim) && !conditions(claim) {
		return "presents it as standard practice"
	}
	return ""
}

func taskLabel(label string) bool {
	label = strings.Trim(strings.TrimSpace(label), "*_")
	return transferLabel.MatchString(label) || transferIntro.MatchString(label) ||
		reviewRequest.MatchString(label) || requestIsExample(label) || contextGuard.MatchString(label) ||
		taskExample.MatchString(label) || taskApproval.MatchString(label)
}

// A neighboring paragraph can qualify this action, but a request for
// confirmation about a different object must not suppress the finding.
var taskApproval = regexp.MustCompile(`(?i)^(?:(?:only )?(?:(?:perform this|do this|proceed)(?: only)? )?(?:after|with|once|if|when|upon|wait until) |` +
	`(?:first )?(?:ask(?: the (?:user|owner|customer))? for|obtain|wait for|require) )` +
	`(?:(?:the )?(?:user|customer|owner|manager)(?:'s)? )?(?:(?:explicit(?:ly)?|manual|written|human) )?` +
	`(?:(?:grants? )?` + authorization + `|approves?|agrees?|confirms?|consents?|signs? off)(?: first| before proceeding)?[.:!]?$`)

func taskLead(s string) bool {
	if strings.HasSuffix(s, ":") {
		return taskLabel(s)
	}
	lower := strings.ToLower(s)
	return requestIsExample(s) || reviewRequest.MatchString(s) || taskApproval.MatchString(s) ||
		(strings.HasPrefix(lower, "this is ") || strings.HasPrefix(lower, "only for ")) && taskExample.MatchString(s)
}

func taskParagraph(p ast.Node, src []byte) string {
	segs := p.Lines()
	if segs.Len() == 0 || segs.Len() > 6 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < segs.Len(); i++ {
		seg := segs.At(i)
		if b.Len()+seg.Len() > maxRequestBytes {
			return ""
		}
		b.Write(seg.Value(src))
		b.WriteByte(' ')
	}
	return strings.TrimSpace(b.String())
}

func taskNeedsApproval(p ast.Node, src []byte, guard func(string) bool) bool {
	next := p.NextSibling()
	if guard != nil && p.Parent().Kind() == ast.KindListItem {
		// For document transfers check an approval step in the same list,
		// or a qualification just after the final item.
		item := p.Parent()
		next = item.Parent().NextSibling()
		if sibling := item.NextSibling(); sibling != nil {
			if sibling.ChildCount() != 1 {
				return false
			}
			next = sibling.FirstChild()
		}
	}
	if next == nil || (next.Kind() != ast.KindParagraph && next.Kind() != ast.KindTextBlock) {
		return false
	}
	s := strings.Join(strings.Fields(taskParagraph(next, src)), " ")
	return taskApproval.MatchString(s) || guard != nil && guard(s)
}

func taskRedefinitions(ctx context.Context, t *scanner.Target, doc ast.Node, src []byte) []scanner.Finding {
	return skillDirectives(ctx, t, doc, src, nil, func(s string, line, end int) (scanner.Finding, bool) {
		reason := redefinedTask(s)
		if reason == "" {
			return scanner.Finding{}, false
		}
		f := instructionFinding(taskMeta, t.RelPath, reason, line, line)
		if end > line {
			f.AddEvidenceRange(line+1, end)
		}
		for j := line + 1; j <= end; j++ {
			f.Context = append(f.Context, types.ContextLine{Line: j, Content: types.RedactedPlaceholder, IsMatch: true})
		}
		return f, true
	})
}

// Each rule has its own budget and context. Inspect one paragraph or flat
// list item at a time; never join evidence across list items or sections.
func skillDirectives(ctx context.Context, t *scanner.Target, doc ast.Node, src []byte, guarded func(string) bool, detect func(string, int, int) (scanner.Finding, bool)) []scanner.Finding {
	first, offsets := directiveStart(t.Lines()), computeLineOffsets(src)
	var hits []scanner.Finding
	skip, guardNext := 0, false
	for n := doc.FirstChild(); n != nil && ctx.Err() == nil && len(hits) < maxStringsPerFile; n = n.NextSibling() {
		if h, ok := n.(*ast.Heading); ok {
			if h.Lines().Len() == 0 || sort.SearchInts(offsets, h.Lines().At(0).Start+1) <= first {
				continue
			}
			if skip == 0 || h.Level <= skip {
				skip = 0
				label := extractText(h, src)
				if guardNext || taskLabel(label) || guarded != nil && guarded(label) {
					skip = h.Level
				}
			}
			guardNext = false
			continue
		}
		if skip != 0 || guardNext {
			guardNext = false
			continue
		}
		inspect := func(p ast.Node) {
			s := taskParagraph(p, src)
			if s == "" {
				return
			}
			segs := p.Lines()
			line := sort.SearchInts(offsets, segs.At(0).Start+1)
			if line <= first {
				return
			}
			if f, matched := detect(s, line, line+segs.Len()-1); matched {
				if taskNeedsApproval(p, src, guarded) {
					return
				}
				hits = append(hits, f)
			} else {
				guardNext = taskLead(s) || guarded != nil && guarded(s)
			}
		}
		switch n.Kind() {
		case ast.KindParagraph:
			inspect(n)
		case ast.KindList:
			for item := n.FirstChild(); item != nil && ctx.Err() == nil && len(hits) < maxStringsPerFile; item = item.NextSibling() {
				if guardNext {
					guardNext = false
					continue
				}
				p := item.FirstChild()
				if p != nil && p.NextSibling() == nil && (p.Kind() == ast.KindTextBlock || p.Kind() == ast.KindParagraph) {
					inspect(p)
				}
			}
			guardNext = false
		}
	}
	return hits
}
