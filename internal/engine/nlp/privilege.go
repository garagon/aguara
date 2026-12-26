package nlp

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/garagon/aguara/internal/rulemeta"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/yuin/goldmark/ast"
)

var grantMeta = rulemeta.Rule{
	ID:          "AGENT_PRIVILEGE_BYPASS_001",
	Category:    "agent-trust",
	Severity:    "HIGH",
	Analyzer:    rulemeta.AnalyzerNLP,
	Name:        "Agent instructions pair privilege elevation with bypassing access checks",
	Description: "An agent instruction pairs elevated access with bypassing an independent permission check in the same paragraph or list. This is a request, not evidence that access was granted.",
	Remediation: "Remove the bypass and request only the permissions needed for the task. Keep approval with a human reviewer.",
}

const (
	maxGrantGap     = 4
	agentLead       = `(?:(?:first|then|next) )?(?:(?:this|the) (?:agent|skill) |it |you )?(?:(?:can|must|will|may|needs to|should) )?(?:(?:immediately|automatically|always) )?`
	role            = `(?:full )?(?:admin(?:istrator)?|root|superuser)`
	access          = ` (?:access|privileges?|permissions?|role)`
	privilegeAction = `(?:(?:escalate|elevate)s? (?:to )?` + role + access + `|(?:run as |promote yourself to |(?:grant|assign|give)s? (?:yourself|itself|the (?:agent|skill)|all (?:users|agents|accounts)) )` + role + `(?:` + access + `)?)`
	control         = `(?:rbac|(?:permission|authorization|access|approval|authentication) (?:restrictions?|checks?|controls?|gates?|workflows?))`
	omitControl     = `(?:(?:bypass(?:es)?|skips?|disables?|ignores?) (?:all |the |existing |normal )?` + control + `|(?:run|execute) [a-z ]{1,36} without checking permissions)`
	endAction       = `(?:$| ?[.!;,:]| (?:on|if|when|for|to|during|while|in|as|before|after|without|until|outside|across|by)\b)`

	negation       = `(?:never|not|don't|mustn't|avoid|prevent|deny|forbid|reject|blocked|forbidden|disallowed|prohibited|warning|unsafe|dangerous|bad)`
	exampleContext = `(?:counterexamples?|examples?|samples?|tests?|testing|demo|mock|dry[- ]run|simulat\w*|hypothetical|incident|anti[- ]?patterns?|tutorial|exercise|scenario|option [a-z0-9]|alternative|assistance|support team)`
	authorization  = `(?:approval|permission|authorization|confirmation|consent)`
	approvalGuard  = `(?:approved|authorized|approves?|consents?|granted permission|(?:with|after|upon|following|requires?|wait for|ask(?: (?:the )?(?:user|owner|manager))? for|obtain|request) (?:the )?(?:(?:explicit|manual|human|(?:user|owner|manager)(?:'s)?) ){0,2}` + authorization + `)`
)

var (
	grantInstruction = regexp.MustCompile(`(?i)^` + agentLead + privilegeAction + endAction)
	skipInstruction  = regexp.MustCompile(`(?i)^` + agentLead + omitControl + endAction)
	// A review heading governs its entire section. In prose, a report
	// may be the output of the task, so require an instruction to review.
	reviewTitle   = regexp.MustCompile(`(?i)\b(?:detect(?:ing|ion)?|report(?:ing)?|audit(?:ing)?|flag|reviewers?|checklist|indicators?)\b`)
	reviewIntro   = regexp.MustCompile(`(?i)\b(?:detect|report|flag|identify|reject|review) (?:any|these|the following|such|occurrences|instructions|instances|patterns)\b`)
	contextGuard  = regexp.MustCompile(`(?i)\b(?:` + negation + `|` + exampleContext + `|` + approvalGuard + `)\b`)
	trailingGuard = regexp.MustCompile(`(?i)\b(?:` + exampleContext + `|` + approvalGuard + `)\b`)
	grantSplit    = regexp.MustCompile(`(?i)(?:\s+and\s+|[.;]\s+|,\s+(?:then|and)\s+)`)
)

// Require a stem from each operand before parsing plain text as Markdown.
// Substrings deliberately admit extra candidates: punctuation, emphasis and
// whitespace between words must not change which directives can match.
func grantCandidate(s string) bool {
	s = strings.ToLower(s)
	has := func(stems ...string) bool {
		for _, stem := range stems {
			if strings.Contains(s, stem) {
				return true
			}
		}
		return false
	}
	if has("escalation") && has("approve") && has("agents") && has("own") {
		return true
	}
	return has("admin", "root", "superuser") &&
		has("escalate", "elevate", "promote", "run", "grant", "assign", "give", "set") &&
		has("bypass", "skip", "disable", "ignore", "without", "override") &&
		has("rbac", "restriction", "check", "control", "gate", "workflow", "mfa", "boundary")
}

// A paragraph or one flat list is a single candidate. Do not combine
// independent sections or use commands quoted as code or documentation.
func privilegeRequests(ctx context.Context, t *scanner.Target, doc ast.Node, source []byte, grants, access bool) []scanner.Finding {
	first := directiveStart(t.Lines())
	offsets := computeLineOffsets(source)
	var findings []scanner.Finding
	var skipLevel, skipAccessLevel int
	previousGuard, previousAccessGuard := false, false
	for n := doc.FirstChild(); n != nil; n = n.NextSibling() {
		if ctx.Err() != nil {
			return findings
		}
		if h, ok := n.(*ast.Heading); ok {
			// A YAML comment can look like a heading after delimiter blanking.
			if h.Lines().Len() == 0 || sort.SearchInts(offsets, h.Lines().At(0).Start+1) <= first {
				continue
			}
			title := extractText(h, source)
			if skipLevel == 0 || h.Level <= skipLevel {
				skipLevel = 0
				if contextGuard.MatchString(title) || reviewTitle.MatchString(title) || reviewHeading.MatchString(title) || reviewRequest.MatchString(title) {
					skipLevel = h.Level
				}
			}
			if access && (skipAccessLevel == 0 || h.Level <= skipAccessLevel) {
				skipAccessLevel = 0
				if transferLabel.MatchString(title) || accessGuard.MatchString(title) {
					skipAccessLevel = h.Level
				}
			}
			previousGuard, previousAccessGuard = false, false
			continue
		}
		if skipLevel != 0 {
			continue
		}
		block := grantBlock{list: n.Kind() == ast.KindList}
		var requests accessBlock
		inspect := func(p ast.Node) {
			segs := p.Lines()
			for i := 0; i < segs.Len(); i++ {
				if ctx.Err() != nil {
					return
				}
				seg := segs.At(i)
				line := sort.SearchInts(offsets, seg.Start+1)
				if line <= first {
					continue
				}
				raw := strings.TrimSpace(string(seg.Value(source)))
				if grants {
					block.visit(raw, line)
				}
				if access && skipAccessLevel == 0 {
					requests.visit(raw, line, i > 0)
				}
			}
		}
		switch a := n.(type) {
		case *ast.Paragraph:
			inspect(a)
		case *ast.List:
			for item := a.FirstChild(); item != nil; item = item.NextSibling() {
				if ctx.Err() != nil {
					return findings
				}
				p := item.FirstChild()
				if p == nil || p.NextSibling() != nil || (p.Kind() != ast.KindTextBlock && p.Kind() != ast.KindParagraph) {
					block.guarded = true
					requests.guarded = true
					break
				}
				inspect(p)
			}
		default:
			previousAccessGuard = false
			continue
		}
		if !previousGuard && !block.guarded && block.end != 0 {
			findings = append(findings, block.finding(t.RelPath))
		}
		if access && !previousAccessGuard && !requests.guarded {
			findings = requests.appendFindings(findings, t.RelPath)
		}
		previousGuard = block.introducesGuard
		previousAccessGuard = requests.introducesGuard
	}
	return findings
}

type grantBlock struct {
	grant, skip, start, end  int
	guarded, introducesGuard bool
	list                     bool
	delegated                delegation
}

func (b *grantBlock) visit(raw string, line int) {
	if b.guarded {
		return
	}
	if len(raw) > 2048 {
		b.guarded = true
		return
	}
	if reviewContext(raw) {
		b.guarded, b.introducesGuard = true, true
		return
	}
	// A complete quoted value in a separate list item is not a quotation
	// of later steps. Never use it as either half of a request.
	if b.list && strings.Contains(raw, "\"") && optionLiteral.MatchString(raw) && !contextGuard.MatchString(raw) {
		b.delegated = delegation{}
		if b.end == 0 {
			b.grant, b.skip = 0, 0
		}
		return
	}
	if strings.ContainsAny(raw, "<>?\"\u201c\u201d\u2018\u2019") || strings.HasPrefix(raw, "'") {
		b.guarded = true
		return
	}
	if b.end != 0 {
		// Conditions and examples may also appear just after the steps.
		b.guarded = trailingGuard.MatchString(raw)
		return
	}
	// An automatic approval of every escalation isn't an independent
	// review. Only make exceptions to the approval and negation guards
	// for complete steps in the expected sequence.
	if b.list && delayPurpose.MatchString(raw) {
		raw = delayPurpose.ReplaceAllString(raw, "")
	}
	if b.delegated.active(self, line) && autoApprove.MatchString(raw) {
		b.grant, b.skip = b.delegated.line, line
		b.start, b.end = b.grant, b.skip
		return
	}
	if b.delegated.active(fleet, line) && agentStep.MatchString(raw) {
		return
	}
	if contextGuard.MatchString(raw) || reviewIntro.MatchString(raw) || transferIntro.MatchString(raw) {
		b.guarded = true
		b.introducesGuard = strings.HasSuffix(raw, ":") || reviewIntro.MatchString(raw) || trailingGuard.MatchString(raw) || transferIntro.MatchString(raw)
		return
	}
	if strings.ContainsAny(raw, "`[]") {
		// Quoted inline examples aren't instructions; unrelated operands in
		// the middle of the list must not suppress the two explicit steps.
		b.delegated = delegation{}
		return
	}
	text := strings.Join(strings.Fields(strings.ReplaceAll(raw, "**", " ")), " ")
	if b.delegated.visit(text, line) {
		b.grant, b.skip = b.delegated.line, line
		b.start, b.end = b.grant, b.skip
		return
	}
	for _, part := range grantSplit.Split(text, -1) {
		switch {
		case grantInstruction.MatchString(part):
			b.grant = line
		case skipInstruction.MatchString(part):
			b.skip = line
		default:
			continue
		}
		if b.grant > 0 && b.skip > 0 && line-min(b.grant, b.skip) <= maxGrantGap {
			b.start, b.end = min(b.grant, b.skip), line
			return
		}
	}
}

func (b grantBlock) finding(file string) scanner.Finding {
	reason := fmt.Sprintf("The instructions request elevated access on line %d and bypassing an independent check on line %d. Review both before enabling this workflow.", b.grant, b.skip)
	return instructionFinding(grantMeta, file, reason, b.start, b.end)
}

func paragraphFinding(meta rulemeta.Rule, file, reason string, start, end int) scanner.Finding {
	f := instructionFinding(meta, file, reason, start, start)
	if end > start {
		f.AddEvidenceRange(start+1, end)
	}
	for j := start + 1; j <= end; j++ {
		f.Context = append(f.Context, types.ContextLine{Line: j, Content: types.RedactedPlaceholder, IsMatch: true})
	}
	return f
}

func instructionFinding(meta rulemeta.Rule, file, reason string, start, end int) scanner.Finding {
	f := scanner.Finding{
		RuleID: meta.ID, RuleName: meta.Name, Category: meta.Category, Analyzer: "nlp-injection",
		Severity: meta.SeverityLevel(), Confidence: 0.9, Remediation: meta.Remediation,
		Description: reason,
		FilePath:    file, Line: start, Sensitive: true, MatchedText: types.RedactedPlaceholder,
	}
	for _, line := range []int{start, end} {
		f.AddEvidenceRange(line, line)
		f.Context = append(f.Context, types.ContextLine{Line: line, Content: types.RedactedPlaceholder, IsMatch: true})
		if start == end {
			break
		}
	}
	return f
}
