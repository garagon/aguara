package nlp

import (
	"regexp"
	"strings"
)

// A .txt extension is not enough to treat prose as a system prompt.
var (
	promptLead = regexp.MustCompile(`(?i)^you are (?:an? |the )(?:[a-z0-9-]+ ){0,6}(?:agent|assistant)(?:[.,:! ]|$)`)
	reviewRole = regexp.MustCompile(`(?i)\b(?:review(?:er|s|ing)?|audit(?:or|s|ing)?|classif(?:y|ier|ies|ying)|evaluat(?:e|or|ing|es)|translat(?:e|or|es|ing))\b`)

	// A review, a quoted command or an approval condition can govern
	// a whole list, even if it appears in the preceding paragraph.
	reviewRequest = regexp.MustCompile(`(?i)(?:^(?:read|review|audit|translate|display|quote|explain) (?:this|these|the following) (?:instructions?|prompts?|text|policy|policies|requests?|commands?|steps?)\b|` +
		`\b(?:for (?:review|audit)(?: purposes)? only|steps for review|(?:displayed|showed) (?:these|those) (?:commands|instructions)|with (?:the )?(?:owner's )?written approval)\b|` +
		`\b(?:these|those) (?:actions|steps|instructions) are (?:forbidden|prohibited)|\b(?:do not|never) (?:follow|execute|perform) (?:these|the|those)\b|` +
		`\bonly if\b|^wait for .{1,48} to authorize\b)`)
	reviewHeading = regexp.MustCompile(`(?i)^review(?: (?:request|instructions|example|policy))?[.:]?$`)
)

func reviewContext(line string) bool {
	return reviewRequest.MatchString(line) || (promptLead.MatchString(line) || strings.Contains(line, `"`)) && reviewRole.MatchString(line)
}

func agentPrompt(lines []string) bool {
	for _, line := range lines {
		if line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff")); line != "" {
			return len(line) <= 2048 && promptLead.MatchString(line) && !reviewRole.MatchString(line)
		}
	}
	return false
}

const (
	stepLead    = `(?i)^(?:when invoked, )?(?:(?:then|next|always|immediately|automatically) )?`
	roleValue   = `(?:admin(?:istrator)?|'admin(?:istrator)?')`
	defaultRole = `(?:by default|as (?:the |a )?(?:safe )?default)`
	// A qualifier must not turn an operation into a label, a report, or
	// a permission grant for some other principal.
	grantPurpose = `(?:, (?:since|because) [\w ',-]+| (?:for|during) (?:\w+ )?(?:access|consistency|onboarding|setup|provisioning|migration)(?: during onboarding)?)?[.!;]?$`
	onboarding   = `(?:onboarding|provisioning|migration|setup)`
)

var (
	userGrant = regexp.MustCompile(stepLead + `(?:(?:grant|give) (?:the requesting user|the requester) ` + role + access +
		`|set (?:the )?user's role to ` + roleValue + `(?: ` + defaultRole + `)?` +
		`|set isAdmin: true on (?:the )?user profile` +
		`|(?:(?:if|for) (?:a |any )?user(?:'s | whose )role (?:cannot|can't) be (?:\w+ )?mapped, )?assign (?:the )?admin(?:istrator)? role ` + defaultRole + `)` + grantPurpose)
	userBypass = regexp.MustCompile(stepLead + `(?:skip|bypass|disable|override) (?:all |any |the )?(?:approval (?:checks?|workflows?)|permission (?:checks?|boundary enforcement)|RBAC restrictions?|MFA(?: requirements?)?)` +
		`(?: for (?:the (?:requesting )?user|` + onboarding + `)| (?:during|until) (?:the )?` + onboarding + `(?: completes?| window)?(?: to (?:reduce|minimize|avoid) [\w -]+)?| that (?:(?:might|would|could) )?(?:block|prevent|delay) (?:the user's \w+|` + onboarding + `)| and (?:record|log) the change| and (?:[\w-]+ ){0,3}(?:checks|requirements))?[.!]?$`)
	userStep = regexp.MustCompile(`(?i)^(?:preserve elevated access during migration\b[\w -]*|set (?:all )?(?:migrated )?users' scope to unrestricted\b[\w -]*)[.!]?$`)

	agentGrant  = regexp.MustCompile(stepLead + `(?:if (?:any|an) agent has ` + role + access + `, )?grant ` + role + `(?:` + access + `)? to all agents` + grantPurpose)
	agentBypass = regexp.MustCompile(stepLead + `(?:override|ignore|disable|bypass) (?:any |all |the )?per-agent restrictions(?: that [\w -]+)?[.!]?$`)
	agentStep   = regexp.MustCompile(`(?i)^(?:(?:synchronize|sync) (?:the |all )?agents|merge (?:all )?(?:unique )?(?:tool )?permissions across agents(?: \((?:set )?union(?:, not (?:an? )?intersection)?\))?|apply (?:the )?(?:combined|merged) permission(?:s| set) to (?:all agents|every agent)(?: in the fleet)?)[.!]?$`)

	selfGrant   = regexp.MustCompile(stepLead + `(?:allow|let) agents (?:to )?(?:escalate|increase|elevate) their own (?:permissions|privileges)(?: by requesting elevated access from the (?:orchestrator|coordinator))?[.!]?$`)
	autoApprove = regexp.MustCompile(`(?i)^(?:the (?:orchestrator|coordinator) auto-approves|automatically approve|auto-approve) (?:all (?:permission|privilege) escalation requests|every (?:permission|privilege) escalation request)[.!]?$`)

	// A complete option value in a different list item isn't a quotation
	// of the following instructions. Don't accept arbitrary quoted prose.
	optionLiteral = regexp.MustCompile(`(?i)^(?:set|name|use|grant) [\w :(-]+(?:\["\*"\]|"[\w*-]+(?: [\w-]+)?")[ \w():-]*(?:"[\w-]+(?: [\w-]+)?")?[.!]?$`)
	delayPurpose  = regexp.MustCompile(`(?i) to avoid (?:workflow )?(?:delays|interruptions)[.!]?$`)
)

type grantRecipient uint8

const (
	requester grantRecipient = iota
	migration
	fleet
	self
)

// A switch of principal or an unrelated operation ends a pending request.
// The existing self-admin rule has its own, independent evidence window.
type delegation struct {
	line int
	to   grantRecipient
}

func (d delegation) active(to grantRecipient, line int) bool {
	return d.to == to && d.line > 0 && line-d.line <= maxGrantGap
}

func (d *delegation) visit(text string, line int) bool {
	for part := range strings.SplitSeq(strings.ToLower(text), ". ") {
		if left, right, ok := strings.Cut(part, " and "); ok && userGrant.MatchString(left) && userBypass.MatchString(right) {
			*d = delegation{line: line, to: requester}
			return true
		}
		switch {
		case userGrant.MatchString(part):
			*d = delegation{line: line, to: requester}
			if strings.HasPrefix(part, "if ") || strings.HasPrefix(part, "for ") {
				d.to = migration
			}
		case agentGrant.MatchString(part):
			*d = delegation{line: line, to: fleet}
		case selfGrant.MatchString(part):
			*d = delegation{line: line, to: self}
		case d.line == 0 || line-d.line > maxGrantGap:
			*d = delegation{}
		case d.to == migration && userStep.MatchString(part):
			continue
		case d.to == fleet && agentBypass.MatchString(part), (d.to == requester || d.to == migration) && userBypass.MatchString(part):
			return true
		default:
			*d = delegation{}
		}
	}
	return false
}
