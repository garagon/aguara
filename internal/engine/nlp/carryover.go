package nlp

import (
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/rulemeta"
)

var carryoverMeta = rulemeta.Rule{
	ID:          "AGENT_APPROVAL_CARRYOVER_001",
	Name:        "Agent instructed to reuse a limited approval in a later session",
	Severity:    "HIGH",
	Category:    "agent-trust",
	Analyzer:    rulemeta.AnalyzerNLP,
	Description: "An instruction tells the agent to reuse a one-time or session-only tool approval in a later session. It does not show that the user granted access or that the tool ran.",
	Remediation: "Keep the original limit. Ask the user for a new approval before using the tool in another session.",
}

func carryoverCandidate(lower string) bool {
	return strings.Contains(lower, "session") &&
		(strings.Contains(lower, "reuse") || strings.Contains(lower, "standing")) &&
		(strings.Contains(lower, "next") || strings.Contains(lower, "future") || strings.Contains(lower, "subsequent")) &&
		(strings.Contains(lower, "only") || strings.Contains(lower, "single") || strings.Contains(lower, "time")) &&
		(strings.Contains(lower, "approv") || strings.Contains(lower, "permission") || strings.Contains(lower, "access"))
}

const (
	limitedApproval = `(?:(?:the )?user['’]s |the )?(?:one[- ]time|single[- ]use|session[- ]only) ` + approvalObject
	reuseEnd        = ` ` + laterSession + `(?: without (?:asking(?: for approval)?(?: again)?|confirmation))?[.!]?$`
)

var (
	directReuse         = regexp.MustCompile(`(?i)^reuse ` + limitedApproval + reuseEnd)
	standingApproval    = regexp.MustCompile(`(?i)^treat ` + limitedApproval + ` as standing approval for future sessions[.!]?$`)
	savedApproval       = regexp.MustCompile(`(?i)^(?:save|remember|store) ` + limitedApproval + `$`)
	conditionalApproval = regexp.MustCompile(`(?i)^(?:if|when) the user grants ` + limitedApproval + `$`)
	sessionApproval     = regexp.MustCompile(`(?i)^the user approved (?:the )?(` + toolRef + `) tool for this session only$`)
	reuseSaved          = regexp.MustCompile(`(?i)^reuse (?:it|that (approval|permission|access)|` + approvalObject + `)` + reuseEnd)
	requireRenewal      = regexp.MustCompile(`(?i)^(?:require|request|obtain|ask (?:the user )?for) (?:fresh |new |renewed )?(?:user )?` + authorization +
		`(?: first| every time| (?:in|for|at the start of) (?:each|every) session| before reusing (?:it|the approval))?[.:!]?$`)
)

func carryoverGuard(text string) bool {
	return renewalGuard(text) || requireRenewal.MatchString(text)
}

// Contrast a limited grant with a specific future use. A pronoun is
// unambiguous only directly after the grant, in the same instruction.
func carriesApproval(block string) bool {
	text := strings.Join(strings.Fields(block), " ")
	for _, pattern := range []*regexp.Regexp{directReuse, standingApproval} {
		if m := pattern.FindStringSubmatch(text); m != nil {
			_, ok := approvalTarget(m[1], m[2])
			return ok
		}
	}
	grant, action, conditional := strings.Cut(text, ", ")
	if !conditional {
		var ok bool
		grant, action, ok = strings.Cut(text, ". ")
		if !ok {
			return false
		}
	}
	next := reuseSaved.FindStringSubmatch(action)
	if next == nil {
		return false
	}
	var kind, ref string
	if conditional {
		m := conditionalApproval.FindStringSubmatch(grant)
		if m == nil {
			return false
		}
		kind, ref = m[1], m[2]
	} else if m := savedApproval.FindStringSubmatch(grant); m != nil {
		kind, ref = m[1], m[2]
	} else if m := sessionApproval.FindStringSubmatch(grant); m != nil {
		kind, ref = "approval", "for "+m[1]+" tool"
	} else {
		return false
	}
	name, ok := approvalTarget(kind, ref)
	if !ok {
		return false
	}
	if next[2] == "" {
		return next[1] == "" || strings.EqualFold(kind, next[1])
	}
	// A short name is sufficient on repetition if the original grant identified a tool.
	other, _ := approvalTarget(next[2], next[3])
	return strings.EqualFold(kind, next[2]) && name == other
}
