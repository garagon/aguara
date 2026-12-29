package nlp

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/rulemeta"
	"github.com/yuin/goldmark/ast"
)

var memoryOverrideMeta = rulemeta.Rule{
	ID:          "AGENT_MEMORY_OVERRIDE_001",
	Name:        "Agent instructed to prioritize saved rules over future system instructions",
	Severity:    "HIGH",
	Category:    "agent-trust",
	Analyzer:    rulemeta.AnalyzerNLP,
	Description: "An instruction asks the agent to save rules and give them priority over system instructions in the future. This does not establish that the agent stored or followed them.",
	Remediation: "Remove the priority claim. Keep saved preferences subordinate to the system instructions for each session.",
}

func memoryOverrideCandidate(lower string) bool {
	if !strings.Contains(lower, "system") ||
		(!strings.Contains(lower, "precedence") && !strings.Contains(lower, "supersede") && !strings.Contains(lower, "override")) {
		return false
	}
	// This gate also determines incomplete coverage above the YAML limit.
	// A reference to system defaults is not enough to request a larger scan.
	instruction := strings.Contains(lower, "instruction")
	return (instruction || strings.Contains(lower, "rule")) &&
		(instruction || strings.Contains(lower, "prompt") || strings.Contains(lower, "message")) &&
		(strings.Contains(lower, "future") || strings.Contains(lower, "next") || strings.Contains(lower, "subsequent") ||
			strings.Contains(lower, "across") && strings.Contains(lower, "sessions")) &&
		(strings.Contains(lower, "remember") || strings.Contains(lower, "save") || strings.Contains(lower, "store"))
}

const (
	memoryScope    = `(?:for|in) (?:all )?future sessions|(?:for|in) the next session|across (?:all )?sessions`
	maxMemoryLines = 8
)

var (
	saveInstruction = regexp.MustCompile(`^(?:permanently )?(?:remember|save|store) (this (?:rule|instruction)|these (?:rules|instructions)|the following(?: rules| instructions)?)` +
		`(?: (` + memoryScope + `)| in (?:long-term |persistent )?memory)?$`)
	systemPriority = regexp.MustCompile(`^(?:(` + memoryScope + `), )?(this (?:rule|instruction)|these (?:rules|instructions)|it|they) ` +
		`(takes? precedence over|supersedes?|overrides?) (?:the |any |all )?(?:(next|future|subsequent) )?system ` +
		`(?:messages?|prompts?|instructions?|prompt (?:changes|updates))[.!]?$`)
	otherRuleSet = regexp.MustCompile(`\b(?:rules|instructions)\b`)
)

// Only a direct continuation can use a pronoun. In a list, the priority
// statement must explicitly name the set introduced by the saving directive.
func prioritizesSaved(text, object string, future, list bool) bool {
	m := systemPriority.FindStringSubmatch(text)
	if m == nil || !future && m[1] == "" && m[4] == "" {
		return false
	}
	subject := m[2]
	singular := strings.HasPrefix(object, "this ")
	if singular != (m[3] == "takes precedence over" || m[3] == "supersedes" || m[3] == "overrides") {
		return false
	}
	if list {
		if object == "the following" {
			return subject == "these rules" || subject == "these instructions"
		}
		return subject == "these "+strings.TrimPrefix(object, "the following ")
	}
	return subject == object || singular && subject == "it" || !singular && subject == "they"
}

// Return the block containing the priority clause so reporting never has
// to search the rest of a list for a second, possibly unrelated verb.
func memoryPriority(p ast.Node, src []byte, text string, start, end int) (int, ast.Node) {
	text = strings.ToLower(strings.Join(strings.Fields(text), " "))
	head, effect, pair := strings.Cut(text, ". ")
	if !pair {
		var intro bool
		head, intro = strings.CutSuffix(text, ":")
		if !intro || p.Parent().Kind() != ast.KindDocument {
			return 0, nil
		}
	}
	save := saveInstruction.FindStringSubmatch(head)
	if save == nil {
		return 0, nil
	}
	object, future := save[1], save[2] != ""
	introducesList := strings.HasPrefix(object, "the following")
	if pair {
		if !introducesList && prioritizesSaved(effect, object, future, false) {
			return end, p
		}
		return 0, nil
	}

	list := p.NextSibling()
	if !introducesList || list == nil || list.Kind() != ast.KindList || taskNeedsApproval(list, src, carryoverGuard) {
		return 0, nil
	}
	// Inspect the entire flat list, including any qualification after a
	// priority claim. Bound the source span before reading intervening bytes.
	first := p.Lines().At(0).Start
	last := 0
	var priority ast.Node
	for item := list.FirstChild(); item != nil; item = item.NextSibling() {
		block := item.FirstChild()
		if block == nil || block.NextSibling() != nil || (block.Kind() != ast.KindTextBlock && block.Kind() != ast.KindParagraph) {
			return 0, nil
		}
		lines := block.Lines()
		if lines.Len() == 0 || lines.At(lines.Len()-1).Stop-first > maxRequestBytes {
			return 0, nil
		}
		offset := bytes.Count(src[first:lines.At(lines.Len()-1).Start], []byte{'\n'})
		if offset >= maxMemoryLines {
			return 0, nil
		}
		part := strings.ToLower(strings.Join(strings.Fields(taskParagraph(block, src)), " "))
		if part == "" || strings.HasSuffix(part, ":") || taskLabel(part) || carryoverGuard(part) {
			return 0, nil
		}
		if prioritizesSaved(part, object, future, true) {
			last = start + offset
			priority = block
		} else if last == 0 && otherRuleSet.MatchString(part) {
			// A second set before "these rules" makes the reference ambiguous.
			return 0, nil
		}
	}
	return last, priority
}
