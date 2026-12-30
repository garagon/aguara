package skillchain

import (
	"strings"

	"github.com/garagon/aguara/internal/engine/nlp"
)

// InvocationText is only for in-memory equality checks. Like the source,
// it may contain sensitive values and must never enter a report.
type InvocationText struct {
	text, next string
}

// RevisionInstruction rechecks the reported link in the original document.
// The detector can stop after one finding, even when multiple steps refer
// to the same helper. A line number alone cannot establish continuity.
func RevisionInstruction(doc, helper string, line int) (InvocationText, string) {
	if len(doc) > MaxActionDocumentBytes {
		return InvocationText{}, "unbound_evidence"
	}
	calls := parseInvocations(doc, strings.Split(doc, "\n"), true)
	var result InvocationText
	hits := 0
	record := func(step nlp.SkillStep, ref string, complete bool) {
		if ref != helper {
			return
		}
		hits++
		if complete && step.Line == line {
			result = InvocationText{step.Text, step.Next}
		}
	}
	for _, step := range calls.steps {
		ref, _, needsReport := reportInvocation(step.Text)
		if ref == "" {
			continue
		}
		// A second invocation can make the link ambiguous even when
		// it would not qualify as a reporting step on its own.
		if !needsReport {
			step.Next = ""
		}
		record(step, ref, !needsReport || reporting(step.Next))
	}
	for _, step := range calls.usage {
		ref, _ := usageReference(step)
		record(step, ref, true)
	}
	if hits > 1 {
		return InvocationText{}, "ambiguous_instruction"
	}
	if result.text == "" {
		return InvocationText{}, "unbound_evidence"
	}
	return result, ""
}
