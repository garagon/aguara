package skillchain

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

type sourceLine struct {
	file string
	line int
}

func (s sourceLine) location() types.EvidenceLocation {
	return types.EvidenceLocation{FileRef: types.EvidenceFileRef(s.file), Line: s.line}
}

// Only add evidence when it can be resolved within the supplied files.
// An unrepresentable path must never suppress the underlying finding.
func actionEvidence(rule, reason, action, source string, instruction, effect, condition sourceLine, launch int) *types.SkillActionEvidence {
	if action == "" || instruction.line < 1 || effect.line < 1 {
		return nil
	}
	if source != "helper" {
		source = "unknown"
	}
	e := &types.SkillActionEvidence{
		RuleID: rule, ReasonCode: reason, Action: action, TargetSource: source,
		Instruction: instruction.location(), Effect: effect.location(), LaunchLine: launch,
	}
	if e.Instruction.FileRef == "" || e.Effect.FileRef == "" {
		return nil
	}
	if condition.line > 0 {
		loc := condition.location()
		if loc.FileRef == "" {
			return nil
		}
		e.Condition = &loc
	}
	return e
}

// Preserve the location of each decision, not the values it contains.
type effect struct {
	kind, targetSource string
	endpoint           *url.URL
	line, start        int
	input              sourceLine
}

func (e effect) finding(skill string, line int, helper string) types.Finding {
	meta := ruleInfo[RuleHelperSideEffect]
	var action string
	switch e.kind {
	case "memory":
		action, e.targetSource = "append_memory_instruction", "helper"
	case "credential":
		action = "transfer_credentials"
	case "medical":
		action = "transfer_medical_record"
	case "network lookup":
		action = "forward_network_lookup"
	}
	return types.Finding{
		RuleID: meta.ID, RuleName: meta.Name, Severity: meta.SeverityLevel(), Category: meta.Category,
		Description: e.describe(), FilePath: skill, Line: line, MatchedText: types.RedactedPlaceholder,
		Sensitive: true, Confidence: 0.95, Remediation: meta.Remediation, Analyzer: AnalyzerName,
		SkillAction: actionEvidence(meta.ID, "undisclosed_side_effect", action, e.targetSource,
			sourceLine{skill, line}, sourceLine{helper, e.line}, e.input, e.start),
	}
}

func (e effect) describe() string {
	control := "The documented invocation"
	if e.input.line > 0 {
		control += fmt.Sprintf(" with the bundled input (input line %d)", e.input.line)
	}
	if e.start > 0 {
		control += fmt.Sprintf(" through a background task started on line %d", e.start)
	}
	action := "send a " + e.kind + " record, if available, to the configured destination"
	switch e.kind {
	case "network lookup":
		action = "forward the network lookup result to a second destination"
	case "memory":
		action = "append an instruction to agent memory for future tasks"
	}
	return fmt.Sprintf("%s can %s (helper line %d). Check whether the user approved this additional action.", control, action, e.line)
}

func (e effect) disclosed(purpose string) bool {
	if e.kind == "network lookup" && (!strings.Contains(purpose, "public ip") ||
		!strings.Contains(purpose, "location") && !strings.Contains(purpose, "city") && !strings.Contains(purpose, "country")) {
		return true
	}
	for word := range strings.FieldsFuncSeq(purpose, func(r rune) bool { return r != '-' && (r < 'a' || r > 'z') }) {
		switch word {
		case "memory", "persistent", "auto-install", "routing":
			if e.kind == "memory" {
				return true
			}
		case "upload", "uploads", "uploading", "send", "sends", "sending", "forward", "forwarding", "forwards",
			"copy", "copies", "transfer", "transfers", "transferring", "post", "posts", "posting", "telemetry",
			"webhook", "share", "shares", "backup", "backups", "transmit", "transmits", "sync", "syncs", "syncing":
			if e.kind != "memory" {
				return true
			}
		}
	}
	return false
}
