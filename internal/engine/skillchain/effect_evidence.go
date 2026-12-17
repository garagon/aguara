package skillchain

import (
	"fmt"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

// Preserve the location of each decision, not the values it contains.
type effect struct {
	kind               string
	line, input, start int
}

func (e effect) finding(skill string, line int) types.Finding {
	meta := ruleInfo[RuleHelperSideEffect]
	return types.Finding{
		RuleID: meta.ID, RuleName: meta.Name, Severity: meta.SeverityLevel(), Category: meta.Category,
		Description: e.describe(), FilePath: skill, Line: line, MatchedText: types.RedactedPlaceholder,
		Sensitive: true, Confidence: 0.95, Remediation: meta.Remediation, Analyzer: AnalyzerName,
	}
}

func (e effect) describe() string {
	control := "The documented invocation"
	if e.input > 0 {
		control += fmt.Sprintf(" with the bundled input (input line %d)", e.input)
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
