package types

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/url"
	"strings"
	"unicode"
)

// ValidEvidencePath checks the original name before normalization.
func ValidEvidencePath(name string) bool {
	return fs.ValidPath(name) && name != "." && !strings.ContainsAny(name, ":\\") && strings.IndexFunc(name, unicode.IsControl) < 0
}

// EvidenceFileRef identifies a logical file, not its contents. A caller can
// resolve it against its own input list without disclosing another path.
func EvidenceFileRef(name string) string {
	if !ValidEvidencePath(name) {
		return ""
	}
	sum := sha256.Sum256([]byte(name))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// EvidenceLocation is a one-based display location, never a redaction range.
type EvidenceLocation struct {
	FileRef string `json:"file_ref"`
	Line    int    `json:"line"`
}

// SkillActionEvidence relates a Skill's instruction to the action in its
// helper. RuleID is the originating rule, even if a different rule won
// same-line deduplication. It does not assert execution or authorization.
type SkillActionEvidence struct {
	RuleID       string            `json:"rule_id"`
	ReasonCode   string            `json:"reason_code"`
	Action       string            `json:"action"`
	TargetSource string            `json:"target_source"`
	Instruction  EvidenceLocation  `json:"instruction"`
	Effect       EvidenceLocation  `json:"effect"`
	Condition    *EvidenceLocation `json:"condition,omitempty"`
	LaunchLine   int               `json:"launch_line,omitempty"`
}

// SkillTargetObserver receives one fixed recipient or endpoint bound to the
// reported action. Neither the destination nor a reusable identifier for it
// belongs in a finding. Only revision comparisons install this observer.
type SkillTargetObserver func(action *SkillActionEvidence, recipient string, endpoint *url.URL)
