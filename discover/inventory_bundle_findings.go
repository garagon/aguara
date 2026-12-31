package discover

import (
	"cmp"
	"errors"
	"path/filepath"
	"slices"

	"github.com/garagon/aguara/internal/rulemeta"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

// SkillBundleFinding numbers SKILL.md first, then the remaining files in
// byte order of the exact MCP URI or, for local selections, relative path.
type SkillBundleFinding struct {
	SkillFinding
	File           int           `json:"file"`
	DecisionImpact string        `json:"decision_impact"`
	SkillAction    *BundleAction `json:"skill_action,omitempty"`
}

// BundleLocation is a one-based location, not a redaction range.
type BundleLocation struct {
	File int `json:"file"`
	Line int `json:"line"`
}

// BundleAction relates an instruction to a helper without publishing
// paths, hashes, arguments, content or derived prose.
type BundleAction struct {
	ReasonCode   string          `json:"reason_code"`
	Action       string          `json:"action"`
	TargetSource string          `json:"target_source"`
	Instruction  BundleLocation  `json:"instruction"`
	Effect       BundleLocation  `json:"effect"`
	Condition    *BundleLocation `json:"condition,omitempty"`
	LaunchLine   int             `json:"launch_line,omitempty"`
}

func localAction(a *types.SkillActionEvidence, refs map[string]int) *BundleAction {
	local := func(loc types.EvidenceLocation) BundleLocation {
		return BundleLocation{File: refs[loc.FileRef], Line: loc.Line}
	}
	instruction, effect := local(a.Instruction), local(a.Effect)
	if instruction.File != 1 || effect.File < 2 || instruction.Line < 1 || effect.Line < 1 || a.LaunchLine < 0 ||
		!safeLabel(a.ReasonCode) || !safeLabel(a.Action) || !safeLabel(a.TargetSource) {
		return nil
	}
	out := &BundleAction{ReasonCode: a.ReasonCode, Action: a.Action, TargetSource: a.TargetSource,
		Instruction: instruction, Effect: effect, LaunchLine: a.LaunchLine}
	if a.Condition != nil {
		loc := local(*a.Condition)
		if loc.File == 0 || loc.Line < 1 {
			return nil
		}
		out.Condition = &loc
	}
	return out
}

// Same-line grouping can put a low-severity match next to a critical one.
// Retain the highest priorities across the bundle, independent of grouping.
func (out *SkillBundleScan) retainFinding(f SkillBundleFinding) (truncated bool) {
	i, _ := slices.BinarySearchFunc(out.Findings, f, func(a, b SkillBundleFinding) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line), cmp.Compare(a.RuleID, b.RuleID))
	})
	full := len(out.Findings) == maxSkillFindings
	if !full {
		out.Findings = append(out.Findings, SkillBundleFinding{})
	}
	if i < len(out.Findings) {
		copy(out.Findings[i+1:], out.Findings[i:])
		out.Findings[i] = f
	}
	return full
}

func projectSkillBundle(files []scanner.BundleFile, expected int, res *types.ScanResult, err error, issue func(string)) *SkillBundleScan {
	out := &SkillBundleScan{Status: "scanned"}
	incomplete := func() {
		out.Status = "incomplete"
		if issue != nil {
			issue("skill_bundle_incomplete")
		}
	}
	var partial *scanner.IncompleteError
	if errors.As(err, &partial) {
		res = partial.Result
	}
	if err != nil || res == nil || res.Incomplete || res.FilesScanned != expected || res.Evaluation == nil {
		incomplete()
	}
	if res == nil {
		return out
	}
	out.FilesScanned = res.FilesScanned
	if res.Evaluation != nil {
		cross := res.Evaluation.CrossFile
		out.SkillHelpers = cross.SkillHelpers
		out.UnresolvedSkillHelpers = cross.UnresolvedSkillHelpers
		if cross.UnresolvedSkillHelpers > 0 || cross.SkippedFlowDirectories > 0 || (cross.Status != "evaluated" && cross.Status != "no_scope") {
			incomplete()
		}
	}
	if len(res.Findings) == 0 {
		return out
	}
	byPath, refs := make(map[string]int, len(files)), make(map[string]int, len(files))
	for i, f := range files {
		byPath[f.Path] = i + 1
		refs[types.EvidenceFileRef(f.Path)] = i + 1
	}
	truncated := false
	for i := range res.Findings {
		f := &res.Findings[i]
		file := byPath[filepath.ToSlash(f.FilePath)]
		if file == 0 || f.Line < 1 {
			incomplete()
			continue
		}
		// Same-line deduplication can move evidence onto another rule.
		// Preserve every ID and attach the evidence only to its origin.
		action := f.SkillAction
		for j := -1; j < len(f.AlsoMatched); j++ {
			id, severity := f.RuleID, f.Severity
			if j >= 0 {
				id, severity = f.AlsoMatched[j].RuleID, f.AlsoMatched[j].Severity
			}
			if !safeLabel(id) || severity < 0 || severity > 4 {
				incomplete()
				continue
			}
			finding := SkillBundleFinding{SkillFinding: SkillFinding{RuleID: id, Severity: int(severity), Line: f.Line},
				File: file, DecisionImpact: rulemeta.DecisionImpactFor(id)}
			if action != nil && action.RuleID == id && file == 1 && action.Instruction.Line == f.Line {
				finding.SkillAction = localAction(action, refs)
				action = nil
				if finding.SkillAction == nil {
					incomplete()
				}
			}
			if out.retainFinding(finding) {
				truncated = true
			}
		}
		if action != nil {
			incomplete()
		}
	}
	if truncated {
		if issue != nil {
			issue("skill_findings_limit")
		}
		out.Status = "incomplete"
	}
	return out
}
