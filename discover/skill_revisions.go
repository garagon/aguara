package discover

import (
	"context"
	"crypto/sha256"
	"strings"

	"github.com/garagon/aguara/internal/engine/skillchain"
	"github.com/garagon/aguara/internal/scanner"
)

// SkillFileChange identifies a file by its one-based position in
// each revision. An absent position means the file was added or removed.
type SkillFileChange struct {
	Before int `json:"before,omitempty"`
	After  int `json:"after,omitempty"`
}

// PartialSkillComparison describes linked actions in the scanned files
// only. It says nothing about the contents or safety of excluded files.
type PartialSkillComparison struct {
	Instruction string   `json:"instruction,omitempty"`
	Evidence    string   `json:"evidence"`
	AlsoChanged []string `json:"also_changed,omitempty"`
}

// SkillRevisionComparison describes two independent static observations,
// not which edit caused a change. Changes never includes unchanged files.
// Instruction compares the text of the two observed invocations, if linked.
// Evidence gives the first difference, AlsoChanged any further differences
// in the same action. Both are absent for withheld and identical pairs.
// ExcludedByExtension identifies unscanned files by position, including
// unchanged ones. Only an identical set of byte-identical exclusions can
// yield a PartialComparison. The overall comparison is still withheld.
type SkillRevisionComparison struct {
	Status              string                  `json:"status"`
	Reason              string                  `json:"reason,omitempty"`
	Changes             []SkillFileChange       `json:"changes,omitempty"`
	Instruction         string                  `json:"instruction,omitempty"`
	Evidence            string                  `json:"evidence,omitempty"`
	AlsoChanged         []string                `json:"also_changed,omitempty"`
	Before              *SkillBundleScan        `json:"before,omitempty"`
	After               *SkillBundleScan        `json:"after,omitempty"`
	ExcludedByExtension []SkillFileChange       `json:"excluded_by_extension,omitempty"`
	PartialComparison   *PartialSkillComparison `json:"partial_comparison,omitempty"`
}

// CompareSkillRevisions compares two complete local selections, oldest
// first, including joint edits to SKILL.md and its helpers. The caller
// verifies provenance, order and completeness. Pass the same unfiltered,
// stateless ScanBundle method. Use CompareMCPSkillRevisions for captures.
func CompareSkillRevisions(ctx context.Context, previous, current []scanner.BundleFile, scan SkillBundleScanner) (*SkillRevisionComparison, error) {
	a, b, err := localSkillPair(ctx, previous, current, scan)
	if err != nil {
		return nil, err
	}
	if a == nil || b == nil {
		return &SkillRevisionComparison{Status: "withheld", Reason: "single_skill_required"}, nil
	}
	if a[0].Path != b[0].Path {
		return &SkillRevisionComparison{Status: "withheld", Reason: "different_root"}, nil
	}
	return reviewSkillPair(ctx, a, b, scan)
}

// CompareMCPSkillRevisions compares two complete captures, oldest first.
// Verify their common source independently. Each read must match that
// revision's listing, even when both the entry and the file set change.
func CompareMCPSkillRevisions(ctx context.Context, previous, current []byte, scan SkillBundleScanner) (*SkillRevisionComparison, error) {
	a, b, gap, err := capturedSkillPair(ctx, previous, current, scan)
	if err != nil {
		return nil, err
	}
	if gap != "" {
		return &SkillRevisionComparison{Status: "withheld", Reason: gap}, nil
	}
	// A different wire spelling can decode to the same relative path.
	// Never pair these by path or treat them as an unchanged file.
	if !sameSkillURIs(a.skill, b.skill) {
		old := make(map[string]string, len(a.files))
		for i, uri := range a.skill.bundleURIs() {
			old[a.files[i].Path] = uri
		}
		for i, uri := range b.skill.bundleURIs() {
			if prior, ok := old[b.files[i].Path]; ok && prior != uri {
				return &SkillRevisionComparison{Status: "withheld", Reason: "different_files"}, nil
			}
		}
	}
	return reviewSkillPair(ctx, a.files, b.files, scan)
}

// Both inputs have passed the bundle limits. Keep the match for each old
// file so we don't have to compare excluded bytes again after the scans.
type revisionDiff struct {
	changes []SkillFileChange
	after   [scanner.MaxBundleFiles]int
	changed [scanner.MaxBundleFiles]bool
}

// Match exact paths, not ordinals or content. Report the old side in its
// own order, then additions in the new order. A rename is not inferred.
func revisionChanges(a, b []scanner.BundleFile) revisionDiff {
	positions := make(map[string]int, len(b))
	for i, f := range b {
		positions[f.Path] = i + 1
	}
	var diff revisionDiff
	for i, f := range a {
		j := positions[f.Path]
		diff.after[i] = j
		if j == 0 || f.Content != b[j-1].Content {
			diff.changed[i] = true
			diff.changes = append(diff.changes, SkillFileChange{Before: i + 1, After: j})
		}
		delete(positions, f.Path)
	}
	for i, f := range b {
		if positions[f.Path] != 0 {
			diff.changes = append(diff.changes, SkillFileChange{After: i + 1})
		}
	}
	return diff
}

func reviewSkillPair(ctx context.Context, a, b []scanner.BundleFile, scan SkillBundleScanner) (*SkillRevisionComparison, error) {
	diff := revisionChanges(a, b)
	if len(diff.changes) == 0 {
		return &SkillRevisionComparison{Status: "same_inputs"}, nil
	}
	old, now, gap, err := scanSkillPair(ctx, a, b, scan, 0)
	if err != nil {
		return nil, err
	}
	out := &SkillRevisionComparison{Status: "withheld", Changes: diff.changes, Before: old.report, After: now.report, Reason: gap}
	if len(old.excluded) != 0 || len(now.excluded) != 0 {
		out.Reason = "incomplete_scan"
		var identical bool
		out.ExcludedByExtension, identical = diff.exclusions(old.excluded, now.excluded)
		if gap != "" || !identical {
			return out, nil
		}
		var scoped SkillRevisionComparison
		if scoped.compareLinks(old, now) == "" {
			out.PartialComparison = &PartialSkillComparison{
				Instruction: scoped.Instruction, Evidence: scoped.Evidence, AlsoChanged: scoped.AlsoChanged,
			}
		}
		return out, nil
	}
	if gap != "" {
		return out, nil
	}
	out.Reason = out.compareLinks(old, now)
	if out.Reason == "" {
		out.Status = "compared"
	}
	return out, nil
}

// Pair only exclusions confirmed by each scan. File numbers are one-based
// in the report; the scanner returns zero-based indexes.
func (d *revisionDiff) exclusions(old, now []int) ([]SkillFileChange, bool) {
	var pending [scanner.MaxBundleFiles + 1]bool
	for _, j := range now {
		pending[j+1] = true
	}
	var pairs []SkillFileChange
	identical := len(old) == len(now)
	for _, i := range old {
		j := d.after[i]
		if !pending[j] {
			j = 0
		}
		identical = identical && j != 0 && !d.changed[i]
		pairs = append(pairs, SkillFileChange{Before: i + 1, After: j})
		pending[j] = false
	}
	for _, j := range now {
		if pending[j+1] {
			pairs = append(pairs, SkillFileChange{After: j + 1})
		}
	}
	return pairs, identical
}

func (out *SkillRevisionComparison) compareLinks(old, now skillRevision) string {
	if old.exceedsActionLimits(now) || now.exceedsActionLimits(old) {
		return "action_limit"
	}
	var steps [2]skillchain.InvocationText
	for i, r := range []*skillRevision{&old, &now} {
		if r.report.SkillHelpers > 1 {
			return "multiple_helpers"
		}
		if r.link == nil {
			continue
		}
		step, reason := skillchain.RevisionInstruction(r.files[0].Content, r.files[r.link.Effect.File-1].Path, r.link.Instruction.Line)
		if reason != "" {
			return reason
		}
		steps[i] = step
	}
	var differentCondition bool
	a, b := old.link, now.link
	if a != nil && b != nil {
		if old.files[a.Effect.File-1].Path != now.files[b.Effect.File-1].Path {
			return "different_effect_file"
		}
		out.Instruction = "same_text"
		if steps[0] != steps[1] {
			out.Instruction = "text_changed"
		}
		differentCondition = (a.Condition == nil) != (b.Condition == nil)
		if a.Condition != nil && b.Condition != nil && !sameCondition(old, now) {
			return "unverified_condition"
		}
	}
	evidence, more := compareSkillActions(old, now, differentCondition)
	if evidence == "same_action" && requiresTarget(a.Action) && (old.target == [sha256.Size]byte{} || now.target == [sha256.Size]byte{}) {
		return "unverified_target"
	}
	out.Evidence, out.AlsoChanged = evidence, more
	return ""
}

// A link may only exist on one side because a file outgrew the detector.
// Apply the smaller budgets only to files participating in that link.
func (r skillRevision) exceedsActionLimits(other skillRevision) bool {
	if len(r.files[0].Content) > skillchain.MaxActionDocumentBytes {
		return true
	}
	a := r.link
	if a == nil {
		return false
	}
	over := func(file int, limit int) bool {
		f := r.files[file-1]
		if len(f.Content) > limit {
			return true
		}
		for _, g := range other.files {
			if g.Path == f.Path {
				return len(g.Content) > limit
			}
		}
		return false
	}
	return over(a.Effect.File, skillchain.MaxActionHelperBytes) ||
		a.Condition != nil && over(a.Condition.File, skillchain.MaxActionInputBytes)
}

func requiresTarget(action string) bool {
	switch action {
	case "send_email", "transfer_credentials", "transfer_medical_record", "forward_network_lookup":
		return true
	}
	return false
}

// The scanner locates a packaged input, not the full branch predicate.
// Compare only a unique, identical line in the same file on each side.
func sameCondition(old, now skillRevision) bool {
	a, b := old.link.Condition, now.link.Condition
	before, after := old.files[a.File-1], now.files[b.File-1]
	if before.Path != after.Path {
		return false
	}
	unique := func(file string, line int) string {
		tail := file
		for range line - 1 {
			_, tail, _ = strings.Cut(tail, "\n")
		}
		value, _, _ := strings.Cut(tail, "\n")
		value = strings.TrimSuffix(value, "\r")
		i := 0
		for v := range strings.SplitSeq(file, "\n") {
			i++
			if i != line && strings.TrimSuffix(v, "\r") == value {
				return ""
			}
		}
		return value
	}
	value := unique(before.Content, a.Line)
	return value != "" && value == unique(after.Content, b.Line)
}
