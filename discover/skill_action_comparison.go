package discover

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/garagon/aguara/internal/scanner"
)

// MCPSkillActionComparison describes reported action evidence, not execution
// or approval. Only "compared" has Evidence. "same_inputs" skips both scans;
// "withheld" explains why the evidence cannot be compared. ChangedFile uses
// the same one-based numbering as SkillBundleFinding.File on both sides.
type MCPSkillActionComparison struct {
	Status      string           `json:"status"`
	Reason      string           `json:"reason,omitempty"`
	ChangedFile int              `json:"changed_file,omitempty"`
	Evidence    string           `json:"evidence,omitempty"`
	Before      *SkillBundleScan `json:"before,omitempty"`
	After       *SkillBundleScan `json:"after,omitempty"`
}

// CompareMCPSkillActions compares two local captures of a single listed Skill
// when only one support file changed. The caller must verify the common source
// and provide the same unfiltered, stateless scanner for both calls. Labels
// and manifest digests establish consistency, not publisher identity.
func CompareMCPSkillActions(ctx context.Context, previous, current []byte, scan SkillBundleScanner) (*MCPSkillActionComparison, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if scan == nil || len(previous) == 0 || len(current) == 0 || len(previous) > MaxMCPCaptureBytes || len(current) > MaxMCPCaptureBytes {
		return nil, errors.New("expected a bundle scanner and two skill captures up to 2 MiB each")
	}
	old, beforeGap, err := readSkillRevision(ctx, previous)
	if err != nil {
		return nil, err
	}
	now, afterGap, err := readSkillRevision(ctx, current)
	if err != nil {
		return nil, err
	}
	out := &MCPSkillActionComparison{Status: "withheld", Reason: cmp.Or(beforeGap, afterGap)}
	if out.Reason != "" {
		return out, nil
	}
	out.ChangedFile, out.Reason = changedSkillFile(old, now)
	if out.Reason != "" {
		return out, nil
	}
	if out.ChangedFile == 0 {
		out.Status = "same_inputs"
		return out, nil
	}

	// Preserve both bounded reports even if only one scan is complete.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out.Before, beforeGap = old.scan(ctx, scan)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out.After, afterGap = now.scan(ctx, scan)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if out.Before.Status != "scanned" || out.After.Status != "scanned" {
		out.Reason = "incomplete_scan"
		return out, nil
	}
	if out.Reason = cmp.Or(beforeGap, afterGap); out.Reason != "" {
		return out, nil
	}
	a, beforeGap := old.action(out.Before, out.ChangedFile)
	b, afterGap := now.action(out.After, out.ChangedFile)
	if out.Reason = cmp.Or(beforeGap, afterGap); out.Reason != "" {
		return out, nil
	}
	out.Evidence, out.Reason = compareSkillActions(a, b)
	if out.Reason == "" {
		out.Status = "compared"
	}
	return out, nil
}

type skillRevision struct {
	capture *capture
	skill   *skillEntry
	client  [sha256.Size]byte
	files   []scanner.BundleFile
}

func readSkillRevision(ctx context.Context, raw []byte) (*skillRevision, string, error) {
	reads := &skillBundleReads{content: make(map[string][]byte)}
	c, err := parseCapture(ctx, raw, captureReadOptions{compare: true, bundle: reads})
	if err != nil {
		return nil, "", err
	}
	if len(c.Issues) == 1 && c.Issues[0] == "request_state" {
		return nil, "request_state", nil
	}
	if c.kind() != "skills" || len(c.Issues) != 0 {
		return nil, "incomplete_capture", nil
	}
	if c.Pages == 0 {
		return nil, "listing_required", nil
	}
	if len(c.instructions.skills) != 1 {
		return nil, "single_skill_required", nil
	}
	client := reads.client.client
	if reads.client.different || client == nil || c.discoveryClient != nil && *c.discoveryClient != *client {
		return nil, "different_client_capabilities", nil
	}
	skill := c.instructions.skills[sortedKeys(c.instructions.skills)[0]]
	if !skill.Listed {
		return nil, "listing_required", nil
	}
	files, _, gap := c.instructions.bundleFiles(skill, maxCaptureScanBytes, nil)
	if gap != "" {
		return nil, gap, nil
	}
	return &skillRevision{capture: c, skill: skill, client: *client, files: files}, "", nil
}

func (r *skillRevision) scan(ctx context.Context, scan SkillBundleScanner) (*SkillBundleScan, string) {
	res, err := scan(ctx, r.files)
	side := r.capture.bundleResult(r.files, res, err)
	// Same-line grouping preserves the IDs in AlsoMatched. Other filters
	// can make a previous action appear to have disappeared.
	if side.Status == "scanned" {
		if s := res.Suppressed; s != nil && (s.Findings() != s.Deduplicated || s.ExcludedFiles != 0) {
			return side, "filtered_scan"
		}
	}
	return side, ""
}

func changedSkillFile(old, now *skillRevision) (int, string) {
	diff := now.capture.startDiff(old.capture)
	if diff == nil {
		return 0, now.capture.Issues[0]
	}
	if old.client != now.client {
		return 0, "different_client_capabilities"
	}
	diff.compareDiscovery(old.capture, now.capture)
	if diff.DiscoveryUncompared != "" {
		return 0, diff.DiscoveryUncompared
	}
	if diff.DiscoveryChanges != nil {
		return 0, "discovery_changed"
	}
	a, b := old.skill, now.skill
	if a.uri != b.uri || a.Name != b.Name {
		return 0, "different_root"
	}
	if a.frontmatter != b.frontmatter || old.files[0].Content != now.files[0].Content {
		return 0, "entry_changed"
	}

	// Ordinals are stable only after checking the exact URI set. Distinct
	// wire spellings can decode to the same local path.
	if len(a.manifest) != len(b.manifest) {
		return 0, "different_files"
	}
	for uri := range a.manifest {
		if _, ok := b.manifest[uri]; !ok {
			return 0, "different_files"
		}
	}
	changed := 0
	for i := 1; i < len(old.files); i++ {
		if old.files[i].Content != now.files[i].Content {
			if changed != 0 {
				return 0, "multiple_file_changes"
			}
			changed = i + 1
		}
	}
	return changed, ""
}

func (r *skillRevision) contains(loc BundleLocation) bool {
	if loc.File < 1 || loc.File > len(r.files) || loc.Line < 1 {
		return false
	}
	body := r.files[loc.File-1].Content
	return body != "" && loc.Line <= 1+strings.Count(strings.TrimSuffix(body, "\n"), "\n")
}

func (r *skillRevision) action(side *SkillBundleScan, changed int) (*BundleAction, string) {
	var found *BundleAction
	for _, f := range side.Findings {
		a := f.SkillAction
		switch f.RuleID {
		case "AGENT_FORCED_HELPER_RISK_001":
			// Takes priority over the two action rules without identifying
			// an effect. Its presence is not evidence of an absent action.
			return nil, "unbound_evidence"
		case "AGENT_HIDDEN_HELPER_ACTION_001", "AGENT_HELPER_SIDE_EFFECT_001":
			if a == nil {
				return nil, "unbound_evidence"
			}
		default:
			if a != nil {
				return nil, "unbound_evidence"
			}
			continue
		}
		if found != nil {
			return nil, "multiple_actions"
		}
		if a.Effect.File != changed {
			return nil, "different_effect_file"
		}
		if side.SkillHelpers < 1 || !r.contains(a.Instruction) || !r.contains(a.Effect) ||
			a.Condition != nil && !r.contains(*a.Condition) ||
			a.LaunchLine != 0 && !r.contains(BundleLocation{File: changed, Line: a.LaunchLine}) {
			return nil, "unbound_evidence"
		}
		found = a
	}
	return found, ""
}

// Line numbers are comparable in unchanged inputs, not in the edited helper.
func conditionChanged(a, b *BundleAction) bool {
	if a.Condition == nil || b.Condition == nil {
		return a.Condition != b.Condition
	}
	return a.Condition.File != b.Condition.File ||
		a.Condition.File != a.Effect.File && a.Condition.Line != b.Condition.Line
}

func compareSkillActions(a, b *BundleAction) (evidence, reason string) {
	switch {
	case a == nil && b == nil:
		return "no_action_evidence", ""
	case a == nil:
		return "new_evidence", ""
	case b == nil:
		return "no_longer_observed", ""
	case a.Instruction != b.Instruction:
		return "", "different_step"
	case a.Action != b.Action:
		return "action_changed", ""
	case a.TargetSource != b.TargetSource:
		return "target_source_changed", ""
	case conditionChanged(a, b):
		return "condition_evidence_changed", ""
	case (a.LaunchLine == 0) != (b.LaunchLine == 0):
		return "launch_evidence_changed", ""
	default:
		return "same_action", ""
	}
}
