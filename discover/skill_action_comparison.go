package discover

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"net/url"
	"strings"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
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
	old, now, gap, err := capturedSkillPair(ctx, previous, current, scan)
	if err != nil {
		return nil, err
	}
	if gap == "" {
		switch {
		case old.skill.frontmatter != now.skill.frontmatter || old.files[0].Content != now.files[0].Content:
			gap = "entry_changed"
		case !sameSkillURIs(old.skill, now.skill):
			gap = "different_files"
		}
	}
	if gap != "" {
		return &MCPSkillActionComparison{Status: "withheld", Reason: gap}, nil
	}
	return compareSingleSkillEdit(ctx, old.files, now.files, scan)
}

func capturedSkillPair(ctx context.Context, previous, current []byte, scan SkillBundleScanner) (*capturedSkillRevision, *capturedSkillRevision, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, "", err
	}
	if scan == nil || len(previous) == 0 || len(current) == 0 || len(previous) > MaxMCPCaptureBytes || len(current) > MaxMCPCaptureBytes {
		return nil, nil, "", errors.New("expected a bundle scanner and two skill captures up to 2 MiB each")
	}
	old, beforeGap, err := readSkillRevision(ctx, previous)
	if err != nil {
		return nil, nil, "", err
	}
	now, afterGap, err := readSkillRevision(ctx, current)
	if err != nil {
		return nil, nil, "", err
	}
	if gap := cmp.Or(beforeGap, afterGap); gap != "" {
		return nil, nil, gap, nil
	}
	return old, now, skillCaptureGap(old, now), nil
}

// Both sources establish a single root first. File numbers are meaningful
// only within this pair and only after matching the exact file set.
func compareSingleSkillEdit(ctx context.Context, previous, current []scanner.BundleFile, scan SkillBundleScanner) (*SkillActionComparison, error) {
	out := &SkillActionComparison{Status: "withheld"}
	out.ChangedFile, out.Reason = changedSkillFile(previous, current)
	if out.Reason != "" {
		return out, nil
	}
	if out.ChangedFile == 0 {
		out.Status = "same_inputs"
		return out, nil
	}

	old, now, gap, err := scanSkillPair(ctx, previous, current, scan, out.ChangedFile)
	if err != nil {
		return nil, err
	}
	out.Before, out.After, out.Reason = old.report, now.report, gap
	if out.Reason != "" {
		return out, nil
	}
	a, b := old.link, now.link
	if a != nil && b != nil && a.Instruction != b.Instruction {
		out.Reason = "different_step"
		return out, nil
	}
	out.Evidence, _ = compareSkillActions(old, now, a != nil && b != nil && conditionChanged(a, b))
	out.Status = "compared"
	return out, nil
}

type skillRevision struct {
	target   [sha256.Size]byte
	files    []scanner.BundleFile
	excluded []int
	report   *SkillBundleScan
	link     *BundleAction
}

// Run the two original bundles independently, even when the first scan
// is partial. A nonzero changed file restricts the single-edit API only.
func scanSkillPair(ctx context.Context, previous, current []scanner.BundleFile, scan SkillBundleScanner, changed int) (old, now skillRevision, gap string, err error) {
	old.files, now.files = previous, current
	for _, side := range []*skillRevision{&old, &now} {
		if err := ctx.Err(); err != nil {
			return old, now, "", err
		}
		var reason string
		side.report, reason = side.scan(ctx, scan, changed == 0)
		if gap == "" || reason == "incomplete_scan" {
			gap = reason
		}
	}
	if err := ctx.Err(); err != nil {
		return old, now, "", err
	}
	if gap == "" {
		old.link, gap = old.action(old.report, changed)
		if gap == "" {
			now.link, gap = now.action(now.report, changed)
		}
	}
	return old, now, gap, nil
}

type capturedSkillRevision struct {
	capture *capture
	skill   *skillEntry
	client  [sha256.Size]byte
	files   []scanner.BundleFile
}

func readSkillRevision(ctx context.Context, raw []byte) (*capturedSkillRevision, string, error) {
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
	return &capturedSkillRevision{capture: c, skill: skill, client: *client, files: files}, "", nil
}

// Only a target from the exact action retained by this scan is comparable.
// A scanner that strips context or replaces the action loses this refinement,
// not the underlying action comparison. No address or key enters the report.
type skillTarget struct {
	action *types.SkillActionEvidence
	key    [sha256.Size]byte
}

func (t *skillTarget) observe(a *types.SkillActionEvidence, recipient string, endpoint *url.URL) {
	if t.action != nil {
		t.key = [sha256.Size]byte{}
		return
	}
	if a == nil || a.TargetSource != "helper" {
		return
	}
	t.action = a
	switch a.Action {
	case "send_email":
		if recipient != "" && endpoint == nil {
			t.key = sha256.Sum256([]byte(strings.ToLower(recipient)))
		}
	case "transfer_credentials", "transfer_medical_record", "forward_network_lookup":
		if endpoint == nil || endpoint.User != nil || recipient != "" ||
			(endpoint.Scheme != "https" && endpoint.Scheme != "http") {
			return
		}
		host, port := strings.TrimSuffix(endpoint.Hostname(), "."), endpoint.Port()
		if !fixedSkillHost(host) || port != "" && strings.Trim(port, "0") == "" {
			return
		}
		t.key = endpointOrigin(endpoint.Scheme, host, port)
	}
}

// Parsed URLs can still contain templates, wildcards or malformed DNS labels.
// Compare only ordinary ASCII names and unscoped IP literals, without DNS.
func fixedSkillHost(host string) bool {
	if strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Zone() == ""
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.Contains(label, "_") || !inventoryLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (r *skillRevision) scan(ctx context.Context, scan SkillBundleScanner, trackExclusions bool) (*SkillBundleScan, string) {
	var target skillTarget
	var exclusions func(*types.ScanResult) []int
	if trackExclusions {
		ctx, exclusions = scanner.TrackBundleExclusions(ctx, r.files)
	}
	res, err := scan(scanner.WithSkillTargetObserver(ctx, target.observe), r.files)
	if exclusions != nil {
		r.excluded = exclusions(res)
	}
	// Keep the original numbering, even for files that were not scanned.
	side := projectSkillBundle(r.files, len(r.files)-len(r.excluded), res, err, nil)
	if side.Status != "scanned" {
		return side, "incomplete_scan"
	}
	if len(r.excluded) != 0 {
		side.Status = "incomplete"
	}
	// Same-line grouping preserves the IDs in AlsoMatched. Other filters
	// can make a previous action appear to have disappeared.
	if s := res.Suppressed; s != nil && (s.Findings() != s.Deduplicated || s.ExcludedFiles != 0) {
		return side, "filtered_scan"
	}
	if target.action != nil {
		for i := range res.Findings {
			if res.Findings[i].SkillAction == target.action {
				r.target = target.key
				break
			}
		}
	}
	return side, ""
}

func skillCaptureGap(old, now *capturedSkillRevision) string {
	diff := now.capture.startDiff(old.capture)
	if diff == nil {
		return now.capture.Issues[0]
	}
	if old.client != now.client {
		return "different_client_capabilities"
	}
	diff.compareDiscovery(old.capture, now.capture)
	if diff.DiscoveryUncompared != "" {
		return diff.DiscoveryUncompared
	}
	if diff.DiscoveryChanges != nil {
		return "discovery_changed"
	}
	a, b := old.skill, now.skill
	if a.uri != b.uri || a.Name != b.Name {
		return "different_root"
	}
	return ""
}

func sameSkillURIs(a, b *skillEntry) bool {
	if len(a.manifest) != len(b.manifest) {
		return false
	}
	for uri := range a.manifest {
		if _, ok := b.manifest[uri]; !ok {
			return false
		}
	}
	return true
}

func changedSkillFile(old, now []scanner.BundleFile) (int, string) {
	if old[0].Content != now[0].Content {
		return 0, "entry_changed"
	}
	if len(old) != len(now) {
		return 0, "different_files"
	}
	for i := range old {
		if old[i].Path != now[i].Path {
			return 0, "different_files"
		}
	}
	changed := 0
	for i := 1; i < len(old); i++ {
		if old[i].Content != now[i].Content {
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
		if changed != 0 && a.Effect.File != changed {
			return nil, "different_effect_file"
		}
		if side.SkillHelpers < 1 || !r.contains(a.Instruction) || !r.contains(a.Effect) ||
			a.Condition != nil && !r.contains(*a.Condition) ||
			a.LaunchLine != 0 && !r.contains(BundleLocation{File: a.Effect.File, Line: a.LaunchLine}) {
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

// Keep the single-edit API's first difference. For complete revisions,
// preserve any other changes to the same operation in the same order.
func compareSkillActions(old, now skillRevision, differentCondition bool) (first string, more []string) {
	a, b := old.link, now.link
	switch {
	case a == nil && b == nil:
		return "no_action_evidence", nil
	case a == nil:
		return "new_evidence", nil
	case b == nil:
		return "no_longer_observed", nil
	case a.Action != b.Action:
		return "action_changed", nil
	}
	record := func(change string) {
		if first == "" {
			first = change
		} else {
			more = append(more, change)
		}
	}
	if a.TargetSource != b.TargetSource {
		record("target_source_changed")
	}
	if differentCondition {
		record("condition_evidence_changed")
	}
	if (a.LaunchLine == 0) != (b.LaunchLine == 0) {
		record("launch_evidence_changed")
	}
	if old.target != [sha256.Size]byte{} && now.target != [sha256.Size]byte{} && old.target != now.target {
		if a.Action == "send_email" {
			record("recipient_changed")
		} else {
			record("origin_changed")
		}
	}
	return cmp.Or(first, "same_action"), more
}
