package discover

import (
	"context"
	"errors"
)

const (
	maxSkillScanBytes   = 64 << 10
	maxCaptureScanBytes = 256 << 10
	maxCaptureScans     = 16
	maxSkillFindings    = 128
)

// SkillFinding identifies a rule on the captured SKILL.md. No source text,
// surrounding context, paths or server-provided descriptions are exported.
type SkillFinding struct {
	RuleID   string `json:"rule_id"`
	Severity int    `json:"severity"`
	Line     int    `json:"line"`
}

// SkillScan describes coverage of the entry document, not its integrity.
// Only "scanned" with no findings means a complete scan found nothing.
type SkillScan struct {
	Status   string         `json:"status"`
	Findings []SkillFinding `json:"findings,omitempty"`
}

// InventorySkillCapture passes each distinct, bound SKILL.md to scan once,
// after the entire capture has been checked. The callback receives untrusted
// content and must analyze it locally without executing it. Return rule IDs
// from a trusted catalog, numeric severities (0-4) and one-based lines.
// Findings returned with an error survive in a partial report.
func InventorySkillCapture(ctx context.Context, path string, scan func(context.Context, string) ([]SkillFinding, error)) (*InventoryReport, error) {
	if scan == nil {
		return nil, errors.New("a skill scanner is required")
	}
	roots := make(map[string][]byte)
	c, err := readCapture(ctx, path, captureReadOptions{roots: roots})
	if err != nil {
		return nil, err
	}
	if c.kind() != "skills" {
		return nil, errors.New("expected an MCP skill capture")
	}

	// Reject ambiguous bindings before handing any data to the scanner.
	// A later budget or scanner failure affects only the entry in question.
	complete := len(c.Issues) == 0
	remaining, count := maxCaptureScanBytes, maxCaptureScans
	for _, uri := range sortedKeys(c.instructions.skills) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := c.instructions.skills[uri]
		body, read := roots[uri]
		switch {
		case !complete:
			s.Scan = &SkillScan{Status: "incomplete_capture"}
		case !read:
			s.Scan = &SkillScan{Status: "not_read"}
		case count == 0 || len(body) > maxSkillScanBytes || len(body) > remaining:
			c.issue("skill_scan_limit")
			s.Scan = &SkillScan{Status: "limit"}
		default:
			count--
			remaining -= len(body)
			findings, err := scan(ctx, string(body))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			s.Scan = c.skillScanResult(findings, err)
		}
	}
	return c.report(), nil
}

func (c *capture) skillScanResult(findings []SkillFinding, err error) *SkillScan {
	out := &SkillScan{Status: "scanned"}
	if err != nil {
		c.issue("skill_scan_incomplete")
		out.Status = "incomplete"
	}
	for _, f := range findings {
		if len(out.Findings) == maxSkillFindings {
			c.issue("skill_findings_limit")
			out.Status = "incomplete"
			break
		}
		if !safeLabel(f.RuleID) || f.Line < 1 || f.Severity < 0 || f.Severity > 4 {
			c.issue("skill_scan_incomplete")
			out.Status = "incomplete"
			continue
		}
		out.Findings = append(out.Findings, f)
	}
	return out
}
