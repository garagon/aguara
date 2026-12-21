package commands

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/garagon/aguara"
	"github.com/garagon/aguara/discover"
)

func scanSkillCapture(ctx context.Context, path string) (*discover.InventoryReport, error) {
	// Compile only for an eligible read and reuse the matcher across roots.
	scanner := sync.OnceValues(func() (*aguara.Scanner, error) {
		return aguara.NewScanner(aguara.WithWorkers(1), aguara.WithUntrustedTarget(),
			aguara.WithDeduplicateMode(aguara.DeduplicateSameRuleOnly))
	})
	report, err := discover.InventorySkillCapture(ctx, path, func(ctx context.Context, content string) ([]discover.SkillFinding, error) {
		sc, err := scanner()
		if err != nil {
			return nil, err
		}
		result, err := partialScan(sc.ScanContent(ctx, content, "SKILL.md"))
		if result == nil {
			return nil, err
		}
		if result.FilesScanned != 1 || result.Incomplete {
			err = errors.New("incomplete skill scan")
		}
		findings := make([]discover.SkillFinding, 0, len(result.Findings))
		for _, f := range result.Findings {
			findings = append(findings, discover.SkillFinding{RuleID: f.RuleID, Severity: int(f.Severity), Line: f.Line})
		}
		return findings, err
	})
	if err != nil {
		return nil, fmt.Errorf("--scan-skills: %w", err)
	}
	return report, nil
}

func writeSkillScan(b *strings.Builder, scan *discover.SkillScan) {
	switch scan.Status {
	case "not_read":
		b.WriteString("    Not scanned: no captured read of SKILL.md\n")
	case "incomplete_capture":
		b.WriteString("    Not scanned: incomplete or ambiguous capture\n")
	case "limit":
		b.WriteString("    Not scanned: document or capture scan limit exceeded\n")
	case "incomplete":
		b.WriteString("    SKILL.md scan incomplete; results may be partial\n")
	case "scanned":
		n := len(scan.Findings)
		fmt.Fprintf(b, "    SKILL.md scanned: %d %s\n", n, plural(n, "finding", "findings"))
	}
	for _, f := range scan.Findings {
		fmt.Fprintf(b, "      %s  %s  line %d\n", aguara.Severity(f.Severity), f.RuleID, f.Line)
	}
}
