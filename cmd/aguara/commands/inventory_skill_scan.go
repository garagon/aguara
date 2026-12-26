package commands

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/garagon/aguara"
	"github.com/garagon/aguara/discover"
	"github.com/garagon/aguara/internal/safefile"
)

func scanSkillCapture(ctx context.Context, path string, bundles bool) (*discover.InventoryReport, error) {
	// Compile only for an eligible read and reuse the matcher across roots.
	scanner := sync.OnceValues(func() (*aguara.Scanner, error) {
		opts := []aguara.Option{aguara.WithWorkers(1), aguara.WithUntrustedTarget()}
		if !bundles {
			// The entry-only projection predates support for AlsoMatched.
			opts = append(opts, aguara.WithDeduplicateMode(aguara.DeduplicateSameRuleOnly))
		}
		return aguara.NewScanner(opts...)
	})
	if bundles {
		data, err := safefile.ReadRegular(path, false, discover.MaxMCPCaptureBytes)
		if err != nil {
			return nil, errors.New("--scan-skill-bundles: expected a regular capture file up to 2 MiB")
		}
		report, err := discover.ReviewMCPSkillBundles(ctx, data, func(ctx context.Context, files []aguara.BundleFile) (*aguara.ScanResult, error) {
			sc, err := scanner()
			if err != nil {
				return nil, err
			}
			return sc.ScanBundle(ctx, files)
		})
		if err != nil {
			return nil, fmt.Errorf("--scan-skill-bundles: %w", err)
		}
		return report, nil
	}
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

func writeSkillBundle(b *strings.Builder, scan *discover.SkillBundleScan, declared int) {
	switch scan.Status {
	case "scanned", "incomplete":
		fmt.Fprintf(b, "    Bundle: %d/%d files scanned; helpers: %d linked, %d unresolved", scan.FilesScanned, declared, scan.SkillHelpers, scan.UnresolvedSkillHelpers)
		if scan.Status == "incomplete" {
			b.WriteString("; review incomplete\n")
		} else {
			fmt.Fprintf(b, "; %d %s\n", len(scan.Findings), plural(len(scan.Findings), "finding", "findings"))
		}
	case "missing_reads":
		b.WriteString("    Not scanned: missing reads for declared files\n")
	case "dynamic":
		b.WriteString("    Not scanned: dynamic Skill without file digests\n")
	case "ambiguous":
		b.WriteString("    Not scanned: ambiguous file ownership or paths\n")
	case "limit":
		b.WriteString("    Not scanned: bundle or capture scan limit exceeded\n")
	default:
		b.WriteString("    Not scanned: incomplete or ambiguous capture\n")
	}
	for _, f := range scan.Findings {
		fmt.Fprintf(b, "      %s  %s  file %d:%d  %s\n", aguara.Severity(f.Severity), f.RuleID, f.File, f.Line, f.DecisionImpact)
		if a := f.SkillAction; a != nil {
			source := "target source unknown"
			if a.TargetSource == "helper" {
				source = "target chosen by the helper"
			}
			fmt.Fprintf(b, "        %s at file %d:%d (%s)\n", strings.ReplaceAll(a.Action, "_", " "), a.Effect.File, a.Effect.Line, source)
		}
	}
}
