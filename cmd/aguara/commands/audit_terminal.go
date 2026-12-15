package commands

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/garagon/aguara/internal/output"
)

func renderAuditTerminal(w io.Writer, r *AuditResult) error {
	return writeAuditAtWidth(w, r, output.DetectWidth(w))
}

// Keep the decision above any project-controlled text, even a long target.
// The verdict is a record of the gate, not permission to run the project.
func writeAuditAtWidth(w io.Writer, r *AuditResult, width int) error {
	st := output.NewStyle(flagNoColor)
	fmt.Fprintln(w, st.Bold("AGUARA AUDIT"))
	if r.Triage.Decision != "" {
		writeAuditLead(w, st, r, width)
	}
	output.WriteWrappedLine(w, width, "  ", "Target: "+output.TerminalText(r.Target), st.Dim)

	fmt.Fprintln(w, "\n"+st.SectionHeader("PACKAGE CHECK", width))
	writeAuditPackages(w, st, r, width)
	fmt.Fprintln(w, "\n"+st.SectionHeader("CONTENT SCAN", width))
	writeAuditContent(w, st, r, width)

	fmt.Fprintln(w)
	writeAuditGate(w, st, r, width)
	if flagAuditCI {
		fprintIntelFreshness(w, os.Stderr, r.Intel, true)
	} else {
		output.WriteWrappedLine(w, width, "  ", output.TerminalText(intelFreshnessLine(r.Intel)), st.Dim)
		if r.Intel.Stale {
			output.WriteWrappedLine(w, width, "  ", intelStaleNote(), st.Yellow)
		}
	}
	return nil
}

func writeAuditLead(w io.Writer, st output.Style, r *AuditResult, width int) {
	decision := "Triage: " + output.TerminalText(strings.ToUpper(r.Triage.Decision))
	paint := st.RedBold
	switch r.Triage.Decision {
	case "proceed":
		paint = st.Green
	case "review":
		paint = st.Yellow
	}
	handoff := "Agent handoff: " + output.TerminalText(strings.ReplaceAll(strings.ToUpper(r.Plan.TrustState), "_", " "))
	if width > 0 && len(decision)+len(handoff)+6 > width {
		fmt.Fprintf(w, "  %s\n  %s\n", paint(st.Bold(decision)), handoff)
	} else {
		fmt.Fprintf(w, "  %s    %s\n", paint(st.Bold(decision)), handoff)
	}
	why, next := auditGuidance(r)
	if why != "" {
		output.WriteWrappedLine(w, width, "  ", output.TerminalText(why), st.Bold)
	}
	if next != "" {
		output.WriteWrappedLine(w, width, "  ", "Next: "+output.TerminalText(next), st.Cyan)
	}
	p := r.Plan
	actions := fmt.Sprintf("Actions: install=%s  execute=%s  edit=%s", yesNo(p.CanInstallDependencies), yesNo(p.CanExecuteProjectCode), yesNo(p.CanEditFiles))
	output.WriteWrappedLine(w, width, "  ", actions, st.Dim)
}

// Give one next step. A critical package takes precedence over a
// lower-severity rule; a coverage gap needs a fix, not a rule lookup.
func auditGuidance(r *AuditResult) (string, string) {
	v, t := r.Verdict, r.Triage
	switch {
	case v.CheckCriticals > 0 && v.ScanCriticals == 0:
		if hasTriageReason(t.Reasons, "known_malicious_package") {
			return "Known malicious dependency. Do not install or run this project.", "Remove or replace the flagged package."
		}
		return "Critical environment finding. Do not install or run this project.", "Inspect the files flagged by the package check."
	case v.ScanCriticals > 0:
		why := "Critical content finding. Do not run project code."
		if v.CheckCriticals > 0 {
			why = "Critical package and content findings. Do not install or run this project."
		}
		if len(r.Plan.NextCommands) > 0 {
			return why, r.Plan.NextCommands[0]
		}
		return why, "Review the critical findings below."
	case r.Scan.Incomplete || r.Check.Incomplete:
		return "Audit incomplete. Results are partial.", "Resolve the reported errors and audit again."
	case t.Decision == "proceed":
		switch {
		case hasTriageReason(t.Reasons, "baseline_existing_findings"):
			return "No new findings require review. Existing findings are in the baseline.", ""
		case t.ContextObservations > 0:
			return "The observations below do not require review.", ""
		}
		return "", ""
	case t.Decision == "review" && t.ReviewFindings == 0 && len(t.RecommendedNextSteps) > 0:
		if len(t.Reasons) == 1 && t.Reasons[0].Kind == "manifest_without_lockfile" {
			return "No lockfile was checked. The versions to install are unknown.", t.RecommendedNextSteps[0]
		}
		return t.Summary, t.RecommendedNextSteps[0]
	case v.ThresholdExceeded:
		return "A finding reached the configured threshold. Do not run project code.", "Review the findings at or above the threshold."
	case len(r.Plan.NextCommands) > 0:
		return "Review the flagged files before installing or running code.", r.Plan.NextCommands[0]
	case len(t.RecommendedNextSteps) > 0:
		return t.Summary, t.RecommendedNextSteps[0]
	default:
		return t.Summary, ""
	}
}

func writeAuditPackages(w io.Writer, st output.Style, r *AuditResult, width int) {
	check := r.Check
	c := check.Coverage
	if c != nil && (c.Evaluated() || len(c.UnsupportedEvidence) > 0) {
		line := packageCoverageLine(c)
		output.WriteWrappedLine(w, width, "  ", line, st.Dim)
		for _, note := range unsupportedEvidenceLines(check.Coverage, r.Target) {
			output.WriteWrappedNote(w, width, st.SeverityIcon("MEDIUM"), note, st.Yellow)
		}
	}
	if summary, details := checkIncompleteLines(check, r.Target); summary != "" {
		output.WriteIncompleteBanner(w, st.NoColor, width, summary, details)
	}
	switch {
	case len(check.Findings) == 0 && check.Incomplete:
		output.WriteWrappedNote(w, width, st.SeverityIcon("MEDIUM"), checkIncompleteCleanLine, st.Yellow)
	case len(check.Findings) == 0:
		paint := st.Dim
		if c != nil && (len(c.UnsupportedEvidence) > 0 || noExactVersions(c)) {
			paint = st.Yellow
		}
		output.WriteWrappedLine(w, width, "  ", noPackageFindingsLine(output.NewStyle(true), c), paint)
	default:
		for _, f := range check.Findings {
			label := output.TerminalText(string(f.Severity))
			output.WriteWrappedNote(w, width, st.SeverityIcon(label), label+" "+output.TerminalText(f.Title), st.Bold)
			if f.Path != "" {
				output.WriteWrappedLine(w, width, "             ", output.TerminalText(displayLocation(r.Target, f)), st.Cyan)
			}
		}
	}
	if note := unpinnedNote(check); note != "" {
		output.WriteWrappedLine(w, width, "  ", note, st.Yellow)
	}
}

func writeAuditContent(w io.Writer, st output.Style, r *AuditResult, width int) {
	scan := r.Scan
	if scan.Coverage != nil {
		n := scan.FilesScanned
		fmt.Fprintf(w, "  %s\n", st.Dim(fmt.Sprintf("Coverage: %d %s scanned", n, plural(n, "file", "files"))))
	}
	if line := output.SkippedSummary(scan.Skipped); line != "" {
		output.WriteWrappedLine(w, width, "  ", line, st.Dim)
	}
	if summary := output.IncompleteSummary(scan); summary != "" {
		output.WriteIncompleteBanner(w, st.NoColor, width, summary, output.IncompleteDetails(scan))
	}
	switch {
	case len(scan.Findings) == 0 && scan.Incomplete:
		output.WriteWrappedNote(w, width, st.SeverityIcon("MEDIUM"), scanIncompleteCleanLine, st.Yellow)
	case len(scan.Findings) == 0 && scan.FilesScanned == 0:
		output.WriteWrappedNote(w, width, st.SeverityIcon("MEDIUM"), output.NothingScannedMessage(scan), st.Yellow)
	case len(scan.Findings) == 0:
		fmt.Fprintln(w, "  "+st.Dim("No content findings."))
	default:
		n := len(scan.Findings)
		if !flagAuditVerbose {
			n = min(n, 10)
		}
		lines := output.TerminalFormatter{NoColor: st.NoColor, Width: width}
		for _, f := range scan.Findings[:n] {
			lines.WriteFindingLine(w, f, "  ")
		}
		if more := len(scan.Findings) - n; more > 0 {
			output.WriteWrappedLine(w, width, "  ", fmt.Sprintf("... +%d more (rerun with --verbose or use --format json)", more), st.Dim)
		}
	}
}

func writeAuditGate(w io.Writer, st output.Style, r *AuditResult, width int) {
	v := r.Verdict
	label := "Verdict: " + output.TerminalText(strings.ToUpper(v.Status))
	paint := st.Dim
	switch {
	case v.ThresholdExceeded || v.DecisionGateExceeded || v.Status == "incomplete":
		paint = st.RedBold
	case v.Status == "pass" && r.Triage.Decision == "proceed":
		label = "✔ " + label
		paint = st.Green
	case auditCoverageIncomplete(r.Triage) && v.Status == "pass":
		label += " (coverage incomplete, see triage)"
		paint = st.Yellow
	}
	if v.Status == "findings" || v.Status == "fail" {
		label += fmt.Sprintf("   %d to review, %d context", r.Triage.ReviewFindings, r.Triage.ContextObservations)
	}
	output.WriteWrappedLine(w, width, "  ", label, paint)
	if flagAuditVerbose {
		counts := fmt.Sprintf("Check: %d critical / %d warning, scan: %d critical / %d high", v.CheckCriticals, v.CheckWarnings, v.ScanCriticals, v.ScanHighs)
		output.WriteWrappedLine(w, width, "  ", counts, st.Dim)
	}
}
