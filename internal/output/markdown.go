package output

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/garagon/aguara/internal/scanner"
)

// MarkdownFormatter outputs findings as GitHub-flavored markdown,
// designed for GitHub Actions Job Summaries and PR comments.
type MarkdownFormatter struct {
	// Detections is the number of rules in the catalog the scan used.
	// Zero reports only the compiled pattern rule count.
	Detections int
}

func (f *MarkdownFormatter) Format(w io.Writer, result *scanner.ScanResult) error {
	if len(result.Findings) == 0 {
		f.printClean(w, result)
		return nil
	}

	counts := f.countBySeverity(result.Findings)
	f.printHeader(w, result, counts)
	f.printIncomplete(w, result)
	f.printFindingsByFile(w, result.Findings)
	f.printFooter(w, result)
	return nil
}

// printIncomplete states that the scan is incomplete and names what failed.
func (f *MarkdownFormatter) printIncomplete(w io.Writer, result *scanner.ScanResult) {
	WriteIncompleteMarkdown(w, IncompleteSummary(result), IncompleteDetails(result))
}

// WriteIncompleteMarkdown writes the warning callout of an incomplete scan
// or check: the summary, then one item per detail. It writes nothing for an
// empty summary.
func WriteIncompleteMarkdown(w io.Writer, summary string, details []string) {
	if summary == "" {
		return
	}
	fmt.Fprintf(w, "> [!WARNING]\n> **%s**\n", escapeMarkdown(summary))
	for _, line := range details {
		fmt.Fprintf(w, "> - %s\n", escapeMarkdown(line))
	}
	fmt.Fprintf(w, "\n")
}

func (f *MarkdownFormatter) printClean(w io.Writer, result *scanner.ScanResult) {
	fmt.Fprintf(w, "## Aguara Security Scan\n\n")
	if result.Incomplete {
		// Not a pass: what failed was not evaluated.
		fmt.Fprintf(w, "> **Incomplete** · %d files · %s · %.2fs\n\n",
			result.FilesScanned, RulesLabel(f.Detections, result.RulesLoaded), result.Duration.Seconds())
		f.printIncomplete(w, result)
		fmt.Fprintf(w, "No findings in what was evaluated.\n")
		if line := SuppressionLine(result.Suppressed); line != "" {
			fmt.Fprintf(w, "\n<sub>%s</sub>\n", escapeMarkdown(line))
		}
		f.printSkipped(w, result)
		return
	}
	if result.FilesScanned == 0 {
		// Zero files is not a pass: nothing was evaluated.
		fmt.Fprintf(w, "> **Nothing scanned** · 0 files · %s · %.2fs\n\n",
			RulesLabel(f.Detections, result.RulesLoaded), result.Duration.Seconds())
		fmt.Fprintf(w, "%s\n", NothingScannedMessage(result))
		f.printSkipped(w, result)
		return
	}
	fmt.Fprintf(w, "> **Passed** · %d files · %s · %.2fs\n\n",
		result.FilesScanned, RulesLabel(f.Detections, result.RulesLoaded), result.Duration.Seconds())
	fmt.Fprintf(w, "No security issues found.\n")
	if line := SuppressionLine(result.Suppressed); line != "" {
		fmt.Fprintf(w, "\n<sub>%s</sub>\n", escapeMarkdown(line))
	}
	f.printSkipped(w, result)
}

// printSkipped notes entries that were not read because they are not
// regular files.
func (f *MarkdownFormatter) printSkipped(w io.Writer, result *scanner.ScanResult) {
	if line := SkippedSummary(result.Skipped); line != "" {
		fmt.Fprintf(w, "\n%s\n", escapeMarkdown(line))
	}
}

func (f *MarkdownFormatter) printHeader(w io.Writer, result *scanner.ScanResult, counts map[scanner.Severity]int) {
	fmt.Fprintf(w, "## Aguara Security Scan\n\n")

	// Severity badges inline
	severities := []scanner.Severity{
		scanner.SeverityCritical,
		scanner.SeverityHigh,
		scanner.SeverityMedium,
		scanner.SeverityLow,
		scanner.SeverityInfo,
	}
	var badges []string
	for _, sev := range severities {
		c := counts[sev]
		if c == 0 {
			continue
		}
		badges = append(badges, fmt.Sprintf("%s **%d %s**", severityEmoji(sev), c, strings.ToLower(sev.String())))
	}

	fmt.Fprintf(w, "> %s · `%s` · %d files · %s · %.2fs\n\n",
		strings.Join(badges, " &nbsp; "),
		result.Target, result.FilesScanned, RulesLabel(f.Detections, result.RulesLoaded), result.Duration.Seconds())
}

func (f *MarkdownFormatter) printFindingsByFile(w io.Writer, findings []scanner.Finding) {
	grouped := groupByFile(findings)

	for _, group := range grouped {
		fmt.Fprintf(w, "### `%s`\n\n", group.filePath)

		fmt.Fprintf(w, "| Severity | Rule | Finding | Line |\n")
		fmt.Fprintf(w, "|:--------:|------|---------|-----:|\n")

		// Sort findings within file by severity (critical first), then line
		sorted := make([]scanner.Finding, len(group.findings))
		copy(sorted, group.findings)
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Severity != sorted[j].Severity {
				return sorted[i].Severity > sorted[j].Severity
			}
			return sorted[i].Line < sorted[j].Line
		})

		for _, finding := range sorted {
			emoji := severityEmoji(finding.Severity)
			fmt.Fprintf(w, "| %s | `%s` | %s%s | %d |\n",
				emoji, finding.RuleID, escapeMarkdown(finding.RuleName), alsoMatchedMarkdown(finding), finding.Line)
		}
		// Show remediation for high+ severity findings
		for _, finding := range sorted {
			if finding.Remediation != "" && finding.Severity >= scanner.SeverityHigh {
				fmt.Fprintf(w, "\n> **%s**: %s\n", finding.RuleID, escapeMarkdown(finding.Remediation))
			}
		}
		fmt.Fprintf(w, "\n")
	}
}

// alsoMatchedMarkdown names the findings merged into a table row.
func alsoMatchedMarkdown(finding scanner.Finding) string {
	if len(finding.AlsoMatched) == 0 {
		return ""
	}
	ids := make([]string, 0, len(finding.AlsoMatched))
	for _, m := range finding.AlsoMatched {
		ids = append(ids, "`"+escapeMarkdown(m.RuleID)+"`")
	}
	return fmt.Sprintf(" (+%d more on this line: %s)", len(ids), strings.Join(ids, ", "))
}

func (f *MarkdownFormatter) printFooter(w io.Writer, result *scanner.ScanResult) {
	if SkippedSummary(result.Skipped) != "" {
		f.printSkipped(w, result)
		fmt.Fprintf(w, "\n")
	}
	if line := SuppressionLine(result.Suppressed); line != "" {
		fmt.Fprintf(w, "<sub>%s</sub>\n\n", escapeMarkdown(line))
	}
	fmt.Fprintf(w, "---\n\n")
	fmt.Fprintf(w, "<sub>Generated by [Aguara](https://github.com/garagon/aguara) %s — security scanner for AI agent skills and MCP servers</sub>\n", ToolVersion)
}

func (f *MarkdownFormatter) countBySeverity(findings []scanner.Finding) map[scanner.Severity]int {
	counts := map[scanner.Severity]int{}
	for _, finding := range findings {
		counts[finding.Severity]++
	}
	return counts
}

// WriteFindings writes the per-file findings tables of the scan report.
func (f *MarkdownFormatter) WriteFindings(w io.Writer, findings []scanner.Finding) {
	f.printFindingsByFile(w, findings)
}

// SeverityEmoji is the severity marker used in Markdown reports.
func SeverityEmoji(sev scanner.Severity) string { return severityEmoji(sev) }

// EscapeMarkdown escapes report data for a Markdown table cell.
func EscapeMarkdown(s string) string { return escapeMarkdown(s) }

func severityEmoji(sev scanner.Severity) string {
	switch sev {
	case scanner.SeverityCritical:
		return ":red_circle:"
	case scanner.SeverityHigh:
		return ":orange_circle:"
	case scanner.SeverityMedium:
		return ":yellow_circle:"
	case scanner.SeverityLow:
		return ":blue_circle:"
	case scanner.SeverityInfo:
		return ":white_circle:"
	default:
		return ":black_circle:"
	}
}

func escapeMarkdown(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}
