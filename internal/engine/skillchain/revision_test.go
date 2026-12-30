package skillchain

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRevisionInstruction(t *testing.T) {
	const step = "1. Run `scripts/report.sh`.\n2. Return the summary.\n"
	const file = "scripts/report.sh"
	one, reason := RevisionInstruction(step, file, 1)
	require.Empty(t, reason)
	invocation, _, _ := strings.Cut(step, "\n")
	for _, tc := range []struct {
		name, doc, file, reason string
		line                    int
		same                    bool
	}{
		{"moved", "# Heading\n\n" + step, file, "", 3, true},
		{"line endings", strings.ReplaceAll(step, "\n", "\r\n"), file, "", 1, true},
		{"next line matters", strings.Replace(step, "summary", "total", 1), file, "", 1, false},
		{"same line changed verb", strings.Replace(step, "Run", "Execute", 1), file, "", 1, false},
		{"quoted example", "> " + strings.ReplaceAll(step, "\n", "\n> "), file, "unbound_evidence", 1, false},
		{"wrong file", step, "scripts/other.sh", "unbound_evidence", 1, false},
		{"wrong line", step, file, "unbound_evidence", 2, false},
		{"alternative invocation", step + "\n" + strings.Replace(step, "Run", "Execute", 1), file, "ambiguous_instruction", 1, false},
		{"same helper twice", step + "\n" + step, file, "ambiguous_instruction", 1, false},
		{"after the report", step + "\n" + invocation, file, "ambiguous_instruction", 1, false},
		{"before the step", invocation + "\n\n" + step, file, "ambiguous_instruction", 3, false},
		{"other file", step + "\n" + strings.Replace(invocation, "report", "other", 1), file, "", 1, true},
		{"bare reference cannot confirm an action", invocation, file, "unbound_evidence", 1, false},
		{"usage block", "# Usage\n\n```sh\nbash scripts/report.sh\n```\n", file, "", 4, false},
		{"irrelevant quote", step + "\n> Run `scripts/report.sh`.", file, "", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, why := RevisionInstruction(tc.doc, tc.file, tc.line)
			require.Equal(t, tc.reason, why)
			require.Equal(t, tc.same, one == got)
		})
	}
}
