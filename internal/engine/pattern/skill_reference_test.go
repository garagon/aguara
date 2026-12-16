package pattern_test

import (
	"testing"

	"github.com/garagon/aguara/internal/engine/pattern"
	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/rules/builtin"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

func TestSkillShellReferenceLocation(t *testing.T) {
	raw, err := rules.LoadFromFS(builtin.FS())
	require.NoError(t, err)
	var selected []*rules.CompiledRule
	for _, r := range raw {
		if r.ID == "CMDEXEC_013" {
			selected = append(selected, compileTestRule(t, r))
		}
	}
	require.Len(t, selected, 1)
	m := pattern.NewMatcher(selected)
	for _, c := range []struct {
		name, path, source, snippet string
		line                        int
		code                        bool
	}{
		{"backticks", "SKILL.md", "# Usage\n```bash\ntools/report.sh\n```", "bash\ntools/report.sh", 3, true},
		{"tilde", "nested/skill.md", "~~~ sh\r\n  tools/run.bash\r\n~~~", "sh\r\n  tools/run.bash", 2, true},
		{"relative operand", "SKILL.md", "~~~sh\n./tools/run.sh\n~~~", "sh\n./tools/run.sh", 2, true},
		{"prose", "SKILL.md", "Use bash\ntools/report.sh", "bash\ntools/report.sh", 1, false},
		{"other docs", "README.md", "~~~bash\ntools/report.sh\n~~~", "bash\ntools/report.sh", 1, false},
		{"real interpreter", "SKILL.md", "~~~bash\nbash tools/run.sh\n~~~", "bash tools/run.sh", 2, true},
		{"closing boundary", "SKILL.md", "~~~~text\n~~~bash\ntools/report.sh\n~~~~", "bash\ntools/report.sh", 2, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := m.Analyze(t.Context(), &scanner.Target{RelPath: c.path, Content: []byte(c.source)})
			require.NoError(t, err)
			require.Len(t, got, 1)
			f := got[0]
			require.Equal(t, c.line, f.Line)
			require.Equal(t, c.code, f.InCodeBlock)
			require.Equal(t, c.snippet, f.MatchedText, "keep existing baseline fingerprints")
			if c.path != "README.md" {
				require.Equal(t, types.SeverityLow, f.Severity)
			}
			for _, cl := range f.Context {
				require.Equal(t, cl.Line == c.line, cl.IsMatch)
			}
		})
	}
}
