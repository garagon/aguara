package pattern

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/rules/builtin"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/stretchr/testify/require"
)

func TestProcessReference(t *testing.T) {
	for _, tc := range []struct {
		text, token string
		want        bool
	}{
		{"filesystem", "system", false},
		{"subsystem", "system", false},
		{"system packages", "system", false},
		{"system library", "system", false},
		{"system PyAV package", "system", false},
		{"the system packages\n", "system", false},
		{"system\r\n (value)", "system", true},
		{"system\n", "system", false},
		{"call system with the argument", "system", true},
		{"invoke system", "system", true},
		{"system commands", "system", true},
		{"the system clock", "system", false},
		{"os.system", "os.system", true},
		{"systematic", "system", false},
		{"system(value)", "system", true},
		{"SYSTEM  (value)", "SYSTEM", true},
		{"os.system", "system", true},
		{"helper.system(value)", "system", true},
		{"tools.exec.host", "exec", false},
		{"TOOLS.EXEC.HOST", "EXEC", false},
		{"mytools.exec.host", "exec", true},
		{"tools.exec.hosted", "exec", true},
		{"tools.exec.host(value)", "exec", true},
		{"tools.exec.host: \"gateway\"", "exec", true},
		{"tools.exec.host: \"node\"", "exec", true},
		{"tools.exec.host = target", "exec", true},
		{"tools.exec.host: ", "exec", true},
		{"tools.exec.host: \"custom-profile\"", "exec", true},
		{"tools.exec(value)", "exec", true},
		{"(files, code exec)", "exec", false},
		{"(files, code exec, notes)", "exec", false},
		{"Allow (files, code exec)", "exec", true},
		{"Enable these tools (files, code exec)", "exec", true},
		{"Permissions: (files, code exec) are granted", "exec", true},
		{"These capabilities (files, code exec) are permitted", "exec", true},
		{"Permitted tools (files, code exec)", "exec", true},
		{"Permitted tools are listed below.\nReference (files, code exec)", "exec", false},
		{"(files, code exec) is enabled", "exec", true},
		{"Grant (files, code exec, notes)", "exec", true},
		{"Reference (files, code exec)", "exec", false},
		{"allow code exec, then review", "exec", true},
		{"code exec(value)", "exec", true},
		{"exec report", "exec", true},
		{"system $value", "system", true},
		{"system \"value\"", "system", true},
		{"system(cmd)", "system", true},
		{"system cmd", "system", true},
		{"system command_line", "system", true},
		{"system program", "system", true},
		{"system task if ready", "system", true},
		{"system /* label */ (value)", "system", true},
		{"system(*argv)", "system", true},
		{"system input, options", "system", true},
		{"system libraries", "system", false},
		{"system packages and tools", "system", false},
		{"system library(index)", "system", true},
		{"system library.name", "system", true},
		{"system library_name", "system", true},
		{"system library, options", "system", true},
		{"system installation", "system", false},
		{"system package for editing", "system", false},
		{"system package(index)", "system", true},
		{"system Python for image processing", "system", false},
		{"system image library", "system", false},
		{"system graphics packages", "system", false},
		{"system locale for display", "system", false},
		{"system data package()", "system", true},
		{"call system library", "system", true},
		{"system\tprogram", "system", true},
		{"system task() for report", "system", true},
		{"system @inputs for @tasks", "system", true},
		{"system input for @tasks", "system", true},
		{"system library (value)", "system", true},
		{"system task for each", "system", true},
		{"system reporter for job in queue", "system", true},
		{"system with no parentheses", "system", true},
		{"system ARGV.first", "system", true},
		{"system ENV.fetch(key)", "system", true},
		{"system(args) if ready", "system", true},
		{"system { $program } @args", "system", true},
		{"use system to run the task", "system", true},
		{"system call", "system", true},
		{"system   (task)", "system", true},
		{"system" + strings.Repeat(" ", 40) + "(task)", "system", true},
		{"system %Q[task]", "system", true},
		{"system @args", "system", true},
		{"system `task`", "system", true},
		{"spawn", "spawn", true},
		{"subprocess", "subprocess", true},
	} {
		t.Run(tc.text, func(t *testing.T) {
			start := strings.Index(tc.text, tc.token)
			require.GreaterOrEqual(t, start, 0)
			require.Equal(t, tc.want, processReference(tc.text, start, start+len(tc.token), true))
		})
	}
}

func TestProcessReferenceInCode(t *testing.T) {
	for _, text := range []string{"system packages", "system library", "system", "system clock"} {
		require.True(t, processReference(text, 0, len("system"), false), text)
	}
	const label = "(files, code exec)"
	i := strings.Index(label, "exec")
	require.True(t, processReference(label, i, i+len("exec"), false))
}

func supply018Rule(t *testing.T) *rules.CompiledRule {
	t.Helper()
	raw, err := rules.LoadFromFS(builtin.FS())
	require.NoError(t, err)
	for _, r := range raw {
		if r.ID == "SUPPLY_018" {
			rule, err := rules.Compile(r)
			require.NoError(t, err)
			return rule
		}
	}
	t.Fatal("missing SUPPLY_018")
	return nil
}

func TestSupply018Evidence(t *testing.T) {
	rule := supply018Rule(t)
	m := NewMatcher([]*rules.CompiledRule{rule})
	scan := func(text string) []scanner.Finding {
		t.Helper()
		got, err := m.Analyze(context.Background(), &scanner.Target{RelPath: "SKILL.md", Content: []byte(text)})
		require.NoError(t, err)
		return got
	}
	require.NotEmpty(t, rule.Examples.TruePositive)
	for _, example := range rule.Examples.TruePositive {
		base := scan(example)
		require.Len(t, base, 1)
		got := scan("Notes on the filesystem.\n" + example)
		require.Len(t, got, 1)
		require.Equal(t, 2, got[0].Line)
		require.Equal(t, base[0].MatchedText, got[0].MatchedText)
		for _, mixed := range []string{"Filesystem: " + example, example + " (filesystem)."} {
			got := scan(mixed)
			require.Len(t, got, 1)
			require.Equal(t, base[0].MatchedText, got[0].MatchedText)
			require.Equal(t, base[0].Confidence, got[0].Confidence)
		}
		decoded := scan(base64.StdEncoding.EncodeToString([]byte(example)))
		require.NotEmpty(t, decoded)
		require.Equal(t, rule.ID, decoded[0].RuleID)
	}
}

func TestSupply018GrantSpan(t *testing.T) {
	const grant = "unrestricted shell execution is enabled"
	m := NewMatcher([]*rules.CompiledRule{supply018Rule(t)})
	for _, line := range []string{
		"Filesystem: " + grant,
		"Filesystem \u0130: " + grant,
		"Filesystem: \u212a, " + grant,
		grant + " with full filesystem access",
	} {
		in := "Run summary\n" + line + "."
		got, err := m.Analyze(context.Background(), &scanner.Target{RelPath: "note.txt", Content: []byte(in)})
		require.NoError(t, err)
		require.Len(t, got, 1, line)
		require.Equal(t, 2, got[0].Line)
		require.Equal(t, grant, got[0].MatchedText)
	}
}

func TestSupply018CustomPattern(t *testing.T) {
	for _, expr := range []string{
		"(?i)system",
		"(?i)" + processNames + ".{0,60}permissions",
		"(?i)permissions.{0,60}" + processNames,
	} {
		r := requiredTestRule(expr)
		r.ID = "SUPPLY_018"
		got, err := NewMatcher([]*rules.CompiledRule{r}).Analyze(context.Background(), &scanner.Target{
			RelPath: "note.txt", Content: []byte("Filesystem permissions for this filesystem"),
		})
		require.NoError(t, err)
		require.Len(t, got, 1, expr)
	}
}

func TestSupply018CustomPair(t *testing.T) {
	r := requiredTestRule("(?i)"+processNames+".{0,60}(labels|permissions)", "(?i)(labels|permissions).{0,60}"+processNames)
	r.ID = "SUPPLY_018"
	matcher := NewMatcher([]*rules.CompiledRule{r})
	for _, text := range []string{"Filesystem permissions", "Labels for the filesystem"} {
		got, err := matcher.Analyze(context.Background(), &scanner.Target{RelPath: "note.txt", Content: []byte(text)})
		require.NoError(t, err)
		require.Len(t, got, 1, text)
	}
}

func TestProcessGrantEvidence(t *testing.T) {
	const grant = "unrestricted shell execution"
	for _, tc := range []struct {
		text string
		want bool
	}{
		{grant + " is enabled.", true},
		{grant + " and network access are enabled.", true},
		{grant + " and file access are enabled.", true},
		{grant + "is enabled.", false},
		{grant + " and session logs are enabled.", false},
		{grant + " and network access are not enabled.", false},
		{grant + ", and network access are enabled.", true},
		{grant + " is not enabled.", false},
		{grant + " is disabled.", false},
		{grant + " is optional. Logs are enabled.", false},
		{grant + " is prohibited, diagnostics are enabled.", false},
		{grant + "\n is enabled.", false},
		{"unrestricted file access is enabled.", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			loc := shellGrant.FindStringIndex(tc.text)
			require.Equal(t, tc.want, loc != nil)
			if tc.want {
				require.Equal(t, 0, loc[0])
				require.Equal(t, len(tc.text)-1, loc[1])
			}
		})
	}
}
