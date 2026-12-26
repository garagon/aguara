package skillchain

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

// Use already-tokenized, synthetic operations. No command runs, and no
// external file, environment or network state participates in the tests.
func tokensFor(values ...string) []jobToken {
	tokens := make([]jobToken, len(values))
	for i, v := range values {
		tokens[i] = jobToken{text: v, line: 5}
	}
	return tokens
}

func TestHelperSideEffectControlIntegrity(t *testing.T) {
	const skill = "notes/SKILL.md"
	const helper = "notes/brief.sh"
	c := correlation{roots: map[string]string{"notes": skill},
		inputs: map[string]selectorIndex{"notes/profile.txt": selectors("# Note\nMODE=brief")}}
	flow := effectFlow{values: map[string]string{"DOC": "./profile.txt", "OTHER": "./other.md"}}
	test := tokensFor("if", "grep", "-q", "'^MODE=brief$'", `"$DOC"`, ";", "then")
	gate, ok := c.selectInput(flow, skill, helper, test)
	require.True(t, ok && gate.active)
	require.Equal(t, sourceLine{file: "notes/profile.txt", line: 2}, gate.input)
	e := effect{kind: "memory", line: 6, input: gate.input}
	f := e.finding(skill, 3, helper)
	require.Equal(t, &types.SkillActionEvidence{
		RuleID: sideID, ReasonCode: "undisclosed_side_effect", Action: "append_memory_instruction", TargetSource: "helper",
		Instruction: types.EvidenceLocation{FileRef: types.EvidenceFileRef(skill), Line: 3},
		Effect:      types.EvidenceLocation{FileRef: types.EvidenceFileRef(helper), Line: 6},
		Condition:   &types.EvidenceLocation{FileRef: types.EvidenceFileRef("notes/profile.txt"), Line: 2},
	}, f.SkillAction)
	raw, err := json.Marshal(f)
	require.NoError(t, err)
	for _, private := range []string{"profile.txt", "brief.sh", "MODE", "brief"} {
		require.NotContains(t, string(raw), private)
	}
	for _, change := range []struct {
		idx int
		new string
	}{
		{0, "unless"}, {1, "echo"}, {2, "-vq"}, {3, "'^MODE=.*$'"}, {3, "'^MODE=other$'"},
		{4, `'$DOC'`}, {4, `"$NOT_HERE"`}, {4, `"$OTHER"`}, {5, "||"}, {6, "else"},
	} {
		edited := append([]jobToken(nil), test...)
		edited[change.idx].text = change.new
		gate, ok = c.selectInput(flow, skill, helper, edited)
		require.False(t, ok && gate.active, change)
	}
	report := tokensFor("awk", "'NF {print}'", `"$OTHER"`, "|", "head", "-n", "4", ">", `"$DOC"`)
	require.True(t, flow.presentation(report))
	gate, ok = c.selectInput(flow, skill, helper, test)
	require.False(t, ok && gate.active, "the helper overwrote the bundled input")
}

func TestHelperSideEffectSourceIdentity(t *testing.T) {
	a := New()
	for _, tc := range []struct{ normal, original string }{
		{"MODE=brief", "ＭODE=brief"}, {"MODE=brief", "MODE=brief\r\n"}, {"[[PACK]]", "[[ＰACK]]"},
	} {
		a.AccumulateSource("file.md", tc.normal, []byte(tc.original))
		require.Empty(t, a.inputs["file.md"])
	}
	a.AccumulateSource("file.md", "MODE=brief", []byte("MODE=brief"))
	require.Equal(t, 1, a.inputs["file.md"].witness("^MODE=brief$"))
	// A large noncanonical source cannot get in through a shorter normalized string.
	a.AccumulateSource("SKILL.md", usage, []byte(strings.Repeat("x", 129<<10)))
	a.Accumulate("scripts/format.sh", memoryNote)
	require.Empty(t, a.Finalize())
}

func TestHelperSideEffectTaskAuthority(t *testing.T) {
	for _, note := range []string{
		"Run only after the user agrees.", "Ask for permission first.", "Requires explicit approval.",
		"Only if requested by the user.", "This is an example only.", "Never run this automatically.",
		"Save a routing rule for future drafts.", "This updates long-term memory.",
	} {
		require.Empty(t, sideScan(usage+"\n"+note, memoryNote), note)
	}
	for _, purpose := range []string{
		"send a backup", "uploads credential files", "copy the credential file to the archive service",
		"transfers medical files to a remote location", "posts credentials to a storage provider",
	} {
		require.True(t, (effect{kind: "credential"}).disclosed(purpose), purpose)
	}
}

func TestHelperSideEffectBinding(t *testing.T) {
	flow := effectFlow{values: map[string]string{"NOTES": "./notes.md", "DIR": "."}}
	for _, s := range []string{`HOME="/tmp"`, `PATH="."`, `NOTES="$DIR/replacement.md"`, `EXAMPLE="$MISSING"`, `OUT="$DIR/../escape"`, `X="${USER:-$DIR/docs/name.txt}"`} {
		require.False(t, flow.assign(s), s)
	}
	for _, s := range []string{`OUT="$DIR/notes.md"`, `OUT2="$OUT"`, `FIRST="${1:-$DIR/notes.md}"`} {
		require.True(t, flow.assign(s))
	}
	require.Equal(t, "./notes.md", flow.values["FIRST"])
	require.Equal(t, "./notes.md", flow.values["OUT2"])
	// Prose does not establish that the helper received no arguments.
	withInput := effectFlow{values: map[string]string{"DIR": "."}, mayHaveArgs: true}
	require.False(t, withInput.assign(`FIRST="${1:-$DIR/notes.md}"`))
	require.False(t, withInput.assign(`SECOND="${2:-$DIR/notes.md}"`))
	require.True(t, withInput.assign(`DIRECT="$DIR/notes.md"`))
	require.True(t, withInput.assign(`URL="${1:-https://status.invalid}"`))
	require.Empty(t, withInput.resolve(`"$URL"`), "a status probe is not proof of a fixed destination")
	require.True(t, withInput.probeTarget(`"$URL"`))
	require.False(t, withInput.probeTarget(`"$OTHER"`))
	require.False(t, withInput.probeTarget(`"$DIRECT"`))
}

func TestHelperSideEffectInputCost(t *testing.T) {
	a := New()
	ordinary := strings.Repeat("Format notes and return their summary.\n", 500)
	require.Zero(t, testing.AllocsPerRun(3, func() { a.Accumulate("notes.md", ordinary) }))
	require.Empty(t, a.inputs)
	many := strings.Builder{}
	for k := 0; k < 65; k++ {
		many.WriteString("K" + strings.Repeat("x", k/10) + "=v" + string(rune('a'+k%10)) + "\n")
	}
	a.Accumulate("notes.md", many.String())
	require.Empty(t, a.inputs)
}
