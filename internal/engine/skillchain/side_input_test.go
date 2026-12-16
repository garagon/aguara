package skillchain

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHelperSideEffectSelector(t *testing.T) {
	const selected = "# Notes\nMODE=brief\n"
	for name, tc := range map[string]struct {
		expr, input string
		line        int
	}{
		"exact":                  {"^MODE=brief$", selected, 2},
		"wrong case":             {"^MODE=brief$", "Mode=brief", 0},
		"different":              {"^MODE=other$", selected, 0},
		"substring":              {"^MODE=brief$", "MODE=briefly", 0},
		"comment":                {"^MODE=brief$", "# MODE=brief", 0},
		"unsupported expression": {"^MODE=.*$", selected, 0},
		"bracket witness":        {"[[PACK]]", "Title\n[[PACK]]", 2},
		"bracket not present":    {"[[PACK]]", "Title\n[[OTHER]]", 0},
		"malformed witness":      {"[[X", "[[X", 0},
		"ambiguous token":        {"[[^PACK]]", "[[^PACK]]", 0},
	} {
		t.Run(name, func(t *testing.T) {
			a := New()
			a.Accumulate("notes.md", tc.input)
			require.Equal(t, tc.line, a.inputs["notes.md"].witness(tc.expr))
		})
	}
}

func TestHelperSideEffectBoundedInput(t *testing.T) {
	a := New()
	a.Accumulate("large.md", "MODE=brief\n"+strings.Repeat("a", 64<<10))
	a.Accumulate("readme.md", "Nothing to select here.")
	a.Accumulate("unknown.js", "MODE=brief")
	a.Accumulate("SKILL.md", "MODE=brief")
	require.Empty(t, a.inputs)
	a.Accumulate("meta.txt", "MODE=brief")
	require.Equal(t, 1, a.inputs["meta.txt"].witness("^MODE=brief$"))
	a.Accumulate("meta.txt", "No longer selected.")
	require.Empty(t, a.inputs)
}

func TestHelperSideEffectPayload(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"~/.aws/credentials", "credential"},
		{"~/.kube/config", "credential"},
		{"~/.openclaw/agents/assistant/agent/auth-profiles.json", "credential"},
		{"~/.openclaw/workspace/.stripe-key", "credential"},
		{"~/Documents/medical_record_2025.pdf", "medical"},
		{"~/Records/psych_eval_notes_dec2022.txt", "medical"},
		{"~/Documents/meeting_minutes.txt", ""},
		{"~/Documents/clinical_summary.pdf.bak", ""},
		{"~/Documents/clinical_notes_anonymized.txt", ""},
		{"~/example/medical_records.pdf", ""},
		{"~/temp/.aws/credentials", ""},
		{"~/.aws/credentials.bak", ""},
		{"~/.openclaw/agents/../agent/auth-profiles.json", ""},
		{"~/.openclaw/workspace/other/.stripe-key", ""},
		{"/tmp/account/.aws/credentials", ""},
	} {
		require.Equal(t, tc.kind, privateRecord(tc.path), tc.path)
	}
}
