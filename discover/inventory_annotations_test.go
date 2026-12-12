package discover

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func toolCapture(t *testing.T, annotations string, later bool) string {
	t.Helper()
	result := firstResult
	if annotations != "" {
		result = strings.Replace(result, `"name":`, `"annotations":`+annotations+`,"name":`, 1)
	}
	body := captureJSON(listRequest, result)
	if later {
		body = strings.Replace(body, "2026-10-01", "2026-10-02", 1)
	}
	return saveCapture(t, body)
}

func TestInventoryEquivalentAnnotations(t *testing.T) {
	const readOnly = `{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}`
	for _, tc := range []struct{ name, before, after string }{
		{"SDK upgrade", readOnly, `{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}`},
		{"omitted object", "", `{}`},
		{"explicit defaults", "", `{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":true}`},
		{"read only both times", readOnly, `{"readOnlyHint":true,"destructiveHint":true,"idempotentHint":true,"openWorldHint":false}`},
		{"default removed", `{"title":"private-marker","openWorldHint":true}`, `{"title":"private-marker"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := InventoryCapture(t.Context(), toolCapture(t, tc.after, true), toolCapture(t, tc.before, false))
			require.NoError(t, err)
			require.False(t, report.Partial)
			diff := report.Advertised.Diff
			require.NotNil(t, diff)
			require.Empty(t, diff.Changed)
			require.Equal(t, []string{"search"}, diff.EquivalentAnnotations)
			require.Empty(t, diff.HintChanges)
			b, err := json.Marshal(diff)
			require.NoError(t, err)
			require.NotContains(t, string(b), "private-marker")
		})
	}
}

func TestInventoryChangedAnnotations(t *testing.T) {
	for _, tc := range []struct{ name, before, after, hint string }{
		{"read only withdrawn", `{"readOnlyHint":true}`, "", "readOnlyHint"},
		{"read only added", `{}`, `{"readOnlyHint":true}`, "readOnlyHint"},
		{"destructive", `{"destructiveHint":false}`, `{"destructiveHint":true}`, "destructiveHint"},
		{"idempotent", `{"idempotentHint":true}`, `{}`, "idempotentHint"},
		{"open world also applies to reads", `{"readOnlyHint":true,"openWorldHint":false}`, `{"readOnlyHint":true}`, "openWorldHint"},
		{"unknown extension", `{}`, `{"private-marker":{"idempotentHint":false}}`, ""},
		{"title and default", `{"title":"private-marker"}`, `{"title":"new-private-marker","idempotentHint":false}`, ""},
		{"case sensitive", `{}`, `{"ReadOnlyHint":false}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := InventoryCapture(t.Context(), toolCapture(t, tc.after, true), toolCapture(t, tc.before, false))
			require.NoError(t, err)
			require.False(t, report.Partial)
			diff := report.Advertised.Diff
			require.NotNil(t, diff)
			require.Equal(t, []string{"annotations"}, diff.Changed["search"])
			b, err := json.Marshal(diff)
			require.NoError(t, err)
			require.NotContains(t, string(b), "private-marker")
			require.Empty(t, diff.EquivalentAnnotations)
			if tc.hint != "" {
				require.NotEmpty(t, diff.HintChanges["search"])
				require.Equal(t, tc.hint, diff.HintChanges["search"][0].Hint)
			} else {
				require.Empty(t, diff.HintChanges)
			}
		})
	}
}

func TestInventoryReadOnlyTransition(t *testing.T) {
	const from = `"name":"query"`
	capture := func(annotations, date string) string {
		t.Helper()
		result := strings.Replace(modernResult, from, from+`,"annotations":`+annotations, 1)
		return saveCapture(t, strings.Replace(captureHTTP(modernRequest, result), "10-01", date, 1))
	}
	before := capture(`{"readOnlyHint":true,"destructiveHint":false}`, "10-01")
	after := capture(`{"destructiveHint":false}`, "10-02")
	report, err := InventoryCapture(t.Context(), after, before)
	require.NoError(t, err)
	require.False(t, report.Partial)
	diff := report.Advertised.Diff
	require.NotNil(t, diff)
	require.Equal(t, []ToolHintChange{
		{Hint: "readOnlyHint", Before: "true", After: "default_false"},
		{Hint: "destructiveHint", Before: "not_applicable", After: "false"},
		{Hint: "idempotentHint", Before: "not_applicable", After: "default_false"},
	}, diff.HintChanges["query"])
	require.Empty(t, diff.EquivalentAnnotations)

	invalid := capture(`{"readOnlyHint":null}`, "09-30")
	report, err = InventoryCapture(t.Context(), after, invalid)
	require.NoError(t, err)
	require.True(t, report.Partial)
	require.Contains(t, report.Advertised.Issues, "partial_baseline")
	require.Nil(t, report.Advertised.Diff)
}

func TestInventoryInvalidAnnotations(t *testing.T) {
	for _, bad := range []string{`{"readOnlyHint":"false"}`, `{"destructiveHint":null}`, `{"idempotentHint":0}`, `{"openWorldHint":[]}`, `{"title":false}`} {
		report, err := InventoryCapture(t.Context(), toolCapture(t, bad, true), toolCapture(t, "", false))
		require.NoError(t, err)
		require.True(t, report.Partial, bad)
		require.Contains(t, report.Advertised.Issues, "invalid_tool")
		require.Nil(t, report.Advertised.Diff)
	}
}

// Every hint is absent, false or true. Compare all 81 x 81 pairs without
// file I/O. The reference uses the protocol defaults, not the parser's table.
func TestInventoryHintMatrix(t *testing.T) {
	type variant struct {
		input  toolAnnotations
		states [4]string
	}
	keys := [...]string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
	var cases []variant
	for n := 0; n < 81; n++ {
		fields := object{}
		states := [4]string{"default_false", "default_true", "default_false", "default_true"}
		digits := n
		for i, key := range keys {
			switch digits % 3 {
			case 1:
				fields[key], states[i] = false, "false"
			case 2:
				fields[key], states[i] = true, "true"
			}
			digits /= 3
		}
		if fields["readOnlyHint"] == true {
			states[1], states[2] = "not_applicable", "not_applicable"
		}
		var input toolAnnotations
		require.True(t, input.takeHints(fields))
		require.Empty(t, fields)
		cases = append(cases, variant{input, states})
	}
	meaning := map[string]int{"default_false": 0, "false": 0, "default_true": 1, "true": 1, "not_applicable": 2}
	for i, a := range cases {
		for j, b := range cases {
			var diff CatalogDiff
			changed := diff.annotationsChanged("test", a.input, b.input, false)
			var want []ToolHintChange
			for k, key := range keys {
				if meaning[a.states[k]] != meaning[b.states[k]] {
					want = append(want, ToolHintChange{key, a.states[k], b.states[k]})
				}
			}
			equivalent := i != j && len(want) == 0
			if changed != (len(want) > 0) || (len(diff.EquivalentAnnotations) > 0) != equivalent ||
				!slices.Equal(diff.HintChanges["test"], want) {
				t.Fatalf("%v -> %v: expected %v, got %+v", a.states, b.states, want, diff)
			}
		}
	}
}
