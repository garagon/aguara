package commands

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryPromptMessagesCLI(t *testing.T) {
	dir := t.TempDir()
	const listing = `{"client":"demo","server":"docs","scope":"team","access_profile":"reader","captured_at":"2026-12-01T09:00:00Z","messages":[
		{"jsonrpc":"2.0","id":1,"method":"prompts/list"},
		{"jsonrpc":"2.0","id":1,"result":{"prompts":[{"name":"review"}]}}`
	const get = `,{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"review"}},
		{"jsonrpc":"2.0","id":2,"result":{"messages":[{"role":"user","content":{"type":"text","text":"private-marker"}}]}}`
	more := strings.Replace(get, `]`, `,{"role":"assistant","content":{"type":"resource_link","name":"never-print","uri":"docs://hidden-path/notes"}}]`, 1)
	less := strings.Replace(get, "private-marker", "", 1)
	current := strings.Replace(listing, "12-01", "12-02", 1)
	writeFiles(t, dir, map[string]string{
		"first":    listing + get + "]}",
		"more":     current + more + "]}",
		"same":     current + less + "]}",
		"missing":  current + "]}",
		"conflict": current + get + more + "]}",
	})
	for _, tc := range []struct{ file, line, gap string }{
		{"more", "Message 2: absent -> assistant / resource_link", ""},
		{"same", "No changes to the compared prompt fields.", ""},
		{"missing", "Prompt messages not compared: review (no read in current capture)", "missing_after"},
		{"conflict", "Prompt messages not compared: review (conflicting reads in current capture)", "ambiguous_after"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			args := []string{"inventory", "--capture", filepath.Join(dir, tc.file), "--compare-to", filepath.Join(dir, "first")}
			out, err := runReport(t, args...)
			require.NoError(t, err)
			raw, err := runReport(t, append(args, "--format", "json")...)
			require.NoError(t, err)
			for _, hidden := range []string{"private-marker", "never-print", "docs://", "hidden-path", "sha256:", dir} {
				require.NotContains(t, string(out)+string(raw), hidden)
			}
			require.Contains(t, string(out), tc.line)
			if tc.file != "same" {
				require.NotContains(t, string(out), "No changes")
			}
			requireNoUndocumented(t, filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json"), raw)
			var r struct {
				Instructions struct {
					Diff map[string]json.RawMessage `json:"diff"`
				} `json:"instructions"`
			}
			require.NoError(t, json.Unmarshal(raw, &r))
			diff := r.Instructions.Diff
			if tc.file == "more" {
				require.Contains(t, string(out), "Changed: review (messages.structure)")
				require.JSONEq(t, `{"review":{"before_count":1,"after_count":2,"first_difference":2,"after":{"role":"assistant","content_type":"resource_link"}}}`, string(diff["prompt_message_changes"]))
			} else {
				require.JSONEq(t, "{}", string(diff["changed"]))
				require.NotContains(t, diff, "prompt_message_changes")
			}
			if tc.gap != "" {
				require.JSONEq(t, `{"review":"`+tc.gap+`"}`, string(diff["prompt_messages_uncompared"]))
			} else {
				require.NotContains(t, diff, "prompt_messages_uncompared")
			}
		})
	}
}
