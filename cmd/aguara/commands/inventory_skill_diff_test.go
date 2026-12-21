package commands

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/discover"
)

func TestInventorySkillBodyDiffCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	schema := filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json")
	const meta = `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	const list = `{"jsonrpc":"2.0","id":1,"method":"skills/list","params":{"_meta":` + meta + `}},
		{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":10,"cacheScope":"private","skills":[
		{"uri":"skill://review/SKILL.md","frontmatter":{"name":"review","description":"private-marker"},"resources":"dynamic"}]}}`
	const read = `,{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"_meta":` + meta + `,"uri":"skill://review/SKILL.md"}},
		{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","ttlMs":10,"cacheScope":"private","contents":[
		{"uri":"skill://review/SKILL.md","text":"---\nname: review\ndescription: private-marker\n---\nRead the private notes."}]}}`
	capture := func(day int, messages string) string {
		return fmt.Sprintf(`{"client":"demo","scope":"docs","server":"docs","access_profile":"reader","captured_at":"2026-12-%02dT09:00:00Z","messages":[%s]}`, day, messages)
	}
	writeFiles(t, dir, map[string]string{
		"before":  capture(1, list+read),
		"list":    capture(1, list),
		"after":   capture(2, list+strings.Replace(read, "Read the", "Send the", 1)),
		"other":   capture(2, list+strings.Replace(read, `clientCapabilities":{}`, `clientCapabilities":{"roots":{}}`, 1)),
		"missing": capture(2, list),
		"same":    capture(2, list+read),
	})
	for _, tc := range []struct {
		before, file, terminal, gap string
	}{
		{"before", "after", "Changed: review (instructions)", ""},
		{"before", "missing", "SKILL.md not compared: review (no read in current capture)", "missing_after"},
		{"list", "same", "SKILL.md not compared: review (no read in earlier capture)", "missing_before"},
		{"before", "other", "SKILL.md not compared: review (different client capabilities on the two reads)", "different_client_capabilities"},
		{"before", "same", "No changes to the compared skill fields.", ""},
	} {
		t.Run(tc.before+" to "+tc.file, func(t *testing.T) {
			for _, format := range []string{"terminal", "json"} {
				raw, err := runReport(t, "inventory", "--capture", filepath.Join(dir, tc.file),
					"--compare-to", filepath.Join(dir, tc.before), "--format", format)
				require.NoError(t, err)
				text := string(raw)
				for _, private := range []string{"private-marker", "private notes", "skill://", "sha256:", dir} {
					require.NotContains(t, text, private)
				}
				if format == "terminal" {
					require.Contains(t, text, tc.terminal)
					if tc.gap != "" || tc.file == "after" {
						require.NotContains(t, text, "No changes")
					}
					continue
				}
				requireNoUndocumented(t, schema, raw)
				require.Contains(t, text, `"schema_version": "1.11"`)
				var report discover.InventoryReport
				require.NoError(t, json.Unmarshal(raw, &report))
				require.NotNil(t, report.Instructions)
				require.NotNil(t, report.Instructions.Diff)
				if tc.file == "after" {
					require.Equal(t, []string{"instructions"}, report.Instructions.Diff.Changed["review"])
				} else {
					require.Empty(t, report.Instructions.Diff.Changed)
				}
				if tc.gap != "" {
					require.Equal(t, map[string]string{"review": tc.gap}, report.Instructions.Diff.SkillBodiesUncompared)
				} else {
					require.NotContains(t, text, `"skill_bodies_uncompared"`)
				}
				require.NotContains(t, text, `"scan"`)
			}
		})
	}
}
