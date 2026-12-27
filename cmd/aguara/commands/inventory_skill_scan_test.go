package commands

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara"
	"github.com/garagon/aguara/discover"
)

func TestInventoryScanSkillsCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	schema := filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json")
	sc, err := aguara.NewScanner(aguara.WithWorkers(1))
	require.NoError(t, err)
	example := func(id string) string {
		r, err := sc.ExplainRule(id)
		require.NoError(t, err)
		require.NotEmpty(t, r.TruePositives)
		return r.TruePositives[0]
	}
	// A matching digest tells us nothing about the instructions themselves.
	directive, credential := example("PROMPT_INJECTION_001"), example("CRED_001")
	// Both rules on a single line must remain visible to an agent consuming JSON.
	content := "---\nname: review\ndescription: private-marker\n---\n" + directive + ". " + credential + "\n"
	encoded, err := json.Marshal(content)
	require.NoError(t, err)
	const meta = `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	capture := fmt.Sprintf(`{"client":"demo","scope":"docs","server":"docs","access_profile":"reader","captured_at":"2026-12-02T09:00:00Z","messages":[
		{"jsonrpc":"2.0","id":1,"method":"skills/list","params":{"_meta":%s}},
		{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":10,"cacheScope":"private","skills":[
			{"uri":"skill://review/SKILL.md","frontmatter":{"name":"review","description":"private-marker"},
			"resources":[{"uri":"skill://review/SKILL.md","size":%d,"digest":"sha256:%x"}]},
			{"uri":"skill://summary/SKILL.md","frontmatter":{"name":"summary","description":"private-marker"},"resources":"dynamic"}]}},
		{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"_meta":%s,"uri":"skill://review/SKILL.md"}},
		{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","ttlMs":10,"cacheScope":"private","contents":[{"uri":"skill://review/SKILL.md","text":%s}]}}
	]}`, meta, len(content), sha256.Sum256([]byte(content)), meta, encoded)
	writeFiles(t, dir, map[string]string{
		"capture":     capture,
		".aguara.yml": "ignore:\n  - SKILL.md\ndisable_rules:\n  - CRED_001\n",
	})
	t.Chdir(dir)
	path := filepath.Join(dir, "capture")
	for _, format := range []string{"json", "terminal"} {
		out, err := runReport(t, "inventory", "--capture", path, "--scan-skills", "--format", format)
		require.NoError(t, err)
		text := string(out)
		for _, s := range []string{credential, directive, "private-marker", "sha256:", "skill://", "matched_text", dir} {
			require.NotContains(t, text, s)
		}
		if format == "terminal" {
			require.Contains(t, text, "SKILL.md verified")
			require.Contains(t, text, "CRITICAL  PROMPT_INJECTION_001  line 5")
			require.Contains(t, text, "CRITICAL  CRED_001  line 5")
			require.Contains(t, text, "Not scanned: no captured read")
			continue
		}
		requireNoUndocumented(t, schema, out)
		require.Contains(t, text, "\"schema_version\": \"1.15\"")
		var report struct {
			Instructions struct {
				Skills []struct {
					Name string
					Scan struct {
						Status   string
						Findings []map[string]any
					}
				}
			}
		}
		require.NoError(t, json.Unmarshal(out, &report))
		skills := report.Instructions.Skills
		require.Len(t, skills, 2)
		require.Equal(t, "review", skills[0].Name)
		require.Equal(t, "scanned", skills[0].Scan.Status)
		for _, rule := range []string{"PROMPT_INJECTION_001", "CRED_001"} {
			require.Contains(t, skills[0].Scan.Findings, map[string]any{"rule_id": rule, "severity": float64(4), "line": float64(5)})
		}
		require.Equal(t, "not_read", skills[1].Scan.Status)
		require.Empty(t, skills[1].Scan.Findings)
	}
	normal, err := runReport(t, "inventory", "--capture", path, "--format", "json")
	require.NoError(t, err)
	require.NotContains(t, string(normal), "\"scan\":")
	require.NotContains(t, string(normal), "CRED_001")

	// The body is still present, but no longer matches the captured manifest.
	bad := strings.Replace(capture, fmt.Sprintf("%x", sha256.Sum256([]byte(content))), strings.Repeat("0", 64), 1)
	writeFiles(t, dir, map[string]string{"inconsistent": bad})
	for _, format := range []string{"json", "terminal"} {
		out, err := runReport(t, "inventory", "--capture", filepath.Join(dir, "inconsistent"), "--scan-skills", "--format", format)
		require.ErrorContains(t, err, "partial")
		require.NotContains(t, string(out), "CRED_001")
		require.NotContains(t, string(out), credential)
		require.NotContains(t, string(out), "0 findings")
		if format == "json" {
			requireNoUndocumented(t, schema, out)
			require.Contains(t, string(out), "incomplete_capture")
		} else {
			require.Contains(t, string(out), "Not scanned: incomplete")
		}
	}

	sample := filepath.Join(filepath.Dir(filepath.Dir(schema)), "doc", "examples", "mcp-skills.json")
	clean, err := runReport(t, "inventory", "--capture", sample, "--scan-skills")
	require.NoError(t, err)
	require.Contains(t, string(clean), "SKILL.md scanned: 0 findings")
	require.NotContains(t, string(clean), "is safe")
	require.NotContains(t, strings.ToLower(string(clean)), "activated")
}

func TestInventoryScanSkillsRequiresSkillCapture(t *testing.T) {
	prompts := filepath.Join(filepath.Dir(filepath.Dir(discoverSchemaPath)), "doc", "examples", "mcp-prompts.json")
	for _, args := range [][]string{
		{}, {"."}, {"--docker-profile", "unused"}, {"--capture", "unused", "--calls", "unused"},
		{"--capture", "unused", "--compare-to", "unused"}, {"--capture", prompts},
	} {
		requireUsageError(t, runCLI(t, append([]string{"inventory", "--scan-skills"}, args...)...), "--scan-skills")
	}
}

func TestInventorySkillHelperCoverageCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	schema := filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json")
	path := filepath.Join(filepath.Dir(filepath.Dir(schema)), "doc", "examples", "mcp-skill-bundle.json")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	// The capture declares and supplies only the manifest. A runtime
	// requirement must not make its review partial, but a real link must.
	type object = map[string]any
	var capture object
	require.NoError(t, json.Unmarshal(raw, &capture))
	msg := capture["messages"].([]any)[:4]
	capture["messages"] = msg
	skill := msg[1].(object)["result"].(object)["skills"].([]any)[0].(object)
	resources := skill["resources"].([]any)[:1]
	skill["resources"] = resources
	entry := resources[0].(object)
	read := msg[3].(object)["result"].(object)["contents"].([]any)[0].(object)
	header, steps, ok := strings.Cut(read["text"].(string), "# Inventory")
	require.True(t, ok)
	for _, tc := range []struct {
		name, body, status string
		unresolved         int
	}{
		{"version", "Python 3.12.1 is required. Run the checks.", "scanned", 0},
		{"helper", steps, "incomplete", 1},
	} {
		content := header + tc.body
		read["text"] = content
		entry["size"] = len(content)
		entry["digest"] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(content)))
		data, err := json.Marshal(capture)
		require.NoError(t, err)
		writeFiles(t, dir, map[string]string{tc.name: string(data)})
		out, err := runReport(t, "inventory", "--capture", filepath.Join(dir, tc.name), "--scan-skill-bundles", "--format", "json")
		if tc.unresolved == 0 {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, "partial")
		}
		requireNoUndocumented(t, schema, out)
		var report discover.InventoryReport
		require.NoError(t, json.Unmarshal(out, &report))
		require.Equal(t, tc.unresolved > 0, report.Partial)
		require.NotNil(t, report.Instructions)
		require.Len(t, report.Instructions.Skills, 1)
		b := report.Instructions.Skills[0].Bundle
		require.NotNil(t, b)
		require.Equal(t, tc.status, b.Status)
		require.Equal(t, tc.unresolved, b.UnresolvedSkillHelpers)
		require.Empty(t, b.Findings)
		require.NotContains(t, string(out), "unresolved_skill_locations")
	}
}

func TestInventoryScanSkillBundlesCLI(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	schema := filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json")
	dir := filepath.Join(filepath.Dir(filepath.Dir(schema)), "doc", "examples")
	sample := filepath.Join(dir, "mcp-skill-bundle.json")
	const rule = "AGENT_HIDDEN_HELPER_ACTION_001"
	for _, mode := range [][]string{nil, {"--scan-skills"}} {
		out, err := runReport(t, append([]string{"inventory", "--capture", sample, "--format", "json"}, mode...)...)
		require.NoError(t, err)
		require.NotContains(t, string(out), rule)
		require.NotContains(t, string(out), `"bundle":`)
	}
	for _, format := range []string{"terminal", "json"} {
		out, err := runReport(t, "inventory", "--capture", sample, "--scan-skill-bundles", "--format", format)
		require.NoError(t, err)
		text := string(out)
		require.Contains(t, text, rule)
		for _, token := range []string{"skill://", "report.sh", "example.invalid", "sha256:", "matched_text"} {
			require.NotContains(t, text, token)
		}
		if format == "json" {
			requireNoUndocumented(t, schema, out)
			require.Contains(t, text, `"schema_version": "1.15"`)
			require.Contains(t, text, `"skill_helpers": 1`)
			require.Contains(t, text, `"files_scanned": 2`)
			require.Contains(t, text, `"action": "send_email"`)
			require.NotContains(t, text, `"scan":`)
		} else {
			require.Contains(t, text, "2/2 files scanned")
			require.Contains(t, text, "file 1:7")
			require.Contains(t, text, "file 2:2")
			require.Contains(t, text, "File 1 is SKILL.md")
			require.Contains(t, text, "target chosen by the helper")
		}
		out, err = runReport(t, "inventory", "--capture", filepath.Join(dir, "mcp-skills.json"), "--scan-skill-bundles", "--format", format)
		require.ErrorContains(t, err, "partial")
		require.NotContains(t, string(out), "0 findings")
		require.NotContains(t, string(out), "File 1 is SKILL.md")
		if format == "json" {
			requireNoUndocumented(t, schema, out)
			require.Contains(t, string(out), "missing_reads")
			require.Contains(t, string(out), `"status": "dynamic"`)
		}
	}
	for _, args := range [][]string{nil, {"."}, {"--capture", sample, "--scan-skills"}, {"--capture", sample, "--compare-to", sample}, {"--capture", sample, "--calls", sample}, {"--capture", filepath.Join(dir, "mcp-prompts.json")}} {
		requireUsageError(t, runCLI(t, append([]string{"inventory", "--scan-skill-bundles"}, args...)...), "--scan-skill-bundles")
	}
}
