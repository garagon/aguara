package discover

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	privateNote = "private-marker"
	remoteRoot  = "skill://private-marker/review/SKILL.md"
	remoteText  = "---\r\nname: review\r\ndescription: private-marker\r\nmetadata:\r\n  team: docs\r\n---\r\nRead the notes.\r\n"
)

func instructionPair(method string, params, result object) string {
	p := object{"_meta": object{"io.modelcontextprotocol/protocolVersion": currentMCP, "io.modelcontextprotocol/clientCapabilities": object{}}}
	for k, v := range params {
		p[k] = v
	}
	r := object{"resultType": "complete"}
	if method != "prompts/get" {
		r["ttlMs"], r["cacheScope"] = 1000, "private"
	}
	for k, v := range result {
		r[k] = v
	}
	req, _ := json.Marshal(object{"jsonrpc": "2.0", "method": method, "id": 1, "params": p})
	res, _ := json.Marshal(object{"jsonrpc": "2.0", "id": 1, "result": r})
	return string(req) + "," + string(res)
}

func remoteFile(uri, text string) object {
	return object{"uri": uri, "size": len(text), "digest": fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(text)))}
}

func remoteEntry() object {
	return object{
		"uri":         remoteRoot,
		"frontmatter": object{"name": "review", "description": privateNote, "metadata": object{"team": "docs"}},
		"resources":   []object{remoteFile(remoteRoot, remoteText), remoteFile("skill://private-marker/review/notes.txt", "A note.")},
	}
}

func remoteList(entries ...object) string {
	return instructionPair("skills/list", nil, object{"skills": entries})
}

func remoteRead(uri, text string) string {
	return instructionPair("resources/read", object{"uri": uri}, object{"contents": []object{{"uri": uri, "text": text}}})
}

func instructionReport(t *testing.T, body, before string, issues ...string) object {
	t.Helper()
	old := ""
	if before != "" {
		old = saveCapture(t, before)
	}
	report, err := InventoryCapture(t.Context(), saveCapture(t, body), old)
	require.NoError(t, err)
	require.Equal(t, len(issues) > 0, report.Partial)
	require.Equal(t, "capture", report.Scope)
	require.Empty(t, report.Sources)
	require.Nil(t, report.Observed)
	require.Nil(t, report.Advertised)
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	for _, hidden := range []string{privateNote, "skill://", "sha256:", "notes.txt", "never-print", "Read the notes", "mcpServers"} {
		require.NotContains(t, string(raw), hidden)
	}
	var out struct {
		Instructions object `json:"instructions"`
	}
	require.NoError(t, json.Unmarshal(raw, &out))
	require.NotNil(t, out.Instructions)
	for _, issue := range issues {
		require.Contains(t, out.Instructions["issues"], issue)
	}
	if len(issues) > 0 || old == "" {
		require.NotContains(t, out.Instructions, "diff")
	}
	return out.Instructions
}

func TestInventoryInstructionsPrompts(t *testing.T) {
	p := object{"name": "review", "arguments": []object{{"name": "private-marker", "required": true}, {"name": "optional"}}, "description": privateNote}
	disco := instructionPair("server/discover", nil, object{"supportedVersions": []string{currentMCP}, "capabilities": object{"prompts": object{}}})
	first := instructionPair("prompts/list", nil, object{"prompts": []object{p}, "nextCursor": ""})
	last := instructionPair("prompts/list", object{"cursor": ""}, object{"prompts": []object{{"name": "ask"}}})
	get := instructionPair("prompts/get", object{"name": "ask"}, object{"messages": []object{{"role": "user", "content": object{"type": "text", "text": privateNote}}}})
	r := instructionReport(t, captureJSON(disco, first, last, get), "")
	require.Equal(t, "prompts", r["kind"])
	require.Equal(t, float64(2), r["pages"])
	require.Equal(t, []any{object{"name": "ask", "arguments": float64(0), "required": float64(0)}, object{"name": "review", "arguments": float64(2), "required": float64(1)}}, r["prompts"])
	require.Equal(t, []any{"ask"}, r["received_prompts"])
	r = instructionReport(t, captureJSON(get), "")
	require.Zero(t, r["pages"])
	require.Empty(t, r["prompts"])
	require.Equal(t, []any{"ask"}, r["received_prompts"])
	legacy := captureJSON(`{"jsonrpc":"2.0","id":"1","method":"prompts/list"}`, `{"jsonrpc":"2.0","id":"1","result":{"prompts":[]}}`)
	r = instructionReport(t, legacy, "")
	require.Equal(t, float64(1), r["pages"])
	require.Empty(t, r["prompts"])
	require.NotContains(t, r, "protocol_version")
}

func TestInventoryInstructionsSkills(t *testing.T) {
	caps := object{"resources": object{}, "extensions": object{"io.modelcontextprotocol/skills": object{}}}
	disco := instructionPair("server/discover", nil, object{"supportedVersions": []string{currentMCP}, "capabilities": caps})
	entry := remoteEntry()
	list := remoteList(entry)
	read := remoteRead(remoteRoot, remoteText)
	file := "skill://private-marker/review/notes.txt"
	blob := instructionPair("resources/read", object{"uri": file}, object{"contents": []object{{"uri": file, "blob": base64.StdEncoding.EncodeToString([]byte("A note."))}}})
	dynamic := remoteEntry()
	dynamic["resources"] = "dynamic"
	for _, tc := range []struct {
		name, body, status string
		declared, verified int
		listed             bool
	}{
		{"list only", captureJSON(disco, list), "not_read", 2, 0, true},
		{"root only", captureJSON(list, read), "verified", 2, 1, true},
		{"direct", captureJSON(instructionPair("skills/get", object{"uri": remoteRoot}, object{"skill": entry}), read), "verified", 2, 1, false},
		{"support only", captureJSON(list, blob), "not_read", 2, 1, true},
		{"repeat", captureJSON(list, blob, blob, read), "verified", 2, 2, true},
		{"dynamic", captureJSON(remoteList(dynamic), read), "frontmatter_only", 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := instructionReport(t, tc.body, "")
			require.Equal(t, "skills", r["kind"])
			require.Len(t, r["skills"], 1)
			s := r["skills"].([]any)[0].(object)
			require.Equal(t, "review", s["name"])
			require.Equal(t, tc.listed, s["listed"])
			require.Equal(t, tc.status, s["entry_status"])
			require.Equal(t, float64(tc.verified), s["verified_files"])
			if tc.declared == 0 {
				require.Equal(t, true, s["dynamic"])
				require.NotContains(t, s, "declared_files")
			} else {
				require.Equal(t, float64(tc.declared), s["declared_files"])
			}
		})
	}
}

func TestInventoryInstructionsMessageShapes(t *testing.T) {
	get := func(params, block object) string {
		return instructionPair("prompts/get", params, object{"messages": []object{{"role": "assistant", "content": block}}})
	}
	params := object{"name": "ask"}
	for _, block := range []object{
		{"type": "text", "text": ""},
		{"type": "image", "data": "", "mimeType": "image/png"},
		{"type": "audio", "data": "", "mimeType": "audio/wav"},
		{"type": "resource_link", "name": privateNote, "uri": remoteRoot},
		{"type": "resource", "resource": object{"uri": remoteRoot, "text": privateNote}},
		{"type": "resource", "resource": object{"uri": remoteRoot, "blob": ""}},
	} {
		r := instructionReport(t, captureJSON(get(params, block), get(params, block)), "")
		require.Equal(t, []any{"ask"}, r["received_prompts"])
	}
	for _, block := range []object{
		{"type": "text"}, {"type": "image", "mimeType": "image/png"}, {"type": "resource_link"},
		{"type": "resource", "resource": object{"uri": remoteRoot, "text": privateNote, "blob": false}},
		{"type": "tool_result", "tool": "ask"},
	} {
		r := instructionReport(t, captureJSON(get(params, block)), "", "invalid_prompt_result")
		require.NotContains(t, r, "received_prompts")
	}
	withInput := object{"name": "ask", "inputResponses": object{"id": privateNote}}
	instructionReport(t, captureJSON(get(withInput, object{"type": "text", "text": ""})), "", "unexpected_arguments")
}

func TestInventoryInstructionsProtocol(t *testing.T) {
	first := instructionPair("skills/list", nil, object{"skills": []object{}, "nextCursor": privateNote})
	entry := remoteEntry()
	second := instructionPair("skills/list", object{"cursor": privateNote}, object{"skills": []object{entry}})
	require.Equal(t, float64(2), instructionReport(t, captureJSON(first, second), "")["pages"])
	instructionReport(t, captureJSON(first, remoteRead(remoteRoot, remoteText)), "", "missing_page")
	instructionReport(t, captureJSON(`{"id":1,"jsonrpc":"2.0","method":"skills/list"},{"id":1,"jsonrpc":"2.0","result":{"skills":[]}}`), "", "unsupported_protocol")
	instructionReport(t, captureJSON(remoteList(entry), `{"jsonrpc":"2.0","method":"notifications/skills/list_changed"}`), "", "list_changed")
	for _, caps := range []object{{"resources": object{}}, {"extensions": object{"io.modelcontextprotocol/skills": object{}}}} {
		disco := instructionPair("server/discover", nil, object{"supportedVersions": []string{currentMCP}, "capabilities": caps})
		instructionReport(t, captureJSON(disco, remoteList(entry)), "", "capability_mismatch")
	}
	for _, name := range []string{"..", "Docs", "reviews--a", "a.b", "-private", strings.Repeat("a", 65)} {
		m := object{"uri": "skill://" + name + "/SKILL.md", "frontmatter": object{"name": name, "description": privateNote}, "resources": "dynamic"}
		instructionReport(t, captureJSON(remoteList(m)), "", "invalid_skill")
	}
}

func TestInventoryInstructionsInvalid(t *testing.T) {
	e := remoteEntry()
	list := remoteList(e)
	read := remoteRead(remoteRoot, remoteText)
	entryWith := func(k string, value any) string { m := remoteEntry(); m[k] = value; return remoteList(m) }
	prompt := func(rows ...object) string { return instructionPair("prompts/list", nil, object{"prompts": rows}) }
	p := object{"name": "review"}
	page := instructionPair("prompts/list", nil, object{"prompts": []object{p}, "nextCursor": "private-marker"})
	const promptRequest = `{"id":1,"jsonrpc":"2.0","method":"prompts/list"}`
	notHex := remoteFile(remoteRoot, remoteText)
	notHex["digest"] = "sha256:" + strings.Repeat("g", 64)
	bad := object{"uri": remoteRoot, "frontmatter": e["frontmatter"], "resources": []object{remoteFile(remoteRoot, remoteText), remoteFile(remoteRoot, remoteText)}}
	for _, tc := range []struct{ name, raw, issue string }{
		{"duplicate prompt", prompt(p, p), "duplicate_prompt"},
		{"unsafe name", prompt(object{"name": "bad/name"}), "invalid_prompt"},
		{"unsafe lookup", instructionPair("prompts/get", object{"name": "bad/name"}, nil), "invalid_prompt"},
		{"invalid arguments", prompt(object{"name": "review", "arguments": true}), "invalid_prompt"},
		{"bad argument", prompt(object{"name": "read", "arguments": []object{{"name": "x", "required": "true"}}}), "invalid_prompt"},
		{"duplicate argument", prompt(object{"name": "read", "arguments": []object{{"name": "x"}, {"name": "x"}}}), "invalid_prompt"},
		{"wrong type", strings.Replace(prompt(p), `"id":1`, `"id":"1"`, 1), "invalid_response"},
		{"fractional id", strings.ReplaceAll(prompt(p), `"id":1`, `"id":1.5`), "invalid_request"},
		{"orphan", read, "unbound_resource"},
		{"rpc error", promptRequest + `,{"id":1,"jsonrpc":"2.0","error":{"message":"private-marker","code":-1}}`, "rpc_error"},
		{"input required", instructionPair("prompts/get", p, object{"resultType": "input_required"}), "input_required"},
		{"no prompt", instructionPair("prompts/get", p, object{"tools": []object{}}), "invalid_prompt_result"},
		{"unredacted arguments", instructionPair("prompts/get", object{"name": "review", "arguments": object{"secret": privateNote}}, object{"messages": []object{}}), "unexpected_arguments"},
		{"missing page", page, "missing_page"},
		{"null cursor", instructionPair("prompts/list", nil, object{"prompts": []object{}, "nextCursor": nil}), "invalid_cursor"},
		{"change during listing", promptRequest + `,{"jsonrpc":"2.0","method":"notifications/prompts/list_changed"}`, "list_changed"},
		{"cursor skipped", page + "," + prompt(p), "cursor_mismatch"},
		{"cursor loop", page + "," + instructionPair("prompts/list", object{"cursor": privateNote}, object{"prompts": []object{}, "nextCursor": privateNote}), "cursor_loop"},
		{"changed list", prompt(p) + `,{"jsonrpc":"2.0","method":"notifications/prompts/list_changed"}`, "list_changed"},
		{"wrong family", prompt(p) + "," + list, "unexpected_message"},
		{"no client caps", strings.Replace(prompt(p), "clientCapabilities", "unknown", 1), "invalid_request_meta"},
		{"wrong capability", instructionPair("server/discover", nil, object{"capabilities": object{"tools": object{}}, "supportedVersions": []string{currentMCP}}) + "," + list, "capability_mismatch"},
		{"bad cache", strings.Replace(list, "private\"", "unknown\"", 1), "invalid_cache_metadata"},
		{"duplicate URI", remoteList(e, e), "duplicate_skill"},
		{"missing root", entryWith("resources", []object{remoteFile("skill://private-marker/review/notes.txt", "A note.")}), "incomplete_manifest"},
		{"no manifest", entryWith("resources", nil), "invalid_manifest"},
		{"invalid hash", entryWith("resources", []object{notHex}), "invalid_manifest"},
		{"no contents", list + "," + instructionPair("resources/read", object{"uri": remoteRoot}, object{"contents": []object{}}), "invalid_resource"},
		{"duplicate resource", remoteList(bad), "ambiguous_resource"},
		{"wrong root", instructionPair("skills/get", object{"uri": "skill://private-marker/other/SKILL.md"}, object{"skill": e}), "resource_mismatch"},
		{"malformed digest", strings.Replace(list, "sha256:", "other:", 1), "invalid_manifest"},
		{"non URI", entryWith("uri", "/review/SKILL.md"), "invalid_skill"},
		{"different content", list + "," + remoteRead(remoteRoot, strings.Replace(remoteText, "notes", "pages", 1)), "digest_mismatch"},
		{"size", list + "," + remoteRead(remoteRoot, remoteText+"!"), "size_mismatch"},
		{"metadata", entryWith("frontmatter", object{"name": "review", "description": privateNote}) + "," + read, "frontmatter_mismatch"},
		{"other skill", list + "," + remoteRead("skill://other/SKILL.md", remoteText), "unbound_resource"},
		{"reply URI", list + "," + strings.Replace(read, remoteRoot, "skill://other/SKILL.md", 1), "resource_mismatch"},
		{"text and blob", list + "," + strings.Replace(read, `"text":`, `"blob":"AA==","text":`, 1), "invalid_resource"},
		{"bad base64", list + "," + strings.Replace(read, `"text":`, `"blob":`, 1), "invalid_resource"},
		{"wrong method", list + "," + prompt(p), "unexpected_message"},
	} {
		t.Run(tc.name, func(t *testing.T) { instructionReport(t, captureJSON(tc.raw), "", tc.issue) })
	}
}

func TestInventoryInstructionsCompare(t *testing.T) {
	later := func(msgs ...string) string { return strings.Replace(captureJSON(msgs...), "10-01", "10-02", 1) }
	prompts := func(rows ...object) string { return instructionPair("prompts/list", nil, object{"prompts": rows}) }
	empty := instructionPair("prompts/list", nil, object{"prompts": []object{}})
	one := object{"name": "review", "description": privateNote}
	two := object{"name": "review", "description": "never-print", "arguments": []object{{"name": privateNote}}}
	old := captureJSON(prompts(one, object{"name": "legacy"}))
	now := later(prompts(two, object{"name": "brief"}))
	r := instructionReport(t, now, old)
	d := r["diff"].(object)
	require.Equal(t, []any{"brief"}, d["added"])
	require.Equal(t, []any{"legacy"}, d["removed"])
	require.Equal(t, object{"review": []any{"description", "arguments"}}, d["changed"])
	require.Empty(t, instructionReport(t, later(prompts(one)), captureJSON(prompts(one)))["diff"].(object)["changed"])
	require.Len(t, instructionReport(t, later(empty), old)["diff"].(object)["removed"], 2)
	instructionReport(t, now, now, "capture_order")
	instructionReport(t, now, strings.Replace(old, "reader", "editor", 1), "context_mismatch")
	instructionReport(t, now, strings.Replace(old, "wiki", "web", 1), "context_mismatch")
	instructionReport(t, now, captureJSON(prompts(one, one)), "partial_baseline")
	instructionReport(t, now, captureJSON(listRequest, firstResult), "catalog_kind_mismatch")
	instructionReport(t, now, captureJSON(remoteList(remoteEntry())), "catalog_kind_mismatch")
	instructionReport(t, later(instructionPair("prompts/list", nil, object{"nextCursor": "", "prompts": []object{}})), old, "missing_page")
	get := instructionPair("prompts/get", object{"name": "review"}, object{"messages": []object{{"role": "user", "content": object{"type": "text", "text": "never-print"}}}})
	instructionReport(t, later(get), old, "listing_required")
	instructionReport(t, now, captureJSON(get), "listing_required")
	tools, err := InventoryCapture(t.Context(), saveCapture(t, later(listRequest, firstResult)), saveCapture(t, old))
	require.NoError(t, err)
	require.True(t, tools.Partial)
	require.Nil(t, tools.Advertised.Diff)
	// Even a matching context and timestamp do not make prompts a list of tools.
	export := saveCapture(t, callWindow(callRequest(1, "1", "review"), callResponse(1, "1", "returned")))
	joined, err := InventoryCalls(t.Context(), export, saveCapture(t, strings.Replace(old, `"messages":`, `"transport":"stdio","messages":`, 1)))
	require.NoError(t, err)
	require.True(t, joined.Partial)
	require.Nil(t, joined.Observed.Catalog)
	require.True(t, joined.Observed.CatalogWithheld)
	require.Contains(t, joined.Observed.Issues, "catalog_kind_mismatch")
}

func TestInventoryInstructionsSkillIdentity(t *testing.T) {
	orig := remoteEntry()
	before := captureJSON(remoteList(orig))
	compare := func(entry object) object {
		t.Helper()
		body := strings.Replace(captureJSON(remoteList(entry)), "10-01", "10-02", 1)
		return instructionReport(t, body, before)["diff"].(object)["changed"].(object)
	}
	m := remoteEntry()
	files := m["resources"].([]object)
	files[0], files[1] = files[1], files[0]
	require.Empty(t, compare(m), "manifest order has no significance")
	files[0] = remoteFile("skill://private-marker/review/notes.txt", "different")
	require.Equal(t, object{"review": []any{"manifest"}}, compare(m))
	m = remoteEntry()
	m["frontmatter"].(object)["description"] = "never-print"
	require.Equal(t, object{"review": []any{"frontmatter"}}, compare(m))
	second := remoteEntry()
	uri := "https://private-marker.invalid/review/SKILL.md"
	second["uri"] = uri
	second["resources"] = []object{remoteFile(uri, remoteText)}
	get := func(e object) string {
		return instructionPair("skills/get", object{"uri": e["uri"]}, object{"skill": e})
	}
	require.Len(t, instructionReport(t, captureJSON(get(orig), get(orig)), "")["skills"], 1)
	for _, pair := range []string{remoteList(orig, second), remoteList(orig) + "," + get(second), get(orig) + "," + get(second)} {
		r := instructionReport(t, captureJSON(pair, remoteRead(uri, remoteText)), "", "ambiguous_name")
		require.Len(t, r["skills"], 2)
		var states []any
		for _, row := range r["skills"].([]any) {
			states = append(states, row.(object)["entry_status"])
		}
		require.ElementsMatch(t, []any{"verified", "not_read"}, states)
	}
	require.Contains(t, compare(second)["review"], "uri")
}

func TestInventoryInstructionsIntegrity(t *testing.T) {
	for _, tc := range []struct{ name, text, issue string }{
		{"frontmatter at start", "notes\n" + remoteText, "invalid_frontmatter"},
		{"YAML duplicate", strings.Replace(remoteText, "name: review", "name: other\nname: review", 1), "invalid_frontmatter"},
		{"YAML alias", strings.Replace(remoteText, "name: review", "name: &x review\nextra: *x", 1), "invalid_frontmatter"},
		{"other name", strings.Replace(remoteText, "name: review", "name: other", 1), "frontmatter_mismatch"},
		{"nested metadata", strings.Replace(remoteText, "team: docs", "team: changed", 1), "frontmatter_mismatch"},
		{"missing close", "---\nname: review\n", "invalid_frontmatter"},
		{"large header", "---\n#" + strings.Repeat("x", 65536) + "\n" + remoteText[5:], "invalid_frontmatter"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := remoteEntry()
			entry["resources"] = []object{remoteFile(remoteRoot, tc.text)}
			r := instructionReport(t, captureJSON(remoteList(entry), remoteRead(remoteRoot, tc.text)), "", tc.issue)
			row := r["skills"].([]any)[0].(object)
			require.NotEqual(t, "verified", row["entry_status"])
			require.Zero(t, row["verified_files"])
		})
	}
}

func TestInventoryInstructionsNumericFields(t *testing.T) {
	const text = "---\nname: review\ndescription: private-marker\nextra: [1.0, 9007199254740993]\n---\n"
	entry := func(a, b any) object {
		e := remoteEntry()
		e["resources"] = []object{remoteFile(remoteRoot, text)}
		e["frontmatter"] = object{"name": "review", "description": privateNote, "extra": []any{a, b}}
		return e
	}
	const large = int64(9007199254740993)
	first := captureJSON(remoteList(entry(1, large)))
	next := captureJSON(remoteList(entry(json.Number("1.00"), large)), remoteRead(remoteRoot, text))
	r := instructionReport(t, strings.Replace(next, "10-01", "10-02", 1), first)
	require.Empty(t, r["diff"].(object)["changed"])
	for _, e := range []object{entry("1", large), entry(1, large-1), entry(json.Number("1.00000000000000001"), large)} {
		instructionReport(t, captureJSON(remoteList(e), remoteRead(remoteRoot, text)), "", "frontmatter_mismatch")
	}
	precise := strings.Replace(text, "1.0", "1.00000000000000001", 1)
	e := entry(1, large)
	e["resources"] = []object{remoteFile(remoteRoot, precise)}
	instructionReport(t, captureJSON(remoteList(e), remoteRead(remoteRoot, precise)), "", "frontmatter_mismatch")
	e = entry(json.Number("1e999999999999"), large)
	instructionReport(t, captureJSON(remoteList(e)), "", "invalid_skill")
}

func TestInventoryInstructionsSkillBoundaries(t *testing.T) {
	const child = "skill://private-marker/review/check/SKILL.md"
	const text = "---\nname: check\ndescription: private-marker\n---\n"
	file := remoteFile(child, text)
	parent := remoteEntry()
	parent["resources"] = []object{remoteFile(remoteRoot, remoteText), file}
	// The same resource can legitimately appear in the parent and child
	// manifests. Each claim has to be checked against its own metadata.
	nested := object{"uri": child, "frontmatter": object{"name": "check", "description": privateNote}, "resources": []object{file}}
	r := instructionReport(t, captureJSON(remoteList(parent, nested), remoteRead(child, text)), "")
	rows := r["skills"].([]any)
	require.Len(t, rows, 2)
	require.Equal(t, "verified", rows[0].(object)["entry_status"])
	require.Equal(t, "not_read", rows[1].(object)["entry_status"])
	require.Equal(t, float64(1), rows[1].(object)["verified_files"])
	for _, uri := range []string{"skill://other/review/notes.txt", "skill://private-marker/reviewer/file", "skill://private-marker/review/%2e%2e/file", "skill://private-marker/review/file%2f.."} {
		m := remoteEntry()
		m["resources"] = []object{remoteFile(remoteRoot, remoteText), remoteFile(uri, "A note.")}
		instructionReport(t, captureJSON(remoteList(m)), "", "invalid_manifest")
	}
	invalid := remoteEntry()
	invalid["frontmatter"].(object)["name"] = "other"
	instructionReport(t, captureJSON(remoteList(invalid)), "", "invalid_skill")
	// Replaying a read must not hide contradictory bytes.
	r = instructionReport(t, captureJSON(remoteList(parent), remoteRead(remoteRoot, remoteText), remoteRead(remoteRoot, remoteText+"!")), "", "size_mismatch")
	require.Zero(t, r["skills"].([]any)[0].(object)["verified_files"])
	require.Equal(t, "unverified", r["skills"].([]any)[0].(object)["entry_status"])
}

func TestInventoryInstructionsLookupIsNotAListing(t *testing.T) {
	list := remoteList(remoteEntry())
	get := func(e object) string {
		return instructionPair("skills/get", object{"uri": e["uri"]}, object{"skill": e})
	}
	other := object{"uri": "skill://check/SKILL.md", "frontmatter": object{"name": "check", "description": privateNote}, "resources": "dynamic"}
	now := strings.Replace(captureJSON(list, get(remoteEntry()), get(other)), "10-01", "10-02", 1)
	r := instructionReport(t, now, captureJSON(list))
	require.Len(t, r["skills"], 2)
	require.Empty(t, r["diff"].(object)["added"])
	changed := remoteEntry()
	changed["resources"] = "dynamic"
	r = instructionReport(t, captureJSON(list, get(changed), remoteRead(remoteRoot, remoteText)), "", "entry_changed")
	require.Zero(t, r["skills"].([]any)[0].(object)["verified_files"])
	require.Equal(t, "unverified", r["skills"].([]any)[0].(object)["entry_status"])
}

func TestInventoryInstructionsRepeatRead(t *testing.T) {
	good := remoteRead(remoteRoot, remoteText)
	bad := instructionPair("resources/read", object{"uri": remoteRoot}, object{"contents": []object{{"uri": remoteRoot, "blob": "not base64"}}})
	for _, pair := range [][]string{{good, bad}, {bad, good}} {
		r := instructionReport(t, captureJSON(remoteList(remoteEntry()), pair[0], pair[1]), "", "invalid_resource")
		s := r["skills"].([]any)[0].(object)
		require.Zero(t, s["verified_files"])
		require.Equal(t, "unverified", s["entry_status"])
	}
}

func TestInventoryInstructionsPromptOrdering(t *testing.T) {
	list := func(args ...object) string {
		return captureJSON(instructionPair("prompts/list", nil, object{"prompts": []object{{"name": "review", "arguments": args}}}))
	}
	arg := object{"name": "topic", "required": true}
	old := list(arg, object{"name": "a"})
	current := strings.Replace(list(object{"name": "a", "required": false}, arg), "10-01", "10-02", 1)
	require.Empty(t, instructionReport(t, current, old)["diff"].(object)["changed"])
	instructionReport(t, current, strings.Replace(old, "00+01:00", "00.0000000001+01:00", 1), "catalog_time_uncertain")
}

func TestInventoryInstructionsBounds(t *testing.T) {
	entry := remoteEntry()
	files := []object{remoteFile(remoteRoot, remoteText)}
	for i := 0; i < 511; i++ {
		files = append(files, remoteFile(fmt.Sprintf("skill://private-marker/review/%d", i), ""))
	}
	entry["resources"] = files
	files[1]["size"] = 16<<20 - len(remoteText)
	r := instructionReport(t, captureJSON(remoteList(entry)), "")
	require.Equal(t, float64(512), r["skills"].([]any)[0].(object)["declared_files"])
	files[1]["size"] = 16 << 20
	instructionReport(t, captureJSON(remoteList(entry)), "", "manifest_limit")
	files[1]["size"] = 0
	entry["resources"] = append(files, remoteFile("skill://private-marker/review/extra", ""))
	instructionReport(t, captureJSON(remoteList(entry)), "", "manifest_limit")
}
