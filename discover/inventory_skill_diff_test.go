package discover

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventorySkillBodyDiff(t *testing.T) {
	dynamic := remoteEntry()
	dynamic["resources"] = "dynamic"
	list := remoteList(dynamic)
	read := remoteRead(remoteRoot, remoteText)
	edited := strings.Replace(remoteText, "Read the notes.", "Review never-print.", 1)
	change := remoteRead(remoteRoot, edited)
	blob := instructionPair("resources/read", object{"uri": remoteRoot}, object{"contents": []object{
		{"uri": remoteRoot, "blob": base64.StdEncoding.EncodeToString([]byte(remoteText))},
	}})
	header := strings.Replace(remoteText, "team: docs", "team: ops", 1)
	newListing := strings.Replace(list, "docs", "ops", 1)
	later := func(x string) string { return strings.Replace(x, "10-01", "10-02", 1) }
	before := captureJSON(list, read)
	caps := func(msg, value string) string {
		return strings.Replace(msg, "clientCapabilities\":{}", "clientCapabilities\":"+value, 1)
	}
	invalid := captureJSON(list, remoteRead(remoteRoot, header))
	empty := strings.TrimSuffix(remoteText, "Read the notes.\r\n")
	reformatted := "\ufeff" + strings.ReplaceAll(strings.Replace(remoteText, "team: docs", "team: 'docs'", 1), "\r\n", "\n")
	for _, tc := range []struct {
		name, old, now string
		fields         []any
		gap            string
	}{
		{"same listing, new body", before, captureJSON(list, change), []any{"instructions"}, ""},
		{"empty body to instructions", captureJSON(list, remoteRead(remoteRoot, empty)), before, []any{"instructions"}, ""},
		{"instructions removed", before, captureJSON(list, remoteRead(remoteRoot, empty)), []any{"instructions"}, ""},
		{"same content, repeated as blob", before, captureJSON(list, blob, read), nil, ""},
		{"BOM, CRLF and header formatting", before, captureJSON(list, remoteRead(remoteRoot, reformatted)), nil, ""},
		{"later markdown delimiter", before, captureJSON(list, remoteRead(remoteRoot, remoteText+"---\nnever-print")), []any{"instructions"}, ""},
		{"new header only", before, captureJSON(newListing, remoteRead(remoteRoot, header)), []any{"frontmatter"}, ""},
		{"header and body", before, captureJSON(newListing, remoteRead(remoteRoot, header+"never-print")), []any{"frontmatter", "instructions"}, ""},
		{"meaningful whitespace", before, captureJSON(list, remoteRead(remoteRoot, strings.Replace(remoteText, "Read", "    Read", 1))), []any{"instructions"}, ""},
		{"listing only", captureJSON(list), captureJSON(list), nil, ""},
		{"only old body", before, captureJSON(list), nil, "missing_after"},
		{"only new body", captureJSON(list), before, nil, "missing_before"},
		{"new client capabilities", before, captureJSON(newListing, caps(remoteRead(remoteRoot, header+"never-print"), "{\"roots\":{}}")), []any{"frontmatter"}, "different_client_capabilities"},
		{"equivalent capabilities", captureJSON(list, caps(read, "{\"a\":1,\"b\":2}")), captureJSON(list, caps(change, "{\"b\":2.0,\"a\":1}")), []any{"instructions"}, ""},
		{"new URI", before, strings.ReplaceAll(captureJSON(list, change), remoteRoot, "skill://other/review/SKILL.md"), []any{"uri"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := instructionReport(t, later(tc.now), tc.old)
			d := r["diff"].(object)
			want := object{}
			if tc.fields != nil {
				want["review"] = tc.fields
			}
			require.Equal(t, want, d["changed"])
			if tc.gap != "" {
				require.Equal(t, object{"review": tc.gap}, d["skill_bodies_uncompared"])
			} else {
				require.NotContains(t, d, "skill_bodies_uncompared")
			}
			require.NotContains(t, r["skills"].([]any)[0], "scan")
		})
	}

	// Within a capture the two copies must agree byte for byte, just as
	// they must when selecting a document for --scan-skills.
	for name, conflicting := range map[string]string{
		"two versions":                captureJSON(list, read, change),
		"reversed":                    captureJSON(list, change, read),
		"different read capabilities": captureJSON(list, read, caps(read, "{\"roots\":{}}")),
		"same body, different bytes":  captureJSON(list, read, remoteRead(remoteRoot, reformatted)),
	} {
		t.Run(name, func(t *testing.T) {
			instructionReport(t, later(conflicting), before, "conflicting_skill_reads")
			instructionReport(t, later(before), conflicting, "partial_baseline")
		})
	}
	instructionReport(t, later(invalid), before, "frontmatter_mismatch")
	instructionReport(t, later(before), invalid, "partial_baseline")
	instructionReport(t, later(strings.Replace(before, "reader", "editor", 1)), before, "context_mismatch")

	emptyList := captureJSON(instructionPair("skills/list", nil, object{"skills": []object{}}))
	for _, tc := range []struct{ old, now, action string }{
		{before, emptyList, "removed"},
		{emptyList, before, "added"},
	} {
		d := instructionReport(t, later(tc.now), tc.old)["diff"].(object)
		require.Equal(t, []any{"review"}, d[tc.action])
		require.Empty(t, d["changed"])
		require.NotContains(t, d, "skill_bodies_uncompared")
	}
}

func TestInventorySkillBodyBinding(t *testing.T) {
	const child = "skill://private-marker/review/check/SKILL.md"
	const text = "---\nname: check\ndescription: private-marker\n---\n"
	// The child root is a support file in its parent's manifest. Reading it
	// does not count as reading the parent or prove the parent body changed.
	pair := func(body string, listed bool) string {
		file := remoteFile(child, body)
		parent := remoteEntry()
		parent["resources"] = []object{remoteFile(remoteRoot, remoteText), file}
		nested := object{"uri": child, "frontmatter": object{"name": "check", "description": privateNote}, "resources": []object{file}}
		read := remoteRead(child, body)
		if listed {
			return captureJSON(remoteList(parent, nested), read)
		}
		get := instructionPair("skills/get", object{"uri": child}, object{"skill": nested})
		return captureJSON(remoteList(parent), get, read)
	}
	for _, listed := range []bool{true, false} {
		old := pair(text, listed)
		current := strings.Replace(pair(text+"never-print", listed), "10-01", "10-02", 1)
		d := instructionReport(t, current, old)["diff"].(object)
		want := object{"review": []any{"manifest"}}
		if listed {
			want["check"] = []any{"manifest", "instructions"}
		}
		require.Equal(t, want, d["changed"])
		require.NotContains(t, d, "skill_bodies_uncompared")
	}
	invalid := captureJSON(remoteList(remoteEntry()), remoteRead(remoteRoot, remoteText+"!"))
	instructionReport(t, strings.Replace(invalid, "10-01", "10-02", 1), pair(text, true), "size_mismatch")
}
