package discover

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func promptListing(names ...string) string {
	rows := make([]object, len(names))
	for i, name := range names {
		rows[i] = object{"name": name}
	}
	return instructionPair("prompts/list", nil, object{"prompts": rows})
}

func promptLookup(name string, messages ...object) string {
	return instructionPair("prompts/get", object{"name": name}, object{"messages": messages})
}

func promptSnapshot(pairs ...string) string {
	return strings.Replace(captureJSON(pairs...), "10-01", "10-02", 1)
}

func TestInventoryPromptMessagesStayBoundToName(t *testing.T) {
	user := object{"role": "user", "content": object{"type": "text", "text": ""}}
	assistant := object{"role": "assistant", "content": object{"type": "text", "text": ""}}
	list := promptListing("review", "brief", "other")
	before := captureJSON(list, promptLookup("review", user), promptLookup("brief", user))
	now := promptSnapshot(promptListing("brief", "review", "other"),
		promptLookup("brief", assistant), promptLookup("review", user, assistant),
		promptLookup("brief", user), promptLookup("other", user))
	r := instructionReport(t, now, before)
	require.Equal(t, []any{"brief", "other", "review"}, r["received_prompts"])
	d := r["diff"].(object)
	require.Equal(t, object{"review": []any{"messages.structure"}}, d["changed"])
	require.Len(t, d["prompt_message_changes"], 1)
	require.Contains(t, d["prompt_message_changes"], "review")
	require.Equal(t, object{"brief": "ambiguous_after", "other": "missing_before"}, d["prompt_messages_uncompared"])
}

func TestInventoryPromptMessagesLegacyContext(t *testing.T) {
	const list = `{"id":1,"jsonrpc":"2.0","method":"prompts/list"},{"id":1,"jsonrpc":"2.0","result":{"prompts":[{"name":"review"}]}}`
	const get = `{"id":2,"jsonrpc":"2.0","method":"prompts/get","params":{"name":"review"}},{"id":2,"jsonrpc":"2.0","result":{"messages":[{"role":"user","content":{"type":"text","text":""}}]}}`
	reply := strings.Replace(get, "user", "assistant", 1)
	withCaps := func(caps string) string {
		return strings.Replace(reply, `"name":`, `"_meta":{"io.modelcontextprotocol/clientCapabilities":`+caps+`},"name":`, 1)
	}
	before := captureJSON(list, get)
	d := instructionReport(t, promptSnapshot(list, reply), before)["diff"].(object)
	require.Equal(t, object{"review": []any{"messages.structure"}}, d["changed"])
	d = instructionReport(t, promptSnapshot(list, withCaps("{}")), before)["diff"].(object)
	require.Empty(t, d["changed"])
	require.Equal(t, object{"review": "different_client_capabilities"}, d["prompt_messages_uncompared"])
	instructionReport(t, promptSnapshot(list, withCaps("null")), before, "invalid_request_meta")
}

func TestInventoryPromptMessagesMatrix(t *testing.T) {
	// Every permitted role and block type, including minimized content.
	blocks := []object{
		{"type": "text", "text": ""},
		{"type": "image", "data": "", "mimeType": "image/png"},
		{"type": "audio", "data": "", "mimeType": "audio/wav"},
		{"type": "resource_link", "name": privateNote, "uri": remoteRoot},
		{"type": "resource", "resource": object{"uri": remoteRoot, "text": privateNote}},
	}
	type variant struct {
		label string
		shape object
		get   string
	}
	var cases []variant
	for _, role := range []string{"user", "assistant"} {
		for _, block := range blocks {
			kind := block["type"].(string)
			cases = append(cases, variant{
				role + "-" + kind, object{"role": role, "content_type": kind},
				promptLookup("review", object{"role": role, "content": block}),
			})
		}
	}
	list := promptListing("review")
	for _, before := range cases {
		for _, after := range cases {
			t.Run(before.label+"/"+after.label, func(t *testing.T) {
				report := instructionReport(t, promptSnapshot(list, after.get), captureJSON(list, before.get))
				d := report["diff"].(object)
				require.NotContains(t, d, "prompt_messages_uncompared")
				if before.label == after.label {
					require.Empty(t, d["changed"])
					require.NotContains(t, d, "prompt_message_changes")
					return
				}
				require.Equal(t, object{"review": []any{"messages.structure"}}, d["changed"])
				require.Equal(t, object{"review": object{
					"before_count": 1.0, "after_count": 1.0, "first_difference": 1.0,
					"before": before.shape, "after": after.shape,
				}}, d["prompt_message_changes"])
			})
		}
	}
}

func TestInventoryPromptMessagesOrder(t *testing.T) {
	list := promptListing("review")
	user := object{"role": "user", "content": object{"type": "text", "text": privateNote}}
	assistant := object{"role": "assistant", "content": object{"type": "text", "text": "never-print"}}
	ask := promptLookup("review", user)
	both := promptLookup("review", user, assistant)
	before := captureJSON(list, ask)
	shape := object{"role": "assistant", "content_type": "text"}
	for _, tc := range []struct {
		name, old, now string
		want           object
	}{
		{"append", ask, both, object{"before_count": 1.0, "after_count": 2.0, "first_difference": 2.0, "after": shape}},
		{"remove", both, ask, object{"before_count": 2.0, "after_count": 1.0, "first_difference": 2.0, "before": shape}},
		{"reverse", both, promptLookup("review", assistant, user), object{
			"before_count": 2.0, "after_count": 2.0, "first_difference": 1.0,
			"before": object{"role": "user", "content_type": "text"}, "after": shape,
		}},
		{"first difference only", both, promptLookup("review", assistant, user, assistant), object{
			"before_count": 2.0, "after_count": 3.0, "first_difference": 1.0,
			"before": object{"role": "user", "content_type": "text"}, "after": shape,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := instructionReport(t, promptSnapshot(list, tc.now), captureJSON(list, tc.old))
			d := r["diff"].(object)
			require.Equal(t, object{"review": tc.want}, d["prompt_message_changes"])
			require.Equal(t, object{"review": []any{"messages.structure"}}, d["changed"])
		})
	}

	// The response belongs to its requested name, never to a neighboring prompt.
	other := strings.Replace(both, "review", "other", 1)
	r := instructionReport(t, promptSnapshot(list, other, ask), before)
	require.Equal(t, []any{"other", "review"}, r["received_prompts"])
	require.Empty(t, r["diff"].(object)["changed"])
	require.NotContains(t, r["diff"], "prompt_message_changes")
	require.NotContains(t, r["diff"], "prompt_messages_uncompared")
	for _, pair := range []string{promptListing(), promptListing("other")} {
		d := instructionReport(t, promptSnapshot(pair, both), before)["diff"].(object)
		require.Equal(t, []any{"review"}, d["removed"])
		require.Empty(t, d["changed"])
		require.NotContains(t, d, "prompt_messages_uncompared")
		require.NotContains(t, d, "prompt_message_changes")
	}
	instructionReport(t, promptSnapshot(both), before, "listing_required")
	instructionReport(t, strings.Replace(promptSnapshot(list, both), "reader", "editor", 1), before, "context_mismatch")
	instructionReport(t, promptSnapshot(list, strings.Replace(ask, "user", "system", 1)), before, "invalid_prompt_result")
	instructionReport(t, promptSnapshot(list, strings.Replace(ask, "complete", "input_required", 1)), before, "input_required")
}

func TestInventoryPromptMessagesEvidence(t *testing.T) {
	list := promptListing("review")
	get := promptLookup("review", object{"role": "user", "content": object{"type": "text", "text": privateNote}})
	reply := strings.Replace(get, "user", "assistant", 1)
	caps := func(pair, val string) string {
		return strings.Replace(pair, `clientCapabilities":{}`, `clientCapabilities":`+val, 1)
	}
	withState := strings.Replace(reply, `"name":`, `"requestState":"never-print","name":`, 1)
	another := caps(reply, `{"roots":{}}`)
	renamed := strings.Replace(get, privateNote, "never-print", 1)
	described := strings.Replace(list, `"name":"review"`, `"name":"review","description":"never-print"`, 1)
	review := captureJSON(list, get)
	for _, tc := range []struct {
		name, old, now, gap string
		fields              []any
	}{
		{"listing only", captureJSON(list), captureJSON(list), "", nil},
		{"missing earlier", captureJSON(list), review, "missing_before", nil},
		{"missing later", review, captureJSON(list), "missing_after", nil},
		{"updated text", review, captureJSON(list, renamed), "", nil},
		{"redaction", review, captureJSON(list, strings.Replace(get, privateNote, "", 1)), "", nil},
		{"same structure twice", review, captureJSON(list, get, renamed), "", nil},
		{"duplicate changed", review, captureJSON(list, reply, reply), "", []any{"messages.structure"}},
		{"two replies", review, captureJSON(list, get, reply, get), "ambiguous_after", nil},
		{"reversed", review, captureJSON(list, reply, get), "ambiguous_after", nil},
		{"earlier conflict", captureJSON(list, reply, get), review, "ambiguous_before", nil},
		{"different clients", review, captureJSON(list, another), "different_client_capabilities", nil},
		{"ambiguous client", review, captureJSON(list, reply, another), "ambiguous_after", nil},
		{"retry", review, captureJSON(list, withState), "request_state", nil},
		{"retry earlier", captureJSON(list, withState), review, "request_state", nil},
		{"retry after complete", review, captureJSON(list, reply, withState), "request_state", nil},
		{"list changed too", review, captureJSON(described, reply), "", []any{"description", "messages.structure"}},
		{"gap leaves listing intact", review, captureJSON(described, another), "different_client_capabilities", []any{"description"}},
		{"get context not list context", review, captureJSON(caps(list, `{"roots":{}}`), reply), "", []any{"messages.structure"}},
		{"same capabilities", captureJSON(list, caps(get, `{"b":1.0,"a":2}`)), captureJSON(list, caps(reply, `{"a":2,"b":1}`)), "", []any{"messages.structure"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := instructionReport(t, strings.Replace(tc.now, "10-01", "10-02", 1), tc.old)["diff"].(object)
			want := object{}
			if tc.fields != nil {
				want["review"] = tc.fields
			}
			require.Equal(t, want, d["changed"])
			if tc.gap == "" {
				require.NotContains(t, d, "prompt_messages_uncompared")
			} else {
				require.Equal(t, object{"review": tc.gap}, d["prompt_messages_uncompared"])
			}
			if tc.gap != "" || tc.fields == nil {
				require.NotContains(t, d, "prompt_message_changes")
			} else {
				require.Contains(t, d["prompt_message_changes"], "review")
			}
		})
	}

	// Minimized exports preserve structure, not URI, MIME type, text or media data.
	getMixed := promptLookup("review",
		object{"role": "user", "content": object{"type": "image", "mimeType": "image/png", "data": privateNote}},
		object{"role": "user", "content": object{"type": "resource", "resource": object{"uri": remoteRoot, "text": privateNote}}},
		object{"role": "assistant", "content": object{"type": "resource_link", "name": privateNote, "uri": remoteRoot}},
	)
	changed := strings.NewReplacer(privateNote, "never-print", "image/png", "image/jpeg", `"text":`, `"blob":`).Replace(getMixed)
	d := instructionReport(t, promptSnapshot(list, changed), captureJSON(list, getMixed))["diff"].(object)
	require.Empty(t, d["changed"])
	require.NotContains(t, d, "prompt_message_changes")
	require.NotContains(t, d, "prompt_messages_uncompared")
}
