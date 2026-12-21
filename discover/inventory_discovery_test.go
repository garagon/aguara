package discover

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func discoveryPair(caps object) string {
	return instructionPair("server/discover", nil, object{
		"supportedVersions": []string{currentMCP}, "capabilities": caps,
		"instructions": privateNote,
	})
}

func TestInventoryDiscoveryGuidance(t *testing.T) {
	// Text group identifies equivalent instructions independently of their wire representation.
	const invalid = -1
	states := []struct {
		name   string
		fields object
		group  int
	}{
		{"absent", object{}, 0},
		{"empty", object{"instructions": ""}, 0},
		{"blank", object{"instructions": " \t\r\n"}, 0},
		{"text", object{"instructions": "private-marker\nnext"}, 1},
		{"CRLF", object{"instructions": "private-marker\r\nnext"}, 1},
		{"indent", object{"instructions": "private-marker\n next"}, 2},
		{"new", object{"instructions": "never-print"}, 3},
		{"null", object{"instructions": nil}, invalid},
		{"boolean", object{"instructions": false}, invalid},
		{"list", object{"instructions": []any{privateNote}}, invalid},
		{"object", object{"instructions": object{"note": privateNote}}, invalid},
	}
	for _, s := range states {
		s.fields["supportedVersions"] = []string{currentMCP}
		s.fields["capabilities"] = object{"tools": object{}}
	}
	// Rows: earlier group. Columns: current group.
	want := [4][4]string{
		{"", "added", "added", "added"},
		{"removed", "", "changed", "changed"},
		{"removed", "changed", "", "changed"},
		{"removed", "changed", "changed", ""},
	}
	captureWith := func(fields object) string {
		return captureHTTP(instructionPair("server/discover", nil, fields), modernRequest, modernResult)
	}
	for _, before := range states {
		for _, after := range states {
			t.Run(before.name+"/"+after.name, func(t *testing.T) {
				var issues []string
				if before.group == invalid {
					issues = append(issues, "partial_baseline")
				}
				if after.group == invalid {
					issues = append(issues, "invalid_discovery")
				}
				r := appReport(t, captureWith(after.fields), captureWith(before.fields), issues...)
				if len(issues) > 0 {
					return
				}
				d := r["diff"].(object)
				if change := want[before.group][after.group]; change != "" {
					require.Equal(t, object{"instructions": change}, d["discovery_changes"])
				} else {
					require.NotContains(t, d, "discovery_changes")
				}
				require.NotContains(t, d, "discovery_uncompared")
				require.Empty(t, d["changed"])
				require.Empty(t, d["added"])
				require.Empty(t, d["removed"])
			})
		}
	}
}

func TestInventoryDiscoveryGuidanceScope(t *testing.T) {
	for _, kind := range []string{"prompts", "skills"} {
		t.Run(kind, func(t *testing.T) {
			list := instructionPair(kind+"/list", nil, object{kind: []object{}})
			caps := object{"resources": object{}, "prompts": object{},
				"extensions": object{"io.modelcontextprotocol/skills": object{}}}
			before := captureJSON(discoveryPair(caps), list)
			caps["logging"] = object{}
			after := strings.NewReplacer("10-01", "10-02", privateNote, "never-print").Replace(captureJSON(discoveryPair(caps), list))
			d := instructionReport(t, after, before)["diff"].(object)
			require.Equal(t, object{"instructions": "changed", "capabilities_added": []any{"logging"}}, d["discovery_changes"])
			require.Empty(t, d["changed"])
		})
	}
}

func TestInventoryDiscoveryGuidanceBoundaries(t *testing.T) {
	disco := discoveryPair(object{"tools": object{}})
	before := captureHTTP(disco, modernRequest, modernResult)
	after := captureHTTP(strings.Replace(disco, privateNote, "never-print", 1), modernRequest, modernResult)
	appReport(t, after, "")
	appReport(t, strings.Replace(after, "reader", "writer", 1), before, "context_mismatch")
	appReport(t, strings.Replace(after, `"tools":[`, `"nextCursor":"next","tools":[`, 1), before, "missing_page")
	appReport(t, strings.Replace(after, `"never-print"`, "1", 1), "", "invalid_discovery")
	// A field with the same name outside result.instructions is not server guidance.
	other := strings.Replace(discoveryResult, `"version":"1"`, `"version":"1","instructions":"never-print"`, 1)
	req := strings.Replace(modernRequest, "tools/list", "server/discover", 1)
	d := appReport(t, captureHTTP(req, other, modernRequest, modernResult),
		captureHTTP(req, discoveryResult, modernRequest, modernResult))["diff"].(object)
	require.NotContains(t, d, "discovery_changes")
}

func TestInventoryDiscoveryChanges(t *testing.T) {
	before := discoveryPair(object{
		"tools": object{}, "logging": object{}, "prompts": object{},
		"extensions": object{"io.modelcontextprotocol/tasks": object{}},
	})
	after := discoveryPair(object{
		"tools": object{}, "completions": object{}, "resources": object{},
		"extensions": object{"io.modelcontextprotocol/skills": object{}, "private-marker": object{}},
	})
	list := instructionPair("tools/list", nil, object{"tools": []object{}})
	prev, now := captureHTTP(before, list), captureHTTP(after, list)
	d := appReport(t, now, prev)["diff"].(object)
	require.Equal(t, object{
		"capabilities_added": []any{"completions", "resources"}, "capabilities_removed": []any{"logging", "prompts"},
		"extensions_added": []any{"skills"}, "extensions_removed": []any{"tasks"},
	}, d["discovery_changes"])
	for _, key := range []string{"added", "removed", "changed"} {
		require.Empty(t, d[key])
	}
	require.NotContains(t, d, "discovery_uncompared")

	reverse := appReport(t, prev, now)["diff"].(object)
	require.Equal(t, object{
		"capabilities_added": []any{"logging", "prompts"}, "capabilities_removed": []any{"completions", "resources"},
		"extensions_added": []any{"tasks"}, "extensions_removed": []any{"skills"},
	}, reverse["discovery_changes"])
	appReport(t, strings.Replace(now, "reader", "writer", 1), prev, "context_mismatch")
	appReport(t, strings.Replace(now, `"tools":[]`, `"tools":[],"nextCursor":"private-marker"`, 1), prev, "missing_page")
}

func TestInventoryDiscoveryInstructions(t *testing.T) {
	for _, kind := range []string{"prompts", "skills"} {
		t.Run(kind, func(t *testing.T) {
			list := instructionPair(kind+"/list", nil, object{kind: []object{}})
			ext := object{"io.modelcontextprotocol/skills": object{}}
			caps := object{"prompts": object{}, "resources": object{}, "extensions": ext}
			prev := captureJSON(discoveryPair(caps), list)
			ext["io.modelcontextprotocol/tasks"] = object{"details": privateNote}
			now := strings.Replace(captureJSON(discoveryPair(caps), list), "10-01", "10-02", 1)
			r := instructionReport(t, now, prev)
			require.Equal(t, []any{"prompts", "resources"}, r["capabilities"])
			require.Equal(t, []any{"skills", "tasks"}, r["extensions"])
			require.Equal(t, object{"extensions_added": []any{"tasks"}}, r["diff"].(object)["discovery_changes"])
			require.Empty(t, r["diff"].(object)["added"])
			require.Equal(t, "missing_discovery", instructionReport(t, now, captureJSON(list))["diff"].(object)["discovery_uncompared"])
		})
	}
}

func TestInventoryDiscoveryUncompared(t *testing.T) {
	disco := discoveryPair(object{"tools": object{}, "resources": object{}})
	list := instructionPair("tools/list", nil, object{"tools": []object{{"name": "view", "inputSchema": object{"type": "object"}}}})
	later := strings.NewReplacer("view", "publish", "private", "public").Replace(list)
	client := strings.Replace(disco, `clientCapabilities":{}`, `clientCapabilities":{"private-marker":{}}`, 1)
	client = strings.Replace(client, `"instructions":"private-marker"`, `"instructions":"never-print"`, 1)
	for _, tc := range []struct{ name, now, prev, reason string }{
		{"new only", captureHTTP(disco, later), captureHTTP(list), "missing_discovery"},
		{"old only", captureHTTP(later), captureHTTP(disco, list), "missing_discovery"},
		{"different clients", captureHTTP(client, later), captureHTTP(disco, list), "different_client_capabilities"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := appReport(t, tc.now, tc.prev)["diff"].(object)
			require.Equal(t, tc.reason, d["discovery_uncompared"])
			require.NotContains(t, d, "discovery_changes")
			require.Equal(t, []any{"publish"}, d["added"])
			require.Equal(t, []any{"view"}, d["removed"])
			require.Contains(t, d, "cache_scope_change")
		})
	}
	d := appReport(t, captureHTTP(later), captureHTTP(list))["diff"].(object)
	require.NotContains(t, d, "discovery_uncompared")
	require.NotContains(t, d, "discovery_changes")
}

func TestInventoryDiscoveryEquivalent(t *testing.T) {
	before := discoveryPair(object{"tools": object{}, "extensions": object{"io.modelcontextprotocol/tasks": object{}}})
	after := discoveryPair(object{
		"tools": object{"listChanged": true}, "private-marker": object{},
		"extensions": object{"io.modelcontextprotocol/tasks": object{"mode": "never-print"}, "io.modelcontextprotocol/skills-extra": object{}},
	})
	prev := strings.Replace(before, `clientCapabilities":{}`, `clientCapabilities":{"x":1,"y":{}}`, 1)
	now := strings.Replace(after, `clientCapabilities":{}`, `clientCapabilities":{"y":{},"x":1.00}`, 1)
	d := appReport(t, captureHTTP(now, modernRequest, modernResult), captureHTTP(prev, modernRequest, modernResult))["diff"].(object)
	require.NotContains(t, d, "discovery_changes")
	require.NotContains(t, d, "discovery_uncompared")
}

func TestInventoryDiscoveryMalformed(t *testing.T) {
	valid := captureHTTP(discoveryPair(object{"tools": object{}, "resources": object{},
		"extensions": object{"io.modelcontextprotocol/tasks": object{}}}), modernRequest, modernResult)
	for _, bad := range []object{
		{"tools": object{}, "resources": false},
		{"tools": object{}, "extensions": nil},
		{"tools": object{}, "extensions": object{"io.modelcontextprotocol/tasks": []any{}}},
	} {
		now := captureHTTP(discoveryPair(bad), modernRequest, modernResult)
		appReport(t, now, valid, "invalid_discovery")
		appReport(t, valid, now, "partial_baseline")
	}
}

func TestInventoryDiscoveryClientContext(t *testing.T) {
	withClient := func(caps object, settings string) string {
		pair := strings.Replace(discoveryPair(caps), `clientCapabilities":{}`, `clientCapabilities":{"extensions":{"example.invalid/private-marker":`+settings+`}}`, 1)
		return captureHTTP(pair, modernRequest, modernResult)
	}
	prev := withClient(object{"tools": object{}}, `{"n":9007199254740992,"nested":[1,2]}`)
	caps := object{"tools": object{}, "prompts": object{}}
	equivalent := withClient(caps, `{"nested":[1.0,2e0],"n":9007199254740992}`)
	d := appReport(t, equivalent, prev)["diff"].(object)
	require.Equal(t, object{"capabilities_added": []any{"prompts"}}, d["discovery_changes"])
	for _, settings := range []string{`{"n":9007199254740993,"nested":[1,2]}`, `{"n":9007199254740992,"nested":[2,1]}`} {
		d = appReport(t, withClient(caps, settings), prev)["diff"].(object)
		require.Equal(t, "different_client_capabilities", d["discovery_uncompared"])
		require.NotContains(t, d, "discovery_changes")
	}
	appReport(t, withClient(caps, `{"n":1e999999999999}`), prev, "invalid_request_meta")
}

func TestInventoryDiscoveryRequestedTools(t *testing.T) {
	window := callWindow(callRequest(1, "1", "query"), callResponse(1, "1", "returned"))
	window = strings.Replace(window, `"transport":"stdio"`, `"transport":"streamable-http","protocol_version":"2026-07-28"`, 1)
	prev := captureHTTP(discoveryPair(object{"tools": object{}}), modernRequest, modernResult)
	prev = strings.Replace(prev, "10-01", "09-30", 1)
	now := captureHTTP(discoveryPair(object{"tools": object{}, "resources": object{}}), modernRequest, modernResult)
	now = strings.Replace(now, `"instructions":"private-marker"`, `"instructions":"never-print"`, 1)
	for _, listing := range []string{now, captureHTTP(modernRequest, modernResult)} {
		got := requestedCatalog(t, window, listing, prev)
		raw, err := json.Marshal(got)
		require.NoError(t, err)
		require.NotContains(t, string(raw), "discovery_")
		require.Empty(t, got.Catalog.RequestedDiff.Changed)
	}
}
