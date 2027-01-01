package discover

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCompareMCPToolCatalogsInputChanges(t *testing.T) {
	const (
		closed = `{"type":"object","additionalProperties":false}`
		added  = `{"type":"object","additionalProperties":false,"properties":{"private-marker":{"type":"string"}}}`
		open   = `{"type":"object"}`
		choice = `{"type":"object","properties":{"x":{"type":"string","enum":["private-marker","one"]}}}`
	)
	capture := func(day, schema string) []byte {
		result := `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[{"name":"search","inputSchema":` + schema + `}]}}`
		return []byte(strings.Replace(captureHTTP(modernRequest, result), "10-01", day, 1))
	}
	for _, tc := range []struct {
		name, before, after, relation, reason string
	}{
		{"new optional field", closed, added, "widened", ""},
		{"open extras", closed, open, "widened", ""},
		{"new required field", closed, strings.Replace(added, `"properties"`, `"required":["private-marker"],"properties"`, 1), "mixed", ""},
		{"new option", choice, strings.Replace(choice, `"one"`, `"one","two"`, 1), "widened", ""},
		{"lost option", choice, strings.Replace(choice, `,"one"`, "", 1), "narrowed", ""},
		{"swapped option", choice, strings.Replace(choice, `"one"`, `"two"`, 1), "mixed", ""},
		{"order only", choice, strings.Replace(choice, `"private-marker","one"`, `"one","private-marker"`, 1), "equivalent", ""},
		{"annotation", added, strings.Replace(added, `"string"`, `"string","description":"private-marker","default":"private-marker"`, 1), "equivalent", ""},
		{"explicit default", open, `{"type":"object","additionalProperties":true}`, "equivalent", ""},
		{"integer subset", strings.Replace(added, "string", "integer", 1), strings.Replace(added, "string", "number", 1), "widened", ""},
		{"unsupported old schema", `{"type":"object","oneOf":[]}`, open, "unknown", "unsupported_schema"},
		{"reference", closed, `{"type":"object","$ref":"https://private-marker.invalid/schema"}`, "unknown", "unresolved_reference"},
		{"dialect", open, `{"type":"object","$schema":"https://private-marker.invalid/dialect"}`, "unknown", "unsupported_dialect"},
		{"explicit Draft 7", closed, strings.Replace(added, `"properties"`, `"$schema":"http://json-schema.org/draft-07/schema#","properties"`, 1), "widened", ""},
		{"explicit 2020-12", open, `{"type":"object","$schema":"https://json-schema.org/draft/2020-12/schema"}`, "equivalent", ""},
		{"unchanged optional format", `{"type":"object","properties":{"a":{"type":"string","format":"uri"}}}`, `{"type":"object","properties":{"a":{"type":"string","format":"uri"},"b":{"type":"string"}}}`, "narrowed", ""},
		{"new format", open, `{"type":"object","properties":{"a":{"type":"string","format":"uri"}}}`, "unknown", "unsupported_schema"},
		{"changed format", `{"type":"object","properties":{"a":{"type":"string","format":"date"}}}`, `{"type":"object","properties":{"a":{"type":"string","format":"uri"}}}`, "unknown", "unsupported_schema"},
		{"required format", closed, `{"type":"object","properties":{"a":{"type":"string","format":"uri"}},"required":["a"]}`, "unknown", "unsupported_schema"},
		{"format dialect changed", `{"type":"object","properties":{"a":{"type":"string","format":"uri"}}}`, `{"type":"object","$schema":"http://json-schema.org/draft-07/schema#","properties":{"a":{"type":"string","format":"uri"}}}`, "unknown", "unsupported_schema"},
		{"unsatisfiable", open, `{"type":"object","required":["x"],"additionalProperties":false}`, "unknown", "unsupported_schema"},
		{"missing required declaration", open, `{"type":"object","required":["x"]}`, "unknown", "unsupported_schema"},
		{"empty enum", open, `{"type":"object","properties":{"x":{"type":"string","enum":[]}}}`, "unknown", "unsupported_schema"},
		{"bad limit", open, `{"type":"object","additionalProperties":null}`, "unknown", "unsupported_schema"},
		{"compound", open, `{"type":"object","properties":{"x":{"type":"object"}}}`, "unknown", "unsupported_schema"},
		{"constrained", open, `{"type":"object","properties":{"x":{"type":"string","pattern":"private-marker"}}}`, "unknown", "unsupported_schema"},
		{"unpaired surrogate", open, `{"type":"object","properties":{"\ud800":{"type":"string"}}}`, "unknown", "unsupported_schema"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CompareMCPToolCatalogs(t.Context(), capture("10-02", tc.before), capture("10-03", tc.after), capture("10-01", tc.after))
			require.NoError(t, err)
			require.Equal(t, "compared", got.Previous.Status)
			require.Equal(t, []string{"inputSchema"}, got.Previous.Diff.Changed["search"])
			require.Equal(t, ToolInputChange{Relation: tc.relation, Reason: tc.reason}, got.Previous.InputChanges["search"])
			require.Empty(t, got.Reference.InputChanges)
			require.NotContains(t, string(reviewJSON(t, got)), "private-marker")
		})
	}
}

func TestToolInputChangeLimits(t *testing.T) {
	empty := object{"type": "object"}
	properties := object{}
	schema := object{"type": "object", "properties": properties}
	for i := range 64 {
		properties[fmt.Sprint(i)] = object{"type": "string"}
	}
	require.Equal(t, "narrowed", compareToolInputs(empty, schema).Relation)
	properties["extra"] = object{"type": "string"}
	require.Equal(t, ToolInputChange{"unknown", "schema_limit"}, compareToolInputs(empty, schema))
	delete(properties, "extra")
	options := make([]any, 65)
	for i := range options {
		options[i] = fmt.Sprint(i)
	}
	properties["0"] = object{"type": "string", "enum": options}
	require.Equal(t, ToolInputChange{"unknown", "schema_limit"}, compareToolInputs(schema, empty))
}

func TestToolInputUnusedDefinitions(t *testing.T) {
	// A dictionary edit preserves the accepted set only if the rest of the
	// schema is unchanged and no validator can reach a changed definition.
	const before = `"$defs":{"choice":{"type":"string","enum":["private-marker"]}}`
	const after = `"$defs":{}`
	for _, tc := range []struct {
		name, body, relation string
	}{
		{"unreferenced", `"properties":{"id":{"type":"string","format":"uuid"}}`, "equivalent"},
		{"nested array", `"properties":{"rows":{"type":"array","items":{"type":"integer"}}}`, "equivalent"},
		{"nested local ref", `"properties":{"rows":{"type":"array","items":{"$ref":"#/$defs/choice"}}}`, "unknown"},
		{"dynamic ref", `"properties":{"x":{"$dynamicRef":"#option"}}`, "unknown"},
		{"foreign dialect", `"$schema":"https://private-marker.invalid/dialect"`, "unknown"},
		{"nested dialect", `"properties":{"id":{"$schema":"https://private-marker.invalid/dialect"}}`, "unknown"},
		{"unsupported vocabulary", `"customRule":"choice"`, "unknown"},
		{"invalid schema", `"additionalProperties":null`, "unknown"},
		{"invalid field type", `"properties":{"id":{"type":"secret"}}`, "unknown"},
		{"duplicate required", `"required":["x","x"]`, "unknown"},
		{"invalid required", `"required":[12]`, "unknown"},
		{"invalid enumeration", `"properties":{"x":{"enum":[]}}`, "unknown"},
		{"ambiguous name", `"properties":{"\ud800":{"type":"string"}}`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			schema := func(defs string) object {
				raw := []byte(`{"type":"object",` + tc.body + "," + defs + "}")
				obj, err := captureObject(t.Context(), raw)
				require.NoError(t, err)
				return obj
			}
			a, b := schema(before), schema(after)
			require.Equal(t, tc.relation, compareToolInputs(a, b).Relation)
			require.Equal(t, tc.relation, compareToolInputs(b, a).Relation)
			require.Equal(t, schema(before), a)
			require.Equal(t, schema(after), b)
		})
	}
	x := object{"type": "object", "$defs": object{}, "additionalProperties": false}
	y := object{"type": "object", "$defs": object{"choice": false}, "additionalProperties": true}
	require.Equal(t, "unknown", compareToolInputs(x, y).Relation)
	require.Equal(t, "unknown", compareToolInputs(x, object{"type": "object", "$defs": nil, "additionalProperties": false}).Relation)
	bad := object{"type": "object", "$defs": object{"choice": object{"type": "not-a-type"}}, "additionalProperties": false}
	require.Equal(t, "unknown", compareToolInputs(x, bad).Relation)
	bad["$defs"] = object{"\ufffd": object{}}
	require.Equal(t, "unknown", compareToolInputs(x, bad).Relation)
}

func TestToolInputRequiredAndEnumBoundaries(t *testing.T) {
	basic := object{"type": "object", "properties": object{"x": object{"type": "string"}}}
	required := object{"type": "object", "properties": basic["properties"], "required": []any{"x"}}
	require.Equal(t, "narrowed", compareToolInputs(basic, required).Relation)
	require.Equal(t, "widened", compareToolInputs(required, basic).Relation)
	for _, invalid := range []object{
		{"type": "object", "required": []any{"x", "x"}, "properties": basic["properties"]},
		{"type": "object", "required": []any{false}, "properties": basic["properties"]},
		{"type": "object", "required": nil},
		{"type": "object", "properties": nil},
		{"type": "object", "properties": object{"x": object{"type": "string", "enum": []any{"a", "a"}}}},
		{"type": "object", "properties": object{"x": object{"type": "string", "enum": []any{12}}}},
		{"type": "object", "properties": object{"x": object{"type": "string", "enum": []any{"\ufffd"}}}},
	} {
		require.Equal(t, "unknown", compareToolInputs(invalid, basic).Relation)
	}
}

// For this small family these values cover all membership classes,
// including absence, an undeclared name, and a string outside both enums.
// Check every ordered pair against explicit accepted-input sets.
func TestToolInputChangesFiniteOracle(t *testing.T) {
	type sample struct {
		schema object
		set    uint32
	}
	var cases []sample
	for _, open := range []bool{false, true} {
		for _, required := range []bool{false, true} {
			for _, typ := range []string{"absent", "string", "integer", "number", "boolean", "null", "one", "both"} {
				if typ == "absent" && required {
					continue
				}
				p := object{}
				s := object{"type": "object", "properties": p, "additionalProperties": open}
				switch typ {
				case "one":
					p["x"] = object{"type": "string", "enum": []any{"a"}}
				case "both":
					p["x"] = object{"type": "string", "enum": []any{"b", "a"}}
				case "absent":
				default:
					p["x"] = object{"type": typ}
				}
				if required {
					s["required"] = []any{"x"}
				}
				var set uint32
				for i, value := range []string{"missing", "a", "b", "other", "integer", "fraction", "boolean", "null", "array", "object"} {
					valid := typ == "absent" && open || typ == value ||
						typ == "string" && (value == "a" || value == "b" || value == "other") ||
						typ == "one" && value == "a" || typ == "both" && (value == "a" || value == "b") ||
						typ == "number" && (value == "integer" || value == "fraction")
					if value == "missing" {
						valid = !required
					}
					if valid {
						set |= 1 << i
						if open {
							set |= 1 << (i + 10) // Same object with one unrelated property.
						}
					}
				}
				cases = append(cases, sample{s, set})
			}
		}
	}
	require.Len(t, cases, 30)
	for _, a := range cases {
		for _, b := range cases {
			want := "mixed"
			switch {
			case a.set == b.set:
				want = "equivalent"
			case a.set&^b.set == 0:
				want = "widened"
			case b.set&^a.set == 0:
				want = "narrowed"
			}
			require.Equal(t, want, compareToolInputs(a.schema, b.schema).Relation, "%v -> %v", a.schema, b.schema)
		}
	}
}
