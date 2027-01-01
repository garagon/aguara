package discover

import (
	"maps"
	"reflect"
	"strings"
	"unicode/utf8"
)

// ToolInputChange describes the sets of objects accepted by two declared
// input schemas. Relation is widened, narrowed, mixed, equivalent, or
// unknown with a Reason. It says nothing about actual server behavior.
type ToolInputChange struct {
	Relation string `json:"relation"`
	Reason   string `json:"reason,omitempty"`
}

// In this fragment the properties are independent and every required field
// has a nonempty domain. Compare inclusion both ways; one newly accepted
// value alone cannot distinguish a widening from a mixed change.
func compareToolInputs(before, after object) ToolInputChange {
	if onlyUnusedDefinitions(before, after) {
		return ToolInputChange{Relation: "equivalent"}
	}
	a, reason := flatInput(before)
	if reason != "" {
		return ToolInputChange{"unknown", reason}
	}
	b, reason := flatInput(after)
	if reason != "" {
		return ToolInputChange{"unknown", reason}
	}
	// URI format enforcement varies. An unchanged optional constraint
	// cancels on both sides: all distinguishing examples can omit it.
	if !a.sameFormats(b) || !b.sameFormats(a) {
		return ToolInputChange{"unknown", "unsupported_schema"}
	}
	forward, reverse := a.subsetOf(b), b.subsetOf(a)
	switch {
	case forward && reverse:
		return ToolInputChange{Relation: "equivalent"}
	case forward:
		return ToolInputChange{Relation: "widened"}
	case reverse:
		return ToolInputChange{Relation: "narrowed"}
	default:
		return ToolInputChange{Relation: "mixed"}
	}
}

// Under 2020-12, $defs has no validation effect of its own. Prove only
// equality here: strip the root dictionary, require identical constraints
// and check that none of those constraints can consult the dictionary.
// https://json-schema.org/draft/2020-12/json-schema-core#section-8.2.4
func onlyUnusedDefinitions(a, b object) bool {
	_, left := a["$defs"]
	_, right := b["$defs"]
	if !left && !right {
		return false
	}
	for _, s := range []object{a, b} {
		if draft, ok := s["$schema"]; ok && draft != draft2020 {
			return false
		}
		if _, ok := s["$defs"]; ok {
			defs, _ := s["$defs"].(object)
			if defs == nil || len(defs) > maxInputFields {
				return false
			}
			for name, def := range defs {
				if strings.ContainsRune(name, utf8.RuneError) || !independentInput(def) {
					return false
				}
			}
		}
	}
	a, b = maps.Clone(a), maps.Clone(b)
	delete(a, "$defs")
	delete(b, "$defs")
	if !reflect.DeepEqual(a, b) {
		return false
	}
	delete(a, "$schema")
	return independentInput(a)
}

// Check the known schema positions recursively. References, dialect
// switches and unknown vocabularies prevent this shortcut. These inputs
// have already passed the capture parser's depth and value budgets.
func independentInput(raw any) bool {
	if _, ok := raw.(bool); ok {
		return true
	}
	schema, ok := raw.(object)
	if !ok {
		return false
	}
	for key, value := range schema {
		switch key {
		case "properties":
			properties, ok := value.(object)
			if !ok || len(properties) > maxInputFields {
				return false
			}
			for name, child := range properties {
				if strings.ContainsRune(name, utf8.RuneError) || !independentInput(child) {
					return false
				}
			}
		case "items", "additionalProperties":
			if !independentInput(value) {
				return false
			}
		case "type":
			switch value {
			case "number", "integer", "string", "boolean", "null", "object", "array":
			default:
				return false
			}
		case "description", "title", "format":
			if _, ok := value.(string); !ok {
				return false
			}
		case "required", "enum":
			list, ok := value.([]any)
			if !ok || len(list) > maxInputFields || key == "enum" && len(list) == 0 {
				return false
			}
			if _, valid := inputStrings(list); !valid {
				return false
			}
		case "default":
		default:
			return false
		}
	}
	return true
}

type inputObject struct {
	fields map[string]inputField
	open   bool
}

type inputField struct {
	kind     string
	enum     map[string]bool
	required bool
	uriDraft string
}

func (a inputObject) sameFormats(b inputObject) bool {
	for key, field := range a.fields {
		if field.uriDraft != "" && b.fields[key].uriDraft != field.uriDraft {
			return false
		}
	}
	return true
}

func (a inputObject) subsetOf(b inputObject) bool {
	if !b.open {
		if a.open {
			return false // A fresh name is permitted on only one side.
		}
		for key := range a.fields {
			if _, ok := b.fields[key]; !ok {
				return false
			}
		}
	}
	for key, dst := range b.fields {
		src, present := a.fields[key]
		if dst.required && !src.required {
			return false
		}
		if !present {
			if a.open {
				return false // Any value was possible; dst now constrains it.
			}
			continue
		}
		integerToNumber := src.kind == "integer" && dst.kind == "number"
		if src.kind != dst.kind && !integerToNumber {
			return false
		}
		if dst.enum != nil {
			if src.enum == nil {
				return false
			}
			for value := range src.enum {
				if !dst.enum[value] {
					return false
				}
			}
		}
	}
	return true
}

const (
	maxInputFields = 64
	maxInputEnum   = 64
	draft2020      = "https://json-schema.org/draft/2020-12/schema"
	draft7         = "http://json-schema.org/draft-07/schema#"
)

// Only the common object/scalar fragment of Draft 7 and 2020-12 is
// interpreted. No schema, format or identifier is resolved externally.
func flatInput(schema object) (inputObject, string) {
	var out inputObject
	if reason := inputKeywords(schema, true); reason != "" {
		return out, reason
	}
	draft := draft2020
	if raw, set := schema["$schema"]; set {
		draft, _ = raw.(string)
		if draft != draft2020 && draft != draft7 {
			return out, "unsupported_dialect"
		}
	}
	properties, _ := schema["properties"].(object)
	required, _ := schema["required"].([]any)
	_, hasProps := schema["properties"]
	_, hasRequired := schema["required"]
	if schema["type"] != "object" || hasProps && properties == nil || hasRequired && required == nil {
		return out, "unsupported_schema"
	}
	if len(properties) > maxInputFields || len(required) > maxInputFields {
		return out, "schema_limit"
	}
	out.open = true
	if v, present := schema["additionalProperties"]; present {
		var ok bool
		if out.open, ok = v.(bool); !ok {
			return out, "unsupported_schema"
		}
	}
	out.fields = make(map[string]inputField, len(properties))
	// Stable precedence when multiple properties are out of scope.
	for _, name := range sortedKeys(properties) {
		if strings.ContainsRune(name, utf8.RuneError) {
			return out, "unsupported_schema"
		}
		prop, _ := properties[name].(object)
		field, reason := scalarInput(prop, draft)
		if reason != "" {
			return out, reason
		}
		out.fields[name] = field
	}
	for _, raw := range required {
		name, ok := raw.(string)
		field, present := out.fields[name]
		if !ok || !present || field.required || field.uriDraft != "" {
			return out, "unsupported_schema"
		}
		field.required = true
		out.fields[name] = field
	}
	return out, ""
}

func scalarInput(prop object, draft string) (inputField, string) {
	var f inputField
	if reason := inputKeywords(prop, false); reason != "" {
		return f, reason
	}
	f.kind, _ = prop["type"].(string)
	switch f.kind {
	case "string", "boolean", "integer", "number", "null":
	default:
		return f, "unsupported_schema"
	}
	if format, set := prop["format"]; set {
		if format != "uri" || f.kind != "string" {
			return f, "unsupported_schema"
		}
		f.uriDraft = draft
	}
	if raw, set := prop["enum"]; set {
		values, _ := raw.([]any)
		if f.kind != "string" || f.uriDraft != "" || len(values) == 0 {
			return f, "unsupported_schema"
		}
		if len(values) > maxInputEnum {
			return f, "schema_limit"
		}
		var valid bool
		f.enum, valid = inputStrings(values)
		if !valid {
			return f, "unsupported_schema"
		}
	}
	return f, ""
}

func inputStrings(values []any) (map[string]bool, bool) {
	set := make(map[string]bool, len(values))
	for _, v := range values {
		s, ok := v.(string)
		if !ok || set[s] || strings.ContainsRune(s, utf8.RuneError) {
			return nil, false
		}
		set[s] = true
	}
	return set, true
}

func inputKeywords(schema object, root bool) string {
	for _, k := range []string{"$ref", "$dynamicRef"} {
		if _, ok := schema[k]; ok {
			return "unresolved_reference"
		}
	}
	for key, val := range schema {
		switch key {
		case "type", "default":
		case "title", "description":
			if _, ok := val.(string); !ok {
				return "unsupported_schema"
			}
		case "enum", "format", "x-mcp-header":
			if root {
				return "unsupported_schema"
			}
		case "$schema", "properties", "required", "additionalProperties":
			if !root {
				return "unsupported_schema"
			}
		default:
			return "unsupported_schema"
		}
	}
	return ""
}
