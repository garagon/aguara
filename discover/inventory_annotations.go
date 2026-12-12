package discover

import (
	"strconv"
	"strings"
)

// ToolHintChange compares claims in two catalogs, never observed permissions.
// Before and After distinguish explicit booleans from MCP defaults.
type ToolHintChange struct {
	Hint   string `json:"hint"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// These defaults agree across MCP 2025-06-18, 2025-11-25 and 2026-07-28.
// https://modelcontextprotocol.io/specification/2026-07-28/schema#toolannotations
var toolHints = [...]struct {
	name          string
	fallback      bool
	requiresWrite bool
}{
	{"readOnlyHint", false, false},
	{"destructiveHint", true, true},
	{"idempotentHint", false, true},
	{"openWorldHint", true, false},
}

type hintValue struct {
	value    bool
	explicit bool
}

type toolAnnotations struct {
	present bool
	hints   [len(toolHints)]hintValue
}

// Consume the four exact keys on the private decoded object. The caller
// fingerprints the remainder so a changed title or extension stays visible
// without retaining server-provided text or exposing custom field names.
func (a *toolAnnotations) takeHints(fields object) bool {
	a.present = true
	if title, ok := fields["title"]; ok {
		if _, valid := title.(string); !valid {
			return false
		}
	}
	for i, hint := range toolHints {
		if raw, ok := fields[hint.name]; ok {
			value, valid := raw.(bool)
			if !valid {
				return false
			}
			a.hints[i] = hintValue{value: value, explicit: true}
			delete(fields, hint.name)
		}
	}
	return true
}

func (a toolAnnotations) state(i int) string {
	hint := toolHints[i]
	const readOnly = 0 // readOnlyHint is first in toolHints and defaults to false.
	if hint.requiresWrite && a.hints[readOnly].value {
		return "not_applicable"
	}
	v := a.hints[i]
	if v.explicit {
		return strconv.FormatBool(v.value)
	}
	return "default_" + strconv.FormatBool(hint.fallback)
}

func (d *CatalogDiff) annotationsChanged(name string, old, now toolAnnotations, otherChanged bool) bool {
	if old == now {
		return otherChanged
	}
	var changes []ToolHintChange
	for i, hint := range toolHints {
		before, after := old.state(i), now.state(i)
		if strings.TrimPrefix(before, "default_") == strings.TrimPrefix(after, "default_") {
			continue
		}
		changes = append(changes, ToolHintChange{Hint: hint.name, Before: before, After: after})
	}
	if len(changes) > 0 {
		if d.HintChanges == nil {
			d.HintChanges = make(map[string][]ToolHintChange)
		}
		d.HintChanges[name] = changes
	} else if !otherChanged {
		d.EquivalentAnnotations = append(d.EquivalentAnnotations, name)
	}
	return otherChanged || len(changes) > 0
}
