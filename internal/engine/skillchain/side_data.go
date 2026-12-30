package skillchain

import (
	"net/url"
	"strings"
)

// A reference names an earlier, immutable binding. The two path bases
// distinguish packaged data from home-relative records. Neither is read.
type effectFlow struct {
	values       map[string]string
	fixedTargets map[string]bool
	results      map[string]string
	lookup       string
	written      map[string]bool
	mayHaveArgs  bool
	probeParam   string
}

func (f effectFlow) variable(name string) string {
	if name == "HOME" {
		return "~"
	}
	return f.values[name]
}

func quotedOperand(text string) string {
	if len(text) < 3 || text[0] != '"' || text[len(text)-1] != '"' {
		return ""
	}
	return text[1 : len(text)-1]
}

func variableRef(word string) string {
	name, ok := strings.CutPrefix(word, "$")
	if !ok || !ident(name) {
		return ""
	}
	return name
}

func (f effectFlow) resolve(quoted string) string {
	return f.reference(quotedOperand(quoted))
}

// Track the binding, not the resolved URL: the same value can occur as
// both a fixed literal and an environment-overridable fallback.
func (f effectFlow) fixedTarget(expr string) bool {
	if len(f.fixedTargets) == 0 {
		return false
	}
	base, _, _ := strings.Cut(expr, "/")
	return f.fixedTargets[variableRef(base)]
}

func (f effectFlow) reference(expr string) string {
	base, suffix, child := strings.Cut(expr, "/")
	value := f.variable(variableRef(base))
	if value == "" || !child {
		return value
	}
	if !validScriptPath(suffix) || len(suffix)+len(value) > 1024 {
		return ""
	}
	return value + "/" + suffix
}

func origin(endpoint string) string {
	host, _ := transferTarget(endpoint)
	return host
}

func transferTarget(endpoint string) (string, *url.URL) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", nil
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), u
}

func (f effectFlow) fileBody(operand, guard string) string {
	raw, ok := strings.CutPrefix(operand, "@")
	if !ok || guard == "" || f.resolve(raw) != guard {
		return ""
	}
	return privateRecord(guard)
}

func (f effectFlow) forwarded(variable, destination string) bool {
	source := f.results[variable]
	return source != "" && destination != "" && source != destination
}
