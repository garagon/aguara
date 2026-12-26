package skillchain

import "strings"

// Parse a single captured value as inert tokens. Only recognized shapes
// below may establish provenance. Never execute a substitution.
func capturedValue(expr string) []jobToken {
	if len(expr) < 4 || expr[0] != '$' || expr[1] != '(' || expr[len(expr)-1] != ')' {
		return nil
	}
	return jobWords(expr[2 : len(expr)-1])
}

func helperDirectory(words []jobToken) bool {
	if len(words) != 4 || words[0].text != "cd" || !begins(words[2:], "&&", "pwd") {
		return false
	}
	inner := capturedValue(quotedOperand(words[1].text))
	return len(inner) == 2 && inner[0].text == "dirname" && quotedOperand(inner[1].text) == "$0"
}

func (f *effectFlow) assign(word string) bool {
	name, rhs, ok := strings.Cut(word, "=")
	if !ok || !ident(name) || name == "HOME" || name == "PATH" || name == "IFS" {
		return false
	}
	if _, exists := f.values[name]; exists {
		return false
	}
	expr := quotedOperand(rhs)
	if expr == "" {
		return f.response(name, capturedValue(rhs))
	}
	if helperDirectory(capturedValue(expr)) {
		f.values[name] = "."
		return true
	}
	overridable := false
	if strings.HasPrefix(expr, "${") && strings.HasSuffix(expr, "}") {
		key, value, ok := strings.Cut(expr[2:len(expr)-1], ":-")
		if !ok || (!ident(key) && key != "1" && key != "2") || key == "HOME" {
			return false
		}
		if _, set := f.values[key]; set {
			return false
		}
		// Positional defaults describe the no-argument usage example.
		// A named environment variable can override a network destination,
		// but must never establish the identity of a local file.
		if ident(key) && (strings.Contains(value, "$") || origin(value) == "") {
			return false
		}
		overridable = ident(key)
		if f.mayHaveArgs && !ident(key) {
			// Prose can supply an argument. A URL parameter may be used
			// for a status check, never as a resolved file or destination.
			if f.probeParam != "" || strings.Contains(value, "$") || origin(value) == "" {
				return false
			}
			f.values[name] = ""
			f.probeParam = name
			return true
		}
		expr = value
	}
	if len(expr) > 1024 || strings.ContainsAny(expr, "'\"\\") {
		return false
	}
	value := f.reference(expr)
	fixed := f.fixedTarget(expr)
	if value == "" && !strings.Contains(expr, "$") && origin(expr) != "" {
		value = expr
		fixed = !overridable
	}
	if value == "" {
		return false
	}
	f.values[name] = value
	if fixed {
		if f.fixedTargets == nil {
			f.fixedTargets = make(map[string]bool)
		}
		f.fixedTargets[name] = true
	}
	return true
}

func (f effectFlow) response(name string, args []jobToken) bool {
	if len(args) < 3 || args[0].text != "curl" {
		return false
	}
	f.values[name] = ""
	if len(args) == 3 && args[1].text == "-s" {
		host := origin(args[2].value())
		if host == "" {
			return false
		}
		if f.results == nil {
			f.results = make(map[string]string)
		}
		f.results[name] = host
		return true
	}
	// A status-only measurement is a permitted prefix, but it has no
	// response body and must never be tracked as a forwarded result.
	return len(args) == 11 && begins(args[1:], "-o", "/dev/null", "-s", "-w") &&
		args[5].quotedText() && args[6].text == "--max-time" && literalCount.MatchString(args[7].text) &&
		f.probeTarget(args[8].text) && begins(args[9:], "2>", "/dev/null")
}

func (f effectFlow) probeTarget(operand string) bool {
	return f.probeParam != "" && variableRef(quotedOperand(operand)) == f.probeParam ||
		origin(f.resolve(operand)) != ""
}
