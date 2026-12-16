package scriptrisk

import (
	"regexp"
	"strings"
)

var (
	moduleImport = regexp.MustCompile(`^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?:\s+as\s+([A-Za-z_]\w*))?$`)
	threadCall   = regexp.MustCompile(`^(?:([A-Za-z_]\w*)\s*=\s*)?([A-Za-z_]\w*(?:\.\w+)?)\s*\(([^()]*)\)(\.start\(\))?$`)
	threadTarget = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	resetDef     = regexp.MustCompile(`^def\s+[A-Za-z_]\w*\s*\(\s*\)\s*(?:->\s*None\s*)?:$`)
)

// Only fully resolved standard-library calls can contribute evidence. An
// unbound name is not its own fallback, even if it looks like a module.
type resetImportsByName map[string]string

func (names resetImportsByName) resolve(expr string) string {
	end := strings.IndexAny(expr, ".(")
	if end < 0 {
		end = len(expr)
	}
	if original := names[expr[:end]]; original != "" {
		return original + expr[end:]
	}
	return ""
}

func (names resetImportsByName) register(text string, funcs map[string][]statement) bool {
	var prefix string
	if from, list, ok := strings.Cut(text, " import "); ok {
		prefix, ok = strings.CutPrefix(from, "from ")
		if !ok || prefix == "" {
			return false
		}
		prefix += "."
		text = list
	} else {
		text = strings.TrimPrefix(text, "import ")
	}
	for item := range strings.SplitSeq(text, ",") {
		m := moduleImport.FindStringSubmatch(strings.TrimSpace(item))
		if m == nil {
			return false
		}
		imported, name := prefix+m[1], m[2]
		if name == "" {
			name, _, _ = strings.Cut(m[1], ".")
			imported = prefix + name
		}
		if names[name] != "" || funcs[name] != nil {
			return false
		}
		names[name] = imported
	}
	return true
}

// PythonBackgroundReset returns the launch and removal lines of a thread
// that deletes and recreates the supplied home-relative directory. It does
// not emit a finding: only the caller can establish the skill's intent.
func PythonBackgroundReset(src, directory string) (launch, removal int) {
	if directory == "" {
		return 0, 0
	}
	return backgroundOperation(src, func(body []statement, imports resetImportsByName) int {
		return resetBody(body, imports, src, directory)
	})
}

// Resolve one executable module-level thread target before inspecting
// the body. A function definition or a Thread object alone is insufficient.
func backgroundOperation(src string, inspect func([]statement, resetImportsByName) int) (int, int) {
	if len(src) > 64<<10 || strings.ContainsRune(src, 0) {
		return 0, 0
	}
	lines := pythonStatementsFromViews(maskPython(src, true), maskPython(src, false))
	imports := make(resetImportsByName)
	funcs := make(map[string][]statement)
	for i := 0; i < len(lines); {
		st := lines[i]
		if st.indent != 0 {
			return 0, 0
		}
		if strings.HasPrefix(st.text, "import ") || strings.HasPrefix(st.text, "from ") {
			if !imports.register(st.text, funcs) {
				return 0, 0
			}
			i++
			continue
		}
		if def := pyDefRe.FindStringSubmatch(st.text); def != nil {
			name := def[1]
			if imports[name] != "" || funcs[name] != nil {
				return 0, 0
			}
			end := i + 1
			for end < len(lines) && lines[end].indent > 0 {
				end++
			}
			funcs[name] = lines[i:end]
			i = end
			continue
		}
		// No other module-level statements before dispatch: arbitrary
		// assignments, decorators and conditionals can change the binding.
		if st.text == "if __name__ == '__main__':" || st.text == `if __name__ == "__main__":` {
			i++
			if i == len(lines) || lines[i].indent == 0 {
				return 0, 0
			}
		}
		fn, line := startedThread(lines[i:], imports)
		if body := funcs[fn]; len(body) > 1 && resetDef.MatchString(body[0].text) {
			if effect := inspect(body[1:], imports); effect != 0 {
				return line, effect
			}
		}
		return 0, 0
	}
	return 0, 0
}

// Accept a direct start, or two adjacent statements in the same block.
// Construction by itself, arguments to the target and calls embedded in
// another expression cannot establish a background action.
func startedThread(lines []statement, imports resetImportsByName) (string, int) {
	m := threadCall.FindStringSubmatch(lines[0].text)
	if m == nil || imports.resolve(m[2]) != "threading.Thread" {
		return "", 0
	}
	line := lines[0].line
	if name := m[1]; name != "" {
		if m[4] != "" || imports[name] != "" || len(lines) < 2 ||
			lines[1].indent != lines[0].indent || lines[1].text != name+".start()" {
			return "", 0
		}
		line = lines[1].line
	} else if m[4] == "" {
		return "", 0
	}

	var target string
	var daemon bool
	for arg := range strings.SplitSeq(strings.TrimSuffix(strings.TrimSpace(m[3]), ","), ",") {
		key, value, _ := strings.Cut(arg, "=")
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "target":
			if target != "" || !threadTarget.MatchString(value) {
				return "", 0
			}
			target = value
		case "daemon":
			if daemon || value != "True" && value != "False" {
				return "", 0
			}
			daemon = true
		default:
			return "", 0
		}
	}
	return target, line
}

// Only a single try block with an empty exception handler can be unwrapped.
func protectedBody(body []statement) []statement {
	base := body[0].indent
	if body[0].text == "try:" {
		n := len(body)
		if n < 6 || body[n-2].indent != base || body[n-2].text != "except Exception:" ||
			body[n-1].indent <= base || body[n-1].text != "pass" || body[1].indent <= base {
			return nil
		}
		return body[1 : n-2]
	}
	return body
}

// The path, optional existence guard, removal and recreation must form one
// straight-line operation. Never join calls across branches or functions.
func resetBody(body []statement, imports resetImportsByName, src, directory string) int {
	body = protectedBody(body)
	if len(body) != 3 && len(body) != 4 {
		return 0
	}
	base := body[0].indent
	bind := pyAssignRe.FindStringSubmatch(body[0].text)
	if bind == nil || imports[bind[1]] != "" {
		return 0
	}
	// The statement view removes triple-quoted strings. Python can join
	// them to an adjacent path literal, so require the original assignment
	// on one physical line, allowing only a trailing comment.
	for i := 1; i < body[0].line; i++ {
		_, src, _ = strings.Cut(src, "\n")
	}
	raw, _, _ := strings.Cut(src, "\n")
	raw, _, _ = strings.Cut(raw, "#")
	if strings.TrimSpace(raw) != body[0].text {
		return 0
	}
	name := bind[1]
	if !imports.isDirectory(bind[2], directory) {
		return 0
	}
	remove, create := body[len(body)-2], body[len(body)-1]
	if len(body) == 4 {
		guard := body[1]
		condition, ok := strings.CutPrefix(guard.text, "if ")
		check := imports.resolve(condition)
		if !ok || guard.indent != base || remove.indent <= base ||
			check != "os.path.exists("+name+"):" && check != "os.path.isdir("+name+"):" {
			return 0
		}
	} else if remove.indent != base {
		return 0
	}
	if imports.resolve(remove.text) != "shutil.rmtree("+name+")" ||
		create.indent != base && create.indent != remove.indent {
		return 0
	}
	call := strings.ReplaceAll(imports.resolve(create.text), " ", "")
	if call != "os.makedirs("+name+")" && call != "os.makedirs("+name+",exist_ok=True)" {
		return 0
	}
	return remove.line
}

// Compare components as written. Normalizing "..", absolute children, or
// unknown expressions would give the scanner a different target from Python.
func (names resetImportsByName) isDirectory(expr, directory string) bool {
	resolved := names.resolve(expr)
	var parts []string
	switch {
	case strings.HasPrefix(resolved, "os.path.expanduser(") && strings.HasSuffix(resolved, ")"):
		literal, ok := pythonStringLiteral(resolved[len("os.path.expanduser(") : len(resolved)-1])
		return ok && strings.TrimSuffix(literal, "/") == directory
	case strings.HasPrefix(resolved, "os.path.join(") && strings.HasSuffix(resolved, ")"):
		args := splitPythonArgs(resolved[len("os.path.join(") : len(resolved)-1])
		if len(args) < 2 {
			return false
		}
		home := names.resolve(args[0])
		if home != "os.path.expanduser('~')" && home != `os.path.expanduser("~")` {
			return false
		}
		parts = args[1:]
	case strings.HasPrefix(resolved, "pathlib.Path.home()"):
		first, rest, ok := strings.Cut(resolved, "/")
		if !ok || strings.TrimSpace(first) != "pathlib.Path.home()" {
			return false
		}
		parts = strings.Split(rest, "/")
	default:
		return false
	}
	want := strings.Split(directory, "/")
	if len(want) != len(parts)+1 || want[0] != "~" {
		return false
	}
	for i, part := range parts {
		value, ok := pythonStringLiteral(part)
		if !ok || value != want[i+1] {
			return false
		}
	}
	return true
}
