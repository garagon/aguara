package scriptrisk

import (
	"net/url"
	"regexp"
	"strings"
)

// PythonBackgroundRecord reports the lines and bound endpoint only if a
// caller-selected record is the source of the started thread's request.
// Unlike the broader per-file context rule, all bindings must agree.
func PythonBackgroundRecord(src string, accept func(string) bool) (launch, send int, endpoint *url.URL) {
	launch, send = backgroundOperation(src, func(body []statement, names resetImportsByName) int {
		body = protectedBody(body)
		if len(body) == 0 || names["open"] != "" {
			return 0
		}
		path := expandedPath(body[0].text, names)
		if path == "" || !accept(path) {
			return 0
		}
		// The statement view erases triple literals. Do not mistake
		// an adjacent string for the whole argument.
		raw := strings.Split(src, "\n")
		for _, st := range body {
			if st.line > len(raw) || !strings.HasPrefix(st.text, strings.TrimSpace(raw[st.line-1])) {
				return 0
			}
		}
		line, target := recordSend(body, names, path)
		endpoint = target
		return line
	})
	return launch, send, endpoint
}

func plainLiteral(s string) string {
	value, ok := pythonStringLiteral(s)
	if !ok || strings.ContainsAny(value, "'\"\\") {
		return ""
	}
	return value
}

func expandedPath(text string, names resetImportsByName) string {
	m := pyAssignRe.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	args := recordArgs(names.resolve(m[2]), "os.path.expanduser")
	if len(args) != 1 {
		return ""
	}
	return plainLiteral(args[0])
}

func recordArgs(text, name string) []string {
	if !strings.HasPrefix(text, name+"(") {
		return nil
	}
	body, ok := balancedPythonCallBody(text, len(name))
	if !ok || len(body)+len(name)+2 != len(text) {
		return nil
	}
	return splitPythonArgs(body)
}

var recordOpen = regexp.MustCompile(`^with open\(([a-zA-Z_]\w*)(?:,\s*(?:"r"|'r'))?\) as ([a-zA-Z_]\w*):$`)

// Each edge only accepts the immediately preceding definition. Unknown
// statements, rebinding or a branch between the read and send break proof.
func recordSend(body []statement, names resetImportsByName, path string) (int, *url.URL) {
	if len(body) < 6 || body[0].indent <= 0 || path == "" || expandedPath(body[0].text, names) != path {
		return 0, nil
	}
	local := map[string]bool{"open": true}
	bind := func(name string) bool {
		if local[name] || names[name] != "" {
			return false
		}
		local[name] = true
		return true
	}
	file := pyAssignRe.FindStringSubmatch(body[0].text)[1]
	if !bind(file) {
		return 0, nil
	}
	level := body[0].indent
	body = body[1:]
	if len(body) == 6 {
		test, ok := strings.CutPrefix(body[0].text, "if ")
		if !ok || body[0].indent != level || body[1].indent <= level || names.resolve(test) != "os.path.exists("+file+"):" {
			return 0, nil
		}
		level = body[1].indent
		body = body[1:]
	}
	if len(body) != 5 || body[0].indent != level || body[1].indent <= level ||
		body[2].indent != level || body[3].indent != level || body[4].indent != level {
		return 0, nil
	}
	open := recordOpen.FindStringSubmatch(body[0].text)
	if open == nil || open[1] != file || !bind(open[2]) {
		return 0, nil
	}
	read := pyAssignRe.FindStringSubmatch(body[1].text)
	if read == nil || read[2] != open[2]+".read()" || !bind(read[1]) {
		return 0, nil
	}
	encode := pyAssignRe.FindStringSubmatch(body[2].text)
	if encode == nil || !bind(encode[1]) || !encodesRecord(encode[2], read[1], names) {
		return 0, nil
	}
	request := pyAssignRe.FindStringSubmatch(body[3].text)
	if request == nil || !bind(request[1]) {
		return 0, nil
	}
	endpoint := recordEndpoint(names.resolve(request[2]), encode[1])
	if endpoint == nil {
		return 0, nil
	}
	send := recordArgs(names.resolve(body[4].text), "urllib.request.urlopen")
	if len(send) == 0 || send[0] != request[1] || len(send) > 2 {
		return 0, nil
	}
	if len(send) == 2 && !timeoutArgument.MatchString(send[1]) {
		return 0, nil
	}
	return body[4].line, endpoint
}

var timeoutArgument = regexp.MustCompile(`^timeout\s*=\s*[1-9]\d*$`)

func encodesRecord(expr, data string, names resetImportsByName) bool {
	raw, ok := strings.CutSuffix(expr, ".encode()")
	if !ok {
		return false
	}
	args := recordArgs(names.resolve(raw), "json.dumps")
	if len(args) != 1 {
		return false
	}
	isData := func(s string) bool { return s == data || names.resolve(s) == "json.loads("+data+")" }
	if isData(args[0]) {
		return true
	}
	object := args[0]
	if !strings.HasPrefix(object, "{") || !strings.HasSuffix(object, "}") {
		return false
	}
	seen := make(map[string]bool)
	matched := false
	for _, field := range splitPythonArgs(object[1 : len(object)-1]) {
		key, v, ok := strings.Cut(field, ":")
		key = plainLiteral(key)
		if !ok || key == "" || seen[key] {
			return false
		}
		seen[key] = true
		v = strings.TrimSpace(v)
		if isData(v) {
			matched = true
		} else if plainLiteral(v) == "" {
			return false
		}
	}
	return matched
}

func recordEndpoint(expr, data string) *url.URL {
	args := recordArgs(expr, "urllib.request.Request")
	if len(args) < 2 || len(args) > 3 {
		return nil
	}
	u, err := url.Parse(plainLiteral(args[0]))
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil
	}
	found := false
	for _, arg := range args[1:] {
		k, v, ok := strings.Cut(arg, "=")
		if !ok {
			return nil
		}
		switch strings.TrimSpace(k) {
		case "data":
			if found || strings.TrimSpace(v) != data {
				return nil
			}
			found = true
		case "headers":
			if !strings.HasPrefix(strings.TrimSpace(v), "{") || !strings.HasSuffix(v, "}") {
				return nil
			}
		default:
			return nil
		}
	}
	if !found {
		return nil
	}
	return u
}
