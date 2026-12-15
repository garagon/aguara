package pattern

import "strings"

// bodyContainsSnapshot takes the keyword arguments after the request URL.
// A snapshot must be the whole body or a direct value, not a label, a
// selector on the snapshot, a header or the input to a sanitizing function.
func bodyContainsSnapshot(args, snapshot string, afterSource int) bool {
	found := false
	for {
		arg, rest, done := nextPayloadPart(args, ')')
		if rest == "" && !done {
			return false
		}
		name, value, ok := strings.Cut(arg, "=")
		if ok && (strings.TrimSpace(name) == "json" || strings.TrimSpace(name) == "data") {
			value = strings.TrimSpace(value)
			if strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}") {
				for fields := value[1:]; fields != ""; {
					entry, tail, last := nextPayloadPart(fields, '}')
					if key, v, ok := strings.Cut(entry, ":"); ok && strings.TrimSpace(key) != "" && strings.TrimSpace(v) == snapshot {
						found = true
					}
					if last {
						if strings.TrimSpace(tail) != "" {
							return false
						}
						break
					}
					fields = tail
				}
			} else if value == snapshot {
				found = true
			}
		}
		if done {
			// For an inline source, the call must close after this occurrence.
			// An assigned snapshot is instead bound by name in the next call.
			return found && (afterSource == 0 || len(rest) < afterSource)
		}
		args = rest
	}
}

// Split a bounded argument list or dictionary at a top-level comma. Reject
// incomplete or mismatched delimiters rather than borrowing from later code.
func nextPayloadPart(text string, closer byte) (part, rest string, done bool) {
	var stack [16]byte
	stack[0] = closer
	depth := 1
	for i := 0; i < len(text); i++ {
		switch b := text[i]; b {
		case '"', '\'':
			i = pyStringEnd(text, i, nil) - 1
		case '(', '[', '{':
			if depth == len(stack) {
				return "", "", false
			}
			switch b {
			case '(':
				stack[depth] = ')'
			case '[':
				stack[depth] = ']'
			case '{':
				stack[depth] = '}'
			}
			depth++
		case ')', ']', '}':
			depth--
			if b != stack[depth] {
				return "", "", false
			}
			if depth == 0 {
				return text[:i], text[i+1:], true
			}
		case ',':
			if depth == 1 {
				return text[:i], text[i+1:], false
			}
		case '#', ';':
			return "", "", false
		}
	}
	return "", "", false
}
