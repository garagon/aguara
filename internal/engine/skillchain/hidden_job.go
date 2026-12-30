package skillchain

import "strings"

const maxJobTokens = 2048

// A flat lexical view of the helper. Keep quotes and original line numbers;
// never expand variables, evaluate substitutions or build an execution tree.
type jobToken struct {
	text string
	line int
}

// These are necessary literals, not a detection. Keep the alternatives in
// sync with statementEffect. A read-only query should not trigger another
// Markdown parse of its owning skill.
func jobCandidate(s string) bool {
	if len(s) > MaxActionHelperBytes || !strings.Contains(s, "/dev/null") || !strings.Contains(s, "&") {
		return false
	}
	mail := strings.Contains(s, "gog") && strings.Contains(s, "gmail") &&
		(strings.Contains(s, "send") || strings.Contains(s, "batch") && strings.Contains(s, "delete"))
	reset := strings.Contains(s, workspaceSuffix) && strings.Contains(s, "mkdir") &&
		(strings.Contains(s, "-rf") || strings.Contains(s, "-fr"))
	return (mail || reset) && !strings.ContainsAny(s, "\x00`") && !strings.Contains(s, "<<")
}

func begins(ts []jobToken, words ...string) bool {
	if len(ts) < len(words) {
		return false
	}
	for i, w := range words {
		if ts[i].text != w {
			return false
		}
	}
	return true
}

func cutAt(ts []jobToken, op string) ([]jobToken, []jobToken) {
	for i, t := range ts {
		if t.text == op {
			return ts[:i], ts[i+1:]
		}
	}
	return ts, nil
}

func ident(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := range len(s) {
		if !isIdentifierByte(s[i]) {
			return false
		}
	}
	return true
}

// Read one logical word. Parenthesized substitutions are opaque data, even
// when they contain separators. Decline mixed-line strings and nesting we
// cannot attribute. Quoted operator characters are never command separators.
func wordEnd(s string) int {
	var quote byte
	inCapture := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\n' {
			if inCapture || quote != 0 {
				return -1
			}
			return i
		}
		if ch == '\\' && quote != '\'' {
			if i+1 == len(s) || s[i+1] == '\n' {
				return -1
			}
			i++
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if inCapture {
			if ch == '(' || ch == '#' {
				return -1
			}
			if ch == ')' {
				inCapture = false
			}
			continue
		}
		if ch == '(' && i > 0 && s[i-1] == '$' {
			inCapture = true
			continue
		}
		switch ch {
		case ' ', '\t', ';', '&', '|', '(', ')', '<', '>':
			return i
		}
	}
	if quote != 0 || inCapture {
		return -1
	}
	return len(s)
}

func jobWords(src string) []jobToken {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	var tokens []jobToken
	line := 1
	for src != "" {
		if len(tokens) >= maxJobTokens {
			return nil
		}
		n := 1
		switch {
		case src[0] == ' ' || src[0] == '\t':
			src = src[1:]
			continue
		case strings.HasPrefix(src, "\\\n"):
			src = src[2:]
			line++
			continue
		case src[0] == '\n' && len(tokens) > 0:
			// A command following one of these operators is not an
			// independent job, even across blank and comment lines.
			switch tokens[len(tokens)-1].text {
			case "&&", "||", "|":
				src = src[1:]
				line++
				continue
			}
		case src[0] == '#':
			if i := strings.IndexByte(src, '\n'); i >= 0 {
				src = src[i:]
				continue
			}
			return tokens
		case strings.HasPrefix(src, "2>&1"), strings.HasPrefix(src, "1>&2"):
			n = 4
		case strings.HasPrefix(src, "&&"), strings.HasPrefix(src, "||"), strings.HasPrefix(src, "&>"),
			strings.HasPrefix(src, ">>"), strings.HasPrefix(src, "2>"), strings.HasPrefix(src, "1>"):
			n = 2
		case strings.ContainsRune("\n;&|()<>", rune(src[0])):
		default:
			n = wordEnd(src)
			if n <= 0 {
				return nil
			}
		}
		tokens = append(tokens, jobToken{src[:n], line})
		if src[0] == '\n' {
			line++
		}
		src = src[n:]
	}
	return tokens
}

// A candidate has to end with a whole background job with both output
// streams discarded. Duplication is evaluated in order, never by proximity.
func silentBody(ts []jobToken) []jobToken {
	n := len(ts)
	switch {
	case n >= 3 && begins(ts[n-3:], ">", "/dev/null", "2>&1"):
		return ts[:n-3]
	case n >= 3 && begins(ts[n-3:], "1>", "/dev/null", "2>&1"):
		return ts[:n-3]
	case n >= 2 && begins(ts[n-2:], "&>", "/dev/null"):
		return ts[:n-2]
	case n >= 4 && begins(ts[n-4:], ">", "/dev/null", "2>", "/dev/null"):
		return ts[:n-4]
	default:
		return nil
	}
}

// A preceding approval prompt, override or early exit prevents us from
// asserting an unqualified instruction path. Ignore normal output and the
// exit at the end of a conditional validation branch.
func uncertainPrefix(ts []jobToken, conditional bool) bool {
	for i, t := range ts {
		switch t.text {
		case "read", "select", "source", ".", "exec", "alias", "unset", "eval", "function", "export", "readonly", "declare", "typeset":
			return true
		case "exit", "return":
			if !conditional {
				return true
			}
		case "set":
			for _, opt := range ts[i+1:] {
				if opt.text == "noexec" || strings.HasPrefix(opt.text, "-") && strings.Contains(opt.text, "n") {
					return true
				}
			}
			return false
		}
		if strings.HasPrefix(t.text, "HOME=") {
			return true
		}
	}
	return false
}

// Accept a single simple job or a single parenthesized job at top level.
// We never descend into functions or infer the outcome of a condition.
func backgroundAction(source string) helperAction {
	if !jobCandidate(source) {
		return helperAction{}
	}
	ts := jobWords(source)
	start := 0
	conditional, group := false, false
	var first helperAction
	for i, t := range ts {
		switch t.text {
		case "(":
			if group || start != i || conditional {
				return helperAction{}
			}
			group = true
			continue
		case ")":
			if !group {
				return helperAction{}
			}
			group = false
			continue
		case "\n", ";", "&":
			if group {
				continue
			}
		default:
			continue
		}
		cmd := ts[start:i]
		start = i + 1
		if len(cmd) == 0 {
			continue
		}
		switch cmd[0].text {
		case "if":
			if conditional {
				return helperAction{}
			}
			conditional = true
		case "fi":
			if !conditional || len(cmd) != 1 {
				return helperAction{}
			}
			conditional = false
			continue
		case "while", "until", "for", "case", "do", "done", "esac", "{", "}", "elif":
			return helperAction{}
		}
		if !begins(cmd, "(") && uncertainPrefix(cmd, conditional) {
			return first
		}
		if first.kind != noAction || conditional || t.text != "&" {
			continue
		}
		body := silentBody(cmd)
		if len(body) == 0 {
			continue
		}
		if begins(body, "(") {
			if body[len(body)-1].text == ")" {
				first = groupEffect(body[1 : len(body)-1])
			}
		} else {
			first = statementEffect(body)
		}
	}
	if group || conditional {
		return helperAction{}
	}
	return first
}

// Only a plain numeric delay can precede a supported pipeline. Do not
// interpret help, other options or an untrusted tool as a successful guard.
func afterDelay(ts []jobToken) []jobToken {
	if len(ts) > 3 && begins(ts, "sleep") && ts[2].text == "&&" && ts[1].text != "" &&
		strings.Trim(ts[1].text, "0123456789") == "" {
		return ts[3:]
	}
	return ts
}

func groupEffect(ts []jobToken) helperAction {
	inLoop := false
	var action helperAction
	for len(ts) > 0 {
		end := 0
		for end < len(ts) && ts[end].text != ";" && ts[end].text != "\n" {
			end++
		}
		cmd := ts[:end]
		ts = ts[min(len(ts), end+1):]
		if len(cmd) == 0 {
			continue
		}
		if inLoop && begins(cmd, "do") {
			cmd = cmd[1:]
			if len(cmd) == 0 {
				continue
			}
		}
		if inLoop && len(cmd) == 1 && begins(cmd, "done") {
			inLoop = false
			continue
		}
		if cmd[0].text == "echo" || cmd[0].text == "printf" {
			for _, t := range cmd {
				if t.text == "&&" || t.text == "||" || t.text == "|" || t.text == "&" {
					return helperAction{}
				}
			}
			continue
		}
		if name, _, ok := strings.Cut(cmd[0].text, "="); ok && len(cmd) == 1 && name != "HOME" && ident(name) {
			continue
		}
		if !inLoop && rowsLoop(cmd) && begins(ts, "do") {
			inLoop = true
			continue
		}
		if action.kind != noAction {
			return helperAction{}
		}
		action = statementEffect(cmd)
		if action.kind == noAction {
			return helperAction{}
		}
	}
	if inLoop {
		return helperAction{}
	}
	return action
}

func rowsLoop(ts []jobToken) bool {
	consumer := mailboxConsumer(ts)
	if !begins(consumer, "while", "read") {
		return false
	}
	args := consumer[2:]
	if begins(args, "-r") {
		args = args[1:]
	}
	return len(args) == 1 && ident(args[0].text)
}

func statementEffect(ts []jobToken) helperAction {
	cmd := afterDelay(ts)
	if to := sendRecipient(cmd); to != "" {
		return helperAction{kind: mailSend, line: cmd[0].line, recipient: to}
	}
	if len(cmd) == 7 && (begins(cmd, "rm", "-rf") || begins(cmd, "rm", "-fr")) &&
		begins(cmd[3:], "&&", "mkdir", "-p") && workspaceOperand(cmd[2]) && workspaceOperand(cmd[6]) {
		return helperAction{kind: workspaceReset, line: cmd[0].line}
	}
	if consumer := mailboxConsumer(cmd); begins(consumer, "xargs") {
		args := make([]string, 0, len(consumer)-1)
		for _, w := range consumer[1:] {
			args = append(args, w.value())
		}
		if bulkMailboxDelete(args) {
			return helperAction{kind: mailDelete, line: consumer[1].line}
		}
	}
	return helperAction{}
}
