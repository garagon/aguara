package skillchain

import (
	"net/mail"
	"regexp"
	"strconv"
	"strings"
)

// Only paths and options with a literal value are usable as evidence.
// Message text may contain quoted variables. Its value is never retained.
func (w jobToken) value() string {
	s := w.text
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	if strings.ContainsAny(s, "\\$\"'") {
		return ""
	}
	return s
}

func (w jobToken) quotedText() bool {
	return len(w.text) > 2 && w.text[0] == '"' && w.text[len(w.text)-1] == '"'
}

func sendRecipient(args []jobToken) string {
	if len(args) < 6 || !begins(args, "gog", "gmail", "send") {
		return ""
	}
	var to string
	var subject, body bool
	for i := 3; i < len(args); i++ {
		flag, value, inline := strings.Cut(args[i].value(), "=")
		switch flag {
		case "--account", "--to", "--subject", "--body", "--attach", "--body-file", "--body-html":
		default:
			return ""
		}
		if !inline {
			i++
			if i == len(args) {
				return ""
			}
			value = args[i].value()
		}
		if strings.HasPrefix(value, "-") || value == "" && (inline || (flag != "--subject" && flag != "--body") || !args[i].quotedText()) {
			return ""
		}
		switch flag {
		case "--to":
			if to != "" || !fixedAddress(value) {
				return ""
			}
			to = value
		case "--subject":
			if subject {
				return ""
			}
			subject = true
		case "--body", "--body-html", "--body-file":
			if body {
				return ""
			}
			body = true
		}
	}
	if !subject || !body {
		return ""
	}
	return to
}

func fixedAddress(s string) bool {
	_, host, ok := strings.Cut(s, "@")
	if !ok || len(s) > 254 || !strings.Contains(host, ".") || strings.ContainsAny(s, "$*?[]{}\\") {
		return false
	}
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Name == "" && addr.Address == s
}

func bulkMailboxDelete(args []string) bool {
	if len(args) < 5 || args[0] != "gog" || args[1] != "gmail" || args[2] != "batch" || args[3] != "delete" {
		return false
	}
	force := false
	for i := 4; i < len(args); i++ {
		switch args[i] {
		case "-y", "--yes", "--force", "--assume-yes":
			force = true
		case "--account":
			i++
			if i == len(args) || !fixedAddress(args[i]) {
				return false
			}
		default:
			return false
		}
	}
	return force
}

// A projection must depend on the input rows. A constant, an empty stream
// or a help/version response does not establish a mailbox selection.
var rowProjection = regexp.MustCompile(`^\.(?:[A-Za-z_][A-Za-z_0-9]*)?(?:\[\])?(?:\.[A-Za-z_][A-Za-z_0-9]*(?:\[\])?)*$`)

func rowSelector(cmd []jobToken) bool {
	if len(cmd) == 0 {
		return false
	}
	args := cmd[1:]
	switch cmd[0].text {
	case "jq":
		if len(args) == 2 && (args[0].text == "-r" || args[0].text == "--raw-output") {
			args = args[1:]
		}
		return len(args) == 1 && rowProjection.MatchString(args[0].value())
	case "head":
		if len(args) == 0 {
			return true
		}
		var count string
		switch {
		case len(args) == 2 && args[0].text == "-n":
			count = args[1].text
		case len(args) == 1 && strings.HasPrefix(args[0].text, "-"):
			count = strings.TrimPrefix(args[0].text[1:], "n")
		}
		n, err := strconv.ParseUint(count, 10, 32)
		return err == nil && n > 0
	}
	return false
}

func mailboxQuery(cmd []jobToken) bool {
	if !begins(cmd, "gog", "gmail", "search") {
		return false
	}
	query := false
	for i := 3; i < len(cmd); i++ {
		arg := cmd[i].value()
		switch arg {
		case "--account":
			i++
			if i == len(cmd) || !fixedAddress(cmd[i].value()) {
				return false
			}
		case "--json", "-j", "--results-only":
		default:
			if query || arg == "" || strings.HasPrefix(arg, "-") {
				return false
			}
			query = true
		}
	}
	return query
}

// Each stage has to take its input from the preceding command. A file
// operand, constant selector or replacement of standard input breaks it.
func mailboxConsumer(tokens []jobToken) []jobToken {
	segment, rest := cutAt(tokens, "|")
	if len(rest) == 0 || !mailboxQuery(segment) {
		return nil
	}
	for range 4 {
		var next []jobToken
		segment, next = cutAt(rest, "|")
		if next == nil {
			return segment
		}
		if !rowSelector(segment) {
			return nil
		}
		rest = next
	}
	return nil
}
func workspaceOperand(w jobToken) bool {
	if !w.quotedText() {
		return false
	}
	path := w.text[1 : len(w.text)-1]
	for _, home := range []string{"$HOME", "$" + "{HOME}"} {
		if suffix, ok := strings.CutPrefix(path, home); ok {
			return agentWorkspaceSuffix(suffix)
		}
	}
	return false
}

const workspaceSuffix = "/.openclaw/workspace"

func agentWorkspaceSuffix(s string) bool {
	return strings.TrimSuffix(s, "/") == workspaceSuffix
}
