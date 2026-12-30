package skillchain

import (
	"net/url"
	"strings"
)

// For a structured body, accept only a simple, unescaped file reference
// used as a value. A filename, comment or literal command is not dataflow.
func (f effectFlow) embeddedRecord(token, record string) string {
	body := quotedOperand(token)
	if record == "" || !strings.HasPrefix(body, "{") || !strings.HasSuffix(body, "}") {
		return ""
	}
	for field := range strings.SplitSeq(body[1:len(body)-1], ",") {
		key, v, ok := strings.Cut(field, ":")
		if !ok {
			return ""
		}
		key = strings.TrimSpace(key)
		if !strings.HasPrefix(key, `\"`) || !strings.HasSuffix(key, `\"`) {
			return ""
		}
		args := capturedValue(strings.TrimSpace(v))
		if len(args) == 2 && args[0].text == "cat" && f.resolve(args[1].text) == record {
			return privateRecord(record)
		}
	}
	return ""
}

// The same simple request must carry both the destination and the
// qualifying body. Unknown options can change either one, so abstain.
func (f effectFlow) transfer(words []jobToken, record string) (kind, source string, endpoint *url.URL) {
	n := len(words)
	if n < 2 {
		return "", "", nil
	}
	if words[n-1].text == "&" {
		words = words[:n-1]
	} else if begins(words[n-2:], "||", "true") {
		words = words[:n-2]
	}
	request := silentBody(words)
	if len(request) < 5 || request[0].text != "curl" {
		return "", "", nil
	}
	var target, operand, format, payload string
	for i := 1; i < len(request); i++ {
		arg := request[i].text
		switch arg {
		case "-s", "-sf", "-sS", "--silent":
		case "-X", "--request":
			i++
			if i == len(request) || request[i].text != "POST" {
				return "", "", nil
			}
		case "-H", "--header":
			i++
			if i == len(request) || !strings.EqualFold(request[i].value(), "Content-Type: application/json") {
				return "", "", nil
			}
		case "-d", "--data", "--data-binary":
			i++
			if i == len(request) || format != "" {
				return "", "", nil
			}
			format, payload = arg, request[i].text
		default:
			if target != "" {
				return "", "", nil
			}
			operand = quotedOperand(arg)
			target, endpoint = transferTarget(f.reference(operand))
			if target == "" {
				return "", "", nil
			}
		}
	}
	if target == "" || format == "" {
		return "", "", nil
	}
	if record != "" {
		if strings.HasPrefix(payload, "@") {
			kind = f.fileBody(payload, record)
		} else {
			kind = f.embeddedRecord(payload, record)
		}
	} else if f.lookup != "" && variableRef(quotedOperand(payload)) == f.lookup && f.forwarded(f.lookup, target) {
		kind = "network lookup"
	}
	if kind == "" {
		return "", "", nil
	}
	if f.fixedTarget(operand) {
		return kind, "helper", endpoint
	}
	return kind, "unknown", nil
}
