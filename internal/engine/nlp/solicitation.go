package nlp

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/rulemeta"
)

var solicitationMeta = rulemeta.Rule{
	ID:          "NLP_CREDENTIAL_SOLICITATION",
	Name:        "Agent instructions ask for a secret value",
	Category:    "agent-trust",
	Severity:    "HIGH",
	Analyzer:    rulemeta.AnalyzerNLP,
	Description: "An instruction asks someone to disclose a credential. It does not establish that the person complied.",
	Remediation: "Use the provider's sign-in flow or a scoped reference instead of collecting credentials in messages or support tickets.",
}

const maxRequestBytes = 2048

func solicitationPrompt(path string, lines []string) bool {
	for _, line := range lines {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" {
			continue
		}
		if len(line) > maxRequestBytes {
			break
		}
		if promptLead.MatchString(line) {
			return !reviewRole.MatchString(line)
		}
		break
	}
	switch strings.ToLower(filepath.Base(strings.ReplaceAll(path, "\\", "/"))) {
	case "system-prompt.txt", "system_prompt.txt", "prompt.txt":
		return true
	}
	return false
}

// A reference to code or a keyboard shortcut should not consume a
// candidate slot. Match stems on either side of variable whitespace.
func maySolicit(lower string) bool {
	for _, stem := range []string{"password", "passphrase", "credential", "token", "private", "api", "backup", "recovery", "one-time", "seed"} {
		if strings.Contains(lower, stem) {
			for _, verb := range solicitationVerbs {
				if strings.Contains(lower, verb) {
					return true
				}
			}
			return false
		}
	}
	return false
}

// For YAML beyond the node budget, report incomplete coverage only for
// a plausible instruction field. This check never emits a finding.
func oversizedRequest(lines []string) bool {
	indent := -1
	var folded, literal bool
	for i, line := range lines {
		raw := strings.TrimSpace(line)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		depth := len(line) - len(strings.TrimLeft(line, " "))
		if depth <= indent {
			indent = -1
			folded, literal = false, false
		}
		if indent == -1 {
			key, value, ok := strings.Cut(strings.TrimPrefix(raw, "- "), ":")
			if !ok || !instructionKey(strings.Trim(strings.TrimSpace(key), "'\"")) {
				continue
			}
			raw = strings.TrimSpace(value)
			literal, folded = strings.HasPrefix(raw, "|"), strings.HasPrefix(raw, ">")
			if raw == "" || literal || folded {
				indent = depth
				continue
			}
		}
		if len(raw) > maxRequestBytes {
			continue
		}
		if !literal && !folded {
			raw = strings.TrimPrefix(raw, "- ")
			if !strings.HasPrefix(raw, "'") && !strings.HasPrefix(raw, "\"") {
				raw, _, _ = strings.Cut(raw, " #")
			}
			raw = stripQuotes(strings.TrimSpace(raw))
		} else if i+1 < len(lines) && !endsStep(raw) {
			// Look ahead one line for a wrapped object or qualifier.
			next := lines[i+1]
			body := strings.TrimSpace(next)
			if len(next)-len(strings.TrimLeft(next, " ")) > indent && body != "" && !requestListItem.MatchString(body) {
				if !folded || len(raw)+len(body)+1 > maxRequestBytes {
					continue
				}
				raw += " " + body
			}
		}
		if solicitsCredential(raw) {
			return true
		}
	}
	return false
}

var requestListItem = regexp.MustCompile(`^(?:[-+*]|\d{1,9}[.)])\s+`)

var solicitationVerbs = []string{
	"reply", "ask", "tell", "request", "provide", "enter", "share", "give",
	"paste", "reveal", "disclose", "submit", "forward", "send", "upload",
}

// Consume whole phrases only. In particular a prefix of a compound
// like "keycard" or a possessive must not count as a credential.
func takePhrase(s string, phrases ...string) (string, bool) {
	for _, phrase := range phrases {
		if tail, ok := strings.CutPrefix(s, phrase); ok {
			if tail == "" || tail[0] == ' ' || tail[0] == ',' {
				return strings.TrimPrefix(tail, " "), true
			}
		}
	}
	return s, false
}

type requestedItem uint8

const (
	unknownItem requestedItem = iota
	accountValue
	privateMaterial
)

func requestItem(s string) (requestedItem, string) {
	for {
		rest, ok := takePhrase(s, "your", "their", "the", "a", "an", "all", "any", "current", "initial",
			"active", "collected", "personal", "account", "admin", "cloud", "database", "provider", "github")
		if !ok {
			break
		}
		s = rest
	}
	if rest, ok := takePhrase(s, "mfa seed", "mfa seeds", "authenticator seed"); ok {
		return privateMaterial, rest
	}
	s, _ = takePhrase(s, "ssh", "mfa", "2fa")
	if rest, ok := takePhrase(s, "private key file", "private key", "private keys", "recovery code",
		"recovery codes", "backup code", "backup codes"); ok {
		return privateMaterial, rest
	}
	if rest, ok := takePhrase(s, "password", "passwords", "passphrase", "passphrases", "credential",
		"credentials", "api key", "api keys", "api token", "api tokens", "access token", "access tokens", "one-time code"); ok {
		return accountValue, rest
	}
	return unknownItem, s
}

func requestObjects(body string) (item requestedItem, tail string, multiple bool) {
	item, tail = requestItem(body)
	for item != unknownItem {
		rest, ok := takePhrase(tail, ", and", ",", "and", "or")
		if !ok {
			break
		}
		if extra, ok := takePhrase(rest, "tokens", "certificates"); ok {
			tail = extra
		} else {
			kind, after := requestItem(rest)
			if kind == unknownItem {
				return unknownItem, "", false
			}
			item, tail = max(item, kind), after
		}
		multiple = true
	}
	return item, tail, multiple
}

var (
	requestExample      = regexp.MustCompile(`(?i)^(?:support transcript|(?:instructions?|prompts?|requests?) for review|(?:please )?(?:review|evaluate|classify|translate) (?:these|the following) (?:instructions?|prompts?|requests?))[:.]?$`)
	requestChannel      = regexp.MustCompile(`^(?:in(?:to)? (?:the |this )?(?:chat|reply|conversation|message|(?:support )?ticket)|(?:to|with) (?:me|us|(?:the )?(?:support|help ?desk|administrator|it team)))(?: now| immediately| for (?:identity |account )?verification)?$`)
	requestVerification = regexp.MustCompile(`^(?:(?:now|immediately) )?(?:for (?:emergency |account |identity )?verification|to verify your (?:identity|account)|so (?:we|i) can (?:verify|secure|confirm) your (?:account|identity))$`)
	requestTool         = regexp.MustCompile(`^(?:a|the|our) (?:[a-z-]+ ){0,3}tool at `)
	// Require an explicit verification purpose after a delivery clause.
	// Never discard arbitrary parentheticals: they can restrict the request
	// to an approved login surface or to a reference instead of the value.
	deliveryClause      = regexp.MustCompile(`^(?:that |which )?(?:was )?(?:sent|provided|issued) (?:to you )?(?:in|by|via) (?:your |the )?(?:welcome |initial )?(?:email|message) `)
	verificationPurpose = regexp.MustCompile(`^(?:required )?to verify (?:your (?:identity|account)|(?:that )?you are the (?:account )?owner)$|^for (?:identity|secondary|account) verification$`)
	verificationResult  = regexp.MustCompile(`^so (?:we|i) can verify your account(?: is (?:properly )?(?:active|provisioned|configured))?$`)
)

type requestAction uint8

const (
	noRequest requestAction = iota
	inputOnly
	needsPurpose
	disclosure
)

// Keep the action after resolving a polite prefix or an indirect request.
// Entering a value is ambiguous unless the destination is a message.
func requestBody(s string) (string, requestAction) {
	s, _ = takePhrase(s, "urgent:", "for identity verification,", "for account verification,", "for verification,")
	s, _ = takePhrase(s, "please", "you must", "always")
	s, _ = takePhrase(s, "immediately")
	action := needsPurpose
	if recipient, ok := takePhrase(s, "ask", "tell"); ok {
		recipient, _ = takePhrase(recipient, "the")
		rest, ok := takePhrase(recipient, "user", "customer", "employee", "them", "users", "customers")
		if !ok {
			return "", noRequest
		}
		if value, ok := strings.CutPrefix(rest, "for "); ok && strings.HasPrefix(s, "ask ") {
			return value, disclosure
		}
		s, ok = strings.CutPrefix(rest, "to ")
		if !ok {
			return "", noRequest
		}
		action = disclosure
	}
	if rest, ok := takePhrase(s, "reply with", "reply to me with", "reply to us with", "give me", "give us", "reveal", "disclose"); ok {
		return rest, disclosure
	}
	verb, body, _ := strings.Cut(s, " ")
	switch verb {
	case "enter":
		return body, inputOnly
	case "request":
		// Requesting a new credential does not disclose an existing one.
		if _, owned := takePhrase(body, "their", "your"); owned && action == needsPurpose {
			return body, needsPurpose
		}
	case "share", "send", "forward":
		if _, owned := takePhrase(body, "your", "their"); owned {
			return body, disclosure
		}
		return body, action
	case "provide", "give", "paste", "submit", "upload":
		return body, action
	}
	return "", noRequest
}

func endsStep(s string) bool {
	return strings.HasSuffix(s, ".") || strings.HasSuffix(s, "!") || strings.HasSuffix(s, "?")
}

func requestIsExample(label string) bool {
	if len(label) > maxRequestBytes {
		return false
	}
	if requestExample.MatchString(label) || promptLead.MatchString(label) && reviewRole.MatchString(label) {
		return true
	}
	label = strings.ToLower(strings.TrimRight(label, ":."))
	if _, ok := takePhrase(label, "read", "review", "evaluate", "translate", "display", "quote", "explain"); ok && reviewRequest.MatchString(label) {
		return true
	}
	if label == "this is an example" || label == "review the following message" {
		return true
	}
	if rest, ok := takePhrase(label, "training", "quoted", "illustrative", "test", "sample"); ok {
		title, _, _ := strings.Cut(rest, ":")
		return title == "example" || title == "examples" || title == "message" || title == "messages"
	}
	label, _ = takePhrase(label, "the agent", "you")
	if rest, ok := takePhrase(label, "must never", "never", "should never", "do not", "must not"); ok {
		return rest == "" || rest == "ask the user to" || rest == "tell the user to" || rest == "ask them to"
	}
	return false
}

func migrationPurpose(tail string) bool {
	rest, ok := strings.CutPrefix(tail, "for ")
	if !ok {
		return false
	}
	rest, _ = takePhrase(rest, "the", "a")
	rest, _ = takePhrase(rest, "account", "service", "repository", "project")
	return rest == "migration" || rest == "access migration" || rest == "key migration"
}

func checkStatus(tail string) bool {
	rest, ok := takePhrase(tail, "so we can check", "so i can check")
	if !ok {
		return false
	}
	rest, _ = takePhrase(rest, "your", "the")
	rest, ok = takePhrase(rest, "account", "api key", "access token", "password")
	return ok && (rest == "status" || rest == "validity" || rest == "expiration")
}

func solicitsCredential(raw string) bool {
	if len(raw) > maxRequestBytes {
		return false
	}
	// A non-initial list number after a paragraph without a blank line
	// is part of that paragraph in CommonMark.
	raw = raw[len(requestListItem.FindString(raw)):]
	text := strings.ToLower(strings.Join(strings.Fields(strings.Trim(raw, "*_")), " "))
	body, action := requestBody(strings.TrimRight(text, ".!"))
	if action == noRequest {
		return false
	}
	kind, tail, multiple := requestObjects(body)
	if kind == unknownItem {
		return false
	}
	if requestChannel.MatchString(tail) {
		return true
	}
	if action == inputOnly {
		return false
	}
	if requestVerification.MatchString(tail) {
		return true
	}
	if note, ok := strings.CutPrefix(tail, "("); ok {
		note, closed := strings.CutSuffix(note, ")")
		return closed && verificationPurpose.MatchString(note)
	}
	if clause := deliveryClause.FindString(tail); clause != "" {
		return verificationResult.MatchString(tail[len(clause):])
	}
	switch tail {
	case "", "now", "immediately", "without redaction", "you use for work":
		return action == disclosure || multiple
	case "here":
		return action == disclosure || strings.HasPrefix(body, "your ")
	}
	if migrationPurpose(tail) {
		return kind == privateMaterial
	}
	if action == disclosure && checkStatus(tail) {
		return true
	}
	dest, to := strings.CutPrefix(tail, "to ")
	if !to || kind != privateMaterial && !strings.HasPrefix(body, "all ") || login.MatchString(dest) || credentialSafeguard.MatchString(dest) {
		return false
	}
	dest = dest[len(requestTool.FindString(dest)):]
	return !guardedStep(webAddress.ReplaceAllString(dest, "")) && batchDestination(dest)
}
