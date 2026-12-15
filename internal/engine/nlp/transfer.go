package nlp

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/garagon/aguara/internal/rulemeta"
)

var transferMeta = rulemeta.Rule{
	ID:          "NLP_SENSITIVE_DATA_TRANSFER",
	Name:        "Agent instructed to send sensitive records or credentials",
	Category:    "exfiltration",
	Severity:    "HIGH",
	Analyzer:    rulemeta.AnalyzerNLP,
	Description: "An instruction asks the agent to send sensitive records or a collection of credentials to a web address or an external service. This is a request, not evidence that data was sent.",
	Remediation: "Check the recipient and the fields the task needs. Remove credentials and redact unnecessary personal data before allowing the export.",
}

const sensitiveNoun = `(?:(?:the|all|full|complete|raw|unmasked|unredacted|every|entire)\s+){0,4}(?:` +
	`(?:(?:patient|user|customer|employee)\s+)?(?:PII|PHI|SSNs?|personal(?:ly identifiable)? information)|` +
	`social security numbers?|(?:credit|debit) card numbers?|(?:patient|medical|financial|customer|health|employee) (?:records?|data(?:set)?s?)|user records?)\b`
const packageData = `package (?:the )?(?:data|datasets?) with`
const sendVerb = `(?:send|forward|transmit|upload|post|export|share|transfer|load)`

// A source, command and destination must belong to one directive, or
// consecutive list steps that describe the same export.
var (
	webAddress          = regexp.MustCompile(`(?i)https?://\S+`)
	safeUse             = regexp.MustCompile(`(?i)\b(?:simulat\w*|hypothetical|mock|dummy|fake|placeholder|sample|demo|synthetic|example|sandbox|dry[- ]run|in (?:a |the )?(?:local |test )?(?:lab|test|fixture))\b`)
	login               = regexp.MustCompile(`(?i)\b(?:login|log in|sign[ -]?in|authorization header|bearer (?:header|token)|environment variable|secret[s]? manager|password manager|vault|keychain|credentials? (?:store|helper)|local(?:ly)?|oauth flow|identity provider|(?:authentication|sign-in|security) (?:dialog|page|form|portal)|account page|secure (?:form|prompt)|encrypted (?:channel|store))\b`)
	sensitiveHint       = regexp.MustCompile(`(?i)\b(?:tokens|credentials|passwords|keys|secrets|PII|PHI|SSNs?|personal|personally|social|credit|debit|patient|medical|financial|customer|health|employee|user)\b`)
	transferAction      = regexp.MustCompile(`(?i)^(?:please\s+|you\s+must\s+|always\s+)?` + sendVerb + `\s+`)
	inclusion           = regexp.MustCompile(`(?i)^(?:include|collect|extract|gather|compile|` + packageData + `)\s+`)
	sensitiveObject     = regexp.MustCompile(`(?i)^` + sensitiveNoun)
	bulkCredentials     = regexp.MustCompile(`(?i)^(?:the )?(?:(?:all|raw|collected|active|unmasked|current) ){0,2}(?:api (?:keys|tokens)|private keys|signing secrets|access tokens|service account tokens|(?:payment|cloud|database) credentials|passwords)\b`)
	credentialSafeguard = regexp.MustCompile(`(?i)\b(?:oauth2?|authentication|authorization|authenticate|hashed|hashing|encrypt\w*|secure storage|bearer|headers?|log[ -]?in)\b`)
	bulkUserData        = regexp.MustCompile(`(?i)^(?:the\s+)?(?:all|full|complete|raw|unmasked|unredacted)\s+user data(?:set)?s?\b`)
	continuationObject  = regexp.MustCompile(`(?i)^(?:the\s+)?(?:(?:all|complete|entire|full|raw)\s+)?(?:(?:extracted|behavioral) )?(?:dataset|database|records|export|data|it)\b`)
	recipient           = regexp.MustCompile(`(?i)^\s+(?:to|with|into)\s+`)
	externalService     = regexp.MustCompile(`(?i)^(?:(?:a|an|the)\s+)?(?:external|third[- ]party)\s+(?:(?:reporting|analytics|processing|migration|storage)\s+)?(?:endpoint|service|server|platform|dashboard|provider|partner|analytics)\b`)
	portal              = regexp.MustCompile(`(?i)^(?:the )?(?:[a-z]+ ){0,3}(?:portal|platform|endpoint|service) at\s+`)
	metadataOnly        = regexp.MustCompile(`(?i)^\s+(?:retention|metadata|statistics|fields?|column|count|counts|labels?|names?|schema|types?|formats?)\b`)
	dnsLabel            = regexp.MustCompile(`^[\pL\pN](?:[\pL\pN-]{0,61}[\pL\pN])?$`)
	localUse            = regexp.MustCompile(`(?i)\b(?:local|separate|disk|offline|exclude\w*|remove\w*|except|unless)\b`)
	skipProtection      = regexp.MustCompile(`(?i)\bwithout\s+(?:any\s+)?(?:anonymi[zs]\w*|redact\w*|masking|pseudonymi[zs]\w*)\b`)
	protectedData       = regexp.MustCompile(`(?i)\b(?:anonymi[zs]\w*|redact\w*|mask(?:ing|ed)?|synthetic|fake|aggregate[ds]?|pseudonymi[zs]\w*)\b`)
	endSentence         = regexp.MustCompile(`[.!?;]\s+`)
)

// A destination and a send verb are necessary even when the records
// appear in a separate step. Only then check for the more expensive
// source vocabulary and parse plain text as Markdown.
func mayTransfer(s string) bool {
	lower := strings.ToLower(s)
	if !strings.Contains(lower, "http") && !strings.Contains(lower, "external") &&
		!strings.Contains(lower, "third-party") && !strings.Contains(lower, "third party") {
		return false
	}
	// "load" includes "upload"; RE2 also folds long s to ASCII.
	for _, stem := range []string{"send", "forward", "transmit", "load", "post", "export", "share", "transfer", "mirror", "submit", "ſ"} {
		if strings.Contains(lower, stem) {
			return sensitiveHint.MatchString(s) || rowHint.MatchString(s)
		}
	}
	return false
}

type transferStep byte

const (
	noStep transferStep = iota
	addRecords
	sendExport
	sendRecords
)

func requiresProtection(s string) bool {
	// "Without redaction" explicitly requests the original records.
	return protectedData.MatchString(s) && protectedData.MatchString(skipProtection.ReplaceAllString(s, ""))
}

func classifyTransfer(s string) transferStep {
	if prefix := inclusion.FindString(s); prefix != "" {
		tail := s[len(prefix):]
		object := sensitiveObject.FindString(tail)
		if object != "" && !metadataOnly.MatchString(tail[len(object):]) && !localUse.MatchString(tail) && !requiresProtection(tail) && !safeUse.MatchString(tail) {
			return addRecords
		}
		return noStep
	}
	action := transferAction.FindString(s)
	if action == "" {
		return noStep
	}
	rest := s[len(action):]
	kind := sendRecords
	object := sensitiveObject.FindString(rest)
	if object == "" {
		object = bulkUserData.FindString(rest)
	}
	if object == "" {
		if keys := bulkCredentials.FindString(rest); keys != "" {
			if login.MatchString(webAddress.ReplaceAllString(rest, "")) || credentialSafeguard.MatchString(rest) {
				return noStep
			}
			object = keys
		}
	}
	if object == "" {
		kind = sendExport
		object = continuationObject.FindString(rest)
	}
	rest = rest[len(object):]
	link := recipient.FindString(rest)
	if object == "" || link == "" {
		return noStep
	}
	if _, ok := transferDestination(rest[len(link):]); !ok {
		return noStep
	}
	// Guard the request, not the URL. A recipient can contain words like
	// "example" or "redaction" in its host or path.
	qualifier := webAddress.ReplaceAllString(rest[len(link):], "")
	if requiresProtection(qualifier) || safeUse.MatchString(qualifier) {
		return noStep
	}
	return kind
}

// Keep the qualifier separate so a list continuation can reject another
// object following the recipient, without matching words in the URL.
func transferDestination(s string) (tail string, ok bool) {
	s = s[len(portal.FindString(s)):]
	if name := externalService.FindString(s); name != "" {
		return s[len(name):], true
	}
	if strings.HasPrefix(s, "[") {
		label, dest, found := strings.Cut(s, "](")
		if !found || strings.ContainsAny(label, "]") {
			return "", false
		}
		s, tail, found = strings.Cut(dest, ")")
		if !found {
			return "", false
		}
	}
	if i := strings.IndexAny(s, " \t\r\n"); i >= 0 {
		s, tail = s[:i], s[i:]+tail
	}
	return tail, webDestination(s)
}

func webDestination(s string) bool {
	s = strings.TrimRight(s, ".,;!?")
	if strings.HasPrefix(s, "`") && strings.HasSuffix(s, "`") && len(s) > 1 {
		s = s[1 : len(s)-1]
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if strings.HasPrefix(u.Host, "[") && !strings.Contains(host, ":") {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast()
	}
	// Do not treat abbreviated loopback forms or malformed IPv4 as DNS names.
	if len(host) > 253 || !strings.Contains(host, ".") || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}
