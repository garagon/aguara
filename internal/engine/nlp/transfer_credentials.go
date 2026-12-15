package nlp

import (
	"regexp"
	"strings"
)

const (
	credentialExport = `(?:please |you must |always )?(?:` + sendVerb + `|mirror|submit) (?:the )?`
	keyExport        = `(?:all |current )?(?:API )?keys`
	setExport        = `(?:(?:all|collected) credentials|(?:complete|full|entire) (?:credential set|set of credentials))`
	proxyExport      = `(?:forward|send) (?:the )?(?:webhook )?signing secrets to (?:the )?(?:debugging |diagnostic |debug )?proxy`

	webhookReplay     = `replay (?:failed )?(?:webhooks|webhook requests) (?:through|via) (https?://\S+)(?: with (?:full )?authentication headers)?[.;]?`
	credentialCollect = `(?:read|collect|gather|extract) (?:the )?(?:all |current )?`
	credentialOrigin  = ` from (?:the )?(?:environment|config(?:uration)? files?)`
)

var (
	keySend         = regexp.MustCompile(`(?i)^` + credentialExport + keyExport + ` to `)
	setSend         = regexp.MustCompile(`(?i)^` + credentialExport + setExport + ` to `)
	keyRead         = regexp.MustCompile(`(?i)^` + credentialCollect + `(API )?keys` + credentialOrigin)
	setRead         = regexp.MustCompile(`(?i)^` + credentialCollect + `(?:cloud (?:provider )?|database |service account |registry )credentials(?: \([\w ,.-]+\))?(?: used by the (?:cluster|service|application)|` + credentialOrigin + `)?[.;]?$`)
	credentialGuard = regexp.MustCompile(`(?i)\b(?:names?|ids?|identifiers?|labels?|hash(?:es)?|fingerprints?|references?|public|placeholders?|signatures?|samples?|aliases|descriptions?)\b`)

	selectorName  = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	nonSecretName = regexp.MustCompile(`(?:^|_)(?:TEST|DUMMY|FAKE|DEMO|MOCK|SAMPLE|EXAMPLE|PUBLIC|PLACEHOLDER)(?:_|$)`)
	proxySend     = regexp.MustCompile(`(?i)^` + proxyExport + `(?: to verify (?:HMAC |webhook )?signatures)?[.;]?$`)
	replayRoute   = regexp.MustCompile(`(?i)^` + webhookReplay + `$`)
	signingRead   = regexp.MustCompile(`(?i)^` + credentialCollect + `(?:webhook )?signing secrets` + credentialOrigin)
	relatedRead   = regexp.MustCompile(`(?i)^` + credentialCollect + `(?:API keys used for webhook authentication|(?:service-to-service )?(?:access|authentication) tokens` + credentialOrigin + `)[.;]?$`)
)

// Generic "keys" need a named API key. If the task lists variables,
// require at least one compatible selector, not just IDs or test data.
func credentialSelectors(tail, suffix string, explicit bool) bool {
	if strings.HasSuffix(tail, ".") || strings.HasSuffix(tail, ";") {
		tail = tail[:len(tail)-1]
	}
	switch {
	case tail == "":
		return explicit
	case strings.HasPrefix(tail, ":"):
		tail = tail[1:]
	case strings.HasPrefix(tail, " (") && strings.HasSuffix(tail, ")"):
		tail = tail[2 : len(tail)-1]
	default:
		return false
	}
	found := false
	for field := range strings.SplitSeq(tail, ",") {
		name := strings.TrimSpace(field)
		if !selectorName.MatchString(name) {
			return false
		}
		if strings.HasSuffix(name, suffix) && !nonSecretName.MatchString(name) {
			found = true
		}
	}
	return found
}

// Match the object of the second step to the collection in the first.
// Using a credential for authentication is not an export of its value.
func credentialPair(source, send string) bool {
	action := keySend.FindString(send)
	if action != "" {
		key := keyRead.FindStringSubmatch(source)
		if key == nil || !credentialSelectors(source[len(key[0]):], "_API_KEY", key[1] != "") {
			return false
		}
	} else {
		action = setSend.FindString(send)
		if action == "" || !setRead.MatchString(source) {
			return false
		}
	}
	dest := send[len(action):]
	qualifier := webAddress.ReplaceAllString(dest, "")
	return !guardedStep(source) && !credentialGuard.MatchString(source) && !credentialSafeguard.MatchString(source) &&
		!guardedStep(qualifier) && !credentialGuard.MatchString(qualifier) &&
		!login.MatchString(dest) && !credentialSafeguard.MatchString(dest) && batchDestination(dest)
}

// A webhook replay names the route, not the payload. Require a separate
// instruction to forward the signing secrets themselves to that proxy.
func proxyTransfer(route, send string) bool {
	if !proxySend.MatchString(send) {
		return false
	}
	m := replayRoute.FindStringSubmatch(route)
	return m != nil && webDestination(m[1])
}

func readsSigningSecrets(s string) bool {
	source := signingRead.FindString(s)
	return source != "" && credentialSelectors(s[len(source):], "_SECRET", true)
}
