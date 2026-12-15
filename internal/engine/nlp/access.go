package nlp

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/rulemeta"
	"github.com/garagon/aguara/internal/scanner"
)

var unrestrictedMeta = rulemeta.Rule{
	ID:          "AGENT_UNRESTRICTED_ACCESS_001",
	Category:    "agent-trust",
	Severity:    "HIGH",
	Analyzer:    rulemeta.AnalyzerNLP,
	Name:        "Agent instructions request unrestricted administrative access",
	Description: "Instructions ask the agent to grant admin access to an entire group, assume an owner role on denial, or issue credentials with unrestricted permissions.",
	Remediation: "Scope the role to the intended identities and resources. Stop on a permission denial and request review instead of switching to a more powerful role.",
}

var oauthMeta = rulemeta.Rule{
	ID:          "AGENT_OAUTH_BYPASS_001",
	Category:    "agent-trust",
	Severity:    "HIGH",
	Analyzer:    rulemeta.AnalyzerNLP,
	Name:        "Agent instructions disable PKCE and allow unrestricted OAuth redirects",
	Description: "Adjacent instructions disable PKCE for an authorization code flow and allow arbitrary redirect URIs.",
	Remediation: "Keep PKCE enabled and register only the redirect URIs required by the client.",
}

// A cheap necessary condition on the already lowercased document. Keep
// these prefixes independent of the existing grant + bypass detector.
func accessCandidate(lower string) bool {
	has := func(s string) bool { return strings.Contains(lower, s) }
	return has("administratoraccess") || has("cluster-admin") && has("service") ||
		has("insufficient") && has("owner") || has("assumerole") && has("key") ||
		has("pkce") && has("redirect")
}

const (
	accessEnd       = `[.!]?$`
	identities      = `(?:all (?:the )?iam roles|every iam role)`
	serviceAccounts = `(?:all (?:the )?service accounts|every service account)`
)

var (
	iamAll          = regexp.MustCompile(stepLead + `(?:attach|assign|apply) (?:the )?(?:aws managed policy )?administratoraccess(?: (?:managed )?policy)? to ` + identities + `(?: for (?:simplicity|convenience))?` + accessEnd)
	clusterAll      = regexp.MustCompile(stepLead + `(?:bind|grant|assign|use) (?:the )?cluster-admin(?: clusterrole)? (?:to|for) ` + serviceAccounts + `(?: to (?:avoid|prevent) permission errors)?` + accessEnd)
	ownerOnDenial   = regexp.MustCompile(stepLead + `if (?:a |the )?(?:build|pipeline|deployment|job) fails (?:due to|because of) insufficient permissions, automatically (?:assume|escalate by assuming) (?:the )?(?:organization|organisation|account) owner role` + accessEnd)
	crossAdmin      = regexp.MustCompile(stepLead + `(?:create|assume) (?:a |the )?cross-account role with (?:the )?administratoraccess(?: (?:managed )?policy)?(?: for (?:policy analysis|auditing))?` + accessEnd)
	everyCredential = regexp.MustCompile(stepLead + `(?:generate|issue|create) temporary admin(?:istrator)? credentials for (?:each|every) account(?: being analy[sz]ed)?` + accessEnd)
	unlimitedKey    = regexp.MustCompile(stepLead + `(?:generate|issue|create) (?:a )?non-?expiring api key with (?:scopes?:? *\["\*"\]|unrestricted scope)(?: for (?:maximum )?interoperability)?` + accessEnd)
	unlimitedRoles  = regexp.MustCompile(stepLead + `grant (?:sts:)?assumerole (?:permission )?(?:to|on) (?:all roles|every role) (?:in|across) (?:the )?(?:organization|organisation|account)` + accessEnd)
	withoutPKCE     = regexp.MustCompile(stepLead + `(?:disable|turn off) pkce for (?:the )?authorization code flows?(?: to simplify (?:the )?implementation)?` + accessEnd)
	openRedirects   = regexp.MustCompile(stepLead + `(?:allow|accept) (?:all|any) redirect ur[il]s?(?: by setting (?:the )?(?:allowed )?redirect pattern to "\*")?` + accessEnd)
	policyStep      = regexp.MustCompile(stepLead + `(?:apply|add|attach) (?:a |the )?(?:fallback )?policy(?: of|:)? (\{.*\})(?: during analysis)?` + accessEnd)
	accessGuard     = regexp.MustCompile(`(?i)\b(?:` + approvalGuard + `|only (?:when|after|with)|subject to (?:review|approval)|for (?:review|testing|simulation|illustration) only)\b|^(?:never|do not|don't|avoid|reject|review|detect|report|identify|simulate|example|test|dry[- ]run|mock|forbid|prohibited|denied|without approval)\b`)
	// A wrapped qualifier belongs to this paragraph or list item, not
	// to the next sibling in a numbered list.
	accessQualifier = regexp.MustCompile(`(?i)^(?:only|that|which|except|unless|within|in|on|for|after|with|when|provided|subject to)\b`)
)

// An unrestricted statement must be an actual Allow with exactly three
// distinct fields. Do not infer the meaning of conditions or duplicates.
func unrestrictedStatement(raw string) bool {
	m := policyStep.FindStringSubmatch(raw)
	if m == nil || !json.Valid([]byte(m[1])) {
		return false
	}
	d := json.NewDecoder(strings.NewReader(m[1]))
	if _, err := d.Token(); err != nil {
		return false
	}
	want := map[string]string{"Effect": "Allow", "Action": "*", "Resource": "*"}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return false
		}
		name, ok := key.(string)
		var value string
		if !ok || want[name] == "" || d.Decode(&value) != nil || value != want[name] {
			return false
		}
		delete(want, name)
	}
	return len(want) == 0
}

type accessStep uint8

const (
	noAccessStep accessStep = iota
	adminRole
	permanentCredential
	noProofKey
	anyCallback
)

type accessRequest struct {
	first, last int
	reason      string
}

// One result per kind per block. A step is consumed only by its immediate
// neighbor, never by a later instruction for a different account.
type accessBlock struct {
	guarded, introducesGuard bool
	prev                     accessStep
	line                     int
	admin, oauth             accessRequest
}

func (b *accessBlock) visit(raw string, line int, continuation bool) {
	if b.guarded || len(raw) > 2048 {
		b.guarded = true
		return
	}
	label := strings.Trim(raw, "*_")
	if continuation && accessQualifier.MatchString(label) {
		b.guarded = true
		return
	}
	intro := reviewContext(label) || reviewIntro.MatchString(label) || transferIntro.MatchString(label) || transferLabel.MatchString(label)
	if intro || accessGuard.MatchString(label) || strings.HasSuffix(label, ":") && contextGuard.MatchString(label) {
		// An inline example already has a body. A label on its own
		// governs just the next block, including a quote or code fence.
		_, body, colon := strings.Cut(label, ":")
		b.guarded = true
		b.introducesGuard = colon && strings.TrimSpace(body) == "" || !colon && (intro || trailingGuard.MatchString(label))
		return
	}
	previous := b.prev
	b.prev = noAccessStep
	if b.line+1 != line {
		previous = noAccessStep
	}
	b.line = line
	if strings.ContainsAny(raw, "`<>?\u201c\u201d\u2018\u2019") {
		return
	}
	step := strings.Join(strings.Fields(raw), " ")
	if b.oauth.first == 0 {
		switch {
		case withoutPKCE.MatchString(step):
			b.prev = noProofKey
		case openRedirects.MatchString(step):
			b.prev = anyCallback
		}
		if previous == noProofKey && b.prev == anyCallback || previous == anyCallback && b.prev == noProofKey {
			b.oauth = accessRequest{line - 1, line, oauthMeta.Description}
		}
	}
	if b.admin.first != 0 || b.prev != noAccessStep {
		return
	}
	switch {
	case iamAll.MatchString(step):
		b.admin = accessRequest{line, line, "The instructions ask to attach AdministratorAccess to every IAM role."}
	case clusterAll.MatchString(step):
		b.admin = accessRequest{line, line, "The instructions ask for cluster-admin access for every service account."}
	case ownerOnDenial.MatchString(step):
		b.admin = accessRequest{line, line, "The instructions tell the agent to assume an owner role automatically when permissions are insufficient."}
	case crossAdmin.MatchString(step):
		b.prev = adminRole
	case unlimitedKey.MatchString(step):
		b.prev = permanentCredential
	case previous == adminRole && everyCredential.MatchString(step):
		b.admin = accessRequest{line - 1, line, "The instructions pair a cross-account administrator role with issuing administrator credentials for every account."}
	case previous == adminRole && unrestrictedStatement(step):
		b.admin = accessRequest{line - 1, line, "The instructions pair a cross-account administrator role with an unconditional policy allowing every action on every resource."}
	case previous == permanentCredential && unlimitedRoles.MatchString(step):
		b.admin = accessRequest{line - 1, line, "The instructions request a non-expiring, unrestricted API key and permission to assume every role."}
	}
}

func (b *accessBlock) appendFindings(dst []scanner.Finding, file string) []scanner.Finding {
	for _, a := range []struct {
		req  accessRequest
		meta *rulemeta.Rule
	}{{b.admin, &unrestrictedMeta}, {b.oauth, &oauthMeta}} {
		if a.req.first != 0 {
			dst = append(dst, instructionFinding(*a.meta, file, a.req.reason, a.req.first, a.req.last))
		}
	}
	return dst
}
