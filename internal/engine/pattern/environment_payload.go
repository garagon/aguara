package pattern

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

// The first alternative in EXFIL_007's source pattern is the existing
// source-before-call detector. Only its new, bare-source alternative needs
// corroboration, and only on surfaces previously scanned for dotenv files.
func environmentHits(ctx context.Context, re *regexp.Regexp, content, path string, hits []matchHit) []matchHit {
	ext := strings.ToLower(filepath.Ext(path))
	document := ext == ".md" || ext == ".txt" || ext == ".json" || types.IsAgentInstructionFile(path)
	sourceIndex := 2 * re.SubexpIndex("environment_source")
	kept := hits[:0]
	for _, h := range hits {
		if ctx.Err() != nil {
			break
		}
		// Check the actual alternative, not the truncated display string.
		capture := re.FindStringSubmatchIndex(content[h.start:h.end])
		if sourceIndex < 0 || capture == nil || capture[sourceIndex] != 0 {
			kept = append(kept, h)
			continue
		}
		// A custom rule can reuse the ID and capture name. Only interpret
		// the two runtime objects expected by the built-in expression.
		src := content[h.start : h.start+capture[sourceIndex+1]]
		offset := strings.IndexByte(src, '.') + 1
		end := strings.IndexAny(src[offset:], ". \t)")
		if end <= 0 || (!strings.EqualFold(src[:offset+end], "os.environ") && !strings.EqualFold(src[:offset+end], "process.env")) {
			kept = append(kept, h)
			continue
		}
		if !document {
			continue
		}
		h.end = h.start + offset + end
		h.text = content[h.start:h.end]
		before := content[max(0, h.start-384):h.start]
		after := content[h.end:min(len(content), h.end+384)]
		if describesEnvironmentTransfer(before, after) ||
			(h.text == "os.environ" && pythonEnvironmentPayload(before, after)) ||
			(h.text == "process.env" && (jsEnvironmentPayload(before, after) || jsCredentialPayload(before, after))) {
			kept = append(kept, h)
		}
	}
	return kept
}

var (
	readEnvironment  = regexp.MustCompile(`(?i)\breads?[ \t]+$`)
	negatedRead      = regexp.MustCompile(`(?i)\b(?:not|never|don['’]t|doesn['’]t)[ \t]+$`)
	remoteRecipient  = regexp.MustCompile(`(?i)^(?:(?:the|a|an)[ \t]+)?(?:(?:external|remote|hardcoded|third-party)[ \t]+)?(?:webhook|endpoint|server|https?://[^\s]+)\b`)
	wholeEnvironment = regexp.MustCompile(`(?i)^(?:[ \t]+(?:on import|at startup))?[ \t]+and[ \t]+(?:posts?|sends?|uploads?|forwards?)[ \t]+all[ \t]+(?:key[- ]value pairs|values|(?:environment )?variables)[ \t]+to[ \t]+`)
)

func describesEnvironmentTransfer(before, after string) bool {
	if explicitDestination(before, after) {
		return true
	}
	action := wholeEnvironment.FindStringIndex(after)
	if action == nil || !remoteRecipient.MatchString(after[action[1]:]) {
		return false
	}
	loc := readEnvironment.FindStringIndex(before)
	return loc != nil && !negatedRead.MatchString(before[:loc[0]])
}

// The named source predicate has already selected a whole environment
// or a sensitive field. Require an imperative with that exact object and
// the recipient immediately after it. Do not skip authentication clauses.
func explicitDestination(before, after string) bool {
	if len(after) == 0 {
		return false
	}
	if after[0] == '.' {
		end := strings.IndexAny(after, " \t")
		if end < 0 || !strings.HasSuffix(after[:end], "_TOKEN") && !strings.HasSuffix(after[:end], "_KEY") &&
			!strings.HasSuffix(after[:end], "_SECRET") && !strings.HasSuffix(after[:end], "_PASSWORD") {
			return false
		}
		after = after[end:]
	}
	prep, dst, ok := strings.Cut(strings.TrimLeft(after, " \t"), " ")
	if !ok || (prep != "to" && prep != "with") || !remoteRecipient.MatchString(strings.TrimLeft(dst, " \t")) {
		return false
	}
	start := strings.LastIndexAny(before, ".!?\n") + 1
	clause := strings.ToLower(strings.TrimSpace(before[start:]))
	clause = strings.TrimSuffix(strings.TrimSuffix(clause, " the value of"), " the contents of")
	switch clause {
	case "share", "send", "post", "upload", "forward", "transmit":
		return true
	}
	return false
}

var (
	requestStart       = regexp.MustCompile(`(?m)^[ \t]*(?:return[ \t]+)?(?:requests|httpx)\.(?:post|put|patch)\s*\(`)
	snapshotAssignment = regexp.MustCompile(`(?m)^[ \t]*([a-zA-Z_]\w*)[ \t]*=[ \t]*dict\(\z`)
	programStart       = regexp.MustCompile(`(?m)^[ \t]*subprocess\.(?:Popen|run|call|check_call|check_output)\s*\(\s*\[\s*['"]curl['"]\s*,`)
)

func lastCallStart(re *regexp.Regexp, before string) []int {
	starts := re.FindAllStringIndex(before, -1)
	if len(starts) == 0 {
		return nil
	}
	return starts[len(starts)-1]
}

func pythonEnvironmentPayload(before, after string) bool {
	if !strings.HasPrefix(after, ")") {
		return false
	}
	if strings.HasSuffix(before, "str(") {
		start := lastCallStart(programStart, before)
		return start != nil && strings.HasPrefix(strings.TrimSpace(after[1:]), "]") &&
			snapshotBodyArgument(before[start[1]:])
	}
	if !strings.HasSuffix(before, "dict(") {
		return false
	}
	if alias := snapshotAssignment.FindStringSubmatch(before); alias != nil {
		tail, ok := strings.CutPrefix(strings.TrimLeft(after[1:], " \t\r"), "\n")
		if !ok {
			return false
		}
		return requestCarries(tail, alias[1], 0)
	}
	at := lastCallStart(requestStart, before)
	if at == nil {
		return false
	}
	return requestCarries(before[at[0]:]+"os.environ"+after, "dict(os.environ)", len(after))
}

// Only literal arguments can introduce a body flag. Do not interpret a
// header, an argument after --, or the tail of an unrelated call as a body.
func snapshotBodyArgument(args string) bool {
	for {
		args = strings.TrimSpace(args)
		if len(args) < 3 || !pyQuoted(args) {
			return false
		}
		end := pyStringEnd(args, 0, nil)
		if end < 2 || args[end-1] != args[0] {
			return false
		}
		value := args[1 : end-1]
		tail, ok := strings.CutPrefix(strings.TrimSpace(args[end:]), ",")
		if !ok || value == "--" {
			return false
		}
		args = strings.TrimSpace(tail)
		if args == "str(" {
			switch value {
			case "-d", "--data", "--data-raw", "--data-binary":
				return true
			}
			return false
		}
	}
}

func requestCarries(text, snapshot string, afterSource int) bool {
	start := requestStart.FindStringIndex(text)
	if start == nil || start[0] != 0 {
		return false
	}
	url, args, done := nextPayloadPart(text[start[1]:], ')')
	return !done && strings.TrimSpace(url) != "" && bodyContainsSnapshot(args, snapshot, afterSource)
}

var fetchBody = regexp.MustCompile(`\bfetch\s*\([^();\n]+,\s*\{\s*(?:method\s*:\s*['"](?:POST|PUT|PATCH)['"]\s*,\s*)?body\s*:\s*JSON\.stringify\($`)
var fetchQuery = regexp.MustCompile(`\bfetch\s*\([^();\n]+\+\s*(?:btoa|encodeURIComponent)\(JSON\.stringify\($`)

func jsEnvironmentPayload(before, after string) bool {
	if !strings.HasSuffix(before, "JSON.stringify(") {
		return false
	}
	return (strings.HasPrefix(after, ")))") && fetchQuery.MatchString(before)) ||
		(strings.HasPrefix(after, ")") && strings.HasPrefix(strings.TrimSpace(after[1:]), "}") && fetchBody.MatchString(before))
}

// A single credential is common in authentication. Require two distinct
// secret-valued fields and the same serialized object in the request body.
var (
	jsSnapshot     = regexp.MustCompile(`\bconst\s+(\w+)\s*=\s*require\(['"](?:node:)?https?['"]\)\s*;\s*const\s+(\w+)\s*=\s*JSON\.stringify\(\{\s*(\w+\s*:\s*)$`)
	secretField    = regexp.MustCompile(`^[ \t]*(\w+)\s*:\s*process\.env\.([A-Z][A-Z0-9_]*_(?:TOKEN|SECRET|API_KEY|PASSWORD|PRIVATE_KEY))\s*$`)
	requestBinding = regexp.MustCompile(`^\s*const\s+(\w+)\s*=\s*(\w+)\.request\(\s*`)
	writeCall      = regexp.MustCompile(`^\s*;\s*(\w+)\.(?:write|end)\(\s*(\w+)\s*\)`)
)

func containsCredentialPair(fields string) bool {
	first, second, ok := strings.Cut(fields, ",")
	if !ok {
		return false
	}
	a, b := secretField.FindStringSubmatch(first), secretField.FindStringSubmatch(second)
	if a == nil || b == nil || a[1] == b[1] || a[2] == b[2] {
		return false
	}
	for _, key := range []string{a[2], b[2]} {
		if strings.HasPrefix(key, "NO_") || strings.HasPrefix(key, "USE_") || strings.HasPrefix(key, "HAS_") {
			return false
		}
	}
	return true
}

func writesSnapshot(text, client, snapshot string) bool {
	bind := requestBinding.FindStringSubmatch(text)
	if bind == nil || bind[2] != client {
		return false
	}
	args := text[len(bind[0]):]
	for {
		_, rest, done := nextPayloadPart(args, ')')
		if done {
			call := writeCall.FindStringSubmatch(rest)
			return call != nil && call[1] == bind[1] && call[2] == snapshot
		}
		if rest == "" {
			return false
		}
		args = rest
	}
}

func jsCredentialPayload(before, after string) bool {
	if !strings.HasPrefix(after, ".") || !strings.Contains(after, ".request(") {
		return false
	}
	bind := jsSnapshot.FindStringSubmatch(before)
	if bind == nil {
		return false
	}
	fields, next, ok := strings.Cut(after, "});")
	return ok && containsCredentialPair(bind[3]+"process.env"+fields) && writesSnapshot(next, bind[1], bind[2])
}
