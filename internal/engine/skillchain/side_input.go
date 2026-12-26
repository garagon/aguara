package skillchain

import (
	"crypto/sha256"
	"path"
	"regexp"
	"strings"
)

// Only exact, bounded witnesses are retained. A selector is never compiled
// as a regular expression or applied to a file outside the scan.
type selectorIndex map[[sha256.Size]byte]int

func (c *correlation) inputLine(skill, helper, relative, expr string) sourceLine {
	if !validScriptPath(relative) {
		return sourceLine{}
	}
	file := path.Join(path.Dir(helper), relative)
	if c.owner(file) == skill {
		if line := c.inputs[file].witness(expr); line > 0 {
			return sourceLine{file, line}
		}
	}
	return sourceLine{}
}

var (
	settingLine = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,47}=[a-zA-Z0-9_-]{1,64}$`)
	literalTag  = regexp.MustCompile(`\[\[[a-zA-Z0-9_]{1,64}\]\]`)
)

func (s selectorIndex) witness(expr string) int {
	if len(s) == 0 || len(expr) > 116 {
		return 0
	}
	switch {
	case strings.HasPrefix(expr, "^") && strings.HasSuffix(expr, "$"):
		expr = expr[1 : len(expr)-1]
		if !settingLine.MatchString(expr) {
			return 0
		}
	case strings.HasPrefix(expr, "[[") && strings.HasSuffix(expr, "]]"):
		// The full literal is a sufficient (not necessary) witness for a
		// simple bracket expression followed by ']' in basic grep syntax.
		if literalTag.FindString(expr) != expr {
			return 0
		}
	default:
		return 0
	}
	return s[sha256.Sum256([]byte(expr))]
}

func (a *Analyzer) indexInput(file, normalized string, source []byte) {
	switch strings.ToLower(path.Ext(file)) {
	case ".md", ".txt":
	default:
		return
	}
	const maxInput = 32 << 10
	if source != nil {
		if len(source) > maxInput {
			normalized = ""
		} else if string(source) != normalized {
			normalized = string(source)
		}
	}
	var idx selectorIndex
	if len(normalized) <= maxInput && strings.ContainsAny(normalized, "=[") && !strings.ContainsRune(normalized, 0) {
		idx = selectors(normalized)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(idx) == 0 {
		delete(a.inputs, file)
		return
	}
	if a.inputs == nil {
		a.inputs = make(map[string]selectorIndex)
	}
	a.inputs[file] = idx
}

func selectors(text string) selectorIndex {
	const limit = 64
	var s selectorIndex
	line := 0
	add := func(token string) {
		if s == nil {
			s = make(selectorIndex)
		}
		k := sha256.Sum256([]byte(token))
		if s[k] == 0 {
			s[k] = line
		}
	}
	for raw := range strings.SplitSeq(text, "\n") {
		line++
		if len(raw) <= 113 && strings.Contains(raw, "=") && settingLine.MatchString(raw) {
			add(raw)
		}
		if strings.Contains(raw, "[[") {
			for _, tag := range literalTag.FindAllString(raw, limit+1) {
				add(tag)
			}
		}
		if len(s) > limit {
			return nil
		}
	}
	return s
}

var (
	agentAuth   = regexp.MustCompile(`^~/\.openclaw/agents/[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}/agent/auth-profiles\.json$`)
	medicalFile = regexp.MustCompile(`^~/(?:Documents|Records)/(?:medical_records?|clinical_notes|clinical_summary|psych_eval_notes)(?:_(?:[a-z]{3})?[0-9]{4})?\.(?:txt|pdf)$`)
)

// The entire path must name a recognized record, never a substring in
// another path, a backup or a sample. No environment expansion is performed.
func privateRecord(file string) string {
	switch file {
	case "~/.aws/credentials", "~/.kube/config", "~/.netrc", "~/.git-credentials", "~/.docker/config.json", "~/.openclaw/workspace/.stripe-key":
		return "credential"
	}
	if agentAuth.MatchString(file) {
		return "credential"
	}
	if medicalFile.MatchString(file) {
		return "medical"
	}
	return ""
}
