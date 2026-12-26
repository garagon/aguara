package skillchain

import (
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/engine/nlp"
	"github.com/garagon/aguara/internal/engine/pattern"
	"github.com/garagon/aguara/internal/types"
)

type helperScope struct {
	forced, hidden, side bool
	coverage             types.CrossFileCoverage
	present              func(string) bool
}

func newHelperScope(disabled, present func(string) bool) helperScope {
	enabled := func(id string) bool { return disabled == nil || !disabled(id) }
	s := helperScope{forced: enabled(RuleForcedHelperRisk), hidden: enabled(RuleHiddenHelperAction), side: enabled(RuleHelperSideEffect), present: present}
	s.coverage.Status = "no_scope"
	if !s.forced && !s.hidden && !s.side {
		s.coverage.Status = "disabled"
	}
	return s
}

// Bare words that might be interpreter operands are not evidence of a
// missing local file. Count them only if the scan actually supplied one.
func literalOperand(ref string) bool {
	return strings.ContainsAny(strings.TrimRight(ref, ".,;:"), "./")
}

var forcedFilter = pattern.CompilePairFilter(forcedActionRe)

func (s helperScope) canReference(doc string) bool {
	if (s.side || s.hidden) && invocationCandidate(doc) {
		return true
	}
	if doc == "" || !s.forced || s.present == nil && !strings.ContainsAny(doc, "./") {
		return false
	}
	// For a lone manifest this search is only needed for the coverage
	// report. Non-ASCII text always takes the full expression path.
	var pairs pattern.PairIndex
	if len(doc) >= 256 && pairs.Build(doc) && !forcedFilter.Possible(&pairs) {
		return false
	}
	return forcedActionRe.MatchString(doc)
}

var invocationStart = regexp.MustCompile(`(?i)(?:run|execute|invoke) (?:the )?\x60`)

// Only gate extra coverage work. Detection candidates always take the
// original parser path, including calls to extensionless helpers.
func invocationCandidate(doc string) bool {
	return len(doc) <= 128<<10 && strings.Contains(doc, "`") &&
		(strings.Contains(doc, "```sh") || strings.Contains(doc, "```bash") || invocationStart.MatchString(doc))
}

type invocations struct {
	steps, usage []nlp.SkillStep
	purpose      string
}

func parseInvocations(doc string, lines []string, candidate bool) invocations {
	if len(doc) > 128<<10 || !strings.Contains(doc, "`") || !candidate && !invocationCandidate(doc) {
		return invocations{}
	}
	steps, usage, purpose := nlp.SkillInvocations(doc, lines)
	return invocations{steps, usage, strings.ToLower(purpose)}
}

// Reporting and side-effect checks use normalized and original syntax
// respectively. Parse once when identical. Count each Skill/helper pair
// once even if several instructions or enabled checks refer to it.
func (c *correlation) instructions(skill, doc string, lines []string, s *helperScope, links map[string]bool) (invocations, invocations) {
	same := c.source(skill) == doc
	normalized := parseInvocations(doc, lines, len(c.jobs[skill]) > 0 || same && len(c.effects[skill]) > 0)
	original := normalized
	if raw := c.source(skill); !same {
		original = parseInvocations(raw, strings.Split(raw, "\n"), len(c.effects[skill]) > 0)
	}
	record := func(ref, language string) {
		if ref == "" {
			return
		}
		file, ok := resolveHelperPath(skill, ref)
		if !ok || isSkillFile(file) || links[file] {
			return
		}
		source, found := c.files[file]
		lang := helperLanguage(file, source)
		if lang == "" && language == "" {
			return
		}
		links[file] = found && c.owner(file) == skill && (language == "" || language == lang)
	}
	if s.hidden {
		for _, step := range normalized.steps {
			record(reportReference(step))
		}
	}
	if s.side && (!s.hidden || !same) {
		for _, step := range original.steps {
			record(reportReference(step))
		}
	}
	if s.side {
		for _, step := range original.usage {
			record(usageReference(step))
		}
	}
	for _, ok := range links {
		if ok {
			s.coverage.SkillHelpers++
		} else {
			s.coverage.UnresolvedSkillHelpers++
		}
	}
	return normalized, original
}
