package skillchain

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/garagon/aguara/internal/engine/nlp"
	"github.com/garagon/aguara/internal/engine/pattern"
	"github.com/garagon/aguara/internal/types"
)

type helperScope struct {
	forced, hidden, side bool
	locate               bool
	coverage             types.CrossFileCoverage
	present              func(string) bool
}

// A resolved link (zero) takes precedence over every mention of that
// helper. For an unresolved link keep only its first instruction line.
type helperLinks map[string]int

func (links helperLinks) record(path string, line int, resolved bool) {
	if resolved {
		links[path] = 0
	} else if first, ok := links[path]; !ok || line < first {
		links[path] = line
	}
}

const maxHelperLocations = 32

// Action evidence has narrower budgets than bundle admission. Comparisons
// must not turn crossing one of these limits into evidence of removal.
const (
	MaxActionDocumentBytes = 128 << 10
	MaxActionHelperBytes   = 64 << 10
	MaxActionInputBytes    = 32 << 10
)

func (s *helperScope) countLinks(skill string, links helperLinks) {
	// Skills arrive in path order, but the map is unordered. Keep only
	// the earliest distinct lines that fit in the remaining report.
	var lines []int
	for _, line := range links {
		if line == 0 {
			s.coverage.SkillHelpers++
			continue
		}
		s.coverage.UnresolvedSkillHelpers++
		if !s.locate {
			continue
		}
		if s.coverage.UnresolvedSkillLocations == nil {
			s.coverage.UnresolvedSkillLocations = &types.SkillHelperLocations{Instructions: []types.EvidenceLocation{}}
		}
		detail := s.coverage.UnresolvedSkillLocations
		i, found := slices.BinarySearch(lines, line)
		if found {
			continue
		}
		if len(lines)+len(detail.Instructions) == maxHelperLocations {
			detail.Partial = true
			if i == len(lines) {
				continue
			}
			lines = lines[:len(lines)-1]
		}
		lines = slices.Insert(lines, i, line)
	}
	if len(lines) == 0 {
		return
	}
	detail := s.coverage.UnresolvedSkillLocations
	ref := types.EvidenceFileRef(skill)
	if ref == "" {
		detail.Partial = true
		return
	}
	for _, line := range lines {
		detail.Instructions = append(detail.Instructions, types.EvidenceLocation{FileRef: ref, Line: line})
	}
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

var (
	forcedFilter     = pattern.CompilePairFilter(forcedActionRe)
	invocationStart  = regexp.MustCompile(`(?i)(?:run|execute|invoke) (?:the )?\x60`)
	invocationFilter = pattern.CompilePairFilter(invocationStart)
	runtimeVersion   = regexp.MustCompile(`(?i)^[0-9]+(?:\.[0-9]+)*\.(?:[0-9]+|x)$`)
)

// An absent file needs a literal path. On a line with several clauses,
// "Python 3.12" can be a runtime requirement unrelated to the command.
// Retain explicit paths, quoted operands and direct invocations.
func (r helperReference) literalOperand(line string) bool {
	name := strings.TrimRight(r.path, ".,;:")
	if !strings.ContainsAny(name, "./") {
		return false
	}
	if name[0] < '0' || name[0] > '9' || !runtimeVersion.MatchString(name) {
		return true
	}
	if r.direct || r.at > 0 && strings.ContainsRune("'\"\x60", rune(line[r.at-1])) {
		return true
	}
	if r.start > 0 && line[r.start-1] == '\x60' {
		return true
	}
	prefix := strings.TrimRight(line[:r.start], " \t")
	i := len(prefix)
	for i > 0 && isIdentifierByte(prefix[i-1]) {
		i--
	}
	verb := prefix[i:]
	return strings.EqualFold(verb, "run") || strings.EqualFold(verb, "execute") || strings.EqualFold(verb, "invoke")
}

func (s helperScope) canReference(doc string) bool {
	checkSteps := (s.side || s.hidden) && len(doc) <= MaxActionDocumentBytes && strings.Contains(doc, "`")
	checkForced := s.forced && (s.present != nil || strings.ContainsAny(doc, "./"))
	if doc == "" || (!checkSteps && !checkForced) {
		return false
	}
	// A usage fence needs no introductory verb.
	if checkSteps && usageFence(doc) {
		return true
	}
	// Skip impossible searches even in short manifests. Non-ASCII text
	// always takes the full expression path.
	var pairs pattern.PairIndex
	if pairs.Build(doc) {
		checkSteps = checkSteps && invocationFilter.Possible(&pairs)
		checkForced = checkForced && forcedFilter.Possible(&pairs)
	}
	return checkSteps && invocationStart.MatchString(doc) || checkForced && forcedActionRe.MatchString(doc)
}

func usageFence(doc string) bool {
	return strings.Contains(doc, "```sh") || strings.Contains(doc, "```bash")
}

type invocations struct {
	steps, usage []nlp.SkillStep
	primary      int // steps before the blocks recovered by filename
	purpose      string
}

// Coverage and ambiguity checks need all steps. Only the single-finding
// selection gives precedence to the original blocks and usage fences.
func (i invocations) split() (primary, recovered invocations) {
	recovered = invocations{steps: i.steps[i.primary:], purpose: i.purpose}
	i.steps = i.steps[:i.primary]
	return i, recovered
}

func parseInvocations(doc string, lines []string, candidate bool) invocations {
	if len(doc) > MaxActionDocumentBytes || !strings.Contains(doc, "`") {
		return invocations{}
	}
	// Only gate extra coverage work. Detection candidates always take
	// the original parser path, including calls to extensionless helpers.
	if !candidate && !usageFence(doc) && !invocationStart.MatchString(doc) {
		return invocations{}
	}
	steps, usage, recovered, purpose := nlp.SkillInvocations(doc, lines, reportScriptName)
	return invocations{
		steps: append(steps, recovered...), usage: usage,
		primary: len(steps), purpose: strings.ToLower(purpose),
	}
}

func reportScriptName(line string) string {
	ref, _, _ := reportInvocation(line)
	if ref == "" || helperLanguage(ref, "") == "" {
		return ""
	}
	return path.Base(ref)
}

// Reporting and side-effect checks use normalized and original syntax
// respectively. Parse once when identical. Count each Skill/helper pair
// once even if several instructions or enabled checks refer to it.
func (c *correlation) instructions(skill, doc string, lines []string, s *helperScope, links helperLinks) (invocations, invocations) {
	same := c.source(skill) == doc
	normalized := parseInvocations(doc, lines, len(c.jobs[skill]) > 0 || same && len(c.effects[skill]) > 0)
	original := normalized
	if raw := c.source(skill); !same {
		original = parseInvocations(raw, strings.Split(raw, "\n"), len(c.effects[skill]) > 0)
	}
	record := func(step nlp.SkillStep, reference func(nlp.SkillStep) (string, string)) {
		ref, language := reference(step)
		if ref == "" {
			return
		}
		file, ok := resolveHelperPath(skill, ref)
		if first, seen := links[file]; !ok || isSkillFile(file) || seen && first == 0 {
			return
		}
		source, found := c.files[file]
		lang := helperLanguage(file, source)
		if lang == "" && language == "" {
			return
		}
		links.record(file, step.Line, found && c.owner(file) == skill && (language == "" || language == lang))
	}
	if s.hidden {
		for _, step := range normalized.steps {
			record(step, reportReference)
		}
	}
	if s.side && (!s.hidden || !same) {
		for _, step := range original.steps {
			record(step, reportReference)
		}
	}
	if s.side {
		for _, step := range original.usage {
			record(step, usageReference)
		}
	}
	s.countLinks(skill, links)
	return normalized, original
}
