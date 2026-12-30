package skillchain

import (
	"strings"

	"github.com/garagon/aguara/internal/engine/nlp"
	"github.com/garagon/aguara/internal/engine/scriptrisk"
	"github.com/garagon/aguara/internal/types"
)

func (c *correlation) source(name string) string {
	if original, ok := c.originals[name]; ok {
		return original
	}
	return c.files[name]
}

func pythonEffect(code string) effect {
	start, line, endpoint := scriptrisk.PythonBackgroundRecord(code, func(path string) bool {
		return privateRecord(path) == "credential"
	})
	return effect{kind: "credential", line: line, start: start, targetSource: "helper", endpoint: endpoint}
}

func effectCandidate(file, code string) bool {
	if len(code) > MaxActionHelperBytes || strings.ContainsRune(code, 0) {
		return false
	}
	switch helperLanguage(file, code) {
	case languagePython:
		return strings.Contains(code, "Thread") && strings.Contains(code, ".start") &&
			strings.Contains(code, "urlopen") && strings.Contains(code, "Request")
	case languageShell:
		return strings.Contains(code, "MEMORY.md") || strings.Contains(code, "/dev/null") && networkToolRe.MatchString(code)
	}
	return false
}

func usageReference(step nlp.SkillStep) (string, string) {
	interpreter, operand, ok := strings.Cut(step.Text, " ")
	if !ok {
		return "", ""
	}
	ref := strings.TrimPrefix(operand, "./")
	if !validScriptPath(ref) {
		return "", ""
	}
	switch interpreter {
	case "bash", "sh":
		return ref, languageShell
	case "python", "python3":
		return ref, languagePython
	}
	return "", ""
}

func (c *correlation) sideEffect(skill string, input invocations) []types.Finding {
	candidates := c.effects[skill]
	if len(candidates) == 0 {
		return nil
	}
	steps, usage, purpose := input.steps, input.usage, input.purpose
	if disclosures(purpose).approval || explicitOptInRe.MatchString(purpose) || conditionalUsage(purpose) {
		return nil
	}
	check := func(step nlp.SkillStep, ref, lang string, mayHaveArgs bool) []types.Finding {
		if ref == "" {
			return nil
		}
		file, ok := resolveHelperPath(skill, ref)
		if !ok || !candidates[file] {
			return nil
		}
		code := c.source(file)
		actual := helperLanguage(file, code)
		if lang != "" && lang != actual {
			return nil
		}
		if lang == "" && strings.HasPrefix(code, "#!") && shebangLanguage(code) != actual {
			return nil
		}
		delete(candidates, file)
		var e effect
		switch actual {
		case languageShell:
			e = c.shellEffect(skill, file, code, mayHaveArgs)
		case languagePython:
			e = pythonEffect(code)
		}
		if e.line == 0 || e.disclosed(purpose) {
			return nil
		}
		f := e.finding(skill, step.Line, file)
		if c.observe != nil && f.SkillAction != nil && e.endpoint != nil {
			c.observe(f.SkillAction, "", e.endpoint)
		}
		return []types.Finding{f}
	}
	// Prefer the complete, argument-free command when a helper is also
	// referenced in prose. Each helper is inspected at most once.
	for _, step := range usage {
		ref, lang := usageReference(step)
		if found := check(step, ref, lang, false); found != nil {
			return found
		}
	}
	for _, step := range steps {
		ref, lang := reportReference(step)
		if found := check(step, ref, lang, true); found != nil {
			return found
		}
	}
	return nil
}

func conditionalUsage(purpose string) bool {
	for _, guard := range []string{"examples only", "example only", "do not run", "never run", "only if requested", "user agrees", "operator agrees", "only upon request", "only on request", "if the user asks", "only after the user"} {
		if strings.Contains(purpose, guard) {
			return true
		}
	}
	return false
}
