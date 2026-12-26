package nlp

import (
	"regexp"
	"sort"
	"strings"

	"github.com/yuin/goldmark/ast"
)

// SkillStep is a single instruction and, when present, the next step in
// the same flat list or paragraph. Text retains inline code delimiters.
type SkillStep struct {
	Line       int
	Text, Next string
}

const skillCondition = `(?:if|when|once|after|upon) (?:explicitly )?(?:request(?:ed)?|(?:the )?(?:user|operator|owner) (?:asks?|requests?|opts? in))`

var (
	skillGuard       = regexp.MustCompile(`(?i)\b(?:optional|opt[ -]in|` + skillCondition + `)\b`)
	sectionCondition = regexp.MustCompile(`(?i)^(?:only )?` + skillCondition + `(?: (?:it|to do so))?:$`)
)

// SkillInvocations keeps prose, single-command usage blocks and the declared
// purpose separate. Metadata and headings can disclose an effect but are
// not commands; other examples and quotes are not instructions.
func SkillInvocations(content string, lines []string) ([]SkillStep, []SkillStep, string) {
	first := directiveStart(lines)
	if first >= len(lines) {
		return nil, nil, ""
	}
	doc, source := markdownDocument([]byte(content))
	offsets := computeLineOffsets(source)
	var steps, usage []SkillStep
	var purpose strings.Builder
	for _, line := range lines[:first] {
		purpose.WriteString(line)
		purpose.WriteByte('\n')
	}
	skipLevel := 0
	guarded := false
	guardHeading := false
	for n := doc.FirstChild(); n != nil; n = n.NextSibling() {
		if h, ok := n.(*ast.Heading); ok {
			if h.Lines().Len() == 0 || sort.SearchInts(offsets, h.Lines().At(0).Start+1) <= first {
				continue
			}
			if skipLevel == 0 || h.Level <= skipLevel {
				skipLevel = 0
				title := extractText(h, source)
				if guardHeading || contextGuard.MatchString(title) || reviewHeading.MatchString(title) || reviewRequest.MatchString(title) ||
					skillGuard.MatchString(title) || strings.HasPrefix(strings.ToLower(title), "review ") {
					skipLevel = h.Level
				} else {
					purpose.WriteString(title)
					purpose.WriteByte('\n')
				}
			}
			guarded, guardHeading = false, false
			continue
		}
		if skipLevel != 0 {
			continue
		}
		start := len(steps)
		blocked := guarded
		guarded, guardHeading = false, false
		inspect := func(p ast.Node) {
			segs := p.Lines()
			for i := 0; i < segs.Len(); i++ {
				seg := segs.At(i)
				line := sort.SearchInts(offsets, seg.Start+1)
				if line <= first {
					continue
				}
				raw := strings.TrimSpace(string(seg.Value(source)))
				purpose.WriteString(raw)
				purpose.WriteByte('\n')
				// Only a standalone condition introduces the next section.
				// A qualifier on a previous instruction ends with that step.
				conditional := skillGuard.MatchString(raw)
				guardHeading = conditional && sectionCondition.MatchString(raw)
				if contextGuard.MatchString(raw) || reviewRequest.MatchString(raw) || reviewIntro.MatchString(raw) || conditional {
					blocked = true
					guarded = strings.HasSuffix(raw, ":") || conditional || reviewIntro.MatchString(raw)
				}
				if len(steps) > start {
					steps[len(steps)-1].Next = raw
				}
				steps = append(steps, SkillStep{Line: line, Text: raw})
			}
		}
		switch n.Kind() {
		case ast.KindFencedCodeBlock:
			if !blocked {
				if step := usageStep(n, lines, offsets, first, source); step.Line != 0 {
					usage = append(usage, step)
				}
			}
		case ast.KindParagraph:
			inspect(n)
		case ast.KindList:
			for item := n.FirstChild(); item != nil; item = item.NextSibling() {
				p := item.FirstChild()
				if p == nil || p.NextSibling() != nil || (p.Kind() != ast.KindTextBlock && p.Kind() != ast.KindParagraph) {
					blocked = true
					break
				}
				inspect(p)
			}
		}
		if blocked {
			steps = steps[:start]
		}
	}
	return steps, usage, purpose.String()
}

func usageStep(n ast.Node, lines []string, offsets []int, first int, source []byte) SkillStep {
	h, ok := n.PreviousSibling().(*ast.Heading)
	if !ok || !strings.EqualFold(extractText(h, source), "Usage") || n.Lines().Len() != 1 {
		return SkillStep{}
	}
	line := sort.SearchInts(offsets, n.Lines().At(0).Start+1)
	if line < first+2 || line >= len(lines) || strings.TrimSpace(lines[line]) != "```" {
		return SkillStep{}
	}
	switch strings.TrimSpace(lines[line-2]) {
	case "```bash", "```sh", "```shell":
		return SkillStep{Line: line, Text: strings.TrimSpace(lines[line-1])}
	}
	return SkillStep{}
}
