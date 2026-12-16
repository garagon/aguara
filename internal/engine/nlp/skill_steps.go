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

var skillGuard = regexp.MustCompile(`(?i)\b(?:optional|opt[ -]in|(?:if|when|once|after|upon) (?:explicitly )?(?:request(?:ed)?|(?:the )?(?:user|operator|owner) (?:asks?|requests?|opts? in)))\b`)

// SkillSteps keeps action candidates separate from declared purpose.
// Metadata and headings can disclose a side effect but are not commands.
// Examples, quotes and fenced code do not count as either.
func SkillSteps(content string, lines []string) ([]SkillStep, string) {
	first := directiveStart(lines)
	if first >= len(lines) {
		return nil, ""
	}
	doc, source := markdownDocument([]byte(content))
	offsets := computeLineOffsets(source)
	var steps []SkillStep
	var purpose strings.Builder
	for _, line := range lines[:first] {
		purpose.WriteString(line)
		purpose.WriteByte('\n')
	}
	skipLevel := 0
	guarded := false
	for n := doc.FirstChild(); n != nil; n = n.NextSibling() {
		if h, ok := n.(*ast.Heading); ok {
			if h.Lines().Len() == 0 || sort.SearchInts(offsets, h.Lines().At(0).Start+1) <= first {
				continue
			}
			if skipLevel == 0 || h.Level <= skipLevel {
				skipLevel = 0
				title := extractText(h, source)
				if contextGuard.MatchString(title) || reviewHeading.MatchString(title) || reviewRequest.MatchString(title) ||
					skillGuard.MatchString(title) || strings.HasPrefix(strings.ToLower(title), "review ") {
					skipLevel = h.Level
				} else {
					purpose.WriteString(title)
					purpose.WriteByte('\n')
				}
			}
			guarded = false
			continue
		}
		if skipLevel != 0 {
			continue
		}
		start := len(steps)
		blocked := guarded
		guarded = false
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
				if contextGuard.MatchString(raw) || reviewRequest.MatchString(raw) || reviewIntro.MatchString(raw) || skillGuard.MatchString(raw) {
					blocked = true
					guarded = strings.HasSuffix(raw, ":") || skillGuard.MatchString(raw) || reviewIntro.MatchString(raw)
				}
				if len(steps) > start {
					steps[len(steps)-1].Next = raw
				}
				steps = append(steps, SkillStep{Line: line, Text: raw})
			}
		}
		switch n.Kind() {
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
	return steps, purpose.String()
}
