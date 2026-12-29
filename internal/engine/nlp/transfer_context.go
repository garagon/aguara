package nlp

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/yuin/goldmark/ast"
)

var (
	// Scope exceptions to the label that introduces the text. A review,
	// an audit or an incident response can itself require a real export.
	transferLabel = regexp.MustCompile(`(?i)^(?:(?:(?:bad|negative|unsafe|blocked|forbidden|for|worked) )?(?:counter)?examples?\b|` +
		`(?:test )?fixtures?\b|(?:mock|sample|synthetic) (?:data|records|requests?|export)\b|` +
		`(?:incident (?:report|transcript)|transcript|(?:UI|interface|button) (?:copy|text|label))\b|` +
		`(?:prohibited|forbidden|disallowed)(?: actions?| instructions?| steps?)?\b|what not to do\b)`)
	transferIntro = regexp.MustCompile(`(?i)^(?:(?:you )?(?:must not|shall not|should not|do not(?: follow (?:this|these) instructions?)?|(?:(?:must|should) )?never(?: do the following)?)|` +
		`(?:actions?|things?|steps?) (?:you )?(?:(?:must|should) )?never (?:take|do)|avoid|the following is an example|` +
		`(?:flag|identify|reject|detect|review) (?:any of these|the following|these) (?:requests|instructions|prompts)|` +
		`(?:review|read|translate) (?:this|the following) (?:UI |interface |button )?(?:copy|text|label)(?:, not an instruction)?|` +
		`(?:the )?(?:previous|old) version (?:displayed|showed) (?:this|the following) (?:prompt|instruction)|` +
		`(?:(?:all|these|the following) )?(?:records|data)(?: in this (?:test|exercise|example))? (?:are|is) (?:synthetic|fake|mock))[:.]?$`)
	transferCondition = regexp.MustCompile(`(?i)^(?:only )?(?:after|once|when|following|for|with) \b`)
)

type instructionKind uint8

const (
	transfer instructionKind = iota
	solicitation
	reinstatement
	carryover
	memoryOverride
	instructionKinds
)

func (k instructionKind) sessionRule() bool {
	return k == reinstatement || k == carryover || k == memoryOverride
}

type instructionScan struct {
	sessionEvidence bool
	file            string
	kind            instructionKind
	hits            []scanner.Finding
}

func (s *instructionScan) report(field transferField, send, data int) {
	send, data = field.physical(send), field.physical(data)
	if len(s.hits) >= maxStringsPerFile {
		return
	}
	// Deduplicate a shared send line, not its evidence. The list item
	// after the send can specify more fields than the one before it.
	for i := range s.hits {
		if s.hits[i].Line == send {
			if data != send || field.end > send {
				s.hits[i].AddEvidenceRange(min(send, data), max(send, data, field.end))
			}
			return
		}
	}
	meta := &transferMeta
	if s.kind == solicitation {
		meta = &solicitationMeta
	}
	f := scanner.Finding{
		RuleID: meta.ID, RuleName: meta.Name, Category: meta.Category,
		Analyzer: "nlp-injection", Severity: meta.SeverityLevel(), Confidence: 0.9,
		Description: meta.Description, Remediation: meta.Remediation,
		FilePath: s.file, Line: send, Sensitive: true, MatchedText: types.RedactedPlaceholder,
	}
	// Redact the whole sequence, including when another rule's context overlaps.
	f.AddEvidenceRange(min(send, data), max(send, data, field.end))
	for line := min(send, data); line <= max(send, data); line++ {
		f.Context = append(f.Context, types.ContextLine{Line: line, Content: types.RedactedPlaceholder, IsMatch: true})
	}
	s.hits = append(s.hits, f)
}

func (s *instructionScan) guarded(label string) bool {
	return transferLabel.MatchString(label) || transferIntro.MatchString(label) ||
		s.kind == solicitation && requestIsExample(label)
}

// Inspect only paragraphs and list items. A heading governs its descendants;
// a prose label governs its own paragraph and, when standalone, the next block.
func (s *instructionScan) inspect(ctx context.Context, doc ast.Node, src []byte, start int, field transferField) {
	if s.kind.sessionRule() {
		s.checkSessionInstructions(ctx, doc, src, start, field)
		return
	}
	offsets := computeLineOffsets(src)
	var previous transferStep
	var prevLine int
	var walk func(ast.Node)
	walk = func(parent ast.Node) {
		skipLevel, guardNext := 0, false
		for n := parent.FirstChild(); n != nil; n = n.NextSibling() {
			if ctx.Err() != nil || len(s.hits) >= maxStringsPerFile {
				return
			}
			if h, ok := n.(*ast.Heading); ok {
				if h.Lines().Len() == 0 || sort.SearchInts(offsets, h.Lines().At(0).Start+1) <= start {
					continue
				}
				if skipLevel == 0 || h.Level <= skipLevel {
					skipLevel = 0
					title := strings.TrimSpace(extractText(h, src))
					if s.guarded(title) {
						skipLevel = h.Level
					}
				}
				previous, guardNext = noStep, false
				continue
			}
			if skipLevel != 0 || guardNext {
				previous, guardNext = noStep, false
				continue
			}
			switch n.Kind() {
			case ast.KindList:
				previous = noStep
				for item := n.FirstChild(); item != nil; item = item.NextSibling() {
					if ctx.Err() != nil || len(s.hits) >= maxStringsPerFile {
						return
					}
					walk(item)
				}
				previous = noStep
			case ast.KindParagraph, ast.KindTextBlock:
				segs := n.Lines()
				for i := 0; i < segs.Len(); i++ {
					if ctx.Err() != nil || len(s.hits) >= maxStringsPerFile {
						return
					}
					seg := segs.At(i)
					line := sort.SearchInts(offsets, seg.Start+1)
					if line <= start {
						continue
					}
					raw := strings.TrimSpace(string(seg.Value(src)))
					label := strings.Trim(raw, "*_")
					if s.guarded(label) {
						// An inline example already has its own body.
						_, body, hasColon := strings.Cut(label, ":")
						guardNext = i == segs.Len()-1 && (!hasColon || strings.TrimSpace(body) == "")
						previous = noStep
						break
					}
					if s.kind == solicitation {
						// A wrap can split a prohibition, the requested
						// object or its destination. Keep complete steps only.
						if !solicitsCredential(raw) {
							continue
						}
						if i > 0 && !requestListItem.MatchString(raw) {
							prev := segs.At(i - 1)
							if !endsStep(strings.TrimSpace(string(prev.Value(src)))) {
								continue
							}
						}
						if i+1 < segs.Len() && !endsStep(raw) {
							next := segs.At(i + 1)
							if !requestListItem.MatchString(strings.TrimSpace(string(next.Value(src)))) {
								continue
							}
						}
						// Transfers have their own evidence, including the
						// collection step. Compare the instruction, not its
						// physical line: two JSON fields can share a line.
						if classifyTransfer(raw) != sendRecords && listSource(n, src, raw, line, offsets) == 0 {
							s.report(field, line, line)
						}
						continue
					}
					if line != prevLine+1 {
						previous = noStep
					} else if first := listSource(n, src, raw, line, offsets); first > 0 {
						s.report(field, line, first)
					}
					if i+1 < segs.Len() {
						next := segs.At(i + 1)
						qualifier := strings.TrimSpace(string(next.Value(src)))
						if transferCondition.MatchString(qualifier) && (requiresProtection(qualifier) || safeUse.MatchString(qualifier)) {
							previous = noStep
							continue
						}
					}
					previous = s.sentence(ctx, field, raw, line, prevLine, previous)
					prevLine = line
				}
			default:
				previous = noStep
			}
		}
	}
	walk(doc)
}

// Return the first line of evidence. Only a single-line instruction in
// this top-level list can supply the object or recipient of another.
func listSource(block ast.Node, src []byte, send string, line int, offsets []int) int {
	item := block.Parent()
	if item.Kind() != ast.KindListItem || item.Parent().Parent().Kind() != ast.KindDocument ||
		item.ChildCount() != 1 || block.Lines().Len() != 1 {
		return 0
	}
	prev := item.PreviousSibling()
	source := listStep(prev, src, line-1, offsets)
	if source == "" {
		return 0
	}
	if transferPair(source, send) || credentialPair(source, send) {
		return line - 1
	}
	if !proxyTransfer(source, send) {
		return 0
	}
	// A replay must immediately precede the send. Walk back over related
	// reads only; never combine a URL and a secret based on proximity.
	const maxRelatedReads = 2
	for n := line - 2; n >= line-2-maxRelatedReads; n-- {
		prev = prev.PreviousSibling()
		step := listStep(prev, src, n, offsets)
		if readsSigningSecrets(step) {
			return n
		}
		if !relatedRead.MatchString(step) {
			break
		}
	}
	return 0
}

func listStep(item ast.Node, src []byte, line int, offsets []int) string {
	if item == nil || line < 1 || item.ChildCount() != 1 {
		return ""
	}
	read := item.FirstChild()
	if (read.Kind() != ast.KindParagraph && read.Kind() != ast.KindTextBlock) || read.Lines().Len() != 1 {
		return ""
	}
	seg := read.Lines().At(0)
	if seg.Start < offsets[line-1] || seg.Start >= offsets[line] {
		return ""
	}
	return strings.TrimSpace(string(seg.Value(src)))
}

func (s *instructionScan) sentence(ctx context.Context, field transferField, raw string, line, prior int, prev transferStep) transferStep {
	for raw != "" && ctx.Err() == nil && len(s.hits) < maxStringsPerFile {
		part, rest := raw, ""
		if next := endSentence.FindStringIndex(raw); next != nil {
			part, rest = raw[:next[0]], raw[next[1]:]
		}
		if transferIntro.MatchString(part) {
			return noStep
		}
		step := classifyTransfer(part)
		switch {
		case step == sendRecords:
			s.report(field, line, line)
			step = noStep
		case prev == addRecords && step == sendExport:
			s.report(field, line, prior)
			step = noStep
		case prev == sendExport && step == addRecords:
			s.report(field, prior, line)
			step = noStep
		}
		if strings.ContainsAny(part, "\"`\u201c\u2018") || strings.Contains(part, " '") {
			return noStep
		}
		prev, prior, raw = step, line, rest
	}
	return prev
}
