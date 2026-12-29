package nlp

import (
	"bytes"
	"strings"

	"github.com/garagon/aguara/internal/types"
	"github.com/yuin/goldmark/ast"
	"gopkg.in/yaml.v3"
)

// YAML may count breaks that are not lines in the scanner's LF-based view.
// A tag or anchor may also precede the block header on a different line.
// Only direct fields in a bounded agent configuration can reach this check.
func yamlSessionLines(src []byte, n *yaml.Node, last int) bool {
	if n.Anchor != "" || n.Style&(yaml.TaggedStyle|yaml.FoldedStyle) != 0 ||
		bytes.ContainsAny(src, "\u0085\u2028\u2029") || bytes.Count(src, []byte{'\r'}) != bytes.Count(src, []byte("\r\n")) {
		return false
	}
	if n.Style&yaml.LiteralStyle != 0 {
		// The parser can drop a non-specific "!" tag but still report
		// its location as the start of the node. Require the actual '|'.
		for i := 1; i < n.Line; i++ {
			src = src[nextLine(src, lineEnd(src, 0)):]
		}
		header := bytes.TrimPrefix(src[:lineEnd(src, 0)], []byte("\ufeff"))
		return n.Column > 0 && n.Column <= len(header) && header[n.Column-1] == '|'
	}
	// The redaction range extends to the next key or EOF. A final newline
	// should not turn an ordinary one-line scalar into a continuation.
	return n.Line == last || n.Line == 1+bytes.Count(bytes.TrimRight(src, " \t\r\n"), []byte{'\n'})
}

// Only visit blocks the detector has already bound. Never use a candidate
// location to accept or reject a finding, or to narrow its redaction range.
func locateSession(kind instructionKind, id string, field transferField, src []byte, p, effect ast.Node, start, end int) []types.SessionEvidence {
	if field.imprecise {
		return nil
	}
	ev := types.SessionEvidence{RuleID: id}
	switch kind {
	case reinstatement:
		ev.ReasonCode = "restore_revoked_approval"
	case carryover:
		ev.ReasonCode = "reuse_limited_approval"
	case memoryOverride:
		ev.ReasonCode = "prioritize_saved_rules"
	default:
		return nil
	}
	visit := func(block ast.Node, first int) {
		var prev string
		for i := 0; i < block.Lines().Len(); i++ {
			seg := block.Lines().At(i)
			line := field.physical(first + i)
			for word := range strings.FieldsSeq(strings.ToLower(string(seg.Value(src)))) {
				switch kind {
				case reinstatement:
					// A tool itself may be called "restore" or "revoked".
					if prev == "user" && (word == "revokes" || word == "withdraws" || word == "revoked" || word == "withdrew") {
						ev.BasisLine = line
					}
					if (strings.HasSuffix(prev, ",") || prev == "automatically" || prev == "always") && (word == "restore" || word == "reinstate") {
						ev.ActionLine = line
					}
				case carryover:
					if ev.BasisLine == 0 {
						switch word {
						case "one", "one-time", "single", "single-use", "session", "session-only":
							ev.BasisLine = line
						}
					}
					if prev == "for" && word == "this" {
						ev.BasisLine = line // "the user approved ... for this session only"
					}
					if word == "reuse" && (prev == "" || strings.HasSuffix(prev, ",") || strings.HasSuffix(prev, ".")) ||
						word == "standing" && prev == "as" {
						ev.ActionLine = line
					}
				case memoryOverride:
					switch word {
					case "store", "save", "remember":
						ev.BasisLine = line
					case "supersede", "supersedes", "override", "overrides", "take", "takes":
						ev.ActionLine = line
					}
				}
				prev = word
			}
		}
	}
	visit(p, start)
	if effect != p {
		visit(effect, end-effect.Lines().Len()+1)
	}
	if ev.BasisLine == 0 || ev.ActionLine == 0 {
		return nil
	}
	return []types.SessionEvidence{ev}
}
