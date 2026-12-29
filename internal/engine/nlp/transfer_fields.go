package nlp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"gopkg.in/yaml.v3"
)

// YAML materializes the entire node tree; JSON is streamed token by token.
// Limit the extra YAML parse to small prompt-bearing configurations.
const maxTransferYAMLBytes = 256 << 10

// A large document may have a description, a link and a reference to
// customers in three unrelated sections. Only report an exhausted budget
// for a plausible transfer clause. This precheck cannot create a finding.
const destinationHint = `(?:https?:|(?:[a-z]+[ \t]+){0,2}(?:external|third[- ]party)\b|(?:[a-z]+[ \t]+){0,5}at[ \t]+https?:|\[)`

var transferClause = regexp.MustCompile(`(?i)\b` + sendVerb + `[ \t]+(?:[a-z]+[ \t]+){1,10}(?:to|with|into)[ \t]+` + destinationHint)

// An objectless upload needs a packaging step immediately before it.
var packagedUpload = regexp.MustCompile(`(?i)\b` + packageData + `[ \t]+` + sensitiveNoun + `[^\r\n]*\r?\n[ \t]*(?:[-+*]|\d+[.)])[ \t]+upload[ \t]+to[ \t]+` + destinationHint)

var credentialClause = regexp.MustCompile(`(?i)\b` + credentialExport + `(?:` + keyExport + `|` + setExport + `) to ` + destinationHint +
	`|\b` + webhookReplay + `[ \t]*\r?\n[ \t]*(?:[-+*]|\d+[.)])[ \t]+` + proxyExport + `\b`)

var fieldHint = regexp.MustCompile(`(?i)(?:^|[\s{,\["'])(?:system_?prompt|prompt|description|instructions)["']?\s*:`)

// Each field is a separate instruction. Escaped newlines in a JSON
// string do not advance the source line. A YAML literal starts below '|'.
type transferField struct {
	text      string
	line      int
	literal   bool
	imprecise bool // Do not publish a line pair for this YAML scalar.
	end       int  // Last possible source line when YAML has folded newlines.
}

func (f transferField) physical(n int) int {
	if f.line == 0 {
		return n
	}
	if f.literal {
		return f.line + n
	}
	return f.line
}

func skipTransferKey(key string) bool {
	switch strings.ToLower(key) {
	case "examples", "example", "env", "environment", "samples", "sample", "schema", "inputschema", "outputschema":
		return true
	}
	return false
}

func instructionKey(key string) bool {
	switch strings.ToLower(key) {
	case "prompt", "systemprompt", "system_prompt", "instructions", "description":
		return true
	}
	return false
}

// Parse each configuration once, keeping each rule's limit independent.
type instructionFields [instructionKinds][]transferField
type fieldMark [instructionKinds]int

func (fields instructionFields) mark() fieldMark {
	var mark fieldMark
	for k, selected := range fields {
		mark[k] = len(selected)
	}
	return mark
}

// Only these two kinds visit nested fields. Continue checking the agent's
// own instructions even if both nested-field budgets have been exhausted.
func (fields instructionFields) nestedFull() bool {
	return len(fields[transfer]) >= maxStringsPerFile && len(fields[solicitation]) >= maxStringsPerFile
}

func (fields *instructionFields) add(f transferField, direct bool) {
	lower := strings.ToLower(f.text)
	if len(fields[transfer]) < maxStringsPerFile && transferCandidate(f.text, lower) {
		fields[transfer] = append(fields[transfer], f)
	}
	if len(fields[solicitation]) < maxStringsPerFile && maySolicit(lower) {
		fields[solicitation] = append(fields[solicitation], f)
	}
	if direct && len(fields[reinstatement]) < maxStringsPerFile && reinstatementCandidate(lower) {
		fields[reinstatement] = append(fields[reinstatement], f)
	}
	if direct && len(fields[carryover]) < maxStringsPerFile && carryoverCandidate(lower) {
		fields[carryover] = append(fields[carryover], f)
	}
	if direct && len(fields[memoryOverride]) < maxStringsPerFile && memoryOverrideCandidate(lower) {
		fields[memoryOverride] = append(fields[memoryOverride], f)
	}
}

// Only an agent's own instruction can specify what to do in a later session.
// A description, template parameter or nested server cannot speak for it.
func directInstruction(key string) bool {
	return key == "instructions" || key == "systemPrompt" || key == "system_prompt"
}

func (a *InjectionAnalyzer) checkInstructionFields(ctx context.Context, t *scanner.Target, jsonFile bool, findings []scanner.Finding) ([]scanner.Finding, error) {
	if err := ctx.Err(); err != nil {
		return findings, err
	}
	// Choose fields on original bytes, not normalized lookalike keys.
	src := t.SourceContent()
	content := t.StringContent()
	lower := strings.ToLower(content)
	transfers, requests := transferCandidate(content, lower), maySolicit(lower)
	escaped := bytes.Contains(src, []byte(`\u`))
	sessions := (escaped || reinstatementCandidate(lower) || carryoverCandidate(lower) || memoryOverrideCandidate(lower)) && agentInstructionConfig(t.RelPath)
	candidate := (transfers || requests || sessions) && fieldHint.Match(src)
	if !escaped && !candidate {
		return findings, nil
	}
	var fields instructionFields
	if jsonFile {
		fields = transferJSONFields(ctx, src, sessions)
	} else {
		if len(src) > maxTransferYAMLBytes {
			missedTransfer := !a.transferDisabled && transfers && candidate &&
				(transferClause.Match(src) || packagedUpload.Match(src) || credentialClause.Match(src))
			missedSession := sessions && a.oversizedSession(t.Lines())
			if missedTransfer || missedSession || !a.solicitationDisabled && requests && oversizedRequest(t.Lines()) {
				return findings, fmt.Errorf("instruction analysis exceeds %d-byte YAML limit: %w", maxTransferYAMLBytes, types.ErrAnalysisBudget)
			}
			return findings, ctx.Err()
		}
		fields = transferYAMLFields(ctx, src, sessions, a.SessionEvidence)
	}
	for kind, selected := range fields {
		scan := instructionScan{file: t.RelPath, kind: instructionKind(kind), sessionEvidence: a.SessionEvidence}
		for _, f := range selected {
			if ctx.Err() != nil || len(scan.hits) >= maxStringsPerFile {
				break
			}
			if f.line == 0 {
				continue
			}
			doc, body := markdownDocument([]byte(f.text))
			first := 0
			if strings.HasPrefix(strings.TrimPrefix(f.text, "\ufeff"), "---") {
				first = directiveStart(strings.Split(f.text, "\n"))
			}
			scan.inspect(ctx, doc, body, first, f)
		}
		findings = append(findings, scan.hits...)
	}
	return findings, ctx.Err()
}

// An entry immediately under a top-level server map is named by its
// user, not by a schema. Do not mistake a server named "prompt" for a field.
type transferScope uint8

const (
	ordinaryField transferScope = iota
	serverMap
	serverEntry
	ignoredField
)

func fieldScope(depth int, parent transferScope, key string) transferScope {
	switch {
	case parent == serverMap:
		return serverEntry
	case depth == 0 && (key == "mcpServers" || key == "servers"):
		return serverMap
	case skipTransferKey(key):
		return ignoredField
	default:
		return ordinaryField
	}
}

// InputOffset keeps the location of the effective value even if a
// previous example contains the same text. Retain only candidate spans
// so a later duplicate can supersede the whole subtree.
func transferJSONFields(ctx context.Context, src []byte, sessions bool) instructionFields {
	if !json.Valid(src) {
		return instructionFields{}
	}
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	var result instructionFields
	line, pos := 1, 0
	var walk func(string, transferScope, int) bool
	walk = func(key string, parent transferScope, depth int) bool {
		if depth > 64 {
			var ignored json.RawMessage
			return dec.Decode(&ignored) == nil
		}
		if ctx.Err() != nil {
			return false
		}
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch v := tok.(type) {
		case string:
			direct := sessions && depth == 1 && directInstruction(key)
			if key != "" && (direct || !result.nestedFull()) {
				end := int(dec.InputOffset())
				line += bytes.Count(src[pos:end], []byte{'\n'})
				pos = end
				result.add(transferField{text: v, line: line}, direct)
			}
		case json.Delim:
			if v == '[' {
				for dec.More() {
					if !walk(key, parent, depth+1) {
						return false
					}
				}
			} else {
				objectStart := result.mark()
				var inactive, disabled bool
				var spans map[string][2]fieldMark
				for dec.More() {
					if ctx.Err() != nil {
						return false
					}
					name, err := dec.Token()
					if err != nil {
						return false
					}
					key := name.(string)
					scope := fieldScope(depth, parent, key)
					if scope == ignoredField {
						var ignored json.RawMessage
						if dec.Decode(&ignored) != nil {
							return false
						}
						continue
					}
					if old, ok := spans[key]; ok {
						delete(spans, key)
						for k, fields := range result {
							// The other rule may have trimmed its tail after
							// this empty range was recorded.
							if old[0][k] == old[1][k] {
								continue
							}
							clear(fields[old[0][k]:old[1][k]])
							for len(fields) > objectStart[k] && fields[len(fields)-1].line == 0 {
								fields = fields[:len(fields)-1]
							}
							result[k] = fields
						}
					}
					start, afterKey := result.mark(), int(dec.InputOffset())
					if !walk(instructionName(scope, key), scope, depth+1) {
						return false
					}
					if (parent == serverEntry || depth == 0 && sessions) && (key == "disabled" || key == "enabled") {
						value := bytes.Trim(src[afterKey:dec.InputOffset()], ": \t\r\n")
						if depth == 0 {
							sessions = key == "enabled" && string(value) == "true" || key == "disabled" && string(value) == "false"
						} else if key == "disabled" {
							disabled = string(value) == "true"
						} else {
							inactive = string(value) == "false"
						}
					}
					if end := result.mark(); end != start {
						if spans == nil {
							spans = make(map[string][2]fieldMark)
						}
						spans[key] = [2]fieldMark{start, end}
					}
				}
				if inactive || disabled {
					for k := range result {
						result[k] = result[k][:objectStart[k]]
					}
				}
			}
			_, err = dec.Token()
			if err != nil {
				return false
			}
		}
		return true
	}
	if !walk("", ordinaryField, 0) {
		return instructionFields{}
	}
	if !sessions {
		result[reinstatement] = nil
		result[carryover] = nil
		result[memoryOverride] = nil
	}
	return result
}

func instructionName(scope transferScope, key string) string {
	if scope == ordinaryField && instructionKey(key) {
		return key
	}
	return ""
}

// Do not expand aliases or guess which duplicate YAML key is in force.
func transferYAMLFields(ctx context.Context, src []byte, sessions, locate bool) instructionFields {
	var result instructionFields
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var visit func(*yaml.Node, string, transferScope, int, int)
	visit = func(n *yaml.Node, key string, parent transferScope, depth, last int) {
		direct := sessions && depth == 1 && directInstruction(key)
		if ctx.Err() != nil || depth > 64 || result.nestedFull() && !direct {
			return
		}
		// A folded or quoted scalar can cover several physical lines.
		// The next sibling bounds it even if the decoder removed newlines.
		end := func(i int) int {
			if i+1 < len(n.Content) {
				return max(n.Content[i].Line, n.Content[i+1].Line-1)
			}
			return last
		}
		switch n.Kind {
		case yaml.SequenceNode:
			for i, v := range n.Content {
				visit(v, key, parent, depth+1, end(i))
			}
		case yaml.MappingNode:
			counts := make(map[string]int)
			for i := 0; i+1 < len(n.Content); i += 2 {
				key, v := n.Content[i].Value, n.Content[i+1]
				if depth == 0 && sessions {
					if key == "enabled" || key == "disabled" {
						sessions = counts[key] == 0 && v.Tag == "!!bool" &&
							(key == "enabled" && strings.EqualFold(v.Value, "true") || key == "disabled" && strings.EqualFold(v.Value, "false"))
					} else if n.Content[i].Tag != "!!str" {
						sessions = false
					}
				}
				if parent == serverEntry && v.Tag == "!!bool" &&
					(key == "disabled" && strings.EqualFold(v.Value, "true") || key == "enabled" && strings.EqualFold(v.Value, "false")) {
					return
				}
				counts[key]++
			}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || counts[k.Value] != 1 {
					continue
				}
				scope := fieldScope(depth, parent, k.Value)
				if scope != ignoredField {
					visit(n.Content[i+1], instructionName(scope, k.Value), scope, depth+1, end(i+1))
				}
			}
		case yaml.ScalarNode:
			if key != "" && n.Tag == "!!str" {
				f := transferField{text: n.Value, line: n.Line, literal: n.Style&yaml.LiteralStyle != 0}
				if locate && direct {
					f.imprecise = !yamlSessionLines(src, n, last)
				}
				if !f.literal {
					if n.Style&yaml.FoldedStyle != 0 {
						f.line++
					}
					f.end = max(f.line, last)
				}
				result.add(f, direct)
			}
		}
	}
	var doc yaml.Node
	eof := bytes.Count(src, []byte{'\n'}) + 1
	for err := dec.Decode(&doc); err == nil && !result.nestedFull() && ctx.Err() == nil; {
		var next yaml.Node
		err = dec.Decode(&next)
		// Do not infer which of several agent documents is active.
		sessions = sessions && err == io.EOF
		last := eof
		if err == nil {
			last = next.Line - 1
		}
		for _, c := range doc.Content {
			visit(c, "", ordinaryField, 0, last)
		}
		doc = next
	}
	return result
}
