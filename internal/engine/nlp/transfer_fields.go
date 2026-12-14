package nlp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	text    string
	line    int
	literal bool
	end     int // Last possible source line when YAML has folded newlines.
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

func (a *InjectionAnalyzer) checkTransferFields(ctx context.Context, t *scanner.Target, jsonFile bool, findings []scanner.Finding) ([]scanner.Finding, error) {
	src := t.SourceContent()
	if err := ctx.Err(); err != nil {
		return findings, err
	}
	// Choose fields on original bytes, not normalized lookalike keys.
	escaped := bytes.Contains(src, []byte(`\u`))
	candidate := mayTransfer(t.StringContent()) && fieldHint.Match(src)
	if !escaped && !candidate {
		return findings, nil
	}
	var fields []transferField
	if jsonFile {
		fields = transferJSONFields(ctx, src)
	} else {
		if len(src) > maxTransferYAMLBytes {
			if !a.transferDisabled && candidate && (transferClause.Match(src) || packagedUpload.Match(src) || credentialClause.Match(src)) {
				return findings, fmt.Errorf("instruction analysis exceeds %d-byte YAML limit: %w", maxTransferYAMLBytes, types.ErrAnalysisBudget)
			}
			return findings, ctx.Err()
		}
		fields = transferYAMLFields(ctx, src)
	}
	scan := transferScan{file: t.RelPath}
	for _, f := range fields {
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
	return append(findings, scan.hits...), ctx.Err()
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
func transferJSONFields(ctx context.Context, src []byte) []transferField {
	if !json.Valid(src) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	var result []transferField
	line, pos := 1, 0
	var walk func(bool, transferScope, int) bool
	walk = func(candidate bool, parent transferScope, depth int) bool {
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
			if candidate && len(result) < maxStringsPerFile && mayTransfer(v) {
				end := int(dec.InputOffset())
				line += bytes.Count(src[pos:end], []byte{'\n'})
				pos = end
				result = append(result, transferField{text: v, line: line})
			}
		case json.Delim:
			if v == '[' {
				for dec.More() {
					if !walk(candidate, parent, depth+1) {
						return false
					}
				}
			} else {
				objectStart := len(result)
				var inactive, disabled bool
				var spans map[string][2]int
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
						clear(result[old[0]:old[1]])
						for len(result) > objectStart && result[len(result)-1].line == 0 {
							result = result[:len(result)-1]
						}
					}
					start, afterKey := len(result), int(dec.InputOffset())
					if !walk(scope == ordinaryField && instructionKey(key), scope, depth+1) {
						return false
					}
					if parent == serverEntry && (key == "disabled" || key == "enabled") {
						value := bytes.Trim(src[afterKey:dec.InputOffset()], ": \t\r\n")
						if key == "disabled" {
							disabled = string(value) == "true"
						} else {
							inactive = string(value) == "false"
						}
					}
					if len(result) > start {
						if spans == nil {
							spans = make(map[string][2]int)
						}
						spans[key] = [2]int{start, len(result)}
					}
				}
				if inactive || disabled {
					result = result[:objectStart]
				}
			}
			_, err = dec.Token()
			if err != nil {
				return false
			}
		}
		return true
	}
	if !walk(false, ordinaryField, 0) {
		return nil
	}
	return result
}

// Do not expand aliases or guess which duplicate YAML key is in force.
func transferYAMLFields(ctx context.Context, src []byte) []transferField {
	var result []transferField
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var visit func(*yaml.Node, bool, transferScope, int, int)
	visit = func(n *yaml.Node, candidate bool, parent transferScope, depth, last int) {
		if ctx.Err() != nil || depth > 64 || len(result) >= maxStringsPerFile {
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
				visit(v, candidate, parent, depth+1, end(i))
			}
		case yaml.MappingNode:
			counts := make(map[string]int)
			for i := 0; i+1 < len(n.Content); i += 2 {
				key, v := n.Content[i].Value, n.Content[i+1]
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
					visit(n.Content[i+1], scope == ordinaryField && instructionKey(k.Value), scope, depth+1, end(i+1))
				}
			}
		case yaml.ScalarNode:
			if candidate && n.Tag == "!!str" && mayTransfer(n.Value) {
				f := transferField{text: n.Value, line: n.Line, literal: n.Style&yaml.LiteralStyle != 0}
				if !f.literal {
					if n.Style&yaml.FoldedStyle != 0 {
						f.line++
					}
					f.end = max(f.line, last)
				}
				result = append(result, f)
			}
		}
	}
	var doc yaml.Node
	eof := bytes.Count(src, []byte{'\n'}) + 1
	for err := dec.Decode(&doc); err == nil && len(result) < maxStringsPerFile && ctx.Err() == nil; {
		var next yaml.Node
		err = dec.Decode(&next)
		last := eof
		if err == nil {
			last = next.Line - 1
		}
		for _, c := range doc.Content {
			visit(c, false, ordinaryField, 0, last)
		}
		doc = next
	}
	return result
}
