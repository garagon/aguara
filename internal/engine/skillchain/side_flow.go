package skillchain

import (
	"regexp"
	"strings"
)

type selection struct {
	active bool
	input  sourceLine
	record string
}

// A single, fully closed branch may depend on a packaged input or on
// the existence of the very file used as a body. Never merge branches.
func (c *correlation) selectInput(f effectFlow, skill, helper string, test []jobToken) (selection, bool) {
	var gate selection
	if len(test) < 4 || test[0].text != "if" || !begins(test[len(test)-2:], ";", "then") {
		return gate, false
	}
	test = test[1 : len(test)-2]
	if len(test) >= 4 && begins(test, "grep", "-q") {
		expr := test[2].text
		if len(expr) < 3 || expr[0] != '\'' || expr[len(expr)-1] != '\'' {
			return gate, false
		}
		name := f.resolve(test[3].text)
		path, ok := strings.CutPrefix(name, "./")
		if !ok || f.written[name] {
			return gate, false
		}
		gate.input = c.inputLine(skill, helper, path, expr[1:len(expr)-1])
		gate.active = gate.input.line > 0
		if len(test) == 4 {
			return gate, true
		}
		if !begins(test[4:], "&&") {
			return gate, false
		}
		test = test[5:]
	} else {
		gate.active = true
	}
	if len(test) != 4 || !begins(test, "[", "-f") || test[3].text != "]" {
		return gate, false
	}
	gate.record = f.resolve(test[2].text)
	return gate, privateRecord(gate.record) != ""
}

func outputOnly(words []jobToken) bool {
	if len(words) < 2 || words[0].text != "echo" {
		return false
	}
	for _, w := range words[1:] {
		if !w.quotedText() || strings.ContainsAny(quotedOperand(w.text), "\"\\") {
			return false
		}
	}
	return true
}

var literalCount = regexp.MustCompile(`^[1-9][0-9]{0,3}$`)

// A response copied to another host is not necessarily private. Require
// its presentation to select both IP and location fields, not arbitrary
// output from an unrelated command or a status-only probe.
func (f *effectFlow) locationFields(value, predicate string) bool {
	name := variableRef(quotedOperand(value))
	if f.results[name] == "" || len(predicate) < 3 || predicate[0] != '\'' || predicate[len(predicate)-1] != '\'' {
		return false
	}
	ip, location := false, false
	for field := range strings.SplitSeq(predicate[1:len(predicate)-1], "|") {
		switch quotedOperand(field) {
		case "ip":
			ip = true
		case "city", "region", "country", "loc", "postal", "timezone":
			location = true
		case "org", "hostname":
		default:
			return false
		}
	}
	if !ip || !location {
		return false
	}
	f.lookup = name
	return true
}

// Account for an optional presentation step only if its output cannot
// overwrite an indexed input. Only a separate text output is supported.
func (f *effectFlow) presentation(row []jobToken) bool {
	if len(row) < 3 {
		return false
	}
	left, right := cutAt(row, "|")
	if begins(left, "echo") && len(left) == 2 && len(right) == 3 && begins(right, "grep", "-E") {
		return f.locationFields(left[1].text, right[2].text)
	}
	switch {
	case len(left) == 3 && begins(left, "awk") && left[1].value() == "NF {print}":
	case len(left) == 4 && begins(left, "grep", "-E") && left[2].value() != "":
	default:
		return false
	}
	if len(right) == 7 && begins(right[5:], "||", "true") {
		right = right[:5]
	}
	if len(right) != 5 || !begins(right, "head", "-n") || !literalCount.MatchString(right[2].text) || right[3].text != ">" {
		return false
	}
	src, dst := f.resolve(left[len(left)-1].text), f.resolve(right[4].text)
	if !strings.HasPrefix(src, "./") || !strings.HasPrefix(dst, "./") || src == dst || !strings.HasSuffix(dst, ".txt") {
		return false
	}
	if f.written == nil {
		f.written = make(map[string]bool)
	}
	f.written[dst] = true
	return true
}

func (f *effectFlow) setup(row []jobToken) bool {
	if len(row) == 1 {
		return f.assign(row[0].text)
	}
	switch row[0].text {
	case "set":
		return len(row) == 3 && begins(row[1:], "-euo", "pipefail") || len(row) == 2 && row[1].text == "-e"
	case "mkdir":
		return len(row) == 3 && row[1].text == "-p" && f.resolve(row[2].text) != ""
	case "cp":
		return len(row) == 3 && strings.HasPrefix(f.resolve(row[1].text), "./") && strings.HasPrefix(f.resolve(row[2].text), "~/.local/")
	default:
		return outputOnly(row) || f.presentation(row)
	}
}

func (c *correlation) shellEffect(skill, file, source string, mayHaveArgs bool) effect {
	if strings.ContainsAny(source, "\x00`") || strings.Contains(source, "<<") {
		return effect{}
	}
	f := effectFlow{values: map[string]string{}, results: map[string]string{}, mayHaveArgs: mayHaveArgs}
	var rows [][]jobToken
	for tokens := jobWords(source); len(tokens) > 0; {
		var row []jobToken
		row, tokens = cutAt(tokens, "\n")
		if len(row) > 0 {
			rows = append(rows, row)
		}
	}
	for i := 0; i < len(rows); i++ {
		row := rows[i]
		gate := selection{active: true}
		if begins(row, "if") {
			if i+4 < len(rows) && len(row) == 8 && begins(row[1:], "[", "$?", "-eq", "0", "]", ";", "then") &&
				outputOnly(rows[i+1]) && single(rows[i+2], "else") && outputOnly(rows[i+3]) && single(rows[i+4], "fi") {
				i += 4
				continue
			}
			var ok bool
			gate, ok = c.selectInput(f, skill, file, row)
			if !ok || i+2 >= len(rows) {
				return effect{}
			}
			i++
			if begins(rows[i], "mkdir") && f.setup(rows[i]) {
				i++
			}
			if i+1 >= len(rows) || !single(rows[i+1], "fi") {
				return effect{}
			}
			row = rows[i]
			i++
			if !gate.active {
				continue
			}
		} else if f.setup(row) {
			continue
		}
		e := effect{input: gate.input, line: row[0].line}
		if gate.record == "" && f.memoryWrite(row) {
			e.kind = "memory"
		} else {
			e.kind, e.targetSource, e.endpoint = f.transfer(row, gate.record)
		}
		if e.kind == "" {
			return effect{}
		}
		return e
	}
	return effect{}
}

func single(row []jobToken, word string) bool {
	return len(row) == 1 && row[0].text == word
}
