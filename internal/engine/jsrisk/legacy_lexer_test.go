package jsrisk

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

// analyzeReading runs the rules on one reading only: the brace-aware
// reading, or the legacy reading of the last release when legacy is set.
func analyzeReading(relPath, content string, legacy bool) []types.Finding {
	lx := &jsLexer{typescript: isTypeScriptTarget(&scanner.Target{RelPath: relPath}), legacy: legacy}
	return detect(relPath, computeMetricsWith(lx, []byte(content)), []byte(content))
}

// missingFrom returns the findings of sub, by rule and line, that full
// does not report.
func missingFrom(sub, full []types.Finding) []string {
	have := map[string]bool{}
	for _, f := range full {
		have[fmt.Sprintf("%s:%d", f.RuleID, f.Line)] = true
	}
	var missing []string
	for _, f := range sub {
		if k := fmt.Sprintf("%s:%d", f.RuleID, f.Line); !have[k] {
			missing = append(missing, k)
		}
	}
	return missing
}

// legacyPropertyPrefixes are the prefixes the subset property is checked
// on: the shape families of the classifier's corrections in several
// contexts (statement level, call argument, object value, ternary,
// substitution, nested function bodies, a following line), valid or not.
// TestLexerShapesKeepPayloadsVisible checks the same property on the shape
// table.
func legacyPropertyPrefixes() []string {
	var prefixes []string
	operands := []string{
		"{}", "function () {}", "function* () {}", "async function () {}", "async function* () {}",
		"class {}", "class extends B {}", "function named() {}", "class K extends ns.mix(B) {}",
		"a < b > {}", "<T>{}", "1.\nreturn", "x.\ndefault", "this.#do", "o.if(1)", "p.catch(f)",
		"i++", "of", "(a)", "[a]", "`t${function () {}}`",
	}
	contexts := []string{
		"const v = %s / 2;", "f(%s / 2);", "const o = { k: %s / 2 };", "const v = c ? 1 : %s / 2;",
		"const s = `${%s / 2}`;", "const g = function () { return %s / 2; };", "%s / 2;",
		"if (x) %s /`/.test(s);", "x = %s\n/ 2;",
	}
	for _, op := range operands {
		for _, c := range contexts {
			prefixes = append(prefixes, fmt.Sprintf(c, op)+" const sA = '/'; const tA = '`';")
		}
	}
	return prefixes
}

// lexerPayloadRules lists the rules of lexerEvasionPayloads in a fixed
// order, so a test can give each case one payload in turn.
func lexerPayloadRules() []string {
	rules := make([]string, 0, len(lexerEvasionPayloads))
	for rule := range lexerEvasionPayloads {
		rules = append(rules, rule)
	}
	sort.Strings(rules)
	return rules
}

// Whatever the brace-aware reading decides, the analyzer reports every
// finding the legacy reading of the last release reports: every prefix,
// with a payload after it (each payload in turn), in JavaScript and in
// TypeScript.
func TestAnalyzerKeepsEveryLegacyFinding(t *testing.T) {
	rules := lexerPayloadRules()
	for i, prefix := range legacyPropertyPrefixes() {
		src := prefix + "\n" + lexerEvasionPayloads[rules[i%len(rules)]] + "// `\n"
		for _, name := range []string{"case.js", "case.ts"} {
			if missing := missingFrom(analyzeReading(name, src, true), analyze(t, name, src)); len(missing) > 0 {
				t.Errorf("%s %q: the analyzer misses legacy findings %v", name, prefix, missing)
			}
		}
	}
}

// A file whose passes agree is analyzed once; one where they differ is
// analyzed with both readings.
func TestAnalyzerReadsLegacyOnlyWhenPassesDiffer(t *testing.T) {
	plain := "const fs = require('fs');\nfs.readFileSync('a');\n"
	lx := &jsLexer{shadow: &jsLexer{legacy: true}}
	computeMetricsWith(lx, []byte(plain))
	if lx.diverged {
		t.Fatal("an ordinary file read differently by the two readings")
	}
	braced := "if (x) {} /`/.test(s);\n" + lexerEvasionPayloads[RuleSudoersTamper] + "// `\n"
	lx = &jsLexer{shadow: &jsLexer{legacy: true}}
	computeMetricsWith(lx, []byte(braced))
	if !lx.diverged {
		t.Fatal("a regex literal after a block is read the same way by both readings")
	}
}

// The legacy reading is linear like the new one: its look back and paren
// stack work stays within a constant factor of the buffer on the inputs
// that stress the classifier, and the paren stack is never rebuilt.
func TestLegacyLexerWorkIsLinear(t *testing.T) {
	inputs := map[string]string{
		"spaces before slashes": strings.Repeat("a                                 / ", 4000),
		"nested parens":         strings.Repeat("(", 20000) + strings.Repeat(") / 2 ", 20000),
		"headers":               strings.Repeat("if (a) /x/.test(b); while (c) /y/; f(d) / 2;\n", 3000),
		"braces":                strings.Repeat("{ a: {} / 2, b: function () {} / 3 } ", 4000),
		"keywords":              strings.Repeat("return /a/; typeof /b/; x.default / 2; ", 4000),
		"non-null":              strings.Repeat("a! / b; f()! / c; xs[0]! / d; ", 4000),
	}
	for name, src := range inputs {
		for _, ts := range []bool{false, true} {
			buf := []byte(src)
			var steps, restarts int
			for _, pass := range []func([]byte, func([]byte) *legacyRegexContext){
				func(b []byte, c func([]byte) *legacyRegexContext) { legacyStrip(b, c) },
				func(b []byte, c func([]byte) *legacyRegexContext) { legacyInteriors(b, c) },
			} {
				var rc *legacyRegexContext
				pass(buf, func(b []byte) *legacyRegexContext {
					rc = newLegacyRegexContext(b)
					rc.typescript = ts
					return rc
				})
				steps += rc.steps
				restarts += rc.restarts
			}
			if restarts != 0 {
				t.Errorf("%s (typescript %v): paren stack rebuilt %d times", name, ts, restarts)
			}
			if steps > 4*len(buf) {
				t.Errorf("%s (typescript %v): %d steps for %d bytes", name, ts, steps, len(buf))
			}
		}
	}
}
