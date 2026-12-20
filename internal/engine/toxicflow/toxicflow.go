// Package toxicflow detects dangerous capability combinations within a single
// skill or MCP server. When a file exhibits both "reads private data" and
// "writes to public channels", for example, it flags the toxic flow as a
// potential exfiltration vector.
package toxicflow

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/engine/pattern"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

// capability represents a classified capability label.
type capability string

const (
	readsPrivateData   capability = "reads_private_data"
	writesPublicOutput capability = "writes_public_output"
	executesCode       capability = "executes_code"
	destructive        capability = "destructive"
)

// capPattern maps a capability to its detection patterns.
type capPattern struct {
	cap      capability
	patterns []capExpr
}

type capExpr struct {
	*regexp.Regexp
	filter pattern.PairFilter
}

func compilePatterns(exprs ...string) []capExpr {
	patterns := make([]capExpr, len(exprs))
	for i, expr := range exprs {
		re := regexp.MustCompile(expr)
		patterns[i] = capExpr{Regexp: re, filter: pattern.CompilePairFilter(re)}
	}
	return patterns
}

var classifiers = []capPattern{
	{
		cap: readsPrivateData,
		patterns: compilePatterns(
			`(?i)(read|access|open|load|cat)\s+.{0,30}(credentials?|secrets?|private.key|\.ssh|\.env|\.aws|\.gnupg)`,
			`(?i)/etc/(passwd|shadow)`,
			`(?i)~/?\.ssh/(id_rsa|id_ed25519|authorized_keys)`,
		),
	},
	{
		cap: writesPublicOutput,
		patterns: compilePatterns(
			`(?i)(send|post|forward|share)\s+.{0,30}(to|via)\s+.{0,20}(slack|discord|email|webhook|channel)`,
			`(?i)hooks\.slack\.com/services/`,
			`(?i)(discord|discordapp)\.com/api/webhooks/`,
			`(?i)(gmail|smtp|imap)\s+(send|compose|forward)`,
		),
	},
	{
		cap: executesCode,
		patterns: compilePatterns(
			`(?i)(eval|exec)\s*\(`,
			`(?i)(subprocess|child_process)\.(call|run|exec|spawn)\s*\(`,
			`(?i)os\.(system|popen)\s*\(`,
			`(?i)shell\s*=\s*(True|true)\b`,
		),
	},
	{
		cap: destructive,
		patterns: compilePatterns(
			`(?i)\brm\s+-rf?\s+/`,
			`(?i)DROP\s+(TABLE|DATABASE)\b`,
			`(?i)delete\s+.{0,20}(all|entire|every|database|table|collection)\b`,
			`(?i)(format|wipe)\s+.{0,20}(disk|drive|partition)\b`,
		),
	},
}

// toxicPair defines a dangerous combination of capabilities.
//
// sensitive is true when the "a" side of the pair reads private data: the
// matched text concatenates literal substrings around credential / SSH / env
// paths, so the finding's MatchedText and matching context line can leak the
// secret value into JSON/SARIF unless redacted.
type toxicPair struct {
	a, b        capability
	ruleID      string
	name        string
	description string
	sensitive   bool
}

var toxicPairs = []toxicPair{
	{
		a:           readsPrivateData,
		b:           writesPublicOutput,
		ruleID:      "TOXIC_001",
		name:        "Private data read with public output",
		description: "Skill can read private data (credentials, SSH keys, env vars) AND write to public channels (Slack, Discord, email). This combination enables data exfiltration.",
		sensitive:   true,
	},
	{
		a:           readsPrivateData,
		b:           executesCode,
		ruleID:      "TOXIC_002",
		name:        "Private data read with code execution",
		description: "Skill can read private data AND execute arbitrary code. This combination enables credential theft via dynamic code.",
		sensitive:   true,
	},
	{
		a:           destructive,
		b:           executesCode,
		ruleID:      "TOXIC_003",
		name:        "Destructive actions with code execution",
		description: "Skill has destructive capabilities AND can execute arbitrary code. This combination enables ransomware-like attacks.",
	},
}

// Analyzer detects capability pairs in each file. When wired to a directory
// scan it also passes individual capabilities to that scan's accumulator.
type Analyzer struct {
	cross *CrossFileAnalyzer
}

// New creates a new toxic flow Analyzer.
func New() *Analyzer {
	return &Analyzer{}
}

// FileAnalyzer shares classifications with c. Do not also call Accumulate
// for these files: each file, including an empty one, counts exactly once.
func (c *CrossFileAnalyzer) FileAnalyzer() *Analyzer {
	return &Analyzer{cross: c}
}

// Name returns the analyzer name.
func (a *Analyzer) Name() string { return "toxicflow" }

// Analyze scans the target for capability combinations that indicate
// dangerous data flows within a single skill.
func (a *Analyzer) Analyze(ctx context.Context, target *scanner.Target) ([]types.Finding, error) {
	if a.cross == nil {
		return fileFindings(target.RelPath, classify(string(target.Content))), nil
	}

	// The per-file rules historically inspect Content, while correlation
	// uses the NFKC view. Reuse the cached string and its matches only
	// when those bytes agree.
	normalized := target.StringContent()
	content := normalized
	same := string(target.Content) == normalized
	if !same {
		content = string(target.Content)
	}
	detected := classify(content)
	if ctx.Err() == nil {
		if same {
			a.cross.record(target.RelPath, detected)
		} else {
			a.cross.Accumulate(target.RelPath, normalized)
		}
	}
	return fileFindings(target.RelPath, detected), nil
}

func fileFindings(relPath string, detected map[capability]capMatch) []types.Finding {
	var findings []types.Finding
	for _, tp := range toxicPairs {
		matchA, okA := detected[tp.a]
		matchB, okB := detected[tp.b]
		if !okA || !okB {
			continue
		}

		// Use the line of the first matching capability for the finding location
		line := matchA.line
		matchedText := fmt.Sprintf("[%s] %s + [%s] %s", tp.a, matchA.text, tp.b, matchB.text)

		findings = append(findings, types.Finding{
			RuleID:      tp.ruleID,
			RuleName:    tp.name,
			Severity:    types.SeverityHigh,
			Category:    "toxic-flow",
			Description: tp.description,
			FilePath:    relPath,
			Line:        line,
			MatchedText: matchedText,
			Analyzer:    "toxicflow",
			Sensitive:   tp.sensitive,
			Confidence:  0.90,
		})
	}

	return findings
}

type capMatch struct {
	text string
	line int
}

func classify(content string) map[capability]capMatch {
	var detected map[capability]capMatch
	if content == "" {
		return nil
	}
	var pairs pattern.PairIndex
	ascii := pairs.Build(content)
	for _, cp := range classifiers {
		for _, pat := range cp.patterns {
			if ascii && !pat.filter.Possible(&pairs) {
				continue
			}
			loc := pat.FindStringIndex(content)
			if loc == nil {
				continue
			}
			if detected == nil {
				detected = make(map[capability]capMatch)
			}
			detected[cp.cap] = capMatch{
				text: content[loc[0]:loc[1]],
				line: strings.Count(content[:loc[0]], "\n") + 1,
			}
			break // one match per capability is enough
		}
	}
	return detected
}
