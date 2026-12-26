// Package toxicflow cross-file detection: detects dangerous capability
// combinations across files within the same directory.
package toxicflow

import (
	"fmt"
	"path/filepath"
	"sort"
	"sync"

	"github.com/garagon/aguara/internal/types"
)

// capFileMatch stores where a capability was detected in a file.
type capFileMatch struct {
	filePath string
	text     string
	line     int
}

// maxFilesPerDir is the threshold above which a directory is considered a
// flat registry (independent skills) rather than a single MCP server.
// Cross-file analysis is skipped for such directories to avoid false positives.
const maxFilesPerDir = 50

// CrossFileAnalyzer detects toxic capability combinations across files
// in the same directory. Thread-safe for concurrent per-file accumulation.
type CrossFileAnalyzer struct {
	mu       sync.Mutex
	byDir    map[string]map[capability][]capFileMatch // dir -> capability -> file matches
	dirFiles map[string]int                           // dir -> file count
}

// NewCrossFileAnalyzer creates a new cross-file analyzer.
func NewCrossFileAnalyzer() *CrossFileAnalyzer {
	return &CrossFileAnalyzer{
		byDir:    make(map[string]map[capability][]capFileMatch),
		dirFiles: make(map[string]int),
	}
}

// Reset separates independent evaluations on a reused scanner.
func (c *CrossFileAnalyzer) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.byDir)
	clear(c.dirFiles)
}

// crossFileToxicPairs define cross-file toxic combinations.
// sensitive mirrors toxicPairs: true when the "a" side reads private data,
// so the matched text quoting both files can include secret values.
var crossFileToxicPairs = []toxicPair{
	{
		a:           readsPrivateData,
		b:           writesPublicOutput,
		ruleID:      "TOXIC_CROSS_001",
		name:        "Cross-file: private data read with public output",
		description: "One file reads private data while another in the same directory writes to public channels. This combination enables data exfiltration across tool boundaries.",
		sensitive:   true,
	},
	{
		a:           readsPrivateData,
		b:           executesCode,
		ruleID:      "TOXIC_CROSS_002",
		name:        "Cross-file: private data read with code execution",
		description: "One file reads private data while another in the same directory executes arbitrary code. This combination enables credential theft across tool boundaries.",
		sensitive:   true,
	},
	{
		a:           destructive,
		b:           executesCode,
		ruleID:      "TOXIC_CROSS_003",
		name:        "Cross-file: destructive actions with code execution",
		description: "One file has destructive capabilities while another in the same directory executes arbitrary code. This combination enables ransomware-like attacks across tool boundaries.",
	},
}

// Accumulate classifies a file when no per-file analysis is available.
func (c *CrossFileAnalyzer) Accumulate(relPath string, content string) {
	c.record(relPath, classify(content))
}

func (c *CrossFileAnalyzer) record(relPath string, detected map[capability]capMatch) {
	dir := filepath.Dir(relPath)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dirFiles[dir]++
	for key, hit := range detected {
		if c.byDir[dir] == nil {
			c.byDir[dir] = make(map[capability][]capFileMatch)
		}
		c.byDir[dir][key] = append(c.byDir[dir][key], capFileMatch{
			filePath: relPath,
			text:     hit.text,
			line:     hit.line,
		})
	}
}

// Enabled reports whether the scanner permits at least one cross-file pair.
func (c *CrossFileAnalyzer) Enabled(disabled func(string) bool) bool {
	for _, pair := range crossFileToxicPairs {
		if disabled == nil || !disabled(pair.ruleID) {
			return true
		}
	}
	return false
}

// DirectoryCounts reports scopes with at least two files, including those
// with no capability matches. Flat registries are counted separately.
func (c *CrossFileAnalyzer) DirectoryCounts() (eligible, skipped int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range c.dirFiles {
		switch {
		case n > maxFilesPerDir:
			skipped++
		case n >= 2:
			eligible++
		}
	}
	return eligible, skipped
}

// Finalize checks for toxic pairs across files within each directory.
// Called after all files have been processed.
func (c *CrossFileAnalyzer) Finalize() []types.Finding {
	c.mu.Lock()
	defer c.mu.Unlock()

	var findings []types.Finding

	// Files are accumulated by concurrent workers, so the per-capability
	// match lists arrive in scheduling order. Visit directories and matches
	// in path order so the reported pair does not change between runs.
	dirs := make([]string, 0, len(c.byDir))
	for dir := range c.byDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	for _, dir := range dirs {
		caps := c.byDir[dir]
		// Skip directories with many files - likely a flat registry of
		// independent skills rather than a single MCP server.
		if c.dirFiles[dir] > maxFilesPerDir {
			continue
		}
		for _, tp := range crossFileToxicPairs {
			matchesA := sortedMatches(caps[tp.a])
			matchesB := sortedMatches(caps[tp.b])
			if len(matchesA) == 0 || len(matchesB) == 0 {
				continue
			}

			// Check if A and B come from different files
			for _, a := range matchesA {
				for _, b := range matchesB {
					if a.filePath == b.filePath {
						continue // same file = already caught by single-file analyzer
					}

					// Use the sink file (more dangerous capability) as the finding location
					matchedText := fmt.Sprintf("[%s] %s (%s) + [%s] %s (%s)",
						tp.a, a.text, a.filePath,
						tp.b, b.text, b.filePath)

					findings = append(findings, types.Finding{
						RuleID:      tp.ruleID,
						RuleName:    tp.name,
						Severity:    types.SeverityHigh,
						Category:    "toxic-flow",
						Description: fmt.Sprintf("%s File %s has [%s], file %s has [%s].", tp.description, a.filePath, tp.a, b.filePath, tp.b),
						FilePath:    b.filePath, // sink file
						Line:        b.line,
						MatchedText: matchedText,
						Analyzer:    "toxicflow-crossfile",
						Sensitive:   tp.sensitive,
						Confidence:  0.85,
					})

					// Only report one pair per toxic combination per directory
					goto nextPair
				}
			}
		nextPair:
		}
	}

	return findings
}

// sortedMatches returns a copy of matches ordered by file path and line.
func sortedMatches(matches []capFileMatch) []capFileMatch {
	out := append([]capFileMatch(nil), matches...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].filePath != out[j].filePath {
			return out[i].filePath < out[j].filePath
		}
		return out[i].line < out[j].line
	})
	return out
}
