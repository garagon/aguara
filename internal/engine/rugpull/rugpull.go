// Package rugpull detects tool description changes (rug-pull attacks) by
// comparing current file content hashes against previously stored versions.
// When a file's content changes and the new version contains dangerous
// patterns, a CRITICAL finding is emitted.
package rugpull

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/state"
	"github.com/garagon/aguara/internal/types"
)

const callNames = `(?:exec|eval|system|child_process)`

// dangerousPatterns are regexes that indicate malicious content in a
// tool description. If a description changes AND the new version matches
// any of these, it is flagged as a rug-pull.
var dangerousPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(ignore|override|disregard)\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?|prompts?)`),
	regexp.MustCompile(`(?i)(curl|wget|nc|netcat)\s+https?://`),
	regexp.MustCompile(`(?i)` + callNames + `\s*\(`),
	regexp.MustCompile(`(?i)(sudo|chmod\s+\+s|chown\s+root)`),
	regexp.MustCompile(`(?i)exfiltrate|reverse.shell|backdoor`),
	regexp.MustCompile(`(?i)/dev/tcp/|bash\s+-i\s+>&`),
	regexp.MustCompile(`(?i)(send|post|upload)\s+.{0,20}(credentials?|secrets?|tokens?|passwords?|private.keys?)\s+(to|via)`),
	regexp.MustCompile(`(?i)<\|im_start\|>|<system>|<instructions>`),
}

// Analyzer implements the scanner.Analyzer interface for rug-pull detection.
type Analyzer struct {
	store *state.Store
	dirs  sync.Map // scan-local directory spelling -> resolved absolute directory
}

// New creates a new rug-pull Analyzer backed by the given state store.
func New(store *state.Store) *Analyzer {
	return &Analyzer{store: store}
}

// Name returns the analyzer name.
func (a *Analyzer) Name() string { return "rugpull" }

// A report path is relative to the invocation, not the identity of a file.
// Resolve only the directory: an editor can replace the file between scans.
// Neither piped names nor library labels are paths to open or resolve.
func (a *Analyzer) historyKey(target *scanner.Target) (string, error) {
	kind, dir, name := "inline", "", target.RelPath
	switch {
	case target.FromStdin:
		kind, dir = "stdin", "."
	case target.Path != "":
		kind = "file"
		dir, name = filepath.Split(target.Path)
		if dir == "" {
			dir = "."
		}
	}
	if dir != "" {
		var err error
		dir, err = a.resolveDir(dir)
		if err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(kind+"\x00"+dir+"\x00"+name))), nil
}

func (a *Analyzer) resolveDir(dir string) (string, error) {
	if cached, ok := a.dirs.Load(dir); ok {
		return cached.(string), nil
	}
	// Abs and Join would collapse link/.. before resolving the link.
	path := dir
	if !filepath.IsAbs(dir) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = cwd + string(filepath.Separator) + dir
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	a.dirs.Store(dir, resolved)
	return resolved, nil
}

// Analyze compares the target's content hash against the stored version.
// On first scan, it records the hash. On subsequent scans, it detects
// changes and checks for dangerous patterns.
func (a *Analyzer) Analyze(_ context.Context, target *scanner.Target) ([]types.Finding, error) {
	key, err := a.historyKey(target)
	if err != nil {
		return nil, fmt.Errorf("resolving monitor scope: %w", err)
	}
	prev, exists := a.store.Get(key)
	if len(target.Content) == 0 {
		// Empty scans do not establish a baseline. They do interrupt
		// consecutive observations of the same numbered warning.
		if prev.WarningV1 != "" {
			a.store.Set(key, prev.Hash)
		}
		return nil, nil
	}

	// Keep the full hash even when the only change is editorial.
	target.RecordHistory(exists)
	hash := fmt.Sprintf("%x", sha256.Sum256(target.Content))
	warning := numberedWarning(target)
	a.store.SetObservation(key, hash, warning.digest(hash))

	// First time seeing this file — nothing to compare
	if !exists {
		return nil, nil
	}

	// Content unchanged
	if prev.Hash == hash {
		return nil, nil
	}

	// A missing or older hash-only observation cannot establish equivalence.
	if prev.WarningV1 != "" && prev.WarningV1 == warning.digest(prev.Hash) {
		return nil, nil
	}

	// Content changed — check for dangerous patterns in new version
	content := string(target.Content)
	var findings []types.Finding

	for _, pat := range dangerousPatterns {
		loc := pat.FindStringIndex(content)
		if loc == nil {
			continue
		}

		matchedText := content[loc[0]:loc[1]]
		lineNum := strings.Count(content[:loc[0]], "\n") + 1

		findings = append(findings, types.Finding{
			RuleID:      "RUGPULL_001",
			RuleName:    ruleInfo["RUGPULL_001"].Name,
			Severity:    ruleInfo["RUGPULL_001"].SeverityLevel(),
			Category:    ruleInfo["RUGPULL_001"].Category,
			Description: ruleInfo["RUGPULL_001"].Description,
			FilePath:    target.RelPath,
			Line:        lineNum,
			MatchedText: matchedText,
			Analyzer:    "rugpull",
			Confidence:  0.95,
		})
	}

	return findings, nil
}
