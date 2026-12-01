package commands

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/garagon/aguara/internal/output"
)

// reportPaths writes the local paths of Markdown reports, which are posted
// as job summaries and pull request comments, without the local directory
// layout or user name. JSON and terminal reports keep the paths they have
// always printed.
type reportPaths struct {
	target []string // the target directory, written and resolved
	cwd    []string // the working directory, written and resolved
	home   string
}

// newReportPaths is reportPaths for a report of target ("" when the report
// has no target directory, as for scan --auto or standard input: only the
// home directory is rewritten then).
func newReportPaths(target string) reportPaths {
	p := reportPaths{}
	if home, err := os.UserHomeDir(); err == nil {
		p.home = filepath.Clean(home)
	}
	if target == "" {
		return p
	}
	if abs, err := filepath.Abs(target); err == nil {
		if info, err := os.Stat(abs); err == nil && !info.IsDir() {
			abs = filepath.Dir(abs)
		}
		p.target = absPathForms(abs)
	}
	if cwd, err := os.Getwd(); err == nil {
		p.cwd = absPathForms(cwd)
	}
	return p
}

// text rewrites report text: a path under the target directory or the
// working directory becomes relative to the more specific of the two, and
// a path under the home directory starts with "~".
func (p reportPaths) text(s string) string {
	roots := append(append([]string(nil), p.target...), p.cwd...)
	sort.SliceStable(roots, func(i, j int) bool { return len(roots[i]) > len(roots[j]) })
	return output.PathScrubber{Roots: roots, Home: p.home}.Scrub(s)
}

// label rewrites the target as a report header names it: relative to the
// working directory when it is inside it, else by its last element.
func (p reportPaths) label(s string) string {
	s = output.PathScrubber{Roots: p.cwd}.Scrub(s)
	for _, form := range p.target {
		s = strings.ReplaceAll(s, form, filepath.Base(form))
	}
	return output.PathScrubber{Home: p.home}.Scrub(s)
}

// absPathForms is abs and, when it differs, its form with symbolic links
// resolved: discovery can report either.
func absPathForms(abs string) []string {
	forms := []string{filepath.Clean(abs)}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil && resolved != forms[0] {
		forms = append(forms, resolved)
	}
	return forms
}
