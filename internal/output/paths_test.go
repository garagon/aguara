package output_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garagon/aguara/internal/output"
)

func TestPathScrubberRewritesWholePathElements(t *testing.T) {
	sep := string(filepath.Separator)
	home := filepath.Join(sep, "home", "someone")
	root := filepath.Join(home, "work", "proj")
	p := output.PathScrubber{Roots: []string{root}, Home: home}
	for in, want := range map[string]string{
		filepath.Join(root, "sub", "a.md") + ": could not be read": filepath.Join("sub", "a.md") + ": could not be read",
		"2 paths under " + root:                         "2 paths under .",
		"`" + root + "`":                                "`.`",
		filepath.Join(home, "work", "project2", "a.md"): "~" + sep + filepath.Join("work", "project2", "a.md"),
		filepath.Join(home, ".claude.json"):             "~" + sep + ".claude.json",
		filepath.Join(sep, "home", "someone2", "x"):     filepath.Join(sep, "home", "someone2", "x"),
		"no paths here":                                 "no paths here",
	} {
		require.Equal(t, want, p.Scrub(in), in)
	}
	require.Equal(t, "x", output.PathScrubber{Roots: []string{sep, ""}}.Scrub("x"), "an empty or filesystem root is never rewritten")
}
