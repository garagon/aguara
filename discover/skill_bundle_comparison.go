package discover

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"

	"github.com/garagon/aguara/internal/scanner"
)

// SkillActionComparison uses the same bounded evidence as the MCP API.
// Local selections number the entry first, then paths in byte order.
type SkillActionComparison = MCPSkillActionComparison

// CompareSkillBundles compares two in-memory selections of one Skill, oldest
// first. Pass []aguara.BundleFile and the same unfiltered, stateless ScanBundle
// method. The caller establishes the common source, order and completeness;
// use CompareMCPSkillActions for captures that require MCP binding checks.
func CompareSkillBundles(ctx context.Context, previous, current []scanner.BundleFile, scan SkillBundleScanner) (*SkillActionComparison, error) {
	a, b, err := localSkillPair(ctx, previous, current, scan)
	if err != nil {
		return nil, err
	}
	if a == nil || b == nil {
		return &SkillActionComparison{Status: "withheld", Reason: "single_skill_required"}, nil
	}
	return compareSingleSkillEdit(ctx, a, b, scan)
}

func localSkillPair(ctx context.Context, previous, current []scanner.BundleFile, scan SkillBundleScanner) ([]scanner.BundleFile, []scanner.BundleFile, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if scan == nil {
		return nil, nil, errors.New("expected a bundle scanner")
	}
	if err := scanner.ValidateBundle(previous); err != nil {
		return nil, nil, err
	}
	if err := scanner.ValidateBundle(current); err != nil {
		return nil, nil, err
	}
	return orderedSkillFiles(previous), orderedSkillFiles(current), nil
}

// Keep caller order intact. A nested entry would introduce another root
// even if both selections happened to include it in exactly the same place.
func orderedSkillFiles(files []scanner.BundleFile) []scanner.BundleFile {
	entry := -1
	for i, f := range files {
		if strings.EqualFold(path.Base(f.Path), "SKILL.md") {
			if entry >= 0 || strings.Contains(f.Path, "/") {
				return nil
			}
			entry = i
		}
	}
	if entry < 0 {
		return nil
	}
	ordered := slices.Clone(files)
	ordered[0], ordered[entry] = ordered[entry], ordered[0]
	slices.SortFunc(ordered[1:], func(a, b scanner.BundleFile) int { return strings.Compare(a.Path, b.Path) })
	return ordered
}
