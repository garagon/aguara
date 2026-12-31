package scanner

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/garagon/aguara/internal/types"
)

const (
	MaxBundleFiles     = 40
	MaxBundleFileBytes = 256 << 10
	MaxBundleBytes     = 4 << 20
	MaxBundlePathBytes = 1024
)

var ErrInvalidBundle = errors.New("invalid scan bundle")

type skillTargetKey struct{}

// WithSkillTargetObserver scopes comparison evidence to one call through
// the caller-supplied bundle scanner. Never store it on a reusable scanner.
func WithSkillTargetObserver(ctx context.Context, observe types.SkillTargetObserver) context.Context {
	return context.WithValue(ctx, skillTargetKey{}, observe)
}

func SkillTargetObserverFrom(ctx context.Context) types.SkillTargetObserver {
	observe, _ := ctx.Value(skillTargetKey{}).(types.SkillTargetObserver)
	return observe
}

type bundleExclusionsKey struct{}

// TrackBundleExclusions reports zero-based indexes skipped by extension in
// one ScanBundle call. A count alone cannot distinguish these from ignored
// files. Only trust the original selection and the result it produced.
func TrackBundleExclusions(ctx context.Context, files []BundleFile) (context.Context, func(*ScanResult) []int) {
	var result *ScanResult
	var indexes []int
	observe := func(input []BundleFile, res *ScanResult, excluded []int) {
		if slices.Equal(input, files) {
			result, indexes = res, excluded
		}
	}
	return context.WithValue(ctx, bundleExclusionsKey{}, observe), func(res *ScanResult) []int {
		if res == nil || res != result {
			return nil
		}
		return indexes
	}
}

// InSkippedDirectory reports a built-in directory exclusion for a file.
func InSkippedDirectory(name string) bool {
	return alwaysSkippedParent(name, false) != ""
}

// HasBinaryExtension reports the walk's filename exclusion without reading
// the file. A negative result does not guarantee text content.
func HasBinaryExtension(name string) bool {
	return isBinaryExt(name)
}

// BundleFile is one file relative to a single logical root.
type BundleFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// ValidateBundlePaths also lets the browser reject ambiguous selections
// before copying file contents. Only collision keys are normalized: the name
// a helper refers to must match the supplied name.
func ValidateBundlePaths(files []BundleFile) error {
	if len(files) == 0 || len(files) > MaxBundleFiles {
		return fmt.Errorf("%w: expected 1 to %d files", ErrInvalidBundle, MaxBundleFiles)
	}
	type entry struct {
		name string
		dir  bool
	}
	names := make(map[string]entry, len(files))
	fold := cases.Fold()
	for i, f := range files {
		if len(f.Path) > MaxBundlePathBytes || !types.ValidEvidencePath(f.Path) {
			return fmt.Errorf("%w: invalid path at index %d", ErrInvalidBundle, i)
		}
		// Fold once, then walk up to the first shared directory. Reject
		// aliases even in a parent, as well as file/directory collisions.
		prefix, key := f.Path, fold.String(norm.NFC.String(f.Path))
		for {
			if strings.HasSuffix(prefix, " ") || strings.HasSuffix(prefix, ".") {
				return fmt.Errorf("%w: ambiguous path at index %d", ErrInvalidBundle, i)
			}
			current := entry{prefix, prefix != f.Path}
			if prev, exists := names[key]; exists {
				if !current.dir || prev != current {
					return fmt.Errorf("%w: conflicting path at index %d", ErrInvalidBundle, i)
				}
				break
			}
			names[key] = current
			slash := strings.LastIndexByte(prefix, '/')
			if slash < 0 {
				break
			}
			prefix = prefix[:slash]
			key = key[:strings.LastIndexByte(key, '/')]
		}
	}
	return nil
}

// ValidateBundle checks both path and content limits before any exclusions.
// Comparisons also need these checks when no scan will run.
func ValidateBundle(files []BundleFile) error {
	if err := ValidateBundlePaths(files); err != nil {
		return err
	}
	remaining := MaxBundleBytes
	for i, f := range files {
		if len(f.Content) > MaxBundleFileBytes || len(f.Content) > remaining {
			return fmt.Errorf("%w: content exceeds byte limit at index %d", ErrInvalidBundle, i)
		}
		remaining -= len(f.Content)
	}
	return nil
}

// ScanBundle applies the directory walk's selection rules without resolving
// paths, loading project policy, or opening files. Visit shared parents once
// so ignore-pattern counts agree with a real directory walk.
func (s *Scanner) ScanBundle(ctx context.Context, files []BundleFile) (*ScanResult, error) {
	if err := ValidateBundle(files); err != nil {
		return nil, err
	}
	td := &TargetDiscovery{IgnorePatterns: s.ignorePatterns, MaxFileSize: s.maxFileSize, IgnoreProjectFile: true}
	// Report unused caller patterns even if every entry is skipped by type.
	td.ensureRules()
	dirs := make(map[string]entryAction)
	targets := make([]*Target, 0, len(files))
	observe, _ := ctx.Value(bundleExclusionsKey{}).(func([]BundleFile, *ScanResult, []int))
	var excluded []int
filesLoop:
	for index, f := range files {
		rel := filepath.FromSlash(f.Path)
		for i := 0; i < len(rel); i++ {
			if rel[i] != filepath.Separator {
				continue
			}
			parent := rel[:i]
			action, seen := dirs[parent]
			if !seen {
				action = td.classifyDir(filepath.Base(parent), parent, true)
				dirs[parent] = action
				if action == actionDescend {
					td.noteDir(parent)
				}
			}
			if action != actionDescend {
				continue filesLoop
			}
		}
		switch td.classifyFile(rel, rel, int64(len(f.Content)), true) {
		case actionExcluded:
			if observe != nil && isBinaryExt(rel) {
				excluded = append(excluded, index)
			}
		case actionRead:
			// Non-nil even when empty: LoadContent must never fall back to disk.
			// As on disk, keep source bytes intact and normalize only the text view.
			targets = append(targets, &Target{RelPath: rel, Content: []byte(f.Content)})
		case actionTooLarge:
			td.Failures = append(td.Failures, IncompleteScanError("read target", rel, "", &fileSizeError{limit: td.sizeLimit()}))
		}
	}
	res, err := s.scanTargets(ctx, targets, discoveryFailures(td), nil, recordPolicy(td, ""))
	if len(excluded) > 0 && err == nil {
		observe(files, res, excluded)
	}
	return res, err
}
