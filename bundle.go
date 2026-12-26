package aguara

import (
	"context"
	"fmt"

	"github.com/garagon/aguara/internal/scanner"
)

// BundleFile holds one file. Path is a UTF-8 slash-separated relative name.
// Content holds the original bytes as a Go string. An empty string is a
// supplied, empty file.
type BundleFile = scanner.BundleFile

// Admission limits count every file before exclusions. Content sizes are
// measured in bytes before normalization.
const (
	MaxBundleFiles     = scanner.MaxBundleFiles
	MaxBundleFileBytes = scanner.MaxBundleFileBytes
	MaxBundleBytes     = scanner.MaxBundleBytes
	MaxBundlePathBytes = scanner.MaxBundlePathBytes
)

// ErrInvalidBundle indicates that the selection cannot be scanned as a
// single bundle. No partial result is returned for an invalid selection.
var ErrInvalidBundle = scanner.ErrInvalidBundle

// ScanBundle analyzes files from one logical root together. It never looks
// up missing files. As with Scan, caller-supplied custom rules are loaded at
// scanner construction. Reuse a Scanner to avoid repeating that work.
func ScanBundle(ctx context.Context, files []BundleFile, opts ...Option) (*ScanResult, error) {
	sc, err := NewScanner(opts...)
	if err != nil {
		return nil, err
	}
	return sc.ScanBundle(ctx, files)
}

// ScanBundle correlates one nonempty selection in memory. Paths must be
// unambiguous, slash-separated and relative. Entries cannot supply ignore
// policy or history. Each call has its own correlation state. Completeness
// covers the supplied selection only; a missing helper is not inferred.
// As with Scan, an *IncompleteError carries findings from a partial scan.
func (sc *Scanner) ScanBundle(ctx context.Context, files []BundleFile) (*ScanResult, error) {
	if sc.cfg.stateDir != "" || (sc.cfg.targetPolicy != nil && *sc.cfg.targetPolicy) {
		return nil, fmt.Errorf("%w: state directories and trusted target policy are not supported", ErrInvalidBundle)
	}
	s, err := sc.buildInternalScanner("")
	if err != nil {
		return nil, err
	}
	result, err := s.ScanBundle(ctx, files)
	return withRulesLoaded(result, err, len(sc.resolution.Compiled))
}
