package discover

import (
	"context"
	"errors"
	"net/url"
	"path"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

// SkillBundleScanner accepts the ScanBundle method of an aguara.Scanner.
// Input contents are untrusted. Use a local scanner with trusted rules,
// no project policy and no history.
type SkillBundleScanner func(context.Context, []scanner.BundleFile) (*types.ScanResult, error)

type skillBundleReads struct {
	content map[string][]byte
	client  listingContext
}

// SkillBundleScan describes coverage of the supplied files. "scanned" does
// not establish completeness of a local selection, execution or approval.
type SkillBundleScan struct {
	Status                 string               `json:"status"`
	FilesScanned           int                  `json:"files_scanned"`
	SkillHelpers           int                  `json:"skill_helpers"`
	UnresolvedSkillHelpers int                  `json:"unresolved_skill_helpers"`
	Findings               []SkillBundleFinding `json:"findings,omitempty"`
}

// ReviewMCPSkillBundles analyzes one local MCP export. Each complete static
// Skill is a separate ScanBundle call, after all declarations and reads have
// been checked. Missing files are never fetched or taken from another Skill.
func ReviewMCPSkillBundles(ctx context.Context, data []byte, scan SkillBundleScanner) (*InventoryReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if scan == nil || len(data) == 0 || len(data) > MaxMCPCaptureBytes {
		return nil, errors.New("expected a bundle scanner and one skill capture up to 2 MiB")
	}
	reads := &skillBundleReads{content: make(map[string][]byte)}
	c, err := parseCapture(ctx, data, captureReadOptions{bundle: reads})
	if err != nil {
		return nil, err
	}
	if c.kind() != "skills" {
		return nil, errors.New("expected an MCP skill capture")
	}
	if reads.client.different {
		c.issue("different_client_capabilities")
	}

	// Capture errors invalidate the binding. A later coverage gap in one
	// static manifest does not invalidate a different, complete Skill.
	complete := len(c.Issues) == 0
	remaining, count := maxCaptureScanBytes, maxCaptureScans
	r := c.instructions
	roots := make(map[string]bool, len(r.skills))
	for uri := range r.skills {
		roots[bundleDirectoryKey(uri)] = true
	}
	for _, uri := range sortedKeys(r.skills) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := r.skills[uri]
		if !complete {
			s.Bundle = &SkillBundleScan{Status: "incomplete_capture"}
			continue
		}
		files, size, gap := r.bundleFiles(s, remaining, roots)
		if gap == "" && count == 0 {
			gap = "limit"
		}
		if gap != "" {
			c.issue("skill_bundle_" + gap)
			s.Bundle = &SkillBundleScan{Status: gap}
			continue
		}
		remaining -= size
		count--
		result, err := scan(ctx, files)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.Bundle = projectSkillBundle(files, len(files), result, err, c.issue)
	}
	return c.report(), nil
}

// Use a folded key only to reject overlapping directories. Never use it
// to bind a read: that always requires the original, byte-exact URI.
func bundleDirectoryKey(uri string) string {
	dir, _ := url.PathUnescape(strings.TrimSuffix(uri, "/SKILL.md"))
	return cases.Fold().String(norm.NFC.String(dir))
}

// File numbers follow exact URI byte order after the entry, independent
// of read order or how the paths sort after percent decoding.
func (s *skillEntry) bundleURIs() []string {
	uris := []string{s.uri}
	for _, uri := range sortedKeys(s.manifest) {
		if uri != s.uri {
			uris = append(uris, uri)
		}
	}
	return uris
}

func (r *instructionReader) bundleFiles(s *skillEntry, remaining int, roots map[string]bool) ([]scanner.BundleFile, int, string) {
	if s.Dynamic {
		return nil, 0, "dynamic"
	}
	if len(s.manifest) > scanner.MaxBundleFiles || s.manifest[s.uri].size > maxSkillScanBytes {
		return nil, 0, "limit"
	}
	if len(s.checked) != len(s.manifest) {
		return nil, 0, "missing_reads"
	}

	// Validate the decoded paths together before copying content.
	uris := s.bundleURIs()
	files := make([]scanner.BundleFile, len(uris))
	base := strings.TrimSuffix(s.uri, "SKILL.md")
	root := bundleDirectoryKey(s.uri)
	size := 0
	for i, uri := range uris {
		if !s.checked[uri] {
			return nil, 0, "missing_reads"
		}
		if len(r.files[uri]) != 1 {
			return nil, 0, "ambiguous"
		}
		rel := strings.TrimPrefix(uri, base)
		name, err := url.PathUnescape(rel)
		if err != nil || len(name) > scanner.MaxBundlePathBytes || i > 0 && strings.EqualFold(path.Base(name), "SKILL.md") {
			return nil, 0, "ambiguous"
		}
		if len(roots) > 1 && strings.Contains(name, "/") {
			key := root + "/" + cases.Fold().String(norm.NFC.String(name))
			for j := len(root) + 1; j < len(key); j++ {
				if key[j] == '/' && roots[key[:j]] {
					return nil, 0, "ambiguous"
				}
			}
		}
		files[i].Path = name
		size += len(r.reads.bundle.content[uri])
		if size > remaining {
			return nil, 0, "limit"
		}
	}
	if scanner.ValidateBundlePaths(files) != nil {
		return nil, 0, "ambiguous"
	}
	for i, uri := range uris {
		files[i].Content = string(r.reads.bundle.content[uri])
	}
	return files, size, ""
}
