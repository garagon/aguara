package aguara

import "github.com/garagon/aguara/internal/rulecatalog"

// EngineManifest describes a configured engine, not the checks performed on
// a particular input. Read it when loading a scanner or changing its rules.
// The schema is versioned independently of scan reports.
type EngineManifest struct {
	SchemaVersion      string            `json:"schema_version"`
	Tool               ToolInfo          `json:"tool"`
	Catalog            CatalogInfo       `json:"catalog"`
	Requirements       InputRequirements `json:"requirements"`
	StateConfigured    bool              `json:"state_configured"`
	ConfigProblemCount int               `json:"config_problem_count"`
}

// InputRequirements lists effective rule IDs that need more than one
// stateless input. Other rules can still be limited by filename or content.
type InputRequirements struct {
	// MultipleFiles requires related files in the same scan. Separate
	// ScanContent calls never share a cross-file accumulator.
	MultipleFiles []string `json:"multiple_files"`
	// PreviousScan requires a saved observation of the same target. A
	// configured state directory does not guarantee such a record exists.
	PreviousScan []string `json:"previous_scan"`
}

// Manifest resolves the same catalog as NewScanner. WithLenientConfig
// reports the number of skipped problems without exposing their contents.
// No target or state file is read.
func Manifest(opts ...Option) (EngineManifest, error) {
	cfg := applyOpts(opts)
	res, err := resolveConfig(cfg)
	if err != nil {
		return EngineManifest{}, err
	}
	return manifest(res, cfg.stateDir != ""), nil
}

// Manifest describes this scanner's resolved rules without reloading
// custom rule files, reading state or running a scan.
func (sc *Scanner) Manifest() EngineManifest {
	return manifest(sc.resolution, sc.cfg.stateDir != "")
}

func manifest(res *rulecatalog.Resolution, stateConfigured bool) EngineManifest {
	rules, catalog := res.CatalogWithIdentity()
	req := InputRequirements{MultipleFiles: []string{}, PreviousScan: []string{}}
	for _, rule := range rules {
		if rule.RequiresMultipleFiles {
			req.MultipleFiles = append(req.MultipleFiles, rule.ID)
		}
		if rule.RequiresPreviousScan {
			req.PreviousScan = append(req.PreviousScan, rule.ID)
		}
	}
	return EngineManifest{
		SchemaVersion:      "1.0",
		Tool:               ToolIdentity(),
		Catalog:            catalog,
		Requirements:       req,
		StateConfigured:    stateConfigured,
		ConfigProblemCount: len(res.Problems),
	}
}
