package commands

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/garagon/aguara/internal/incident"
	"github.com/garagon/aguara/internal/intel"
	"github.com/garagon/aguara/internal/output"
	"github.com/garagon/aguara/internal/packagecheck"
	"github.com/garagon/aguara/internal/types"
	"github.com/spf13/cobra"
)

var (
	flagCheckPath       string
	flagCheckEcosystems []string
	flagCheckFailOn     string
	flagCheckCI         bool
	flagCheckFresh      bool
	flagCheckAllowStale bool
	flagCheckInsecure   bool
)

const (
	ecoPython   = "python"
	ecoNPM      = "npm"
	ecoGo       = "go"
	ecoCargo    = "cargo"
	ecoComposer = "composer"
	ecoRuby     = "ruby"
	ecoMaven    = "maven"
	ecoNuGet    = "nuget"
)

// packagecheckEcosystems maps CLI dispatch tokens to the
// canonical OSV bucket the packagecheck runner queries the
// matcher with. runCheck routes the whole set through
// runPackageCheck; adding a new packagecheck-driven ecosystem is
// one entry here plus a case-arm in resolveCheckTarget.
var packagecheckEcosystems = map[string]string{
	ecoGo:       intel.EcosystemGo,
	ecoCargo:    intel.EcosystemCargo,
	ecoComposer: intel.EcosystemPackagist,
	ecoRuby:     intel.EcosystemRubyGems,
	ecoMaven:    intel.EcosystemMaven,
	ecoNuGet:    intel.EcosystemNuGet,
}

// osvIDToEcoToken inverts packagecheckEcosystems so the runner can
// recover the CLI dispatch label (ecoGo / ecoCargo / ...) from an
// OSV bucket ID it received from packagecheck. Used by
// ecosystemFindingText to pick the right per-ecosystem remediation
// text when running in autodetect mode where the original CLI
// token is not available per-hit.
var osvIDToEcoToken = func() map[string]string {
	out := make(map[string]string, len(packagecheckEcosystems))
	for token, id := range packagecheckEcosystems {
		out[id] = token
	}
	return out
}()

var checkCmd = &cobra.Command{
	Use:     "check [path]",
	GroupID: groupScan,
	Short:   "Check for compromised packages and persistence artifacts",
	Example: `  aguara check                       Auto-detect lockfiles in the current dir
  aguara check --path . --ecosystem npm   Check npm dependencies only
  aguara check --fresh               Refresh threat intel first (network opt-in)
  aguara check --ci                  CI gate: exit 1 on critical findings`,
	Long: `Run from a project root. Aguara discovers installed npm /
Python environments at the path AND lockfiles for Python, Go, Rust,
PHP/Composer, Ruby/Bundler, Java/Maven/Gradle, and .NET/NuGet
recursively under the path, then matches every declared package
against the embedded threat-intel snapshot.

The scan target can be passed as a positional argument or via
--path. The positional form is the natural one ('aguara check .'
matches what users type first); --path stays for scripted callers
and CI workflows that already use it.

  aguara check .                # scan the current directory
  aguara check ./myrepo         # scan a specific path
  aguara check --path ./myrepo  # equivalent, flag form

Passing both the positional argument and --path is an explicit
error to avoid silent precedence: pick one, not both.

Pass --ecosystem to constrain the scan. Multiple values supported,
comma-separated or repeated:

  --ecosystem go,ruby
  --ecosystem cargo --ecosystem maven

Supported values (case-insensitive):
  python (alias: pypi)
  npm
  go     (alias: golang)
  cargo  (alias: rust)
  composer (alias: php)
  ruby   (aliases: gem, rubygems)
  maven  (alias: java)
  nuget  (aliases: dotnet, csharp)

The known-bad list ships embedded with the binary; --fresh refreshes it
from Aguara's signed advisory bundle (verified before use), which covers
all supported ecosystems.

Package findings are CRITICAL, WARNING or INFO. --fail-on takes the same
levels as scan, critical, high, medium, low or info: CRITICAL counts as
critical, WARNING as high and INFO as info, so --fail-on high, medium or
low trips on WARNING and CRITICAL findings. warning remains an alias of
high. --ci is --fail-on critical.` + exitCodesHelp("1  A --fail-on threshold or --ci was reached."),
	Args: cobra.MaximumNArgs(1),
	RunE: runCheck,
}

func init() {
	addFormatFlag(checkCmd, "terminal", "json", "sarif", "markdown")
	addOutputFlag(checkCmd)
	addSARIFCategoryFlag(checkCmd)
	checkCmd.Flags().StringVar(&flagCheckPath, "path", "", "Path to project root, node_modules, or Python site-packages (also accepted as a positional argument)")
	checkCmd.Flags().StringSliceVar(&flagCheckEcosystems, "ecosystem", nil, "Package ecosystem (auto-detect by default; repeatable or comma-separated): python, npm, go, cargo, composer, ruby, maven, nuget")
	checkCmd.Flags().StringVar(&flagCheckFailOn, "fail-on", "", "Exit with code 1 if findings reach this severity: critical, high, medium, low, info (warning = high; WARNING findings count as high)")
	checkCmd.Flags().BoolVar(&flagCheckCI, "ci", false, "CI mode: equivalent to --fail-on critical --no-color")
	checkCmd.Flags().BoolVar(&flagCheckFresh, "fresh", false, "Refresh threat intel from Aguara's signed advisory bundle before checking (network opt-in)")
	checkCmd.Flags().BoolVar(&flagCheckAllowStale, "allow-stale", false, "If --fresh fails, fall back to previously verified local intel (errors if none is cached)")
	checkCmd.Flags().BoolVar(&flagCheckInsecure, "insecure-intel", false, "Skip advisory-bundle signature verification (also requires AGUARA_INSECURE_INTEL=1; mirrors / air-gapped / tests only; manifest + blob digests are still checked)")
	// Runtime errors (ErrThresholdExceeded after --ci, --fresh
	// network failures) should not trigger Cobra's flag-usage
	// block: a CI log that prints "Error: findings exceed severity
	// threshold" then dumps the full --help reads as command
	// misuse to non-technical readers. See scan.go for the same
	// rationale.
	checkCmd.SilenceUsage = true
	rootCmd.AddCommand(checkCmd)
}

func runCheck(cmd *cobra.Command, args []string) error {
	applyCheckCIDefaults()

	path, err := resolveCheckPathArg(args, flagCheckPath)
	if err != nil {
		return err
	}

	plan, err := buildCheckPlan(flagCheckEcosystems, path)
	if err != nil {
		return err
	}

	override, err := resolveCheckIntel(cmd.Context(), plan.intelEcosystems())
	if err != nil {
		return err
	}

	result, err := runCheckPlan(plan, override)
	if err != nil {
		return err
	}
	applyIntelFreshness(&result.Intel, time.Now().UTC())

	// How the run ends is decided before the report is written so SARIF
	// can record the exit code; deciding it has no side effects. An
	// incomplete check is an error (exit 2) whatever the threshold.
	gateErr := checkIncompleteError(result)
	if gateErr == nil {
		gateErr = checkGate(result, flagCheckFailOn, ciFailOnSource(cmd.Flags().Changed("fail-on"), flagCheckCI))
	}
	var err2 error
	switch flagFormat {
	case "json":
		err2 = writeCheckJSON(result)
	case "sarif":
		err2 = writeCheckSARIF(result, plan, gateErr)
	case "markdown":
		err2 = writeCheckMarkdown(result, plan)
	default:
		err2 = writeCheckTerminal(result, plan)
	}
	if err2 != nil {
		return err2
	}
	return gateErr
}

// resolveCheckPathArg picks the effective scan path from the positional
// argument or the --path flag and rejects ambiguous combinations.
//
//	no positional, no --path  -> "" (legacy default: site-packages auto-discovery)
//	no positional, --path X   -> X
//	positional X, no --path   -> X
//	positional X, --path Y    -> explicit error (ambiguity)
//
// The explicit-error case is the deliberate choice this command makes
// vs the silent flag-wins semantics 'audit' uses. Picking one form
// removes a class of "which one took effect?" mistakes that would
// otherwise show up only when the two paths point at different
// directories. The error message names both values so the operator
// can drop one and re-run.
//
// cobra.MaximumNArgs(1) on the command spec already rejects two or
// more positionals before this runs, so the only ambiguity we have
// to handle here is "one positional plus --path".
func resolveCheckPathArg(args []string, flagPath string) (string, error) {
	if len(args) == 1 && flagPath != "" {
		return "", fmt.Errorf(
			"ambiguous path: pass either the positional argument or --path, not both (got positional %q and --path %q)",
			args[0], flagPath,
		)
	}
	if len(args) == 1 {
		return args[0], nil
	}
	return flagPath, nil
}

// applyCheckCIDefaults wires --ci to the equivalent explicit flags.
// --ci sets --fail-on critical (unless the user already set --fail-on
// explicitly) and disables color. NO_COLOR also disables color so the
// flag interacts cleanly with CI runners that set it by convention.
func applyCheckCIDefaults() {
	if flagCheckCI {
		if flagCheckFailOn == "" {
			flagCheckFailOn = "critical"
		}
		flagNoColor = true
	}
	if os.Getenv("NO_COLOR") != "" {
		flagNoColor = true
	}
}

// checkPlan describes which check pipelines runCheckPlan will invoke
// for a single `aguara check` call. The plan separates the legacy
// incident-based paths (npm / Python) from the packagecheck path
// (Go / Cargo / Composer / Ruby / Maven / NuGet) so each can produce
// its own slice of intel.MatchInputs and the runner merges the
// resulting CheckResults into one flat output.
//
// `intelEcosystems()` returns the OSV bucket IDs the plan touches;
// resolveCheckIntel uses that list to scope a --fresh refresh to
// only what the user is checking.
type checkPlan struct {
	rootPath            string // the path the user passed (may be "")
	runPython           bool
	pythonPath          string
	runNPM              bool
	npmPath             string
	packagecheckTargets []packagecheck.Target
	pythonEnvs          []pythonEnvironment // see discoverPythonEnvironments
	// requestedEcosystems carries the OSV bucket IDs the user
	// asked for via --ecosystem, even when the discovery walk
	// found zero matching lockfiles. intelEcosystems() unions
	// this set with the discovered targets so
	// `aguara check --fresh --ecosystem maven` on a repo
	// without pom.xml still refreshes Maven (and ONLY Maven).
	// Empty in autodetect mode.
	requestedEcosystems []string
	// explicitEcosystem records whether the user passed
	// --ecosystem (non-empty list). Distinguishes "autodetect
	// found nothing -> default" from "user asked for X
	// explicitly -> empty discovery is fine". Drives the
	// terminal label too: an explicit single-ecosystem plan
	// with no targets still gets the per-ecosystem env label
	// ("Maven / Gradle dependencies") instead of falling back
	// to the Python default.
	explicitEcosystem bool
	// unsupported lists dependency files found under the root that no
	// parser reads (deno.lock, gems.locked, dev-requirements.txt, ...). They are reported
	// in the coverage block so an unread lockfile cannot pass as a
	// clean check. Scoped to the requested ecosystems when explicit.
	unsupported []packagecheck.UnsupportedEvidence
	// manifests are the dependency manifests found under the root
	// (package.json, pyproject.toml, Cargo.toml, ...). Those that declare
	// dependencies no lockfile covers are added to the coverage block.
	manifests []packagecheck.Manifest
	// discoveryRoot is the directory the unsupported and manifest walk
	// started from; lockfile coverage stops there.
	discoveryRoot string
}

// intelEcosystems returns the OSV bucket IDs the plan needs intel
// for. Used by resolveCheckIntel so --fresh refreshes only the
// ecosystems actually being checked (a `--ecosystem maven` user
// should NOT pull npm + PyPI on --fresh because the legacy default
// happens to be those two).
//
// The set unions the explicitly requested ecosystems (from
// --ecosystem) with the ecosystems of every discovered target plus
// the Python / npm pipelines. The explicit set wins even when
// discovery found nothing: `--fresh --ecosystem maven` on a repo
// without pom.xml still refreshes Maven so the user's intent is
// honoured.
func (p checkPlan) intelEcosystems() []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, id := range p.requestedEcosystems {
		add(id)
	}
	if p.runPython || len(p.pythonEnvs) > 0 {
		add(intel.EcosystemPyPI)
	}
	if p.runNPM {
		add(intel.EcosystemNPM)
	}
	for _, t := range p.packagecheckTargets {
		add(t.Ecosystem)
	}
	return out
}

// isMulti reports whether the plan touches more than one pipeline
// (Python + npm, npm + packagecheck targets across multiple
// ecosystems, etc.). The terminal formatter uses the answer to pick
// between the per-ecosystem environment labels ("Go modules",
// "npm node_modules tree") and the multi-ecosystem framing
// ("project dependencies").
func (p checkPlan) isMulti() bool {
	pipelines := 0
	if p.runPython {
		pipelines++
	}
	if p.runNPM {
		pipelines++
	}
	if len(p.packagecheckTargets) > 0 {
		pipelines++
	}
	if len(p.pythonEnvs) > 0 {
		pipelines++
	}
	if pipelines > 1 {
		return true
	}
	// One pipeline but multiple packagecheck ecosystems still
	// counts as multi for display purposes.
	eco := map[string]bool{}
	for _, t := range p.packagecheckTargets {
		eco[t.Ecosystem] = true
	}
	return len(eco) > 1
}

// singleEcoToken returns the CLI dispatch label when the plan is
// single-ecosystem; "" when the plan is multi or empty. The
// terminal formatter uses this to pick the existing per-ecosystem
// labels for single-ecosystem checks.
//
// When discovery found nothing but the user explicitly requested
// a single ecosystem via --ecosystem, we surface that token so
// the terminal label says "Maven / Gradle dependencies (0
// lockfiles)" instead of falling through to the Python default.
func (p checkPlan) singleEcoToken() string {
	if p.isMulti() {
		return ""
	}
	if p.runPython {
		return ecoPython
	}
	if p.runNPM {
		return ecoNPM
	}
	if len(p.packagecheckTargets) > 0 {
		// npm packagecheck targets (pnpm-lock.yaml, package-lock.json,
		// and yarn.lock classic today) are not in osvIDToEcoToken
		// because npm normally flows through the
		// incident path. Without this explicit map-back, a
		// pnpm-only plan (no node_modules, no other lockfiles)
		// would surface "" from singleEcoToken and the terminal
		// formatter would fall through to the multi-ecosystem
		// label even though the plan is single-ecosystem.
		if p.packagecheckTargets[0].Ecosystem == intel.EcosystemNPM {
			return ecoNPM
		}
		if p.packagecheckTargets[0].Ecosystem == intel.EcosystemPyPI {
			return ecoPythonLock
		}
		return osvIDToEcoToken[p.packagecheckTargets[0].Ecosystem]
	}
	// Explicit empty-discovery case: a single --ecosystem
	// request with no matching lockfiles still picks the
	// per-ecosystem label.
	if p.explicitEcosystem && len(p.requestedEcosystems) == 1 {
		id := p.requestedEcosystems[0]
		switch id {
		case intel.EcosystemPyPI:
			return ecoPython
		case intel.EcosystemNPM:
			return ecoNPM
		default:
			return osvIDToEcoToken[id]
		}
	}
	return ""
}

// buildCheckPlan turns the user-supplied --ecosystem flags + --path
// into a concrete plan. An empty --ecosystem list triggers recursive
// autodetect; a non-empty list constrains the plan to exactly the
// requested ecosystems.
//
// An EXPLICIT --path that does not exist (or points at a regular
// file) is an error: a typo in CI -- e.g.
// `--path /opt/venv/lib/pyhton...` -- must not look like a clean
// check result. The validator only fires when path != ""; empty
// path keeps the legacy Python autodiscovery contract intact.
//
// When --ecosystem is empty AND --path is explicit, an empty plan
// (no targets found, no Python / npm signals) is returned without
// falling back to Python's site-packages autodiscovery. The
// fallback fires only when --path is empty so the historical
// behaviour of `aguara check` (no flags) on a host with a global
// site-packages keeps working.
func buildCheckPlan(ecoFlags []string, path string) (checkPlan, error) {
	return buildCheckPlanFor(ecoFlags, path, path == "")
}

// buildCheckPlanFor is buildCheckPlan with the implicit-target signal
// passed explicitly: audit defaults an absent path to "." but must still
// evaluate the active VIRTUAL_ENV the way `aguara check` does with no
// path (see discoverPythonEnvironments).
func buildCheckPlanFor(ecoFlags []string, path string, implicit bool) (checkPlan, error) {
	if err := validateExplicitCheckPath(path); err != nil {
		return checkPlan{}, err
	}
	plan := checkPlan{rootPath: path}

	// --- Explicit ecosystem path ---
	if len(ecoFlags) > 0 {
		plan.explicitEcosystem = true
		var packagecheckIDs []string
		// explicitNPMRequested records whether the user passed
		// `--ecosystem npm`. We preserve the historical "explicit
		// npm + no signal anywhere = error" contract (smoke-tested
		// in benchmarks/smoke-npm-incident.sh case 4) by checking
		// after Discover that SOMETHING npm-shaped (node_modules
		// or pnpm-lock.yaml) was actually found. Without this
		// post-discover check, the new packagecheck npm fallback
		// would silently turn the user-error case into a
		// clean-looking empty result.
		explicitNPMRequested := false
		// otherEcosystemRequested tracks whether the user combined
		// `--ecosystem npm` with at least one non-npm ecosystem
		// (e.g. `--ecosystem npm --ecosystem go`). In that case the
		// legacy "no npm signal here = error" contract must yield to
		// the discovered non-npm targets; otherwise a multi-ecosystem
		// CI config would refuse to run on any repo or subproject
		// without an npm surface, which is a functional regression.
		otherEcosystemRequested := false
		pythonRequested := false
		for _, raw := range ecoFlags {
			token, err := canonicaliseCheckEcosystem(raw)
			if err != nil {
				return checkPlan{}, err
			}
			switch token {
			case ecoPython:
				plan.runPython = true
				plan.pythonPath = path
				plan.requestedEcosystems = append(plan.requestedEcosystems, intel.EcosystemPyPI)
				otherEcosystemRequested = true
				// Also read Python dependency files and virtual
				// environments, unless the path is an installed tree.
				if wantsPythonDependencyFiles(path) {
					pythonRequested = true
					packagecheckIDs = append(packagecheckIDs, intel.EcosystemPyPI)
				}
			case ecoNPM:
				explicitNPMRequested = true
				// Explicit `--ecosystem npm` now covers two surfaces:
				//   1. installed-tree (node_modules + .pnpm store)
				//      via incident.CheckNPM. Gated on node_modules
				//      actually existing under the probe path so a
				//      pnpm-only repo (no install yet) does NOT error
				//      from "no node_modules directory".
				//   2. lockfile (pnpm-lock.yaml) via packagecheck
				//      discovery + ParsePNPMLock. Always added for
				//      explicit npm so the user gets the pre-install
				//      audit surface regardless of node_modules state.
				//
				// Empty --path defaults to cwd for the existence
				// probe (matching how other explicit packagecheck
				// ecosystems treat the empty-path case via the
				// `root := "."` default further down). Without this,
				// `aguara check --ecosystem npm` from a pnpm-only
				// cwd would set runNPM=true on an empty path, which
				// incident.CheckNPM rejects up front and the
				// packagecheck pnpm pipeline never gets to run.
				probe := path
				if probe == "" {
					probe = "."
				}
				// Resolve to absolute so the basename check sees
				// the real directory name rather than ".". A user
				// running `aguara check --ecosystem npm --path .`
				// from INSIDE a node_modules tree would otherwise
				// miss the installed-tree detection (filepath.Base
				// of "." is "."), skip incident.CheckNPM entirely,
				// and silently scan nothing.
				resolved := probe
				if abs, err := filepath.Abs(probe); err == nil {
					resolved = abs
				}
				rootIsNodeModules := filepath.Base(resolved) == "node_modules"
				if rootIsNodeModules || statDir(filepath.Join(resolved, "node_modules")) {
					plan.runNPM = true
					// When the root is node_modules itself, pass
					// the RESOLVED absolute path so
					// incident.CheckNPM's own basename check
					// recognises it. Passing "." would otherwise
					// hit `filepath.Base(".") == "."` and fail
					// with "not a node_modules directory".
					// For the parent-of-node_modules case the
					// probe is the project root that contains
					// node_modules and works as-is.
					if rootIsNodeModules {
						plan.npmPath = resolved
					} else {
						plan.npmPath = probe
					}
				}
				plan.requestedEcosystems = append(plan.requestedEcosystems, intel.EcosystemNPM)
				// Skip the packagecheck npm discovery when the
				// scan root IS node_modules. incident.CheckNPM
				// already walks the installed tree; the
				// packagecheck recursive walk would re-traverse
				// the same tree only for pickPnpmTarget's
				// hasNodeModulesAncestor check to reject every
				// path. Substantial redundant work on large
				// installs without producing any new findings.
				if !rootIsNodeModules {
					packagecheckIDs = append(packagecheckIDs, intel.EcosystemNPM)
				}
			default:
				osvID, ok := packagecheckEcosystems[token]
				if !ok {
					return checkPlan{}, fmt.Errorf("internal error: unresolved ecosystem token %q", token)
				}
				packagecheckIDs = append(packagecheckIDs, osvID)
				plan.requestedEcosystems = append(plan.requestedEcosystems, osvID)
				otherEcosystemRequested = true
			}
		}
		if len(packagecheckIDs) > 0 {
			root := path
			if root == "" {
				root = "."
			}
			targets, err := packagecheck.Discover(root, packagecheckIDs)
			if err != nil {
				return checkPlan{}, fmt.Errorf("check: discover %s: %w", root, err)
			}
			plan.packagecheckTargets = targets
		}
		// Preserve the historical "explicit npm with no signal
		// anywhere = error" UX contract (smoke-tested in
		// benchmarks/smoke-npm-incident.sh case 4). A user who
		// passes `--ecosystem npm --path <empty-dir>` is signalling
		// "I want an npm check here" and getting back a clean-looking
		// empty result would silently hide the path mistake. We
		// allow the empty result ONLY when at least one npm signal
		// was discovered: runNPM (installed tree) or a packagecheck
		// npm target (pnpm-lock.yaml, package-lock.json, or yarn.lock
		// classic today).
		//
		// Scope the error to npm-only invocations. When npm is
		// combined with any other ecosystem the user is asking for
		// a multi-ecosystem audit and a missing npm surface should
		// not abort the run; the discovered non-npm targets still
		// have something to scan.
		if explicitNPMRequested && !otherEcosystemRequested && !plan.runNPM {
			haveNPMTarget := false
			for _, t := range plan.packagecheckTargets {
				if t.Ecosystem == intel.EcosystemNPM {
					haveNPMTarget = true
					break
				}
			}
			if !haveNPMTarget {
				root := path
				if root == "" {
					root = "."
				}
				return checkPlan{}, fmt.Errorf(
					"npm check: %s has no node_modules tree and no pnpm-lock.yaml / package-lock.json / yarn.lock; pass the path to a project with one or remove --ecosystem npm",
					root,
				)
			}
		}
		root := path
		if root == "" {
			root = "."
		}
		if pythonRequested {
			addPythonEnvironments(&plan, root, implicit)
		}
		if err := plan.discoverUnsupported(root, plan.requestedEcosystems); err != nil {
			return checkPlan{}, err
		}
		return plan, nil
	}

	// --- Autodetect ---
	probe := path
	if probe == "" {
		probe = "."
	}
	resolved := probe
	if abs, err := filepath.Abs(probe); err == nil {
		resolved = abs
	}

	// npm: probe root is node_modules itself OR contains one.
	if filepath.Base(resolved) == "node_modules" {
		plan.runNPM = true
		plan.npmPath = resolved
	} else if statDir(filepath.Join(resolved, "node_modules")) {
		plan.runNPM = true
		plan.npmPath = resolved
	}

	// packagecheck: recursive walk for every supported ecosystem
	// at once. Discover honours the skip-list (vendor, target,
	// bin, obj, .gradle, node_modules, .git, .aguara) so this is
	// safe to run unconditionally.
	if statDir(resolved) {
		targets, err := packagecheck.Discover(resolved, nil)
		if err != nil {
			return checkPlan{}, fmt.Errorf("check: discover %s: %w", resolved, err)
		}
		plan.packagecheckTargets = targets
		if err := plan.discoverUnsupported(resolved, nil); err != nil {
			return checkPlan{}, err
		}
	}

	// Python legacy: explicit path heuristic (site-packages-shaped
	// directory) wins regardless of whether npm / packagecheck
	// also fired, because a site-packages tree IS a Python check.
	if path != "" && looksLikePythonSitePackages(resolved) {
		plan.runPython = true
		plan.pythonPath = path
	}

	// Python legacy: implicit-path fallback. When the user ran
	// `aguara check` with NO --path and we found nothing, fire
	// the historical site-packages autodiscovery so the
	// no-flag invocation on a host with global Python keeps
	// working.
	// Python dependency files do not suppress it: before they were read,
	// a Python project fell through to this check, and it still does.
	if path == "" && !plan.runNPM && !hasNonPythonTargets(plan.packagecheckTargets) && !plan.runPython {
		plan.runPython = true
		plan.pythonPath = ""
	}

	// Project virtual environments (and the active one for an implicit
	// target). An installed tree passed as the path is already the
	// Python check above.
	if path == "" || !looksLikePythonSitePackages(resolved) {
		addPythonEnvironments(&plan, resolved, implicit)
	}

	return plan, nil
}

// discoverUnsupported records dependency files under root that no parser
// reads, and the dependency manifests there. Explicit --ecosystem plans
// only report those ecosystems.
func (p *checkPlan) discoverUnsupported(root string, ecosystems []string) error {
	if !statDir(root) {
		return nil
	}
	found, err := packagecheck.DiscoverUnevaluated(root, ecosystems)
	if err != nil {
		return fmt.Errorf("check: discover %s: %w", root, err)
	}
	p.unsupported = found.Unsupported
	p.manifests = found.Manifests
	p.discoveryRoot = root
	return nil
}

// canonicaliseCheckEcosystem maps a raw --ecosystem flag value to
// the internal CLI dispatch token. Used by buildCheckPlan;
// unsupported values surface the full list of choices so the user
// can recover from a typo without reading source.
func canonicaliseCheckEcosystem(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "python", "pypi":
		return ecoPython, nil
	case "npm":
		return ecoNPM, nil
	case "go", "golang":
		return ecoGo, nil
	case "cargo", "rust":
		return ecoCargo, nil
	case "composer", "php":
		return ecoComposer, nil
	case "ruby", "gem", "rubygems":
		return ecoRuby, nil
	case "maven", "java":
		return ecoMaven, nil
	case "nuget", "dotnet", "csharp":
		return ecoNuGet, nil
	default:
		return "", fmt.Errorf("unsupported ecosystem %q (supported: %s)", raw, intel.SupportedEcosystemsHint())
	}
}

// resolveCheckTarget is the single-ecosystem helper kept for tests
// + audit that have not migrated to checkPlan yet. New code should
// call buildCheckPlan directly. Returns the FIRST ecosystem the
// plan resolves to; multi-ecosystem plans are flattened to their
// first packagecheck target (or Python / npm if those fire first).
func resolveCheckTarget(eco, path string) (string, string, error) {
	flags := []string(nil)
	if strings.TrimSpace(eco) != "" {
		flags = []string{eco}
	}
	plan, err := buildCheckPlan(flags, path)
	if err != nil {
		return "", "", err
	}
	if plan.runPython {
		return ecoPython, plan.pythonPath, nil
	}
	if plan.runNPM {
		return ecoNPM, plan.npmPath, nil
	}
	if len(plan.packagecheckTargets) > 0 {
		token := osvIDToEcoToken[plan.packagecheckTargets[0].Ecosystem]
		return token, path, nil
	}
	// Empty plan: explicit --path with no targets. Tests that
	// pre-date PR #5 expect a non-empty ecosystem back; fall back
	// to Python so the legacy test contract holds.
	return ecoPython, path, nil
}

// validateExplicitCheckPath enforces that an explicit --path (when
// non-empty) refers to an existing directory. Returns nil when path
// is empty so the autodiscovery branch keeps working. A missing path
// is the typical typo case ("/opt/venv/lib/pyhton..." vs "python");
// returning a clean error here means CI surfaces the typo as exit 2
// instead of advertising a green check on a path the operator never
// asked to scan.
func validateExplicitCheckPath(path string) error {
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("check: --path %s: no such file or directory", path)
		}
		return fmt.Errorf("check: --path %s: %w", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("check: --path %s: not a directory", path)
	}
	return nil
}

// singleEcoEnvLabel returns the terminal-friendly label for a
// single-ecosystem plan ("npm node_modules tree", "Go modules",
// ...). Returns "" for multi-ecosystem plans; the caller falls
// back to the generic "project dependencies" framing in that case.
func singleEcoEnvLabel(token string) string {
	switch token {
	case ecoPython:
		return "Python environment"
	case ecoPythonLock:
		return "Python dependencies"
	case ecoNPM:
		// Neutral label so both surfaces match: incident.CheckNPM
		// scans node_modules + the pnpm .pnpm store; packagecheck
		// scans pnpm-lock.yaml directly. A pnpm-only repo with no
		// install would otherwise see "npm node_modules tree"
		// when only the lockfile was read.
		return "npm dependencies"
	case ecoGo:
		return "Go modules"
	case ecoCargo:
		return "Rust crates"
	case ecoComposer:
		return "Composer packages"
	case ecoRuby:
		return "RubyGems"
	case ecoMaven:
		return "Maven / Gradle dependencies"
	case ecoNuGet:
		return "NuGet packages"
	default:
		return ""
	}
}

// statDir reports whether path exists as a directory. Used by the
// autodetect arm of buildCheckPlan to decide whether the probe is
// safe to walk.
func statDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// looksLikePythonSitePackages returns true when path's basename is
// one of the conventional Python install-tree directory names, or
// when any `*.dist-info` directory sits at the path root. Used by
// buildCheckPlan to fire the legacy Python check when the user
// explicitly points at a venv / system install rather than a
// project root.
//
// Conservative on purpose: a directory whose basename happens to
// equal "site-packages" inside an unrelated project must NOT fire
// Python unless the dist-info evidence is present. The dist-info
// signal is what proves "this really is a Python install".
func looksLikePythonSitePackages(path string) bool {
	base := filepath.Base(path)
	switch base {
	case "site-packages", "dist-packages":
		return true
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasSuffix(e.Name(), ".dist-info") {
			return true
		}
	}
	return false
}

// runCheckPlan executes every pipeline the plan asks for and
// merges the per-pipeline CheckResults into one. Top-level
// Findings stays flat across pipelines; Ecosystems aggregates the
// packagecheck per-lockfile entries. Errors from a single
// pipeline surface immediately rather than producing a partial
// result.
//
// An empty plan (explicit --path with no targets and no Python /
// npm signals) produces a clean CheckResult so JSON consumers see
// the stable `"findings": []` / `"ecosystems": []` shape.
func runCheckPlan(plan checkPlan, override *incident.IntelOverride) (*incident.CheckResult, error) {
	var parts []*incident.CheckResult

	if plan.runPython {
		opts := incident.CheckOptions{Path: plan.pythonPath, Intel: override}
		r, err := incident.Check(opts)
		if err != nil {
			return nil, err
		}
		parts = append(parts, r)
	}
	if plan.runNPM {
		opts := incident.CheckOptions{Path: plan.npmPath, Intel: override}
		r, err := incident.CheckNPM(opts)
		if err != nil {
			return nil, err
		}
		parts = append(parts, r)
	}
	var run *packagecheck.RunResult
	if len(plan.packagecheckTargets) > 0 {
		r, rr, err := runPackagecheckPlan(plan, override)
		if err != nil {
			return nil, err
		}
		parts = append(parts, r)
		run = rr
	}
	if len(plan.pythonEnvs) > 0 {
		envParts, err := runPythonEnvironments(plan, override)
		if err != nil {
			return nil, err
		}
		parts = append(parts, envParts...)
	}

	var result *incident.CheckResult
	if len(parts) == 0 {
		// Explicit --path with no signals. Return the canonical
		// empty CheckResult so the JSON contract still emits
		// `"ecosystems": []` and `"findings": []`.
		env := plan.rootPath
		if env == "" {
			env = "."
		}
		result = &incident.CheckResult{
			Environment: env,
			Findings:    []incident.Finding{},
			Credentials: []incident.CredentialFile{},
			Ecosystems:  []packagecheck.EcosystemResult{},
			Intel:       incident.IntelSummaryForOverride(override),
		}
	} else {
		result = mergeCheckResults(parts, plan.rootPath)
	}
	result.Coverage = checkCoverage(plan, result, run)
	// Files listed as not evaluated can still pin exact versions: a
	// package.json without a lockfile that pins a compromised release
	// installs it. Those pins are matched; the rest of the file stays
	// unevaluated.
	pins := 0
	for _, u := range result.Coverage.UnsupportedEvidence {
		pins += u.PinCount()
	}
	if pins > 0 {
		for _, hit := range packagecheck.MatchPins(incident.MatcherForOverride(override), result.Coverage.UnsupportedEvidence) {
			result.Findings = append(result.Findings, pinFinding(hit))
		}
	}
	recordCheckFailures(result, plan.manifests)
	return result, nil
}

// errCheckIncomplete is the error of a check that could not evaluate a
// dependency file it found; the CLI writes the report first, then exits 2.
var errCheckIncomplete = errors.New("check incomplete")

// recordCheckFailures marks the result incomplete for each dependency
// manifest that exceeds a parsing budget: its dependencies are unknown,
// and unlike a file the check cannot read (listed under
// coverage.unsupported_evidence), it is a file the check refused to
// evaluate. Every other result stays in the report.
func recordCheckFailures(result *incident.CheckResult, manifests []packagecheck.Manifest) {
	result.Errors = []types.ScanFailure{}
	for _, m := range manifests {
		if errors.Is(m.Failure, packagecheck.ErrBudget) {
			result.Errors = append(result.Errors, types.ScanFailure{Path: m.Path, Stage: types.FailureStageRead, Reason: types.FailureReasonBudget})
		}
	}
	sort.Slice(result.Errors, func(i, j int) bool { return result.Errors[i].Path < result.Errors[j].Path })
	result.FailedOperations = len(result.Errors)
	if len(result.Errors) > types.MaxReportedFailures {
		result.Errors = result.Errors[:types.MaxReportedFailures]
	}
	result.Incomplete = result.FailedOperations > 0
}

// checkIncompleteLines is the terminal notice of an incomplete check: a
// summary and one line per listed file, paths relative to root when they
// are inside it. Both are empty for a complete check.
func checkIncompleteLines(result *incident.CheckResult, root string) (string, []string) {
	if result == nil || !result.Incomplete {
		return "", nil
	}
	summary := fmt.Sprintf("CHECK INCOMPLETE: %d dependency file(s) exceed a parsing budget and were not evaluated; the results are partial.", result.FailedOperations)
	details := make([]string, 0, len(result.Errors)+1)
	for _, f := range result.Errors {
		details = append(details, output.TerminalText(displayPath(root, f.Path))+": exceeds a parsing budget; its dependencies were not evaluated")
	}
	if result.FailedOperations > len(result.Errors) {
		details = append(details, fmt.Sprintf("and %d more", result.FailedOperations-len(result.Errors)))
	}
	return summary, details
}

// checkIncompleteCleanLine replaces the clean result of an incomplete
// check that found nothing in what it evaluated.
const checkIncompleteCleanLine = "No known-compromised packages in what was evaluated; the check is incomplete."

// scanIncompleteCleanLine replaces the clean content result of an audit
// whose scan is incomplete.
const scanIncompleteCleanLine = "No content findings in what was evaluated; the scan is incomplete."

// checkIncompleteError is the command error of an incomplete check.
func checkIncompleteError(result *incident.CheckResult) error {
	if result == nil || !result.Incomplete {
		return nil
	}
	return fmt.Errorf("%w: %d dependency file(s) exceed a parsing budget and were not evaluated, listed under errors", errCheckIncomplete, result.FailedOperations)
}

// pinFinding reports an exact pin in a file that was not otherwise
// evaluated (a manifest without a lockfile, a requirements file under a
// name discovery does not read) that matches malicious-package
// intelligence.
func pinFinding(hit packagecheck.Hit) incident.Finding {
	ecoToken := osvIDToEcoToken[hit.Ref.Ecosystem]
	switch hit.Ref.Ecosystem {
	case intel.EcosystemNPM:
		ecoToken = ecoNPM
	case intel.EcosystemPyPI:
		ecoToken = ecoPythonLock
	}
	title, _ := ecosystemFindingText(ecoToken, hit)
	remediation := fmt.Sprintf("Remove or change the %s pin in %s so no affected release is selected, without installing the compromised version, then generate a lockfile and check again. Rotate credentials reachable from environments and CI runs that installed it.",
		hit.Ref.Name, filepath.Base(hit.Ref.Path))
	return incident.Finding{
		Severity:    incident.SevCritical,
		Kind:        incident.KindCompromisedPackage,
		Title:       title,
		Detail:      hit.Record.Summary,
		Path:        hit.Ref.Path,
		Line:        hit.Ref.Line,
		Remediation: remediation,
		AdvisoryIDs: hit.AdvisoryIDs,
		Ecosystem:   hit.Ref.Ecosystem,
		Package:     hit.Ref.Name,
		Version:     hit.Ref.Version,
	}
}

// runPackagecheckPlan runs the packagecheck Runner against every
// Target the plan discovered and converts the resulting Hits into
// incident.Finding entries with per-ecosystem remediation text.
// The Ecosystems slice carries one entry per lockfile so multi-
// language repos show every manifest in JSON output.
//
// The RunResult is returned too: coverage needs the files the run read
// (including requirements files reached through an include) and the
// includes it could not read.
func runPackagecheckPlan(plan checkPlan, override *incident.IntelOverride) (*incident.CheckResult, *packagecheck.RunResult, error) {
	runner := &packagecheck.Runner{Matcher: incident.MatcherForOverride(override)}
	runRes, err := runner.Run(plan.packagecheckTargets)
	if err != nil {
		return nil, nil, fmt.Errorf("aguara check: packagecheck: %w", err)
	}
	root := plan.rootPath
	if root == "" {
		root = "."
	}
	result := &incident.CheckResult{
		Environment: root,
		Findings:    []incident.Finding{},
		Credentials: []incident.CredentialFile{},
		Ecosystems:  runRes.Ecosystems,
		Intel:       incident.IntelSummaryForOverride(override),
	}
	for _, e := range runRes.Ecosystems {
		result.PackagesRead += e.PackagesRead
	}
	for _, hit := range runRes.Hits {
		// Recover the CLI dispatch label from the OSV bucket so
		// ecosystemFindingText picks the right wording.
		// npm is intentionally absent from osvIDToEcoToken (it
		// flows through the incident path), but pnpm-lock.yaml
		// hits land HERE with hit.Ref.Ecosystem == EcosystemNPM,
		// so map them back to ecoNPM explicitly. Without this,
		// the wording would fall through to the generic
		// "compromised package" copy instead of the npm-specific
		// title + remediation, losing parity with the
		// installed-tree findings.
		ecoToken := osvIDToEcoToken[hit.Ref.Ecosystem]
		if ecoToken == "" && hit.Ref.Ecosystem == intel.EcosystemNPM {
			ecoToken = ecoNPM
		}
		if hit.Ref.Ecosystem == intel.EcosystemPyPI {
			ecoToken = ecoPythonLock
		}
		title, remediation := ecosystemFindingText(ecoToken, hit)
		result.Findings = append(result.Findings, incident.Finding{
			Severity:    incident.SevCritical,
			Kind:        incident.KindCompromisedPackage,
			Title:       title,
			Detail:      hit.Record.Summary,
			Path:        hit.Ref.Path,
			Line:        hit.Ref.Line,
			Remediation: remediation,
			AdvisoryIDs: hit.AdvisoryIDs,
			Ecosystem:   hit.Ref.Ecosystem,
			Package:     hit.Ref.Name,
			Version:     hit.Ref.Version,
		})
	}
	for _, u := range runRes.UnresolvedIncludes {
		result.Findings = append(result.Findings, unresolvedIncludeFinding(u))
	}
	return result, runRes, nil
}

// mergeCheckResults concatenates Findings + Credentials +
// Ecosystems across pipelines and sums PackagesRead / PthScanned.
// Intel comes from the first non-zero summary so the merged
// result's `intel` block still reflects the snapshot generation
// the pipelines actually consulted. Environment is the user-
// supplied root path (or "." when implicit) for multi-pipeline
// plans so JSON consumers do not have to reason about which
// pipeline "wins" the environment field.
func mergeCheckResults(parts []*incident.CheckResult, rootPath string) *incident.CheckResult {
	if len(parts) == 1 {
		// Single pipeline: surface its result unchanged so the
		// existing single-eco contract (Environment = the path
		// that pipeline scanned, etc.) holds.
		return parts[0]
	}
	out := &incident.CheckResult{
		Findings:    []incident.Finding{},
		Credentials: []incident.CredentialFile{},
		Ecosystems:  []packagecheck.EcosystemResult{},
	}
	if rootPath == "" {
		out.Environment = "."
	} else {
		out.Environment = rootPath
	}
	for _, p := range parts {
		if p == nil {
			continue
		}
		out.Findings = append(out.Findings, p.Findings...)
		out.Credentials = append(out.Credentials, p.Credentials...)
		out.Ecosystems = append(out.Ecosystems, p.Ecosystems...)
		out.PackagesRead += p.PackagesRead
		out.PthScanned += p.PthScanned
		if out.Intel.Mode == "" {
			out.Intel = p.Intel
		}
	}
	return out
}

// ecosystemFindingText returns the per-ecosystem (title,
// remediation) pair for a Hit. The wording stays close to the
// ecosystem's native tooling so the user can copy-paste the
// remediation into their package manager without translation.
//
// The title names every advisory that matched, the same IDs the finding's
// advisory_ids array lists.
func ecosystemFindingText(ecoToken string, hit packagecheck.Hit) (title, remediation string) {
	name, version, id := hit.Ref.Name, hit.Ref.Version, hit.Record.ID
	if len(hit.AdvisoryIDs) > 0 {
		id = strings.Join(hit.AdvisoryIDs, ", ")
	}
	switch ecoToken {
	case ecoPythonLock:
		return pythonLockFindingText(hit)
	case ecoGo:
		remediation := fmt.Sprintf("Remove %s %s from your go.mod and re-run `go mod tidy`. Rotate any tokens reachable from CI runs that included the compromised version.", name, version)
		if hit.Ref.Replacement != "" {
			remediation += fmt.Sprintf(" go.mod replaces %s with %s, so builds use the replacement; check that the replacement does not ship the compromised code, and remove the requirement once nothing needs it.", name, hit.Ref.Replacement)
		}
		if hit.Ref.Excluded {
			remediation += fmt.Sprintf(" go.mod also excludes %s %s, so the go command (1.16 and later) ignores this requirement and selects another version; remove the require line, and check which version of %s go.sum and the build use.", name, version, name)
		}
		return fmt.Sprintf("%s %s is a known compromised Go module (%s)", name, version, id), remediation
	case ecoCargo:
		return fmt.Sprintf("%s %s is a known compromised Rust crate (%s)", name, version, id),
			fmt.Sprintf("Run `cargo update -p %s` or pin a fixed version in Cargo.toml. Rotate secrets reachable from builds that used the compromised crate.", name)
	case ecoComposer:
		return fmt.Sprintf("%s %s is a known compromised Composer package (%s)", name, version, id),
			fmt.Sprintf("Run `composer update %s` or pin a fixed version in composer.json. Rotate secrets reachable from builds that used the compromised package.", name)
	case ecoRuby:
		return fmt.Sprintf("%s %s is a known compromised RubyGem (%s)", name, version, id),
			fmt.Sprintf("Run `bundle update %s` or pin a fixed version in Gemfile. Rotate secrets reachable from builds that used the compromised gem.", name)
	case ecoMaven:
		return fmt.Sprintf("%s %s is a known compromised Maven package (%s)", name, version, id),
			fmt.Sprintf("Update %s to a fixed version in pom.xml / Gradle lockfile and rebuild the lockfile. Rotate secrets reachable from builds that used the compromised package.", name)
	case ecoNuGet:
		return fmt.Sprintf("%s %s is a known compromised NuGet package (%s)", name, version, id),
			fmt.Sprintf("Update %s to a fixed version in the project file or packages.lock.json and restore. Rotate secrets reachable from builds that used the compromised package.", name)
	case ecoNPM:
		// pnpm-lock.yaml packagecheck hits land here. Mirrors the
		// wording incident.CheckNPM emits for installed-tree
		// findings so the two surfaces produce consistent
		// finding text. Remediation points at the package manager
		// generically (npm install / pnpm install / yarn) since
		// the hit could have come from any of the npm registry
		// consumers, and explicitly calls out the lockfile
		// pinning that would otherwise re-introduce the same
		// version on the next install.
		return fmt.Sprintf("%s %s is a known compromised npm package (%s)", name, version, id),
			fmt.Sprintf("Remove %s@%s from the lockfile and reinstall against a fixed version. Audit recent runs of the surrounding pipeline and rotate any tokens this environment has held.", name, version)
	default:
		// Defensive: a packagecheck ecosystem without a wording
		// entry still produces a usable finding rather than a
		// crash. Adding the ecosystem-specific copy is then a
		// follow-up tightening, not a release blocker.
		return fmt.Sprintf("%s %s is a known compromised package (%s)", name, version, id),
			fmt.Sprintf("Remove %s %s from your dependencies. Rotate secrets reachable from builds that used the compromised version.", name, version)
	}
}

// writeCheckJSON writes the check report. It starts with schema_version,
// tool and the built-in catalog identity (check runs no content rules, but
// reports the catalog of the binary like scan and audit).
func writeCheckJSON(result *incident.CheckResult) error {
	return writeReport(func(w io.Writer) error {
		return output.EncodeJSONReport(w, reportHeader(builtinCatalog()), result)
	})
}

// writeCheckSARIF writes package findings as SARIF results located at the
// dependency file (and line, where the file records one), relative to the
// git work tree root when the checked path is inside one.
func writeCheckSARIF(result *incident.CheckResult, plan checkPlan, runErr error) error {
	output.ToolVersion = Version
	base, inTree := sarifSourceRoot(plan.rootPath)
	external, notes := packageSARIFResults(result.Findings, base)
	notes = append(checkIncompleteNotifications(result, base), notes...)
	opts := sarifOptions(scanReport{runErr: runErr, threshold: flagCheckFailOn, notes: notes})
	opts.InWorkTree = inTree
	opts.LocalRoots = localRoots(plan.rootPath)
	opts.Properties = map[string]any{
		"packages_read": result.PackagesRead,
		"intel":         result.Intel,
	}
	if result.Coverage != nil {
		opts.Properties["coverage"] = result.Coverage
	}
	return writeReport(func(w io.Writer) error {
		return output.WriteSARIF(w, nil, external, opts)
	})
}

// writeCheckMarkdown writes the check report for job summaries and PR
// comments.
func writeCheckMarkdown(result *incident.CheckResult, plan checkPlan) error {
	return writeReport(func(w io.Writer) error {
		renderCheckMarkdown(w, result, plan.rootPath)
		return nil
	})
}

func renderCheckMarkdown(w io.Writer, result *incident.CheckResult, root string) {
	target := root
	if target == "" {
		target = result.Environment
	}
	paths := newReportPaths(target)
	var buf bytes.Buffer
	writeCheckMarkdownBody(&buf, result, root, paths)
	_, _ = io.WriteString(w, paths.text(buf.String()))
}

// writeCheckMarkdownBody writes the check Markdown report before its local
// paths are rewritten.
func writeCheckMarkdownBody(w io.Writer, result *incident.CheckResult, root string, paths reportPaths) {
	fmt.Fprintf(w, "## Aguara Package Check\n\n")
	labels := map[types.Severity]string{types.SeverityCritical: "critical", types.SeverityHigh: "warning", types.SeverityInfo: "info"}
	counts := packageSeverityCounts(result.Findings)
	var badges []string
	for _, sev := range []types.Severity{types.SeverityCritical, types.SeverityHigh, types.SeverityInfo} {
		if n := counts[sev]; n > 0 {
			badges = append(badges, fmt.Sprintf("%s **%d %s**", output.SeverityEmoji(sev), n, labels[sev]))
		}
	}
	status := "**No known-compromised packages**"
	if len(badges) > 0 {
		status = strings.Join(badges, " &nbsp; ")
	}
	if result.Incomplete {
		// Not a pass: what failed was not evaluated.
		status = strings.Join(append([]string{"**Incomplete**"}, badges...), " &nbsp; ")
	}
	fmt.Fprintf(w, "> %s · `%s` · %d packages · %d dependency files\n\n",
		status, output.EscapeMarkdown(paths.label(result.Environment)), result.PackagesRead, len(result.Ecosystems))
	summary, details := checkIncompleteLines(result, root)
	output.WriteIncompleteMarkdown(w, summary, details)
	if line := packageCoverageLine(result.Coverage); line != "" {
		fmt.Fprintf(w, "%s\n\n", output.EscapeMarkdown(line))
	}
	var notes []string
	notes = append(notes, unsupportedEvidenceLines(result.Coverage, root)...)
	if note := unpinnedNote(result); note != "" {
		notes = append(notes, note)
	}
	for _, note := range notes {
		fmt.Fprintf(w, "- %s\n", output.EscapeMarkdown(note))
	}
	if len(notes) > 0 {
		fmt.Fprintln(w)
	}
	if len(result.Findings) == 0 && result.Incomplete {
		fmt.Fprintf(w, "%s\n\n", checkIncompleteCleanLine)
	}
	writePackageFindingsMarkdown(w, result.Findings, root)
	fmt.Fprintf(w, "<sub>Generated by [Aguara](https://github.com/garagon/aguara) %s</sub>\n", output.EscapeMarkdown(Version))
}

// writeCheckTerminal renders the terminal report to stdout, or to the
// -o file when one is set (color is already off for a file).
func writeCheckTerminal(result *incident.CheckResult, plan checkPlan) error {
	return writeReport(func(w io.Writer) error {
		return renderCheckTerminal(w, result, plan)
	})
}

func renderCheckTerminal(w io.Writer, result *incident.CheckResult, plan checkPlan) error {
	st := output.NewStyle(flagNoColor)
	width := output.DetectWidth(w)
	sep := st.Separator(width)

	ecosystem := plan.singleEcoToken()
	envLabel := singleEcoEnvLabel(ecosystem)
	if envLabel == "" {
		envLabel = "project dependencies"
	}

	fmt.Fprintf(w, "\n%s\n", sep)
	fmt.Fprintf(w, "  %s\n", st.Bold("AGUARA CHECK"))
	var meta string
	switch {
	case plan.isMulti():
		meta = fmt.Sprintf("%d packages · %d targets", result.PackagesRead, len(result.Ecosystems))
	case ecosystem == ecoNPM:
		meta = fmt.Sprintf("%d packages", result.PackagesRead)
	case ecosystem == ecoGo, ecosystem == ecoCargo, ecosystem == ecoComposer,
		ecosystem == ecoRuby, ecosystem == ecoMaven, ecosystem == ecoNuGet, ecosystem == ecoPythonLock:
		meta = fmt.Sprintf("%d packages · %d lockfiles", result.PackagesRead, len(result.Ecosystems))
	default:
		meta = fmt.Sprintf("%d packages · %d .pth files", result.PackagesRead, result.PthScanned)
	}
	fmt.Fprintf(w, "  Target: %s  ·  %s  ·  %s\n", output.TerminalText(result.Environment), envLabel, meta)
	fmt.Fprintf(w, "%s\n\n", sep)

	// What was actually read, and what was found but not evaluated.
	if line := packageCoverageLine(result.Coverage); line != "" {
		fmt.Fprintf(w, "  %s\n", st.Dim(line))
		for _, line := range unsupportedEvidenceLines(result.Coverage, plan.rootPath) {
			fmt.Fprintf(w, "  %s %s\n", st.SeverityIcon("MEDIUM"), st.Yellow(line))
		}
		fmt.Fprintln(w)
	}
	if summary, details := checkIncompleteLines(result, plan.rootPath); summary != "" {
		output.WriteIncompleteBanner(w, st.NoColor, width, summary, details)
		fmt.Fprintln(w)
	}

	// Provenance line: which intel answered this scan, and how old it is.
	// Suppressed under --ci to keep stdout to findings (a stale local
	// cache still earns a stderr note inside printIntelFreshness).
	fprintIntelFreshness(w, os.Stderr, result.Intel, flagCheckCI)
	if note := unpinnedNote(result); note != "" {
		fmt.Fprintf(w, "  %s\n\n", st.Yellow(note))
	}

	if len(result.Findings) == 0 && result.Incomplete {
		output.WriteWrappedNote(w, width, st.SeverityIcon("MEDIUM"), checkIncompleteCleanLine, st.Yellow)
		fmt.Fprintln(w)
		return nil
	}
	if len(result.Findings) == 0 {
		fmt.Fprintf(w, "  %s\n\n", noPackageFindingsLine(st, result.Coverage))
		return nil
	}

	for _, f := range result.Findings {
		label := output.TerminalText(string(f.Severity))
		fmt.Fprintf(w, "  %s %s %s\n", st.SeverityIcon(label), st.SeverityLabel(fmt.Sprintf("%-8s", label)), output.TerminalText(f.Title))
		if f.Path != "" {
			fmt.Fprintf(w, "             %s\n", st.Dim("Path: "+output.TerminalText(displayLocation(plan.rootPath, f))))
		}
		if f.Detail != "" {
			fmt.Fprintf(w, "             %s\n", st.Dim(output.TerminalText(f.Detail)))
		}
		fmt.Fprintln(w)
	}

	// Credentials at risk
	atRisk := 0
	for _, c := range result.Credentials {
		if c.Exists {
			atRisk++
		}
	}
	if atRisk > 0 {
		fmt.Fprintf(w, "%s\n\n", st.SectionHeader("CREDENTIALS AT RISK", width))
		for _, c := range result.Credentials {
			if c.Exists {
				fmt.Fprintf(w, "  %-30s %s  %s\n", output.TerminalText(c.Path), st.Red("EXISTS"), st.Dim(output.TerminalText(c.Guidance)))
			}
		}
		fmt.Fprintln(w)
	}

	critCount := 0
	warnCount := 0
	for _, f := range result.Findings {
		switch f.Severity {
		case incident.SevCritical:
			critCount++
		case incident.SevWarning:
			warnCount++
		}
	}

	if critCount > 0 {
		// A compromised package or artifact was found. Action
		// guidance is ecosystem-specific because `aguara clean`
		// only knows how to remove the Python compromise artifacts.
		// Maven / NuGet / Go / Rust / PHP / Ruby / npm get
		// generic "update / remove / rebuild lockfile / rotate
		// credentials" guidance; the Python path keeps the
		// `aguara clean` recommendation since it owns the
		// persistence-artifact cleanup.
		fmt.Fprintf(w, "%s\n\n", st.SectionHeader("ACTION REQUIRED", width))
		switch ecosystem {
		case ecoPython:
			fmt.Fprintln(w, "  1. Run 'aguara clean' to remove malicious files and persistence artifacts")
			fmt.Fprintln(w, "  2. Rotate ALL credentials listed above")
			fmt.Fprintln(w, "  3. If running K8s: kubectl get pods -n kube-system | grep node-setup")
		default:
			// Single packagecheck ecosystem, or single npm, or
			// multi-ecosystem: same guidance shape (the
			// per-ecosystem package-manager commands live in each
			// Finding.Remediation, not in this summary).
			fmt.Fprintln(w, "  1. Update or remove the affected packages in the relevant manifest and rebuild the lockfile")
			fmt.Fprintln(w, "  2. Rotate ALL credentials reachable from builds / CI runs that used the compromised versions")
			fmt.Fprintln(w, "  3. Audit recent CI runs, especially trusted-publishing / OIDC steps")
		}
	} else if warnCount > 0 {
		// Warnings only: something needs a look (an include that was
		// not read, an artifact to inspect), but no critical finding
		// calls for the compromise response and credential rotation.
		// Each warning's own remediation says what to do.
		fmt.Fprintf(w, "%s\n\n", st.SectionHeader("REVIEW", width))
		fmt.Fprintln(w, "  Review the files listed above:")
		seen := map[string]bool{}
		for _, f := range result.Findings {
			if f.Severity != incident.SevWarning || f.Remediation == "" || seen[f.Remediation] {
				continue
			}
			seen[f.Remediation] = true
			fmt.Fprintf(w, "  - %s\n", output.TerminalText(f.Remediation))
		}
	}

	// Build summary line
	var parts []string
	if critCount > 0 {
		parts = append(parts, st.RedBold(fmt.Sprintf("%d critical", critCount)))
	}
	if warnCount > 0 {
		parts = append(parts, st.Yellow(fmt.Sprintf("%d warning", warnCount)))
	}
	fmt.Fprintf(w, "\n%s\n  %s\n%s\n", sep, strings.Join(parts, " · "), sep)

	return nil
}

// resolveCheckIntel builds the IntelOverride the check pipeline
// should consume. ecosystems is the set of OSV buckets the plan
// touches; it scopes WHICH ecosystems the check looks at. A non-empty
// list also means there is something to check, so --fresh is worth a
// network fetch (the fetched signed bundle always covers all supported
// ecosystems regardless).
//
// The logic is:
//
//  1. If --fresh was passed, fetch + verify Aguara's signed advisory
//     bundle (fetchIntelSnapshot); on signed success save it to the local
//     Store via SaveVerified and override with [embedded..., refreshed].
//     IntelSummary.Mode = "online", Snapshot = "remote-fresh".
//  2. If --fresh failed AND --allow-stale was passed, fall back ONLY to
//     a previously verified local snapshot; error if none is cached.
//  3. If --fresh was NOT passed AND a previously verified local snapshot
//     exists, layer it over the embedded snapshots. Mode stays
//     "offline"; Snapshot = "local-verified".
//  4. Otherwise, return nil so the check uses the cached embedded
//     matcher (the default offline path).
//
// This is the only place the CLI touches the network for `check`.
// Returning nil keeps the default-check contract intact: no flags,
// no network.
//
// A --fresh refresh fetches Aguara's signed advisory bundle and verifies
// it (signature + identity + manifest/blob digests) before trusting it,
// via the shared fetchIntelSnapshot path. ecosystems still scopes
// WHICH ecosystems the check looks at, but the fetched bundle always
// covers all of them.
func resolveCheckIntel(ctx context.Context, ecosystems []string) (*incident.IntelOverride, error) {
	store, storeErr := intel.DefaultStore()
	if storeErr != nil {
		// A missing $HOME is exotic; fall through to the
		// embedded-only path rather than blocking the check.
		store = nil
	}

	if flagCheckFresh && len(ecosystems) == 0 {
		// --fresh on an empty plan (e.g. `aguara check --fresh
		// --path <empty-dir>` autodetect that found nothing) has
		// nothing to check, so there is no point fetching the bundle
		// over the network. The local / embedded snapshot is the safe
		// answer.
		return localOrEmbeddedOverride(store), nil
	}

	if flagCheckFresh {
		ctx, cancel := context.WithTimeout(ctx, intel.DefaultHTTPTimeout)
		defer cancel()

		insecure, ierr := resolveInsecureIntel(flagCheckInsecure)
		if ierr != nil {
			return nil, ierr
		}

		// Shared trust-root path: fetch + verify the signed advisory
		// bundle (same as `aguara update`). Explicit insecure mode keeps
		// its unverified status through output and persistence.
		fetched, err := fetchIntelSnapshot(ctx, intelBundleBaseURL, insecure)
		if err != nil {
			if !flagCheckAllowStale {
				return nil, fmt.Errorf("--fresh refresh failed: %w (pass --allow-stale to fall back to previously verified local intel)", err)
			}
			// --allow-stale: fall back ONLY to a previously verified
			// local cache. If none exists, error rather than silently
			// dropping to embedded -- the user asked for fresh intel.
			ov := localOrEmbeddedOverride(store)
			if ov == nil {
				return nil, fmt.Errorf("--fresh refresh failed (%w) and no previously verified local intel is cached", err)
			}
			fmt.Fprintf(os.Stderr, "warning: --fresh refresh failed (%v); falling back to previously verified local intel\n", err)
			return ov, nil
		}
		if store != nil {
			if saveErr := fetched.save(store); saveErr != nil {
				fmt.Fprintf(os.Stderr, "warning: --fresh: save snapshot failed: %v\n", saveErr)
			}
		}
		snap := fetched.Snapshot
		label := "remote-fresh"
		if !fetched.Verified {
			label = "remote-unverified"
		}
		snaps := append([]intel.Snapshot{}, incident.EmbeddedSnapshots()...)
		snaps = append(snaps, snap)
		return &incident.IntelOverride{
			Snapshots:     snaps,
			Mode:          "online",
			SnapshotLabel: label,
			GeneratedAt:   snap.GeneratedAt,
		}, nil
	}

	return localOrEmbeddedOverride(store), nil
}

// localOrEmbeddedOverride returns an override layered over the embedded
// snapshots when a PREVIOUSLY VERIFIED local snapshot exists, or nil
// otherwise. "Verified" means written by a successful signed-bundle
// refresh (SaveVerified wrote a matching provenance marker); a legacy or
// hand-written snapshot.json with no marker is ignored. Returning nil
// keeps the cached embedded matcher in play for the default `aguara
// check`; the --allow-stale path treats nil as a hard error instead.
func localOrEmbeddedOverride(store *intel.Store) *incident.IntelOverride {
	if store == nil {
		return nil
	}
	snap, err := store.LoadVerified()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			// A present-but-unverified or mismatched marker is worth
			// surfacing; a plain "no verified cache" stays quiet.
			fmt.Fprintf(os.Stderr, "warning: no usable verified local intel: %v\n", err)
		}
		return nil
	}
	snaps := append([]intel.Snapshot{}, incident.EmbeddedSnapshots()...)
	snaps = append(snaps, intel.ApplyOSVAdmissionPolicy(*snap))
	return &incident.IntelOverride{
		Snapshots:     snaps,
		Mode:          "offline",
		SnapshotLabel: "local-verified",
		// Age must reflect the local cache, not the (possibly newer)
		// embedded layer beneath it, so a stale cache reads as stale.
		GeneratedAt: snap.GeneratedAt,
	}
}

// checkIncidentFailOnThreshold returns an error wrapping
// ErrThresholdExceeded when any finding in result meets or exceeds the
// configured severity threshold. An empty threshold disables the gate
// (return nil).
//
// The threshold uses the five-level vocabulary; package severities map
// onto it with packageSeverity (WARNING is HIGH). Unknown severities
// (defensive: future entries the runtime predates) never trip the gate.
// Both gates fail with the same sentinel so main.go's exit-code logic
// stays uniform.
func checkIncidentFailOnThreshold(result *incident.CheckResult, threshold string) error {
	return checkGate(result, threshold, "--fail-on")
}
