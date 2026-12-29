package commands

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/garagon/aguara/discover"
	"github.com/garagon/aguara/internal/baseline"
	"github.com/garagon/aguara/internal/config"
	"github.com/garagon/aguara/internal/engine"
	"github.com/garagon/aguara/internal/engine/pattern"
	"github.com/garagon/aguara/internal/engine/rugpull"
	"github.com/garagon/aguara/internal/output"
	"github.com/garagon/aguara/internal/rulecatalog"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/state"
	"github.com/garagon/aguara/internal/types"
)

var (
	flagFailOn        string
	flagCI            bool
	flagVerbose       bool
	flagChanged       bool
	flagMonitor       bool
	flagStatePath     string
	flagAuto          bool
	flagMaxFileSize   string
	flagToolName      string
	flagProfile       string
	flagNoRedact      bool
	flagBaseline      string
	flagWriteBaseline string
	flagProjectPolicy string
	flagFailOnEmpty   bool
	// flagFailOnSource names the project file whose fail_on set
	// flagFailOn when no --fail-on was passed, for the gate message.
	flagFailOnSource string
	// flagSARIFCategory is --sarif-category (scan, check, audit).
	flagSARIFCategory string
)

// errNothingScanned fails a --fail-on-empty scan that evaluated no files.
// It is not ErrThresholdExceeded: nothing was found because nothing was
// read, so it exits 2 like other scans that could not do their job.
var errNothingScanned = errors.New("no files were scanned and --fail-on-empty is set; check that the path points at the files you meant to scan")

var scanCmd = &cobra.Command{
	Use:     "scan [path...]",
	GroupID: groupScan,
	Short:   "Scan a directory for security issues",
	Long: `Scan files for prompt injection, credential leaks, risky agent and MCP
configuration, CI workflow trust issues and supply-chain behavior.

Policy owned by the scanned project (.aguara.yml, .aguaraignore and inline
aguara-ignore directives) can exclude files and suppress findings. With the
default --project-policy auto:

  - A local scan applies it and, when it changed the result, prints a
    notice on stderr naming what was applied.
  - With --ci it is not applied; --ci sets its own --fail-on high.
  - When a CI environment is detected (CI, GITHUB_ACTIONS, GITLAB_CI,
    CIRCLECI, BUILDKITE, JENKINS_URL, TEAMCITY_VERSION or TRAVIS is set)
    and --ci is not passed, it is not applied, except a fail_on in
    .aguara.yml, which still applies when --fail-on is not passed: a
    failure threshold can only add a gate. A notice on stderr names the
    CI variable and what was and was not applied.

Pass --project-policy trust to apply all of it in CI, or --project-policy
ignore to apply none of it (fail_on included) for unfamiliar content.

Several paths (files or directories) are scanned as one scan with one
report, rooted at the current directory or at --root: policy files are read
from the root, ignore patterns apply to every path, named files included,
and findings report paths relative to the root. Every path must be inside
the root; symbolic links named on the command line are not followed.
Cross-file checks see only the files of this scan, grouped by directory.

"-" reads the content to scan from standard input, up to --max-file-size.
The name given with --stdin-filename (default skill.md) decides how it is
analyzed, as a file of that name would be: SKILL.md for a skill,
mcp.json for an MCP configuration, .github/workflows/ci.yml for a
workflow. Piped content is untrusted: no project policy is read and its
inline aguara-ignore directives are not honored, so --project-policy trust
is rejected.

--fail-on, --ci and fail_on accept critical, high, medium, low or info
(warning is an alias of high). The run fails when any finding is at or
above the threshold; baselined findings do not count.` + exitCodesHelp("1  A --fail-on threshold, --ci or an applied fail_on was reached."),
	Example: `  aguara scan ./skill                Scan a skill or MCP server directory
  aguara scan . --severity high      Report only HIGH and CRITICAL findings
  aguara scan . --fail-on high       Exit 1 when HIGH+ findings exist (CI gate)
  aguara scan . --format sarif -o scan.sarif   For GitHub code scanning
  aguara scan SKILL.md scripts/ mcp.json      Several paths, one report
  cat tool.md | aguara scan - --stdin-filename SKILL.md --fail-on high`,
	Args: func(cmd *cobra.Command, args []string) error {
		if flagAuto {
			if len(args) > 0 {
				return fmt.Errorf("--auto does not accept path arguments")
			}
			return nil
		}
		return cobra.MinimumNArgs(1)(cmd, args)
	},
	RunE: runScan,
}

func init() {
	addSeverityFlag(scanCmd)
	addFormatFlag(scanCmd, "terminal", "json", "sarif", "markdown")
	addOutputFlag(scanCmd)
	addWorkersFlag(scanCmd)
	addRulesFlag(scanCmd)
	addDisableRuleFlag(scanCmd)
	scanCmd.Flags().StringVar(&flagFailOn, "fail-on", "", "Exit with code 1 if findings at or above this severity: critical, high, medium, low, info (warning = high)")
	addSARIFCategoryFlag(scanCmd)
	scanCmd.Flags().BoolVar(&flagFailOnEmpty, "fail-on-empty", false, "Exit with code 2 when no files were scanned (a mistyped path, an empty change set); the report is still written")
	scanCmd.Flags().BoolVar(&flagCI, "ci", false, "CI mode: --fail-on high unless --fail-on is set, no color, and project-owned policy ignored unless --project-policy trust")
	scanCmd.Flags().BoolVarP(&flagVerbose, "verbose", "v", false, "Show rule descriptions for critical and high findings, and list ignore patterns that matched nothing")
	scanCmd.Flags().StringVar(&flagStdinFilename, "stdin-filename", defaultStdinFilename, "With - as the path: the file name the piped content is analyzed as (SKILL.md, mcp.json, .github/workflows/ci.yml, ...)")
	scanCmd.Flags().StringVar(&flagScanRoot, "root", "", "Scan root for path arguments: policy files are read from it and paths are reported relative to it (default for several paths: the current directory)")
	scanCmd.Flags().BoolVar(&flagChanged, "changed", false, "Only scan git-changed files under the path (staged, unstaged, untracked); the path must be inside a git work tree")
	scanCmd.Flags().BoolVar(&flagMonitor, "monitor", false, "Flag suspicious content in files that changed since their last recorded scan")
	scanCmd.Flags().StringVar(&flagStatePath, "state-path", "", "Path to state file for --monitor (default: ~/.aguara/state.json)")
	scanCmd.Flags().BoolVar(&flagAuto, "auto", false, "Auto-discover and scan all MCP client configs")
	scanCmd.Flags().StringVar(&flagMaxFileSize, "max-file-size", "", "Maximum file size to scan (e.g. 50MB, 100MB; default 50MB, range 1MB-500MB)")
	scanCmd.Flags().StringVar(&flagToolName, "tool-name", "", "Tool context for false-positive reduction (e.g. Bash, Edit, WebFetch)")
	scanCmd.Flags().StringVar(&flagProfile, "profile", "", "Scan profile: strict (default), content-aware, minimal")
	scanCmd.Flags().BoolVar(&flagNoRedact, "no-redact", false, "Keep raw matched text in credential-leak findings (default: redact to [REDACTED])")
	scanCmd.Flags().StringVar(&flagBaseline, "baseline", "", "Gate only on findings NOT in this baseline file (fails closed if missing/malformed)")
	scanCmd.Flags().StringVar(&flagWriteBaseline, "write-baseline", "", "Write current findings as a baseline to this file and exit 0 (skips sensitive findings)")
	scanCmd.Flags().StringVar(&flagProjectPolicy, "project-policy", "auto", "Project-owned policy (.aguara.yml, .aguaraignore, inline directives): auto (apply locally; ignore with --ci; in a detected CI environment ignore all but .aguara.yml fail_on), trust, or ignore")
	// Runtime errors (ErrThresholdExceeded after a successful scan,
	// network failures on --auto) should not trigger Cobra's
	// flag-usage block: a CI log that already says
	// "Error: findings exceed severity threshold" then prints the
	// full --help reads as a command-misuse error to non-technical
	// readers. Flag-parse errors still surface with a clear error
	// message; we just stop printing the usage block on top.
	scanCmd.SilenceUsage = true
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	if err := validateBaselineFlags(); err != nil {
		return err
	}
	if flagAuto {
		return runAutoScan(cmd)
	}

	in, err := parseScanInput(cmd, args)
	if err != nil {
		return err
	}
	targetPath := in.policyPath()
	// Finding paths are relative to the scanned path (or the root of a
	// path list); piped content has no location in a repository.
	reportTarget := targetPath
	if in.stdin {
		reportTarget = ""
	}

	applyCIDefaults()
	// auto applies the project's own policy only to local runs. In CI the
	// scanned repository is usually the change under review, so it must
	// not decide what its own gate sees; --project-policy trust opts in.
	ciVar := ""
	if !flagCI && !in.stdin {
		ciVar = detectedCIVar()
	}
	trustProjectPolicy, err := resolveProjectPolicy(flagProjectPolicy, !flagCI && ciVar == "" && !in.stdin)
	if err != nil {
		return err
	}
	cfg := config.Config{}
	switch {
	case trustProjectPolicy:
		if cfg, err = loadScanConfig(cmd, targetPath); err != nil {
			return err
		}
	case ciVar != "" && isAutoProjectPolicy(flagProjectPolicy):
		// Say what CI detection skipped, and keep the project's fail_on.
		if err := applyCIProjectPolicy(cmd, targetPath, ciVar); err != nil {
			return err
		}
	}

	// .aguara.yml `baseline:` feeds --baseline when the flag is unset
	// and we are not establishing a new baseline.
	if cfg.Baseline != "" && !cmd.Flags().Changed("baseline") && flagWriteBaseline == "" {
		flagBaseline = cfg.Baseline
	}

	minSev, err := parseSeverityFlag()
	if err != nil {
		return err
	}

	res, err := resolveCLIRules(cfg, flagDisableRules, os.Stderr)
	if err != nil {
		return err
	}

	s, store := buildScanner(res, cfg, minSev, trustProjectPolicy)

	sp := startSpinnerIfTerminal(s, "Discovering files...")

	ctx, cancel := contextWithInterrupt()
	defer cancel()

	result, err := in.execute(ctx, s, cfg)
	stopSpinner(sp)
	result, scanErr := partialScan(result, err)
	if result == nil {
		return err
	}
	result.RulesLoaded = len(res.Compiled)
	result.Target = in.target()
	result.Coverage = scanCoverage(result)
	in.coverageScope(result.Coverage)
	if trustProjectPolicy {
		noteProjectPolicy(cmd, cfg, res, result)
	}

	// An incomplete scan still writes the report it has, in the selected
	// format, and then fails (exit 2). It neither saves rug-pull state nor
	// writes a baseline: both would record files it did not evaluate.
	if scanErr != nil {
		return writeIncompleteScan(result, store, scanErr, scanReport{res: res, target: reportTarget, runErr: scanErr, threshold: flagFailOn})
	}

	if store != nil {
		if err := store.Save(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: saving state: %v\n", err)
		}
	}

	// An empty scan under --fail-on-empty still writes its report (which
	// says nothing was scanned) but never establishes a baseline.
	if flagFailOnEmpty && result.FilesScanned == 0 {
		if err := writeOutput(result, scanReport{res: res, target: reportTarget, runErr: errNothingScanned}); err != nil {
			return err
		}
		return errNothingScanned
	}

	// Baseline runs after redaction. Only non-baselineable findings are
	// redacted (Baselineable mirrors the redaction predicate), so every
	// fingerprint is computed from intact, non-secret matched text.
	gateFindings := result.Findings
	if flagWriteBaseline != "" {
		written, skipped, err := baseline.Write(flagWriteBaseline, result.Findings, Version)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "baseline: wrote %d fingerprint(s) to %s", written, flagWriteBaseline)
		if skipped > 0 {
			fmt.Fprintf(os.Stderr, "; %d sensitive finding(s) skipped (remain non-baselineable)", skipped)
		}
		fmt.Fprintln(os.Stderr)
	} else if flagBaseline != "" {
		set, err := baseline.Load(flagBaseline)
		if err != nil {
			return err
		}
		var summary types.BaselineSummary
		gateFindings, summary = baseline.Apply(result.Findings, set, flagBaseline)
		result.Baseline = &summary
	}

	// Writing a baseline establishes accepted state; it never gates. The
	// gate is decided before the report is written so SARIF can record
	// the exit code; deciding it has no side effects.
	var gateErr error
	if flagWriteBaseline == "" {
		baselined := 0
		if result.Baseline != nil {
			baselined = result.Baseline.Baselined
		}
		gateErr = scanGate(gateFindings, baselined, scanFailOnSource(cmd.Flags().Changed("fail-on")))
	}
	if err := writeOutput(result, scanReport{res: res, target: reportTarget, runErr: gateErr, threshold: flagFailOn}); err != nil {
		return err
	}
	return gateErr
}

// partialScan returns the partial result an incomplete scan's error
// carries, so the command can still write its report; the error stays
// the command's result. Any other error returns no result.
func partialScan(result *scanner.ScanResult, err error) (*scanner.ScanResult, error) {
	if err == nil {
		return result, nil
	}
	var incomplete *scanner.IncompleteError
	if errors.As(err, &incomplete) {
		return incomplete.Result, err
	}
	return nil, err
}

// writeIncompleteScan writes the report of an incomplete scan and returns
// scanErr. --baseline is still applied so the report shows the partition,
// but no baseline is written and no state is saved. rep carries the rule
// configuration and target, so the report keeps its header, rule
// documentation and repository-relative SARIF locations.
func writeIncompleteScan(result *scanner.ScanResult, store *state.Store, scanErr error, rep scanReport) error {
	if store != nil {
		fmt.Fprintln(os.Stderr, "warning: rug-pull state not saved: the scan is incomplete")
	}
	if flagWriteBaseline != "" {
		fmt.Fprintf(os.Stderr, "baseline: not written to %s: the scan is incomplete\n", flagWriteBaseline)
	} else if flagBaseline != "" {
		// A complete scan fails on a baseline it cannot read; here the
		// command fails anyway, so say why the partition is missing.
		if set, err := baseline.Load(flagBaseline); err == nil {
			_, summary := baseline.Apply(result.Findings, set, flagBaseline)
			result.Baseline = &summary
		} else {
			fmt.Fprintf(os.Stderr, "warning: %v; the report is not partitioned by the baseline\n", err)
		}
	}
	if err := writeOutput(result, rep); err != nil {
		return err
	}
	return scanErr
}

// validateBaselineFlags enforces the baseline flag contract before any
// scanning happens, so a misuse fails fast.
func validateBaselineFlags() error {
	if flagBaseline != "" && flagWriteBaseline != "" {
		return fmt.Errorf("--baseline and --write-baseline are mutually exclusive")
	}
	if flagAuto && (flagBaseline != "" || flagWriteBaseline != "") {
		return fmt.Errorf("baseline flags are not supported with --auto")
	}
	return nil
}

func runAutoScan(cmd *cobra.Command) error {
	// --auto scans the machine's MCP client configs, not a project: there
	// is no .aguara.yml or .aguaraignore to load, and auto has never
	// applied inline directives here, in CI or not. Only an explicit
	// --project-policy trust does, which noteProjectPolicy reports.
	trustProjectPolicy, err := resolveProjectPolicy(flagProjectPolicy, false)
	if err != nil {
		return err
	}

	// Validate the caller's flags and rule configuration before discovery
	// prints anything, so an invalid --severity, --rules or --disable-rule
	// fails alone instead of after "nothing to scan".
	applyCIDefaults()

	minSev, err := parseSeverityFlag()
	if err != nil {
		return err
	}

	// Use empty config for auto mode (no per-target .aguara.yml)
	cfg := config.Config{}

	res, err := resolveCLIRules(cfg, flagDisableRules, os.Stderr)
	if err != nil {
		return err
	}

	discovered, err := discover.Scan()
	if err != nil {
		return fmt.Errorf("discovery failed: %w", err)
	}
	printDiscoverWarnings(discovered)

	// Collect unique config file paths
	var paths []string
	seen := map[string]bool{}
	for _, cr := range discovered.Clients {
		if !seen[cr.Path] {
			seen[cr.Path] = true
			paths = append(paths, cr.Path)
		}
	}

	// With no configs the run still produces its report in the selected
	// format (a valid empty report whose coverage says nothing was
	// scanned), so --format, -o and --fail-on-empty behave the same as
	// for any other empty scan. The human notice goes to stderr so stdout
	// carries only the report.
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "No MCP configurations found; nothing to scan.")
	} else {
		fmt.Fprintf(os.Stderr, "Discovered %d MCP configs across %d clients, scanning...\n\n",
			len(paths), len(discovered.Clients))
	}

	s, store := buildScanner(res, cfg, minSev, trustProjectPolicy)

	sp := startSpinnerIfTerminal(s, "Scanning configs...")

	ctx, cancel := contextWithInterrupt()
	defer cancel()

	// Aggregate findings from all config files. The aggregate verdict and
	// risk score are the highest of the scanned configurations, so one
	// CRITICAL finding is not reported under a clean verdict.
	aggregate := &scanner.ScanResult{
		RulesLoaded: len(res.Compiled),
		Target:      "(auto-discovered)",
		Evaluation: &types.EvaluationCoverage{
			CrossFile: types.CrossFileCoverage{Status: "separate"},
			History:   s.HistoryCoverage(),
		},
		ToolName:   flagToolName,
		Suppressed: &types.SuppressionSummary{},
	}

	start := time.Now()
	// The first incomplete configuration's error is the command's error;
	// the other configurations are still scanned and reported.
	var incompleteErr error
	// A configuration that exists but could not be read is not silence:
	// a named pipe or device is listed as skipped, any other read error
	// makes the scan incomplete.
	for _, u := range discovered.Unreadable {
		fmt.Fprintf(os.Stderr, "warning: MCP client configuration %s %s; it was not scanned\n", output.TerminalText(u.Path), u.Reason)
		if u.Mode != 0 {
			aggregate.Skipped = append(aggregate.Skipped, types.SkippedFile{Path: u.Path, Kind: scanner.SkipKind(u.Mode)})
			continue
		}
		err := scanner.IncompleteScanError("read target", u.Path, "", u.Err)
		if incompleteErr == nil {
			incompleteErr = err
		}
		if f, ok := scanner.FailureOf(err); ok {
			aggregate.Errors = append(aggregate.Errors, f)
		}
		aggregate.Incomplete = true
		aggregate.FailedOperations++
	}
	for i, path := range paths {
		if sp != nil {
			sp.Update(fmt.Sprintf("Scanning config %d/%d...", i+1, len(paths)))
		}
		result, scanErr := partialScan(s.Scan(ctx, path))
		if result == nil {
			stopSpinner(sp)
			return scanErr
		}
		if scanErr != nil {
			if incompleteErr == nil {
				incompleteErr = scanErr
			}
			aggregate.Incomplete = true
			aggregate.FailedOperations += max(result.FailedOperations, len(result.Errors))
			for _, f := range result.Errors {
				// Single-file scans name the file by its base name; keep the
				// configuration's full path.
				f.Path = path
				aggregate.Errors = append(aggregate.Errors, f)
			}
		}
		aggregate.Findings = append(aggregate.Findings, result.Findings...)
		aggregate.FilesScanned += result.FilesScanned
		if e := result.Evaluation; e != nil {
			aggregate.Evaluation.History.Compared += e.History.Compared
			aggregate.Evaluation.History.WithoutPrevious += e.History.WithoutPrevious
		}
		aggregate.Skipped = append(aggregate.Skipped, result.Skipped...)
		aggregate.Verdict = max(aggregate.Verdict, result.Verdict)
		aggregate.RiskScore = max(aggregate.RiskScore, result.RiskScore)
		aggregate.Suppressed.Add(result.Suppressed)
		if len(result.TargetPolicy.InlineSuppressed) > 0 {
			// Single-file scans report the base name; keep the full path.
			aggregate.TargetPolicy.InlineSuppressed = append(aggregate.TargetPolicy.InlineSuppressed, path)
		}
	}
	aggregate.Evaluation.History.Summarize()
	aggregate.Duration = time.Since(start)
	scanner.SortFindings(aggregate.Findings)
	stopSpinner(sp)
	aggregate.Coverage = &types.ScanCoverage{FilesScanned: aggregate.FilesScanned, Scope: types.ScanScopeAuto, Skipped: aggregate.Skipped}
	if trustProjectPolicy {
		noteProjectPolicy(cmd, cfg, res, aggregate)
	}

	scanner.SortSkipped(aggregate.Skipped)
	if incompleteErr != nil {
		if len(aggregate.Errors) > types.MaxReportedFailures {
			aggregate.Errors = aggregate.Errors[:types.MaxReportedFailures]
		}
		return writeIncompleteScan(aggregate, store, incompleteErr, scanReport{res: res, runErr: incompleteErr, threshold: flagFailOn})
	}

	if store != nil {
		if err := store.Save(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: saving state: %v\n", err)
		}
	}

	var runErr error
	switch {
	case flagFailOnEmpty && aggregate.FilesScanned == 0 && len(paths) == 0:
		// --auto takes no path, so point at discovery instead.
		runErr = errors.New("no files were scanned and --fail-on-empty is set; no MCP client configurations were found")
	case flagFailOnEmpty && aggregate.FilesScanned == 0:
		runErr = errors.New("no files were scanned and --fail-on-empty is set; none of the discovered MCP client configurations could be read")
	default:
		runErr = scanGate(aggregate.Findings, 0, scanFailOnSource(cmd.Flags().Changed("fail-on")))
	}
	// --auto findings come from configuration files across the machine,
	// not one directory, so SARIF URIs keep the reported paths.
	if err := writeOutput(aggregate, scanReport{res: res, runErr: runErr, threshold: flagFailOn}); err != nil {
		return err
	}
	return runErr
}

// loadScanConfig reads the target's .aguara.yml and applies its defaults
// for flags the caller did not set. A `format` value the command cannot
// render is an error for scan, whose setting it is; audit only borrows
// the key, so there it is reported and the flag value is kept.
func loadScanConfig(cmd *cobra.Command, targetPath string) (config.Config, error) {
	cfg, err := config.Load(targetPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	for _, n := range cfg.Notices {
		fmt.Fprintf(os.Stderr, "notice: %s\n", n)
	}
	if !cmd.Flags().Changed("severity") && cfg.Severity != "" {
		flagSeverity = cfg.Severity
	}
	if !cmd.Flags().Changed("format") && cfg.Format != "" {
		canonical, ok := canonicalFormat(cmd, cfg.Format)
		switch {
		case ok:
			flagFormat = canonical
		case cmd.Name() == "scan":
			return cfg, unsupportedFormatError(cmd, ".aguara.yml format", cfg.Format)
		default:
			fmt.Fprintf(os.Stderr, "warning: ignoring %v\n", unsupportedFormatError(cmd, ".aguara.yml format", cfg.Format))
		}
	}
	if !cmd.Flags().Changed("fail-on") && cfg.FailOn != "" {
		flagFailOn = cfg.FailOn
		flagFailOnSource = cfg.Source + " fail_on"
	}
	if !cmd.Flags().Changed("rules") && cfg.Rules != "" {
		flagRules = []string{cfg.Rules}
	}
	return cfg, nil
}

func applyCIDefaults() {
	if flagCI {
		if flagFailOn == "" {
			flagFailOn = "high"
		}
		if flagFormat == "terminal" {
			flagNoColor = true
		}
	}
	if os.Getenv("NO_COLOR") != "" {
		flagNoColor = true
	}
}

func resolveProjectPolicy(value string, autoTrust bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "auto":
		return autoTrust, nil
	case "trust":
		return true, nil
	case "ignore":
		return false, nil
	default:
		return false, fmt.Errorf("invalid --project-policy %q: choose auto, trust, or ignore", value)
	}
}

func parseSeverityFlag() (scanner.Severity, error) {
	if flagSeverity == "" {
		return scanner.SeverityInfo, nil
	}
	sev, err := scanner.ParseSeverity(flagSeverity)
	if err != nil {
		return 0, fmt.Errorf("invalid --severity: %w", err)
	}
	return sev, nil
}

// buildScanner wires the scan pipeline from validated rule configuration
// (see resolveCLIRules). The disable list and tool scopes come from res, so
// they carry the IDs that passed validation; cfg supplies the remaining
// project settings.
func buildScanner(res *rulecatalog.Resolution, cfg config.Config, minSev scanner.Severity, trustProjectPolicy bool) (*scanner.Scanner, *state.Store) {
	s := scanner.New(flagWorkers)
	s.SetMinSeverity(minSev)
	s.SetRedaction(!flagNoRedact)
	s.SetProjectPolicyEnabled(trustProjectPolicy)
	if len(res.Disabled) > 0 {
		s.SetDisabledRules(res.Disabled)
	}
	if severities := res.SeverityOverrides(); len(severities) > 0 {
		s.SetSeverityOverrides(severities)
	}
	if len(cfg.Ignore) > 0 {
		s.SetIgnorePatterns(cfg.Ignore)
	}
	// A report or baseline this run writes is skipped only on a run that
	// trusts project policy: a local scan, or scan or audit with
	// --project-policy trust. With --ci, audit without trust, the Action,
	// --project-policy ignore or a detected CI environment, a file already
	// at that path is part of the checkout and is scanned.
	if trustProjectPolicy {
		s.SetOutputFiles(outputFilesOfThisRun())
	}

	if maxSize, err := parseMaxFileSize(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	} else if maxSize > 0 {
		s.SetMaxFileSize(maxSize)
	}

	if flagToolName != "" {
		s.SetToolName(flagToolName)
	}

	if profile, err := parseProfileFlag(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	} else if profile != scanner.ProfileStrict {
		s.SetScanProfile(profile)
	}

	if toolScoped := res.ToolScopedRules(); len(toolScoped) > 0 {
		s.SetToolScopedRules(toolScoped)
	}

	s.RegisterAnalyzer(pattern.NewMatcher(res.Compiled))
	engine.RegisterDefaults(s, engine.DefaultOptions{Overrides: res.Overrides})

	var store *state.Store
	if flagMonitor {
		statePath := flagStatePath
		if statePath == "" {
			statePath = state.DefaultPath()
		}
		store = state.New(statePath)
		if err := store.Load(); err != nil {
			s.SetMonitorUnavailable()
			fmt.Fprintf(os.Stderr, "warning: loading state: %v; monitoring skipped, state not saved\n", err)
			return s, nil
		}
		if store.LegacyOnly() {
			fmt.Fprintln(os.Stderr, "warning: previous monitor hashes are unscoped; keeping them separate and starting a new history for each project")
		}
		s.RegisterAnalyzer(rugpull.New(store))
	}

	return s, store
}

func contextWithInterrupt() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		cancel()
	}()
	return ctx, cancel
}

// scanCoverage states what a path scan evaluated: every eligible file
// under the target, or only the git-changed ones with --changed.
func scanCoverage(result *scanner.ScanResult) *types.ScanCoverage {
	scope := types.ScanScopePath
	if flagChanged {
		scope = types.ScanScopeChanged
	}
	return &types.ScanCoverage{FilesScanned: result.FilesScanned, Scope: scope, Skipped: result.Skipped}
}

func executeScan(ctx context.Context, s *scanner.Scanner, targetPath string) (*scanner.ScanResult, error) {
	if flagChanged {
		return scanChangedFiles(ctx, s, targetPath)
	}
	result, err := s.Scan(ctx, targetPath)
	if partial, _ := partialScan(result, err); partial != nil {
		noteSkippedOutputs(partial)
	}
	if err != nil {
		return nil, fmt.Errorf("scan failed: %w", err)
	}
	return result, nil
}

func scanChangedFiles(ctx context.Context, s *scanner.Scanner, targetPath string) (*scanner.ScanResult, error) {
	changedFiles, err := scanner.GitChangedFiles(targetPath)
	if err != nil {
		// Without a change set there is nothing --changed can vouch for;
		// reporting "0 files, no findings" would pass a CI gate on nothing.
		if errors.Is(err, scanner.ErrNotGitRepository) {
			return nil, fmt.Errorf("--changed needs a git work tree: %w; run from a git checkout, or drop --changed to scan every file", err)
		}
		return nil, fmt.Errorf("--changed: cannot list changed files: %w", err)
	}
	submodules, err := scanner.GitSubmodulePaths(targetPath)
	if err != nil {
		return nil, fmt.Errorf("--changed: %w", err)
	}
	for _, path := range changedFiles {
		if sm, ok := submodules[path]; ok {
			sm.Head = scanner.GitSubmoduleHead(filepath.Join(targetPath, path))
			submodules[path] = sm
		}
	}
	// ScanChangedPaths skips symlinks exactly as the directory walk does, so a
	// malicious symlink committed to the repository cannot make aguara read
	// files outside the tree; named pipes and devices are skipped and
	// listed as well. A changed submodule is scanned whole, and one that is
	// not checked out at the commit its index entry records makes the scan
	// incomplete.
	result, err := s.ScanChangedPaths(ctx, targetPath, changedFiles, submodules)
	if err != nil {
		return nil, fmt.Errorf("scan failed: %w", err)
	}
	return result, nil
}

// writeOutput writes a scan report in the selected format. The optional
// scanReport supplies the rule configuration, target and exit outcome; a
// report written without it carries no catalog identity, rule
// documentation from the catalog or repository-relative SARIF paths.
func writeOutput(result *scanner.ScanResult, report ...scanReport) error {
	output.ToolVersion = Version
	var rep scanReport
	if len(report) > 0 {
		rep = report[0]
	}

	return writeReport(func(w io.Writer) error {
		var formatter output.Formatter
		switch strings.ToLower(flagFormat) {
		case "json":
			formatter = &output.JSONFormatter{Header: scanReportHeader(rep.res)}
		case "sarif":
			formatter = &output.SARIFFormatter{Options: sarifOptions(rep)}
		case "markdown", "md":
			return writeScanMarkdown(w, result, rep)
		default:
			formatter = &output.TerminalFormatter{
				NoColor:    flagNoColor,
				Verbose:    flagVerbose,
				Width:      output.DetectWidth(w),
				Detections: detections(rep.res),
			}
		}

		return formatter.Format(w, result)
	})
}

// writeScanMarkdown writes the scan Markdown report with its local paths
// rewritten (see reportPaths): the header names the target relative to
// the working directory, or by its last element.
func writeScanMarkdown(w io.Writer, result *scanner.ScanResult, rep scanReport) error {
	paths := newReportPaths(rep.target)
	shown := *result
	shown.Target = paths.label(result.Target)
	var buf bytes.Buffer
	if err := (&output.MarkdownFormatter{Detections: detections(rep.res)}).Format(&buf, &shown); err != nil {
		return err
	}
	_, err := io.WriteString(w, paths.text(buf.String()))
	return err
}

// detections is the number of rules in the effective catalog, or 0 when
// unknown.
func detections(res *rulecatalog.Resolution) int {
	if res == nil {
		return 0
	}
	return len(res.Catalog(""))
}

func isTerminalFormat() bool {
	f := strings.ToLower(flagFormat)
	return f == "terminal" || f == ""
}

func startSpinnerIfTerminal(s *scanner.Scanner, message string) *output.Spinner {
	// Animate only when stderr is an interactive terminal; piped or
	// CI stderr would collect raw \r frames as log noise.
	if !isTerminalFormat() || !output.IsTerminal(os.Stderr) {
		return nil
	}
	sp := output.NewSpinner(os.Stderr)
	sp.Start(message)
	s.SetProgressFunc(func(current, total int) {
		sp.Update(fmt.Sprintf("Scanning %d/%d files...", current, total))
	})
	return sp
}

func stopSpinner(sp *output.Spinner) {
	if sp != nil {
		sp.Stop()
	}
}

// parseMaxFileSize resolves the max-file-size from flag or config.
// Returns 0 if neither is set (use default).
func parseMaxFileSize(cfg config.Config) (int64, error) {
	if flagMaxFileSize != "" {
		v, err := parseByteSize(flagMaxFileSize)
		if err != nil {
			return 0, fmt.Errorf("invalid --max-file-size: %w", err)
		}
		return config.ValidateMaxFileSize(v)
	}
	if cfg.MaxFileSize > 0 {
		return config.ValidateMaxFileSize(cfg.MaxFileSize)
	}
	return 0, nil
}

// parseByteSize parses human-readable byte sizes like "50MB", "100mb", "1GB".
func parseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty size value")
	}

	// Find where the numeric part ends
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	numStr := s[:i]
	unit := strings.ToUpper(strings.TrimSpace(s[i:]))

	var num float64
	if _, err := fmt.Sscanf(numStr, "%f", &num); err != nil {
		return 0, fmt.Errorf("cannot parse %q as byte size", s)
	}

	switch unit {
	case "", "B":
		return int64(num), nil
	case "KB", "K":
		return int64(num * 1024), nil
	case "MB", "M":
		return int64(num * 1024 * 1024), nil
	case "GB", "G":
		return int64(num * 1024 * 1024 * 1024), nil
	default:
		return 0, fmt.Errorf("unknown size unit %q in %q", unit, s)
	}
}

func parseProfileFlag() (scanner.ScanProfile, error) {
	switch strings.ToLower(strings.TrimSpace(flagProfile)) {
	case "", "strict":
		return scanner.ProfileStrict, nil
	case "content-aware":
		return scanner.ProfileContentAware, nil
	case "minimal":
		return scanner.ProfileMinimal, nil
	default:
		return scanner.ProfileStrict, fmt.Errorf("invalid --profile %q: use strict, content-aware, or minimal", flagProfile)
	}
}

// ErrThresholdExceeded is returned when findings meet or exceed the --fail-on
// severity. Gate errors wrap it with a message naming what tripped the gate;
// match it with errors.Is.
var ErrThresholdExceeded = fmt.Errorf("findings exceed severity threshold")

func checkFailOnThreshold(result *scanner.ScanResult) error {
	return checkFailOnThresholdFindings(result.Findings)
}

// checkFailOnThresholdFindings gates on the provided findings slice. The
// baseline path passes the post-baseline gate set here while the full
// finding list still goes to output (3A: output shows everything, the
// baseline affects the gate only).
func checkFailOnThresholdFindings(findings []scanner.Finding) error {
	return scanGate(findings, 0, scanFailOnSource(false))
}
