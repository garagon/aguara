// Package commands implements the Cobra CLI for aguara: scan, init,
// list-rules, explain, and version subcommands.
package commands

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/garagon/aguara/internal/output"
)

var (
	flagSeverity      string
	flagFormat        string
	flagOutput        string
	flagWorkers       int
	flagRules         []string
	flagNoColor       bool
	flagDisableRules  []string
	flagNoUpdateCheck bool
)

// Help groups: every command declares one of these as its GroupID so
// `aguara --help` reads as workflows instead of an alphabetical list.
const (
	groupScan  = "scan"
	groupRules = "rules"
	groupSetup = "setup"
)

var rootCmd = &cobra.Command{
	Use:   "aguara",
	Short: "Local, offline scanner for dependencies, agent skills and CI workflows",
	Long: `Check a project before you install dependencies or let an agent run it.

Start with 'aguara audit .'. Aguara checks for known malicious packages
and reviews files, skills, MCP settings and CI workflows without running
project code. Scans stay local. Only 'update', --fresh and the release
check in 'version' use the network.`,
	Example: `  aguara audit .                 Decide what to review before running code
  aguara audit . --format agent  Read the decision and action flags as JSON
  aguara inventory .             See which tools the project configures
  aguara scan ./skills           Review skills and instructions
  aguara check .                 Check dependencies for known threats
  aguara explain CRED_001        Understand a finding and how to fix it`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if err := validateFormatFlag(cmd); err != nil {
			// The message lists the supported formats; the usage block
			// would only bury it, and some commands printed it while
			// others (SilenceUsage) did not.
			cmd.SilenceUsage = true
			return err
		}
		resolveColorMode()
		return nil
	},
	PersistentPostRun: func(cmd *cobra.Command, args []string) {
		checkPathHint()
	},
}

// resolveColorMode disables color before any command runs when the
// destination cannot render it: NO_COLOR set (https://no-color.org),
// --output redirecting to a file, or stdout not attached to an
// interactive terminal (pipes, CI logs, shell redirection). --no-color
// stays the explicit override; per-command --ci handling may still
// disable color afterwards.
func resolveColorMode() {
	if flagNoColor {
		return
	}
	if os.Getenv("NO_COLOR") != "" || flagOutput != "" || !output.IsTerminal(os.Stdout) {
		flagNoColor = true
	}
}

func init() {
	rootCmd.Version = Version
	rootCmd.AddGroup(
		&cobra.Group{ID: groupScan, Title: "Scan & audit:"},
		&cobra.Group{ID: groupRules, Title: "Rules & threat intel:"},
		&cobra.Group{ID: groupSetup, Title: "Setup:"},
	)
	rootCmd.SetHelpCommandGroupID(groupSetup)
	rootCmd.SetCompletionCommandGroupID(groupSetup)
	// Only opt-outs that every command satisfies stay global: a command
	// that prints no color or never checks for updates already honors
	// them, and wrappers pass them unconditionally (the GitHub Action,
	// the release smoke tests). Output and analysis flags are registered
	// per command in flags.go so an ignored flag is rejected instead.
	rootCmd.PersistentFlags().BoolVar(&flagNoColor, "no-color", false, "Disable colored output")
	rootCmd.PersistentFlags().BoolVar(&flagNoUpdateCheck, "no-update-check", false, "Disable the release update check")
	rootCmd.SetFlagErrorFunc(scopedFlagError)
}

// Execute runs the root command.
func Execute() error {
	if os.Getenv("AGUARA_NO_UPDATE_CHECK") == "1" || isCI() {
		flagNoUpdateCheck = true
	}
	return rootCmd.Execute()
}

// isCI reports whether aguara is running inside a recognized CI environment.
// In CI the update check is a net-egress side effect with no user to notify,
// so it is silently suppressed. Local invocations still get the notice unless
// the user opts out with --no-update-check or AGUARA_NO_UPDATE_CHECK=1.
func isCI() bool {
	return detectedCIVar() != ""
}

// detectedCIVar returns the name of the first recognized CI environment
// variable that is set, or "" outside CI. scan uses it to resolve
// --project-policy auto to ignore, so a repository under review in CI
// cannot suppress its own findings, and names the variable in its notice
// so a developer with CI exported locally can see why.
//
// The ci env var is the de-facto standard and covers GitHub Actions, GitLab,
// CircleCI, Travis, Buildkite, Bitbucket Pipelines, Drone, Woodpecker, and
// most others. The explicit names are a fallback for runners that leave CI
// unset (Jenkins historically, TeamCity).
func detectedCIVar() string {
	if v := os.Getenv("CI"); v != "" && v != "false" && v != "0" {
		return "CI"
	}
	for _, k := range ciFallbackVars {
		if os.Getenv(k) != "" {
			return k
		}
	}
	return ""
}

var ciFallbackVars = [...]string{
	"GITHUB_ACTIONS",
	"GITLAB_CI",
	"CIRCLECI",
	"BUILDKITE",
	"JENKINS_URL",
	"TEAMCITY_VERSION",
	"TRAVIS",
}
