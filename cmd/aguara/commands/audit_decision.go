package commands

import (
	"encoding/json"
	"io"

	"github.com/garagon/aguara/internal/output"
)

// The decision deliberately has no input text, paths, rule IDs or commands.
// Project content can itself be a prompt. Only project-independent fields
// and counts from the completed audit belong in this view.
type auditDecision struct {
	*output.ReportHeader
	ReportType string `json:"report_type"`
	Complete   bool   `json:"complete"`
	ExitCode   int    `json:"exit_code"`
	Triage     struct {
		Decision            string `json:"decision"`
		ReviewFindings      int    `json:"review_findings"`
		ContextObservations int    `json:"context_observations"`
	} `json:"triage"`
	ActionPlan struct {
		TrustState             string   `json:"trust_state"`
		CanInstallDependencies bool     `json:"can_install_dependencies"`
		CanExecuteProjectCode  bool     `json:"can_execute_project_code"`
		CanRunCI               bool     `json:"can_run_ci"`
		CanUseRepoAgentConfig  bool     `json:"can_use_repo_agent_config"`
		CanEditFiles           bool     `json:"can_edit_files"`
		CanExplainFindings     bool     `json:"can_explain_findings"`
		Priority               []string `json:"priority"`
	} `json:"action_plan"`
	Coverage struct {
		FilesScanned int `json:"files_scanned"`
		PackagesRead int `json:"packages_read"`
	} `json:"coverage"`
}

func writeAuditDecision(r *AuditResult, runErr error) error {
	d := auditDecision{
		ReportHeader: reportHeader(r.rules),
		ReportType:   "audit_decision",
		Complete:     r.Complete,
		ExitCode:     exitCodeFor(runErr),
	}
	d.Triage.Decision = r.Triage.Decision
	d.Triage.ReviewFindings = r.Triage.ReviewFindings
	d.Triage.ContextObservations = r.Triage.ContextObservations
	d.ActionPlan.TrustState = r.Plan.TrustState
	d.ActionPlan.CanInstallDependencies = r.Plan.CanInstallDependencies
	d.ActionPlan.CanExecuteProjectCode = r.Plan.CanExecuteProjectCode
	d.ActionPlan.CanRunCI = r.Plan.CanRunCI
	d.ActionPlan.CanUseRepoAgentConfig = r.Plan.CanUseRepoAgentConfig
	d.ActionPlan.CanEditFiles = r.Plan.CanEditFiles
	d.ActionPlan.CanExplainFindings = r.Plan.CanExplainFindings
	d.ActionPlan.Priority = append([]string{}, r.Plan.Priority...)
	d.Coverage.FilesScanned = r.Coverage.FilesScanned
	d.Coverage.PackagesRead = r.Check.PackagesRead
	return writeReport(func(w io.Writer) error {
		return json.NewEncoder(w).Encode(d)
	})
}
