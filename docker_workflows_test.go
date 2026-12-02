package aguara_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The release image job in docker.yml only runs on a release tag.
// docker-dry-run.yml rehearses it on pull requests without pushing or
// signing. These tests keep the rehearsal faithful (same pinned actions,
// same build configuration) and keep it unable to publish.

const (
	releaseImageWorkflow = ".github/workflows/docker.yml"
	dryRunImageWorkflow  = ".github/workflows/docker-dry-run.yml"
)

type ghWorkflow struct {
	On          map[string]yaml.Node `yaml:"on"`
	Permissions map[string]string    `yaml:"permissions"`
	Jobs        map[string]ghJob     `yaml:"jobs"`
}

type ghJob struct {
	Permissions yaml.Node `yaml:"permissions"`
	Steps       []ghStep  `yaml:"steps"`
}

type ghStep struct {
	ID   string            `yaml:"id"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]string `yaml:"with"`
}

// usesLine captures `uses: owner/repo@ref # version` with its version comment.
var usesLine = regexp.MustCompile(`(?m)^\s*(?:-\s+)?uses:\s*([^\s@#]+)@([^\s#]+)\s*(?:#\s*(\S+))?\s*$`)

type workflowFile struct {
	raw  string
	wf   ghWorkflow
	pins map[string][]string // action -> ["ref # version", ...]
}

func loadWorkflow(t *testing.T, rel string) workflowFile {
	t.Helper()
	data, err := os.ReadFile(filepath.FromSlash(rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	var wf ghWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	pins := map[string][]string{}
	for _, m := range usesLine.FindAllStringSubmatch(string(data), -1) {
		pins[m[1]] = append(pins[m[1]], m[2]+" # "+m[3])
	}
	return workflowFile{raw: string(data), wf: wf, pins: pins}
}

// onlyJob returns the workflow's single job.
func (f workflowFile) onlyJob(t *testing.T, rel string) ghJob {
	t.Helper()
	if len(f.wf.Jobs) != 1 {
		t.Fatalf("%s: want exactly one job, got %d", rel, len(f.wf.Jobs))
	}
	for _, job := range f.wf.Jobs {
		return job
	}
	panic("unreachable")
}

func stepUsing(t *testing.T, rel string, job ghJob, action string) ghStep {
	t.Helper()
	var found []ghStep
	for _, s := range job.Steps {
		if strings.HasPrefix(s.Uses, action+"@") {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: want exactly one step using %s, got %d", rel, action, len(found))
	}
	return found[0]
}

func TestDockerDryRunMatchesReleaseImageJob(t *testing.T) {
	release := loadWorkflow(t, releaseImageWorkflow)
	dryRun := loadWorkflow(t, dryRunImageWorkflow)
	releaseJob := release.onlyJob(t, releaseImageWorkflow)
	dryRunJob := dryRun.onlyJob(t, dryRunImageWorkflow)

	// Every action the dry run shares with the release job must be pinned
	// to the same commit and carry the same version comment.
	for _, action := range []string{
		"actions/checkout",
		"docker/setup-qemu-action",
		"docker/setup-buildx-action",
		"docker/metadata-action",
		"docker/build-push-action",
	} {
		rp, dp := release.pins[action], dryRun.pins[action]
		if len(rp) != 1 || len(dp) != 1 {
			t.Errorf("%s: want one pin in each workflow, release=%v dry run=%v", action, rp, dp)
			continue
		}
		if rp[0] != dp[0] {
			t.Errorf("%s: release pins %q, dry run pins %q", action, rp[0], dp[0])
		}
	}

	// Builder setup takes the same inputs (none today).
	for _, action := range []string{"docker/setup-qemu-action", "docker/setup-buildx-action"} {
		r := stepUsing(t, releaseImageWorkflow, releaseJob, action).With
		d := stepUsing(t, dryRunImageWorkflow, dryRunJob, action).With
		if !equalWith(r, d) {
			t.Errorf("%s inputs differ: release=%v dry run=%v", action, r, d)
		}
	}

	// Metadata: same images and tag rules. The dry run reads a simulated
	// tag from the local checkout (context: git) instead of the event.
	releaseMeta := stepUsing(t, releaseImageWorkflow, releaseJob, "docker/metadata-action")
	dryRunMeta := stepUsing(t, dryRunImageWorkflow, dryRunJob, "docker/metadata-action")
	if releaseMeta.ID != "meta" || dryRunMeta.ID != "meta" {
		t.Errorf("metadata step ids: release=%q dry run=%q, want meta", releaseMeta.ID, dryRunMeta.ID)
	}
	if got := dryRunMeta.With["context"]; got != "git" {
		t.Errorf("dry run metadata context = %q, want git", got)
	}
	if _, ok := releaseMeta.With["context"]; ok {
		t.Errorf("release metadata step sets context; the dry run no longer mirrors it")
	}
	if !equalWith(releaseMeta.With, without(dryRunMeta.With, "context")) {
		t.Errorf("metadata inputs differ: release=%v dry run=%v", releaseMeta.With, dryRunMeta.With)
	}

	// Build: everything but the destination is identical.
	releaseBuild := stepUsing(t, releaseImageWorkflow, releaseJob, "docker/build-push-action")
	dryRunBuild := stepUsing(t, dryRunImageWorkflow, dryRunJob, "docker/build-push-action")
	if releaseBuild.ID != "build" || dryRunBuild.ID != "build" {
		t.Errorf("build step ids: release=%q dry run=%q, want build", releaseBuild.ID, dryRunBuild.ID)
	}
	if releaseBuild.With["push"] != "true" {
		t.Errorf("release build push = %q, want true", releaseBuild.With["push"])
	}
	if dryRunBuild.With["push"] != "false" {
		t.Errorf("dry run build push = %q, want false", dryRunBuild.With["push"])
	}
	if !strings.HasPrefix(dryRunBuild.With["outputs"], "type=oci,") {
		t.Errorf("dry run build outputs = %q, want an OCI layout", dryRunBuild.With["outputs"])
	}
	if _, ok := releaseBuild.With["outputs"]; ok {
		t.Errorf("release build sets outputs; the dry run no longer mirrors it")
	}
	for _, key := range []string{"context", "platforms", "build-args", "sbom", "provenance", "tags", "labels"} {
		if releaseBuild.With[key] == "" {
			t.Errorf("release build input %s is empty", key)
		}
	}
	if !equalWith(without(releaseBuild.With, "push"), without(dryRunBuild.With, "push", "outputs")) {
		t.Errorf("build inputs differ:\nrelease: %v\ndry run: %v", releaseBuild.With, dryRunBuild.With)
	}
}

func TestDockerDryRunCannotPublish(t *testing.T) {
	dryRun := loadWorkflow(t, dryRunImageWorkflow)
	job := dryRun.onlyJob(t, dryRunImageWorkflow)

	var triggers []string
	for name := range dryRun.wf.On {
		triggers = append(triggers, name)
	}
	sort.Strings(triggers)
	if strings.Join(triggers, ",") != "pull_request,workflow_dispatch" {
		t.Errorf("dry run triggers = %v, want pull_request and workflow_dispatch only", triggers)
	}
	if len(dryRun.wf.Permissions) != 1 || dryRun.wf.Permissions["contents"] != "read" {
		t.Errorf("dry run permissions = %v, want contents: read only", dryRun.wf.Permissions)
	}
	if !job.Permissions.IsZero() {
		t.Errorf("dry run job overrides the workflow permissions")
	}
	if regexp.MustCompile(`\$\{\{\s*secrets\.`).MatchString(dryRun.raw) {
		t.Errorf("dry run reads a secret")
	}
	for _, s := range job.Steps {
		for _, action := range []string{"docker/login-action", "sigstore/cosign-installer"} {
			if strings.HasPrefix(s.Uses, action+"@") {
				t.Errorf("dry run uses %s", action)
			}
		}
		for _, cmd := range []string{"cosign", "docker login", "docker push", "--push", "imagetools create"} {
			if strings.Contains(s.Run, cmd) {
				t.Errorf("dry run step runs %q", cmd)
			}
		}
	}
}

func equalWith(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func without(m map[string]string, keys ...string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	for _, k := range keys {
		delete(out, k)
	}
	return out
}
