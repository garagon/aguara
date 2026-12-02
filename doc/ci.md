# CI and Automation

This guide covers running Aguara as a gate: failure thresholds, exit codes, baselines for existing projects, the GitHub Action, the workflow and commit hook that `aguara init` writes, and the pre-commit framework hooks. Read it when you add Aguara to a pipeline or a commit workflow. Back to the [README](../README.md); related guides: [Scanning content](scanning.md#project-policy-and-the-trust-boundary) for the trust boundary, [Reports and integrations](output.md) for SARIF and JSON, and [Configuration](configuration.md).

This guide describes the `main` branch. A section or passage that starts with *Coming in the next release.* is not in v0.29.0, the latest release; the changelog lists the changes since then under [Unreleased](../CHANGELOG.md#unreleased), and `aguara <command> --help` shows what your installed version supports.

## Run the audit before anything else

Run the audit **before** dependency installation or project commands:

```bash
aguara audit . --ci
```

`audit --ci` fails on critical findings by default. `scan --ci` uses a high-or-above threshold instead. Review the threshold for the command you integrate; they are not interchangeable.

A CI gate should not let the repository under review decide what it sees. `--ci` disables color and ignores project-owned policy, and on `scan` it sets `--fail-on high` unless `--fail-on` is given. Pass `--project-policy trust` only when the policy files are owned by the pipeline, not by the change being checked, and `--project-policy ignore` to skip a `.aguara.yml` `fail_on` too. [Project policy and the trust boundary](scanning.md#project-policy-and-the-trust-boundary) explains which runs apply project policy, including `scan` without `--ci` in a detected CI environment.

## Failure thresholds

*Coming in the next release.* `--fail-on` takes the same five levels on `scan`, `check` and `audit`: `critical`, `high`, `medium`, `low` and `info`. Package findings are CRITICAL, WARNING or INFO; against a threshold, CRITICAL counts as critical, WARNING as high and INFO as info, so `audit --fail-on medium` gates on MEDIUM content findings and on every WARNING or CRITICAL package finding. `warning` is still accepted as an alias of `high`, which is exactly what it meant for `check` and `audit`, so existing gates behave as before. `scan` and `.aguara.yml` `fail_on` now accept it too; v0.29.0 rejected it with exit code 2. `--ci` keeps its meaning on each command.

*Coming in the next release.* `audit --fail-on-decision review` (or `stop`) exits 1 when the triage decision is at least that restrictive, for pipelines and agents that act on the audit decision rather than on severities. It can be combined with `--fail-on`.

*Coming in the next release.* When a gate trips, the error names the findings at or above the threshold, where the threshold came from (`--fail-on`, `--ci` or a `fail_on` in `.aguara.yml`) and how many baselined findings were not counted. For example:

```text
Error: findings exceed severity threshold: 1 package finding (1 CRITICAL) at or above CRITICAL; threshold critical from --ci
```

## Exit codes

| Exit code | Meaning |
|---|---|
| 0 | The command completed and no gate tripped. Findings can still be present. |
| 1 | A gate tripped: `--fail-on`, `--ci` or an applied `fail_on`. |
| 2 | The command failed or was used incorrectly: an invalid flag or value, an unreadable target, or an incomplete scan or package check. Never treat it as a pass; a crossed gate does not change the exit code to 1. |

*Coming in the next release.* `audit --fail-on-decision` also exits 1. Exit code 2 also covers invalid rule configuration and `--fail-on-empty` with nothing scanned, and an incomplete run still writes its report (see [Incomplete results](output.md#incomplete-results)). Each command's `--help` lists its exit codes.

*Coming in the next release.* A scan that matches no files reports that nothing was scanned and exits 0. Add `--fail-on-empty` to a `scan` gate so a mistyped path or an empty change set fails the step with exit code 2 instead.

## Baselines for existing projects

To introduce a gate in an existing project, record and review a baseline:

```bash
aguara audit . --write-baseline .aguara-baseline.json
aguara audit . --ci --baseline .aguara-baseline.json
```

Baseline-matched content findings remain visible but do not fail the gate. New findings are evaluated against the selected threshold. Compromised-package findings are not baselineable, and sensitive findings are omitted when writing a baseline. A missing or malformed baseline returns an error. Treat baseline changes as security decisions during review. `scan` takes the same `--write-baseline` and `--baseline` flags.

## GitHub Action

The Action runs a content scan, not the combined package audit. Pin both the Action and its binary:

```yaml
- uses: garagon/aguara@v0.29.0
  with:
    path: .
    fail-on: high
    version: v0.29.0
```

The default SARIF upload needs `security-events: write`. See [`action.yml`](../action.yml) for inputs; use the CLI audit in a separate CI step when you also need package-intelligence checks. The Action passes `--project-policy ignore`, so the scanned repository's policy files are not applied.

*Coming in the next release.* A scan that exits with code 2 (for example an incomplete scan) fails the step with an error annotation, and its partial SARIF is not uploaded, so Code Scanning does not close alerts for files that were not evaluated. SARIF locations are relative to the repository root even when `path` points below it, and the `sarif-category` input keeps several Aguara uploads in one workflow apart, for example one per package directory. Leave it empty to keep alerts in the existing analysis.

The Action writes its report to `aguara-results.sarif` in the working directory by default. When a later step scans the checkout again, set `output: ${{ runner.temp }}/aguara-results.sarif`: a scan reads a report left in the target as a JSON file, so a finding a Markdown fence lowers in its source would come back at full severity. The Action does not apply project policy, so it never skips a file at that path (see [Report files in the target](scanning.md#report-files-in-the-target)).

## Scaffolded workflow

`aguara init` writes `.aguara.yml`, `.aguaraignore` and `.github/workflows/aguara.yml`, and never overwrites an existing file. `aguara init --ci` writes only the workflow. In v0.29.0 the workflow runs the Action's content scan with `fail-on: high` and comments a summary on pull requests.

*Coming in the next release.* The workflow runs `aguara audit . --ci --project-policy ignore` with the binary the pinned Action installs, uploads the Action's content findings to code scanning, and writes the audit report to the job summary instead of commenting on pull requests. It requests `contents: read`, `security-events: write` and `actions: read`. The upload is skipped for pull requests from forks, which cannot write to code scanning, and when the repository variable `AGUARA_UPLOAD_SARIF` is `false`, for example in a private repository without code scanning; a failed upload does not fail the job. The SARIF file and the audit report are written to `$RUNNER_TEMP`, not into the checkout the audit scans. When the Action's scan is incomplete (exit code 2) its SARIF is not uploaded and the step fails, and the audit still runs, so the job summary says what was not evaluated and the job fails. The scaffolded `.aguara.yml` no longer includes a `paths` example, a key that never had an effect; a file that still sets it gets a notice saying so on each local scan.

## Commit hooks

`aguara init --hook` writes a git pre-commit hook that blocks the commit on HIGH or CRITICAL findings; `git commit --no-verify` skips it once. In v0.29.0 the hook is `.git/hooks/pre-commit` and runs `aguara scan . --fail-on high` over the whole work tree.

*Coming in the next release.* The hook is written into the hooks directory git uses, including in a linked worktree; with a global `core.hooksPath`, that directory serves every repository that uses it, so the hook runs for all of them. It scans the staged version of added, copied, modified, renamed and type-changed files, which is what the commit will contain. It does not use `scan --changed`, which reads the work tree copy of changed and untracked files. It sees only the staged files, so cross-file checks do not see helpers or other files the commit leaves unchanged.

Commit hooks, this one and the pre-commit framework hooks below, apply the committer's own `.aguara.yml` and `.aguaraignore`, as a local `aguara scan .` does. They help the author; the enforcement point is CI with `--project-policy ignore`, which `audit`, `scan --ci`, the GitHub Action and the scaffolded workflow use.

### pre-commit framework

*Coming in the next release.*

For the [pre-commit](https://pre-commit.com) framework, the repository provides [`.pre-commit-hooks.yaml`](../.pre-commit-hooks.yaml) with two hooks: `aguara` builds the scanner at the pinned revision (Go 1.26 or later), and `aguara-system` runs the `aguara` already on your `PATH`.

```yaml
repos:
  - repo: https://github.com/garagon/aguara
    rev: <a commit or a release after v0.29.0>
    hooks:
      - id: aguara
```

Both run `aguara scan --root . --fail-on high --` with the file names pre-commit passes, as one scan rooted at the repository root. The final `--` keeps a file name that starts with a dash from being read as a flag; keep it last if you override `args`. pre-commit splits very long file lists into several runs; cross-file checks then see only the files of the same run. In a detected CI environment the hooks do not apply the project's policy.
