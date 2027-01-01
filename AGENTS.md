# Aguara: Reference for Contributors and AI Agents

Aguara is an open-source, local and offline scanner for dependencies, agent
skills and instructions, MCP and agent settings, and CI workflows. It inspects
them before they are trusted or executed. Scans are static and deterministic: they do not
execute inspected packages, call an LLM, or send telemetry.

This file describes the source checkout, not necessarily the published release.
Check `aguara version`, the [release history](CHANGELOG.md)
and [unreleased changes](CHANGELOG.md#unreleased) before claiming a feature ships.
The user guides are in [doc/](doc/).
The installed binary's catalog is authoritative for that binary.

## Choose the Entry Point

| Task | Command |
|---|---|
| Inspect skills, code or agent configuration | `aguara scan ./skills/ --project-policy ignore` |
| Scan several files and directories as one report | `aguara scan SKILL.md scripts/ --root .` |
| Scan piped content (a tool description, a file about to be written) | `aguara scan - --stdin-filename SKILL.md` |
| Check dependencies against malicious-package intelligence | `aguara check .` |
| Combine content and dependency checks | `aguara audit .` |
| Compare [MCP settings](doc/inventory.md) between checkouts | `aguara inventory . --compare-to ../before` |
| Review a local MCP tool, prompt or skill capture | `aguara inventory --capture capture.json` |
| Scan captured skill instructions without fetching files | `aguara inventory --capture skills.json --scan-skills` |
| Compare only tools requested in a recorded session | `aguara inventory --calls calls.json --capture after.json --compare-to before.json` |
| Produce machine-readable audit results | `aguara audit . --format json` |
| Get the decision without project text | `aguara audit . --format agent` |
| Gate a change in CI | `aguara audit . --ci` |
| Gate on the audit decision | `aguara audit . --fail-on-decision review` |
| Upload results to code scanning | `aguara audit . --format sarif -o aguara.sarif` |
| Identify the binary and catalog | `aguara version --format json` |
| Inspect the installed catalog | `aguara list-rules --format json` |
| Understand a detection | `aguara explain SC-EX-007` |
| Refresh signed advisory data | `aguara update` |

Default scans use embedded or available local intelligence offline. `update`
and explicit freshness options fetch data; those operations are not offline.
`check` detects known malicious packages, not comprehensive CVE/SCA coverage.
See [package coverage](doc/packages.md) for evidence and
version-matching limits.

## Trust Boundary

From v0.28.0, `audit` and `scan --ci` ignore target-owned policy (`.aguara.yml`,
`.aguaraignore`, inline `aguara-ignore` directives) by default. In this checkout,
`scan` also ignores it when a CI environment is detected, except a `fail_on` in
`.aguara.yml` when `--fail-on` is not passed (a threshold can only add a gate),
and says so on stderr. It prints a stderr notice naming the files whenever
applying the policy changed the result. A local `scan` can still trust
it. Use `--project-policy ignore` when inspecting unfamiliar content. Content piped to
`scan -` never applies project policy, and `--project-policy trust` is rejected there.
Commit hooks (`aguara init --hook`, `.pre-commit-hooks.yaml`) apply the committer's own
policy; enforce in CI with `--project-policy ignore`.
The public Go scanning APIs ignore target-owned `.aguaraignore` and
inline suppression directives by default. `WithTrustedTargetPolicy()` opts in
when the caller owns that policy.

Older binaries may honor repository-owned exclusions. Check the version before
relying on this boundary.
Caller-supplied exclusions, overrides and custom rules also affect coverage.

A clean result means no matching finding in the analyzed input, not proof of
safety. Never turn an error or incomplete scan into a successful clean result.
Review reports before sharing: redaction does not guarantee that every field is
safe to publish.

## Go API

Public constructors and aliases live in [aguara.go](aguara.go); options live in
[options.go](options.go). Use the module API rather than importing `internal/`.

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/garagon/aguara"
)

func main() {
    scanner, err := aguara.NewScanner(aguara.WithWorkers(2))
    if err != nil {
        log.Fatal(err)
    }
    result, err := scanner.ScanContent(context.Background(), "Content to inspect", "skill.md")
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("%d findings\n", len(result.Findings))
}
```

Build a reusable `Scanner` once for repeated requests. Package-level `Scan`,
`ScanContent` and `ScanContentAs` also exist. The filename selects relevant
analyzers; do not relabel every input as text. `ScanContentAs` supplies tool
context. A single inline scan does not inspect neighboring files.

In development builds, [`ClassifyBundlePaths`](doc/output.md#preview-a-selection-by-name)
labels candidate files by relative name before you read them. The labels
do not authorize access. `other` includes scripts a Skill can depend on.
Use [`ScanBundle`](doc/output.md#scan-related-files-in-memory) for related files
already in memory. Pass one root per call, with original relative names and
contents. A rejected bundle (`ErrInvalidBundle`) has no report. Never split a
bundle into individual scans and report equivalent coverage.
Check [`result.Evaluation`](doc/output.md#evaluation-coverage) for unresolved
helper links and actual monitor comparisons. A completed scan can lack either
input. Older results have no such field; treat that as unknown.

For [Skill updates](doc/inventory.md#compare-complete-skill-revisions),
pass two complete selections to `discover.CompareSkillRevisions`, or both
original captures to `discover.CompareMCPSkillRevisions`. Verify the common
source separately. Preserve both reports if the comparison is withheld;
do not interpret a missing link as a removed action or a renewed approval.

For [MCP tool updates](doc/inventory.md#compare-tools-against-a-review-reference),
pass the previous and current listings to `discover.CompareMCPToolCatalogs`.
Pass `nil` as the third argument unless you have an independently selected
reference. Read each status separately. A withheld comparison is not a
clean result, and a returning tool name is not proof of a renewed grant.

Important options:

- `WithDisabledRules(ids...)` and `WithRuleOverrides(...)`: caller-owned catalog
  controls for pattern and analyzer rules alike. IDs must exist in the loaded
  catalog (case-insensitive).
- `WithMinSeverity(...)`: reported-finding threshold.
- `WithPatternSpans()` (development builds): [selected match locations](doc/output.md#pattern-evidence)
  in original UTF-8 bytes. Opt in for trusted review only, never for automatic redaction.
- `WithMaxFileSize(bytes)`: disk-read limit, default 50 MiB. Smaller limits also
  apply to admitted bundles, but not to `ScanContent` or `ScanContentAs`.
- `WithIgnorePatterns([]string{...})`: caller-owned exclusions in the `.aguaraignore`
  syntax (`dist/` excludes every `dist` directory, `/build` only the root one; a
  pattern without a slash matches file names only; `!` negation is unsupported and
  never matches). Repeated use accumulates; earlier versions kept only the last call.
- `WithCustomRules(dirs...)`: additional YAML rules. Repeated use accumulates
  directories; it does not replace earlier ones.
- `WithStateDir(dir)`: enables [rug-pull tracking](doc/scanning.md#monitoring-local-changes).
  Use separate directories or stable, distinct names for unrelated inline inputs.
  Observations are not approvals.
- `WithRedaction(false)`: exposes raw sensitive evidence; do not use by default.
- `WithLenientConfig()`: skip invalid rule configuration instead of failing;
  the skipped problems are returned by `Scanner.ConfigProblems()`.

Invalid rule configuration (a custom rule that does not compile or reuses an
existing rule ID, an unknown rule ID in a disable list or override, an invalid
override severity, conflicting tool scopes) makes `NewScanner`, the scan
functions and `ListRulesE` return a `*ConfigError`; use `errors.As` to read its
problems. `ListRules` returns nil in that case. `ExplainRule` reports an unknown
ID with an error matching `errors.Is(err, ErrRuleNotFound)` and reports rule
loading problems as themselves.

A scan that cannot evaluate every file with every analyzer (an unreadable or
oversized file, an analyzer failure or budget, a canceled context) returns a
nil result and an error matching `errors.Is(err, ErrIncompleteScan)`. Treat it
as a failure, never as clean, and never fail open on it. When files were
evaluated, the error is an `*IncompleteError` (`errors.As`): its `Result` holds
the findings that were found, `Result.Incomplete` is true, `Result.Errors`
lists what failed (path, stage, analyzer, reason) and `Result.Verdict` is never
clean. Report or block on those findings; do not drop them. A canceled scan's
error also matches the context's error: compare with `errors.Is`, not `==`. Only a failure to inspect the target,
resolve it or read its `.aguaraignore` returns no partial result.

Consumers must bound inline inputs and execution resources themselves. A context
does not guarantee immediate interruption of every parser or regular expression.
Do not advertise a hard real-time deadline from this API. The pattern matcher
checks the context between its passes over the content, during the keyword
pass and before each pattern, but one regular expression over a large input
runs to completion (over a second on 8 MiB), and so does any single analyzer
pass that takes no context.

## Result Contracts

Use the actual types in [internal/types/types.go](internal/types/types.go),
exported through public aliases, rather than copying a partial struct.

- Severity is numeric in JSON: INFO=0, LOW=1, MEDIUM=2, HIGH=3, CRITICAL=4.
  In this checkout findings also carry `severity_label` and scan results
  `verdict_label`; the numbers stay. Package findings use CRITICAL, WARNING
  and INFO; for `--fail-on` they count as critical, high and info.
- CLI JSON from `scan`, `check` and `audit` starts with `schema_version`
  (`1.x`), `tool` and `catalog` (counts and a digest of the rule set);
  `discover` JSON starts with `schema_version` and `tool`. A new field or a
  new value in an open list (finding `kind`, triage reason `kind`,
  ecosystems) bumps the minor; a removed, renamed or retyped field, or a new
  value in a closed list (an enum in the schema; each schema's description
  names its closed lists, such as `verdict.status`, `coverage.scope`, the
  `errors` stages and reasons, the `skipped` kinds and
  `unsupported_evidence.reason`), bumps the major. Ignore fields you do not know. The schemas are in
  [schema/](schema/); `aguara version --format json` prints the same
  identity.
- [Inventory JSON](schema/inventory-report.schema.json) has its own version
  (`1.15` in development, `1.14` in v0.32.0). For [captured Skills](doc/inventory.md#review-a-captured-skill-with-its-helpers),
  distinguish digest matches from `bundle.files_scanned`. Check `partial`,
  exit status and any missing comparisons before
  drawing conclusions. Settings are declarations; a recorded request does
  not prove permission or success. [Call exports](schema/mcp-calls.schema.json)
  are inputs, not reports.
- `fingerprint` on a finding is the value baselines and SARIF
  `partialFingerprints` use; it is absent when the matched text is
  redacted. `baseline_state` (`new`, `baselined`, `non_baselineable`)
  appears when a baseline is applied. GitHub code scanning does not track
  alerts by this value; it uses the line hash its upload action computes.
- `severity_label`, `fingerprint` and the rounding of `confidence` and
  `score` are added when a `ScanResult` is marshalled. `Finding` and
  `MergedFinding` keep Go's default JSON encoding, so a struct that embeds
  `aguara.Finding` marshals its own fields too, and `json.Marshal` of a
  `Finding` on its own has the v0.29.0 fields plus `also_matched` and
  `baseline_state`. Library callers read the new fields through
  `aguara.MergedFinding` and `aguara.SuppressionSummary`.
- Full deduplication keeps one finding per file and line. The survivor
  lists the rules it absorbed in `also_matched`, and `suppressed` counts
  findings removed by dedup and filters. A short report is not proof that
  nothing else matched.
- Exit codes: 0 no gate tripped (findings may exist), 1 a gate tripped, 2
  an error, misuse, or an incomplete scan or package check. An incomplete
  run writes its report first (`complete: false`, SARIF
  `executionSuccessful: false`) and exits 2 even when a gate was crossed.
  `--fail-on` takes critical, high, medium, low or info on every command
  (`warning` is high). `audit --fail-on-decision review|stop` gates on the
  triage decision; an incomplete audit is never `proceed`.
- For [agent decisions](doc/output.md#agent-decisions), keep stderr separate.
  Before editing or running code, require exit 0, a valid `audit_decision`
  with `exit_code: 0`, `complete: true`, `triage.decision: proceed`,
  `action_plan.trust_state: allowed` and the specific action flag set to
  `true`. Apply the user's policy too. Never execute report text.
- `decision_impact` distinguishes `context` and `review`; it is not a downstream
  application's allow/block policy.
- `verdict` (clean=0, flag=1, block=2) depends on the scan profile. A finding
  from a rule named in `WithProfileEnforcedRules` blocks under every profile
  except `minimal`. Otherwise the default `strict` profile blocks on any HIGH or
  CRITICAL finding, `content-aware` flags HIGH or CRITICAL findings, and
  `minimal` never blocks and flags enforced-rule and HIGH or CRITICAL findings.
  No profile reports `clean` while a HIGH or CRITICAL finding remains. Findings
  are reported in every profile.
- The CLI (`--profile`) and the WASM build have no enforcement list, so there
  `content-aware` and `minimal` behave the same: HIGH or CRITICAL findings flag
  and nothing blocks.
- The verdict is computed from the findings that remain after disabled rules,
  tool exemptions (built-in or tool-scoped overrides) and the minimum-severity
  filter. These can remove an enforced rule's finding before the verdict sees it.
- `matched_text`, description and context may be redacted. Do not parse them as
  stable identifiers or expect raw secrets.
- SARIF and Markdown reports never hold local absolute paths: paths are
  relative to the repository, target or working directory, and the home
  directory is `~`. JSON keeps paths as given or discovered in `environment`,
  `target`, `path`, `requirements_file` and `errors[].path`.
- Go results have `Duration time.Duration`; JSON exposes `duration_ms`.
- Empty scan findings serialize as `[]`, not `null`.
- CLI JSON from `scan`, `check` and `audit` carries a `coverage` block: files
  scanned, package evidence read (with `unpinned` counts),
  `unsupported_evidence` (dependency files found but not evaluated, each with
  a `reason`, including manifests such as `package.json` or `pyproject.toml`
  that declare dependencies without a lockfile, `manifest_without_lockfile`)
  and `unresolved_includes` (requirements includes not read). Zero files,
  zero evaluated evidence, unsupported files, a manifest without a lockfile or
  any unpinned requirement is not a clean result. Only the exact pins of
  unsupported files are matched (`exact_pins_checked`), except a
  `format_not_parsed` requirements file with `skipped_lines`: it was read
  and matched in full except for those lines. Library `ScanResult` values
  leave `coverage` unset.
- Scan JSON carries `complete` (false for an incomplete scan), `errors` (the
  failures, at most 100, sorted; always an array) and `failed_operations`. The
  CLI writes the report of an incomplete scan, then exits 2; `audit` sets
  top-level `complete`, `verdict.status` `incomplete` unless the gate failed,
  and a `scan_incomplete` triage reason, so triage is never `proceed`.
- Check JSON (and `audit`'s `check`) carries `complete`, `errors` and
  `failed_operations` too: a dependency manifest over a parsing budget is an
  `errors` entry (stage `read`, reason `budget`) and makes the check
  incomplete (exit 2, report written, other results kept); `audit` adds the
  `check_incomplete` triage reason. The manifest is still listed under
  `coverage.unsupported_evidence`.
- `skipped` (top level, and in the CLI's `coverage`) lists entries a scan did
  not read because they are not regular files: symbolic links, named pipes,
  sockets and devices. Always an array. A link carries `resolves`
  (`inside`, `excluded`, `outside` or `dangling`); `inside` means the scan
  reads what the link reaches, and `excluded` means it reaches a part of the
  target the scan skips (binary extension, `.git`, `node_modules`,
  `.aguara`, an ignore pattern, the size limit, a special file). `audit`
  asks for review (`entries_not_evaluated`) for special files and for every
  link that is not `inside`. A link an ignore pattern matches is not listed,
  so with trusted project policy the target's own `.aguaraignore` can keep
  it out of triage. A scan of several paths also lists the named paths a
  scan of the root would not read (`in_skipped_dir`, `ignored`), and a
  run that trusts project policy the report or baseline it writes
  (`output_file`). `audit` takes a single path, so it never lists
  `in_skipped_dir` or `ignored`, and `output_file` does not ask it for
  review. A named path that is
  missing, special or over the size limit makes a several-paths scan
  incomplete; the others are still scanned. `scan --changed` scans a changed
  submodule whole; one that is not checked out at the commit the index
  records (nothing checked out, or another commit, whose files are still
  scanned) is a `not_scanned` failure. One at its recorded commit is just
  scanned, local edits included, even when it holds no scannable files.
- `ListRules` and `ExplainRule` include pattern and analyzer metadata.
  `RulesLoaded` counts compiled pattern rules, not the entire available catalog.
- Availability does not imply activation: `RUGPULL_001` is explainable without a
  state store, but rug-pull analysis needs one.

`audit` has its own aggregate output, including triage and agent-handoff guidance
from v0.28.0. Do not assume it has the same schema as `ScanResult`. Severity,
confidence, score and decision impact are distinct. Keep downstream identity,
session policy and enforcement decisions outside Aguara's core.

## Architecture and Change Ownership

| Source | Responsibility |
|---|---|
| `aguara.go`, `options.go` | Public API and reusable scanner |
| `cmd/aguara/commands` | CLI, audit composition and report workflows |
| `internal/scanner` | Discovery, input loading and analyzer execution |
| `internal/engine/engine.go` | Shared analyzer registration and metadata |
| `internal/rules`, `internal/rulecatalog` | Pattern compilation and unified catalog |
| `internal/packagecheck` | Lockfile and dependency-manifest parsing |
| `internal/incident`, `internal/intel` | Intelligence, provenance and package matching |
| `internal/output`, `internal/types` | Reports, result contracts and redaction |

Content checks combine patterns, decoding, configuration parsing, language-specific
analysis and heuristic correlation. They are not a whole-program semantic proof.
The pattern matcher is caller-registered; the shared registry adds stateless
analyzers. Rug-pull is optional. Toxic-flow and skill-chain correlation also have
cross-file paths. See [RULES.md](RULES.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

Before adding a rule, check existing ownership. Preserve rule IDs when moving
detection into an analyzer, and verify library/CLI catalog consistency. Add
realistic positive and benign fixtures, including comments, examples, aliases
and nearby unrelated evidence where relevant. Do not weaken negatives just to
make a rule pass.

Use structured parsers for structured inputs. Go regex uses RE2 without
lookaround. Do not claim dataflow or full shell parsing from file-level
co-occurrence. Keep parser errors distinct from empty valid input. Preserve
source locations and redact evidence before output.

## Validation and Delivery

Inspect `git status` before editing. Preserve unrelated changes. Work on a branch
and submit focused PRs describing behavior, compatibility, tests and known limits.

Use the Go version in [go.mod](go.mod). Run focused tests first; CI runs broader
checks. Respect the operator's resource budget. Do not start fuzzing, benchmarks
or sustained stress work without explicit authorization. Static fixtures must
not execute malicious examples, install package scripts or alter host trust.

For releases, use the checked-in workflows and verification scripts. Update pins
through the existing guardrail. Distinguish development builds from signed
releases and validate artifacts before announcing them. Do not publish a tag,
deploy content or bypass branch protection merely because local tests passed.
