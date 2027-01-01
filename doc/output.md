# Reports and Integrations

This guide covers the report formats (terminal, JSON, SARIF and Markdown), the JSON contract and schemas, what a report says about coverage and incomplete runs, and the Go library. Read it when another tool, a pipeline or an agent consumes Aguara's results. Back to the [README](../README.md); related guides: [CI and automation](ci.md) for exit codes and gates, and [Scanning content](scanning.md). [AGENTS.md](../AGENTS.md) summarizes the same contracts for contributors and AI agents.

This guide covers Aguara v0.32.0. For other versions, check the [changelog](../CHANGELOG.md) and `aguara <command> --help`.

## Formats

`scan`, `check` and `audit` offer terminal, JSON, SARIF and Markdown output; `audit` reports its package check and content scan together. Use SARIF for GitHub Code Scanning; other SAST services may require a different schema.

```bash
aguara audit . --format json -o aguara.json
aguara scan . --format sarif -o aguara.sarif
aguara scan . --format markdown
```

A `--format` value a command cannot render is rejected with exit code 2, and `-o` writes the selected format, terminal included, to the file without color. Flags such as `--severity`, `--rules`, `--disable-rule` and `--workers` are accepted only by the commands they affect; `aguara <command> --help` lists them.

## Agent decisions

Give a coding agent the decision without
copying the project's instructions or findings into its context:

```bash
aguara audit . --format agent
```

Only `audit` accepts this format. It runs the same checks and writes one
[JSON object](../schema/audit-decision.schema.json) to stdout, or to `-o`.
The record contains the build and catalog, completion and exit status,
triage, action flags, reason codes and counts. It omits paths, package
names, matched text, rule names and suggested commands. Keep stderr separate:
diagnostics and the evidence in `--format json` can contain untrusted text.

For example, a manifest without a lockfile can produce this result (excerpt):

```json
{
  "report_type": "audit_decision",
  "complete": true,
  "exit_code": 0,
  "triage": { "decision": "review", "review_findings": 0, "context_observations": 0 },
  "action_plan": {
    "trust_state": "review_only",
    "can_install_dependencies": false,
    "can_edit_files": false,
    "priority": ["manifest_without_lockfile"]
  }
}
```

The checks finished, but the versions that would be installed are unknown.
Request review instead of running the install. `--fail-on-decision review`
makes either `review` or `stop` exit 1. Incomplete audits exit 2 even when
a gate also tripped.

Use a trusted binary and trusted arguments. Parse the report as data:

1. Require a successful process exit, a valid `audit_decision` report with a supported schema version, `exit_code: 0` and `complete: true`. A missing or malformed report is not a pass.
2. Before changing the project or running code, require `triage.decision: proceed`, `action_plan.trust_state: allowed` and the specific action flag set to `true`. For example, check `can_install_dependencies` for an install. Never execute reason codes or findings as commands.
3. Apply your own approval policy. These flags describe the audit's recommendation, not authorization. With `review_only` or `blocked` the agent can explain the risk and propose a patch without editing the project.

`audit` ignores project-owned policy by default. Only supply a reviewed
`--baseline`. The compact format rejects `--write-baseline`: accepting
findings is a separate decision. Use `--format json` for the full evidence.

## JSON reports

JSON findings carry a numeric `severity`: 0 INFO, 1 LOW, 2 MEDIUM, 3 HIGH, 4 CRITICAL. `audit` has its own aggregate report, with the `check` and `scan` results, the `verdict`, and the `triage`, `agent_handoff` and `action_plan` guidance described in [Getting started](getting-started.md#read-the-report). Do not assume it has the same schema as a scan result.

In JSON reports, `environment`, `target`, `path`, `requirements_file` and `errors[].path` hold paths as given or discovered, absolute when the invocation was.

### Versioned reports

JSON reports from `scan`, `check` and `audit` start with `schema_version`, `tool` (name, version and commit) and `catalog` (detection, pattern rule and analyzer rule counts, and a `sha256:` digest that changes whenever the rule set does). Development builds after v0.32.0 use schema `1.2` for `scan` and full `audit` JSON. The `check` and compact decision reports remain at `1.0`. `aguara version --format json` prints the same identity, and `discover --format json` starts with `schema_version` and `tool`.

Additive changes (a new field, or a new value in a list the schema marks as open, such as a finding `kind`) bump the minor version. Removing, renaming or retyping a field, or a new value in a closed list, bumps the major version. Each schema names its own closed lists: `severity_label`, `baseline_state`, `decision_impact`, `verdict_label`, `verdict.status`, `coverage.scope`, `evaluation.cross_file.status`, `evaluation.history.status`, the `errors` stages and reasons, the `skipped` kinds and `resolves`, `unsupported_evidence.reason`, package finding `severity`, `intel.mode`, the triage `decision` and reason `severity`, `agent_handoff.status`, `action_plan.trust_state` and `tool.name`. Accept any `1.x` report and ignore fields you do not know.

Findings keep the numeric `severity` and add `severity_label`, a `fingerprint` (the baseline and SARIF value, absent for findings whose matched text is redacted) and, when a baseline is applied, `baseline_state` (`new`, `baselined` or `non_baselineable`). Scan results add `verdict_label`. Confidence is rounded to 4 decimal places and scores to 2. Package findings add `kind`, `ecosystem`, `package` and `version`, and every finding that matched an advisory lists it in `advisory_ids`.

JSON Schema files for the scan, check, audit and discover reports are in [schema/](../schema/); the test suite validates real command output against them, complete and incomplete, and fails on any field they do not describe.

### Inventory reports

`aguara inventory --format json` writes an [inventory report](../schema/inventory-report.schema.json)
with its own `schema_version` (`1.14` in v0.32.0, `1.15` in development builds).
The opt-in [Skill bundle review](inventory.md#review-a-captured-skill-with-its-helpers)
adds `instructions.skills[].bundle`. Read `scope` to identify the inputs.
Check `partial` and the process exit status before using the result. A change
alone exits 0. A partial report exits 2 and can still include usable entries.
Even a complete report can explain why two observations were not comparable.

The [call export](../schema/mcp-calls.schema.json) supplied to `--calls`
uses `version: 1`. Upgrade readers before exporters start including
[`retry_of` links](inventory.md#linking-retries) or
[`task_status` events](inventory.md#including-task-states).
Readers without support for these fields reject the export.

### Findings on the same line

Findings reported on the same file and line are merged into the most severe one. The surviving finding lists the others in `also_matched` (rule ID, severity and category, never their matched text), the terminal and Markdown reports show `+N more on this line`, and `suppressed` counts the findings removed by deduplication, the minimum severity, disabled rules, tool exemptions and inline directives, and the files excluded by ignore patterns.

## What a report covers

JSON reports from `scan`, `check` and `audit` include a `coverage` block stating what was evaluated: files scanned, package evidence read per ecosystem and source (with an `unpinned` count where entries have no exact version), `unsupported_evidence`, dependency files that were found but that Aguara did not evaluate (for example `deno.lock`, `gems.locked`, `Podfile.lock`, a `dev-requirements.txt` that no discovered requirements file includes, or a `package.json` without a lockfile), each with a `reason`, and `unresolved_includes`, requirements includes that were not read. Only the exact pins of unsupported files were checked (`exact_pins_checked`). Read the coverage before treating an empty result as clean. [Checking packages](packages.md#files-that-are-not-evaluated) explains each `reason`.

`scan` and `audit` also list the entries they did not read, such as symbolic links and named pipes, under `skipped` and `coverage.skipped`; see [Entries a scan does not read](scanning.md#entries-a-scan-does-not-read).

## Incomplete results

A scan that cannot evaluate everything is incomplete and exits with code 2, whatever `--fail-on` says: a file that cannot be read or exceeds the size limit, an analyzer that fails or exceeds its budget on a file, or an interrupted run. A package check that cannot read a dependency file also exits 2.

### Reports of incomplete runs

The report is still written, in every format and to `-o`:

- the findings from everything that was evaluated are kept;
- the terminal and Markdown reports open with a "SCAN INCOMPLETE" notice;
- JSON has `"complete": false` and lists what failed under `errors` (with `failed_operations` counting all of them);
- SARIF marks the invocation `executionSuccessful: false` with one notification per failure.

The verdict of an incomplete result is never `clean`. No baseline is written and no rug-pull state is saved from an incomplete scan. `audit` reports the same way, with `"complete": false`, `verdict.status` `incomplete` (unless a `--fail-on` or `--fail-on-decision` gate was crossed, which reports `fail`) and a `scan_incomplete` triage reason, so triage is never `proceed`. An incomplete `scan`, `check` or `audit` exits 2 even when a gate was crossed or `--fail-on-decision` was not.

`check` is incomplete the same way when a dependency manifest it found exceeds a parsing budget (see [Input limits](packages.md#input-limits)): the manifest is still listed under `coverage.unsupported_evidence` with its dependencies unknown, every other result is kept, JSON has `"complete": false` and the file under `errors` (reason `budget`, with `failed_operations`), the terminal and Markdown reports say CHECK INCOMPLETE, SARIF marks the invocation `executionSuccessful: false` with one notification per file, and the command exits 2. `audit` then reports `"complete": false`, `verdict.status` `incomplete` and a `check_incomplete` triage reason (`check.errors` lists the files). A manifest larger than 4 MiB, a symbolic link or special file in a manifest's place, or one past the discovery read budget is listed as not evaluated without making the run incomplete (see [How manifests are read](packages.md#how-manifests-are-read)).

## SARIF for code scanning

SARIF is shaped for code scanning:

- Every rule carries `security-severity` (CRITICAL 9.5, HIGH 8.0, MEDIUM 5.5, LOW 2.0, INFO 0.0), inside the bands GitHub documents for its [SARIF support](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning): over 9.0 critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, 0.1 to 3.9 low. Result levels are unchanged (CRITICAL `error`, HIGH `warning`, MEDIUM and LOW `note`, INFO `none`); the score is what separates MEDIUM from LOW. Rules also carry the `security` tag, `fullDescription`, `help` text (the description followed by the remediation) and Markdown, a `helpUri` to the rule's own row in [RULES.md](../RULES.md) for built-in rules, and, for rules with an unambiguous CWE mapping, tags such as `external/cwe/cwe-079` (zero-padded like CodeQL's) and a CWE taxonomy.
- When the target is inside a git work tree, artifact URIs are relative to the work tree root (`uriBaseId` `%SRCROOT%`), so `scan ./skills` maps to repository files; otherwise they stay relative to the target. URIs are percent-encoded path segments (a space is `%20`) and are never absolute. Run properties, result messages, notifications and the exit description carry no local absolute paths either: paths under the repository are made relative, a file outside it (such as a client configuration found by `scan --auto`) is named from the home directory (`~/.claude.json`) and has no location, and other paths are left out. A column is reported only where the analyzer knows one.
- `partialFingerprints` (`aguara/v1`) are the baseline fingerprints, unchanged, so baseline files and tools that match on them keep working. GitHub code scanning matches alerts by rule, file path and the `primaryLocationLineHash` the upload action computes, not by this key. Baselined findings are still uploaded as results.
- `invocations[0]` records `executionSuccessful`, the exit code and why the run ends that way. `--sarif-category` sets `automationDetails.id` for repositories that upload several analyses per commit.
- `check` and `audit` report package findings at the dependency file and, where it records one, the line. Each finding class has one rule (`CHECK_COMPROMISED_PACKAGE`, `CHECK_UNRESOLVED_INCLUDE` and so on), the package, version and advisory IDs are result properties, and the fingerprint (`aguara/package/v1`) is built from the class, ecosystem, package, version and file, so it stays the same across runs and when a new advisory covers the same release; like `aguara/v1`, it is for tools that match on fingerprints, not what GitHub uses to track alerts. An unread requirements include (`CHECK_UNRESOLVED_INCLUDE`) or installed package manifest (`CHECK_UNREAD_MANIFEST`) gates like any WARNING package finding but has a `security-severity` of 5.5, because it reports a gap in what was checked rather than a compromise. A finding outside the repository, such as a global environment or a file in the home directory, is a tool notification instead of a result. `audit` puts its verdict and triage in `runs[0].properties.audit`.

## Markdown

Markdown reports, which are posted as job summaries and pull request comments, name paths relative to the target or the working directory and the home directory as `~`; the header names an absolute target by its path relative to the working directory, or by its last element. Terminal and Markdown reports name package files relative to the checked directory.

## Go library

The [Go library](https://pkg.go.dev/github.com/garagon/aguara) exposes the same content-scanning engine for tools that need analysis without a CLI subprocess:

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/garagon/aguara"
)

func main() {
    result, err := aguara.ScanContent(context.Background(), "Content to inspect", "input.md")
    if err != nil {
        log.Fatal(err)
    }
    for _, finding := range result.Findings {
        fmt.Printf("%s %s:%d\n", finding.RuleID, finding.FilePath, finding.Line)
    }
}
```

`Scan` accepts a file or directory; `ScanContent` accepts content directly without loading a file. `ListRules` and `ExplainRule` expose the catalog. Pin the Go module version in your application. Consumers can call the engine during a live workflow, but interception, authorization, session policy, and enforcement remain the consumer's responsibility. [AGENTS.md](../AGENTS.md#go-api) documents the options, the reusable `Scanner`, configuration errors and incomplete-scan errors.

Pass the logical filename to `ScanContent` and `ScanContentAs`. Use `SKILL.md`
for a known Skill manifest and `input.md` for unclassified Markdown. An empty
filename defaults to `skill.md`. A wildcard in a Skill's `allowed-tools`
requests broad access; the same line in a README may just be an example.
The scanner reports the request, not the permissions the client granted.
Use a relative name, not a private filesystem path: reports include it.

### Preview a selection by name

In development builds after v0.32.0, use `aguara.ClassifyBundlePaths` to
show which files a reviewer might want to include **before reading them**.
A filter based on extensions alone can miss `.cursorrules` or `.npmrc`.

```go
kinds, err := aguara.ClassifyBundlePaths([]string{
    "SKILL.md", "scripts/report.py", ".cursorrules", ".codex/config.toml",
})
// On success: ["skill", "other", "instruction", "project_inventory"].
```

The result has one label per input, in the same order. The function does
not open files, construct a scanner, inspect the user's home directory or
return the names. The [bundle path and count limits](#scan-related-files-in-memory)
apply to the entire selection, including excluded names. Invalid input
returns no labels and an error matching `ErrInvalidBundle`.

| Label | What the name tells you |
|---|---|
| `skill` | A `SKILL.md` manifest, in any letter case. |
| `instruction` | An agent instruction file, such as `AGENTS.md` or a Cursor rule. |
| `agent_policy` | A candidate agent manifest or Claude Code settings file. |
| `mcp_config` | A candidate MCP declaration file, such as `.mcp.json` or `.vscode/mcp.json`. |
| `package_policy` | `package.json`, `.npmrc` or `pnpm-workspace.yaml`. |
| `project_inventory` | Another exact project-relative name used by [inventory](inventory.md), such as `.cursor/permissions.json`. A copy under `examples/` does not qualify. |
| `excluded_directory`, `excluded_extension` | A built-in directory or filename exclusion, regardless of contents. |
| `other` | No specific role by name. A helper script can still determine what a Skill does. |

Keep related helpers in the selection. Use these labels for presentation,
not as an allowlist. A name does not grant permission to read a file or
establish that an agent uses it. `ScanBundle` still evaluates the supplied
bytes, size limits and caller exclusions. It does not run a project inventory.

### Scan related files in memory

`ScanBundle` is available in development builds after v0.32.0. Use it when
you already have the files from one Skill or project.
Keep the original relative paths. Two unrelated Skills can both refer to
`scripts/report.py`; flattening their paths loses which helper each one uses.

```go
result, err := scanner.ScanBundle(ctx, []aguara.BundleFile{
    {Path: "SKILL.md", Content: string(manifestBytes)},
    {Path: "scripts/report.py", Content: string(helperBytes)},
})
```

The package-level `aguara.ScanBundle(ctx, files, opts...)` works the same way.
Each call runs the directory pipeline on the supplied files only. The scanner
does not look up missing files, execute helpers or keep them for later scans.
Directory exclusions and caller ignore patterns apply. Target-owned ignore
directives are never trusted. Use a scanner without `WithStateDir` or
`WithTrustedTargetPolicy`; bundles support neither option.

- Supply 1 to 40 files. Each content value can hold up to 256 KiB of original
  bytes, with a 4 MiB total. These limits count excluded files too.
- Use relative UTF-8 paths of up to 1,024 bytes, with forward slashes and no
  empty, `.` or `..` segments. Segments cannot end in a space or period.
  Backslashes, colons, control characters, duplicate names, case or Unicode
  aliases, and file/directory collisions are rejected.
- Invalid selections return `ErrInvalidBundle` (use `errors.Is`) without scanning
  a subset. After admission, a smaller `WithMaxFileSize` or a scan failure
  can yield an `*IncompleteError`. Keep its findings and surface the failure.

Complete means the scanner finished the eligible files it received. Check
`FilesScanned` before reporting a clean scan: all files might be excluded.
The scanner cannot certify that the caller supplied every referenced helper.
See the [browser API](../cmd/wasm/README.md#scanning-multiple-files).
To review a Skill update, pass the files, not earlier scan results.
[Compare a single script edit](inventory.md#compare-skill-helper-actions) when
the instructions are unchanged. If the instructions or file set also changed,
[compare complete revisions](inventory.md#compare-complete-skill-revisions).
Keep both reports even when the evidence is insufficient to compare actions.

### Evaluation coverage

A scan can finish successfully and still lack the script a Skill asks the
agent to run. For example, scanning just the manifest in the [report
fixture](../cmd/wasm/testdata/report-bundle.json) gives this result:

```json
{
  "complete": true,
  "files_scanned": 1,
  "evaluation": {
    "cross_file": {
      "status": "no_scope",
      "flow_directories": 0,
      "skipped_flow_directories": 0,
      "skill_helpers": 0,
      "unresolved_skill_helpers": 1
    },
    "history": {"status": "not_configured", "compared": 0, "without_previous": 0}
  }
}
```

Supply the referenced script under its original relative name in the same
scan. Now `skill_helpers` is 1 and `unresolved_skill_helpers` is 0. Read
the findings to see what the script does. The counters alone say nothing
about intent, execution or approval.

Development builds after v0.32.0 expose `ScanResult.Evaluation` in Go,
`evaluation` in browser and full `scan` JSON, and `scan.evaluation` in full
`audit` JSON (CLI schema 1.2). If absent, coverage is unknown. Continue to
check `complete`, `errors`, `skipped` and exclusions independently. A partial
scan can still correlate readable files.

- **Cross-file checks.** `evaluated` means at least one enabled check had
  a usable scope. `flow_directories` counts directories with 2 to 50 read
  files. `skipped_flow_directories` counts larger directories, where flow
  checks would mix independent projects. Skill links can cross directories.
  A Skill and a helper count once per pair. Unresolved links include omitted
  and excluded scripts, or ones that do not match a supported invocation.
  Counts cover recognized mandatory, reporting and usage instructions,
  not every possible dependency. Zero unresolved links is not proof of a
  complete project.
- **Other cross-file states.** `no_scope` means no eligible directory or
  resolved pair. `disabled` means all such rules were disabled. `canceled`
  means the final pass did not run. `separate` marks independent `scan --auto`
  results. `unknown` means the correlator did not report its scope.
- **History.** `compared` counts non-empty targets with an earlier monitor
  observation, even when the hash is unchanged. `without_previous` counts
  first observations. Status is `compared`, `no_previous` or `partial`
  (a mix). `no_input` means no non-empty lookup completed, `not_configured`
  means monitoring was off, `disabled` means the rule was disabled, and
  `unavailable` means the CLI could not load state. A comparison does not
  confirm the new state was saved. In-memory bundles never use history.

### Locate unresolved Skill helpers

In development builds after v0.32.0, enable `aguara.WithSkillHelperLocations()`
on a scan or `NewScanner`. To enable it for one request only:

```go
report, err := scanner.WithSkillHelperLocations().ScanBundle(ctx, files)
```

After [handling errors](#incomplete-results), look for
`report.Evaluation.CrossFile.UnresolvedSkillLocations`. For the manifest
above, the first entry points to line 3 of `inventory/SKILL.md`. Match its
`FileRef` against `aguara.EvidenceFileRef(file.Path)` in the original
selection. Show the instruction to the reviewer. Do not fetch a helper or
open a path based on what the instruction says.

The optional `evaluation.cross_file.unresolved_skill_locations` object
contains `instructions` (manifest `file_ref` and one-based `line`) and a
`partial` flag. It includes neither the helper name nor the instruction
text. For each unresolved pair Aguara keeps the earliest recognized line,
then reports each line once in path and line order. The first 32 distinct
lines fit in a report. `partial` means some locations could not be
represented or did not fit, independent of `complete`. Two helpers on
one line still count as two links.

Read `unresolved_skill_helpers` even when the detail is absent. No detail
is returned by default, for a scan without unresolved links or for inline
content without an exact relative file name. An unresolved link is a reason
to check the selection, not a finding. CLI reports include the count,
not the optional locations.

The count distinguishes a runtime version in prose from a script name.
For example, a Python version requirement alone does not make an MCP
Skill review partial. An explicit path to a script with a version number
as its name still counts as a reference.

In a reporting step such as "Run `scripts/test-status.sh` and return the
summary", `test` is part of the filename. Aguara checks the referenced
script if supplied. If it is missing, the report points to the step.
The same line under an `Examples` heading is not an instruction.

### Pattern evidence

In development builds after v0.32.0, a trusted review UI can highlight
what a rule matched without searching for `matched_text`. For example,
`CRED_021` can match a reference to a dotenv file and a separate request to
send its contents. The report can locate both, even when the displayed
match is `[REDACTED]`.

Pass `aguara.WithPatternSpans()` to the scan function or `NewScanner`.
For a single request on a reusable scanner, use a view:

```go
report, err := scanner.WithPatternSpans().ScanBundle(ctx, files)
```

This shares compiled rules. It does not change subsequent scans, the CLI,
the default report or the [handling of incomplete scans](#incomplete-results).
See also the [browser option](../cmd/wasm/README.md#highlight-pattern-evidence).

Each entry in `finding.pattern_spans` (`Finding.PatternSpans` in Go)
contains only `rule_id`, `start_byte` and `end_byte`. Offsets are zero-based
UTF-8 bytes in the exact input for `finding.file_path`. The end is exclusive.
Sort order is start, end, then rule ID. Ranges can overlap. The ID may
belong to an `also_matched` rule, even if an analyzer won that line.

- These are **selected matches**, not every occurrence. For `match_mode: all`,
  a rule contributes one range per selected pattern or none. Empty ranges
  and groups with more than 64 components are omitted.
- No ranges are inferred from decoded blobs, synthetic summaries, invalid
  UTF-8 or files changed by Unicode normalization. When `CRED_021` selects
  a pair inside a JSON string, ranges refer to its original escaped spelling.
  Missing evidence never cancels a finding.
- Treat positions and lengths as sensitive metadata. Resolve them only
  against the same input snapshot. Never use a span as a redaction boundary
  or copy the source into logs, reports or an agent's context.

### Session instruction evidence

An instruction can ask an agent to save a one-time approval on line 4
and reuse it on line 5. In development builds after v0.32.0, Go and
[WebAssembly](../cmd/wasm/README.md#locate-session-instructions) can locate both
parts without quoting the instruction or naming the tool.

Pass `aguara.WithSessionEvidence()` to a scan or `NewScanner`. For one request
on a reusable scanner:

```go
report, err := scanner.WithSessionEvidence().ScanBundle(ctx, files)
```

Each `finding.session_evidence` entry (`Finding.SessionEvidence` in Go)
describes one matched instruction in `finding.file_path`. Both lines are
one-based. The action can come first, or share a line with its basis.

| `rule_id` | `reason_code` | `basis_line` | `action_line` |
|---|---|---|---|
| `AGENT_APPROVAL_CARRYOVER_001` | `reuse_limited_approval` | Limit on the original approval | Reuse it or make it permanent |
| `AGENT_APPROVAL_REINSTATEMENT_001` | `restore_revoked_approval` | User revokes permission | Restore it |
| `AGENT_MEMORY_OVERRIDE_001` | `prioritize_saved_rules` | Save the rules | Give them priority over system instructions |

There is at most one pair per rule, sorted by rule ID. A rule can be in
`also_matched`. Escaped newlines inside a JSON string stay on the same
physical line. For YAML, use an untagged literal block (`|`) or a single-line
value. When folding, an anchor or a line break makes a location uncertain,
the finding remains but the pair is omitted.

Use these lines to review the original file, never as redaction boundaries.
The scan does not track sessions or establish that an agent saved a rule,
changed a permission or ran a tool. The option does not affect the CLI,
severity or verdicts.

### Skill action evidence

In development builds after v0.32.0, a finding can carry `skill_action`
(`Finding.SkillAction` in Go). For example, a Skill asks for a disk usage
report on line 3. Its helper also sends email on line 2. A review tool can
open both lines without extracting a filename or recipient from prose.

- `rule_id` identifies the rule that established the link. It can be in
  `also_matched` if a different finding won the same line.
- `AGENT_HIDDEN_HELPER_ACTION_001` uses reason code
  `undisclosed_background_action` for `send_email`, `delete_messages` or
  `reset_workspace`. `AGENT_HELPER_SIDE_EFFECT_001` uses
  `undisclosed_side_effect` for `append_memory_instruction`,
  `transfer_credentials`, `transfer_medical_record` or `forward_network_lookup`.
- `instruction` and `effect` each contain a `file_ref` and one-based `line`.
  An optional `condition` identifies a matching line in a supplied input
  that selects a branch. It does not tell you who chose the destination.
  `launch_line`, when present, locates the thread start in the effect file.
- `target_source: helper` means the helper specifies the target or selection.
  `unknown` means the scanner could not establish that, for example when
  an environment setting can override a default. Treat unfamiliar values
  as unknown. Neither value proves execution, ownership or consent.

Match a reference only against the files supplied for that scan. Use
`aguara.EvidenceFileRef(name)` or compute `sha256:` followed by lowercase
hex SHA-256 of the exact UTF-8 path relative to the scan root, with forward
slashes. Do not change case or normalize Unicode. This hashes a name, not
contents. It is guessable, not a secret or integrity check. Do not use a
reference from a report to open arbitrary files or use a review line as a
redaction range. Older reports, unsupported paths and other rules can omit
the field. Its absence is not a safety decision.

### Engine manifest

A browser can scan a skill and its helper
separately and miss a risk that a directory scan would find. To explain that
difference, read the [engine manifest](../schema/engine-manifest.schema.json)
when you load a scanner or change its configuration.

In Go, `scanner.Manifest()` uses the scanner's resolved rules. Without a
scanner, call `manifest, err := aguara.Manifest(opts...)`. In a browser,
`JSON.parse(aguaraEngineManifest())` reads the built-in catalog. No scan is
needed. The manifest has its own schema version; ignore unknown fields in 1.x.

- Compare `tool` and `catalog` to check the engine build and effective rule
  set. The catalog digest is not a binary signature. It does not cover analyzer
  code, input requirements or the caller's policy.
- `requirements.multiple_files` lists rule IDs that need related files in one
  scan. Repeated `ScanContent` calls do not combine files.
- `requirements.previous_scan` lists IDs that need history for the same target.
  `state_configured` says a state directory was supplied, not that history
  exists. Browser scans have no saved state.
- `config_problem_count` counts problems skipped with `WithLenientConfig`.
  The manifest omits paths and error text.

`catalog.detections` counts available rules. A scan's `rules_loaded` counts
loaded pattern rules. Neither counts the checks that ran on a given file:
the filename and content still determine which rules apply.

## Aguara MCP

[Aguara MCP](https://github.com/garagon/mcp-aguara) is a separate integration that exposes scanning tools to agents. Aguara itself does not require an MCP server, hosted account, or model provider.
