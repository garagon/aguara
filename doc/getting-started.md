# Getting Started

This guide walks through a first audit and explains how to read what it reports: the verdict, the triage decision, each finding and the commands to run next. Read it after the [README](../README.md) quick start. Related guides: [Checking packages](packages.md), [Scanning content](scanning.md), [CI and automation](ci.md) and [Limitations](limitations.md).

This guide describes the `main` branch. A section or passage that starts with *Coming in the next release.* is not in v0.29.0, the latest release; the changelog lists the changes since then under [Unreleased](../CHANGELOG.md#unreleased), and `aguara <command> --help` shows what your installed version supports.

## Run a first audit

Install Aguara (see [Installing and verifying](install.md)), then run this from the project directory:

```bash
aguara audit .
```

`audit` combines a malicious-package check with a content scan. It does not install dependencies or run the project's commands. Read the findings before taking the next step; a passing result is not a guarantee that the project is safe. On a fresh clone of a few hundred files it takes a few seconds; large files left in the tree, such as compiled binaries, can make it much slower (see [Large files and scan time](scanning.md#large-files-and-scan-time)).

Here is the full report for a small project whose `package-lock.json` pins `event-stream` 3.3.6 and whose `.claude/settings.json` contains `"allow": ["Bash(*)"]`:

```text
────────────────────────────────────────────────────────────────────────
  AGUARA AUDIT
  Target: .
────────────────────────────────────────────────────────────────────────

── PACKAGE CHECK ───────────────────────────────────────────────────────

  Coverage: npm package-lock.json: 1 packages

  ✖ CRITICAL event-stream 3.3.6 is a known compromised npm package (GHSA-mh6f-8j2x-4483)
             package-lock.json

── CONTENT SCAN ────────────────────────────────────────────────────────

  Coverage: 3 files scanned

  ■ AGENTCFG_BROAD_ALLOW_001 Claude Code permissions pre-approve dangerous commands .claude/settings.json:3

Intel: embedded · generated 2026-11-23 (8 days ago) · sources: manual, osv

────────────────────────────────────────────────────────────────────────
  ■ Verdict: FINDINGS (check: 1 critical / 0 warning, scan: 0 critical / 0 high)
────────────────────────────────────────────────────────────────────────
  ✖ Triage: STOP
  Do not install, execute CI, or hand this repository to an agent until the critical findings are resolved.
  Next: Do not run package install scripts or project automation yet.
  ✖ Agent handoff: BLOCKED
  Do not hand this repository to an agent for execution yet.
  Allowed: Inspect files and lockfiles.
  Blocked: Do not run package install scripts.
  Action plan: install=no execute=no trust_state=blocked
  Next: aguara explain AGENTCFG_BROAD_ALLOW_001
```

*Coming in the next release.* The report adds the `Coverage:` lines and names the lockfile relative to the target. v0.29.0 prints the same findings without the coverage lines and names the lockfile by its absolute path.

## Read the report

**Package check.** Each finding names the package, the version, the advisory behind the match and the dependency file. A known malicious package is CRITICAL. [Checking packages](packages.md) explains which files are read and how versions are matched.

**Content scan.** Each finding names the rule, the file and the line. [RULES.md](../RULES.md) lists every rule.

**Verdict.** The verdict line counts the package findings (critical and warning) and the content findings (critical and high). Its status is `PASS`, `FINDINGS`, or `FAIL` when a gate such as `--ci` or `--fail-on` was crossed.

*Coming in the next release.* The status is `INCOMPLETE` when a scan or package check could not finish, and when the audit found something it could not cover, such as a dependency manifest without a lockfile, the line ends with "(coverage incomplete, see triage)".

**Triage.** The triage decision says what to do next:

- `STOP`: a known malicious package, a critical content finding or a crossed gate. Do not install or run anything yet.
- `REVIEW`: findings below that level. A person should decide before installing or running the project.
- `PROCEED`: no finding requires review. Supporting context and findings accepted in a baseline can still be listed.

*Coming in the next release.* `REVIEW` is also the decision when something could not be evaluated, such as a dependency manifest without a lockfile or a scan that could not finish.

The agent handoff and action plan lines restate the decision for automated workflows: what an agent may do with the repository, and whether install and execution are allowed. They are guidance, not enforcement.

Review known malicious package matches first, then the content findings and their explanations.

## Read a finding

A `.claude/settings.json` containing `"allow": ["Bash(*)"]` grants broad shell approval, and Aguara reports that configuration for review. The finding from the report above, shortened, in JSON:

```json
{
  "rule_id": "AGENTCFG_BROAD_ALLOW_001",
  "rule_name": "Claude Code permissions pre-approve dangerous commands",
  "severity": 2,
  "file_path": ".claude/settings.json",
  "line": 3,
  "matched_text": "Bash(*)",
  "decision_impact": "review",
  "severity_label": "MEDIUM"
}
```

Here `severity: 2` means MEDIUM. The finding is not a claim that the project is malware. It identifies a permission decision to review: does the tool need unrestricted shell access, or can the approval be narrowed?

*Coming in the next release.* JSON findings also carry `severity_label`, shown above next to the numeric `severity`.

These commands give more detail:

```bash
aguara explain AGENTCFG_BROAD_ALLOW_001   # what the rule detects and how to fix it
aguara audit . --verbose                  # every content finding, without the cap of 10
aguara audit . --format json              # the full machine-readable report
```

`aguara explain` prints the rule's description and remediation:

```text
■ AGENTCFG_BROAD_ALLOW_001 Claude Code permissions pre-approve dangerous commands MEDIUM
Category: agent-trust
Decision impact: review
Analyzer: agent-policy

Description:
permissions.allow in .claude/settings.json pre-approves a blanket or dangerous command rule (Bash(*), a bare Bash, or Bash(curl *) / Bash(rm *) / Bash(eval *) and similar). A checked-in allow rule means the agent can run that command class without asking anyone who clones the repo. Narrow, specific rules such as Bash(npm run test) are not flagged.

Remediation:
Replace the broad allow rule with the narrowest specific commands the project needs. Never commit a wildcard Bash allow or pre-approve network-fetch, deletion, or eval commands.
```

## Exit codes

The exit code reflects the command's failure threshold, not the absence of every risk. Without a gate, the audit above exits 0 even though it reports a compromised package. With `--ci` it exits 1. Exit code 2 means the command failed or a scan or package check could not finish; never treat it as a pass. [CI and automation](ci.md#exit-codes) has the full table.

## Next steps

- Check dependencies on their own with `aguara check .`, or scan skills and configuration with `aguara scan ./skills/`: see [Checking packages](packages.md) and [Scanning content](scanning.md).
- Add a gate to pull requests: see [CI and automation](ci.md).
- Review the MCP servers configured on your machine: see [MCP discovery](mcp.md).
- Read [Limitations](limitations.md) before relying on a clean result.
