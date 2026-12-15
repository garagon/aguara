# Getting Started

This guide walks through a first audit and explains how to read what it reports: the verdict, the triage decision, each finding and the commands to run next. Read it after the [README](../README.md) quick start. Related guides: [Checking packages](packages.md), [Scanning content](scanning.md), [CI and automation](ci.md) and [Limitations](limitations.md).

This guide describes the `main` branch. A section or passage that starts with *Coming in the next release.* is not in v0.30.0, the latest release; the changelog lists the changes since then under [Unreleased](../CHANGELOG.md#unreleased), and `aguara <command> --help` shows what your installed version supports.

## Run a first audit

Install Aguara (see [Installing and verifying](install.md)), then run this from the project directory:

```bash
aguara audit .
```

`audit` combines a malicious-package check with a content scan. It does not install dependencies or run the project's commands. Read the findings before taking the next step; a passing result is not a guarantee that the project is safe. On a fresh clone of a few hundred files it takes a few seconds; large files left in the tree, such as compiled binaries, can make it much slower (see [Large files and scan time](scanning.md#large-files-and-scan-time)).

*Coming in the next release.* The terminal shows the decision first. In this project, `package-lock.json` pins `event-stream` 3.3.6 and `.claude/settings.json` contains `"allow": ["Bash(*)"]`:

```text
AGUARA AUDIT
  Triage: STOP    Agent handoff: BLOCKED
  Known malicious dependency. Do not install or run this project.
  Next: Remove or replace the flagged package.
  Actions: install=no  execute=no  edit=no
  Target: .

── PACKAGE CHECK ───────────────────────────────────────────────────────
  Coverage: npm package-lock.json: 1 package
  ✖ CRITICAL event-stream 3.3.6 is a known compromised npm package (GHSA-mh6f-8j2x-4483)
             package-lock.json

── CONTENT SCAN ────────────────────────────────────────────────────────
  Coverage: 2 files scanned
  ■ MEDIUM AGENTCFG_BROAD_ALLOW_001
    Claude Code permissions pre-approve dangerous commands
    .claude/settings.json:4

  Verdict: FINDINGS   2 to review, 0 context
  Intel: embedded · generated 2026-11-30 (14 days ago) · sources: manual, osv
```

## Read the report

**Triage** tells you what to do next:

- `STOP`: a critical finding or a crossed gate. Do not install or run anything yet. Here the dependency matches a malicious release. Remove it or replace it with a reviewed version, then audit again.
- `REVIEW`: findings below that level or a gap, such as a manifest without a lockfile. A person should decide before installing or running the project.
- `PROCEED`: no finding requires review. Supporting context and findings accepted in a baseline can still be listed.

**Agent handoff** translates that decision into guidance. An agent can explain a finding and propose a fix even when it should not apply the edit. Use [agent decisions](output.md#agent-decisions) for automation. Aguara does not enforce these actions.

**Package check** shows the package, version, advisory and evidence file for a known malicious release. The coverage line says what the check read. See [Checking packages](packages.md).

**Content scan** shows the rule, severity, description and location. In this example, the permission issue still needs review after replacing the dependency. Use `--verbose` to see more than ten content findings.

**Verdict** describes the result of the checks and any configured gate: `PASS`, `FINDINGS`, `FAIL` or `INCOMPLETE`. A `PASS` with incomplete coverage is still a `REVIEW` decision. For example, a project with only a dependency manifest can have no findings because Aguara could not check the resolved versions.

## Read a finding

A `.claude/settings.json` containing `"allow": ["Bash(*)"]` grants broad shell approval, and Aguara reports that configuration for review. The finding from the report above, shortened, in JSON:

```json
{
  "rule_id": "AGENTCFG_BROAD_ALLOW_001",
  "rule_name": "Claude Code permissions pre-approve dangerous commands",
  "severity": 2,
  "file_path": ".claude/settings.json",
  "line": 4,
  "matched_text": "Bash(*)",
  "decision_impact": "review",
  "severity_label": "MEDIUM"
}
```

Here `severity: 2` means MEDIUM, which `severity_label` names. The finding is not a claim that the project is malware. It identifies a permission decision to review: does the tool need unrestricted shell access, or can the approval be narrowed?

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
