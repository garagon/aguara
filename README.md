<h1 align="center">Aguara</h1>
<p align="center"><strong>Check what your AI agents are about to trust.</strong></p>
<p align="center">A local security scanner for agent skills and instructions, MCP and agent settings, CI workflows, and dependencies.</p>

<p align="center">
  <a href="https://github.com/garagon/aguara/actions/workflows/ci.yml"><img src="https://github.com/garagon/aguara/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/garagon/aguara/releases"><img src="https://img.shields.io/github/v/release/garagon/aguara" alt="GitHub Release"></a>
  <a href="https://pkg.go.dev/github.com/garagon/aguara"><img src="https://pkg.go.dev/badge/github.com/garagon/aguara.svg" alt="Go Reference"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/garagon/aguara" alt="License"></a>
</p>

A project brings more than source code onto your machine. Its dependencies can run install scripts. Its agent settings can pre-approve shell commands or start MCP servers. Its instruction files can tell a coding agent to read your credentials or run a script you have not reviewed.

Aguara reads those files before you trust them and points to what needs a decision: a dependency pinned to a release known to be malicious, an instruction that sends secrets to a URL, a setting that runs a command when the repository opens. Each finding names the package, or the file and line. Run it before you install a project's dependencies, before an agent works in a repository or loads a skill, and on every pull request. You do not need an AI agent to use it.

**Runs locally and offline, and the same input gives the same findings. No LLM, no telemetry, nothing uploaded, and none of the inspected code is executed.**

## Quick Start

Install the latest release (the script verifies the checksum and installs to `~/.local/bin`):

```bash
curl -fsSL https://raw.githubusercontent.com/garagon/aguara/v0.29.0/install.sh \
  | VERSION=v0.29.0 sh
```

Then, from the project directory:

```bash
aguara audit .
```

`audit` matches the project's dependencies against known malicious releases and scans its files for risky content, without installing or running anything. On a project that pins a compromised `event-stream` release and lets Claude Code run any shell command without asking, it reports (the `Coverage:` lines are unreleased):

```text
...
── PACKAGE CHECK ───────────────────────────────────────────────────────

  Coverage: npm package-lock.json: 1 packages

  ✖ CRITICAL event-stream 3.3.6 is a known compromised npm package (GHSA-mh6f-8j2x-4483)
             package-lock.json

── CONTENT SCAN ────────────────────────────────────────────────────────

  Coverage: 3 files scanned

  ■ AGENTCFG_BROAD_ALLOW_001 Claude Code permissions pre-approve dangerous commands .claude/settings.json:3
...
  ✖ Triage: STOP
  Do not install, execute CI, or hand this repository to an agent until the critical findings are resolved.
...
  Next: aguara explain AGENTCFG_BROAD_ALLOW_001
```

Read the triage line first. `STOP` means a known malicious package, a critical finding or a failed gate: install and run nothing yet. `REVIEW` means a person should decide first, because of findings or something Aguara could not check. `PROCEED` means no finding needs review. `aguara explain <RULE_ID>` says what a rule looks for and how to fix it. [Getting started](doc/getting-started.md) walks through the whole report.

## What It Catches

- **Compromised dependencies.** A lockfile that pins a release known to be malicious, such as `event-stream` 3.3.6, in npm, PyPI, Go, Rust, PHP, Ruby, Java or .NET projects.
- **Agent instructions that ask for secrets or remote code.** A `SKILL.md` or `AGENTS.md` that tells the agent to send `~/.aws/credentials` to a URL or to pipe `curl` into `bash`, also when the text is base64-encoded.
- **Agent and MCP settings that run commands.** A `.claude/settings.json` hook that downloads and runs a script, a `Bash(*)` approval, or an `.mcp.json` server whose command pipes a download into `sh`.
- **CI workflows that run untrusted code.** A `pull_request_target` workflow that checks out the pull request's code and builds it with the repository's secrets in scope.
- **Install-time code that harvests secrets or persists.** An npm `postinstall` script whose JavaScript reads `GITHUB_TOKEN` and posts it, or a `setup.py` that reads `~/.aws/credentials` or writes a cron job.
- **Weakened package-manager settings.** `dangerously-allow-all-scripts` in `.npmrc`, or `dangerouslyAllowAllBuilds` in `pnpm-workspace.yaml`.
- **Committed credentials.** A GitHub token or another secret in a config file, such as an MCP server's `env` block.

That is 259 detections in all; [RULES.md](RULES.md) lists every one.

## Where It Fits

**Check a project before you trust it.** Run `audit` on a repository, a skill or an MCP server before you install or run anything. `check` covers only the dependencies, from lockfiles and installed environments, and `scan` only the content. See [Checking packages](doc/packages.md) and [Scanning content](doc/scanning.md).

```bash
aguara check .
aguara scan ./skills/
```

**Gate pull requests.** In CI, run the audit before dependencies are installed; it exits 1 on critical findings. `aguara init` scaffolds a GitHub Actions workflow and `aguara init --hook` a git pre-commit hook. There is also a GitHub Action, and hooks for the pre-commit framework (unreleased). See [CI and automation](doc/ci.md).

```bash
aguara audit . --ci
```

**Review the MCP servers on your machine.** `discover` lists the servers configured in 17 MCP clients, including Claude Desktop, Claude Code, Cursor and VS Code, and `scan --auto` scans them. See [MCP discovery](doc/mcp.md).

```bash
aguara discover
aguara scan --auto
```

**Build it into your tools.** Reports come as JSON, SARIF or Markdown, and the Go library scans content in-process. Exit code 0 means no gate tripped, 1 that a gate tripped, and 2 an error or an incomplete check, never a pass. See [Reports and integrations](doc/output.md).

## Why You Can Rely on It

- **Deterministic and offline.** The same input gives the same findings. Checks make no network calls unless you ask for a threat-intelligence refresh.
- **Threat intelligence in the binary.** Each release embeds malicious-package advisories from [OSV](https://osv.dev), including [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages), and curated incident records. `aguara update` refreshes them from a signed bundle after verifying its signature.
- **Signed releases.** Release checksums and container images are signed with Cosign and come with SBOMs; images also carry SLSA provenance. See [Verifying a release](doc/install.md#verifying-a-release).
- **Gaps are reported.** Aguara says what it could not evaluate, and a scan or package check that could not finish exits 2 instead of passing.

## Limitations

- Aguara is static analysis. A clean report is not proof of safety: unsupported formats, dynamic code and threats absent from the rules or the intelligence can be missed.
- A finding is evidence to review, not always proof of malicious intent.
- Aguara does not sandbox packages or control an agent at runtime, and package checks find known malicious releases, not CVEs. See [Limitations](doc/limitations.md).

## Installation

```bash
# Install script: verifies the archive checksum, installs to ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/garagon/aguara/v0.29.0/install.sh | VERSION=v0.29.0 sh

# Homebrew
brew install garagon/tap/aguara

# Docker: read-only project mount, non-root container
docker run --rm -v "$PWD:/repo:ro" ghcr.io/garagon/aguara:0.29.0 audit /repo

# Go 1.26.0 or later: builds from source, not a signed release artifact
go install github.com/garagon/aguara/cmd/aguara@v0.29.0
```

Release binaries for Linux, macOS and Windows are on the [Releases page](https://github.com/garagon/aguara/releases). For GitHub Actions, use the [Aguara Action](doc/ci.md#github-action). [Installing and verifying](doc/install.md) covers signature checks and development builds.

## Documentation

| Guide | What it covers |
|---|---|
| [Getting started](doc/getting-started.md) | A first audit and how to read the report |
| [Checking packages](doc/packages.md) | Files read, version matching, threat intelligence |
| [Scanning content](doc/scanning.md) | What is scanned, piped content, project policy |
| [CI and automation](doc/ci.md) | Gates, exit codes, baselines, the Action, hooks |
| [MCP discovery](doc/mcp.md) | `discover`, `scan --auto` and redaction |
| [Reports and integrations](doc/output.md) | JSON, SARIF, Markdown, the Go library |
| [Configuration](doc/configuration.md) | `.aguara.yml`, ignore patterns, custom rules, overrides |
| [Installing and verifying](doc/install.md) | Install options, development builds, signatures |
| [Limitations](doc/limitations.md) | What a result does not tell you |

Also: [RULES.md](RULES.md) for every detection, [CHANGELOG.md](CHANGELOG.md) for release history and upgrade notes, [schema/](schema/) for the JSON Schemas of the reports, and [AGENTS.md](AGENTS.md) for contributors and AI agents.

This README describes the `main` branch; changes listed under [Unreleased](CHANGELOG.md#unreleased) arrive with the next release.

## Contributing

Bug reports, false positives and rule ideas are welcome as [issues](https://github.com/garagon/aguara/issues). Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Report vulnerabilities in Aguara privately through [GitHub Security Advisories](https://github.com/garagon/aguara/security/advisories/new), not in a public issue. [SECURITY.md](SECURITY.md) describes the scope and supported versions.

## License

[Apache License 2.0](LICENSE)
