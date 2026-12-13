<h1 align="center">Aguara</h1>
<p align="center"><strong>Check a repository before you, or your agent, trust it.</strong></p>
<p align="center">A local security scanner for agent skills and instructions, MCP and agent settings, CI workflows, and dependencies.</p>

<p align="center">
  <a href="https://github.com/garagon/aguara/actions/workflows/ci.yml"><img src="https://github.com/garagon/aguara/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://codecov.io/gh/garagon/aguara"><img src="https://codecov.io/gh/garagon/aguara/branch/main/graph/badge.svg" alt="Coverage"></a>
  <a href="https://github.com/garagon/aguara/releases"><img src="https://img.shields.io/github/v/release/garagon/aguara" alt="GitHub Release"></a>
  <a href="https://pkg.go.dev/github.com/garagon/aguara"><img src="https://pkg.go.dev/badge/github.com/garagon/aguara.svg" alt="Go Reference"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/garagon/aguara" alt="License"></a>
</p>

Cloning a project brings more than its source code. Its dependencies can run install scripts, its agent settings can pre-approve shell commands or start MCP servers, and its instruction files can tell a coding agent to read your credentials or run a script nobody reviewed.

Aguara reads those files without running anything and tells you what needs a decision: a dependency pinned to a known malicious release, an instruction to read your SSH keys or cloud credentials, a hook that downloads and runs a script. Each finding names the package, or the file and line. Run it before you install dependencies, before an agent works in a repository or loads a skill, and on every pull request. No account, configuration or AI agent is needed.

**Runs locally and offline, and the same input gives the same findings. No LLM, no telemetry, nothing uploaded, and none of the inspected code is executed.**

## Quick Start

Install the latest release (the script verifies the checksum and installs to `~/.local/bin`):

```bash
curl -fsSL https://raw.githubusercontent.com/garagon/aguara/v0.30.0/install.sh \
  | VERSION=v0.30.0 sh
```

Then, from the project directory:

```bash
aguara audit .
```

`audit` matches the project's dependencies against known malicious releases and scans its files for risky content, without installing or running anything. On a project that pins a compromised `event-stream` release and lets Claude Code run any shell command without asking, it reports:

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

Read the triage line first. `STOP` means a known malicious package, a critical finding or a failed gate: install and run nothing yet. `REVIEW` means a person should decide before anything is installed or run, also when something could not be evaluated. `PROCEED` means nothing needs review. The `Coverage` lines say what each half of the audit read. For a known malicious package, look up the advisory named in the finding and remove or replace the package before anything installs it. `aguara explain <RULE_ID>` says what a rule looks for and how to fix it. [Getting started](doc/getting-started.md) walks through the whole report.

## What It Catches

- **Malicious dependencies.** A lockfile that pins a compromised release, such as `event-stream` 3.3.6.
- **Instructions that leak secrets.** A skill telling the agent to upload `~/.aws/credentials`, even in base64.
- **Hidden instructions.** A skill with an HTML comment telling the agent to ignore previous instructions.
- **Settings that run commands.** A `.claude/settings.json` hook that downloads and runs a script.
- **Unsafe CI workflows.** A `pull_request_target` job that runs a pull request's code with secrets in scope.
- **Secret-harvesting install scripts.** An npm `postinstall` script that reads `GITHUB_TOKEN` and posts it.
- **Weakened package-manager settings.** `dangerously-allow-all-scripts=true` in a project's `.npmrc`.
- **Committed credentials.** A GitHub token written into an MCP server's `env` block.

These are examples; [RULES.md](RULES.md) lists every detection.

## Where It Fits

**Check a project before you trust it.** Run `audit` on a repository, a skill directory or an MCP server before you install or run anything. `check` looks only at dependencies: lockfiles and installed packages for npm, PyPI, Go, Rust, PHP, Ruby, Java and .NET. `scan` looks only at content. A local `scan` applies the scanned project's own `.aguaraignore`, `.aguara.yml` and inline suppressions; `--project-policy ignore` turns them off, and `audit` and `--ci` ignore them by default. See [Checking packages](doc/packages.md) and [Scanning content](doc/scanning.md).

```bash
aguara check .
aguara scan ./skills/ --project-policy ignore
```

**Gate pull requests.** In CI, run `aguara audit . --ci` before dependencies are installed; it exits 1 on critical findings. The GitHub Action runs the content scan only and uploads its SARIF to code scanning. `aguara init` scaffolds a GitHub Actions workflow that runs both: the Action's scan for code scanning and `aguara audit . --ci` as the gate. `aguara init --hook` writes a git pre-commit hook that scans the staged files. Exit code 0 means no gate tripped and 1 that a gate tripped; 2 means the command failed or a scan or package check could not finish, and is never a pass. See [CI and automation](doc/ci.md).

**Review the MCP servers on your machine.** `discover` lists the servers configured in 17 MCP clients, including Claude Desktop, Claude Code, Cursor and VS Code, and `scan --auto` scans them. See [MCP discovery](doc/mcp.md).

```bash
aguara discover
aguara scan --auto
```

**Review MCP access and activity** *(coming in the next release).* Will your
agent still ask before publishing?
Compare two checkouts with `aguara inventory . --compare-to ../before`. See
when a project switches `publish` from `prompt` to `approve` in Codex, adds
it to a Cursor allowlist or changes a Claude Code rule from `ask` to `allow`.
Even if the approvals stay the same, `docs` may now run a different package
or connect to a different host. The report flags the change without printing
the command or URL.

Check the profiles that use those servers, too. A Claude Code subagent can
reference an existing server, a Copilot profile can select more tools and
a Codex plugin setting can change whether a tool needs confirmation.
Aguara shows these edits separately, without starting the agent.
[Supported settings, Docker MCP profiles and examples](doc/inventory.md).

To check whether the agent actually requested `publish`, run
`aguara inventory --calls calls.json` on a [minimized call export](doc/inventory.md#review-recorded-requests).
It shows request counts and errors per tool. Add `--capture tools.json` to
compare those names with the server's list for the same window.

**Build it into your tools.** `scan`, `check` and `audit` write JSON, SARIF or Markdown, and JSON reports carry a schema version, with JSON Schemas in [schema/](schema/). The Go library scans content in-process. See [Reports and integrations](doc/output.md).

## Why You Can Rely on It

- **Deterministic and offline.** Findings come from rules and parsers, not a model, and the same input gives the same findings. `scan`, `check` and `audit` make no network calls; only `aguara update`, `--fresh` and the release check in `aguara version` do, and `--no-update-check` or `AGUARA_NO_UPDATE_CHECK=1` turns that check off.
- **Threat intelligence in the binary.** Each release embeds malicious-package advisories from [OSV](https://osv.dev), including [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages), and curated incident records. `aguara update` refreshes them from a signed bundle after verifying its signature.
- **Signed releases.** Release checksums and container images are signed with Cosign and come with SBOMs; images also carry SLSA provenance. See [Verifying a release](doc/install.md#verifying-a-release).
- **Gaps are reported.** A report lists what Aguara could not evaluate, and a scan or package check that cannot finish exits 2 instead of passing.

## Limitations

- Aguara is static analysis. A clean report is not proof of safety: unsupported formats, dynamic code and threats absent from the rules or the intelligence can be missed.
- A finding is evidence to review, not always proof of malicious intent.
- Aguara does not sandbox packages or control an agent at runtime, and package checks find known malicious releases, not CVEs. See [Limitations](doc/limitations.md).

## Installation

```bash
# Install script: verifies the archive checksum, installs to ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/garagon/aguara/v0.30.0/install.sh | VERSION=v0.30.0 sh

# Homebrew
brew install garagon/tap/aguara

# Docker: read-only project mount, non-root container
docker run --rm -v "$PWD:/repo:ro" ghcr.io/garagon/aguara:0.30.0 audit /repo

# Go 1.26.0 or later: builds from source, not a signed release artifact
go install github.com/garagon/aguara/cmd/aguara@v0.30.0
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

## Contributing

Bug reports, false positives and rule ideas are welcome as [issues](https://github.com/garagon/aguara/issues). Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Report vulnerabilities in Aguara privately through [GitHub Security Advisories](https://github.com/garagon/aguara/security/advisories/new), not in a public issue. [SECURITY.md](SECURITY.md) describes the scope and supported versions.

## License

[Apache License 2.0](LICENSE)
