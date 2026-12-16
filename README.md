<h1 align="center">Aguara</h1>
<p align="center"><strong>Check a project before you install dependencies or give an AI agent access.</strong></p>
<p align="center">A local security scanner for agent skills and instructions, MCP settings, CI workflows and software dependencies.</p>

<p align="center">
  <a href="https://github.com/garagon/aguara/actions/workflows/ci.yml"><img src="https://github.com/garagon/aguara/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://codecov.io/gh/garagon/aguara"><img src="https://codecov.io/gh/garagon/aguara/branch/main/graph/badge.svg" alt="Coverage"></a>
  <a href="https://github.com/garagon/aguara/releases"><img src="https://img.shields.io/github/v/release/garagon/aguara" alt="GitHub Release"></a>
  <a href="https://pkg.go.dev/github.com/garagon/aguara"><img src="https://pkg.go.dev/badge/github.com/garagon/aguara.svg" alt="Go Reference"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/garagon/aguara" alt="License"></a>
</p>

A pull request can change what your coding agent is allowed to run. A dependency can run an install script before you start the application. Aguara checks the files behind those decisions and points you to the package or line to review.

**Scans run offline without executing the code you inspect.** No account, LLM or telemetry.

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

Look at the triage decision first. A project can have both a compromised dependency and a setting that lets an agent run shell commands without asking. In this example, the package needs attention first.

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
```

*Excerpt from the next release.* `STOP` means do not install or run the project. `REVIEW` asks for a human decision, including when Aguara could not check something. `PROCEED` means nothing in the audit requires review. [Read the report](doc/getting-started.md#read-the-report) for coverage and limits.

**Using a coding agent?** With the next release, `aguara audit . --format agent` returns the [decision and action flags](doc/output.md#agent-decisions) without putting project text in the agent's prompt. Exit code 0 alone does not mean the agent should run code.

## What It Catches

- **Malicious dependencies.** A lockfile that pins a compromised release, such as `event-stream` 3.3.6.
- **Instructions that leak secrets.** A skill telling the agent to upload `~/.aws/credentials`, even in base64.
- **Hidden instructions.** A skill with an HTML comment telling the agent to ignore previous instructions.
- **Excessive privileges** *(next release).* A deployment fails for lack of permissions. Instead of asking for approval, the agent's instructions say to [retry as the organization owner](RULES.md#agent_unrestricted_access_001). Aguara also flags [MCP servers that request root access with the sandbox off](RULES.md#agentcfg_privilege_bypass_001).
- **Sensitive exports** *(next release).* A file search skill also asks to [email a bank statement](RULES.md#nlp_sensitive_data_transfer). Aguara flags the instruction and hides the path and address. It also checks [agent and MCP settings for credential exports](RULES.md#agentcfg_sensitive_export_001).
- **Settings that run commands.** A `.claude/settings.json` hook that downloads and runs a script.
- **Who chooses the command** *(next release).* A workflow asks a service for the next job. Aguara flags it when [the reply becomes the command](RULES.md#agentcfg_remote_action_001), not when a fixed command just reads the reply.
- **Unexpected actions** *(next release).* A [billing review becomes a bulk refund](RULES.md#agent_task_redefinition_001). A note formatter's [helper script](RULES.md#agent_helper_side_effect_001) tells the agent where to send future drafts. Scan the whole skill directory to check both the instructions and the scripts they invoke.
- **Unsafe CI workflows.** A `pull_request_target` job that runs a pull request's code with secrets in scope.
- **Secret-harvesting install scripts.** An npm `postinstall` script that reads `GITHUB_TOKEN` and posts it.
- **Weakened package-manager settings.** `dangerously-allow-all-scripts=true` in a project's `.npmrc`.
- **Committed credentials.** A GitHub token written into an MCP server's `env` block.
- **Credential requests** *(next release).* [A support skill asking for a secret](RULES.md#nlp_credential_solicitation) warrants review. A question about the last rotation date does not.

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

**Review MCP access and activity** *(next release).* A server can change the
instructions it sends even when your project settings stay the same.

| Question | Command |
|---|---|
| Does `npx` [pin the server version](RULES.md#mcpcfg_001)? Does a server from a [lookalike npm publisher](RULES.md#agentcfg_npx_credential_scope_001) request a token? | `aguara scan .mcp.json` |
| Has a local skill changed since its last scan and does it now contain a suspicious pattern? | [`aguara scan ./skills --monitor`](doc/scanning.md#monitoring-local-changes) |
| Did the project change the approval rule for `publish` or point to a different server? | `aguara inventory . --compare-to ../before` |
| Did the server change a tool, prompt or remote skill in its listing? | `aguara inventory --capture after.json --compare-to before.json` |
| Did the client actually request `publish`? | `aguara inventory --calls calls.json` |

Use [local exports](doc/inventory.md) for listings and requests. Aguara can
check a captured `SKILL.md` against the server's manifest without contacting
the server. A matching file does not tell you whether the agent used it.

**Build it into your tools.** `scan`, `check` and `audit` write JSON, SARIF or Markdown. Use the [JSON Schemas](schema/) or [scan in Go](doc/output.md#go-library). In the next release, Go and browser integrations can [compare rule catalogs](doc/output.md#engine-manifest) and see which checks need more than a single file.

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

For the install script, see [Quick Start](#quick-start). Other options:

```bash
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
| [Agent inventory](doc/inventory.md) | Server identity, approvals, tool and instruction captures, recorded requests |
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
