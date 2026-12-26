<h1 align="center">Aguara</h1>
<p align="center"><strong>Open-source security scanner for AI agents and software supply chains</strong></p>

<p align="center">
  <a href="https://github.com/garagon/aguara/actions/workflows/ci.yml"><img src="https://github.com/garagon/aguara/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://codecov.io/gh/garagon/aguara"><img src="https://codecov.io/gh/garagon/aguara/branch/main/graph/badge.svg" alt="Coverage"></a>
  <a href="https://github.com/garagon/aguara/releases"><img src="https://img.shields.io/github/v/release/garagon/aguara" alt="GitHub Release"></a>
  <a href="https://pkg.go.dev/github.com/garagon/aguara"><img src="https://pkg.go.dev/badge/github.com/garagon/aguara.svg" alt="Go Reference"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/garagon/aguara" alt="License"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-catches">Coverage</a> ·
  <a href="#whats-new-in-v0310">New in v0.31.0</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="SECURITY.md">Security policy</a>
</p>

A pull request can change which commands your coding agent runs without asking. A dependency can run an install script before your application starts.

**Run `aguara audit .` before installing dependencies or giving an agent access.** Aguara checks skills, instructions, tool settings, CI workflows and dependencies. The report points to the package or line to review.

One binary. Offline by default. Aguara never executes the code it inspects, calls an LLM or sends telemetry.

## Quick start

Install with Homebrew or [download a release](https://github.com/garagon/aguara/releases/latest) for Linux, macOS or Windows. See [installation](#installation) for Docker, Go and signature verification.

```bash
brew install garagon/tap/aguara
```

From the project you want to review:

```bash
aguara audit .
```

**Try the [sample lockfile](internal/packagecheck/testdata/bun-alias-compromised/bun.lock).** It declares a dependency named `safe-ipc`. From the root of this repository, run:

```bash
aguara audit internal/packagecheck/testdata/bun-alias-compromised
```

Aguara identifies the package behind the alias without installing it. Selected lines from the audit:

```text
AGUARA AUDIT
  Triage: STOP    Agent handoff: BLOCKED
  Known malicious dependency. Do not install or run this project.
  Next: Remove or replace the flagged package.
  Actions: install=no  execute=no  edit=no

  Coverage: npm bun.lock: 2 packages
  ✖ CRITICAL node-ipc 9.2.3 is a known compromised npm package (SOCKET-2026-05-14-node-ipc, MAL-2026-3744)
             bun.lock
```

Here `safe-ipc` resolves to a compromised release of `node-ipc`. Replace it and audit the updated lockfile before installing. [How to read a report](doc/getting-started.md#read-the-report).

| Decision | What to do |
|---|---|
| `STOP` | Hold installation and execution. Resolve the critical finding or failed gate first. |
| `REVIEW` | Ask a person to check the finding or coverage gap. For example, a manifest without a lockfile may leave the versions unknown. |
| `PROCEED` | Continue under your normal approval policy. The audit found nothing that requires review within its coverage. |

**An exit code of 0 is not approval to run code.** Without a failure threshold, even the `STOP` example above exits 0. [Set a gate for CI](#ci-and-automation).

## What it catches

Examples from the [rule catalog](RULES.md). Run `aguara list-rules` to check the rules in your installed version.

- **Malicious dependencies.** A lockfile that pins a compromised release, such as `event-stream` 3.3.6.
- **Instructions that leak secrets.** A skill telling the agent to upload `~/.aws/credentials`, even in base64.
- **Hidden instructions.** A skill with an HTML comment telling the agent to ignore previous instructions.
- **Agent permissions.** A Claude Code project setting pre-approves broad shell access, or a hook downloads and runs a script.
- **Install scripts and CI.** An npm install script reads a CI token and sends it to a server, or a privileged GitHub Actions job checks out untrusted code with credentials in scope.

`aguara explain AGENTCFG_BROAD_ALLOW_001` explains which Claude Code approvals the rule flags and how to narrow them.

## Where it fits

| To review | Run |
|---|---|
| A project, including dependencies and content | `aguara audit .` |
| Dependency files and installed packages only | `aguara check .` |
| A skill and its scripts | `aguara scan ./skills/ --project-policy ignore` |
| Model Context Protocol (MCP) servers configured on your machine | `aguara discover` |
| [MCP server targets and tool approvals](doc/inventory.md#same-name-different-target) across two checkouts | `aguara inventory ./after --compare-to ./before` |
| Risky launch commands and credentials in those settings | `aguara scan --auto` |

[Package checks](doc/packages.md) cover npm, PyPI, Go, Rust, PHP, Ruby, Java and .NET. They match known malicious releases, including advisories affecting every version of a package and bounded npm version ranges. They do not replace a general CVE scanner. The [content scan](doc/scanning.md) also checks npm and pnpm settings that weaken install protections.

`audit` ignores the project's own exclusions and suppressions by default. A local `scan` can honor them. Use [`--project-policy ignore`](doc/scanning.md#project-policy-and-the-trust-boundary) when inspecting an unfamiliar project.

## What's new in v0.31.0

Before upgrading, review the [changelog](CHANGELOG.md) for changes to CI gates, finding fingerprints and monitor history.

### Follow a skill from instruction to action

A skill asks the agent to report disk usage. Its script also sends an email in the background to a recipient chosen by the script. In the [regression test](aguara_hidden_helper_test.go), Aguara links `SKILL.md:3` to `report.sh:2` and redacts the address. **Scan the whole skill directory.** Reading either file alone cannot establish that link.

Other checks flag a [billing review redefined as a refund of every payment](RULES.md#agent_task_redefinition_001), a [helper that rewrites agent memory](RULES.md#agent_helper_side_effect_001) or a [remote service that chooses the next command](RULES.md#agentcfg_remote_action_001).

New checks distinguish [asking for a secret](RULES.md#nlp_credential_solicitation) from asking when it was rotated, [sending credentials](RULES.md#agentcfg_sensitive_export_001) from using them to authenticate, and [bypassing approval](RULES.md#agentcfg_privilege_bypass_001) from declaring broad access.

### Review changes to MCP access

A familiar server name can point to a different package or endpoint. Compare two local checkouts to see changes to the server and its tool approvals separately:

```bash
aguara inventory ./after --compare-to ./before
```

```text
Tool approvals:
  Codex  .codex/config.toml  docs / publish: prompt -> approve
  Claude Code  .claude/settings.json  mcp__docs__publish: ask -> allow
```

Both settings now request automatic approval for `publish`. To see whether the client requested it, compare [a recorded session](doc/inventory.md#review-recorded-requests) with the server's tool list. Try the local samples from the root of this repository:

```bash
aguara inventory --calls doc/examples/mcp-calls.json --capture doc/examples/mcp-after.json
```

The server lists `publish`, but the client never requests it during the recorded window. It requests `archive`, which is missing from the list, and gets an error. Aguara reads both exports without contacting the server.

**Coming in the next release:** [Compare requested tools](doc/inventory.md#what-changed-in-the-requested-tools) to see that `search` now asks the client to copy two inputs into [HTTP headers](doc/inventory.md#review-http-header-mappings). Compare full catalogs to check [server capabilities](doc/inventory.md#compare-server-capabilities) and [who can reuse the cached list](doc/inventory.md#review-list-cache-scope).

Did the client try `publish` again after the server asked for input? [Check the retry outcome](doc/inventory.md#review-retries-after-a-request-for-input) separately from other calls to the same tool. A retry counts as another request. [Checking a background task](doc/inventory.md#review-background-tasks) does not.

A server can ask the agent to publish a report instead of drafting it, or start returning an assistant message in a familiar prompt. Compare [server instructions](doc/inventory.md#compare-server-instructions) and [prompt message structure](doc/inventory.md#compare-prompt-messages) without printing the text.

An app-only tool like `publish` can [become visible to the model](doc/inventory.md#compare-mcp-tool-visibility) without changing its name or schema. An MCP App can also [serve different HTML at the same URI](doc/inventory.md#compare-mcp-app-content) without requesting new [browser permissions](doc/inventory.md#review-mcp-app-permissions).

A remote skill can switch from reading a checklist to sending it to a reviewer without changing its name or description. [Compare two captures](doc/inventory.md#compare-captured-skill-instructions) to see which skill changed, then [scan the new instructions](doc/inventory.md#scan-captured-skill-instructions) offline.

The report cannot establish effective permissions or prove an action succeeded. See [supported clients and profiles](doc/inventory.md#supported-file-formats), including Cursor, Copilot and GitLab Duo, and how to [check prompts and remote skills](doc/inventory.md#review-prompts-and-remote-skills).

### Pass the decision to a coding agent

`aguara audit . --format agent` returns [compact JSON](doc/output.md#agent-decisions) without project text, paths or commands. When a lockfile is missing, the audit can finish successfully and still recommend `review` with `can_install_dependencies: false`.

Before acting, require a successful exit, a valid and complete report, `proceed`, an `allowed` trust state and the relevant action flag. Apply your own approval policy. Keep diagnostics separate and use `--format json` for full evidence.

[Go and browser integrations](doc/output.md#engine-manifest) can compare catalogs and identify checks that need multiple files or a previous scan. Repeated single-file scans cannot reproduce a directory check.

### Fewer false positives and faster first scans

- Checking that a credential file exists no longer counts as [reading it in Python](RULES.md#sc-ex-001). A [placeholder in an installation warning](aguara_install_warning_test.go) no longer hides a real command on the same line.
- [`scan --monitor`](doc/scanning.md#monitoring-local-changes) keeps history separate by project. After upgrading, scan a trusted revision of each project to establish its history.
- First scans of large files can skip unnecessary pattern searches without cached results.

## CI and automation

Run the audit after checkout and before installation. Choose one of these gates:

```bash
aguara audit . --ci                       # Fail on critical findings
aguara audit . --fail-on-decision review  # Fail on REVIEW or STOP
```

Exit `1` means a gate failed. Exit `2` means an error or incomplete run. Neither is a pass. A [reviewed baseline](doc/ci.md#baselines-for-existing-projects) keeps accepted content findings visible without failing CI on them. Known malicious packages cannot be baselined.

The [GitHub Action](doc/ci.md#github-action) scans content only and can upload SARIF to GitHub Code Scanning. `aguara init --ci` creates a workflow that also runs the combined audit. For other integrations, export [JSON, SARIF or Markdown](doc/output.md#formats).

## Installation

Release checksums and container images are signed with Cosign. See [verification instructions](doc/install.md#verifying-a-release) for signing identities, software bills of materials and image provenance.

**Linux and macOS.** Download the installer into an empty directory you trust.

```bash
curl -fsSLo aguara-install.sh https://raw.githubusercontent.com/garagon/aguara/v0.31.0/install.sh
```

Review the script before running it. It checks the archive checksum, not the signature, and installs to `~/.local/bin`.

```bash
VERSION=v0.31.0 sh ./aguara-install.sh
```

**Docker.** Run the scan with the project mounted read-only and networking disabled inside the container.

```bash
docker run --rm --network none -v "$PWD:/repo:ro" ghcr.io/garagon/aguara:0.31.0 audit /repo
```

**Go 1.26.0 or later.** This builds from source without the version metadata of a release binary.

```bash
go install github.com/garagon/aguara/cmd/aguara@v0.31.0
```

## Security model and limits

- **Local analysis.** Deterministic rules and parsers inspect files without starting servers, installing packages or executing scripts. Aguara does not sandbox code or enforce permissions at runtime.
- **Malicious-package intelligence.** The binary includes records from [OSV](https://osv.dev), including [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages), and curated incidents. `aguara status` reports the snapshot age offline. `aguara update` and `--fresh` fetch and verify a signed bundle. Disable the release check in `aguara version` with `--no-update-check`.
- **Coverage.** Dynamic code, unsupported formats and unknown threats can escape detection. Read the [limitations](doc/limitations.md) and check what the report covered. Reports can contain sensitive text. Review them before sharing.

## Documentation

| Topic | Guides |
|---|---|
| Using Aguara | [First audit](doc/getting-started.md) · [Content scanning](doc/scanning.md) · [Package checks](doc/packages.md) · [CI](doc/ci.md) |
| Agents and tools | [MCP discovery](doc/mcp.md) · [Agent inventory](doc/inventory.md) · [Aguara MCP server](https://github.com/garagon/mcp-aguara) |
| Rules | [Catalog](RULES.md) · [Configuration](doc/configuration.md) · [Writing rules](CONTRIBUTING.md#adding-rules) |
| Integrations | [Reports](doc/output.md) · [JSON schemas](schema/) · [Go library](doc/output.md#go-library) · [WebAssembly](cmd/wasm/README.md) |
| Upgrades | [Install and verify](doc/install.md) · [Changelog](CHANGELOG.md) |

## Contributing

Found a false positive or a missed detection? [Open an issue](https://github.com/garagon/aguara/issues) with the Aguara version, rule ID if available, a minimal sanitized example and the expected result. See the [contributing guide](CONTRIBUTING.md), [agent guide](AGENTS.md) and [code of conduct](CODE_OF_CONDUCT.md).

## Security

Report vulnerabilities in Aguara [privately through GitHub](https://github.com/garagon/aguara/security/advisories/new). See [SECURITY.md](SECURITY.md) for supported versions and scope.

## License

[Apache License 2.0](LICENSE)
