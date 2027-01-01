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
  <a href="#whats-new-in-v0320">New in v0.32.0</a> ·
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
- **One-time approvals (development builds).** A skill tells the agent to [reuse permission to publish](RULES.md#agent_approval_carryover_001) in future sessions even though the user limited it to one use.
- **Agent memory (development builds).** A skill asks the agent to remember its rules and [give them priority over future system instructions](RULES.md#agent_memory_override_001).
- **Install scripts and CI.** An npm install script reads a CI token and sends it to a server, or a privileged GitHub Actions job checks out untrusted code with credentials in scope.

`aguara explain AGENTCFG_BROAD_ALLOW_001` explains which Claude Code approvals the rule flags and how to narrow them.

**Scan the whole skill directory.** In [this example](aguara_hidden_helper_test.go), a disk usage skill calls a script that also sends email. Aguara links `SKILL.md:3` to `report.sh:2` without printing the recipient. Scanning either file alone misses that link. In development builds, [check the report](doc/output.md#evaluation-coverage) for helpers Aguara could not resolve.

## Where it fits

| To review | Run |
|---|---|
| A project, including dependencies and content | `aguara audit .` |
| Dependency files and installed packages only | `aguara check .` |
| A skill and its scripts | `aguara scan ./skills/ --project-policy ignore` |
| Model Context Protocol (MCP) servers configured on your machine | `aguara discover` |
| [MCP server targets and tool approvals](doc/inventory.md#same-name-different-target) across two checkouts | `aguara inventory ./after --compare-to ./before` |
| Risky launch commands and credentials in those settings | `aguara scan --auto` |

**For integrations (development builds):** [Review MCP approvals against recorded requests](doc/inventory.md#link-retained-approvals-to-recorded-requests). If a tool still has approval after its server moves, see whether the client requested it. Go and browser integrations must establish which settings and captures belong together.

[Package checks](doc/packages.md) cover npm, PyPI, Go, Rust, PHP, Ruby, Java and .NET. They match known malicious releases, including advisories affecting every version of a package and bounded npm version ranges. They do not replace a general CVE scanner. The [content scan](doc/scanning.md) also checks npm and pnpm settings that weaken install protections.

`audit` ignores the project's own exclusions and suppressions by default. A local `scan` can honor them. Use [`--project-policy ignore`](doc/scanning.md#project-policy-and-the-trust-boundary) when inspecting an unfamiliar project.

## What's new in v0.32.0

### Which approvals follow a server to a new host?

A pull request moves the `docs` MCP server to a new host. The line approving `publish` hasn't changed. Before merging, check which tools the file still approves for that server:

```bash
aguara inventory ./after --compare-to ./before
```

```text
Server identity changes:
  Codex  .codex/config.toml  docs: origin
    Still approved in this file: publish
```

Should the new host receive publication requests? Aguara [checks explicit approvals in the same file](doc/inventory.md#same-name-different-target) for Codex, Kiro, Cline and GitLab Duo. The setting alone doesn't tell you what the client allowed or used.

### Which changes affected tools the client requested?

Try the [sample session](doc/examples/mcp-calls.json) and two saved tool lists from the root of this repository:

```bash
aguara inventory --calls doc/examples/mcp-calls.json \
  --capture doc/examples/mcp-after.json \
  --compare-to doc/examples/mcp-before.json
```

```text
Requested tools compared with 2026-12-01T09:00:00Z
  Changed: search (inputSchema, _meta.ui.resourceUri)
    HTTP header mappings added: 2 (1 sensitive name to review)
```

The server added `publish`, but the client never requested it during this session. It requested `search` twice. Review the two inputs the server now asks the client to copy into [HTTP headers](doc/inventory.md#review-http-header-mappings). The export doesn't establish which values, if any, were sent.

**For integrations (development builds):** If tomorrow's listing is identical to today's, those two header mappings are still worth reviewing. [Compare the current tools with both the previous list and a reference you chose](doc/inventory.md#compare-tools-against-a-review-reference) in Go or WebAssembly. A repeated change doesn't become an approval.

With local captures you can also:

- Check when an [app-only tool becomes visible to the model](doc/inventory.md#compare-mcp-tool-visibility) or an [MCP App serves different HTML at the same URI](doc/inventory.md#compare-mcp-app-content).
- Compare [server instructions](doc/inventory.md#compare-server-instructions), [prompt message structure](doc/inventory.md#compare-prompt-messages) and [remote skill instructions](doc/inventory.md#compare-captured-skill-instructions). [Scan a captured `SKILL.md`](doc/inventory.md#scan-captured-skill-instructions) without fetching the skill.
- Distinguish a [retry after a request for input](doc/inventory.md#review-retries-after-a-request-for-input) from another call to the same tool, and check the last recorded [background task status](doc/inventory.md#review-background-tasks).

All comparisons run offline. The [inventory guide](doc/inventory.md) covers supported formats and gaps in the evidence. See the [changelog](CHANGELOG.md) for upgrade notes, more precise [dotenv checks](RULES.md#cred_021) and improvements to repeated browser scans.

## In development: reviewing Skill updates

A Skill still promises a disk usage report. Its instructions and script both changed. Does the report now go to someone else?

[Review a captured Skill with its scripts](doc/inventory.md#review-a-captured-skill-with-its-helpers) or [compare two complete versions](doc/inventory.md#compare-complete-skill-revisions) in Go or WebAssembly. Aguara links the instruction to the operation in each version. It can flag a change of fixed email recipient or HTTP origin without revealing either address.

If an unchanged icon is skipped, you can still [compare the scanned files](doc/inventory.md#when-a-skill-includes-files-aguara-skips). The report keeps the whole Skill marked incomplete. A missing script or ambiguous instruction prevents the comparison.

## CI and automation

Run the audit after checkout and before installation. Choose one of these gates:

```bash
aguara audit . --ci                       # Fail on critical findings
aguara audit . --fail-on-decision review  # Fail on REVIEW or STOP
```

Exit `1` means a gate failed. Exit `2` means an error or incomplete run. Neither is a pass. A [reviewed baseline](doc/ci.md#baselines-for-existing-projects) keeps accepted content findings visible without failing CI on them. Known malicious packages cannot be baselined.

The [GitHub Action](doc/ci.md#github-action) scans content only and can upload SARIF to GitHub Code Scanning. `aguara init --ci` creates a workflow that also runs the combined audit. For other integrations, export [JSON, SARIF or Markdown](doc/output.md#formats).

### Pass the decision to a coding agent

`aguara audit . --format agent` returns [compact JSON](doc/output.md#agent-decisions) without project text, paths or commands. When a lockfile is missing, the audit can finish successfully and still recommend `review` with `can_install_dependencies: false`.

Before acting, require a successful exit, a valid and complete report, `proceed`, an `allowed` trust state and the relevant action flag. Apply your own approval policy. Keep diagnostics separate and use `--format json` for full evidence.

[Go and browser integrations](doc/output.md#engine-manifest) can check which rules need multiple files or a previous scan. The [development build](doc/output.md#scan-related-files-in-memory) can review a Skill and its helpers together in memory. If a Skill asks for a report but its helper also sends it, [structured evidence](doc/output.md#skill-action-evidence) points to both lines and identifies whether the helper chose the recipient. If the helper is unavailable, reviewers can [locate the instruction that calls it](doc/output.md#locate-unresolved-skill-helpers).

## Installation

Release checksums and container images are signed with Cosign. See [verification instructions](doc/install.md#verifying-a-release) for signing identities, software bills of materials and image provenance.

**Linux and macOS.** Download the installer into an empty directory you trust.

```bash
curl -fsSLo aguara-install.sh https://raw.githubusercontent.com/garagon/aguara/v0.32.0/install.sh
```

Review the script before running it. It checks the archive checksum, not the signature, and installs to `~/.local/bin`.

```bash
VERSION=v0.32.0 sh ./aguara-install.sh
```

**Docker.** Run the scan with the project mounted read-only and networking disabled inside the container.

```bash
docker run --rm --network none -v "$PWD:/repo:ro" ghcr.io/garagon/aguara:0.32.0 audit /repo
```

**Go 1.26.0 or later.** This builds from source without the version metadata of a release binary.

```bash
go install github.com/garagon/aguara/cmd/aguara@v0.32.0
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

Building a review tool? In development builds, Go and WebAssembly can
[identify candidate files by name](doc/output.md#preview-a-selection-by-name)
before reading them, including extensionless rules such as `.cursorrules`.
After a scan, [locate a redacted match](doc/output.md#pattern-evidence)
or [show where a skill asks to reuse a one-time approval](doc/output.md#session-instruction-evidence)
without copying the instructions into the report.

## Contributing

Found a false positive or a missed detection? [Open an issue](https://github.com/garagon/aguara/issues) with the Aguara version, rule ID if available, a minimal sanitized example and the expected result. See the [contributing guide](CONTRIBUTING.md), [agent guide](AGENTS.md) and [code of conduct](CODE_OF_CONDUCT.md).

## Security

Report vulnerabilities in Aguara [privately through GitHub](https://github.com/garagon/aguara/security/advisories/new). See [SECURITY.md](SECURITY.md) for supported versions and scope.

## License

[Apache License 2.0](LICENSE)
