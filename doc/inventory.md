# Agent inventory

*Coming in the next release.* Use this before opening a repository in an agent.
For example, a repository can point an agent at a new MCP server or request
automatic approval for a tool on a server you already know.

```bash
aguara inventory .                     # this directory's project settings only
aguara inventory                       # default user locations only
aguara inventory . --format json -o inventory.json
```

These are separate views. The command does not search parents or subdirectories
for other projects, combine settings, apply client defaults or infer workspace
trust. It reads files without running commands, resolving variables, contacting
services or asking servers for their tools. It does not consult the project's
Aguara policy. For security findings rather than an inventory, see
[MCP discovery and scanning](mcp.md).

Reviewing a pull request? [Compare project approvals](#compare-project-approvals)
to see whether it changes when the agent should ask before using a tool.
Already have a recording of the tool list? [Compare captured catalogs](#compare-captured-catalogs)
without starting a server. A capture report never reads the project or home directory.

## Reading the report

A Codex entry might show:

```text
codex  .codex/config.toml  [project]
  wiki  stdio  state: unspecified
    default approval: auto
    approval (publish): prompt
    allow: publish, search
```

This file names two tools. It requests a prompt for `publish`. It does not
establish that the server has either tool, that the agent loaded this file, or
that anyone published anything. Names repeated across files or scopes remain
separate declarations. Disabled entries are included.

- **State** reflects an explicit setting. `unspecified` means none was read;
  `unknown` means it could not be interpreted.
- **Filters** record names, not the result of combining rules. In JSON, `null`
  means absent or unreadable; `[]` means explicitly empty. An auto-approval
  list is not an allowlist. Claude selectors are separate from server entries.
- **Privacy**: the report includes server and tool identifiers. Review them
  before sharing. It omits command lines, URLs, headers, environment values,
  other permission strings and absolute project paths. Unsupported server labels
  become `[withheld]`; unreadable filters are not reported as empty.
- **Partial results**: exit 2 means a failure or an incomplete report. Check
  `partial` and each source's `issues` in the [JSON schema](../schema/inventory-report.schema.json).
  Valid siblings survive invalid entries. A missing file is skipped. A file
  over 1 MiB, an unreadable or malformed file, a symlink in the final component,
  or a path escaping the selected root is not read as a valid configuration.
  Exit 0 describes the supported sources only. An empty list does not mean a
  machine has no agents.

## Supported file formats

Paths are relative to the user's home directory or the selected project.
The client label identifies a format, not an installed application.

| Format | User | Project | What to look for |
|---|---|---|---|
| [Codex](https://developers.openai.com/codex/config-reference/) | `.codex/config.toml` | `.codex/config.toml` | `mcp_servers`, state, enabled and disabled tools, default and per-tool approval modes |
| [Claude Code](https://code.claude.com/docs/en/mcp) | `.claude.json`, `.claude/settings.json` | `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json` | User and project-local declarations; [MCP permission selectors](https://code.claude.com/docs/en/permissions) under allow, ask and deny |
| [Cursor / Grok](https://docs.grok.com/build/agents-window/mcp) | `.cursor/mcp.json` | `.cursor/mcp.json` | Shared format, reported once as `cursor` |
| [Grok terminal](https://docs.grok.com/build/settings/reference) | `.grok/config.toml` | `.grok/config.toml` | `mcp_servers` and explicit enabled state |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference) | `.copilot/mcp-config.json` | `.github/mcp.json`, `.mcp.json` | `tools` is the Copilot filter only. Shared `.mcp.json` is reported once as `shared-mcp`. |
| [VS Code](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | | `.vscode/mcp.json` | Editor-managed `servers`; forwarding to Copilot is not assumed |
| [Devin CLI and Desktop local](https://docs.devin.ai/cli/extensibility/mcp/configuration) | `.config/devin/mcp_config.json` | `.devin/mcp_config.json`, `.devin/mcp_config.local.json` | Dedicated files, disabled state and tools, not cloud sessions |
| [Google Antigravity](https://antigravity.google/docs/mcp/) | `.gemini/config/mcp_config.json` | `.agents/mcp_config.json` | Local commands, `serverUrl` or `url`, disabled state, enabled and disabled tools |
| [OpenCode](https://opencode.ai/docs/mcp-servers) | `.config/opencode/opencode.json` or `.jsonc` | `opencode.json` or `.jsonc` in the root or `.opencode/` | Direct `mcp` entries with `enabled` and nested `mcp.servers` with `disabled` |
| [Cline](https://docs.cline.bot/mcp/mcp-overview) | `.cline/data/settings/cline_mcp_settings.json`, VS Code extension storage | | Disabled state and auto-approvals |
| [Kiro](https://kiro.dev/docs/mcp/configuration/) | `.kiro/settings/mcp.json` | `.kiro/settings/mcp.json` | Disabled state, disabled tools and auto-approvals |
| [CodeRabbit v2](https://docs.coderabbit.ai/reference/configuration) | | `.coderabbit.yaml` | Repository policy only: `knowledge_base.mcp.usage` and the number of disabled labels. No cloud connections inferred. |

Claude Code stores local projects in a user file. The user report gives those
entries private ordinals such as `local-1`, not stable project IDs. The project
report never reads that user file. Neither report expands selectors or matches
them to a running server.

Cline extension storage is `globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`
under the standard VS Code user directory: `Library/Application Support/Code/User`
on macOS, `.config/Code/User` on Linux or `AppData/Roaming/Code/User` on Windows.
On Windows the default Devin path starts with `AppData/Roaming/devin/`.

Custom profiles, environment overrides, managed policies, plugin-provided
servers, cloud-only settings and live calls are outside this report. Use
`discover` for its [separate list of machine configurations](mcp.md).

## Compare project approvals

A documentation change can also change the approval settings for the tool
that publishes it. Compare two local copies of the same project before
opening the new one in your agent:

```bash
aguara inventory ./after --compare-to ./before
aguara inventory ./after --compare-to ./before --format json
```

```text
Project MCP settings: Codex and Claude Code
Changes by file, not effective permissions or observed tool calls.
  .codex/config.toml  docs / publish: prompt -> approve
  .claude/settings.json  mcp__docs__publish: ask -> allow
Codex tool filters (.codex/config.toml), separate from approvals:
  docs / disabled_tools: [archive] -> []
```

Here the project now requests approval in advance for `publish`. It also
removes `archive` from a disabled list. That second edit says nothing
about whether `archive` requires approval. Review the settings with the
person responsible for publishing. No tool was started to produce this report.

The earlier directory must be supplied explicitly. Aguara does not retrieve
a Git revision, check whether the two copies belong to the same repository,
or combine them with your home directory. Only these settings are compared:

- **[Codex](https://developers.openai.com/codex/config-reference/)**:
  `.codex/config.toml`, by MCP server name. An explicit per-tool mode takes
  precedence over the declared server default. Adding the same mode twice
  does not produce a second change. A server disabled on both sides or a
  tool excluded on both sides contributes no approval changes. Changes to
  an existing server's disabled state and to tool filters are separate.
  Names identify configuration entries, not authenticated endpoints.
- **[Claude Code](https://code.claude.com/docs/en/permissions)**:
  `.claude/settings.json` and `.claude/settings.local.json`, independently.
  For MCP selectors in each file, `deny` precedes `ask`, then `allow`.
  A simple server shorthand such as `mcp__docs` compares like
  `mcp__docs__*`. Global `*` ask and deny rules also apply to MCP. Literal
  names are checked against matching star patterns. For two patterns, only
  identical selectors and covering prefixes are resolved. Aguara does not
  enumerate a server's tools or apply the client's full policy.

Order and duplicate entries in lists do not matter. `unspecified` means no
matching setting in that file, not permission or denial. A missing file
contributes no declarations. Include local files consistently on both sides.
Use the ordinary inventory to inspect other clients and server declarations.

In JSON, `sources` describes the current files and `approval_diff.baseline_files`
lists the earlier relative filenames. `approval_diff.changes`
lists mode and selector changes, `filters` lists Codex filter edits and
`servers` records server state changes. Empty arrays mean no such change.
Changes alone exit 0. An incomplete input on either side, duplicate JSON
keys or an exceeded comparison budget (65,536 selector/glob pairs per file)
means exit 2 and **no** `approval_diff`. Check `sources[].issues`,
`baseline_issues` and `comparison_issues`. Claude settings comparisons
also limit JSON nesting to 64 levels and 100,000 values per file.

## Compare captured catalogs

A project can keep the same configuration while a server adds a tool or
changes what an existing tool accepts. To try this from the repository root:

```bash
aguara inventory --capture doc/examples/mcp-after.json \
  --compare-to doc/examples/mcp-before.json
```

In this [before](examples/mcp-before.json) and [after](examples/mcp-after.json)
pair the server adds `publish`. Its existing `search` tool now references an
MCP App and requests two parameters in HTTP headers. One parameter has a
credential-like name. Review the new schema before using this tool. No values
were observed and the report does not claim an exposure.

Omit `--compare-to` for a single listing. Use `--format json` for the
`advertised` object. The capture is **input**; the sanitized report alone
does not contain enough information to compare definitions later.

### Did the server change what it claims a tool can do?

Suppose a tool called `search` used to declare that it was read-only. The
next listing drops that declaration. The name and input schema stay the same:

```text
Changed: search (annotations)
  readOnlyHint: true -> false (default)
  destructiveHint: not applicable -> true (default)
  idempotentHint: not applicable -> false (default)
```

Review the tool before relying on it for read-only work. The server stopped
making a claim. The capture does not prove that the tool can write, that the
client granted permission, or that a write occurred.

The comparison uses the [MCP annotation defaults](https://modelcontextprotocol.io/specification/2026-07-28/schema#toolannotations).
`openWorldHint` defaults to true even on read-only tools. The destructive
and idempotent hints apply only when the tool is not declared read-only.
The JSON report records transitions in `diff.hint_changes` using `true`,
`false`, `default_true`, `default_false` and `not_applicable` as strings.

An SDK upgrade can start sending `idempotentHint: false` without changing
the meaning of any hint. These differences appear in
`diff.equivalent_annotations`, not as an annotation change in `diff.changed`.
A change to another field on the same tool still appears. A changed
annotation title or unknown extension stays visible as `annotations` without
exposing its contents. Invalid standard hint types make the capture partial.

### Capture format

Use a trusted client or test harness to export one ordered listing. Aguara
does not start a client, collect traffic, fetch schemas, load apps or cache
results. Do not feed it connection logs, tool calls, credentials or prompts.
Store any original captures privately; schemas and metadata may be sensitive.

| Field | Required content |
|---|---|
| `client`, `server`, `scope`, `access_profile` | Four non-secret labels chosen by the exporter, each 1-128 ASCII letters, digits, dots, hyphens or underscores. Use a stable, distinct server identifier per endpoint, not just its display name. Change the access profile when authorization changes. Never use a token. |
| `captured_at` | RFC 3339 timestamp of the listing. |
| `transport` | Optional: `stdio` or `streamable-http`. Omit if unknown. |
| `messages` | JSON-RPC 2.0 messages in order. Optional `server/discover` pair first, then one `tools/list` request and response per page. Keep matching IDs, pagination and any `notifications/tools/list_changed` in the window. |

The exporter supplies the context. Matching labels do not authenticate a
server or prove the access profile is accurate. A tool name identifies a
tool within that catalog only. An empty complete list and an interrupted
exchange have different meanings.

- **Compatibility.** Older captures may omit per-request protocol fields
  and `resultType`. Do not include the legacy handshake. For
  [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
  include each request's version and client capabilities in `params._meta`.
  The reader expects complete results with `ttlMs` and `cacheScope`. Page
  hints are reported, never used as proof of freshness. An intermediate
  `input_required` response is not a list; capture a new completed listing.
- **Context.** The optional discovery response supplies selected capability
  names and the [Skills and Tasks extensions](https://modelcontextprotocol.io/extensions/overview).
  They are not extra tools. A tool's [MCP App](https://modelcontextprotocol.io/extensions/apps/overview)
  reference appears by tool name only. No resource is read or rendered.
- **HTTP review.** Only a current, explicitly Streamable HTTP capture is
  checked for [parameter mappings](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).
  Aguara checks the header token, case-insensitive uniqueness, primitive
  type and static property path. An invalid mapping excludes the tool and
  marks the report partial. The sensitive-name count is a narrow heuristic,
  not a secret scan. No HTTP request, actual value or recipient is inferred.
- **Diff.** The current listing must be newer and have matching context,
  transport and protocol. The report compares names, description, input
  and output schemas, annotations and `_meta.ui.resourceUri`. It ignores
  object key order, but not array order or numeric spelling. Only the four
  standard boolean annotations receive the interpretation described above.
- **Gaps.** Exit 2 and no diff for incomplete pages, repeated cursors,
  duplicate tools, invalid entries, a list-change notification, or context
  mismatch. An unreadable or ambiguous envelope fails before reporting.
  Limits per file: 2 MiB, 512 messages, depth 64, 100,000 JSON values.
  Only one serial listing is supported, not multiplexed traffic. This is
  not a full protocol or JSON Schema validator.
