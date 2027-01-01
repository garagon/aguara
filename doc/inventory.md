# Agent inventory

Use this before opening a repository in an agent.
A repository can keep the name `docs` and its tool approvals while changing
the package your agent starts or the service that receives requests.

```bash
aguara inventory .                     # this directory's project settings only
aguara inventory                       # default user locations only
aguara inventory . --format json -o inventory.json
```

These are separate views. The command does not search parents or subdirectories
for other projects, combine settings, apply client defaults or infer workspace
trust. It reads files without running commands, resolving variables, contacting
services or asking servers for their tools. It does not consult the project's
Aguara policy. To check instructions in a local MCP export, [scan captured
skill instructions](#scan-captured-skill-instructions). For configuration findings, see
[MCP discovery and scanning](mcp.md).

Reviewing a pull request? [Compare project approvals](#compare-project-approvals)
to see what changed before opening the checkout in your agent. For settings
outside the repository, [compare user snapshots](#compare-user-snapshots).
For Docker MCP Toolkit, [inspect a profile export](#docker-mcp-toolkit).
With a local export, compare [tool catalogs](#compare-captured-catalogs),
[MCP App permissions](#review-mcp-app-permissions) or
[prompts and remote skills](#review-prompts-and-remote-skills). These modes
read only the files you supply.
For a recorded session, review [which tools the client requested](#review-recorded-requests),
[how retries ended](#review-retries-after-a-request-for-input) and
[what happened to background tasks](#review-background-tasks).

**Upgrading to v0.32.0?** The [inventory report](output.md#inventory-reports)
uses schema `1.14`. The [call export](#exporting-from-a-client) is still
version `1`. Upgrade readers before exporting `task_status` events or
`retry_of` links. Older readers reject these additions.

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
  list is not a tool visibility filter. A selector is not a list of live tools.
- **Privacy**: the report includes server, tool and plugin identifiers,
  selectors and relative filenames, including agent profile names. Review
  them before sharing. It omits commands, URLs, headers, environment values,
  other permission strings and absolute project paths. Unsupported server labels
  become `[withheld]`; unreadable filters are not reported as empty.
- **Partial results**: exit 2 means a failure or an incomplete report. Check
  `partial` and each source's `issues` in the [JSON schema](../schema/inventory-report.schema.json).
  The inventory keeps readable entries from incomplete files, but
  [comparisons](#comparison-results) skip those files entirely. A missing
  file supplies no declarations. Files over 1 MiB, unreadable or malformed
  files, duplicate JSON keys, a symlink in the final component, or a path
  escaping the selected root prevent a complete inventory.
  Exit 0 describes the supported sources only. An empty list does not mean a
  machine has no agents.

## Supported file formats

Paths are relative to the user's home directory or the selected project.
The client label identifies a format, not an installed application.

| Format | User | Project | What to look for |
|---|---|---|---|
| [Codex](https://developers.openai.com/codex/config-reference/) | `.codex/config.toml` | `.codex/config.toml` | `mcp_servers`, state, enabled and disabled tools, default and per-tool approval modes |
| [Codex plugins](https://developers.openai.com/plugins/build/plugins) | Plugin overrides in `.codex/config.toml` | Same overrides; `plugin.json` or `.codex-plugin/plugin.json` at the selected root | [Plugin-specific settings, bundled servers and registered app references](#codex-plugins) |
| [Claude Code](https://code.claude.com/docs/en/mcp) | `.claude.json`, `.claude/settings.json` | `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json` | User and project-local declarations; [MCP permission selectors](https://code.claude.com/docs/en/permissions) under allow, ask and deny |
| [Claude Code subagents](https://code.claude.com/docs/en/sub-agents) | `.claude/agents/*.md` | Same as user | Server references, inline servers and MCP selectors in `tools` and `disallowedTools` |
| [Cursor / Grok editor](https://docs.grok.com/build/agents-window/reference/permissions) | `.cursor/mcp.json`, `.cursor/permissions.json` | Same as user | Shared format, reported once as `cursor`. Server declarations and `mcpAllowlist`. |
| [Grok terminal](https://docs.grok.com/build/settings/reference) | `.grok/config.toml` | `.grok/config.toml` | `mcp_servers`, enabled state and MCP selectors under `[permission]` |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference) | `.copilot/mcp-config.json`, `.copilot/permissions-config.json` or its [legacy filename](#compare-user-snapshots) | `.github/mcp.json`, `.mcp.json` | Saved user approvals by location. `tools` is a Copilot filter only. Shared `.mcp.json` is reported once as `shared-mcp`. |
| [Copilot custom agents](https://docs.github.com/en/copilot/reference/custom-agents-configuration) | `.copilot/agents/*.md` | `.github/agents/*.md` | Profile tool selectors and inline `mcp-servers`. Excludes VS Code-only profiles. |
| [GitLab Duo](https://docs.gitlab.com/user/gitlab_duo/model_context_protocol/mcp_clients/) | `.gitlab/duo/mcp.json` | `.gitlab/duo/mcp.json` | Server transports and `approvedTools`, keeping named tools separate from blanket approval |
| [Qwen Code](https://qwenlm.github.io/qwen-code-docs/en/users/features/mcp/) | `.qwen/settings.json` | Same as user | Server selection patterns, tool filters and conditional `trust` |
| [Kimi Code](https://www.kimi.com/en/help/kimi-code/cli-mcp) | `.kimi-code/mcp.json` | Same as user | Server declarations, project overrides, deferred loading and tool filters |
| [Goose](https://goose-docs.ai/docs/guides/config-files/) | `.config/goose/config.yaml` and `permission.yaml` in that directory | | External stdio and streaming HTTP extensions, available tools and explicit user decisions |
| [Docker MCP Toolkit](#docker-mcp-toolkit) | `.docker/mcp/registry.yaml`, `.docker/mcp/tools.yaml` | Gateway arguments in supported server declarations | Registry selections, tool lists and explicit profile exports |
| [VS Code](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | | `.vscode/mcp.json` | Editor-managed `servers`; forwarding to Copilot is not assumed |
| [Devin CLI and Desktop local](https://docs.devin.ai/cli/extensibility/mcp/configuration) | `.config/devin/mcp_config.json` and `config.json` in the same directory | `.devin/mcp_config.json`, `.devin/config.json` and their `.local.json` variants | Server state, disabled tools and MCP permission rules. No cloud sessions. |
| [Google Antigravity](https://antigravity.google/docs/mcp/) | `.gemini/config/mcp_config.json`, `.gemini/antigravity-cli/settings.json` | `.agents/mcp_config.json` | Server state, tool filters and user-level [CLI permission rules](https://antigravity.google/docs/permissions/) |
| [OpenCode](https://opencode.ai/docs/mcp-servers/) | `.config/opencode/opencode.json` or `.jsonc` | `opencode.json` or `.jsonc` in the root or `.opencode/` | Direct `mcp` entries with `enabled`, or v2 `mcp.servers` with `disabled` and [ordered permissions](https://opencode.ai/docs/permissions/) |
| [Cline](https://docs.cline.bot/mcp/mcp-overview) | `.cline/data/settings/cline_mcp_settings.json`, VS Code extension storage | | Disabled state and auto-approvals |
| [Kiro](https://kiro.dev/docs/mcp/configuration/) | `.kiro/settings/mcp.json` | `.kiro/settings/mcp.json` | Disabled state, disabled tools and auto-approvals, not CLI agent profiles |
| [T3 Code](https://t3.codes/docs/tools) | `.t3/userdata/settings.json` | Overrides inside the user file only | Environment servers, project replacements and enabled flags. No copies attributed to individual agents. |
| [Factory Droid](https://docs.factory.com/harness/mcp) | `.factory/mcp.json` | Same as user | Local commands, HTTP or SSE endpoints, disabled state and `enabledTools`/`disabledTools` filters. No ancestor search or organization policy. |
| [Warp](https://docs.warp.dev/agents/capabilities/mcp/) | `.warp/.mcp.json` | Same as user | Warp's own declarations. Optional imports from other agents are not counted again. |
| [Amp](https://ampcode.com/docs/customize/mcp) | `.config/amp/settings.json` or `settings.jsonc` | `.amp/settings.json` or `settings.jsonc` | Literal `amp.mcpServers` key. No skill bundles or managed remote connections. |
| [CodeRabbit v2](https://docs.coderabbit.ai/reference/configuration) | | `.coderabbit.yaml` | Repository policy only: `knowledge_base.mcp.usage` and the number of disabled labels. No cloud connections inferred. |

Claude Code stores local projects in a user file. The user report gives those
entries private ordinals such as `local-1`, not stable project IDs. The project
report never reads that user file. Neither report expands selectors or matches
them to a running server.

Cline extension storage is `globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`
under the standard VS Code user directory: `Library/Application Support/Code/User`
on macOS, `.config/Code/User` on Linux or `AppData/Roaming/Code/User` on Windows.
On Windows, user settings for Devin, GitLab Duo and Goose start with
`AppData/Roaming/devin/`, `AppData/Roaming/GitLab/duo/` and
`AppData/Roaming/Block/goose/config/`, respectively.

Nonstandard paths, environment overrides, managed policies, cloud-only
settings and live calls are outside this report. Use
`discover` for its [separate list of machine configurations](mcp.md).

### Agent profiles

If `.claude/agents/review.md` lists `mcpServers: [docs]`, the subagent refers
to a server defined elsewhere. The report records `docs` under `selections`,
not as a second server. A connection defined inline counts as a declaration.
For Copilot, a change from `docs/read` to `docs/*` widens a selector. It
does not prove that `docs` offers more tools or that any call was approved.
An extension can also use a slash-qualified name. To count an inline
`mcp-servers` entry, Aguara looks for a transport and a `tools` list.
Local servers also need an `args` list, even if it is empty.

Only the leading YAML frontmatter is read for settings. Examples in the
body do not count. The profile's `tools` selection includes only qualified
names and `*`, so `[]` can also mean a list containing only built-in tools.
An omitted field stays absent. The report keeps relative filenames, not
the agent's description or instructions.

Each listed directory is read one level deep, up to 256 directory entries,
32 Markdown files, 128 KiB per file and 1 MiB total. An incomplete directory
listing prevents comparison of that directory. A malformed individual file
only excludes that file. YAML aliases and duplicate keys are not accepted.

### Codex plugins

Compare `.codex/config.toml` to see whether a particular plugin now
pre-approves a tool. The plugin key, such as `docs@local`, keeps the
overrides separate from a server with the same name in another plugin.
Settings alone do not imply installation.

To inspect the package itself, point `aguara inventory ./my-plugin` at
its root. Portable plugins use the Agent Plugins 1.0.0 schemas in `plugin.json`
and `mcp.json`. Legacy manifests can define servers inline or refer to
`.mcp.json`. A shared `mcpServers` map is counted once. Registered app
references in `.app.json` are reported by name; an ID change is shown
without disclosing either ID. Aguara never follows arbitrary manifest paths
or searches marketplaces and install caches.

### Docker MCP Toolkit

An agent can start one `docker mcp gateway run` process for several servers.
The report shows explicit `--servers` and `--tools` selections and whether
the gateway requests a profile or all servers. A gateway disabled in both
snapshots stays in the inventory, but changes to its selections are skipped.
Aguara does not read files named in arguments. User registry entries and
tool lists are separate selections, not additional server declarations.

If you have [exported a profile](https://docs.docker.com/reference/cli/docker/mcp/profile/export/),
inspect it on its own or compare two exports with the same ID:

```bash
aguara inventory --docker-profile after.yaml
aguara inventory --docker-profile after.yaml --compare-to before.json
```

The command reads only those version 1 exports. It uses `snapshot.server.name`
to match image, registry and remote entries. Without a name it shows
`[unresolved]` and withholds the comparison. Duplicate names or different
profile IDs also prevent a diff. No Docker daemon, credential store or
network connection is needed.

## Compare project approvals

A documentation change can also change the approval settings for the tool
that publishes it. Compare two local copies of the same project before
opening the new one in your agent:

```bash
aguara inventory ./after --compare-to ./before
aguara inventory ./after --compare-to ./before --format json
```

```text
MCP settings (project)
Changes by file, not effective permissions or observed tool calls.
Tool approvals:
  Codex  .codex/config.toml  docs / publish: prompt -> approve
  Claude Code  .claude/settings.json  mcp__docs__publish: ask -> allow
Tool filters (not approvals):
  Codex  .codex/config.toml  docs / disabled_tools: [archive] -> []
```

Here the project now requests approval in advance for `publish`. It also
removes `archive` from a disabled list. That second edit says nothing
about whether `archive` requires approval. Review the settings with the
person responsible for publishing. No tool was started to produce this report.

The earlier directory must be supplied explicitly. Aguara does not retrieve
a Git revision, check whether the two copies belong to the same repository,
or combine them with your home directory. A missing file contributes no
declarations. Include local files consistently on both sides.

### Reading a change

- **Tool approvals** show a change to a mode, selector or auto-approval.
  `unspecified` means no matching declaration in that file, not a denial.
- **Server declarations** show additions, removals and changes to disabled
  state.
- **Server identity changes** show when a name present on both sides
  [points to a different target](#same-name-different-target).
- **Tool filters** track which names a client lists or excludes. For
  example, adding `archive` to Copilot's `tools` does not approve a call.
- **Selections** record references and lists in their original scope,
  such as the servers selected by a subagent or a Docker gateway.
- **Policy settings** include a CodeRabbit usage change or a different
  set of excluded servers, even if the count stays the same. The report
  never lists CodeRabbit's private server labels.

### Same name, different target

Suppose `docs` in `.mcp.json` moves to a different host, and `search` in
`.cursor/mcp.json` starts a different package with `npx`. Even with no
approval changes, the comparison shows:

```text
Server identity changes:
  Shared MCP  .mcp.json  docs: origin
  Cursor / Grok  .cursor/mcp.json  search: entry point
```

Review the corresponding lines in the two files. The report names the
changed parts, never the old or new values or hashes. A change calls for
review; it does not prove compromise or authenticate the running server.

A pull request can move `docs` to a new
host without touching the approval for `publish`. In that case the
comparison also shows which approvals to review:

```text
Server identity changes:
  Codex  .codex/config.toml  docs: origin
    Still approved in this file: publish
```

Check whether the new destination should receive publication requests.
The file still names `publish`; it does not prove the client loaded the
setting, the new server offers the tool or a request was made.

Aguara compares explicit tool names in both copies of the same server
declaration: Codex per-tool `approval_mode = "approve"`, Kiro and Cline
`autoApprove` lists, and GitLab Duo `approvedTools` lists. It skips disabled
servers and tools excluded on either side. It does not expand wildcards,
infer names from server defaults or combine permissions from different
files. The terminal lists up to three names per server.

| JSON field in `changed` | What changed |
|---|---|
| `transport` | Local process vs remote URL, or a change among explicit HTTP, SSE and WebSocket transports. Unspecified remote transport is not assumed to be SSE. |
| `command` | The literal executable. Aguara does not resolve `PATH` or follow symlinks. |
| `entrypoint` | A recognized package or version with `npx` or `uvx`, a Node script, or a Python script or module under the same launcher. |
| `origin` | Scheme, host or non-default port. Host case and default port spellings are normalized. |
| `path` | URL path, keeping escaped separators distinct. Credential-shaped segments are masked. |
| `profile` | The Docker gateway selected a different named profile. |
| `image` | The image reference changed for a server in a Docker profile. |
| `source` | The Docker entry changed source type or registry location. |

Only compare a name within one file and scope. Servers explicitly disabled
on both sides are skipped. A literal `mcp-remote` URL, directly or under
`npx`, is compared like a remote endpoint. Other arguments, shell fragments,
headers, environment values, URL user information, queries and fragments
are outside the comparison. Unknown launcher options and variable references
can leave the target unresolved. An unchanged report cannot rule out a
different program or service behind the same declaration.

### How clients differ

- **GitLab Duo**: `approvedTools: true` covers current and future tools.
  A list approves named tools only. A list containing `"*"` is ambiguous:
  Aguara marks it incomplete rather than claiming blanket approval.
- **Qwen Code**: `trust: true` only skips confirmation in a trusted
  workspace. The report preserves `mcp.allowed` and `mcp.excluded` patterns
  separately from each server's `includeTools` and `excludeTools`.
- **Kimi Code**: a project entry can change `enabled`, `deferred` or tool
  lists without declaring a connection. These overrides are listed under
  `inherited`. If both entries explicitly disable the server, the comparison
  skips changes to its tool lists and deferred loading. The command does not
  consult the user's connection.
- **Goose**: extension availability and user approvals are independent.
  Only explicit `extension__tool` entries under `user` in `permission.yaml`
  are compared. Generated `smart_approve` decisions are excluded.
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
  `mcp__docs__*`. An [allow pattern](https://code.claude.com/docs/en/permissions#tool-name-wildcards)
  needs a literal server prefix. For example, `mcp__docs__get_*` can grant
  access, while `mcp__*` and `mcp__docs_*` cannot. Aguara counts the latter
  in `ignored_allow_globs` instead of reporting a grant or discarding valid
  rules in the same file. Global `*` ask and deny rules also apply to MCP. Literal
  names are checked against matching star patterns. For two patterns, only
  identical selectors and covering prefixes are resolved. Aguara does not
  enumerate a server's tools or apply the client's full policy.
- **Cursor / Grok editor**: `mcpAllowlist` uses case-insensitive `server:tool`
  patterns. An explicit empty list differs from no override. Terminal
  commands and classifier instructions are excluded.
- **Grok terminal**: `MCPTool(docs__publish)` and the structured `mcp` rule
  for `docs__publish` describe the same selector. Deny takes precedence
  over ask, then allow. The editor and terminal settings stay separate.
- **[Devin](https://docs.devin.ai/cli/reference/permissions)**: deny wins.
  Within one file, an equal or more specific MCP allow can override ask.
  The check distinguishes `mcp__*`, `mcp__docs__*` and `mcp__docs__publish`.
  Devin [migrates legacy server declarations](https://docs.devin.ai/cli/extensibility/mcp/configuration)
  from its main config on startup. Aguara reads `mcpServers` there and in
  dedicated MCP files, keeping the source paths separate. A declaration
  moving between files does not imply a change in tool approval.
- **OpenCode**: both `opencode.json` and `opencode.jsonc` accept comments
  and trailing commas. The [direct MCP format](https://opencode.ai/config.json)
  can toggle a server defined elsewhere with only `{"enabled": false}` or
  `{"enabled": true}`. Aguara lists these under `server_overrides`. Adding
  or removing a toggle changes a policy, not the server count. A file mixing
  direct declarations with `mcp.servers` is not compared.
  In v2, order matters. The last matching entry in `permissions`
  wins. Aguara compares `docs_publish` and `docs_*` only for servers
  declared in the same `mcp.servers` object. The global `*` fallback is a
  policy, not a list of grants. Ambiguous server prefixes and unsupported
  MCP patterns can make the comparison partial. Agent-specific rules and
  legacy permissions are not evaluated.
- **Kiro and Cline**: changes to `autoApprove` are independent of the
  server state. Kiro's `*` covers all tools. Cline matches literal names.
  A tool excluded on both sides produces no approval change.
  Moving a Cline endpoint into the CLI's `transport` object does not change
  approvals. Aguara reads `autoApprove` and `disabled` on the server itself,
  not inside `transport`.

## Compare user snapshots

For settings outside version control, save copies of the relevant files
under the **User** paths above. Keep their directory structure. You do not
need to copy an entire home directory. Treat the files as sensitive.

```bash
aguara inventory ./user-after --compare-to ./user-before --user-snapshots
```

```text
MCP settings (user)
Changes by file, not effective permissions or observed tool calls.
Tool approvals:
  Copilot CLI  .copilot/permissions-config.json  location-1  docs/*: unspecified -> allow
  Antigravity  .gemini/antigravity-cli/settings.json  docs/publish: ask -> allow
  Cline  .cline/data/settings/cline_mcp_settings.json  docs / publish: unspecified -> autoApprove
```

Both directories are required. No fallback to your live home directory.
`.claude.json` is excluded because its local project ordinals are not
stable between reports. Antigravity CLI compares `mcp(server/tool)`,
`mcp(server/*)` and `mcp(*)` in its explicit allow, ask and deny lists.

For T3 Code, a server in `projectSettingsOverrides` can replace an environment
server. An `enabled` flag alone is a toggle, not another server. The report
keeps both levels separate. It matches projects only by identical private
keys, labels them `project-1`, `project-2` and so on in the current snapshot,
and reports counts for unmatched projects with MCP settings. A new project
that happens to occupy an old ordinal is not a server identity change.
The project IDs, secrets and settings of the underlying providers are not
included in that source.

For [Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference),
each snapshot uses `.copilot/permissions-config.json` if present. Only
when that file is absent does Aguara read `.copilot/permissions-config`.
Renaming the file alone produces no approval change. A malformed JSON
file makes the comparison partial even if the older file is valid.

`docs/*` represents an explicit `toolName: null`, not a literal star.
Only `kind: mcp` approvals at exactly matching locations are compared.
The location label is local to the current report; paths and their hashes
are not exported. Locations with approvals that exist on only one side
are counted separately. Sampling and command approvals are outside the
comparison.

## Comparison results

In JSON, `sources` describes current settings and `approval_diff.baseline_files`
lists earlier relative filenames. `changes`, `filters`, `servers` and the optional
`server_identity_changes`, `selections` and `policies` arrays describe separate kinds of
changes. Order and duplicates in name lists do not affect the result.

Inventory JSON includes the full sorted
list in `server_identity_changes[].retained_approvals` when it can confirm
named approvals in both snapshots. The field is otherwise absent. These
names do not count as approval changes in `changes`. The same distinction
applies to files compared successfully in a partial report.

Changes alone exit 0. If a file cannot be read or interpreted in either
snapshot, Aguara skips that file on **both** sides. It still compares other
files, even settings for the same client. For example, if a Cursor file
is invalid, you can still see a Codex tool setting change from `prompt`
to `approve`:

```text
Comparison incomplete: 1 of 2 files compared.
Skipped:
  Current  .cursor/mcp.json: invalid_endpoint
Tool approvals:
  Codex  .codex/config.toml  docs / publish: prompt -> approve
Compared files:
  .codex/config.toml
```

An incomplete comparison exits 2, sets `partial: true` and omits
`approval_diff`. When at least one file was compared, `partial_approval_diff`
contains the same change lists, plus `compared_files` and `skipped_files`.
Its `baseline_files` includes only compared files present in the earlier
snapshot. An empty list of changes says nothing about skipped files. If
no file could be compared, neither diff is present.

In CI, check the exit code and `partial` before accepting a result. Review
`sources[].issues` for current settings, `baseline_issues` for earlier ones,
and `comparison_issues` for files that exceeded the comparison budget
(65,536 selector/glob pairs per file). A skipped file never counts as a
removed server or revoked approval. JSON settings are limited to 64 levels
of nesting and 100,000 values per file. Do not use an input path as `-o`.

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

### Compare tools against a review reference

In development builds after v0.32.0, [Go](../discover/tool_catalog_comparison.go)
and [WebAssembly](../cmd/wasm/README.md#compare-mcp-tool-catalogs)
can answer two questions about the same listing. What changed since the
last observation? What still differs from the version you reviewed?

Suppose you reviewed the [first listing](examples/mcp-before.json) on Tuesday.
Wednesday's [update](examples/mcp-after.json) requests two inputs in HTTP
headers. Thursday's listing repeats Wednesday's definitions with a new
timestamp. Compare the three original captures, not their reports:

```go
report, err := discover.CompareMCPToolCatalogs(ctx, wednesday, thursday, tuesday)
```

| Result | In this example |
|---|---|
| `previous.diff` | No new changes since Wednesday. |
| `reference.diff` | Since Tuesday: new `publish` tool, new App reference for `search`, two new parameter-to-header mappings, and changes to server capabilities and list caching. |
| `reference.input_changes.search.relation` | `narrowed`. Tuesday's schema allowed arbitrary extra properties. The two new properties now accept only strings. The separate HTTP mapping change still deserves review. |

Pass `nil` as the third argument for a two-way comparison. If you reviewed
Wednesday's listing, pass its bytes as both the first and third arguments.
Neither the capture nor a previous call can choose a reference. Establish server
identity, account, profile and provenance outside Aguara. The reference is
a comparison point, not evidence that an approval exists or is still valid.

**Reading each side.** Only `status: "compared"` has a `diff`. Read it
even when the other side is `withheld`. A reason such as `context_mismatch`,
`different_client_capabilities` or `missing_page` explains why a comparison
is missing. With both comparisons available, `reappeared` lists names present
in the reference and now, but missing from the previous complete listing.
Review them as returning names, not proof of the same implementation.

**Input changes.** Only changed `inputSchema` fields on shared tool names
get a relation. Compare the accepted objects in both directions:

| Relation | What the current schema accepts |
|---|---|
| `widened` | All previous inputs plus at least one new input. |
| `narrowed` | Some previous inputs are excluded, with no new ones. |
| `mixed` | Some inputs became valid and others stopped being valid. |
| `equivalent` | The same set. A description, default or ordering can still change. |
| `unknown` | The report retains the structural change and gives a reason. |

Aguara checks a limited, satisfiable fragment of [JSON Schema 2020-12](https://json-schema.org/draft/2020-12/json-schema-validation)
(the [MCP default](https://modelcontextprotocol.io/specification/2026-07-28/basic))
and explicitly declared [Draft 7](https://json-schema.org/draft-07/draft-handrews-json-schema-validation-01).
It handles flat objects, declared required fields, boolean `additionalProperties`,
scalar types and finite string enums. Up to 64 properties and 64 options
per field. An identical optional URI format can remain in both schemas
of the same dialect. For a change only to the root `$defs` in 2020-12,
the checker can also prove equivalence when no constraint uses the definitions.
References, unsupported constraints, other dialects or exhausted limits
can leave the relation unknown. No reference is fetched. The comparison
does not validate a server implementation or inspect any actual arguments.

**Inputs and errors.** Use the [capture format](#capture-format), with
explicit transport and MCP 2026-07-28. Use complete lists and matching
client capabilities across discovery, list pages and any App reads.
Resumed requests are not compared. The current capture must be newer
than the previous one; a distinct reference must predate the previous
capture. Each input is limited to 2 MiB and the
total to 4 MiB. Empty inputs, size errors or invalid required envelopes
fail the call. A malformed reference within the byte limits withholds just
that comparison (`invalid_reference`). The result identifies tool names
and timestamps but omits schema values, URLs and access profile labels.
For evidence of actual requests, see [recorded requests](#review-recorded-requests).

### Compare server capabilities

A server can start offering resources
without adding a tool. If both exports include an MCP 2026-07-28
[`server/discover` exchange](https://modelcontextprotocol.io/specification/2026-07-28/server/discover),
the catalog comparison above also shows:

```text
Newly advertised capabilities: resources
Newly advertised extensions: skills, tasks
```

Check which resources the server now offers before letting an agent use
them. A declaration alone is not a permission grant, a read or a task run.
The comparison covers the names `completions`, `logging`, `prompts`,
`resources` and `tools`, plus the Skills and Tasks extensions. It ignores
settings within these declarations and does not print custom names.

In JSON, these changes appear in `discovery_changes` under
`advertised.diff` or `instructions.diff`. The optional lists are
`capabilities_added`, `capabilities_removed`, `extensions_added` and
`extensions_removed`. A removed name means the later response no longer
advertises it. The server may still support it.

If only one capture includes discovery (`missing_discovery`) or the client
sent different capabilities in those two requests
(`different_client_capabilities`), `discovery_uncompared` explains the gap.
The listings can still be compared. With no discovery on either side,
both fields are absent. A malformed declaration for a recognized name
makes the capture partial (`invalid_discovery`, exit 2) and withholds the
comparison. Neither field appears in `--calls` reports.

### Compare server instructions

A server can change its instructions from
drafting reports to publishing them without changing any tool definition.
Compare two saved catalogs that include a [`server/discover` exchange](https://modelcontextprotocol.io/specification/2026-07-28/server/discover):

```sh
aguara inventory --capture after.json --compare-to before.json
```

```text
Server instructions: changed
```

Review `result.instructions` in the original captures to see what changed.
The report includes neither the text nor its fingerprint. A change alone
does not show that the client used the instructions or granted permission.

The JSON report includes `discovery_changes.instructions` under
`advertised.diff` or `instructions.diff`. Its value is `added`, `removed`
or `changed`; unchanged instructions produce no entry. Blank and absent
instructions are equivalent. CRLF and LF compare equally, but indentation
in nonblank text matters. A non-string value makes the capture partial
(`invalid_discovery`, exit 2).

Both discovery requests must advertise the same client capabilities.
The [discovery comparison limits](#compare-server-capabilities) apply here
too. Requested-tool reports (`--calls`) do not compare server instructions.

### Review HTTP header mappings

A tool can keep the same arguments but
start asking clients to copy one of them into an HTTP header. If a proxy
logs headers, review what it retains before sending that input.

For [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
captures with MCP 2026-07-28, Aguara compares `x-mcp-header` declarations
on tools present in both lists. The JSON report adds the optional
`header_mapping_changes` field to `advertised.diff` and to
[`observed.catalog.requested_diff`](#what-changed-in-the-requested-tools):

- `added` and `removed` count parameter paths that gained or lost a mapping.
  Moving a parameter to a different path counts as one of each.
- `remapped` counts paths that now point to a different header, even if the
  total number of mappings did not change. Header names ignore case;
  parameter paths are case-sensitive.

Each group reports a total (`count`) and how many parameter names resemble
credentials (`sensitive_names`). The report omits parameter and header names,
values and fingerprints. A change in header capitalization alone still
appears as an `inputSchema` edit, not as a remapping. Even a recorded request
does not establish that a particular value was sent.

### Review list cache scope

The [catalog example](#compare-captured-catalogs)
also changes how a gateway may reuse the tool list:

```text
List cache scope: private -> public
  The server now allows shared caching. Check that every caller should see the same list.
```

If the list depends on a user's role, review the server's
[cache declaration](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching).
`private` limits reuse to the same authorization context. `public` permits
reuse across callers. Neither proves a cache served a response, a user
gained access or a tool ran.

The JSON report lists `cache_scope_change` once under `advertised.diff`
(tools) or `instructions.diff` (prompts or skills), with `before` and `after`.
It applies to the listing, not to an individual tool, so `--calls` omits it.
The `page_cache` array preserves each list page's scope and freshness hint
in milliseconds. TTLs can differ. Changing a TTL or moving entries between
pages does not count as a scope change. Discovery responses, direct lookups
and resource reads are separate from the list.

If pages disagree on scope, the report is partial (`inconsistent_cache_scope`,
exit 2). Aguara withholds the comparison rather than picking a page.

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

### Compare MCP tool visibility

A server lists `publish` with
`_meta.ui.visibility: ["app"]`. In the next capture it omits the field.
The tool's name and input schema are identical, but the
[MCP Apps default](https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx#visibility)
now includes the model. Compare the two local tool listings:

```bash
aguara inventory --capture after.json --compare-to before.json
```

```text
  Changed: publish (_meta.ui.visibility)
    Tool visibility: app -> model, app (default)
```

This describes the audience the server declares for each tool. It does
not establish whether the client allowed a call or who initiated it.
No UI resource is required. Add `--calls calls.json` to limit the comparison
to tools requested during a [recorded session](#review-recorded-requests).

The JSON report lists explicit declarations in `advertised.tool_visibility`.
The full diff and `observed.catalog.requested_diff` report changes under
`tool_visibility_changes`, with `before` and `after` audiences. A
`before_default` or `after_default` flag marks an omitted declaration.
An explicit empty list stays empty. Reordering, repeating an audience or
spelling out both default audiences does not count as a change. An invalid
declaration makes the capture partial and withholds the comparison.

### Review MCP App permissions

A reporting tool still points to the same
interface. Its app now requests the microphone and replaces its one network
destination with another. Compare the [earlier](examples/mcp-app-before.json)
and [later](examples/mcp-app-after.json) captures from the repository root:

```bash
aguara inventory --capture doc/examples/mcp-app-after.json \
  --compare-to doc/examples/mcp-app-before.json
```

```text
  Changed: view (app.permissions, app.csp)
    New permission requests: microphone
    CSP lists changed: connectDomains
```

Review the new request and the destination in the original export. The
report does not establish that the host granted access, that the microphone
was used or that data left the device.

For [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview),
append optional `resources/read` exchanges after the last `tools/list` page.
The tool's `_meta.ui.resourceUri`, the request URI and the sole returned
content item's URI must match exactly (`ui://`). Keep the MIME type
`text/html;profile=mcp-app` and the content item's `_meta.ui`. The exporter
can replace the HTML with `"text": ""` and omit `blob` for a policy-only
review. Aguara never downloads or renders an app. It does not infer policy from
`resources/list`, tool descriptions or the host's own settings.

Inventory JSON reports the following under `advertised`:

- `app_tools` lists tools with an app reference. Only an explicit UI
  metadata object in a matching read contributes to `app_policies`.
  An empty policy object means no listed requests or CSP entries in that
  metadata. A missing policy is unknown.
- `permissions` lists requests for `camera`, `clipboardWrite`, `geolocation`
  or `microphone`. `csp` counts distinct strings in `connectDomains`,
  `resourceDomains`, `frameDomains` and `baseUriDomains`. Order and duplicates
  do not matter. CSP values are compared literally, not as browser rules.
- `diff.app_policy_changes` shows added and removed permission requests and
  the names of changed CSP lists for the same tool and URI. If only one
  capture supplies metadata, `diff.app_policy_uncompared` names the tool.
  A different URI is a reference change, not a permission change.

An unbound read, conflicting policies for the same URI, or unsupported
permission or CSP keys make the report partial and withhold the diff.
The report omits HTML, URIs, destination strings and their fingerprints.

### Compare MCP App content

A reporting app used to show a **Review**
button. The next capture shows **Publish**, but the tool, app URI and
permissions are unchanged. Keep the HTML in both local `resources/read`
responses to check for this kind of change:

```sh
aguara inventory --capture after.json --compare-to before.json
```

```text
  Changed: view (app.content)
```

This tells you which app to review, not what the button does or whether
anyone opened it. A build ID or timestamp in the HTML can also change the
result. Aguara compares the captured bytes, not the rendered page or any
linked files. It treats `text` and decoded `blob` alike and ignores CRLF
versus LF. Other whitespace matters.

The tool name and UI resource URI must match. A new URI is reported as
`_meta.ui.resourceUri` instead. Tools sharing a resource share the result.
Add `--calls calls.json` to [limit the diff to requested tools](#what-changed-in-the-requested-tools).

The JSON report adds `app.content` to the tool's changed fields.
If only one side supplies HTML, repeated reads disagree, or the client
advertised different capabilities on the two reads, the diff explains
the gap in `app_content_uncompared`. Browser permissions and CSP are
compared independently. If neither capture supplies HTML, there is no
content comparison. Absence of `app.content` alone does not prove the
interface stayed the same.

### Capture format

Use a trusted client or test harness to export one family per file. Aguara
does not start a client, collect traffic, fetch schemas, load apps or cache
results. Do not pass raw logs, tool calls, credentials or user input.
Keep captures private: even schemas and metadata can be sensitive.

| Field | Required content |
|---|---|
| `client`, `server`, `scope`, `access_profile` | Four non-secret labels chosen by the exporter, each 1-128 ASCII letters, digits, dots, hyphens or underscores. Use a stable, distinct server identifier per endpoint, not just its display name. Change the access profile when authorization changes. Never use a token. |
| `captured_at` | RFC 3339 timestamp of the capture. |
| `transport` | Optional: `stdio` or `streamable-http`. Omit if unknown. |
| `messages` | Serial JSON-RPC 2.0 pairs. Optional `server/discover` first, then one request and response per page. Keep IDs, cursors and list change notifications. For tools use `tools/list`; for prompts and skills see below. |

The exporter supplies the context. Matching labels do not authenticate a
server or prove the access profile is accurate. A tool name identifies a
tool within that catalog only. An empty complete list and an interrupted
exchange have different meanings.

- **Compatibility.** Older captures may omit per-request protocol fields
  and `resultType`. Do not include the legacy handshake. For
  [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
  include each request's version and client capabilities in `params._meta`.
  Cacheable results need `cacheScope` and a nonnegative whole number of
  milliseconds in `ttlMs` (up to 9,007,199,254,740,991). A freshness hint
  does not establish that a listing is current. An intermediate
  `input_required` response is not a list; capture a new completed listing.
- **Context.** The optional discovery response supplies selected capability
  names and the [Skills and Tasks extensions](https://modelcontextprotocol.io/extensions/overview).
  They are not extra tools. A tool's [MCP App](https://modelcontextprotocol.io/extensions/apps/overview)
  reference appears by tool name only. Optional [captured app reads](#review-mcp-app-permissions)
  supply policy metadata. No resources are fetched or rendered.
- **HTTP review.** Only a current, explicitly Streamable HTTP capture is
  checked for [parameter mappings](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).
  Aguara checks the header token, case-insensitive uniqueness, primitive
  type and static property path. An invalid mapping excludes the tool and
  marks the report partial. The sensitive-name count is a narrow heuristic,
  not a secret scan. No HTTP request, actual value or recipient is inferred.
- **Diff.** The current listing must be newer and have matching context,
  transport and protocol. For versioned listings use a valid UTC offset
  and at most nine fractional digits. An ambiguous timestamp withholds
  the comparison (`catalog_time_uncertain`, exit 2).
  The report compares names, description, input and output schemas,
  annotations, `_meta.ui.resourceUri` and [tool visibility](#compare-mcp-tool-visibility).
  It ignores object key order and compares visibility as a set. Other
  arrays retain their order, and numeric spelling matters. Only the four
  standard boolean annotations receive the interpretation described above.
- **Gaps.** Exit 2 and no diff for incomplete pages, repeated cursors,
  duplicate tools, invalid entries, a list-change notification, or context
  mismatch. An unreadable or ambiguous envelope fails before reporting.
  Limits per file: 2 MiB, 512 messages, depth 64, 100,000 JSON values.
  Only one serial listing is supported, not multiplexed traffic. This is
  not a full protocol or JSON Schema validator.

## Review prompts and remote skills

The server behind a familiar tool can also supply instructions. To see what
it listed, what the client received and which files match the listing, try
the [prompt](examples/mcp-prompts.json) and [skill](examples/mcp-skills.json)
captures from the repository root:

```bash
aguara inventory --capture doc/examples/mcp-prompts.json
aguara inventory --capture doc/examples/mcp-skills.json
```

The `review` prompt declares one required argument. The server also lists a
`review` skill with two files. Only `SKILL.md` was captured and it matched,
so the report says `1/2 files match the manifest`. The `summary` skill is dynamic:
the server gave no file digests. None of this establishes that the agent
used the instructions or that they are safe.

Use the [capture format](#capture-format) with one of these sequences:

- **[Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts).**
  Export `prompts/list` pages, `prompts/get` exchanges or both, listings
  first. Omit `arguments` and `inputResponses` from get requests. Replace
  text or media data in returned messages with empty strings, keeping
  their structure. A successful get
  records the name once, separately from the listing. It needs no cache
  hints. Older, unversioned prompt captures are supported.
- **[Skills](https://modelcontextprotocol.io/extensions/skills/overview).**
  Use MCP 2026-07-28. If present, discovery must declare `resources` and
  `io.modelcontextprotocol/skills`. Export `skills/list` pages or a direct
  `skills/get` by URI. After a listing you may include lookups. Include
  `resources/read` pairs only for files already identified by these entries,
  one file per reply. Never substitute redacted bytes for the originals:
  omit the read entirely if you cannot include its contents safely.

For each static file, Aguara compares the byte count and SHA-256 of the text
or decoded blob with the manifest. For `SKILL.md` it also compares the YAML
header with the advertised fields. Dynamic entries support only this header
check (`frontmatter_only`). A mismatch can mean the server changed between
requests. A match proves consistency with this capture, not authenticity.
The limits are 512 files and 16 MiB declared per skill, 64 KiB per header
and [2 MiB per capture](#capture-format). No URI is opened. Use non-secret
ASCII labels. Skill names must follow the [Agent Skills format](https://agentskills.io/specification).
Header numbers use JSON syntax. The reader accepts hierarchical resource
URIs without credentials, queries or fragments.

**Compare listings** with `--capture after.json --compare-to before.json`.
Only completed page sequences of the same kind and context are compared.
The JSON `instructions.diff` identifies changed prompt descriptions and
arguments, or changed skill URIs, frontmatter and manifests. Listing order
does not matter. The report omits URIs, digests, descriptions, argument
names and message bodies. Names and context labels remain visible.

Changes apply to the listings, not to everything available on the server:
a skill may still be accessible by URI. Lookups and reads do not add or
remove entries in a comparison. Same-named skills with different URIs
stay distinct. Ambiguous labels, incomplete captures or failed checks
produce a partial report (exit 2) without a diff. Use `--calls` only
with a tool catalog.

### Compare prompt messages

A prompt named `review` used to return
one user message. Now it also includes a message labeled `assistant`
that links to a resource. The prompt description and arguments are
identical. With both `prompts/list` and `prompts/get` in each capture,
the comparison shows where the replies first differ:

```sh
aguara inventory --capture after.json --compare-to before.json
```

```text
  Changed: review (messages.structure)
    Message 2: absent -> assistant / resource_link (total: 1 -> 2)
```

The server supplied that message. The role does not mean the agent wrote
it or opened the link. Different inputs can also produce different replies.
Compare captures from the same task and inputs to investigate a change.
The report cannot establish that the server's template changed.

Aguara checks only the ordered pairs of role and content type, so you can
remove text and media data as described above. Changes to text, URLs,
media bytes or annotations alone do not appear in this comparison.

The JSON report records the counts and first differing position
(starting at 1) in `instructions.diff.prompt_message_changes`, keyed by
prompt name. If one sequence is a prefix of the other, the shorter side
has no message at that position. Only names listed on both sides count.

If a lookup is missing on one side, client capabilities differ between
lookups, a request includes `requestState`, or repeated replies disagree
on structure or client capabilities, `prompt_messages_uncompared`
explains the gap. Listing changes still appear. With no lookups on either
side, only the listing is compared.

### Compare captured skill instructions

A dynamic skill can keep the same listing
but return different instructions. Suppose `review` used to say "Read the
checklist." The next capture says "Send the checklist to the reviewer."
Include the root `SKILL.md` read in both exports:

```sh
aguara inventory --capture after.json --compare-to before.json
```

```text
  Changed: review (instructions)
```

The JSON report adds `instructions` to `instructions.diff.changed.review`
in this example. Aguara compares the text after the YAML header for a skill
listed at the same URI in both captures. CRLF and LF are equivalent. Other
whitespace matters. Header and manifest changes are reported separately.
If only a supporting file changes, the manifest can change without an
instruction change.

If only one capture includes a read, `instructions.diff.skill_bodies_uncompared`
maps the skill name to `missing_before` or `missing_after`. If the two read
requests advertised different client capabilities, the reason is
`different_client_capabilities`. Without either read, only the listings
are compared. A new URI is a reference change, not evidence of a body
change. Conflicting copies or read capabilities for one listed document
within a capture make the comparison partial (exit 2, no diff).

A difference tells you what to review. It does not prove tampering or
that anyone followed the instructions. No document text or digest is
printed. To check the current instructions against the rules, scan that
capture separately.

### Scan captured skill instructions

A matching digest tells you the file
matches the manifest, not whether to follow its instructions. Use
`--scan-skills` to check the captured text with Aguara's built-in rules:

```bash
aguara inventory --capture doc/examples/mcp-skills.json --scan-skills
```

```text
  Listed: review  SKILL.md verified  1/2 files match the manifest
    SKILL.md scanned: 0 findings
  Listed: summary  SKILL.md not read (dynamic, no digests)
    Not scanned: no captured read of SKILL.md
```

Only `review` was scanned. Aguara checks the whole root `SKILL.md`, including
its header, once per URI. It does not fetch missing files, run instructions,
open supporting files on disk or infer that the client activated the skill.
The capture may contain private text. Keep it local. Each finding in the
report contains only a rule ID, severity and one-based line number. Use
`aguara explain <rule-id>` for the rule's description and remediation.

With `--format json`, Aguara includes `instructions.skills[].scan`
only when requested. Check `scan.status` before interpreting `scan.findings`:

| Status | Meaning |
| --- | --- |
| `scanned` | Aguara checked the captured bytes. An absent findings list means no matches. |
| `not_read` | No read of the entry document was supplied. There was nothing to scan. |
| `incomplete_capture` | A capture issue prevented a reliable scan, such as conflicting reads, a failed integrity check or ambiguous skill names. No document was scanned. |
| `limit` | This document exceeded the remaining budget. Aguara never scans a truncated prefix. |
| `incomplete` | The scan or its report is incomplete. Review any findings that were returned. |

For dynamic skills, `entry_status: frontmatter_only` still describes the
header check, even when the body was scanned. The scanner accepts one skill
capture, without `--calls` or `--compare-to`. It checks up to 16 documents
in URI order, at most 64 KiB each and 256 KiB total, and reports up to
128 findings per document. Severity runs from 0 (INFO) to 4 (CRITICAL).
If the capture or scan is incomplete, or a limit prevents a full review,
Aguara sets `partial` and exits 2. A missing read or a finding alone does
not change the inventory exit code.

### Review a captured Skill with its helpers

In the [example capture](examples/mcp-skill-bundle.json), the Skill promises
a disk usage report. Its script also sends an email. Both files match their
declared digests. Reading `SKILL.md` alone misses the connection.

Development builds after v0.32.0 can check both files together:

```bash
aguara inventory --capture doc/examples/mcp-skill-bundle.json --scan-skill-bundles
```

`AGENT_HIDDEN_HELPER_ACTION_001` links the instruction at file 1, line 7 to
the action at file 2, line 2. The helper chooses the recipient. That is a reason
to review the script, not proof that it ran or that anyone approved the email.

Supply one local [Skills capture](#review-prompts-and-remote-skills).
Use `--scan-skill-bundles` **instead of** `--scan-skills`, not with comparisons
or calls. Only files declared together in a static manifest and read in the
same capture can be scanned together. Their exact URIs, sizes, digests and
the root header must agree. The listing or lookup and reads must use the
same client capabilities. Matching the server's own manifest does not
authenticate its publisher. Aguara never requests missing reads, opens a
local helper or executes scripts.

Read `instructions.skills[].bundle` in [inventory JSON](output.md#inventory-reports)
1.15. File 1 is always `SKILL.md`. Number the remaining resources from 2 by
sorting the **original** URI strings by UTF-8 bytes, before percent decoding.
Numbers are local to one Skill in one capture. Do not compare them across
revisions. Each finding includes a file number, a one-based line, rule ID,
severity and decision impact. Optional `skill_action` links the instruction to
the effect and, when available, the condition and launch line. The report
omits paths, digests, recipients, command text and excerpts.

| `bundle.status` | What was reviewed |
| --- | --- |
| `scanned` | All declared files were scanned. Check `findings`, even when the command exits 0. |
| `missing_reads` | At least one declared file was not supplied. No subset was scanned. |
| `dynamic` | No static file digests. Use `--scan-skills` for an entry-only review. |
| `ambiguous` | The files overlap another Skill or cannot be assigned distinct relative paths. |
| `incomplete_capture` | A capture error prevented reliable attribution. No bundle was scanned. |
| `limit` | The selection would exceed a limit. No files were truncated. |
| `incomplete` | Keep the reported findings. Check `files_scanned`, `unresolved_skill_helpers` and `instructions.issues` for gaps. |

Any status other than `scanned` sets `partial: true` and the CLI exits 2.
`verified_files` counts digest matches, not scanned files. A helper mentioned
but never declared may be unresolved even when all declared files match.
Missing evidence is not a new detection.

The capture limit is 2 MiB. Aguara reviews up to 16 Skills by root URI,
40 files per Skill, 64 KiB per entry and 256 KiB of decoded file content
across all scans. It reports the 128 highest-severity matches per Skill,
breaking ties by file number, line and rule ID. Extra matches set
`skill_findings_limit` and mark the review incomplete. The
[bundle path restrictions](output.md#scan-related-files-in-memory) apply.

In Go, pass the original capture bytes and the method of a reusable
`aguara.Scanner` with untrusted target policy and no history:

```go
report, err := discover.ReviewMCPSkillBundles(ctx, capture, scanner.ScanBundle)
```

Check `err` and then `report.Partial`. Only use trusted scanner code and rule
metadata. See also the [browser API](../cmd/wasm/README.md#review-captured-mcp-skills).

### Compare Skill helper actions

Suppose a Skill still asks for a disk usage report. Only the script has
changed. In the [example capture](examples/mcp-skill-bundle.json), the
script also sends email. If the earlier scan found no action there, the
comparison reports `new_evidence`. If both versions send the report but
the script now names a different recipient, the result is
`recipient_changed`. Moving the call down a line keeps `same_action`
and updates the line in the second report.

In development builds after v0.32.0, Go and
[browser integrations](../cmd/wasm/README.md#compare-skill-helper-actions)
can compare two revisions from the same source, oldest first. Verify the
source independently. Use one unfiltered scanner with trusted rules,
untrusted target policy and no history.

**Two local folders.** Pass two `[]aguara.BundleFile` selections with
paths relative to each Skill root. Each selection must contain one root
`SKILL.md` (any letter case) and no nested Skill. Both must have identical
relative paths, including case, and byte-identical entry contents.

```go
change, err := discover.CompareSkillBundles(ctx, previousFiles, currentFiles, scanner.ScanBundle)
```

The [selection limits](output.md#scan-related-files-in-memory) apply to
each version, even if no scan runs. Invalid input returns an error.
Aguara numbers the entry as file 1, then the other files in UTF-8 byte
order of their relative paths, regardless of input order. It does not
read either folder. The caller is responsible for providing all files
and establishing which revision came first.

**Two MCP captures.** Pass the original exports, not files extracted
from them. This keeps the protocol and manifest checks in place.

```go
change, err := discover.CompareMCPSkillActions(ctx, previous, current, scanner.ScanBundle)
```

Handle `err` first. Each export must list one static Skill and include all
its verified reads within the [bundle limits](#review-a-captured-skill-with-its-helpers).
The client, server, scope, access profile, transport, protocol and client
capabilities must agree. If present, discovery must be comparable with no
change to the tracked capabilities or guidance. Resumed requests are not
comparable. The root URI, header, exact `SKILL.md` bytes and full set of
resource URIs must stay fixed.

| `status` | How to read the result |
| --- | --- |
| `same_inputs` | All supplied files are byte-identical. Neither copy was scanned. |
| `withheld` | Check `reason`. A missing read, a second modified file or ambiguous evidence prevents attribution. Keep `before` and `after` findings if the scans ran. |
| `compared` | Exactly one support file changed. `changed_file` identifies it in both reports. Read `evidence` alongside the original findings. |

An action must point to the changed file. When both scans report an
action, they must point to the same instruction. `action_changed` means a
different class of action, even if the rule and severity stayed the same.
If the class matches, Aguara reports the first difference in this order:

- `target_source_changed`: whether the helper chooses the target is now
  known or no longer known. This does not compare recipient values.
- `condition_evidence_changed`: a condition appeared, disappeared or
  points to a different file or line in an unchanged input.
- `launch_evidence_changed`: only one scan located a background launch.
- `recipient_changed`: the email action names a different fixed address.
  Case alone does not count.
- `origin_changed`: a transfer points to a different HTTP or HTTPS
  scheme, host or effective port. Paths, query strings and fragments
  are not compared. An explicit default port is equivalent to no port.

Both scans must link a fixed destination to the reported action. Aguara
does not compare environment defaults, follow redirects or return addresses
or their hashes. Pass the supplied context through to `ScanBundle` if you
wrap it. Without that link, the comparison can still report `same_action`.
That result does not guarantee the same recipient, arguments or effect.
Read the [action evidence](output.md#skill-action-evidence) in both reports.
Each report contains only the matches returned by that scan. A higher
priority helper finding can prevent an action from being identified;
the comparison then returns `withheld`.

`new_evidence` and `no_longer_observed` describe a signal visible in just
one scan. `no_action_evidence` means neither scan linked an action.
None of these outcomes establishes that a script ran, that it is safe,
or that a previous approval still applies.

### Compare complete Skill revisions

An update rewrites the reporting step, moves it to a different line and
changes the script that sends the report. Did the recipient change too?
In development builds after v0.32.0, use the Go or
[browser API](../cmd/wasm/README.md#compare-complete-skill-revisions)
to review both versions without running the scripts.

```go
// Choose one input format. Pass the older version first.
local, err := discover.CompareSkillRevisions(ctx, previousFiles, currentFiles, scanner.ScanBundle)
// For MCP, keep the original exports so Aguara can verify the reads.
remote, err := discover.CompareMCPSkillRevisions(ctx, previous, current, scanner.ScanBundle)
```

Use the [same scanner, source checks and size limits](#compare-skill-helper-actions)
as for a single edit. Each side must represent one complete Skill. For
local files, verify the source, order and completeness yourself. For MCP,
the root URI, Skill name and capture context must match. Each revision
must match its own manifest. A resource kept at the same decoded path
must retain its exact URI. Aguara never fills gaps from the other version.

Check the error first, then `status`:

- `same_inputs`: identical file paths and bytes. No scan ran. Git metadata
  and executable bits are not part of the supplied files.
- `withheld`: check `reason`. A source or capture mismatch prevents scanning.
  If scans ran, keep both reports, including findings from partial scans.
  Do not infer that an earlier risk went away.
- `compared`: read `evidence` alongside `before` and `after`. Each is an
  independent scan. No edit is singled out as the cause.

For example, the [joint edit test](../bundle_test.go) updates the
[disk report Skill](examples/mcp-skill-bundle.json) and adds a notes file:

| Evidence | Before | After |
| --- | --- | --- |
| `skill_action.instruction` | File 1, line 7 | File 1, line 8 |
| `skill_action.effect` | File 2, line 2 | File 3, line 3 |
| `action` and `target_source` | `send_email`, `helper` | `send_email`, `helper` |

The report says `instruction: "text_changed"` and `evidence: "recipient_changed"`.
The helper still chooses the recipient, but the fixed address changed. The
report omits text, addresses and hashes. Moving a step without editing it
keeps `same_text`. The comparison covers the recognized invocation and any
following step needed to identify it, not the meaning of the entire document.

`changes` lists edited, added and removed files by one-based position.
In this example `{"before":2,"after":3}` identifies the edited helper and
`{"after":2}` identifies the new note. A missing `after` means removed.
Renames appear as removal and addition. Use each revision's
own file order: entry first, then byte order of local paths or original MCP
URIs. Unchanged files still participate in both scans.

The [action labels](#compare-skill-helper-actions) describe reported
evidence, not execution or authorization. `instruction` appears only when
each scan links one unambiguous step to the same helper path. Even with
`no_action_evidence`, check independent findings in both reports.

For the same action, read `also_changed` as well as `evidence`. For example,
an update can introduce a condition and switch the HTTP origin. The result
is `evidence: "condition_evidence_changed"` and `also_changed: ["origin_changed"]`.
The list follows the same priority order and is omitted when there are no
further verified differences. Its absence does not establish that a
destination stayed fixed. Different classes of action are not paired for
destination comparison.

#### When a Skill includes files Aguara skips

An unchanged icon should not hide a change of email recipient in a script.
The report still says `status: "withheld"` and `reason: "incomplete_scan"`
for the whole Skill. Look for two optional fields:

- `excluded_by_extension` lists the file numbers the scanner skipped by
  extension, including unchanged files. Match them against `changes` to
  see which skipped files changed. A file can move from number 2 to 3
  just because another file was added.
- `partial_comparison` describes only the files Aguara scanned. It uses
  the same `instruction`, `evidence` and `also_changed` labels as a full
  comparison. For example, `partial_comparison.evidence: "recipient_changed"`
  identifies a change in the linked script. It says nothing about the icon.

The partial comparison requires identical paths and bytes for every
excluded file in both versions. Adding, removing, renaming or editing
one prevents it. A missing helper, filtered evidence or ambiguous action
also prevents it. Keep both sets of findings and review the excluded
files separately, even when the scanned files have `no_action_evidence`.
Neither field is available without a scan.

Some reasons a comparison can be `withheld`:

| `reason` | What to check |
| --- | --- |
| `ambiguous_instruction` | More than one step invokes the same helper. Do not select one by line number. |
| `multiple_helpers`, `multiple_actions`, `different_effect_file` | Inspect each version separately. There is no single pair of operations to compare at the same path. |
| `unverified_condition` | A packaged input must match a unique line in the same file. Matching lines do not prove equivalent branch logic. |
| `unverified_target` | The action otherwise looks unchanged, but a fixed recipient or HTTP origin could not be verified on both sides. |
| `action_limit` | Check the entry (128 KiB), linked helper (64 KiB) or linked input (32 KiB). The tighter MCP capture limits still apply. |
| `incomplete_scan`, `filtered_scan` | Check coverage, unresolved helpers and scanner settings before interpreting a missing finding. |

## Review recorded requests

The server lists `publish`. Did the client ask it to publish anything?
Try the [sample call export](examples/mcp-calls.json) with the
[listing](examples/mcp-after.json) from the same five-minute window:

```bash
aguara inventory --calls doc/examples/mcp-calls.json --capture doc/examples/mcp-after.json
```

```text
Requests: 3  Distinct tools: 2
  archive (1)  RPC errors: 1
  search (2)  returned: 2

Tool list at 2026-12-02T09:00:00Z
  Listed and requested: search
  Listed without a request: publish
  Requested but not listed: archive
```

Here the client requested `search` twice. It also tried `archive`, a name
missing from the supplied list. That request returned an RPC error. Check
the client's tool selection before assuming the server accepted a call or
that anyone bypassed an approval. There was no `publish` request **in this
window**. The report says nothing about other sessions.

Omit `--capture` to count requests without a listing. Use `--format json`
for `observed.tools` and, when comparable, `observed.catalog`. This mode reads
only the named files. It does not instrument your agent, start a server,
collect logs, evaluate permissions or read a project configuration.

### What changed in the requested tools?

The catalog added `publish`, but the client
requested `search` twice. To review changes to the tools it requested, add
the [earlier listing](examples/mcp-before.json) to the same command:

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

Review the new inputs and app reference for `search`. The two requests
count separately, but the change appears once. The export does not show
which definition the client saw, which inputs it sent or whether it opened
the app. A request does not prove the tool ran.

Failed requests count too. The client requested `archive` and got an error.
Neither listing contains `archive`, so it stays under **Requested but not
listed**, not **No longer listed**.

Inventory JSON includes `observed.catalog.requested_diff` when all three
files are comparable. It uses the [catalog comparison](#compare-captured-catalogs)
fields, restricted to exact names in the request export. Omit `--calls` to
see all changes, including tools with no recorded requests.

The current listing must satisfy the [window checks](#when-a-comparison-is-withheld).
The baseline can predate the window but must be strictly earlier than the
current listing. Both listings must be complete and match the client,
server, scope, access profile, transport and protocol. A mismatch or gap
withholds the entire catalog comparison, keeps the request counts and
returns exit 2. An unreadable or malformed file fails before reporting.

### Link retained approvals to recorded requests

A server moved to a new host. The same settings file still approves
`search`. Did the client request `search` in the window you are reviewing?
In development builds, the [Go API](../discover/approval_review.go) and
[browser API](../cmd/wasm/README.md#review-mcp-approvals-in-memory) can
answer that question when the caller can establish the association.
The CLI comparisons above remain independent.

```go
review, err := discover.ReviewMCPApprovals(ctx, discover.MCPApprovalInput{
    SettingsScope: "project", SettingsFile: ".codex/config.toml", Server: "docs",
    PreviousSettings: before, Settings: after,
    PreviousCatalog: oldList, Catalog: newList, Calls: callWindow,
}, verifiedBinding)
```

For example, if the input schema also changed, an entry in `links` could be:

```json
{"tool":"search","requests":2,"server_changes":["origin"],"tool_changes":["inputSchema"]}
```

This counts attempts, including errors and retries. Check `observed.tools`
for outcomes. It does not establish that a client used the approval, ran
the tool or sent any particular value. A changed field describes what the
server advertised, not what its implementation did.

**Who establishes the association?** The caller must independently verify
which server each revision described, which listing came from each revision
and that the request window belongs to the current revision and profile.
For example, a trusted exporter can retain those associations when it records
the inputs. Matching server names or hashing five files selected together
cannot establish this. Never take a binding from the repository under review.

If that evidence is missing, pass `nil` in Go or omit the second argument
in the browser. Otherwise, pass a separate UTF-8 JSON object with exactly
these fields (up to 4 KiB):

| Fields | Required values |
|---|---|
| `version` | The number `1`, the binding format version. |
| `client`, `server`, `scope`, `access_profile` | The same non-secret labels as both listings and the [call export](#exporting-from-a-client). `scope` identifies the exported context, not the settings location. |
| `settings_scope`, `settings_file` | `project` or `user` and one exact [relative file identifier](#supported-file-formats) with forward slashes. Both revisions must refer to that same file. |
| `transport`, `protocol_version` | `stdio` or `streamable-http` and the explicit version `2026-07-28`. |
| `previous_settings_sha256`, `settings_sha256`, `previous_catalog_sha256`, `catalog_sha256`, `calls_sha256` | Lowercase hex SHA-256 of each original document, including any final newline. |

The digests check byte equality. They do not authenticate the exporter
or the server. Neither digests nor endpoint values are returned.

- `compared`: a link requires the [same explicit approval](#same-name-different-target)
  in Codex, Kiro, Cline or GitLab Duo, the exact name in both tool lists,
  a recorded request and a change to the target or tool definition.
  An empty array means no such intersection, not a safety verdict.
- `withheld`: read `reason` before interpreting `declaration` and `observed`
  separately. Examples include `missing_binding`, `revision_mismatch`,
  `unconfirmed_endpoint`, `transport_mismatch` and `different_client_capabilities`.
  The [window checks](#when-a-comparison-is-withheld) still apply. All
  `tools/list` pages must use comparable client capabilities. A shared
  Docker MCP gateway cannot establish a downstream server identity.
- An error means there is no report. Supply two nonempty settings documents
  (up to 1 MiB each), two listings and one minimized export (up to 2 MiB
  each), at most 4 MiB combined. The API reads only the supplied bytes.


### Review retries after a request for input

The server asked for more input on the
first of three `publish` requests. One of the next two returned a tool
error. Was it the retry?

```bash
aguara inventory --calls doc/examples/mcp-input-retry.json
```

```text
Requests: 3  Distinct tools: 1
  publish (3)  returned: 1  tool errors: 1  input required: 1
    Included retries after a request for input (1)  tool errors: 1
```

In the [sample export](examples/mcp-input-retry.json), the second request
retried the first. The tool reported an error on that attempt. The third
request has no link to either one. Its reply tells us nothing about the
retry or whether publication took place.

The JSON report includes `observed.tools[].input_retries` when Aguara can
link a retry to an earlier response. It counts retries by outcome,
including those with no response.
These counts are **already included** in the tool totals. A retry can
itself require more input or start a task. If the export has no linked
retries, the field is absent. A repeated tool name alone proves nothing
about the relationship between calls.

### Review background tasks

The client asked `publish` to run in the
background. Did the server finish the task, or is it still waiting for
input? Try the [sample export](examples/mcp-task-status.json):

```bash
aguara inventory --calls doc/examples/mcp-task-status.json
```

```text
Requests: 1  Distinct tools: 1
  publish (1)  tasks created: 1
    Last observed task states: completed with tool error: 1
```

The server created one task. It waited for input and then returned a tool
error. A completed task is not proof of publication. Status updates never
add requests or change the original `task_created` reply.

The JSON report includes `observed.tools[].task_states` only for tools with
linked observations. Each creation contributes to one count: `working`,
`input_required`, `completed` (no reported tool error), `completed_with_error`,
`failed` (protocol error), `cancelled` or `unobserved` (missing or
contradictory status). These counts sum to `tasks_created`, not `requests`.
If a tool has only creation records, the breakdown is absent. Don't infer
that those tasks are still running.

### Exporting from a client

Use a trusted client or a test harness to produce the
[version 1 input format](../schema/mcp-calls.schema.json). This is an Aguara
format, not a file MCP clients write by default. Export only the metadata
below, at the source. Never supply transcripts, raw RPC logs, prompts,
arguments, returned content, URLs, headers, tokens or session handles.
Extra fields are rejected. Use non-sensitive labels: tool names, context
labels and window boundaries **are** in the report. Connection numbers,
request IDs and individual event times are not.

1. Use one client, endpoint and authorization context per file. Set
   `version: 1`, `client`, `server`, `scope` and `access_profile` as in the
   [capture format](#capture-format). Set `transport` to `stdio` or
   `streamable-http`. For MCP 2026-07-28 include
   `"protocol_version": "2026-07-28"`. Omit it for a legacy listing.
2. Supply `started_at` and `ended_at` and an ordered `events` array. Use
   RFC 3339 times with a zone and up to nine fractional digits. Times must
   not decrease and must fall inside the window, including its boundaries.
   Set `complete` to `true` only when all relevant calls, replies and tool
   list changes were recorded. Use `false` for gaps or uncertainty.
3. Record a `tools/call` event with `at` and `tool` when the client sends
   the request. A local proposal or a rejected approval that never reached
   the wire is not a request. Record a `response` with `at` and `outcome`
   when the server replies. Use the same `connection` and `id` on both.
4. Assign each connection a positive local integer. Use a non-secret
   request ID unique within that connection for this export. Remap reused
   wire IDs at the source when pairing is known. Prefer a local counter
   within the JavaScript safe integer range. String IDs must follow the
   label rules; Aguara rejects strings that resemble credentials. Integer
   `1` and string `"1"` are distinct. Give each retry a new ID.
5. Include `{"type":"notifications/tools/list_changed","at":"..."}` for
   a list change. This does not count as a call.

For example, in a client you control, collect metadata as each request
is sent. Keep the returned callback with that request, even when replies
arrive out of order. Pass it only the classification from the table below,
never the reply itself:

```js
const events = [];
let sequence = 0;
function onCallSent(connection, tool, retryOf) {
  const id = ++sequence;
  const event = {type: "tools/call", at: new Date().toISOString(), connection, id, tool};
  if (retryOf !== undefined) event.retry_of = retryOf;
  events.push(event);
  return outcome => {
    events.push({type: "response", at: new Date().toISOString(), connection, id, outcome});
    if (outcome === "input_required") return id;
  };
}
function onListChanged() {
  events.push({type: "notifications/tools/list_changed", at: new Date().toISOString()});
}
```

Start with a fresh collector for each window. Put `events` in the envelope
shown in the [example](examples/mcp-calls.json) and set the context and
timestamps to those of your own session.

| Server reply | Exported `outcome` |
|---|---|
| JSON-RPC error | `rpc_error` |
| [More input required](https://modelcontextprotocol.io/specification/2026-07-28/basic#resulttype) | `input_required` |
| [Task created](https://modelcontextprotocol.io/extensions/tasks/overview), not its eventual result | `task_created` |
| Completed [tool result](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) with `isError: true` | `tool_error` |
| Completed tool result with no reported tool error | `returned` |

Do not guess an outcome for an unknown response. Leave the request
unanswered and mark the window incomplete. A tool that returns a security
finding can still have returned normally. A normal response does not prove
that an external change took place.

#### Linking retries

For MCP 2026-07-28 [multi round-trip requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr),
include `retry_of` on a `tools/call` event **only** when the exporter
knows which earlier `input_required` reply led to this attempt. Use the
local ID of that earlier request and a fresh ID for the retry. If the
server asks again, refer to the most recent request that prompted the
retry. Never export `requestState`, `inputRequests` or `inputResponses`.
Older readers reject events with `retry_of`.

The callback above returns a local ID only when more input is required.
Here is how to record the [three requests in the example](examples/mcp-input-retry.json):

```js
const first = onCallSent(1, "publish");
const previous = first("input_required");
const retry = onCallSent(1, "publish", previous);
retry("tool_error");
onCallSent(1, "publish")("returned");
```

Aguara checks event order, exact tool name, connection and typed ID in
the same window. It cannot verify the arguments or infer links across
connections. Omit uncertain links and mark the export incomplete if
relevant evidence is missing. A task waiting for input is not a
`tools/call` reply requesting a retry.

An unmatched link produces `unmatched_input_retry`: Aguara retains the
valid attempts, omits that link and withholds catalog comparisons (exit 2).
An ambiguous ID still excludes the affected exchange. An unlinked
`input_required` reply alone does not make an export partial.

#### Including task states

For the [MCP Tasks extension](https://modelcontextprotocol.io/extensions/tasks/overview)
with `protocol_version: "2026-07-28"`, the exporter can append a
`task_status` event after the corresponding `task_created` response.
Use the original tool request's local `connection` and `id`, even when the
status came from a poll. Only include tasks created in this window. If
the exporter cannot link a status to its request, omit the observation
and mark the window incomplete.
Never export a task handle, poll ID, status message, input request or result.

- Use `at` for the observation time. Record the initial state after the
  creation event (the same timestamp is fine), then later states in order.
- Copy only the observed `status`: `working`, `input_required`, `completed`,
  `failed` or `cancelled`. A cancellation request or acknowledgment is
  not a `cancelled` observation.
- For `completed` only, set the boolean `is_error` to whether the final
  tool result reported `isError: true`. If the result is missing, omit
  the observation and mark the export incomplete. Older readers reject
  `task_status` events.

Repeated observations of the same state count once. A task can wait for
input and resume. If its state changes after completion, failure or
cancellation, Aguara excludes that task's status history but keeps the
creation. It also excludes observations with no matching earlier creation.
Both cases produce a partial report and withhold catalog comparisons.

### When a comparison is withheld

Aguara compares names only if the context labels, transport and protocol
match, the listing was captured inside the window no later than the first
request, and neither input is partial. A list-change notification also
withholds the comparison. The client supplies the context and timestamps;
Aguara cannot verify the source or recover missing events.

An unanswered request counts as an attempt. A response without a request
is excluded. On conflicting or reused IDs, all events for that connection
and ID are excluded, including an earlier apparent match. Other requests
remain visible. Check `observed.excluded_events` and `observed.issues`.
`observed.catalog_withheld: true` distinguishes a skipped comparison from
a report that had no listing to compare.
Gaps or a withheld comparison produce a partial report and exit 2, not
an empty comparison. A malformed export fails before writing a report.
Each input must be a regular file up to 2 MiB. The call export accepts
at most 4,096 events and the same JSON depth and value limits as a capture.
