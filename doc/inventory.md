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
