# Configuration

This guide covers the files and flags that change what a scan reports: `.aguara.yml`, `.aguaraignore` and its pattern syntax, inline `aguara-ignore` directives, custom rules, rule overrides and scan profiles. Read it when you tune Aguara for your own project, or when you review a project's policy before trusting its results. Back to the [README](../README.md); related guides: [Scanning content](scanning.md#project-policy-and-the-trust-boundary) for when a project's own policy is applied, and [CI and automation](ci.md).

This guide describes the `main` branch. A section or passage that starts with *Coming in the next release.* is not in v0.29.0, the latest release; the changelog lists the changes since then under [Unreleased](../CHANGELOG.md#unreleased), and `aguara <command> --help` shows what your installed version supports.

Custom rules and local configuration can change coverage. Review `.aguara.yml`, `.aguaraignore`, custom rules, and inline suppressions before trusting a project's scan policy. `audit`, `scan --ci` and the GitHub Action do not apply the project's own `.aguara.yml`, `.aguaraignore` or inline directives; [Project policy and the trust boundary](scanning.md#project-policy-and-the-trust-boundary) lists every case.

## Scaffold a configuration

```bash
aguara init
```

`aguara init` writes `.aguara.yml`, `.aguaraignore` and a GitHub Actions workflow, and never overwrites an existing file ([Scaffolded workflow](ci.md#scaffolded-workflow) describes the workflow). The `.aguara.yml` it writes documents the main settings in comments. The file accepts these keys:

| Key | Same as | Sets |
|---|---|---|
| `severity` | `--severity` | Minimum severity to report |
| `fail_on` | `--fail-on` | Exit with code 1 when findings reach this severity |
| `format` | `--format` | Output format |
| `ignore` | `.aguaraignore` | More patterns to skip, in the same syntax |
| `rules` | `--rules` | An additional rules directory |
| `disable_rules` | `--disable-rule` | Rule IDs to turn off |
| `rule_overrides` | | Per-rule `severity`, `disabled`, `apply_to_tools` or `exempt_tools` |
| `max_file_size` | `--max-file-size` | Maximum file size to scan, in bytes |
| `baseline` | `--baseline` | Baseline file for the gate |

A `paths` key is accepted but has no effect.

*Coming in the next release.* Unknown keys, unknown rule IDs and invalid severities are warnings on stderr that name the file (and the line, for keys); the entry is ignored, or only its severity when the severity is invalid. A local scan prints a notice when `paths` is set.

## Ignore patterns

`.aguaraignore` (one pattern per line, `#` starts a comment) and the `ignore:` list of `.aguara.yml` exclude files from a local scan. `audit`, `scan --ci` and the GitHub Action do not read them (see [Project policy and the trust boundary](scanning.md#project-policy-and-the-trust-boundary)). The Go API's `WithIgnorePatterns` uses the same syntax. `node_modules/` and `.git/` are always skipped.

*Coming in the next release.* Patterns with a trailing slash, a leading slash or `./`, a literal path naming a directory, and `**` alone take effect, as the table and rules below describe; in v0.29.0 and earlier they matched nothing, so `dist/` excluded nothing while `dist/**` did. Patterns that matched before match the same files, except a character class that starts with `!`, such as `[!a]`, which now negates (it used to match a literal `!`). `scan --verbose` lists the patterns that matched nothing in that scan, with a hint when a bare name matches a directory that was scanned.

| Pattern | Excludes |
|---|---|
| `dist/` | every directory named `dist` and everything in it, at any depth |
| `/build/` or `/build` | `build` at the scan root only |
| `**/fixtures/` | every directory named `fixtures` |
| `docs/internal` | the file or directory at that path from the scan root |
| `docs/*.md` | Markdown files directly in `docs/` |
| `generated/**` | everything under `generated/` |
| `*.min.js` | files with a matching name at any depth |

The syntax borrows gitignore's directory forms but is not gitignore. Exactly:

- A trailing slash matches directories and everything in them: `dist/` or `build-*/` at any depth, and a pattern with another slash inside, such as `packages/*/dist/`, from the scan root.
- A leading `/` or `./` anchors a pattern to the scan root, where it matches a file or a directory: `/build`, `/docs/*.md`, `/logs/*/`.
- A path with a slash inside and no `*`, `?` or `[`, such as `docs/internal`, matches that file or directory from the scan root.
- Other patterns with a slash match file paths only, as in earlier releases: `docs/*.md`, `**/*.yaml` and `generated/**` (everything under `generated/`). `**/name` and `a/**/b` without a trailing slash do not match directories.
- A pattern without a slash, such as `vendor` or `*.log`, matches file names at any depth and never directories; add a trailing slash to exclude directories with that name.
- `**` and `/**` match everything; `**/` matches every directory below the scan root, not the files at the root.
- `*` and `?` stay within one path segment. Character classes `[a-z]`, `[^a]` and `[!a]` work, and `\` escapes a special character except on Windows.
- Matching is case-sensitive, also on case-insensitive filesystems such as the macOS and Windows defaults.
- Negation (`!pattern`) is not supported: a scan warns about such a line, and it has no effect.

## Inline directives

A comment in a scanned file can suppress findings in a local scan. `aguara-ignore RULE_ID` suppresses that rule on the same line, `aguara-ignore-next-line RULE_ID` on the next line, and either form without a rule ID suppresses every rule. Several rule IDs can be listed, separated by commas. The comment can start with `#`, `//`, `--` or `<!--`. For example, in a build script that installs a privileged helper on purpose:

```sh
chmod 4755 ./bin/helper # aguara-ignore SUPPLY_007
```

Like `.aguaraignore`, inline directives are project policy: `audit`, `scan --ci` and `--project-policy ignore` do not honor them.

*Coming in the next release.* Piped content and a scan in a detected CI environment do not honor them either, and a local scan that applied one prints a notice on stderr naming the file.

## Custom rules

```bash
aguara list-rules
aguara explain CRED_002
aguara scan . --rules ./my-rules/
```

`--rules` loads additional YAML rules from a directory, and the `rules:` key of `.aguara.yml` names one directory. [RULES.md](../RULES.md#custom-rules) describes the rule format, and [CONTRIBUTING.md](../CONTRIBUTING.md#adding-rules) how rules are tested. The installed binary's `aguara list-rules` is the reference for its own catalog.

*Coming in the next release.* Repeat `--rules` to load several directories, on `scan`, `audit`, `list-rules` and `explain`. Invalid rule configuration is an error (exit code 2) instead of being skipped, for example a custom rule that does not compile, a rule ID that is already defined, or an unknown `--disable-rule` ID.

## Disabling rules and changing severity

```bash
aguara scan . --disable-rule CRED_002,EXFIL_005
```

`--disable-rule` and the `disable_rules` key turn rules off. `rule_overrides` in `.aguara.yml` changes a rule's `severity`, sets `disabled: true`, or scopes it to agent tools with `apply_to_tools` or `exempt_tools` (not both); the tool name comes from `--tool-name`.

*Coming in the next release.* Overrides take effect for analyzer-emitted rules too; v0.29.0 accepted them without effect for every analyzer rule except MCP_009.

## Scan profiles

`--profile` selects how the scan verdict (`clean`, `flag` or `block`) is computed: `strict` (the default) blocks on any HIGH or CRITICAL finding. Findings are reported in every profile, and the exit code follows `--fail-on`, not the profile.

*Coming in the next release.* In the CLI, `content-aware` and `minimal` behave the same: HIGH or CRITICAL findings flag and nothing blocks. In v0.29.0 they return `clean` for every finding with the built-in rules. The Go library adds `WithProfileEnforcedRules` for rules that block under every profile except `minimal`; see [AGENTS.md](../AGENTS.md#result-contracts).
