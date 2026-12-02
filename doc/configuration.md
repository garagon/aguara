# Configuration

This guide covers the files and flags that change what a scan reports: `.aguara.yml`, `.aguaraignore` and its pattern syntax, inline `aguara-ignore` directives, custom rules, rule overrides and scan profiles. Read it when you tune Aguara for your own project, or when you review a project's policy before trusting its results. Back to the [README](../README.md); related guides: [Scanning content](scanning.md#project-policy-and-the-trust-boundary) for when a project's own policy is applied, and [CI and automation](ci.md).

This guide describes the `main` branch. A section or passage that starts with *Coming in the next release.* is not in v0.30.0, the latest release; the changelog lists the changes since then under [Unreleased](../CHANGELOG.md#unreleased), and `aguara <command> --help` shows what your installed version supports.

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

A `paths` key is accepted but has no effect, and a local scan prints a notice when it is set.

Unknown keys, unknown rule IDs and invalid severities are warnings on stderr that name the file (and the line, for keys); the entry is ignored, or only its severity when the severity is invalid.

## Ignore patterns

`.aguaraignore` (one pattern per line, `#` starts a comment) and the `ignore:` list of `.aguara.yml` exclude files from a local scan. `audit`, `scan --ci` and the GitHub Action do not read them (see [Project policy and the trust boundary](scanning.md#project-policy-and-the-trust-boundary)). The Go API's `WithIgnorePatterns` uses the same syntax. `node_modules/` and `.git/` are always skipped.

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

`scan --verbose` lists the patterns that matched nothing in that scan, with a hint when a bare name matches a directory that was scanned.

## Inline directives

A comment in a scanned file can suppress findings in a local scan. `aguara-ignore RULE_ID` suppresses that rule on the same line, `aguara-ignore-next-line RULE_ID` on the next line, and either form without a rule ID suppresses every rule. Several rule IDs can be listed, separated by commas. The comment can start with `#`, `//`, `--` or `<!--`. For example, in a build script that installs a privileged helper on purpose:

```sh
chmod 4755 ./bin/helper # aguara-ignore SUPPLY_007
```

Like `.aguaraignore`, inline directives are project policy: `audit`, `scan --ci`, `--project-policy ignore`, piped content and a scan in a detected CI environment do not honor them. A local scan that applied one prints a notice on stderr naming the file.

## Custom rules

```bash
aguara list-rules
aguara explain CRED_002
aguara scan . --rules ./my-rules/
```

`--rules` loads additional YAML rules from a directory; repeat it to load several directories, on `scan`, `audit`, `list-rules` and `explain`. The `rules:` key of `.aguara.yml` names one directory. [RULES.md](../RULES.md#custom-rules) describes the rule format, and [CONTRIBUTING.md](../CONTRIBUTING.md#adding-rules) how rules are tested. The installed binary's `aguara list-rules` is the reference for its own catalog.

Invalid rule configuration is an error (exit code 2), for example a custom rule that does not compile, a rule ID that is already defined, or an unknown `--disable-rule` ID.

## Disabling rules and changing severity

```bash
aguara scan . --disable-rule CRED_002,EXFIL_005
```

`--disable-rule` and the `disable_rules` key turn rules off. `rule_overrides` in `.aguara.yml` changes a rule's `severity`, sets `disabled: true`, or scopes it to agent tools with `apply_to_tools` or `exempt_tools` (not both); the tool name comes from `--tool-name`. Overrides apply to analyzer-emitted rules as well as pattern rules.

## Scan profiles

`--profile` selects how the scan verdict (`clean`, `flag` or `block`) is computed: `strict` (the default) blocks on any HIGH or CRITICAL finding. Findings are reported in every profile, and the exit code follows `--fail-on`, not the profile.

In the CLI, `content-aware` and `minimal` behave the same: HIGH or CRITICAL findings flag and nothing blocks. The Go library has `WithProfileEnforcedRules` for rules that block under every profile except `minimal`; see [AGENTS.md](../AGENTS.md#result-contracts).
