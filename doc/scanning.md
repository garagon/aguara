# Scanning Content

This guide covers `aguara scan` and the content half of `aguara audit`: what a scan looks at, how content is analyzed, how to scan several paths or piped content, which entries a scan does not read, and when a project's own policy files are applied. Read it when you scan skills, agent configuration or code, or when you need to know what a scan left out. Back to the [README](../README.md); related guides: [Configuration](configuration.md), [CI and automation](ci.md), [Reports and integrations](output.md) and [MCP discovery](mcp.md).

This guide describes the `main` branch. A section or passage that starts with *Coming in the next release.* is not in v0.30.0, the latest release; the changelog lists the changes since then under [Unreleased](../CHANGELOG.md#unreleased), and `aguara <command> --help` shows what your installed version supports.

## What a scan looks at

| What you are reviewing | What Aguara looks for | Command |
|---|---|---|
| A project | Package matches and content findings together | `aguara audit .` |
| Dependencies | Resolved packages covered by malicious-package advisories | `aguara check .` |
| Agent skills and instructions | Prompt injection, suspicious requests for secrets or execution, and tool poisoning | `aguara scan ./skills/` |
| Agent manifests *(next release)* | [Web responses used as commands](../RULES.md#agentcfg_remote_action_001), sensitive exports and requests to bypass access checks | `aguara scan ./agent.json` |
| MCP configuration | Risky tool launch commands, embedded credentials, and configuration patterns | `aguara scan --auto` |
| Agent host settings | Broad approvals, fetch-and-execute hooks, and code-injection environment settings in Claude Code `.claude/settings.json` and `settings.local.json` | `aguara scan .claude/` |
| Package-manager policy | Explicit npm and pnpm settings that relax install-time protections | `aguara scan .` |
| Project code and CI | Suspicious install hooks, credential access, execution chains, and GitHub Actions trust risks | `aguara scan .` |

The first two rows are package checks, covered in [Checking packages](packages.md). `scan --auto` reads the MCP client configurations on the machine; see [MCP discovery](mcp.md). [RULES.md](../RULES.md) lists every detection.

Agent instruction files such as Cursor rules (`.cursor/rules/*.mdc`) are scanned with the Markdown rules whatever their extension; [RULES.md](../RULES.md#reading-the-tables) lists the locations.

## How content is analyzed

Content analysis combines pattern matching and decoding, configuration parsers, language-specific checks, prompt-injection analysis, and bounded cross-file correlation. Fifteen per-file analyzers run by default; rug-pull tracking joins with `--monitor`. After the per-file pass, toxic-flow and skill-chain correlation run across files.

Encoded content is matched with the rules of the file it is found in. Base64 (also when wrapped over several lines or unpadded), hex, URL encoding, `\u`, `\x` and octal escapes, HTML character references and base32 are decoded when the result reads as text, and once more for a value nested in another encoding, such as base64 inside URL encoding. The decoded text is matched in place of the encoded text, with the rules, match modes and exclusions of that file type, so base64 of an instruction override in a `SKILL.md` raises the prompt-injection rule. These findings come from the `pattern-decoder` analyzer, and their rule name ends with the encoding, for example `(decoded base64)`. Decoding is bounded: each encoding decodes up to 256 values per file, decoded data in which more than one character in five is not text (any one, in a value as long as a common digest) is not matched even when the rest is text (a command padded with NUL bytes, for example), and escape sequences that spell no ASCII letter or digit, an inline source map (a `sourceMappingURL=data:` value that decodes to a source map) in a script, stylesheet or `.map` file, and mathematical letters written as `\u` surrogate pairs, `\U` or `\u{...}` escapes are not matched. [RULES.md](../RULES.md#reading-the-tables) describes the decoding in full.

The JavaScript risk checks also analyze TypeScript (`.ts`, `.mts`, `.cts`; `.jsx` and `.tsx` files are not analyzed by them). They read code with a lexer, not a parser. It tracks what each brace opened, so a regex literal after a block, `export default`, `else` or `of` does not hide the code after it from these checks. JavaScript files are also read the way v0.29.0 read them, and the more severe finding of the two readings is kept, so these checks never report less than v0.29.0 did. The JavaScript shapes the lexer still misreads, which v0.29.0 misreads too, and the TypeScript ones are listed in the [changelog](../CHANGELOG.md#0300---2026-12-02).

Aguara also inspects code for behaviors that do not depend on a package already being listed in an advisory: suspicious second-stage execution, credential transmission, host-file tampering, and destructive cleanup. It combines signatures, parsed configuration, bounded code analysis, and heuristic correlations. Binding checks to actual calls reduces noise, but it does not eliminate false positives or provide whole-program dataflow analysis.

The npm checks read `package.json` and project `.npmrc`; pnpm checks read `pnpm-workspace.yaml`. They flag explicit settings such as blanket script approval or weakened source restrictions. A missing setting is not reported. That does **not** prove the effective package-manager configuration is secure: the installed version, environment, and command-line overrides also matter. See [the rule reference](../RULES.md) for individual checks and use `aguara explain <RULE_ID>` for their scope.

Package-intelligence checking is a separate path used by `check` and combined with content analysis by `audit`. [CONTRIBUTING.md](../CONTRIBUTING.md) describes the package layout and [AGENTS.md](../AGENTS.md) which source owns each part.

## Monitoring local changes

Run `aguara scan ./skills --monitor` on a trusted checkout, then repeat it after an update. On the first scan, the usual content checks run and the monitor records hashes. On later scans, `RUGPULL_001` reports a file whose content changed and contains a suspicious pattern. The pattern may have been there before. Compare the file with a trusted revision: the monitor stores hashes, not the previous text. A complete scan records what it saw, even if it reported a finding. It does not approve the change.

The monitor recognizes a narrow kind of editorial change in Markdown: a short topic heading such as `# Safe coding: part 1` followed only by a warning like "Never use eval() on untrusted input." For these notes, a second hash verifies that only the edition, revision or part number changed. If the earlier observation lacks that hash, the heading contains instructions, or any other text changes, the normal change check applies. The other content checks always run.

*Coming in the next release.* Two projects can share the default `~/.aguara/state.json` without comparing their `AGENTS.md` files to each other. When upgrading, start with a trusted revision of each project. Earlier hashes lack a project identity, so Aguara keeps those entries separate and starts a new history. The CLI warns on finding an unscoped history. If the state file cannot be read, the CLI warns and runs the content checks without updating it.

- **Files on disk:** the monitor hashes the resolved parent directory and filename together. Scanning a directory, a file inside it, or just the changes with `--changed` uses the same history for that file. Moving the checkout starts new history. If unrelated checkouts reuse the same path, give each its own `--state-path`.
- **Standard input:** the working directory and `--stdin-filename` identify the stream. The filename is a label, never opened. It cannot update a file's history.
- **Go:** `WithStateDir` enables tracking. `ScanContent` and `ScanContentAs` use the supplied name, independently of disk and standard input. Use distinct names or state directories for unrelated sources.

Keep the state file outside the scanned tree. Use a single writer per state file across processes. An incomplete scan does not save observations. For comparing two checkouts or captured server listings, use [inventory comparisons](inventory.md) instead.

## Large files and scan time

On a fresh clone of a few hundred files, `scan` and `audit` take a few seconds. Scan time grows with the size and content of the files read more than with their number. Files with one of these extensions are skipped: `.exe`, `.dll`, `.so`, `.dylib`, `.o`, `.a`, `.bin`, `.png`, `.jpg`, `.jpeg`, `.gif`, `.ico`, `.svg`, `.woff`, `.woff2`, `.ttf`, `.eot`, `.zip`, `.tar`, `.gz`, `.bz2`, `.xz`, `.7z`, `.pdf`, `.mp3`, `.mp4`, `.avi` and `.mov`. Every other file is read as text, including build output without an extension, such as a compiled Go, Rust or C program, and binary formats such as `.jar`, `.wasm` or `.webp`. Each such file can add from seconds to minutes: on one machine, a compiled Go program of about 2.5 MB added about 10 seconds to a v0.30.0 scan, and one of 18 MB about 80 seconds.

To keep large files out of the run:

- Run Aguara on a clean checkout, such as a fresh clone or the tree before a build.
- Point `scan` at the directories you need, for example `aguara scan ./skills/`.
- For a local `scan`, list the build output in `.aguaraignore` or the `ignore:` list of `.aguara.yml`, by file name (`myapp`) or by directory (`bin/`); see [Ignore patterns](configuration.md#ignore-patterns).
- `audit`, `scan --ci` and the GitHub Action do not apply those files, because they ignore project policy. On your own repository, where you own the policy files, `--project-policy trust` makes `audit` and `scan --ci` apply them. On a project you are reviewing, run on a clean checkout instead.

`--max-file-size` (accepted by `scan` only) and the `max_file_size` key do not skip a larger file: the scan becomes incomplete and exits 2, naming the file. That shows which file is too large; it is not a way around it.

An interrupted or canceled scan stops and exits 2, like any incomplete scan (see [Incomplete results](output.md#incomplete-results)). The checks stop between their passes over a file, and a pass that has started runs to its end. On a file of several MiB most passes end within a second, but the prompt-injection analysis parses a Markdown file in one pass: on an 8 MiB skill, a cancel during that parse took up to about 30 seconds to stop the scan.

## Scanning several paths

```bash
aguara scan SKILL.md scripts/ .mcp.json
```

`scan` accepts several files and directories and writes one report. The scan is rooted at the current directory, or at `--root DIR`, which also works with a single path: policy files are read from the root, ignore patterns apply to every path including files named on the command line, and findings report paths relative to the root, so baselines written by `aguara scan .` match. Every path must be inside the root.

As in a directory walk, symbolic links named on the command line are not followed and paths inside `.git/`, `node_modules/` or `.aguara/` are not scanned; a notice names them, and they are listed under `skipped` with the paths an ignore pattern excludes. A named path that does not exist, is a named pipe or device, or is over the size limit makes the scan incomplete (exit code 2) while the other paths are still scanned and reported. After `--`, every argument is a path, including one named `-`. Cross-file checks group the scanned files by directory and see only the files of this scan. `--changed` takes a single path. With a single path and no `--root`, a file is reported by its name and policy is read from its directory.

## Scanning piped content

```bash
cat tool-description.md | aguara scan - --stdin-filename SKILL.md --fail-on high
```

`scan -` reads the content to scan from standard input, up to `--max-file-size` (50 MB by default), and supports every scan format and the usual exit codes. The name given with `--stdin-filename` decides how the content is analyzed, as a file with that name would be: `SKILL.md` for a skill, `mcp.json` for an MCP configuration, `.github/workflows/ci.yml` for a workflow. The default is `skill.md`, the same as the Go API's `ScanContent`.

Piped content is untrusted input: no `.aguara.yml` or `.aguaraignore` is read for it, inline `aguara-ignore` directives in it are not honored, and `--project-policy trust` is rejected. Empty input is a scan of nothing, which `--fail-on-empty` turns into exit code 2. When standard input is a terminal, `scan -` exits with code 2 and a usage hint instead of waiting for input. Piped content that one analyzer cannot evaluate within its budget is reported like any incomplete scan: the other analyzers' findings are written and the command exits 2. `/dev/stdin`, `/dev/fd/0` and `/proc/self/fd/0` are read the same way as `-`.

### Checking content before an agent tool call

An agent host that runs a command before a tool call can use this to check the content a tool is about to write, or the description of a tool it is about to load. This sketch reads a JSON event on standard input, scans `tool_input.content` under the name in `tool_input.file_path`, and blocks the call when Aguara reports HIGH or CRITICAL findings or cannot complete the scan. Adapt the field names and the blocking exit code to your host's hook contract:

```sh
#!/bin/sh
event=$(cat)
name=$(printf '%s' "$event" | jq -r '.tool_input.file_path // "tool.md"')
printf '%s' "$event" | jq -r '.tool_input.content // .tool_input.description // empty' |
  aguara scan - --stdin-filename "$name" --fail-on high --no-color >&2
[ "$?" -eq 0 ] || exit 2
```

## Entries a scan does not read

`scan` and `audit` list under `skipped` and `coverage.skipped` the entries they did not read because they are not regular files: symbolic links (never followed inside a directory), named pipes, sockets and devices. A scan of several paths also lists the paths it was given that a scan of the root would not read (`in_skipped_dir` for a path inside `.git/`, `node_modules/` or `.aguara/`, `ignored` for a path an ignore pattern excludes), and a run that applies project policy lists the report or baseline it writes when it finds it in the target (`output_file`; see [Report files in the target](#report-files-in-the-target)). Such entries hold no file content to evaluate and never block the scan.

A skipped link carries `resolves`: `inside` (content the scan reads anyway), `excluded` (a part of the target the scan does not read: a file with a binary extension, anything under `.git`, `node_modules` or `.aguara`, a path an ignore pattern excludes, a file over the size limit or one that is not a regular file), `outside` the target, or `dangling`.

`audit` triage returns `review` (reason `entries_not_evaluated`) for a named pipe, socket or device, or a link that does not resolve `inside`, because an agent would read what the scan did not. `audit` takes a single path, so its report never lists `in_skipped_dir` or `ignored` entries; those come only from a `scan` of several paths. An `output_file` entry was left out on purpose and does not ask for review. A link that an ignore pattern matches is not listed, so with `--project-policy trust` the target's own `.aguaraignore` can keep a skipped link out of triage. A scan target that is itself a named pipe or device is an error (exit code 2).

### Git submodules

`scan --changed` scans a changed git submodule whole, under its path. A changed submodule that is not checked out at the commit the index records for it makes the scan incomplete (reason `not_scanned`; run `git submodule update --init` and scan again): when nothing is checked out nothing is scanned, and when another commit is checked out its files are scanned but the recorded commit is not. A submodule checked out at its recorded commit is scanned with any local edits, and one that holds no scannable files adds no files and leaves the scan complete.

## Project policy and the trust boundary

A scanned project can carry its own policy: `.aguara.yml`, `.aguaraignore` and inline `aguara-ignore` directives can exclude files and suppress findings. A review should not let the project under review decide what it sees, so whether that policy applies depends on the command:

- **`audit`, `scan --ci` and the public scanning API** ignore exclusions and suppressions owned by the scanned project by default, from v0.28.0. In the Go API, `WithTrustedTargetPolicy()` opts in when the caller owns that policy.
- **A local `scan`** still applies them. Use `--project-policy ignore` for unfamiliar projects.
- **`scan` in a detected CI environment without `--ci`** ignores that policy too. A CI environment is detected when `CI` is set to a value other than `false` or `0`, or when `GITHUB_ACTIONS`, `GITLAB_CI`, `CIRCLECI`, `BUILDKITE`, `JENKINS_URL`, `TEAMCITY_VERSION` or `TRAVIS` is set. The one exception is a `fail_on` in `.aguara.yml`: it still applies when `--fail-on` is not passed, since a failure threshold can only add a gate. A notice on stderr names the CI variable, the policy that was skipped and any `fail_on` that was applied.
- **Content piped to `scan -`** never applies project policy, and `--project-policy trust` is rejected there.
- **Commit hooks** apply the committer's own policy; see [Commit hooks](ci.md#commit-hooks).

When a local scan's project policy changes the result, for example an exclusion that hides a file or finding, a notice on stderr names the files and settings applied.

Pass `--project-policy trust` only when the policy files are owned by the pipeline, not by the change being checked, and `--project-policy ignore` to skip `fail_on` too. Older releases may trust repository-owned policy; the `--project-policy` boundary is available from v0.28.0. See the [upgrade notes](../CHANGELOG.md#0280---2026-09-10) before changing an existing integration.

Caller-supplied exclusions, overrides and custom rules also affect coverage. Review `.aguara.yml`, `.aguaraignore`, custom rules, and inline suppressions before trusting a project's scan policy; [Configuration](configuration.md) describes each of them.

### Report files in the target

A run that applies project policy (a local `scan`, or `scan` or `audit` given `--project-policy trust`) does not read the report or baseline that the same invocation writes (`-o`, `--write-baseline`), and a notice on stderr names the skipped file; other report files in the target are scanned as usual. This follows the trust boundary: a local run already lets the project's own `.aguaraignore` exclude files, so a project that ships a file under the name you write to is no more trusted than it already was. A run that does not apply project policy (`--ci`, `audit` without `--project-policy trust`, the GitHub Action, `--project-policy ignore`, or `scan` in a detected CI environment) treats a file already at that path as part of the checkout under review and scans it. Write reports outside the target in those runs; [CI and automation](ci.md#github-action) shows how for the GitHub Action.
