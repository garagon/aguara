# Checking Packages and Lockfiles

This guide covers `aguara check` and the package half of `aguara audit`: which dependency files are read, how versions are matched against malicious-package advisories, what is reported when a file cannot be checked, and how the threat intelligence is kept current. Read it when you need to know exactly what a package check covered. Back to the [README](../README.md); related guides: [Getting started](getting-started.md), [Reports and integrations](output.md) and [Limitations](limitations.md).

This guide describes the `main` branch. A section or passage that starts with *Coming in the next release.* is not in v0.29.0, the latest release; the changelog lists the changes since then under [Unreleased](../CHANGELOG.md#unreleased), and `aguara <command> --help` shows what your installed version supports.

```bash
aguara check .                    # dependencies only
aguara check . --ecosystem npm    # one ecosystem; repeat or comma-separate for more
aguara audit .                    # dependencies and a content scan, one verdict
```

Package checking is a separate path from content scanning: `check` runs it alone, and `audit` combines it with a content scan.

## Files read

Lockfiles let Aguara check resolved dependencies without installing them. Coverage depends on what the file records and what the active intelligence snapshot knows.

| Ecosystem | Evidence read |
|---|---|
| npm | `node_modules`, pnpm store, `package-lock.json`, `pnpm-lock.yaml`, classic and Berry `yarn.lock`, text `bun.lock` |
| PyPI | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml` and `pylock.<name>.toml`, `requirements*.txt` and `constraints*.txt`, the project's virtual environment; installed `site-packages`, `.pth` files, supported cache locations |
| Go | `go.sum`, `go.mod` |
| Rust | Public-registry entries in `Cargo.lock` |
| PHP | `composer.lock` |
| Ruby | `Gemfile.lock` |
| Java | `pom.xml`, Gradle lockfiles |
| .NET | `packages.lock.json`, supported project files |

*Coming in the next release.* `check` and `audit` read the Python dependency files in the PyPI row; v0.29.0 reads installed Python environments only (see [Python dependency files](#python-dependency-files)).

### What is read for a directory

*Coming in the next release.* For a directory, `check` and `audit` read the same evidence: the dependency files under it and the packages installed in its virtual environment (the directory itself, `.venv`, `venv`, or `VIRTUAL_ENV` when that points inside the directory). With no path argument, both also read the active `VIRTUAL_ENV` wherever it is (v0.29.0 `check` already did); an explicit path never reads an unrelated environment. An environment inside the directory is read only when it has a `pyvenv.cfg` file; conda environments and a `.venv` without `pyvenv.cfg` are not read.

*Coming in the next release.* Below the checked directory, `.venv`, `site-packages`, `dist-packages` and `__pypackages__` directories are not searched for dependency files, for any ecosystem; every other directory is, including a virtual environment with another name. A project's virtual environment contributes installed package versions only. `.pth` inspection, persistence artifacts, credential files and caches remain part of the installed-environment check: `aguara check <site-packages>`, `--ecosystem python`, or `aguara check` with no path when the directory has no non-Python dependency files.

### npm aliases and Bun

Unambiguous `npm:` aliases resolve to the real package in package-lock, pnpm, Yarn classic, Yarn Berry, and Bun. Classic Yarn uses the alias target name and the block's resolved version; conflicting descriptors and ambiguous non-registry identities are skipped rather than assigned a guessed package identity. Binary `bun.lockb` is not parsed; a repository with only that file returns an error asking for text `bun.lock`.

## Files that are not evaluated

*Coming in the next release.*

v0.29.0 does not list these files, has no `coverage` block, and does not match pins in them.

Dependency files outside the table above are not parsed, for example `npm-shrinkwrap.json`, `deno.lock`, `gems.locked`, `packages.config` and `paket.lock`, and pip requirements files under names that are not discovered (see [Which pip files are discovered](#which-pip-files-are-discovered)). `check` and `audit` list the ones they find under `coverage.unsupported_evidence`, together with lockfiles of ecosystems Aguara has no package intelligence for (`pubspec.lock`, `Podfile.lock`, `Package.resolved`, `mix.lock`), which the reports describe as such. When any are found, `audit` triage returns `review` and its action plan does not allow installing dependencies, even if other lockfiles were checked. Each entry's `reason` says why it was not evaluated: `format_not_parsed`, `no_package_intelligence`, `requirements_name_not_read` or `manifest_without_lockfile`.

### Manifests without a lockfile

*Coming in the next release.* Manifests record what to install, not the versions an install resolves: `package.json`, `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile`, pip-tools inputs (`*requirements*.in`, `requirements/*.in`), `Cargo.toml`, `Gemfile` or `gems.rb`, and `composer.json`. (`go.mod`, `pom.xml` and .NET project files are read for versions; see the table above.)

A manifest that declares at least one dependency resolved from a registry is listed with reason `manifest_without_lockfile` unless a lockfile of its ecosystem that `check` reads or lists sits in its directory or a parent directory inside the checked directory. A lockfile at a workspace root therefore covers its members (npm, Yarn, Bun and pnpm workspaces, Cargo and uv workspaces), and one at the project root covers nested fixtures and path dependencies. When a workspace root has no lockfile, only the root is listed, with `nested_manifests` counting the manifests below it.

`audit` triage then returns `review` with reason `manifest_without_lockfile` and the next step to generate or commit a lockfile and audit again, and the action plan does not allow installing dependencies. A manifest without dependencies (only scripts, platform requirements such as `php` or `ext-*`, or build requirements) changes nothing; `peerDependencies` count, because npm 7 and later and pnpm install them.

### When a Python lockfile or requirements file covers a manifest

*Coming in the next release.* For Python, `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock` and `pylock.toml` cover a manifest the way any lockfile does. A discovered `requirements*.txt` covers it only when it stands for the manifest: it has no editable or local-path entry (`-e`, `.`, `./x`, a local archive, `file:`), and it pins with `==` or `===`, itself or through `-r` includes (a `-c` pin counts only for a name the file or its `-r` includes require), every dependency a plain install of the manifest pulls (project dependencies, Poetry main dependencies, Pipfile `[packages]`, `install_requires`, `requirements.in` entries). Extras and dependency groups need not be pinned, because pip installs them only on request and a compiled requirements file usually pins the default set; a manifest that declares only groups needs its groups pinned.

When some dependency names cannot be read (a computed `setup.py` list or `setup(**config)`, a dynamic `pyproject.toml` list, a setuptools `file:` directive, a `requirements.in` include that is not read, such as a URL; its `-r` includes inside the checked directory are read for names, its `-c` includes add none), the names that can be read must still be pinned, and the file covers the rest only if the manifest names it as their source and it has at least one exact pin and no entry without one: `[tool.setuptools.dynamic] dependencies = {file = [...]}` or `install_requires = file: ...` lists it, `setup.py` names it (as in `open("requirements.txt")`), or it is the `.txt` that pip-compile writes for a `requirements.in`. A pinned file the manifest does not name says nothing about what the manifest installs.

A requirements file whose editable or local-path entry installs the manifest's project (the path read relative to the file and to the checked directory) must also pin those dependencies itself or through its includes; otherwise the manifest is listed even when another file pins them, since installing from that file does not read the other one. A constraints file alone does not cover a manifest. When a requirements file falls short, the entry names it (`requirements_file`), lists the declared dependencies it does not pin (`not_pinned`) and says why (`detail`).

### How manifests are read

*Coming in the next release.* Manifests are read only as far as needed. JSON and TOML are parsed with exact keys and size limits, `setup.cfg` as an INI file, and `setup.py` and `Gemfile` are checked as text, never run:

- A `setup.py` counts when its code passes `install_requires` or `extras_require`, or calls `setup()` with unpacked keyword arguments such as `**config`. Literal lists of strings given to those keywords, directly or through a name bound only to such lists, are read like any other manifest's.
- A `Gemfile` counts when it has a `gem`, `gemspec` or `eval_gemfile` line, including a `gem` call with a computed name.
- TOML inline tables such as `optional-dependencies = {...}` read like the tables they stand for, and Hatch environment dependencies count as optional groups.

A manifest that cannot be read counts as declaring dependencies. So does one past the discovery's read budget (10,000 manifests and pip files under undiscovered names, and 256 MiB read from them in all), which is listed without being read. A manifest larger than 4 MiB, or a symbolic link or special file in a manifest's place, is also listed as not evaluated without being read. None of these makes the run incomplete; a manifest over a parsing budget does (see [Input limits](#input-limits)).

A conda environment file (`environment.yml` or `environment.yaml` whose `dependencies` is a list of conda specs and at most a `pip:` list) is listed as `no_package_intelligence` when it declares dependencies: Aguara reads no conda lockfile and has no intelligence for conda channels.

### Exact pins in files that are not evaluated

*Coming in the next release.* In files listed this way, entries that pin one exact release are still matched against exact-version and every-version advisories, and `exact_pins_checked` counts them; a match is a CRITICAL finding with the file and, where the format has one, the line. Exact pins are:

- npm versions as npm reads them in loose mode, such as `"1.3.0"`, `"=1.3.0"`, `"03.3.6"` or `npm:pkg@1.3.0`;
- `==` and `===` in PEP 508 strings, Pipfile and Poetry entries (Poetry also reads a bare `"1.2.3"` as exact);
- `=1.2.3` with all three components in `Cargo.toml`;
- a single exact version in a `Gemfile` `gem` line without a Git or path option and outside a `git`, `github` or `path` block;
- a single exact version in `composer.json`;
- `==` and `===` pins in a conda `pip:` list and in listed requirements files.

Ranges and everything else in those files are not checked.

## How versions are matched

Matching supports exact versions and advisories affecting every version of a package. Bounded version ranges are supported for npm semver, not arbitrary ranges in every ecosystem. This is malicious-package detection, not complete CVE coverage.

Lockfiles of npm, crates.io, RubyGems and Maven record the registry's own version string, and versions are compared literally. A `composer.lock` version written `v1.2.3` matches an advisory for `1.2.3`.

*Coming in the next release.* The other spellings are compared the way each ecosystem's tooling compares them. v0.29.0 compares them literally, so it matches `go.sum` and `go.mod` versions only against advisories covering every version of a module (Go files write a leading `v` that OSV Go records omit):

- **Go.** Module versions match with or without the leading `v` that `go.sum` and `go.mod` write (OSV Go records omit it) and with or without `+incompatible`; pseudo-versions, pre-releases and every other component must be equal. A `go.sum` version that has only a `/go.mod` hash, and that the `go.mod` beside it does not require, was read during version selection and never downloaded or built: it is matched only against advisories covering every version of the module. A version `go.mod` requires is matched in full even when `go.sum` lacks it. `replace` directives do not change what is matched; a finding for a replaced module says what the build uses instead. Nor do `exclude` directives: a compromised version that `go.mod` both requires and excludes is still reported, and the finding says that the go command ignores that requirement.
- **NuGet.**
  - Versions are compared after NuGet's normalization: `1.0`, `1.0.0` and `1.0.0.0` are equal, build metadata is dropped, and pre-release labels ignore case. A project file version written as `[1.2.3]` is read as `1.2.3`.
  - With central package management, a `PackageReference` without a version takes it from its `VersionOverride` or from the `PackageVersion` items of the nearest `Directory.Packages.props` in its directory or a parent inside the checked directory, whose `GlobalPackageReference` items apply too. Every version declared for a package is checked, since conditional `PackageVersion` items can declare several.
  - `ManagePackageVersionsCentrally` set to `false`, in the project file or else in `Directory.Packages.props`, turns central versions off.
  - Each `Directory.Packages.props` is read once per run, up to 4 MiB; a larger, symlinked or malformed one is an error.
  - Floating versions (`1.*`), ranges (`[1.0,2.0)`, `(1.0,)`), a version taken from a property the project file does not define (`$(PkgVersion)` set in `Directory.Build.props`, which is not read) and references whose version cannot be found count as `unpinned`, so `audit` asks for review, unless a `packages.lock.json` beside the project records what restore chose.
- **Packagist.** Versions are compared after Composer's normalization (`v1.2.3`, `1.2.3` and `1.2.3.0` are equal).
- **PyPI.** PEP 440 equality, for installed packages as well as dependency files.
- **RubyGems.** A `Gemfile.lock` platform gem such as `nokogiri (1.16.2-x86_64-linux)` is read as version `1.16.2`, as Bundler reads it.

## Python dependency files

*Coming in the next release.*

v0.29.0 reads installed Python environments only. Aguara does not run uv, Poetry, Pipenv, PDM or pip to read Python dependency files.

Only packages resolved from a package index are matched: Git, local path, direct URL, editable and workspace entries have no PyPI identity and are skipped. The exception is a direct URL to a wheel or source distribution on `files.pythonhosted.org`, PyPI's file host, in a requirements file, `uv.lock` or `poetry.lock`: its file name names the release (read with the PyPA file name conventions), and it is matched when the name agrees with the declared one. In a requirements file the reference may be bare, or follow `name @` with or without spaces (`name@url`, `name[extra]@url`).

Names are compared after PEP 503 normalization and versions with PEP 440 equality, so `Foo_Bar 1.0` matches an advisory for `foo-bar 1.0.0`. A `===` pin is compared as pip compares it, as a string against the normalized version of each release, so `===1.0` matches an advisory for `1.0` but not for `1.0.0`. Findings name the file and, for TOML lockfiles and requirements files, the line of the matching entry, and list every advisory ID that matched (in the title and in the JSON `advisory_ids` array).

### Private indexes and mirrors

*Coming in the next release.* Packages from any index are matched by their PyPI name, including private indexes and mirrors: a lockfile cannot show whether a mirror proxies PyPI. An internal package that shares its name with a malicious PyPI package is therefore reported. Read that finding as a dependency-confusion exposure: check which index actually serves the package and pin that index for it.

### Requirements and constraints files

*Coming in the next release.* In requirements and constraints files only `==` and `===` pins identify a version. Other requirements can match only advisories that cover every version; Aguara does not guess a version for them.

**Unpinned entries.**

- A requirement counts as `unpinned` unless an exact pin of the same name in the same file, or in a constraint it reads through `-c`, covers it.
- An editable or local-path entry counts as `unpinned` too unless it is a Python project directory inside the checked directory (a local archive, an editable VCS checkout or a path outside it installs dependencies nothing pins); a project directory is checked against its manifest instead (see [When a Python lockfile or requirements file covers a manifest](#when-a-python-lockfile-or-requirements-file-covers-a-manifest)).
- Constraints themselves never count, and constraints files are not counted: they install nothing.
- The terminal report says how many unpinned entries there are, and the JSON `ecosystems` and `coverage.package_evidence` entries count them as `unpinned`.
- Any unpinned entry lets an install resolve a version nothing checked, so `audit` triage returns `review`, even when the rest of the file is pinned.
- Environment markers are not evaluated, so a pin counts for every platform.

**How a file is read.**

- Files are decoded and split into lines as pip does; a file that declares an encoding other than UTF-8 or ASCII is an error.
- Options are read as pip 25.2 and 26.0 read them: their requirements-file options, a long option abbreviated to any prefix that names exactly one of them (`--extra-index`, `--constr`, `--edit`), the options after a requirement read and ignored, and one include or editable install per line (`-e` before `-r` before `-c`).
- Requirements follow pip's PEP 508 grammar: an empty marker after `;` is no marker, one trailing comma ends a specifier (`name==1.0,`), and a marker must parse (`; python_version >= '3' and` does not).
- Index options, hashes, editable installs and URL requirements other than PyPI files are ignored.

**Lines outside the pip grammar.**

- A line outside the pip grammar Aguara reads (an unknown or ambiguous option such as `--req`, a malformed requirement, specifier, version, extras or marker, an unterminated quote, an option without its value) is skipped and the rest of the file is read: its pins are matched, with findings and exit codes as usual, and its includes are followed. A requirement whose trailing options are rejected is still read.
- A skipped line that still starts with an exact pin (`name==1.0` or `name===1.0`, with optional extras and an opening parenthesis) or with a `files.pythonhosted.org` reference keeps that pin for matching, so a line pip would reject cannot hide a pin from the check, and the file stays listed as partly read.
- A discovered `requirements*.txt` or `constraints*.txt` with such a line, itself or in a file it includes, is also listed under `coverage.unsupported_evidence` with reason `format_not_parsed`, the first skipped line in `detail` and the number of skipped lines in `skipped_lines`, so `audit` asks for review, and it never covers a manifest.

**Errors.** Input that pip could still read and install from stays an error: a symlinked, special or oversized file, a declared encoding other than UTF-8 or ASCII, content that is not UTF-8, a line over 1 MiB, more than 100,000 entries, or includes nested more than eight levels deep.

**Includes.**

- `-r` and `-c` includes are followed only inside the checked directory, up to eight levels of nesting (deeper nesting is an error).
- URL includes, includes outside the directory, includes through an environment variable and missing files are not read: each one is a WARNING finding with its file and line, so the result is not a clean pass; the JSON `ecosystems` entry counts them as `unresolved_includes`, and `coverage.unresolved_includes` lists them.

`pyproject.toml`, `Pipfile` and `requirements.in` are manifests (see [Manifests without a lockfile](#manifests-without-a-lockfile)): they are listed when no lockfile covers them, and only their exact pins are matched.

### Which pip files are discovered

*Coming in the next release.* Only files named `requirements*.txt` and `constraints*.txt` are discovered. pip files under the other common names, `*requirements*.txt` (such as `dev-requirements.txt` or `test_requirements.txt`), `reqs*.txt`, `*-reqs*.txt`, `*_reqs*.txt`, `*.pip` and `requirements/*.txt`, are read only when a discovered file includes them with `-r` or `-c`. Otherwise, when such a file parses as pip requirements and names at least one requirement (pinned or a range) or include, `check` and `audit` list it under `coverage.unsupported_evidence` with reason `requirements_name_not_read`, so the audit asks for review instead of treating it as checked, and its exact pins are matched. A file with a line outside the pip grammar is listed only when it also pins an exact version, so a text file such as prose is not listed, and other names (for example `prereqs.txt`) are not considered. A symbolic link or special file under one of these names is not read, so it is not listed either.

## Input limits

Lockfiles and the other dependency files read for versions (the files in the [table above](#files-read), including `go.mod`, `pom.xml` and .NET project files) must be regular files no larger than 50 MiB. A symbolic link in their place, including a dangling one, or a special file such as a named pipe, returns an error rather than being followed or silently skipped.

Legacy `package-lock.json` dependency trees have a 128-level nesting limit and a 50 MiB cumulative subtree-decoding budget, in addition to the file-size limit. Exceeding either returns an error, not a partial successful package check.

This read boundary does not confine parent directories or guarantee that file contents remain unchanged during a check. Installed-package scanning is a separate path.

*Coming in the next release.* Manifests read only to decide whether they need a lockfile are listed as not evaluated instead (see [How manifests are read](#how-manifests-are-read)). A dependency file is also an error when it goes over one of these budgets:

| Budget | Limit |
|---|---|
| Package entries from one file | 100,000 |
| Structural values in a JSON or YAML lockfile, counted before decoding | 2,000,000 |
| Members of one JSON object or array, or one YAML mapping or sequence | 100,000; a package-lock.json with more than 100,000 install paths is rejected even when they hold fewer unique packages |
| Parser nodes in one TOML expression | 200,000 |
| Tokens in an XML file | 2,000,000 |
| XML element nesting | 256 levels |

The same limits apply to the dependency manifests read without a lockfile (`package.json` and `composer.json` as JSON, `pyproject.toml`, `Cargo.toml` and `Pipfile` as TOML, `Directory.Packages.props` as XML), and a conda `environment.yml` is limited to 200,000 YAML values. A manifest over a limit makes the check incomplete instead of an error (see [Incomplete results](output.md#incomplete-results)), while a `Directory.Packages.props` over one is an error like the project files. Real lockfiles are far below these limits.

## Threat intelligence

The binary includes an advisory snapshot sourced from [OSV](https://osv.dev), including [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages), alongside manually curated incident records. OSV is an open-source vulnerability database developed by Google; Aguara imports a malicious-package-focused subset, not its entire CVE database. `aguara status` shows the snapshot's age and record counts without using the network.

Descriptions mentioning malware are not enough to classify a package as malicious. Imports require source evidence or explicitly reviewed affected versions. Older OSV snapshots are filtered before use, including the embedded data and verified cache, so past keyword-based classifications cannot reappear after a refresh. See the [admission policy](../internal/intel/ADMISSION.md) for accepted evidence and the bounded historical compatibility list. This filtering requires an updated binary; an intel refresh alone does not change older binaries.

A package finding identifies the advisory behind the match. Check that record and its affected versions when investigating; the snapshot is not a complete inventory of every malicious package. The number of detections in the rule catalog (`aguara list-rules`) is not the number of malicious-package records in the snapshot.

### Refreshing the snapshot

Checks use embedded intelligence and any configured local cache without fetching the files being scanned. Refreshing intelligence is an explicit network operation:

```bash
aguara status
aguara update
aguara check . --fresh
```

`update` and `--fresh` fetch and verify Aguara's signed advisory bundle. Later checks can use the verified local cache offline. Snapshot age is context, not evidence that a dependency is safe or malicious. `update` refreshes threat intelligence only; it does not update the Aguara binary.

The explicit `--insecure-intel` escape hatch skips signature verification only when `AGUARA_INSECURE_INTEL=1` is also set. Such downloads are labeled unverified and cannot be reused by default checks or `--allow-stale`. Older cache markers do not reliably establish that a signature was verified; run `aguara update` without `--insecure-intel` to restore verified offline use after upgrading.

### Network use

Release notices are separate from analysis: `aguara version` can check for a newer release; `scan` does not. That check is the only request Aguara makes without being asked for a refresh: a call to the GitHub Releases API with a one-second timeout, made only by `aguara version` and skipped with `--no-update-check`, in a detected CI environment and in development builds. Set `AGUARA_NO_UPDATE_CHECK=1` to disable release notices. For network-isolated use, set that variable and avoid `update` and `--fresh`; no online lookup is needed to analyze the content.
