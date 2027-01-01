# Browser scanner

The browser runs `aguara.wasm` with Go's matching `wasm_exec.js`. Node is
used for packaging and tests; Playwright is only used for browser tests.

## Reproduce a browser build

Run the following from the repository root with Git, tar, Node 24+, Go 1.26.12
and the pinned Go modules already available locally. The builder compiles
a Git archive, never edits the checkout and does not download Go dependencies.
For a release, supply the tag and its full commit from a trusted release
record. The local tag must resolve to that commit. For example:

```sh
node cmd/wasm/build.cjs ../browser-build v0.32.0 59f9b2036ff77766bf5ec383ab86b055076f0ab9
(cd ../browser-build && shasum -a 256 -c SHA256SUMS)
```

The output directory must be new. Without a tag and commit, the command
packages committed HEAD as `dev`, ignoring local edits. Use `make wasm`
to try uncommitted changes. Neither command publishes anything.

Keep the module and runtime together. `build.json` identifies the source
and toolchain. The checksums also cover both license files. To check
reproducibility, repeat the build from the same commit with a fresh
`GOCACHE` and a different destination. Verify each directory and compare
their `SHA256SUMS` files. A match confirms identical file contents, not
publisher identity. These local builds are not signed release assets.

## Check WASM compatibility

A dependency can work with the Go version used for the CLI and Chromium
tests but require a newer compiler than the one used to package the browser
scanner. CI checks both. To reproduce the package check from the repository
root, start with a clean checkout of the commit under review:

```sh
node cmd/wasm/build.cjs --toolchain
node --test --test-concurrency=1 cmd/wasm/build.test.cjs cmd/wasm/build.integration.cjs
```

The first command prints the exact Go version without building anything.
The integration test uses that version to resolve dependencies for `js/wasm`.
This step can download the compiler and modules. The builder then packages
committed HEAD offline. The test verifies the checksums, starts the module
with the bundled runtime and checks the version and commit it reports.
It needs neither npm packages nor a browser.

## Previewing a selection

In development builds after v0.32.0, a file picker can identify instruction
files and configuration candidates without reading their contents. Pass a
plain array of relative path strings from one root, not `File` objects.

```js
if (typeof aguaraClassifyBundlePaths === 'function') {
    const result = aguaraClassifyBundlePaths(['SKILL.md', 'scripts/report.py', '.npmrc']);
    if (result instanceof Error) throw result;
    const kinds = JSON.parse(result); // ['skill', 'other', 'package_policy']
}
```

This call is synchronous. It returns a JSON string with [one label per
path](../../doc/output.md#preview-a-selection-by-name), in order, or an
`Error` for the entire selection. It does not return paths or read files.
Ask before reading sensitive files. Keep helpers labeled `other` if they
belong to the review. Pass the original relative paths to `aguaraScanBundle`.

## Scanning multiple files

The development build adds `aguaraScanBundle` after v0.32.0. For one
Skill, submit the manifest and its related files together. Use a
`Uint8Array` for original file bytes or a string for known Unicode text.
The paths are relative to the same root. The example page still accepts a
single file; this API is for integrations.

```js
const report = JSON.parse(await aguaraScanBundle([
    {path: 'SKILL.md', content: manifestText},
    {path: 'scripts/report.py', content: new Uint8Array(await helper.arrayBuffer())},
], {profile: 'content-aware'}));
```

Check for `typeof aguaraScanBundle === 'function'` before using a module
from an older release. Pass plain objects with their own `path` and
`content` values. The module copies the selection before returning the
Promise. Do not send an archive or a list of URLs.

Handle rejection separately from a report with `complete: false`: the latter
has partial findings and errors. Neither is a clean scan. Also check
`files_scanned`: a selection containing only excluded files can finish with
zero files scanned. [The Go limits](../../doc/output.md#scan-related-files-in-memory)
also apply here: 40 files, 256 KiB each and 4 MiB total, before exclusions.
Submit separate roots in separate calls. Do not fetch missing helpers.

With [evaluation coverage](../../doc/output.md#evaluation-coverage), show
`report.evaluation.cross_file.unresolved_skill_helpers` even for a complete
report. An absent `evaluation` means unknown coverage, not zero missing
helpers. The browser never compares against a saved monitor observation.

To point a reviewer to a specific instruction in a development build,
pass `{skillHelperLocations: true}` to `aguaraScanBundle`,
`aguaraScanContent` or `aguaraScanContentAs`. Read
`report.evaluation?.cross_file?.unresolved_skill_locations`. Its
`instructions` use the same reference function below and one-based lines
in the **manifest**, not the helper. A reference may be unresolved because
the selection omitted a file or because the scanner could not use it.
[Location limits](../../doc/output.md#locate-unresolved-skill-helpers)
do not change the total. Do not interpret a missing location as a clean result.
The sample page shows the count when scanning a pasted `SKILL.md`. On
HTTPS or localhost, selecting a verified line highlights the instruction
in the editor. This does not open or request any file.

When `finding.skill_action` is present, use its `instruction` and `effect`
to highlight both lines. Match [file references](../../doc/output.md#skill-action-evidence)
only to this selection. For example, compute a reference locally from
the original `path` with Web Crypto:

```js
async function evidenceFileRef(path) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(path));
    return 'sha256:' + Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}
```

Keep the same WASM instance alive for a batch. The first scan compiles the
rules. Later calls to any of the three scan functions reuse that
scanner until the effective `profile` or `minSeverity` changes. Only the most
recent configuration is cached. Switching back recompiles the rules.

The cache holds compiled rules, not files or results. Each call evaluates its
own content, filename and tool. For example, an exemption for `WebFetch`
does not carry over to an unscoped scan. Only files within one
`aguaraScanBundle` call can contribute to a multi-file finding.

In single-file calls, pass the logical filename, not a local absolute path.
Use `SKILL.md` for a known Skill manifest and `input.md` for unclassified Markdown. An empty
filename defaults to `skill.md` for compatibility, not generic text. The same
`allowed-tools` wildcard in a README is documentation, not a Skill's
request for tool access. Conversely, a capability grant in a fenced block
of a Skill keeps its full severity. The [classification cases](testdata/skill-classification.json)
exercise both distinctions through the Go API and the browser.

## Highlight pattern evidence

In development builds after v0.32.0, pass `{patternSpans: true}` as the last
argument to `aguaraScanContent`, `aguaraScanContentAs` or `aguaraScanBundle`
for a trusted local review. Only this call gets the extra metadata. It
does not recompile the rules or change the example page.

```js
const report = JSON.parse(await aguaraScanContent(text, 'notes.md', {patternSpans: true}));
```

After checking the report, use `finding.pattern_spans ?? []`. Each range
is `[start_byte, end_byte)` in the original UTF-8 bytes, **not** indices
for JavaScript `String.slice`. For string inputs, use the bytes from
`new TextEncoder().encode(text)`. Map locations to the original selection
in memory. Do not log or forward the highlighted text. A rule can have
several ranges, or none. See [coverage and limits](../../doc/output.md#pattern-evidence)
before using the locations. They do not identify safe edits.

## Locate session instructions

In development builds after v0.32.0, pass `{sessionEvidence: true}` to
`aguaraScanContent`, `aguaraScanContentAs` or `aguaraScanBundle`. For example:

```js
const report = JSON.parse(await aguaraScanContent(text, 'AGENTS.md', {sessionEvidence: true}));
```

For that call only, `finding.session_evidence ?? []` can point to a limit
on an approval and a request to reuse it later. Use the [reason code and
one-based lines](../../doc/output.md#session-instruction-evidence) with the
original input. The lines describe a request, not a record of tool use.

## Compare MCP tool catalogs

Development builds after v0.32.0 accept two or three original `tools/list`
captures as strings or `Uint8Array` views. Pass the last observation first,
then the current listing. Omit the third argument unless the user or host
application selected a reference independently.

```js
const report = JSON.parse(await aguaraCompareMCPToolCatalogs(previous, current, reference));
```

Label `report.previous` and `report.reference` separately. For each, show
`diff` and any `input_changes` for `compared` or the `reason` for `withheld`.
A missing `reference` means none was supplied. Show `reappeared` next to
the names that returned. Don't carry an approval across that gap.
The module copies the inputs before returning the Promise. A rejection
means no report was produced. See [limits and examples](../../doc/inventory.md#compare-tools-against-a-review-reference).

## Review MCP approvals in memory

Development builds after v0.32.0 expose `aguaraReviewMCPApprovals`. Pass the
five original documents as strings or `Uint8Array` views. The browser copies
the bytes before returning the Promise. It never looks up a path on disk.

```js
const review = JSON.parse(await aguaraReviewMCPApprovals({
    settings_scope: 'project', settings_file: '.codex/config.toml', server: 'docs',
    previous_settings: before, settings: after,
    previous_catalog: oldList, catalog: newList, calls: callWindow,
}, verifiedBinding));
```

Keep the [binding](../../doc/inventory.md#link-retained-approvals-to-recorded-requests)
separate from the selection. If the user just picked five files, omit the
second argument. Show the two observations and `reason` for `withheld`;
only show `links` for `compared`. A rejected Promise means the input could
not be reviewed. These results are not scan findings or policy decisions.

## Review captured MCP Skills

Development builds after v0.32.0 expose `aguaraReviewMCPSkillBundles`.
Pass one original MCP Skills capture as a string or `Uint8Array`, not an
array of files. The module copies the selection before returning the Promise.
It does not connect to a server. The example page does not import captures.

```js
const report = JSON.parse(await aguaraReviewMCPSkillBundles(captureBytes));
```

The Promise rejects malformed input. A resolved report can still be
`partial`. Check [each bundle's status](../../doc/inventory.md#review-a-captured-skill-with-its-helpers)
before interpreting its findings. Locations are file numbers and lines
within a single manifest, not file paths or offsets for redaction. As in
the Go API, the result is the inventory payload without a CLI header.

## Compare Skill helper actions

When the instructions stay the same but one script changes, compare two
versions from the same verified source, oldest first. Available in
development builds after v0.32.0.

For two folders, pass two [arrays of files](#scanning-multiple-files),
each relative to the folder containing `SKILL.md`. Both arrays are copied
before the Promise returns. File 1 is the entry; the rest follow in UTF-8
byte order of the original paths, not selection or locale order.

```js
const change = JSON.parse(await aguaraCompareSkillBundles(previousFiles, currentFiles));
```

For MCP Skills, use the original captures as strings or `Uint8Array` views
so the module can check the manifest and client context:

```js
const change = JSON.parse(await aguaraCompareMCPSkillActions(previous, current));
```

Handle a rejected Promise separately. Show `evidence` only for `compared`.
For `recipient_changed` or `origin_changed`, point to the helper lines in
both reports. The destination itself is not returned. Do not interpret
`same_action` as proof that the destination stayed the same.
`same_inputs` skips both scans. For `withheld`, show the reason and keep
any findings from `before` and `after`. See the
[comparison criteria](../../doc/inventory.md#compare-skill-helper-actions).

## Compare complete Skill revisions

When `SKILL.md` and its helpers change together, submit the two full
selections or the two original MCP exports. Use the same inputs as
[above](#compare-skill-helper-actions), oldest first.

```js
// Local folders:
const local = JSON.parse(await aguaraCompareSkillRevisions(previousFiles, currentFiles));
// Or two MCP captures:
const remote = JSON.parse(await aguaraCompareMCPSkillRevisions(previous, current));
```

Handle a rejected Promise separately. Keep the two file lists: the same
helper may have a different number in `before` and `after`. Show each
finding next to its own version. For `compared`, distinguish the step text
(`instruction`, when available) from the action. Show `evidence` and any
`also_changed` entries together so a new condition does not hide a change
of destination.
For `withheld`, show `reason` and any available findings. Use
`excluded_by_extension` to identify skipped files in the original lists.
If `partial_comparison` is present, label its evidence **Scanned files only**.
Keep the whole Skill marked incomplete. `same_inputs` skips both scans. See the
[revision report](../../doc/inventory.md#compare-complete-skill-revisions).

## Report the loaded engine

After the module starts, `JSON.parse(aguaraEngineManifest())` gives you the
[build, catalog and input requirements](../../doc/output.md#engine-manifest).
Read it once per module, not once per file. Older modules may only provide
`aguaraListRules()`; that list does not describe scan coverage.

`aguaraVersion()` returns the version reported by the manifest, or `dev` if
unknown. When building with `-buildvcs=false`, supply both values from the
verified checkout to identify the build:

```sh
GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false \
  -ldflags="-X main.buildVersion=$VERSION -X main.buildCommit=$COMMIT" \
  -o aguara.wasm ./cmd/wasm
```

An incomplete pair falls back to Go build information. The values identify
the build; verify the artifact separately.

## Browser rendering tests

Check the build arguments without compiling, then run the shared classification
cases against the native scanner from the repository root:

```sh
node --test cmd/wasm/build.test.cjs
go test -p 1 -run '^TestInlineSkillClassification$' .
```

From this directory, install the pinned test dependencies and Chromium:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npx --no-install playwright install chromium
npm test
```

The renderer tests supply controlled JSON at the WASM boundary and verify text
display, severity styles, scan options, errors, and tabs in Chromium. They block
unexpected requests and check that hostile result fields create no HTML nodes
or executable event handlers. Numeric-field cases are defensive rendering
checks, not claims that Go emits those fields as strings.

To include the real-engine integration test, build WASM from the repository
root and provide the matching Go runtime script:

```sh
GOMAXPROCS=2 GOMEMLIMIT=768MiB GOOS=js GOARCH=wasm \
  go build -p 1 -trimpath -o /tmp/aguara-ui-test.wasm ./cmd/wasm
cd cmd/wasm
AGUARA_WASM=/tmp/aguara-ui-test.wasm \
  AGUARA_WASM_EXEC="$(go env GOROOT)/lib/wasm/wasm_exec.js" npm test
```

To verify a packaged release instead, run this from the repository root
after installing the test dependencies. The test checks the version and
commit reported by the running module, not just the build metadata file.

```sh
AGUARA_WASM="$PWD/../browser-build/aguara.wasm" \
  AGUARA_WASM_EXEC="$PWD/../browser-build/wasm_exec.js" \
  AGUARA_WASM_COMMIT=59f9b2036ff77766bf5ec383ab86b055076f0ab9 \
  AGUARA_WASM_VERSION=v0.32.0 \
  node --test --test-concurrency=1 cmd/wasm/render.test.cjs
```

Without `AGUARA_WASM`, the integration test is explicitly skipped. The WASM UI
workflow builds the binary and runs both test paths. Tests use one Chromium
instance and run sequentially; they are not fuzzing, load tests, or benchmarks.

## Scanner and Promise lifecycle tests

The Go tests in this directory run as WASM under Node, not as native Go tests.
From the repository root:

```sh
GOMAXPROCS=1 GOMEMLIMIT=768MiB GOOS=js GOARCH=wasm \
  go test -p 1 -parallel 1 -run '^Test' -count=1 -timeout=30s \
  -exec "$(go env GOROOT)/lib/wasm/go_js_wasm_exec" ./cmd/wasm
```

They check scanner reuse, isolation across requests, Promise success, rejection,
delayed completion and constructor failure. A small captured object with a
finalizer checks that completed work is no longer held by the executor. Collection
checks are bounded; they do not measure heap growth or scan throughput. The
WASM UI workflow also runs these tests. `GOMAXPROCS=1` is required for Go's
single-threaded JS/WASM runtime; the race detector does not support this target.

The root package also has directory parity tests. Run `TestScanBundle`
and the helper tests in `aguara_hidden_helper_test.go`,
`aguara_helper_side_effect_test.go` and `aguara_test.go` natively and with
the Node runner above. They compare reports after removing elapsed time,
including secondary matches, source locations, redaction and verdicts.
