# Limitations

This page lists what an Aguara result does and does not tell you. Read it before you rely on a clean report, or before you build a decision on top of Aguara's output. Back to the [README](../README.md); the other guides describe the specific limits of each check.

- **A clean report is not a safety certificate.** Unsupported formats, dynamic code, incomplete inputs, and threats absent from the rules or intelligence can be missed. Inspect errors and what was actually scanned.
- **A finding is evidence to review, not always proof of malicious intent.** Legitimate provisioning, release scripts, and examples can resemble risky behavior.
- **Static analysis does not enforce runtime isolation.** Aguara does not sandbox a package, revoke a credential, intercept a tool call, or prevent an agent from executing a command on its own.
- **Coverage is bounded.** It does not replace application SAST, general CVE/SCA analysis, or runtime monitoring. Shell parsing and dataflow support vary by detector.
- **Results depend on the analysis inputs.** Compare findings with the same engine version, rules, configuration, intelligence snapshot, and monitor state where applicable. Timing fields are not deterministic.
- **Reports can contain sensitive material.** Review findings and context before sharing or retaining them; do not assume every part of a report is safe to publish.

## Where each guide states its limits

- [MCP inventory](inventory.md) compares declarations and local exports. A listed tool may never be requested, and a request does not prove approval or success. Check [which comparisons were possible](inventory.md#when-a-comparison-is-withheld) before treating an empty diff as evidence of no change.
- Package checks find known malicious releases, not CVEs, and match exact versions, every-version advisories and npm ranges only; the snapshot is not a complete inventory of malicious packages. See [How versions are matched](packages.md#how-versions-are-matched) and [Threat intelligence](packages.md#threat-intelligence).
- Dependency files Aguara does not parse are not checked. See [Files that are not evaluated](packages.md#files-that-are-not-evaluated).
- Behavior checks are bounded code analysis and heuristics, not whole-program dataflow, and a missing npm or pnpm setting does not prove the effective configuration is secure. See [How content is analyzed](scanning.md#how-content-is-analyzed).
- Encoded content is decoded within per-file bounds, decoded data with more than one character in five that is not text is not matched, and the JavaScript and TypeScript checks read code with a lexer, not a parser, so some encoded values and code shapes are not read as they would run. See [How content is analyzed](scanning.md#how-content-is-analyzed).
- Symbolic links are not followed, so the content they point to is not scanned. See [Entries a scan does not read](scanning.md#entries-a-scan-does-not-read).
- A project's own policy files can exclude files and suppress findings in a local scan. See [Project policy and the trust boundary](scanning.md#project-policy-and-the-trust-boundary).
- A scan or package check that could not finish exits 2; it is never a pass. See [Incomplete results](output.md#incomplete-results).
- The Go library analyzes content; interception, authorization, session policy and enforcement remain the caller's responsibility. See [Go library](output.md#go-library).
- A verified release identifies the publisher and artifact; it does not guarantee detection of every threat. See [Verifying a release](install.md#verifying-a-release).
