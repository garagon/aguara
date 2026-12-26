# Refreshing Embedded Intelligence

The embedded snapshot is separate from manually curated incident records. A
refresh must preserve source provenance and apply Aguara's current admission
policy, not classify generic vulnerabilities as malicious packages.

`tools/update-intel` supports two inputs: local OSV ZIPs, or an existing signed
Aguara bundle downloaded to a maintainer-controlled directory. The bundle path
verifies the pinned publishing identity, signature, transparency proof, manifest
and compressed/decompressed digests before applying the admission policy. It
does not support skipping verification.

```bash
gh release download intel-latest --repo garagon/aguara \
  --pattern generated_intel.json.gz \
  --pattern generated_intel.meta.json \
  --pattern generated_intel.meta.json.bundle \
  --dir /path/to/retained-intel-input

go run ./tools/update-intel \
  --from-verified-bundle /path/to/retained-intel-input \
  --out internal/incident/generated_intel.json.gz
```

Retain the input assets and record their hashes before regeneration: `intel-latest`
is mutable, and a later download can contain different bytes. Signature
verification establishes the publisher, not completeness or freshness. Review
the actual source date, admission changes, ecosystem coverage and matcher
regressions. Do not overwrite the input directory with generated output.

The bundle mode cannot be combined with ZIP inputs, ecosystem filters or
`--generated-at`. It preserves the original timestamp and source metadata rather
than labeling old data as newly collected. The regenerated output has new hashes;
the input signature does not authenticate it. Distribution uses the normal
reviewed release process. This command neither publishes nor signs a bundle.

## December 21, 2026 Refresh

The [scheduled publish run](https://github.com/garagon/aguara/actions/runs/50821559802)
generated the snapshot at 2026-12-21T14:24:44.091778112Z. The verified
certificate identifies the publish workflow on main at commit
a37797b051210ad0ba891de9ccb3a76e1c1900ae. Rekor log index: 4528306012.

Input assets from intel-latest, with GitHub asset IDs and SHA-256 digests:

- generated_intel.json.gz (916231911):
  525d352fdbefeec1ee9304c0bbf52b5a18c21bf4a11de5809504072a1a869fed
- generated_intel.meta.json (916231915):
  e2226f91fa5063fdee69660bea9fe1fa1d48dddc33073f4c735130f48e74df3c
- generated_intel.meta.json.bundle (916231913):
  fa31856ff004fcd65de6e18ca7368f79d25b669ab09630e651aec58072a18e3f

Go 1.27.5 and admission policy 1 reproduced the signed input blob byte
for byte. The embedded sidecar omits the producer version. Across eight
ecosystems, the snapshot contains 40,354 record rows (including 2,477
withdrawn rows) and 205,761 all-version entries.

Compared with December 15, the snapshot adds 281 record rows. Of these,
28 npm advisories previously covered every version and now name specific
versions. The snapshot also adds 24 all-version entries, a net decrease
of four. Manually curated incident records are unchanged.

## December 15, 2026 Refresh

Scheduled publish run 49431607773 produced the snapshot on main at
2026-12-15T00:43:37.625773636Z. The verified signing certificate identifies
commit 8f1afab422d296e9580d9de543951147fd6d6724. Rekor log index: 4409914524.

Input assets from intel-latest, with GitHub asset IDs and SHA-256 digests:

- generated_intel.json.gz (882531515):
  55af13c28670d9e16ea3ec6673941b9dea80786e88ba7560682663743d587b80
- generated_intel.meta.json (882531516):
  36756b924a1dca6de4856355788f26cc1de38317d8ca5ff1e8092374d4454239
- generated_intel.meta.json.bundle (882531514):
  5aac63bd03db6c3188ba8e239ac11bd626c1ad81d5f31edf7718c60cc8775486

Go 1.27.5 and admission policy 1 reproduced the verified blob byte for
byte. The embedded sidecar omits the producer version. The snapshot covers
eight ecosystems with 40,073 record rows and 205,765 all-version entries.
The row count includes withdrawn advisories. It is not a package count.

Compared with November 30, there are 445 more record rows. The snapshot
adds 809 all-version entries and moves 24 npm advisories to specific
versions. OpenSSF corrected MAL-2026-6561 to remove skillspector 2.13.7
on PyPI. Eight affected versions remain. Manual intelligence is unchanged.

## November 30, 2026 Refresh

Verified source: `intel-latest`, generated November 30, 2026 at
`18:31:24.948546909Z`, producer `v0.29.0-206-g71fe7ac`. The signing certificate
identifies the scheduled `intel-publish.yml` run on `refs/heads/main` at commit
`71fe7acc165830dd98682e15e5f5048d634c5b9c` (Rekor log index 4190549128).

| Input | GitHub release asset ID | SHA-256 |
|---|---|---|
| `generated_intel.json.gz` | 813917390 | `9eef34219b62d3f15d75831baf4154f8bc70d7fdca06ab610fd1d1cd78868922` |
| `generated_intel.meta.json` | 813917383 | `aa53fe5fdc65702177df0b07fa5e6bb2f0a3307a20d9809843baf9b160fbb5d6` |
| `generated_intel.meta.json.bundle` | 813917378 | `fca617c90e86cb8a52bbf3c2813c7166d7599200fb36e56ae746f4833e6545ee` |

The verified input contains 39,628 record rows and 204,980 all-version entries
already classified under admission policy 1. Applying the policy again retains
all of them across the same eight ecosystems, and the regenerated blob is
byte-identical to the signed input (gzip SHA-256 `9eef3421...8868922`, JSON
SHA-256 `96475c17...c67796b`). Compared with the November 23 snapshot, no
record rows were removed and 291 were added; 184 all-version entries were added
(169 npm, 15 RubyGems), and 65 npm all-version entries now appear as records for
the same advisories with specific affected versions. These are record counts,
not counts of distinct malicious packages. Manual intelligence is not
regenerated by this operation.

## November 2026 Refresh

Verified source: `intel-latest`, generated November 23, 2026 at
`17:31:08.69833046Z`, producer `v0.28.0-54-g6c34aa2`. The signing certificate
identifies the scheduled `intel-publish.yml` run on `refs/heads/main` at commit
`6c34aa2b538a8ca443c3afcb328886dd8b2a856a` (Rekor log index 4054927881).

| Input | GitHub release asset ID | SHA-256 |
|---|---|---|
| `generated_intel.json.gz` | 783887023 | `517fecc530db6df4205df54d1464c25a95bec52b24a98c4beb05d157aac12a74` |
| `generated_intel.meta.json` | 783887032 | `3629e00023ad0fd5524dc616aef4878a57912577c7a657ebb657747469b1a019` |
| `generated_intel.meta.json.bundle` | 783887022 | `f29666facc1624d35af0599d40452fa9652d4825af5fd9b78041c2a5c67258b5` |

The verified input contains 39,337 record rows and 204,861 all-version entries
already classified under admission policy 1. Applying the policy again retains
all of them across the same eight ecosystems, so the decompressed output is
identical to the signed input (JSON SHA-256 `634c8b20...6261daa`); only the
gzip encoding differs. Compared with the September snapshot, no record rows
were removed. 236 npm all-version entries now appear as records for the same
advisories with specific affected versions. These are record counts, not counts of distinct
malicious packages. Manual intelligence is not regenerated by this operation.

## September 2026 Refresh

Verified source: `intel-latest`, generated September 7, 2026 at
`11:43:33.053930698Z`, producer `v0.27.0-61-g819eafb`.

| Input | GitHub release asset ID | SHA-256 |
|---|---|---|
| `generated_intel.json.gz` | 548696470 | `f7e14b455b3ff65f497235a3986f6091228948c4a07b3ead6801644cfdf26e66` |
| `generated_intel.meta.json` | 548696471 | `300c353a1b6d1abc5e72927dee93162141b8e5bb6a39d34e7474d5c21b7797e7` |
| `generated_intel.meta.json.bundle` | 548696472 | `3665c58fd6dac3f5e3ec08b5f620d6d1ba525365c42a6de82b33b32c7f5a9030` |

The verified input contains 35,838 record rows. Applying admission policy 1
retains 35,774 rows and 203,639 all-version entries across the same eight
ecosystems. These are record counts, not counts of distinct malicious packages.
The generated sidecar records the output hashes and sizes. Manual intelligence
is maintained separately and is not regenerated by this operation.
