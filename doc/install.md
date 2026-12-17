# Installing and Verifying

This guide covers every way to install Aguara, how to build and test a development version, and how to verify that a release archive or container image was published by this repository's release workflows. Read it when you install Aguara somewhere you need to trust, or when you test a change before it is released. Back to the [README](../README.md); related guides: [Getting started](getting-started.md) and [CI and automation](ci.md).

## Install a release

The install script downloads the release archive for your platform and verifies its checksum:

```bash
curl -fsSLo aguara-install.sh https://raw.githubusercontent.com/garagon/aguara/v0.31.0/install.sh
# Review the downloaded script before running it.
VERSION=v0.31.0 sh ./aguara-install.sh
```

The default location is `~/.local/bin`; add it to your `PATH` if needed. The install script checks archive integrity but does not perform the signature verification described [below](#verifying-a-release).

The following alternatives install the published release:

```bash
# Homebrew
brew install garagon/tap/aguara

# Docker: read-only project mount, non-root container
docker run --rm --network none -v "$PWD:/repo:ro" ghcr.io/garagon/aguara:0.31.0 audit /repo

# Go: pinned release; requires Go 1.26.0 or later
go install github.com/garagon/aguara/cmd/aguara@v0.31.0
```

Release binaries are available for Linux, macOS, and Windows on the [Releases page](https://github.com/garagon/aguara/releases). The container supports Linux amd64 and arm64. Go installs do not inject release version metadata; use release artifacts when that metadata or signature verification is required.

In GitHub Actions, the [Aguara Action](ci.md#github-action) installs a pinned release with the same install script.

## Development builds

Building from source is not equivalent to installing a signed release. For a development build, clone the repository, review and check out the commit you intend to test, then run `make build`. Record that commit alongside your results. Use the resulting local binary, not an older installation on your `PATH`:

```bash
./aguara scan ./skills/ --project-policy ignore
./aguara audit . --format json
```

[CONTRIBUTING.md](../CONTRIBUTING.md) covers the toolchain, tests and other `make` targets.

## Verifying a release

Release archives have checksums signed with Cosign keyless and include SPDX SBOMs. Container images are signed at their digest with SBOM and SLSA provenance attestations.

Use Cosign v2.6.5 or newer on the 2.x line, or v3.1.3 or newer on 3.x. Older versions can skip the identity check for this bundle format ([GHSA-fx35-mq7g-6g98](https://github.com/sigstore/cosign/security/advisories/GHSA-fx35-mq7g-6g98)).

Verify the signing identity as well as the checksum:

```bash
VERSION=v0.31.0
ARCHIVE=aguara_${VERSION#v}_linux_amd64.tar.gz

curl -fsSLO https://github.com/garagon/aguara/releases/download/${VERSION}/${ARCHIVE}
curl -fsSLO https://github.com/garagon/aguara/releases/download/${VERSION}/checksums.txt
curl -fsSLO https://github.com/garagon/aguara/releases/download/${VERSION}/checksums.txt.bundle

cosign verify-blob \
  --bundle checksums.txt.bundle \
  --certificate-identity "https://github.com/garagon/aguara/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt

sha256sum --check --ignore-missing checksums.txt
```

For the container:

```bash
cosign verify ghcr.io/garagon/aguara:${VERSION#v} \
  --certificate-identity "https://github.com/garagon/aguara/.github/workflows/docker.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

A verified release identifies the publisher and artifact; it does not guarantee detection of every threat.
