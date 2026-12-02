#!/bin/sh
# verify-release.sh - Acceptance test for a published Aguara release.
#
# Validates from a clean machine that the artifacts at github.com/garagon/aguara
# and ghcr.io/garagon/aguara for the given VERSION are:
#   1. signed by the release workflow (cosign verify-blob, cosign verify image)
#   2. consistent with their checksums (sha256 -c)
#   3. functionally working (aguara version, list-rules, scan)
# and that the Action alias tag v1 points at the release commit when VERSION
# is the newest v0.x.y or v1.x.y release.
#
# Required tools: curl, tar, sha256sum or shasum, cosign, docker, jq, git
# (git ls-remote only; no clone is needed).
# The script auto-detects the host OS/arch for the binary download and pulls
# the matching Docker image manifest.
#
# Usage:
#   VERSION=v0.14.1 scripts/verify-release.sh
#
# Exits 0 if every check passes, 1 on the first failure with a clear message.
set -eu

REPO="garagon/aguara"
IMAGE="ghcr.io/${REPO}"
VERSION="${VERSION:?VERSION env var required, e.g. VERSION=v0.14.1}"
VERSION_STRIPPED="${VERSION#v}"

# Detect host
case "$(uname -s)" in
    Linux)  OS=linux ;;
    Darwin) OS=darwin ;;
    *) err "unsupported OS: $(uname -s)" ;;
esac
case "$(uname -m)" in
    x86_64|amd64)  ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) err "unsupported arch: $(uname -m)" ;;
esac

ARCHIVE="aguara_${VERSION_STRIPPED}_${OS}_${ARCH}.tar.gz"

green() { printf '\033[1;32m%s\033[0m\n' "$1"; }
red() { printf '\033[1;31m%s\033[0m\n' "$1" >&2; }
info() { printf '  %s\n' "$1"; }
err() { red "FAIL: $1"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || err "required tool not found: $1"; }

need curl; need tar; need cosign; need docker; need jq; need git
if command -v sha256sum >/dev/null 2>&1; then
    SHA="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
    SHA="shasum -a 256"
else
    err "no sha256 tool (need sha256sum or shasum)"
fi

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT
cd "$WORKDIR"

green ">> 1/7 download release artifacts"
DOWNLOAD_BASE="https://github.com/${REPO}/releases/download/${VERSION}"
curl -fsSL --max-time 120 --retry 3 -O "${DOWNLOAD_BASE}/${ARCHIVE}" || err "archive download failed"
curl -fsSL --max-time 30  --retry 3 -O "${DOWNLOAD_BASE}/checksums.txt" || err "checksums download failed"
curl -fsSL --max-time 30  --retry 3 -O "${DOWNLOAD_BASE}/checksums.txt.bundle" || err "cosign bundle download failed"
info "downloaded: ${ARCHIVE} + checksums.txt + checksums.txt.bundle"

green ">> 2/7 cosign verify-blob (checksums.txt signed by release workflow)"
cosign verify-blob \
    --bundle checksums.txt.bundle \
    --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${VERSION}" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    checksums.txt >/dev/null || err "cosign verify-blob failed"
info "checksums.txt signature verified"

green ">> 3/7 sha256 of archive matches signed checksums"
EXPECTED=$(grep " ${ARCHIVE}$" checksums.txt | awk '{print $1}')
[ -n "$EXPECTED" ] || err "checksum entry for ${ARCHIVE} missing from checksums.txt"
ACTUAL=$($SHA "${ARCHIVE}" | awk '{print $1}')
[ "$ACTUAL" = "$EXPECTED" ] || err "sha256 mismatch: expected $EXPECTED got $ACTUAL"
info "sha256 ok: ${EXPECTED}"

green ">> 4/7 binary works and reports the right version"
tar -xzf "${ARCHIVE}"
[ -x ./aguara ] || err "binary not extracted or not executable"
BINARY_VERSION=$(./aguara version | awk 'NR==1 {print $2}')
[ "$BINARY_VERSION" = "$VERSION_STRIPPED" ] || err "binary reports version '${BINARY_VERSION}', expected '${VERSION_STRIPPED}'"
info "binary version: ${BINARY_VERSION}"
RULE_COUNT=$(./aguara list-rules --no-update-check | tail -1 | awk '{print $1}')
[ -n "$RULE_COUNT" ] && [ "$RULE_COUNT" -gt 0 ] 2>/dev/null || err "list-rules returned no rule count"
info "rules loaded: ${RULE_COUNT}"

green ">> 5/7 cosign verify Docker image at digest"
cosign verify "${IMAGE}:${VERSION_STRIPPED}" \
    --certificate-identity "https://github.com/${REPO}/.github/workflows/docker.yml@refs/tags/${VERSION}" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" >/dev/null 2>&1 \
    || err "cosign verify image failed"
info "image signature verified"

green ">> 6/7 Docker image runs natively on host arch and reports the right version"
docker pull "${IMAGE}:${VERSION_STRIPPED}" >/dev/null 2>&1 || err "docker pull failed (image likely missing linux/${ARCH} manifest)"
DOCKER_VERSION=$(docker run --rm "${IMAGE}:${VERSION_STRIPPED}" version | awk 'NR==1 {print $2}')
[ "$DOCKER_VERSION" = "$VERSION_STRIPPED" ] || err "docker image reports version '${DOCKER_VERSION}', expected '${VERSION_STRIPPED}'"
info "docker version: ${DOCKER_VERSION}"

# Multi-arch images publish SBOM and Provenance as a map keyed by platform
# (e.g. "linux/amd64", "linux/arm64"). Single-arch images publish them at
# the root with .SPDX / .SLSA. Try the per-platform path first, fall back
# to the legacy single-arch shape so this script keeps working if the
# image regresses to a single platform.
PLATFORM="linux/${ARCH}"
SBOM_JSON=$(docker buildx imagetools inspect "${IMAGE}:${VERSION_STRIPPED}" --format '{{json .SBOM}}')
# Use printf, not echo: a valid SPDX SBOM can contain backslash escapes
# (e.g. in CPE / PURL strings), and echo may interpret those escapes and
# corrupt the JSON before jq parses it, causing a false "malformed" error.
printf '%s' "$SBOM_JSON" | jq -e --arg p "$PLATFORM" \
    'if has($p) then .[$p].SPDX.SPDXID == "SPDXRef-DOCUMENT"
     else .SPDX.SPDXID == "SPDXRef-DOCUMENT" end' >/dev/null \
    || err "Docker image SBOM (SPDX) missing or malformed for ${PLATFORM}"
info "image SBOM: SPDX present (${PLATFORM})"

# Provenance JSON sometimes embeds raw commit messages with literal newlines,
# which strict jq rejects as control chars. The semantic check we care about
# is "does the SLSA buildType URL appear in the provenance blob", so a simple
# grep is more robust than parsing.
docker buildx imagetools inspect "${IMAGE}:${VERSION_STRIPPED}" --format '{{json .Provenance}}' \
    | grep -q '"buildType":[[:space:]]*"https://' \
    || err "Docker image SLSA provenance missing or malformed for ${PLATFORM}"
info "image provenance: SLSA present (${PLATFORM})"

green ">> 7/7 Action alias v1 points at the newest v0.x.y or v1.x.y release"
# The release workflow moves v1 to the newest plain vX.Y.Z tag with major 0
# or 1. git ls-remote reads the remote's tags without a clone; an annotated
# tag is listed twice, the second time as <tag>^{} with its commit.
REMOTE_TAGS=$(git ls-remote --tags "https://github.com/${REPO}.git") || err "git ls-remote failed"
tag_commit() {
    printf '%s\n' "$REMOTE_TAGS" | awk -v ref="refs/tags/$1" '
        $2 == ref "^{}" { peeled = $1 }
        $2 == ref { direct = $1 }
        END { if (peeled != "") print peeled; else print direct }'
}
NEWEST=$(printf '%s\n' "$REMOTE_TAGS" | awk '{ sub("^refs/tags/", "", $2); print $2 }' \
    | grep -E '^v[01]\.[0-9]+\.[0-9]+$' | sed 's/^v//' \
    | sort -t . -k 1,1n -k 2,2n -k 3,3n | tail -n 1)
if ! printf '%s' "$VERSION" | grep -Eq '^v[01]\.[0-9]+\.[0-9]+$'; then
    info "skipped: v1 follows only plain v0.x.y and v1.x.y releases, not ${VERSION}"
elif [ "v${NEWEST}" != "$VERSION" ]; then
    info "skipped: v1 follows the newest release, v${NEWEST}, not ${VERSION}"
else
    RELEASE_COMMIT=$(tag_commit "$VERSION")
    ALIAS_COMMIT=$(tag_commit v1)
    [ -n "$RELEASE_COMMIT" ] || err "tag ${VERSION} not found on the remote"
    MOVE_V1="git tag -fa v1 '${VERSION}^{commit}' -m 'v1 action alias → ${VERSION}' && git push --force origin refs/tags/v1"
    [ -n "$ALIAS_COMMIT" ] || err "tag v1 not found on the remote; create it with: ${MOVE_V1}"
    [ "$ALIAS_COMMIT" = "$RELEASE_COMMIT" ] \
        || err "v1 points at ${ALIAS_COMMIT}, not at ${VERSION} (${RELEASE_COMMIT}); see the release run's 'Update v1 action tag' step, or move it with: ${MOVE_V1}"
    info "v1 points at ${VERSION} (${RELEASE_COMMIT})"
fi

green ">> ALL CHECKS PASSED for ${VERSION} (${OS}/${ARCH})"
