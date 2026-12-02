#!/bin/sh
# check-image-layout.sh - Offline checks of the multi-platform image that
# the Docker release dry run writes to an OCI layout instead of pushing.
#
# Checks what the release relies on once the image is in the registry:
#   1. the layout holds one image index, at the digest build-push-action
#      reported (the digest the release job signs), under the expected tags
#   2. the index lists exactly the expected platforms
#   3. each platform image runs as the non-root user and carries the
#      version and revision labels
#   4. each platform image has an attestation manifest with an SPDX SBOM
#      and SLSA provenance for that image (the same fields
#      verify-release.sh checks after a release), and the provenance is
#      mode=max and records the VERSION and COMMIT build arguments
#
# Environment:
#   LAYOUT        OCI layout directory (type=oci,tar=false output)
#   DIGEST        image index digest reported by the build
#   VERSION       expected version (build argument and label)
#   COMMIT        expected commit (build argument and label)
#   TAGS          optional newline-separated image names to expect
#                 (duplicates ignored)
#   PLATFORMS     default "linux/amd64 linux/arm64"
#   IMAGE_USER    default "aguara" (USER in the Dockerfile)
#   DIFF_IDS_DIR  optional; writes <arch>.json with each image's layer
#                 diff IDs so a loaded image can be matched against it
#
# Requires jq and sha256sum or shasum. Exits non-zero on the first failure.
set -eu

LAYOUT="${LAYOUT:?LAYOUT is required}"
DIGEST="${DIGEST:?DIGEST is required}"
VERSION="${VERSION:?VERSION is required}"
COMMIT="${COMMIT:?COMMIT is required}"
PLATFORMS="${PLATFORMS:-linux/amd64 linux/arm64}"
IMAGE_USER="${IMAGE_USER:-aguara}"

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
ok() { printf 'ok: %s\n' "$1"; }
oneline() { tr '\n' ' ' | sed 's/ $//'; }

if command -v sha256sum >/dev/null 2>&1; then
    sha256() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
    sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
else
    fail "no sha256 tool (need sha256sum or shasum)"
fi

# blob DIGEST prints the blob's path after checking that its content
# matches the digest. Call it as VAR=$(blob ...) so a failure stops the
# script under set -e.
blob() {
    case "$1" in
        sha256:*) ;;
        *) fail "unsupported digest: $1" ;;
    esac
    path="$LAYOUT/blobs/sha256/${1#sha256:}"
    [ -f "$path" ] || fail "blob missing: $1"
    [ "sha256:$(sha256 "$path")" = "$1" ] || fail "blob content does not match its digest: $1"
    printf '%s' "$path"
}

# layer_for MANIFEST PATTERN prints the digest of the single attestation
# layer whose predicate type matches PATTERN.
layer_for() {
    jq -r --arg p "$2" '
        [.layers[] | select((.annotations["in-toto.io/predicate-type"] // "") | test($p))]
        | if length == 1 then .[0].digest else empty end' "$1"
}

jq -e '.imageLayoutVersion' "$LAYOUT/oci-layout" >/dev/null 2>&1 || fail "$LAYOUT is not an OCI layout"

# 1. One image index, at the reported digest, under the expected tags.
jq -e --arg d "$DIGEST" '
    (.manifests | length) > 0 and
    all(.manifests[]; .digest == $d and .mediaType == "application/vnd.oci.image.index.v1+json")
' "$LAYOUT/index.json" >/dev/null || fail "index.json does not point only at image index $DIGEST"
if [ -n "${TAGS:-}" ]; then
    want=$(printf '%s\n' "$TAGS" | sed '/^$/d' | sort -u | oneline)
    got=$(jq -r '.manifests[].annotations["io.containerd.image.name"] // empty' "$LAYOUT/index.json" | sort -u | oneline)
    [ "$got" = "$want" ] || fail "image names in the layout: $got; want: $want"
fi
INDEX=$(blob "$DIGEST")
ok "image index $DIGEST"

# 2. Exactly the expected platforms.
want=$(printf '%s\n' "$PLATFORMS" | tr ' ' '\n' | sed '/^$/d' | sort | oneline)
got=$(jq -r '.manifests[] | select(.platform.os != "unknown") | "\(.platform.os)/\(.platform.architecture)"' "$INDEX" | sort | oneline)
[ "$got" = "$want" ] || fail "platforms in the index: $got; want: $want"
ok "platforms: $got"

for platform in $PLATFORMS; do
    os=${platform%%/*}
    arch=${platform#*/}
    manifest_digest=$(jq -r --arg os "$os" --arg arch "$arch" '
        [.manifests[] | select(.platform.os == $os and .platform.architecture == $arch)]
        | if length == 1 then .[0].digest else empty end' "$INDEX")
    [ -n "$manifest_digest" ] || fail "$platform: expected one image manifest"
    manifest=$(blob "$manifest_digest")

    # 3. Image config.
    config_digest=$(jq -r '.config.digest' "$manifest")
    config=$(blob "$config_digest")
    jq -e --arg os "$os" --arg arch "$arch" --arg user "$IMAGE_USER" \
        --arg v "$VERSION" --arg c "$COMMIT" '
        .os == $os and .architecture == $arch and .config.User == $user and
        .config.Labels["org.opencontainers.image.version"] == $v and
        .config.Labels["org.opencontainers.image.revision"] == $c and
        (.rootfs.diff_ids | length) > 0
    ' "$config" >/dev/null || fail "$platform: image config does not match (user $IMAGE_USER, version $VERSION, revision $COMMIT)"
    if [ -n "${DIFF_IDS_DIR:-}" ]; then
        jq -c '.rootfs.diff_ids' "$config" > "$DIFF_IDS_DIR/$arch.json"
    fi
    ok "$platform: image $manifest_digest, user $IMAGE_USER, version $VERSION"

    # 4. Attestations for this image.
    att_digest=$(jq -r --arg d "$manifest_digest" '
        [.manifests[] | select(
            .annotations["vnd.docker.reference.type"] == "attestation-manifest" and
            .annotations["vnd.docker.reference.digest"] == $d)]
        | if length == 1 then .[0].digest else empty end' "$INDEX")
    [ -n "$att_digest" ] || fail "$platform: expected one attestation manifest"
    att=$(blob "$att_digest")

    sbom_digest=$(layer_for "$att" '^https://spdx\.dev/Document$')
    [ -n "$sbom_digest" ] || fail "$platform: no SPDX SBOM attestation"
    sbom=$(blob "$sbom_digest")
    jq -e --arg d "${manifest_digest#sha256:}" '
        .predicateType == "https://spdx.dev/Document" and
        .predicate.SPDXID == "SPDXRef-DOCUMENT" and
        any(.subject[]; .digest.sha256 == $d)
    ' "$sbom" >/dev/null || fail "$platform: SBOM malformed or about another image"
    ok "$platform: SPDX SBOM"

    prov_digest=$(layer_for "$att" '^https://slsa\.dev/provenance/')
    [ -n "$prov_digest" ] || fail "$platform: no SLSA provenance attestation"
    prov=$(blob "$prov_digest")
    # SLSA v1 and v0.2 keep the same facts in different places.
    jq -e --arg d "${manifest_digest#sha256:}" --arg v "$VERSION" --arg c "$COMMIT" '
        .predicate as $p
        | ($p.buildDefinition.externalParameters.request.args // $p.invocation.parameters.args // {}) as $args
        | ($p.buildDefinition.buildType // $p.buildType // "" | startswith("https://")) and
          ($p.buildDefinition.internalParameters.buildConfig // $p.buildConfig // null) != null and
          $args["build-arg:VERSION"] == $v and $args["build-arg:COMMIT"] == $c and
          any(.subject[]; .digest.sha256 == $d)
    ' "$prov" >/dev/null \
        || fail "$platform: provenance not mode=max, about another image, or without the VERSION/COMMIT build arguments"
    ok "$platform: SLSA provenance (mode=max, VERSION=$VERSION, COMMIT=$COMMIT)"
done

printf 'all checks passed for %s\n' "$DIGEST"
