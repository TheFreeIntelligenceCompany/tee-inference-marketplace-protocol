#!/usr/bin/env bash
# Build identical OCI manifests twice before loading or publishing the verified image.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="${IMAGE_REPO:-timp-provider}"
tag="${IMAGE_TAG:-v1}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
args=(--no-cache --platform linux/amd64 --build-arg SOURCE_DATE_EPOCH=0
      --provenance=false --sbom=false -f enclave/Dockerfile -t "$repo:$tag")
if [[ -n "${BASE_IMAGE:-}" ]]; then
    [[ "$BASE_IMAGE" =~ @sha256:[0-9a-f]{64}$ ]] || { echo "BASE_IMAGE must be digest pinned" >&2; exit 1; }
    args+=(--build-arg "BASE_IMAGE=$BASE_IMAGE")
fi
if [[ -n "${BUILDER:-}" ]]; then args+=(--builder "$BUILDER"); fi

build() {
    local dest="$1"
    docker buildx build "${args[@]}" \
        --output "type=oci,dest=$dest,rewrite-timestamp=true" .
    # Compare image manifests, not the OCI tar wrappers or local Docker config IDs.
    tar -xOf "$dest" index.json | python3 -c '
import json, re, sys
manifest, = json.load(sys.stdin)["manifests"]
digest = manifest["digest"]
if manifest["mediaType"] != "application/vnd.oci.image.manifest.v1+json" or not re.fullmatch("sha256:[0-9a-f]{64}", digest):
    sys.exit("expected one OCI image manifest")
print(digest)'
}

build "$tmp/first.tar" > "$tmp/first.digest"
build "$tmp/second.tar" > "$tmp/second.digest"
digest="$(cat "$tmp/first.digest")"
if [[ "$digest" != "$(cat "$tmp/second.digest")" ]]; then
    echo "Image digest mismatch: $digest vs $(cat "$tmp/second.digest")" >&2
    exit 1
fi
echo "Verified two clean builds: $repo@$digest"
if [[ "${PUSH:-0}" == 1 || "${LOAD:-1}" == 1 ]]; then
    docker load --input "$tmp/first.tar"
fi
if [[ "${PUSH:-0}" == 1 ]]; then
    # Test the exact archive as the runtime UID before publishing either tag.
    docker run --rm --network none --platform linux/amd64 --entrypoint python "$repo:$tag" -c '
import os, ssl
import timp.provider, timp.enclave
assert os.getuid() == 10001
assert os.access("/data", os.W_OK) and os.access("/data/tls", os.W_OK)
assert ssl.create_default_context().get_ca_certs()'
    skopeo copy --preserve-digests "oci-archive:$tmp/first.tar" "docker://$repo:$tag"
    if [[ "${TAG_LATEST:-0}" == 1 ]]; then
        skopeo copy --preserve-digests "oci-archive:$tmp/first.tar" "docker://$repo:latest"
    fi
    echo "export TIMP_PROVIDER_IMAGE=$repo@$digest"
fi
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then echo "digest=$digest" >> "$GITHUB_OUTPUT"; fi
