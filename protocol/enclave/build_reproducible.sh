#!/usr/bin/env bash
# Reproducible BuildKit builder for the TIMP v1 provider enclave image.
#
# Usage:
#   # Local deterministic build (loads into local Docker daemon and prints digest):
#   ./protocol/enclave/build_reproducible.sh
#
#   # Build and push a digest-pinned release to a registry (e.g. GHCR):
#   IMAGE_REPO=ghcr.io/<org>/timp-provider IMAGE_TAG=v1 PUSH=1 \
#     BASE_IMAGE=python:3.12-slim-bookworm@sha256:<base-digest> \
#     ./protocol/enclave/build_reproducible.sh
#
# How an independent verifier reproduces the image digest:
#   1. Check out the exact git commit advertised by the provider.
#   2. Ensure BuildKit (docker buildx) is enabled. For full timestamp rewriting
#      (rewrite-timestamp=true), use a `docker-container` buildx builder:
#        docker buildx create --name timp-repro --driver docker-container --use
#   3. Run this script with the same BASE_IMAGE digest and SOURCE_DATE_EPOCH=0:
#        SOURCE_DATE_EPOCH=0 \
#        BASE_IMAGE=python:3.12-slim-bookworm@sha256:<base-digest> \
#        IMAGE_REPO=ghcr.io/<org>/timp-provider IMAGE_TAG=verify \
#        ./protocol/enclave/build_reproducible.sh
#   4. Compare the printed `@sha256:...` digest against `TIMP_PROVIDER_IMAGE` in the
#      CVM's compose manifest (which Phala dstack measures into Intel TDX RTMR3).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROTOCOL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

export DOCKER_BUILDKIT=1
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"

IMAGE_REPO="${IMAGE_REPO:-timp-provider}"
IMAGE_TAG="${IMAGE_TAG:-v1}"
IMAGE_REF="${IMAGE_REPO}:${IMAGE_TAG}"
PLATFORM="${PLATFORM:-linux/amd64}"
PUSH="${PUSH:-0}"
BASE_IMAGE="${BASE_IMAGE:-}"
BUILDER="${BUILDER:-}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
METADATA_FILE="${TMP_DIR}/metadata.json"
IID_FILE="${TMP_DIR}/image.iid"

BUILD_ARGS=(
  --no-cache
  --platform "${PLATFORM}"
  --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
  --metadata-file "${METADATA_FILE}"
  --iidfile "${IID_FILE}"
  -f "${SCRIPT_DIR}/Dockerfile"
  -t "${IMAGE_REF}"
)

if [[ -n "${BASE_IMAGE}" ]]; then
  BUILD_ARGS+=(--build-arg "BASE_IMAGE=${BASE_IMAGE}")
fi

if [[ -n "${BUILDER}" ]]; then
  BUILD_ARGS+=(--builder "${BUILDER}")
fi

if [[ "${PUSH}" == "1" ]]; then
  # Push OCI manifest with deterministic timestamps; registry returns canonical @sha256 digest.
  BUILD_ARGS+=(--output "type=image,name=${IMAGE_REF},push=true,rewrite-timestamp=true")
else
  # Load into local daemon for inspection/verification.
  BUILD_ARGS+=(--load)
fi

echo "==> Building reproducible TIMP enclave image"
echo "    Context:           ${PROTOCOL_DIR}"
echo "    Dockerfile:        ${SCRIPT_DIR}/Dockerfile"
echo "    Target ref:        ${IMAGE_REF}"
echo "    Platform:          ${PLATFORM}"
echo "    SOURCE_DATE_EPOCH: ${SOURCE_DATE_EPOCH}"
if [[ -n "${BASE_IMAGE}" ]]; then
  echo "    BASE_IMAGE:        ${BASE_IMAGE}"
else
  echo "    BASE_IMAGE:        (default from Dockerfile; pin @sha256:... for strict cross-host repro)"
fi

docker buildx build "${BUILD_ARGS[@]}" "${PROTOCOL_DIR}"

DIGEST=""
if [[ -f "${METADATA_FILE}" ]]; then
  DIGEST="$(python3 -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    meta = json.load(fh)
print(meta.get("containerimage.digest", ""))
' "${METADATA_FILE}" 2>/dev/null || true)"
fi

if [[ -z "${DIGEST}" && -f "${IID_FILE}" ]]; then
  DIGEST="$(tr -d '[:space:]' < "${IID_FILE}")"
fi

if [[ -z "${DIGEST}" ]]; then
  echo "ERROR: Could not determine image digest from BuildKit output." >&2
  exit 1
fi

PINNED_REF="${IMAGE_REPO}@${DIGEST}"
GIT_COMMIT="$(git -C "${PROTOCOL_DIR}" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"

cat <<EOF

==> Build complete
    Git commit:          ${GIT_COMMIT}
    Image digest:        @${DIGEST}
    Pinned reference:    ${PINNED_REF}

==> Deploy in docker-compose.dstack.yml / docker-compose.gpu-tdx.yml:
    export TIMP_PROVIDER_IMAGE="${PINNED_REF}"

==> Independent verifier reproduction command:
    git checkout ${GIT_COMMIT}
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \\
      ${BASE_IMAGE:+BASE_IMAGE="${BASE_IMAGE}" \\}
      IMAGE_REPO="${IMAGE_REPO}" IMAGE_TAG="verify" \\
      ./protocol/enclave/build_reproducible.sh
    # Verify the resulting @sha256:... digest matches TIMP_PROVIDER_IMAGE measured in RTMR3.
EOF
