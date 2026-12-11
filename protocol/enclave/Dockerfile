# syntax=docker/dockerfile:1.7
# TIMP v1 Confidential Inference Provider Gateway (Intel TDX / Phala dstack)
#
# Reproducible build from the `protocol/` directory via:
#   ./enclave/build_reproducible.sh
# Or manually with BuildKit:
#   DOCKER_BUILDKIT=1 SOURCE_DATE_EPOCH=0 docker buildx build \
#     --no-cache --platform linux/amd64 \
#     --build-arg SOURCE_DATE_EPOCH=0 \
#     -f enclave/Dockerfile -t timp-provider:v1 .
#
# For strict byte-for-byte reproducibility across machines, pass a digest-pinned
# base image: --build-arg BASE_IMAGE=python:3.12-slim-bookworm@sha256:<digest>
#
# NVIDIA Confidential Computing GPU attestation prerequisite (`nvattest`):
#   This minimal CPU base image does NOT bundle the NVIDIA `nvattest` CLI.
#   To enable hardware GPU evidence collection (`TIMP_ENABLE_GPU_ATTESTATION=1`
#   / `TIMP_REQUIRE_GPU_ATTESTATION=1`), either:
#     1. Build on an NVIDIA CC-enabled base image or install the NVIDIA
#        Attestation SDK (`nvattest` binary) in an additional build stage, OR
#     2. Bind-mount the host/CVM `nvattest` binary into `/usr/local/bin/nvattest`.
#   When `nvattest` is absent, `/v1/attestation` explicitly reports
#   `gpu_evidence.available = false` and `gpu_evidence.collected = false`.

ARG BASE_IMAGE=python:3.12-slim-bookworm
FROM ${BASE_IMAGE} AS runtime

ARG SOURCE_DATE_EPOCH=0

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TIMP_HOST=0.0.0.0 \
    TIMP_PORT=8788 \
    TIMP_TLS_ENABLED=1 \
    TIMP_MIN_MARGIN_SECONDS=90 \
    TIMP_JOURNAL_PATH=/data/provider.db \
    DSTACK_SOCKET=/var/run/dstack.sock

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libsodium23 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system timp \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin timp

WORKDIR /app

# Install pinned runtime-only dependencies first for clean layering (no pytest/hypothesis).
COPY enclave/requirements-enclave.txt /app/requirements-enclave.txt
RUN pip install --no-cache-dir --no-compile -r /app/requirements-enclave.txt

# Copy only the package metadata and runtime source (excludes tests, contracts, scripts, .venv).
COPY pyproject.toml README.md /app/
COPY timp /app/timp

# Install `timp` with --no-deps --no-compile so dev/test extras and timestamped .pyc files
# are never generated, strip any stray bytecode caches, normalize timestamps across /app,
# /data, and site-packages, and set ownership for the non-root user.
RUN find /app/timp -name '__pycache__' -type d -exec rm -rf {} + \
    && find /app/timp -name '*.pyc' -delete \
    && pip install --no-cache-dir --no-deps --no-compile . \
    && mkdir -p /data /data/tls \
    && chown -R 10001:10001 /app /data \
    && find /app /data /usr/local/lib/python3.12/site-packages -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

EXPOSE 8788

USER 10001:10001

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, ssl, urllib.request; port = os.environ.get('TIMP_PORT', '8788'); tls = os.environ.get('TIMP_TLS_ENABLED', '1') == '1'; url = ('https' if tls else 'http') + f'://127.0.0.1:{port}/healthz'; ctx = ssl._create_unverified_context() if tls else None; urllib.request.urlopen(url, timeout=3, context=ctx)"

ENTRYPOINT ["python", "-m", "timp.provider"]
