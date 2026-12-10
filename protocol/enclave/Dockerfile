# syntax=docker/dockerfile:1.7
# TIMP v1 Confidential Inference Provider Gateway (Intel TDX / Phala dstack)
#
# Build from the `protocol/` directory:
#   docker build -f enclave/Dockerfile -t timp-provider:v1 .
#
# NVIDIA Confidential Computing GPU attestation prerequisite (`nvattest`):
#   This minimal CPU base image does NOT bundle the NVIDIA `nvattest` CLI.
#   To enable hardware GPU evidence collection (`TIMP_ENABLE_GPU_ATTESTATION=1`),
#   either:
#     1. Build on an NVIDIA CC-enabled base image or install the NVIDIA
#        Attestation SDK (`nvattest` binary) in an additional build stage, OR
#     2. Mount the host/CVM `nvattest` binary into `/usr/local/bin/nvattest`.
#   When `nvattest` is absent, `/v1/attestation` explicitly reports
#   `gpu_evidence.available = false` and `gpu_evidence.collected = false`.

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TIMP_HOST=0.0.0.0 \
    TIMP_PORT=8080 \
    TIMP_TLS_ENABLED=1 \
    TIMP_MIN_MARGIN_SECONDS=90 \
    TIMP_JOURNAL_PATH=/data/provider.db \
    DSTACK_SOCKET=/var/run/dstack.sock

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libsodium23 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY timp /app/timp

RUN pip install --no-cache-dir . \
    && mkdir -p /data /data/tls

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, ssl, urllib.request; tls = os.environ.get('TIMP_TLS_ENABLED', '1') == '1'; url = ('https' if tls else 'http') + '://127.0.0.1:8080/healthz'; ctx = ssl._create_unverified_context() if tls else None; urllib.request.urlopen(url, timeout=3, context=ctx)"

ENTRYPOINT ["python", "-m", "timp.provider"]
