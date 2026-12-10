# syntax=docker/dockerfile:1.7
# TIMP v1 Confidential Inference Provider Gateway (Intel TDX / Phala dstack)
#
# Build from the `protocol/` directory:
#   docker build -f enclave/Dockerfile -t timp-provider:v1 .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TIMP_HOST=0.0.0.0 \
    TIMP_PORT=8080 \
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
    && mkdir -p /data

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"

ENTRYPOINT ["python", "-m", "timp.provider"]
