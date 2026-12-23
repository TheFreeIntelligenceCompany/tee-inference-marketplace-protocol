# Always-on TIMP Keeper + Public Read-Only Status API
# Build context: protocol/. Only for linux/amd64, because NVIDIA's verifier below is.
ARG BASE_IMAGE=python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

# NVIDIA's verifier for the GPU of a market machine. Same version and hash as enclave/Dockerfile.gpu-provider.
FROM ${BASE_IMAGE} AS nvattest
ARG NVAT_URL=https://developer.download.nvidia.com/compute/nvat/redist/libnvat/linux-x86_64/libnvat-linux-x86_64-2.1.0.1795211591-archive.tar.xz
ARG NVAT_SHA256=d0ba170ab0c1df8ca6fb79090a8f0ba4875744d8dbc82bca05ef1b2d52f99030
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl xz-utils && \
    curl -fsSL "${NVAT_URL}" -o /tmp/libnvat.tar.xz && \
    echo "${NVAT_SHA256}  /tmp/libnvat.tar.xz" | sha256sum -c - && \
    mkdir /nvat && tar -xJf /tmp/libnvat.tar.xz --strip-components=1 -C /nvat

FROM ${BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates libcurl4 libssl3 libxml2 libxmlsec1 libxmlsec1-openssl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -g 10001 timp && \
    useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin timp

COPY --from=nvattest /nvat/bin/nvattest /usr/local/bin/
COPY --from=nvattest /nvat/lib/libnvat.so* /usr/local/lib/
RUN ldconfig && nvattest version

WORKDIR /app
COPY enclave/requirements-enclave.txt /app/requirements.txt
COPY keeper/requirements-keeper.txt /app/requirements-keeper.txt
RUN pip install --no-cache-dir --no-compile -r /app/requirements.txt && \
    pip install --no-cache-dir --no-compile --require-hashes --only-binary :all: --no-deps -r /app/requirements-keeper.txt

COPY pyproject.toml README.md /app/
COPY timp /app/timp
COPY keeper/runner.py /app/keeper/runner.py
RUN pip install --no-cache-dir --no-compile --no-deps . && \
    mkdir -p /data/keeper && chown -R 10001:10001 /app /data

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8080\")}/healthz', timeout=3)"

ENTRYPOINT ["python3", "/app/keeper/runner.py"]
