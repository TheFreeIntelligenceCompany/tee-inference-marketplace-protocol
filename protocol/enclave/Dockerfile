# Use the same Python release for native packaging and the amd64 runtime.
# The index pins the platform-specific manifests for both stages.
ARG BASE_IMAGE=python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
FROM --platform=$BUILDPLATFORM ${BASE_IMAGE} AS wheels
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONHASHSEED=0
COPY enclave/requirements-linux-amd64.txt /requirements.txt
# Bookworm uses glibc 2.36. Select compatible x86 wheels even on an ARM builder.
RUN set -eu; \
    platforms="--platform manylinux2014_x86_64 --platform manylinux2010_x86_64 --platform manylinux1_x86_64"; \
    for minor in $(seq 17 36); do platforms="--platform manylinux_2_${minor}_x86_64 $platforms"; done; \
    python -m pip install --no-cache-dir --no-compile --target /deps --only-binary=:all: \
        --require-hashes $platforms -r /requirements.txt; \
    mkdir -p /data/tls

FROM ${BASE_IMAGE} AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PYTHONPATH=/deps \
    TIMP_HOST=0.0.0.0 \
    TIMP_PORT=8788 \
    TIMP_TLS_ENABLED=1 \
    TIMP_MIN_MARGIN_SECONDS=90 \
    TIMP_JOURNAL_PATH=/data/provider.db \
    DSTACK_SOCKET=/var/run/dstack.sock

# The pinned base supplies CA roots. The PyNaCl wheel includes libsodium.
# GPU evidence still requires a separately provisioned nvattest binary.
COPY --from=wheels /deps /deps
COPY --from=wheels --chown=10001:10001 /data /data
WORKDIR /app
COPY timp/*.py /app/timp/
EXPOSE 8788
USER 10001:10001
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, ssl, urllib.request; port = os.environ.get('TIMP_PORT', '8788'); tls = os.environ.get('TIMP_TLS_ENABLED', '1') == '1'; url = ('https' if tls else 'http') + '://127.0.0.1:' + port + '/healthz'; ctx = ssl._create_unverified_context() if tls else None; urllib.request.urlopen(url, timeout=3, context=ctx)"
ENTRYPOINT ["python", "-m", "timp.provider"]
