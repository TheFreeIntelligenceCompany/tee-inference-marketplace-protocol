# Always-on TIMP Keeper + Public Read-Only Status API
# Build context: protocol/
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -g 10001 timp && \
    useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin timp

WORKDIR /app
COPY enclave/requirements-enclave.txt /app/requirements.txt
RUN pip install --no-cache-dir --no-compile -r /app/requirements.txt

COPY pyproject.toml README.md /app/
COPY timp /app/timp
COPY keeper /app/keeper
RUN pip install --no-cache-dir --no-compile --no-deps . && \
    mkdir -p /data/keeper && chown -R 10001:10001 /app /data

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8080\")}/healthz', timeout=3)"

ENTRYPOINT ["python3", "/app/keeper/runner.py"]
