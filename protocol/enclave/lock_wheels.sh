#!/usr/bin/env bash
# Refresh the amd64 runtime lock explicitly, outside release builds.
set -euo pipefail
cd "$(dirname "$0")"
base="$(sed -n 's/^ARG BASE_IMAGE=//p' Dockerfile)"
[[ "$base" =~ @sha256:[0-9a-f]{64}$ ]] || exit 1
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
docker run --rm -i "$base" sh -ec '
    cat > /tmp/requirements.txt
    platforms="--platform manylinux2014_x86_64 --platform manylinux2010_x86_64 --platform manylinux1_x86_64"
    for minor in $(seq 17 36); do platforms="--platform manylinux_2_${minor}_x86_64 $platforms"; done
    python -m pip install --disable-pip-version-check --dry-run --ignore-installed \
        --only-binary=:all: $platforms --report - -q -r /tmp/requirements.txt
' < requirements-enclave.txt | python3 -c '
import json, sys
packages = json.load(sys.stdin)["install"]
if not packages:
    sys.exit("empty wheel resolution")
for package in sorted(packages, key=lambda p: p["metadata"]["name"].lower()):
    name = package["metadata"]["name"].lower()
    version = package["metadata"]["version"]
    sha = package["download_info"]["archive_info"]["hashes"]["sha256"]
    print(f"{name}=={version} --hash=sha256:{sha}")
' > "$tmp"
cat "$tmp" > requirements-linux-amd64.txt
