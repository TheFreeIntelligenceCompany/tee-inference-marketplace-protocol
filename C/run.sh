#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -x .cache/recovery-venv/bin/python ]]; then uv venv --python 3.12 .cache/recovery-venv; fi
uv pip install --python .cache/recovery-venv/bin/python -r C/requirements.txt
.cache/recovery-venv/bin/python -m unittest discover -s C -v
.cache/recovery-venv/bin/python C/benchmark.py
C/formal/check.sh
