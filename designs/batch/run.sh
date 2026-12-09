#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
forge test --fuzz-seed 0x42
uv run --frozen --project ../../B python benchmark.py "$@"
