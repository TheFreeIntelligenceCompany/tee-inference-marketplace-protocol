#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
(cd ../../B && forge build --quiet)
forge test --fuzz-seed 0x42
uv run --project ../../B --frozen python measure.py
