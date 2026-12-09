#!/usr/bin/env bash
# Offline local EVM after the pinned compiler and Python packages have been downloaded.
set -euo pipefail
cd "$(dirname "$0")"
forge test --fuzz-seed 0x42
uv sync --frozen
uv run --frozen python -m unittest -v test_research
uv run --frozen python local_evm.py
uv run --frozen python stream.py
