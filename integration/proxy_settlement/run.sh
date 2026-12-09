#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
(cd ../../B && forge build --quiet)
(cd ../../designs/hybrid && forge build --quiet)
uv run --project ../../B --frozen --with 'cryptography==46.0.5' python exercise.py "$@"
