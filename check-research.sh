#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
# All experiments use synthetic inputs, local temporary state and loopback endpoints.
uv run --python 3.12 --with-requirements A/requirements.txt python -B -m unittest discover -s A -v
uv run --python 3.12 --with-requirements A/requirements.txt python A/hardware.py archive
uv run --python 3.12 --with-requirements A/requirements.txt python A/benchmark.py
uv run --python 3.12 --with-requirements A/requirements.txt python -B -m unittest discover -s hardware -v
B/run.sh
uv run --project B --frozen python B/paced_stream.py --seconds 1
C/run.sh
node --test D/test/*.test.mjs
node D/bench.mjs
uv run --project B --frozen --with 'cryptography==46.0.5' python integration/attested_delivery.py
uv run --project B --frozen python integration/baseline_cost.py
