#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p .cache
out="$(mktemp -d "$PWD/.cache/design-comparison.XXXXXX")"
(cd B && forge build --quiet)
for variant in clones channel batch challenge hybrid; do
  forge test --root "designs/$variant" --fuzz-seed 0x42
done
py() { uv run --project B --frozen python "$@"; }
py integration/baseline_cost.py > "$out/baseline.json"
py designs/clones/measure.py > "$out/clones.json"
py designs/channel/run_channel.py > "$out/channel.json"
py designs/batch/benchmark.py > "$out/batch.json"
py designs/challenge/experiment.py > "$out/challenge.json"
py designs/hybrid/measure.py > "$out/hybrid.json"
integration/proxy_settlement/run.sh
python3 -m unittest discover -s designs/tooling -v
python3 designs/compare.py "$out"
echo "Fresh measurements saved in $out"
