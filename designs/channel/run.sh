#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
output=""
if (( $# )); then
  if [[ "$1" != "--out" || $# -gt 2 ]]; then
    echo "Usage: $0 [--out [result-path]]" >&2
    exit 2
  fi
  output="${2:-$here/result.json}"
fi
forge test --root "$here" --fuzz-seed 0x42 >&2
if [[ -z "$output" ]]; then
  exec uv run --project "$root/B" --frozen python "$here/run_channel.py"
fi
channel_result="$(mktemp "$output.XXXXXX")"
trap 'rm -f "$channel_result"' EXIT
uv run --project "$root/B" --frozen python "$here/run_channel.py" > "$channel_result"
mv "$channel_result" "$output"
cat "$output"
