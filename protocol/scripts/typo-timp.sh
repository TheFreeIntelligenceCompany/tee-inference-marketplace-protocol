#!/usr/bin/env bash
set -euo pipefail
export TIMP_PROXY_URL="${TIMP_PROXY_URL:-http://127.0.0.1:18799/v1}"
exec "$HOME/develop/typo-timp/target/debug/typo" --provider timp "$@"
