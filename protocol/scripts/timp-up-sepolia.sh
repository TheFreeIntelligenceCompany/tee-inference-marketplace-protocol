#!/usr/bin/env bash
set -euo pipefail
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${TIMP_PORT:-18799}"
export TIMP_PROXY_TOKEN="${TIMP_PROXY_TOKEN:-timp-local}"
exec uv run --directory "$REPO_DIR" timp up \
  --port "$PORT" \
  --rpc-url "${TIMP_RPC_URL:-https://sepolia.base.org}" \
  --contract 0xA54538446Add7a6cCbb62087eA9a433eA712806e \
  --private-key-file "${TIMP_PRIVATE_KEY_FILE:-$HOME/.typo/timp/wallet.key}" \
  --registry "$REPO_DIR/deployments/base-sepolia-registry.json" \
  --registry-signer 0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7 \
  --expected-chain-id 84532 \
  --default-max-tokens 1024 \
  --allow-unverified-dev-attestation \
  "$@"
