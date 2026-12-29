#!/usr/bin/env bash
set -euo pipefail
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${TIMP_PORT:-18799}"
# A random token of this user, shared with the helpers. Only this user can read the file.
if [[ -z "${TIMP_PROXY_TOKEN:-}" ]]; then
  TOKEN_FILE="$HOME/.typo/timp/proxy.token"
  if [[ ! -s "$TOKEN_FILE" ]]; then
    (umask 077; mkdir -p "$HOME/.typo/timp"; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$TOKEN_FILE")
  fi
  chmod 600 "$TOKEN_FILE"
  TIMP_PROXY_TOKEN="$(cat "$TOKEN_FILE")"
fi
export TIMP_PROXY_TOKEN

EXTRA_ARGS=()
if [[ "${TIMP_DEV_ATTESTATION:-0}" == "1" ]]; then
  EXTRA_ARGS+=(--allow-unverified-dev-attestation)
fi

exec uv run --directory "$REPO_DIR" timp up \
  --port "$PORT" \
  --rpc-url "${TIMP_RPC_URL:-https://sepolia.base.org}" \
  --contract 0xA54538446Add7a6cCbb62087eA9a433eA712806e \
  --private-key-file "${TIMP_PRIVATE_KEY_FILE:-$HOME/.typo/timp/wallet.key}" \
  --registry "$REPO_DIR/deployments/base-sepolia-registry.json" \
  --registry-signer 0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7 \
  --expected-chain-id 84532 \
  --default-max-tokens 1024 \
  ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} \
  "$@"
