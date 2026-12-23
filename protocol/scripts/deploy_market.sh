#!/usr/bin/env bash
set -euo pipefail

# Deploy ProviderMarket and MarketChannel together, via Foundry. See usage() below.

usage() {
  cat <<'USAGE'
Usage: ./protocol/scripts/deploy_market.sh [--dry-run]

Required environment variables. None has a default, because no value can be changed after deployment:
  RPC_URL              JSON-RPC URL of the chain
  EXPECTED_CHAIN_ID    Chain ID that RPC_URL must report (84532 Base Sepolia, 8453 Base mainnet)
  PRIVATE_KEY          Deployer private key (hex, with or without 0x prefix; never echoed)
  TOKEN_ADDRESS        USDC contract on that chain
  MIN_BOND_MICRO_USDC  Smallest bond of a listing, in micro-USDC
  LISTING_FEE_BPS      Listing fee for each 30 days, in basis points of the bond (0 to 1000)
  ANSWER_FEE_BPS       Creator's share of each answer, in basis points (0 to 500)
  FEE_RECIPIENT        Address that receives both fees, with checksum capitals

Optional environment variables:
  DEPLOYMENT_OUT       New file for the record (default: deployments/market-<chain id>-<UTC time>.json)
  BASESCAN_API_KEY     If set, verifies both contracts on Basescan

Options:
  --dry-run            Simulate without sending a transaction or writing a record
  -h, --help           Show this help text
USAGE
}

DRY_RUN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

fail() {
  echo "Error: $*" >&2
  exit 1
}

missing=0
for name in RPC_URL EXPECTED_CHAIN_ID PRIVATE_KEY TOKEN_ADDRESS MIN_BOND_MICRO_USDC LISTING_FEE_BPS ANSWER_FEE_BPS FEE_RECIPIENT; do
  if [[ -z "${!name:-}" ]]; then
    echo "Error: ${name} is not set. It has no default." >&2
    missing=1
  fi
done
if [[ "${missing}" -ne 0 ]]; then
  echo "" >&2
  usage >&2
  exit 1
fi
for tool in forge cast python3; do
  command -v "${tool}" >/dev/null 2>&1 || fail "'${tool}' was not found in PATH."
done

for name in EXPECTED_CHAIN_ID MIN_BOND_MICRO_USDC LISTING_FEE_BPS ANSWER_FEE_BPS; do
  [[ "${!name}" =~ ^(0|[1-9][0-9]{0,18})$ ]] || fail "${name} must be a whole number, got '${!name}'."
done
[[ "${MIN_BOND_MICRO_USDC}" -gt 0 ]] || fail "MIN_BOND_MICRO_USDC must be above 0."
[[ "${LISTING_FEE_BPS}" -le 1000 ]] || fail "LISTING_FEE_BPS must be at most 1000."
[[ "${ANSWER_FEE_BPS}" -le 500 ]] || fail "ANSWER_FEE_BPS must be at most 500."
for name in TOKEN_ADDRESS FEE_RECIPIENT; do
  # The checksum shows a typing error, which would send every fee to nobody.
  [[ "$(cast to-check-sum-address "${!name}" 2>/dev/null)" == "${!name}" ]] \
    || fail "${name} is not a checksummed address: '${!name}'."
done
[[ "${PRIVATE_KEY}" == 0x* || "${PRIVATE_KEY}" == 0X* ]] || PRIVATE_KEY="0x${PRIVATE_KEY}"
export PRIVATE_KEY TOKEN_ADDRESS MIN_BOND_MICRO_USDC LISTING_FEE_BPS ANSWER_FEE_BPS FEE_RECIPIENT EXPECTED_CHAIN_ID

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROTOCOL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CONTRACTS_DIR="${PROTOCOL_DIR}/contracts"

echo "[deploy-market] Checking RPC chain ID..."
CHAIN_ID="$(cast chain-id --rpc-url "${RPC_URL}" | tr -d '[:space:]')"
[[ "${CHAIN_ID}" == "${EXPECTED_CHAIN_ID}" ]] \
  || fail "RPC_URL is chain '${CHAIN_ID}', but EXPECTED_CHAIN_ID is ${EXPECTED_CHAIN_ID}."
[[ "$(cast code "${TOKEN_ADDRESS}" --rpc-url "${RPC_URL}")" != "0x" ]] \
  || fail "there is no contract at TOKEN_ADDRESS ${TOKEN_ADDRESS} on chain ${CHAIN_ID}."

# Decide on the record before anything is sent, so that a finished deployment is always recorded.
OUT="${DEPLOYMENT_OUT:-${PROTOCOL_DIR}/deployments/market-${CHAIN_ID}-$(date -u +%Y%m%dT%H%M%SZ).json}"
[[ "${OUT}" == /* ]] || OUT="${PWD}/${OUT}"
[[ ! -e "${OUT}" ]] || fail "${OUT} exists. A record is never overwritten."

echo "[deploy-market] Chain ${CHAIN_ID}, token ${TOKEN_ADDRESS}, minimum bond ${MIN_BOND_MICRO_USDC} micro-USDC"
echo "[deploy-market] Listing fee ${LISTING_FEE_BPS} bps, answer fee ${ANSWER_FEE_BPS} bps, both to ${FEE_RECIPIENT}"

FORGE_ARGS=(script "script/DeployMarket.s.sol:DeployMarket" --rpc-url "${RPC_URL}")
if [[ "${DRY_RUN}" -ne 1 ]]; then
  mkdir -p "$(dirname "${OUT}")"
  (set -o noclobber; : > "${OUT}") || fail "cannot create ${OUT}."
  FORGE_ARGS+=(--broadcast)
  if [[ -n "${BASESCAN_API_KEY:-}" ]]; then
    export ETHERSCAN_API_KEY="${BASESCAN_API_KEY}"
    FORGE_ARGS+=(--verify)
  fi
fi

BROADCAST_FILE="${CONTRACTS_DIR}/broadcast/DeployMarket.s.sol/${CHAIN_ID}/run-latest.json"
STARTED="$(date +%s)"
FORGE_STATUS=0
(cd "${CONTRACTS_DIR}" && forge "${FORGE_ARGS[@]}") || FORGE_STATUS=$?
if [[ "${DRY_RUN}" -eq 1 ]]; then
  [[ "${FORGE_STATUS}" -eq 0 ]] && echo "[deploy-market] Dry run finished. Nothing was sent."
  exit "${FORGE_STATUS}"
fi

# Also after a failure, for example of the verification: the contracts may be on the chain already.
python3 - "${BROADCAST_FILE}" "${OUT}" "${STARTED}" <<'PY' || RECORD_FAILED=1
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

source, out, started = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
if not source.is_file() or source.stat().st_mtime < started:
    raise SystemExit("Error: Foundry left no record of this run, so nothing was sent.")
run = json.loads(source.read_text("utf-8"))
mined = {r["transactionHash"].lower() for r in run.get("receipts", []) if int(r["status"], 16) == 1}
created = {
    tx["contractName"]: tx
    for tx in run["transactions"]
    if tx["transactionType"] == "CREATE" and str(tx.get("hash")).lower() in mined
}
env = os.environ
record = {
    "chain_id": int(env["EXPECTED_CHAIN_ID"]),
    "token": env["TOKEN_ADDRESS"],
    "min_bond_micro_usdc": int(env["MIN_BOND_MICRO_USDC"]),
    "listing_fee_bps": int(env["LISTING_FEE_BPS"]),
    "answer_fee_bps": int(env["ANSWER_FEE_BPS"]),
    "fee_recipient": env["FEE_RECIPIENT"],
    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
blocks = {r["transactionHash"].lower(): int(r["blockNumber"], 16) for r in run.get("receipts", [])}
for name, key in (("ProviderMarket", "provider_market"), ("MarketChannel", "market_channel")):
    if name in created:
        tx_hash = created[name]["hash"]
        record |= {key: created[name]["contractAddress"], f"{key}_tx": tx_hash, f"{key}_block": blocks[tx_hash.lower()]}
if created:
    out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"[deploy-market] Wrote {out}")
    print(json.dumps(record, indent=2))
if not created:
    raise SystemExit("Error: nothing was deployed.")
if len(created) != 2:
    raise SystemExit(f"Error: only {next(iter(created))} was deployed. The record names it.")
PY
[[ -s "${OUT}" ]] || rm -f "${OUT}"
[[ "${FORGE_STATUS}" -eq 0 && -z "${RECORD_FAILED:-}" ]] || exit 1
