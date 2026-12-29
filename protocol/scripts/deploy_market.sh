#!/usr/bin/env bash
set -euo pipefail

# Deploy ProviderMarket, MarketChannel and SoftwareBlocklist together, via Foundry. See usage() below.

usage() {
  cat <<'USAGE'
Usage: ./protocol/scripts/deploy_market.sh [--dry-run] [--yes]

Required environment variables. None has a default, because no value can be changed after deployment:
  RPC_URL              JSON-RPC URL of the chain
  EXPECTED_CHAIN_ID    Chain ID that RPC_URL must report (84532 Base Sepolia, 8453 Base mainnet)
  PRIVATE_KEY          Deployer private key (hex, with or without 0x prefix; never echoed)
  TOKEN_ADDRESS        USDC contract on that chain
  MIN_BOND_MICRO_USDC  Smallest bond of a listing, in micro-USDC
  LISTING_FEE_BPS      Listing fee for each 30 days, in basis points of the bond (0 to 1000)
  ANSWER_FEE_BPS       Creator's share of each answer, in basis points (0 to 500)
  FEE_RECIPIENT        Address that receives both fees, with checksum capitals. It must be a wallet that can call
                       withdraw on MarketChannel, so not a deposit address of an exchange.
  BLOCKLIST_OWNER      Address that can block approved software, with checksum capitals.

On Base mainnet (8453):
  FEE_RECIPIENT and BLOCKLIST_OWNER must each be a Safe that already exists on that chain.
  EXPECTED_SAFE_OWNER  One owner that both Safes must have, with checksum capitals. Required.

On Base mainnet and Base Sepolia, TOKEN_ADDRESS must be Circle's native USDC of that chain.

Optional environment variables:
  DEPLOYMENT_OUT       New file for the record (default: deployments/market-<chain id>-<UTC time>.json)
  BASESCAN_API_KEY     If set, verifies the contracts on Basescan

Options:
  --dry-run            Simulate without sending a transaction or writing a record
  --yes                On Base mainnet, send without asking to type the chain ID
  -h, --help           Show this help text
USAGE
}

DRY_RUN=0
YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --yes) YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

fail() {
  echo "Error: $*" >&2
  exit 1
}

missing=0
for name in RPC_URL EXPECTED_CHAIN_ID PRIVATE_KEY TOKEN_ADDRESS MIN_BOND_MICRO_USDC LISTING_FEE_BPS ANSWER_FEE_BPS FEE_RECIPIENT BLOCKLIST_OWNER; do
  if [[ -z "${!name:-}" ]]; then
    echo "Error: ${name} is not set. It has no default." >&2
    missing=1
  fi
done
if [[ "${EXPECTED_CHAIN_ID:-}" == "8453" && -z "${EXPECTED_SAFE_OWNER:-}" ]]; then
  echo "Error: EXPECTED_SAFE_OWNER is not set. It is required on Base mainnet." >&2
  missing=1
fi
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
for name in TOKEN_ADDRESS FEE_RECIPIENT BLOCKLIST_OWNER ${EXPECTED_SAFE_OWNER:+EXPECTED_SAFE_OWNER}; do
  # The checksum shows a typing error, which would send every fee to nobody, or let nobody block software.
  [[ "$(cast to-check-sum-address "${!name}" 2>/dev/null)" == "${!name}" ]] \
    || fail "${name} is not a checksummed address: '${!name}'."
done
# Checked here because forge prints a malformed key in its error message.
[[ "${PRIVATE_KEY}" =~ ^(0[xX])?[0-9a-fA-F]{64}$ ]] || fail "PRIVATE_KEY is not a 32-byte hex key."
[[ "${PRIVATE_KEY}" == 0x* || "${PRIVATE_KEY}" == 0X* ]] || PRIVATE_KEY="0x${PRIVATE_KEY}"
export PRIVATE_KEY TOKEN_ADDRESS MIN_BOND_MICRO_USDC LISTING_FEE_BPS ANSWER_FEE_BPS FEE_RECIPIENT BLOCKLIST_OWNER EXPECTED_CHAIN_ID

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROTOCOL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CONTRACTS_DIR="${PROTOCOL_DIR}/contracts"

echo "[deploy-market] Checking RPC chain ID..."
CHAIN_ID="$(cast chain-id --rpc-url "${RPC_URL}" | tr -d '[:space:]')"
[[ "${CHAIN_ID}" == "${EXPECTED_CHAIN_ID}" ]] \
  || fail "RPC_URL is chain '${CHAIN_ID}', but EXPECTED_CHAIN_ID is ${EXPECTED_CHAIN_ID}."
# The token is fixed for ever, and bridged USDC and other tokens have 6 decimals too.
usdc=""
[[ "${CHAIN_ID}" == "8453" ]] && usdc="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
[[ "${CHAIN_ID}" == "84532" ]] && usdc="0x036CbD53842c5426634e7929541eC2318f3dCF7e"
[[ -z "${usdc}" || "${TOKEN_ADDRESS}" == "${usdc}" ]] \
  || fail "TOKEN_ADDRESS on chain ${CHAIN_ID} must be ${usdc}, Circle's native USDC."
[[ "$(cast code "${TOKEN_ADDRESS}" --rpc-url "${RPC_URL}")" != "0x" ]] \
  || fail "there is no contract at TOKEN_ADDRESS ${TOKEN_ADDRESS} on chain ${CHAIN_ID}."

[[ "$(cast call "${TOKEN_ADDRESS}" "decimals()(uint8)" --rpc-url "${RPC_URL}" 2>/dev/null)" == "6" ]] \
  || fail "TOKEN_ADDRESS ${TOKEN_ADDRESS} is not a token with 6 decimals, as USDC is."

# A Safe has owners and a threshold. A wallet, another contract, a failing node and Safe's shared master copy,
# which has a threshold but no owners, do not pass.
require_safe() {
  local name="$1" address="${!1}" threshold owners count
  [[ "$(cast code "${address}" --rpc-url "${RPC_URL}" 2>/dev/null)" =~ ^0x[0-9a-fA-F]{2} ]] \
    || fail "there is no Safe at ${name} ${address} on chain ${CHAIN_ID}."
  threshold="$(cast call "${address}" "getThreshold()(uint256)" --rpc-url "${RPC_URL}" 2>/dev/null)" || threshold=""
  owners="$(cast call "${address}" "getOwners()(address[])" --rpc-url "${RPC_URL}" 2>/dev/null)" || owners=""
  count="$(grep -oE '0x[0-9a-fA-F]{40}' <<<"${owners}" | wc -l | tr -d ' ')" || count=0
  [[ "${threshold}" =~ ^[1-9][0-9]{0,3}$ && "${count}" -ge "${threshold}" ]] \
    || fail "there is no Safe at ${name} ${address} on chain ${CHAIN_ID}."
  grep -qF -- "${EXPECTED_SAFE_OWNER}" <<<"${owners}" \
    || fail "EXPECTED_SAFE_OWNER ${EXPECTED_SAFE_OWNER} is not an owner of the Safe at ${name} ${address}."
  echo "[deploy-market] ${name} ${address} is a Safe: ${threshold} of ${count} owners, ${owners}"
  [[ "${threshold}" -gt 1 ]] || echo "Warning: one owner alone controls the Safe at ${name}. Its threshold is 1." >&2
}
if [[ "${CHAIN_ID}" == "8453" ]]; then
  require_safe FEE_RECIPIENT
  require_safe BLOCKLIST_OWNER
fi

# Decide on the record before anything is sent, so that a finished deployment is always recorded.
OUT="${DEPLOYMENT_OUT:-${PROTOCOL_DIR}/deployments/market-${CHAIN_ID}-$(date -u +%Y%m%dT%H%M%SZ).json}"
[[ "${OUT}" == /* ]] || OUT="${PWD}/${OUT}"
[[ ! -e "${OUT}" ]] || fail "${OUT} exists. A record is never overwritten."

echo "[deploy-market] Chain ${CHAIN_ID}, token ${TOKEN_ADDRESS}"
# In Python, because a large bond times the fee does not fit the shell's numbers. The fee rounds up, as on the chain.
python3 - "${MIN_BOND_MICRO_USDC}" "${LISTING_FEE_BPS}" "${ANSWER_FEE_BPS}" <<'PY'
import sys

bond, listing, answer = map(int, sys.argv[1:])


def usdc(micro):
    whole, fraction = divmod(micro, 1_000_000)
    return f"{whole}.{f'{fraction:06d}'.rstrip('0').ljust(2, '0')} USDC"


def percent(bps):
    return f"{bps // 100}.{bps % 100:02d}%"


print(f"[deploy-market] Minimum bond {usdc(bond)}")
print(f"[deploy-market] Listing fee {percent(listing)} of the bond for each 30 days: {usdc((bond * listing + 9999) // 10000)} at the minimum bond")
print(f"[deploy-market] Answer fee {percent(answer)} of each answer")
PY
echo "[deploy-market] Both fees go to ${FEE_RECIPIENT}"
echo "[deploy-market] Software can be blocked by ${BLOCKLIST_OWNER}"
[[ "${MIN_BOND_MICRO_USDC}" -ge 1000000 ]] || echo "Warning: the minimum bond is under 1 USDC." >&2

if [[ "${CHAIN_ID}" == "8453" && "${DRY_RUN}" -ne 1 && "${YES}" -ne 1 ]]; then
  echo "These values can never be changed. Type the chain ID ${CHAIN_ID} to deploy:" >&2
  answer=""
  read -r answer && [[ "${answer}" == "${CHAIN_ID}" ]] || fail "not confirmed, so nothing was sent."
fi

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
if [[ "${DRY_RUN}" -eq 1 ]]; then
  (cd "${CONTRACTS_DIR}" && forge "${FORGE_ARGS[@]}")
  echo "[deploy-market] Dry run finished. Nothing was sent."
  exit 0
fi

# Newer versions of Foundry refuse to start after a failed run without this. The record and the warnings of that run
# already say what to check.
if [[ "$(forge script --help 2>/dev/null || true)" == *--start-fresh* ]]; then
  FORGE_ARGS+=(--start-fresh)
fi

# Runs however this script ends, also after Ctrl-C or a failed verification: the contracts may be on the chain.
write_record() {
  local status=$?
  trap - EXIT
  trap '' INT TERM
  export RPC_URL
  python3 - "${BROADCAST_FILE}" "${OUT}" "${STARTED}" <<'PY' || status=1
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time

source, out, started = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
nothing = "Error: nothing was deployed."
if not source.is_file() or source.stat().st_mtime < started:
    raise SystemExit(nothing)
env = os.environ
run = json.loads(source.read_text("utf-8"))
receipts = {r["transactionHash"].lower(): r for r in run.get("receipts") or []}
record = {
    "chain_id": int(env["EXPECTED_CHAIN_ID"]),
    "token": env["TOKEN_ADDRESS"],
    "min_bond_micro_usdc": int(env["MIN_BOND_MICRO_USDC"]),
    "listing_fee_bps": int(env["LISTING_FEE_BPS"]),
    "answer_fee_bps": int(env["ANSWER_FEE_BPS"]),
    "fee_recipient": env["FEE_RECIPIENT"],
    "blocklist_owner": env["BLOCKLIST_OWNER"],
    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
sent = confirmed = 0


def is_deployed(address):
    """Ask for 10 seconds. The node can have taken a transaction although Foundry saw only an error."""
    command = ["cast", "code", address, "--rpc-url", env["RPC_URL"]]
    for _ in range(5):
        try:
            answer = subprocess.run(command, capture_output=True, text=True, timeout=30)
            if answer.returncode == 0 and len(answer.stdout.strip()) > 2:
                return True
        except subprocess.TimeoutExpired:
            pass
        time.sleep(2)
    print(f"Warning: check {address} before you run this again. A transaction may still be on its way.", file=sys.stderr)
    return False


for tx in run["transactions"]:
    key = {
        "ProviderMarket": "provider_market",
        "MarketChannel": "market_channel",
        "SoftwareBlocklist": "software_blocklist",
    }.get(tx.get("contractName"))
    if key is None:
        continue
    if not tx.get("hash"):
        if is_deployed(tx["contractAddress"]):
            sent, confirmed = sent + 1, confirmed + 1
            record |= {key: tx["contractAddress"], f"{key}_tx": None, f"{key}_confirmed": True}
        continue
    receipt = receipts.get(tx["hash"].lower())
    if receipt is None:  # Foundry stopped before it saw the receipt.
        command = ["cast", "receipt", tx["hash"], "--json", "--async", "--rpc-url", env["RPC_URL"]]
        try:
            answer = subprocess.run(command, capture_output=True, text=True, timeout=30)
            receipt = json.loads(answer.stdout) if answer.returncode == 0 else None
        except (ValueError, subprocess.TimeoutExpired):
            receipt = None
    if receipt is not None and int(receipt["status"], 16) != 1:
        continue
    sent += 1
    confirmed += receipt is not None
    record |= {key: tx["contractAddress"], f"{key}_tx": tx["hash"], f"{key}_confirmed": receipt is not None}
    if receipt is not None:
        record[f"{key}_block"] = int(receipt["blockNumber"], 16)
if not sent:
    raise SystemExit(nothing)
out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
print(f"[deploy-market] Wrote {out}")
print(json.dumps(record, indent=2))
if confirmed != 3:
    raise SystemExit(f"Error: {sent} of 3 contracts were sent and {confirmed} confirmed. Check the record before you run this again.")
record_path = shlex.quote(str(out))
print("[deploy-market] Next, in protocol/, with your copy of enclave/market.env.example as enclave/market.env:")
print(f"(set -a; . enclave/market.env; python3 enclave/render_compose.py --market-policy --deployment {record_path} "
      "enclave/docker-compose.gpu-tdx.yml) > policy.json")
print(f'python3 -m timp.indexer --rpc-url "$RPC_URL" --deployment {record_path} --db market.db --out market.json')
PY
  [[ -s "${OUT}" ]] || rm -f "${OUT}"
  exit "${status}"
}
trap write_record EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

(cd "${CONTRACTS_DIR}" && forge "${FORGE_ARGS[@]}")
