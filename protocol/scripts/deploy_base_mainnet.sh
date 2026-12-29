#!/usr/bin/env bash
set -euo pipefail

# Deploy DeliveryChannel.sol to Base Mainnet (chain ID 8453) via Foundry.
#
# Required environment variables:
#   BASE_MAINNET_RPC   HTTPS RPC URL for Base Mainnet (chain ID 8453)
#   PRIVATE_KEY        Deployer EOA private key (hex; never echoed)
#
# Optional environment variables:
#   TOKEN_ADDRESS      ERC-20 settlement token (default: Circle native USDC on Base Mainnet
#                      0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913)
#   BASESCAN_API_KEY   If set, exports ETHERSCAN_API_KEY and passes --verify to forge script
#
# Flags:
#   --dry-run          Simulate via forge script without --broadcast
#   --allow-any-chain  Bypass the chain ID == 8453 safety check (e.g. local Anvil)
#   -h, --help         Show this help message
#
# The record is deployments/base-mainnet.json, or deployments/delivery-<chain id>.json on another chain.
# An existing record is never overwritten.

EXPECTED_CHAIN_ID=8453
DEFAULT_BASE_MAINNET_USDC="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
ALLOW_ANY_CHAIN=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: ./protocol/scripts/deploy_base_mainnet.sh [--dry-run] [--allow-any-chain]

Required environment variables:
  BASE_MAINNET_RPC   HTTPS JSON-RPC URL for Base Mainnet (chain ID 8453)
  PRIVATE_KEY        Deployer EOA private key (hex, with or without 0x prefix)

Optional environment variables:
  TOKEN_ADDRESS      Settlement ERC-20 address
                     (default: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, Circle Base Mainnet USDC)
  BASESCAN_API_KEY   If set, automatically verifies DeliveryChannel on Basescan

Options:
  --dry-run          Simulate deployment without broadcasting a transaction
  --allow-any-chain  Allow deploying to a chain ID other than 8453 (e.g. Anvil 31337)
  -h, --help         Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --allow-any-chain)
      ALLOW_ANY_CHAIN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROTOCOL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CONTRACTS_DIR="${PROTOCOL_DIR}/contracts"
DEPLOYMENTS_DIR="${PROTOCOL_DIR}/deployments"

missing_env=0
if [[ -z "${BASE_MAINNET_RPC:-}" ]]; then
  echo "Error: BASE_MAINNET_RPC is not set." >&2
  echo "  Example: export BASE_MAINNET_RPC=\"https://mainnet.base.org\"" >&2
  missing_env=1
fi
if [[ -z "${PRIVATE_KEY:-}" ]]; then
  echo "Error: PRIVATE_KEY is not set." >&2
  echo "  Export your funded deployer EOA private key in PRIVATE_KEY (never committed to git)." >&2
  missing_env=1
fi
if [[ "${missing_env}" -ne 0 ]]; then
  echo "" >&2
  usage >&2
  exit 1
fi

if ! command -v forge >/dev/null 2>&1; then
  echo "Error: 'forge' (Foundry) was not found in PATH." >&2
  echo "  Install Foundry: https://book.getfoundry.sh/getting-started/installation" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: 'python3' was not found in PATH (required to parse Foundry broadcast output)." >&2
  exit 1
fi

# Normalize PRIVATE_KEY with 0x prefix for Foundry vm.envOr("PRIVATE_KEY", uint256(0)) without echoing it.
if [[ "${PRIVATE_KEY}" != 0x* && "${PRIVATE_KEY}" != 0X* ]]; then
  export PRIVATE_KEY="0x${PRIVATE_KEY}"
else
  export PRIVATE_KEY
fi

export TOKEN_ADDRESS="${TOKEN_ADDRESS:-${DEFAULT_BASE_MAINNET_USDC}}"

get_rpc_chain_id() {
  if command -v cast >/dev/null 2>&1; then
    cast chain-id --rpc-url "${BASE_MAINNET_RPC}"
    return
  fi
  local resp
  resp="$(curl -sS --fail -X POST \
    -H "Content-Type: application/json" \
    --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' \
    "${BASE_MAINNET_RPC}")"
  python3 -c '
import json, sys
data = json.loads(sys.stdin.read())
if "result" not in data:
    raise SystemExit(f"eth_chainId error: {data}")
print(int(data["result"], 16))
' <<< "${resp}"
}

echo "[deploy-mainnet] Checking RPC chain ID..."
CHAIN_ID="$(get_rpc_chain_id | tr -d '[:space:]')"
if [[ ! "${CHAIN_ID}" =~ ^[0-9]+$ ]]; then
  echo "Error: failed to determine numeric chain ID from BASE_MAINNET_RPC (got: '${CHAIN_ID}')." >&2
  exit 1
fi

echo "[deploy-mainnet] RPC chain ID: ${CHAIN_ID}"
NETWORK="base-mainnet"
DEPLOYMENT_OUT="${DEPLOYMENTS_DIR}/base-mainnet.json"
if [[ "${CHAIN_ID}" != "${EXPECTED_CHAIN_ID}" ]]; then
  NETWORK="chain-${CHAIN_ID}"
  DEPLOYMENT_OUT="${DEPLOYMENTS_DIR}/delivery-${CHAIN_ID}.json"
fi
if [[ "${ALLOW_ANY_CHAIN}" -ne 1 && "${CHAIN_ID}" -ne "${EXPECTED_CHAIN_ID}" ]]; then
  echo "Error: RPC returned chain ID ${CHAIN_ID}, expected Base Mainnet (${EXPECTED_CHAIN_ID})." >&2
  echo "  Pass --allow-any-chain if you intentionally want to deploy to chain ${CHAIN_ID}." >&2
  exit 1
fi

if [[ "${CHAIN_ID}" == "${EXPECTED_CHAIN_ID}" && "${TOKEN_ADDRESS}" != "${DEFAULT_BASE_MAINNET_USDC}" ]]; then
  echo "Error: TOKEN_ADDRESS on Base Mainnet must be ${DEFAULT_BASE_MAINNET_USDC}, Circle's native USDC." >&2
  exit 1
fi

if [[ "${DRY_RUN}" -ne 1 && -e "${DEPLOYMENT_OUT}" ]]; then
  echo "Error: ${DEPLOYMENT_OUT} exists. A record is never overwritten; move it away first." >&2
  exit 1
fi

if command -v cast >/dev/null 2>&1; then
  DEPLOYER_ADDR="$(cast wallet address --private-key "${PRIVATE_KEY}")"
  DEPLOYER_BAL_WEI="$(cast balance "${DEPLOYER_ADDR}" --rpc-url "${BASE_MAINNET_RPC}")"
  DEPLOYER_BAL_ETH="$(cast from-wei "${DEPLOYER_BAL_WEI}")"
  echo "[deploy-mainnet] Deployer: ${DEPLOYER_ADDR} (balance: ${DEPLOYER_BAL_ETH} ETH)"
  if [[ "${DEPLOYER_BAL_WEI}" == "0" && "${DRY_RUN}" -ne 1 ]]; then
    echo "Error: deployer has 0 ETH on chain ${CHAIN_ID}. Fund ${DEPLOYER_ADDR} before broadcasting." >&2
    exit 1
  fi
fi

echo "[deploy-mainnet] Settlement token (USDC): ${TOKEN_ADDRESS}"

FORGE_ARGS=(
  script
  "script/Deploy.s.sol:Deploy"
  --rpc-url "${BASE_MAINNET_RPC}"
)

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[deploy-mainnet] --dry-run enabled: simulating without --broadcast."
else
  FORGE_ARGS+=(--broadcast)
  if [[ -n "${BASESCAN_API_KEY:-}" ]]; then
    echo "[deploy-mainnet] BASESCAN_API_KEY detected; enabling contract verification on Basescan."
    export ETHERSCAN_API_KEY="${BASESCAN_API_KEY}"
    FORGE_ARGS+=(--verify --verifier etherscan --etherscan-api-key "${BASESCAN_API_KEY}")
  else
    echo "[deploy-mainnet] Warning: BASESCAN_API_KEY is not set; contract will NOT be verified automatically." >&2
  fi
fi

echo "[deploy-mainnet] Running Deploy.s.sol from ${CONTRACTS_DIR}..."
(
  cd "${CONTRACTS_DIR}"
  forge "${FORGE_ARGS[@]}"
)

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[deploy-mainnet] Dry run complete. No transactions were broadcast."
  exit 0
fi

BROADCAST_FILE="${CONTRACTS_DIR}/broadcast/Deploy.s.sol/${CHAIN_ID}/run-latest.json"
if [[ ! -f "${BROADCAST_FILE}" ]]; then
  echo "Error: expected Foundry broadcast file not found: ${BROADCAST_FILE}" >&2
  exit 1
fi

mkdir -p "${DEPLOYMENTS_DIR}"

python3 - "${BROADCAST_FILE}" "${DEPLOYMENT_OUT}" "${CHAIN_ID}" "${TOKEN_ADDRESS}" "${NETWORK}" <<'PY'
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

broadcast_path = Path(sys.argv[1])
out_path = Path(sys.argv[2])
chain_id = int(sys.argv[3])
token_address = sys.argv[4]

data = json.loads(broadcast_path.read_text(encoding="utf-8"))
txs = data.get("transactions", [])

delivery_channel = None
delivery_tx_hash = None

for tx in txs:
    contract_name = tx.get("contractName")
    tx_type = tx.get("transactionType")
    if tx_type == "CREATE" and contract_name == "DeliveryChannel":
        delivery_channel = tx.get("contractAddress")
        delivery_tx_hash = tx.get("hash")

if not delivery_channel:
    raise SystemExit(f"Could not find DeliveryChannel CREATE transaction in {broadcast_path}")

record = {
    "chain_id": chain_id,
    "network": sys.argv[5],
    "token": token_address,
    "delivery_channel": delivery_channel,
    "tx_hash": delivery_tx_hash,
    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}

out_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
print(f"[deploy-mainnet] Wrote deployment record to {out_path}")
print(json.dumps(record, indent=2))
PY
