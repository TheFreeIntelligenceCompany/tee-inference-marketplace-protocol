#!/usr/bin/env bash
set -euo pipefail

# Deploy DeliveryChannel.sol to Base Sepolia (chain ID 84532) via Foundry.
#
# Required environment variables:
#   BASE_SEPOLIA_RPC   HTTPS RPC URL for Base Sepolia (chain ID 84532)
#   PRIVATE_KEY        Deployer EOA private key (hex; never echoed)
#
# Optional environment variables:
#   TOKEN_ADDRESS      ERC-20 settlement token (default: Circle USDC on Base Sepolia
#                      0x036CbD53842c5426634e7929541eC2318f3dCF7e)
#   BASESCAN_API_KEY   If set, exports ETHERSCAN_API_KEY and passes --verify to forge script
#
# Flags:
#   --allow-any-chain  Bypass the chain ID == 84532 safety check (e.g. local Anvil)
#   -h, --help         Show this help message

EXPECTED_CHAIN_ID=84532
DEFAULT_BASE_SEPOLIA_USDC="0x036CbD53842c5426634e7929541eC2318f3dCF7e"
ALLOW_ANY_CHAIN=0

usage() {
  cat <<'EOF'
Usage: ./protocol/scripts/deploy_base_sepolia.sh [--allow-any-chain]

Required environment variables:
  BASE_SEPOLIA_RPC   HTTPS JSON-RPC URL for Base Sepolia (chain ID 84532)
  PRIVATE_KEY        Deployer EOA private key (hex, with or without 0x prefix)

Optional environment variables:
  TOKEN_ADDRESS      Settlement ERC-20 address
                     (default: 0x036CbD53842c5426634e7929541eC2318f3dCF7e, Circle Base Sepolia USDC)
  BASESCAN_API_KEY   If set, automatically verifies DeliveryChannel on Basescan

Options:
  --allow-any-chain  Allow deploying to a chain ID other than 84532 (e.g. Anvil 31337)
  -h, --help         Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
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
DEPLOYMENT_OUT="${DEPLOYMENTS_DIR}/base-sepolia.json"

missing_env=0
if [[ -z "${BASE_SEPOLIA_RPC:-}" ]]; then
  echo "Error: BASE_SEPOLIA_RPC is not set." >&2
  echo "  Example: export BASE_SEPOLIA_RPC=\"https://sepolia.base.org\"" >&2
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

export TOKEN_ADDRESS="${TOKEN_ADDRESS:-${DEFAULT_BASE_SEPOLIA_USDC}}"

get_rpc_chain_id() {
  if command -v cast >/dev/null 2>&1; then
    cast chain-id --rpc-url "${BASE_SEPOLIA_RPC}"
    return
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "Error: neither 'cast' nor 'curl' is available to query RPC chain ID." >&2
    exit 1
  fi
  local resp
  resp="$(curl -sS --fail -X POST \
    -H "Content-Type: application/json" \
    --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' \
    "${BASE_SEPOLIA_RPC}")"
  python3 -c '
import json, sys
data = json.loads(sys.stdin.read())
if "result" not in data:
    raise SystemExit(f"eth_chainId error: {data}")
print(int(data["result"], 16))
' <<< "${resp}"
}

echo "[deploy] Checking RPC chain ID..."
CHAIN_ID="$(get_rpc_chain_id | tr -d '[:space:]')"
if [[ ! "${CHAIN_ID}" =~ ^[0-9]+$ ]]; then
  echo "Error: failed to determine numeric chain ID from BASE_SEPOLIA_RPC (got: '${CHAIN_ID}')." >&2
  exit 1
fi

echo "[deploy] RPC chain ID: ${CHAIN_ID}"
if [[ "${ALLOW_ANY_CHAIN}" -ne 1 && "${CHAIN_ID}" -ne "${EXPECTED_CHAIN_ID}" ]]; then
  echo "Error: RPC returned chain ID ${CHAIN_ID}, expected Base Sepolia (${EXPECTED_CHAIN_ID})." >&2
  echo "  Pass --allow-any-chain if you intentionally want to deploy to chain ${CHAIN_ID}." >&2
  exit 1
fi

echo "[deploy] Settlement token: ${TOKEN_ADDRESS}"

FORGE_ARGS=(
  script
  "script/Deploy.s.sol:Deploy"
  --rpc-url "${BASE_SEPOLIA_RPC}"
  --broadcast
)

if [[ -n "${BASESCAN_API_KEY:-}" ]]; then
  echo "[deploy] BASESCAN_API_KEY detected; enabling contract verification via ETHERSCAN_API_KEY env."
  export ETHERSCAN_API_KEY="${BASESCAN_API_KEY}"
  FORGE_ARGS+=(--verify)
fi

echo "[deploy] Broadcasting Deploy.s.sol from ${CONTRACTS_DIR}..."
(
  cd "${CONTRACTS_DIR}"
  forge "${FORGE_ARGS[@]}"
)

BROADCAST_FILE="${CONTRACTS_DIR}/broadcast/Deploy.s.sol/${CHAIN_ID}/run-latest.json"
if [[ ! -f "${BROADCAST_FILE}" ]]; then
  echo "Error: expected Foundry broadcast file not found: ${BROADCAST_FILE}" >&2
  exit 1
fi

mkdir -p "${DEPLOYMENTS_DIR}"

python3 - "${BROADCAST_FILE}" "${DEPLOYMENT_OUT}" "${CHAIN_ID}" "${TOKEN_ADDRESS}" <<'PY'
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
deployed_token = None

for tx in txs:
    contract_name = tx.get("contractName")
    tx_type = tx.get("transactionType")
    if tx_type == "CREATE" and contract_name == "DeliveryChannel":
        delivery_channel = tx.get("contractAddress")
        delivery_tx_hash = tx.get("hash")
    elif tx_type == "CREATE" and contract_name == "MockUSDC":
        deployed_token = tx.get("contractAddress")

if not delivery_channel:
    raise SystemExit(f"Could not find DeliveryChannel CREATE transaction in {broadcast_path}")

if (not token_address or token_address.lower() == "0x0000000000000000000000000000000000000000") and deployed_token:
    token_address = deployed_token

record = {
    "chain_id": chain_id,
    "token": token_address,
    "delivery_channel": delivery_channel,
    "tx_hash": delivery_tx_hash,
    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}

out_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
print(f"[deploy] Wrote deployment record to {out_path}")
print(json.dumps(record, indent=2))
PY
