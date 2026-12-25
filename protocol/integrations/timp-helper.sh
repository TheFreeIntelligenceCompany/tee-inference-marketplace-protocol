#!/usr/bin/env bash
set -euo pipefail

CMD="${1:-status}"
PROXY_ROOT="${TIMP_PROXY_URL:-http://127.0.0.1:18799/v1}"
PROXY_ROOT="${PROXY_ROOT%/v1}"
RPC_URL="${TIMP_RPC_URL:-https://sepolia.base.org}"
CONTRACT="0xA54538446Add7a6cCbb62087eA9a433eA712806e"
USDC="0x036CbD53842c5426634e7929541eC2318f3dCF7e"

read_token() {
  if [ -n "${TIMP_API_KEY:-}" ]; then
    printf '%s' "$TIMP_API_KEY"
  elif [ -f "$HOME/.typo/timp/proxy.token" ]; then
    tr -d ' \r\n' < "$HOME/.typo/timp/proxy.token"
  else
    echo "timp-helper: no proxy token. Start the proxy with protocol/scripts/timp-up-sepolia.sh, or set TIMP_API_KEY to its token." >&2
    return 1
  fi
}

case "$CMD" in
  proof)
    TOKEN="$(read_token)"
    printf 'url = "%s/timp/proof"\nheader = "Authorization: Bearer %s"\n' "$PROXY_ROOT" "$TOKEN" \
      | curl -sS --max-time 6 -K -
    echo ""
    ;;
  status)
    ADDR="$(awk '{print $1}' "$HOME/.typo/timp/wallet.addr" 2>/dev/null || echo '')"
    TOKEN="$(read_token)"
    HEALTH="$(curl -sS --max-time 4 "${PROXY_ROOT}/healthz" 2>/dev/null || echo '{"status":"offline"}')"
    MODELS="$(printf 'url = "%s/v1/models"\nheader = "Authorization: Bearer %s"\n' "$PROXY_ROOT" "$TOKEN" \
      | curl -sS --max-time 4 -K - 2>/dev/null || echo '{"data":[]}')"
    echo "wallet_address=${ADDR:-uninitialized}"
    echo "proxy_root=${PROXY_ROOT}"
    echo "healthz=${HEALTH}"
    echo "models=${MODELS}"
    if [ -n "$ADDR" ]; then
      ETH_HEX="$(curl -sS --max-time 6 -X POST -H 'Content-Type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBalance\",\"params\":[\"${ADDR}\",\"latest\"]}" \
        "$RPC_URL" 2>/dev/null || echo '{}')"
      PAD_ADDR="$(printf '%064s' "${ADDR#0x}" | tr ' ' '0')"
      USDC_HEX="$(curl -sS --max-time 6 -X POST -H 'Content-Type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_call\",\"params\":[{\"to\":\"${USDC}\",\"data\":\"0x70a08231${PAD_ADDR}\"},\"latest\"]}" \
        "$RPC_URL" 2>/dev/null || echo '{}')"
      echo "eth_balance_rpc=${ETH_HEX}"
      echo "usdc_balance_rpc=${USDC_HEX}"
    fi
    ;;
  keeper)
    if [ -n "${TIMP_KEEPER_STATUS_URL:-}" ]; then
      URL="${TIMP_KEEPER_STATUS_URL%/}"
      case "$URL" in
        */api/status) ;;
        *) URL="${URL}/api/status" ;;
      esac
      curl -sS --max-time 6 "$URL"
      echo ""
    else
      CODE="$(curl -sS --max-time 6 -X POST -H 'Content-Type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getCode\",\"params\":[\"${CONTRACT}\",\"latest\"]}" \
        "$RPC_URL" 2>/dev/null || echo '{}')"
      BLK="$(curl -sS --max-time 6 -X POST -H 'Content-Type: application/json' \
        -d '{"jsonrpc":"2.0","id":2,"method":"eth_blockNumber","params":[]}' \
        "$RPC_URL" 2>/dev/null || echo '{}')"
      echo "keeper_status_url=unset"
      echo "contract=${CONTRACT}"
      echo "basescan_events=https://sepolia.basescan.org/address/${CONTRACT}#events"
      echo "eth_getCode=${CODE}"
      echo "eth_blockNumber=${BLK}"
    fi
    ;;
  *)
    echo "usage: timp-helper [status|proof|keeper]" >&2
    exit 2
    ;;
esac
