---
description: Check TIMP Keeper batch settlement status, gas/job metrics, and Base Sepolia DeliveryChannel activity.
---

Inspect the live **TIMP Keeper & Base Sepolia Settlement Status**:

1. If `TIMP_KEEPER_STATUS_URL` is set, fetch `GET ${TIMP_KEEPER_STATUS_URL}` (appending `/api/status` if not already ending with `/api/status`) and display:
   - Keeper `status`, `uptime_seconds`, `keeper_address`
   - `batches_settled`, `jobs_settled`, total USDC settled, `avg_gas_per_job`
   - Recent settled Base Sepolia tx links (`https://sepolia.basescan.org/tx/<tx_hash>`)
2. If `TIMP_KEEPER_STATUS_URL` is not set:
   - Verify `DeliveryChannel` (`0xA54538446Add7a6cCbb62087eA9a433eA712806e`) bytecode liveness on Base Sepolia (`https://sepolia.base.org`, `eth_getCode`) and latest block number (`eth_blockNumber`).
   - Show the live BaseScan Sepolia events URL (`https://sepolia.basescan.org/address/0xA54538446Add7a6cCbb62087eA9a433eA712806e#events`) and a 1-line note on setting `TIMP_KEEPER_STATUS_URL`.
