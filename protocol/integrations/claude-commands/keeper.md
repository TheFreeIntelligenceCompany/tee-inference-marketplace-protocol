---
description: Check TIMP Keeper batch settlement status, gas/job metrics, and Base Sepolia DeliveryChannel activity.
---

Run `~/.local/bin/timp-helper keeper` (safe read-only helper).

Format the result cleanly:
- If live Keeper `/api/status` JSON was returned: show status, uptime, `batches_settled`, `jobs_settled`, total USDC settled, `avg_gas_per_job`, and BaseScan Sepolia tx links (`https://sepolia.basescan.org/tx/<tx_hash>`).
- If `keeper_status_url=unset`: show Base Sepolia `DeliveryChannel` bytecode liveness, latest block number (decimal), and the BaseScan events link (`https://sepolia.basescan.org/address/0xA54538446Add7a6cCbb62087eA9a433eA712806e#events`).
