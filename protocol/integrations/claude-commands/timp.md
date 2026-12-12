---
description: Show TIMP (TEE Inference Marketplace) wallet address, live Base Sepolia ETH/USDC balance, and local proxy status (pass "fund" to show QR code).
argument-hint: "[status | fund]"
---

Inspect the user's local **TIMP** setup without ever printing any private key or passing bearer tokens on `curl` argv:

1. Run a single bash check that:
   - Reads the public wallet address from `~/.typo/timp/wallet.addr` (first whitespace-separated token; if missing, mention `typo timp setup` or `timp up`).
   - Queries Base Sepolia (`https://sepolia.base.org`) via JSON-RPC (`eth_getBalance` and USDC `balanceOf` on `0x036CbD53842c5426634e7929541eC2318f3dCF7e`) for live ETH and USDC balances.
   - Checks `${TIMP_PROXY_URL:-http://127.0.0.1:18799/v1}` (stripping `/v1`) `/healthz` and `/v1/models` (passing `Authorization: Bearer ...` via `curl -K -` stdin).
   - If `$ARGUMENTS` is `fund` or `qr`, also run `~/develop/typo-timp/target/debug/typo timp setup` (if installed) to display the scannable terminal QR code.
2. Present a clean, concise status block with:
   - Wallet address + BaseScan link (`https://sepolia.basescan.org/address/<addr>`)
   - Live Base Sepolia ETH & USDC balances
   - Local TIMP proxy status (`RUNNING` / `OFFLINE`), URL, and available models.
