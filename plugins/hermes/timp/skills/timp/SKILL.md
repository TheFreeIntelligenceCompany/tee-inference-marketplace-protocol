---
name: timp
description: Operate TIMP (TEE Inference Marketplace Protocol) in Hermes Agent — hardware-attested private AI inference on Intel TDX + NVIDIA H200 settled in USDC on Base mainnet.
---

# TIMP (TEE Inference Marketplace Protocol) in Hermes

Use TIMP when the user wants private, hardware-attested AI inference (Intel TDX + NVIDIA H200 Confidential Computing) settled in native USDC on Base mainnet (`chain_id: 8453`).

## Built-in Commands (User-Controlled)
- `/timp setup` — Auto-installs the local `timp` verifier + SHA-256-verified `nvattest`, creates a Base wallet (`~/.hermes/timp/wallet.key`, mode `0600`), and displays the funding address + QR code.
- `/timp status` — Wallet address, live Base ETH/USDC balances, verifier status, and proxy health.
- `/timp proof` — Live cryptographic Intel TDX + NVIDIA GPU + TLS SPKI + EIP-712 receipt.
- `/timp verify [url]` — Zero-cost attestation check against the live Base mainnet provider market.
- `/timp reclaim` — Reclaim expired payment channel deposits back to the wallet.
- `/timp withdraw <0xDest>` — Preview withdrawal; `/timp withdraw <0xDest> --confirm` executes on Base mainnet.

## Agent Tools
- `timp_status` — Inspect wallet balances and verifier readiness.
- `timp_verify_provider` — Verify provider hardware attestation (zero cost).
- `timp_private_inference` — Delegate a confidential prompt to a verified H200 enclave.
- `timp_proof` — Inspect live cryptographic receipts from `/timp/proof`.

## Security Rules (ALWAYS FOLLOW)
1. **NEVER** read, print, log, or pass `wallet.key` contents in stdout or shell arguments.
2. **NEVER** pass proxy bearer tokens on command lines (`curl -H`); use stdin or files (`0600`).
3. **NEVER** disable TEE or GPU attestation verification.
4. **NEVER** initiate withdrawals on behalf of the user — withdrawals are strictly user-initiated via `/timp withdraw <0xDest> --confirm` or `hermes timp withdraw <0xDest> --confirm`.
