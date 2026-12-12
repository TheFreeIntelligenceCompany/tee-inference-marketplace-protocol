---
description: Show TIMP (TEE Inference Marketplace) wallet address, live Base Sepolia ETH/USDC balance, and local proxy status (pass "fund" to show QR code).
argument-hint: "[status | fund]"
---

Run `~/.local/bin/timp-helper status` (no shell variables needed; safe read-only helper).
If `$ARGUMENTS` is `fund` or `qr`, also run `~/develop/typo-timp/target/debug/typo timp setup` to show the terminal QR code.

Format the output cleanly with:
- Wallet address + BaseScan Sepolia link (`https://sepolia.basescan.org/address/<addr>`)
- Live Base Sepolia ETH balance (convert wei hex to ETH) and USDC balance (convert 6-decimal hex to USDC)
- Local TIMP proxy status (`RUNNING` / `OFFLINE`), URL, and available models.
