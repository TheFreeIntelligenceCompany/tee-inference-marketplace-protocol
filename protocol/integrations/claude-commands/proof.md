---
description: Display live TIMP cryptographic proof — verified Intel TDX MRTD/RTMR3, TLS SPKI pin, active Base Sepolia channel balance, and latest EIP-712 receipt.
---

Run `~/.local/bin/timp-helper proof` (safe read-only helper that passes bearer auth via `curl -K -` stdin).

Parse the returned JSON and present a crisp **TIMP Cryptographic Proof** summary:
- **Buyer & Chain:** `buyer_address`, `chain_id` (84532 = Base Sepolia), `contract_address` + BaseScan link (`https://sepolia.basescan.org/address/<contract_address>`).
- **Pinned TEE Enclave(s):** `provider_id`, `url`, `trust_level`, `expected_mrtd`, `expected_rtmr3`, `expected_meter_address`, `tls_pubkey_sha256`, `verified_at`, `policy_current`. A provider is verified only when `trust_level` is `verified_dcap_v4`.
- **Active Payment Channel(s):** `channel_id`, deposited / reserved / spent / remaining USDC (micro-USDC ÷ 1,000,000).
- **Latest Verified EIP-712 Receipt:** `job_id`, `model`, `actual_charge_micro_usdc` (formatted in USD too), `witness_sig`.

If offline or 401, tell the user to start `~/develop/tee-inference-marketplace-protocol/protocol/scripts/timp-up-sepolia.sh`.
