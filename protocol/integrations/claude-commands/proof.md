---
description: Display live TIMP cryptographic proof — verified Intel TDX MRTD/RTMR3, TLS SPKI pin, active Base Sepolia channel balance, and latest EIP-712 receipt.
---

Fetch and display the live **TIMP Cryptographic Proof** from the local `timp up` proxy (`GET /timp/proof`):

1. Run a bash command using `curl -K -` (so the bearer token is passed via stdin and NEVER appears in `ps` argv):
   ```bash
   PROXY_ROOT="${TIMP_PROXY_URL:-http://127.0.0.1:18799/v1}"
   PROXY_ROOT="${PROXY_ROOT%/v1}"
   TOKEN="${TIMP_API_KEY:-$(cat ~/.typo/timp/proxy.token 2>/dev/null || echo timp-local)}"
   printf 'url = "%s/timp/proof"\nheader = "Authorization: Bearer %s"\n' "$PROXY_ROOT" "$TOKEN" | curl -sS --max-time 5 -K -
   ```
2. Parse the JSON response and format a crisp **TIMP Cryptographic Proof** summary:
   - **Buyer & Chain:** `buyer_address`, `chain_id` (84532 = Base Sepolia), `contract_address` + BaseScan link (`https://sepolia.basescan.org/address/<contract_address>`).
   - **Pinned TEE Enclave(s):** For each entry in `pinned_providers`, show `provider_id`, `url`, `trust_level`, `expected_mrtd`, `expected_rtmr3`, `expected_meter_address`, and `tls_pubkey_sha256`.
   - **Active Payment Channel(s):** For each entry in `channels`, show `channel_id`, deposited / reserved / spent / remaining USDC (divide micro-USDC by `1,000,000`).
   - **Latest Verified EIP-712 Receipt:** If `last_receipt` is present, show `job_id`, `model`, `actual_charge_micro_usdc` (in USD too), and `witness_sig`.
3. If the proxy is offline or returns `401`, clearly explain how to start it (`~/develop/tee-inference-marketplace-protocol/protocol/scripts/timp-up-sepolia.sh`) without inventing any data.
