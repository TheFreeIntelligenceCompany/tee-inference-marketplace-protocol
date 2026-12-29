---
name: timp
description: Operate TIMP (TEE Inference Marketplace Protocol) from any coding-agent harness — start/check the local OpenAI-compatible proxy (`timp up`), inspect live Base Sepolia wallet & channel balances, display funding QR codes, verify cryptographic TEE + EIP-712 receipts (`/timp/proof`), inspect keeper settlement status, and reclaim/withdraw USDC.
---

# TIMP (TEE Inference Marketplace Protocol) Skill

Use this skill whenever the user wants to use, inspect, fund, verify, or troubleshoot **TIMP** (private, hardware-attested AI inference settled in USDC on Base) from any OpenAI-compatible coding harness (Claude Code, Codex, Cursor, Typo, etc.).

## Architecture in One Line
Point any OpenAI-compatible tool at the local `timp up` proxy (`OPENAI_BASE_URL=http://127.0.0.1:18799/v1`). The proxy verifies Intel TDX / NVIDIA CC attestation + TLS SPKI pins, auto-funds a Base USDC `DeliveryChannel`, signs off-chain EIP-712 micro-vouchers at normal HTTP speed, and exposes `GET /timp/proof` for live receipt inspection.

## Default Endpoints & Addresses (Base Sepolia)
- **Local Proxy:** `${TIMP_PROXY_URL:-http://127.0.0.1:18799/v1}` (root: strip `/v1`)
- **DeliveryChannel Contract:** `0xA54538446Add7a6cCbb62087eA9a433eA712806e` (Base Sepolia, Chain ID `84532`)
- **Circle Testnet USDC:** `0x036CbD53842c5426634e7929541eC2318f3dCF7e` (6 decimals)
- **Signed Registry:** `~/develop/tee-inference-marketplace-protocol/protocol/deployments/base-sepolia-registry.json`
- **Pinned Registry Signer:** `0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7`
- **Local Wallet Cache:** `~/.typo/timp/wallet.addr` (public address + key SHA-256; NEVER print or echo `~/.typo/timp/wallet.key`!)

## Security Rules (ALWAYS FOLLOW)
1. **NEVER** print, log, or pass `~/.typo/timp/wallet.key` contents into stdout or CLI arguments.
2. **NEVER** pass `Authorization: Bearer ...` tokens on the `curl` command line (`-H`); always pass them via stdin (`curl -sS -K - <<< 'header = "Authorization: Bearer ..."'`) so they do not appear in `ps`.
3. **NEVER** run project-local `.venv/bin/python` when touching wallet files; always use `python3 -I` from `/`.

## Common Operations

### 1. Check Status (`/timp`)
Check local proxy health, available models, and wallet address/balances:
```bash
PROXY_ROOT="${TIMP_PROXY_URL:-http://127.0.0.1:18799/v1}"
PROXY_ROOT="${PROXY_ROOT%/v1}"
TOKEN="${TIMP_API_KEY:-$(cat ~/.typo/timp/proxy.token 2>/dev/null)}"
: "${TOKEN:?no proxy token: start the proxy (section 4) or set TIMP_API_KEY}"
ADDR="$(awk '{print $1}' ~/.typo/timp/wallet.addr 2>/dev/null || echo 'not-initialized')"
echo "Wallet: $ADDR"
curl -sS --max-time 4 "${PROXY_ROOT}/healthz" || echo '{"status":"offline"}'
```

### 2. Inspect Live Cryptographic Proof (`/proof`)
Fetch `GET /timp/proof` (using stdin `curl -K -` so the bearer token stays off argv) and present:
- Buyer address, Chain ID, and BaseScan contract link (`https://sepolia.basescan.org/address/<contract>`)
- Pinned TEE providers (`provider_id`, `expected_mrtd`, `expected_rtmr3`, `tls_pubkey_sha256`, `trust_level`, `verified_at`, `policy_current`). A provider is verified only when `trust_level` is `verified_dcap_v4`.
- Active payment channel (`channel_id`, `deposit_micro_usdc`, `reserved_micro_usdc`, `spent_micro_usdc`, `remaining_micro_usdc`)
- Latest verified EIP-712 receipt (`job_id`, `model`, `actual_charge_micro_usdc`, `witness_sig`)

```bash
PROXY_ROOT="${TIMP_PROXY_URL:-http://127.0.0.1:18799/v1}"
PROXY_ROOT="${PROXY_ROOT%/v1}"
TOKEN="${TIMP_API_KEY:-$(cat ~/.typo/timp/proxy.token 2>/dev/null)}"
: "${TOKEN:?no proxy token: start the proxy (section 4) or set TIMP_API_KEY}"
printf 'url = "%s/timp/proof"\nheader = "Authorization: Bearer %s"\n' "$PROXY_ROOT" "$TOKEN" | curl -sS --max-time 5 -K -
```

### 3. Check Keeper & On-Chain Settlement (`/keeper`)
If `TIMP_KEEPER_STATUS_URL` is set, fetch it and display batches settled, jobs settled, `avg_gas_per_job`, and BaseScan tx links (`https://sepolia.basescan.org/tx/<hash>`). Otherwise display the BaseScan Sepolia events URL (`https://sepolia.basescan.org/address/0xA54538446Add7a6cCbb62087eA9a433eA712806e#events`) and check contract code liveness via `https://sepolia.base.org`.

### 4. Start the Local Proxy
```bash
~/develop/tee-inference-marketplace-protocol/protocol/scripts/timp-up-sepolia.sh
```
Then point any OpenAI-compatible client at `OPENAI_BASE_URL=http://127.0.0.1:18799/v1` and `OPENAI_API_KEY="$(cat ~/.typo/timp/proxy.token)"` (or your own `TIMP_PROXY_TOKEN`). The script creates that token, random, on its first run.
