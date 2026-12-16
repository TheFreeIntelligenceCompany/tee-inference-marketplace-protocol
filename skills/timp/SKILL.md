---
name: timp
description: Operate TIMP (TEE Inference Marketplace Protocol) from any coding-agent harness — install the local verifying proxy (`scripts/setup.sh`), cryptographically verify the live Intel TDX + NVIDIA H200 enclave (`timp-demo verify`), inspect Base Sepolia wallet & channel balances, verify cryptographic TEE + EIP-712 receipts (`/timp/proof`), and reclaim/withdraw testnet USDC.
---

# TIMP (TEE Inference Marketplace Protocol) Skill

Use this skill whenever the user wants to set up, verify, fund, query, or troubleshoot **TIMP** (private, hardware-attested AI inference settled in USDC on Base Sepolia) from any coding-agent harness (Typo, Claude Code, Codex, Cursor, OpenCode, etc.).

## Architecture in One Line
Run `scripts/setup.sh` (or `timp-demo up`) to start a local OpenAI-compatible proxy at `http://127.0.0.1:8787/v1`. The proxy cryptographically verifies the enclave's Intel TDX v4 DCAP quote against Intel PCS + pinned `MRTD`/`RTMR3` + live TLS SPKI, auto-funds a Base Sepolia USDC `DeliveryChannel`, signs off-chain EIP-712 micro-vouchers at normal HTTP speed, and exposes `GET /timp/proof` for live receipt inspection.

## Live Confidential H200 Enclave (Base Sepolia Testnet)
- **Enclave Endpoint (L4 TLS Passthrough):** `https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network`
- **Model:** `Qwen/Qwen4-35B-A3B-FP8` (HF rev `96ea0a8503cae69ab63ba4710bce595e50d2998e`, manifest `sha256:f9ea3109d2daa9c4e9d50a9fbf685f18b5b503dbb449958a3ad59d5c91ed1982`)
- **Pinned Intel TDX MRTD:** `83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97`
- **Pinned Intel TDX RTMR3:** `5d1efa3e2a1d34f2e867c85cb946d20c0b8d7586fa331558274a275e4934970dfe2dc0c2cc5dda3c94ab952aacc46f3b`
- **Pinned TLS SPKI SHA-256:** `0x636781c7e0f758048db932a0cd74b93761c85d134909338bfbcdba4303b77629`
- **Enclave Meter Address:** `0x9355166e067b85b745e66006Ec11B1FBE63e1b7D`
- **DeliveryChannel Contract:** `0xA54538446Add7a6cCbb62087eA9a433eA712806e` (Base Sepolia, Chain ID `84532`)
- **Circle Testnet USDC:** `0x036CbD53842c5426634e7929541eC2318f3dCF7e` (6 decimals)
- **Local Proxy:** `${TIMP_PROXY_URL:-http://127.0.0.1:8787/v1}` (API key: `${TIMP_PROXY_TOKEN:-timp-local}`)

## Security Rules (ALWAYS FOLLOW)
1. **NEVER** print, log, or pass `~/.typo/timp/wallet.key` (or `~/.timp/wallet.key`) contents into stdout or CLI arguments.
2. **NEVER** pass `Authorization: Bearer ...` tokens on the `curl` command line (`-H`); pass them via stdin (`curl -sS -K -`) so they do not appear in `ps`.
3. **NEVER** disable attestation verification (`--allow-unverified-dev-attestation`) against the live H200 enclave.

## Common Operations

### 1. One-Command Install (`scripts/setup.sh`)
If `~/.local/bin/timp-demo` is not installed yet, run the bundled installer:
```bash
bash scripts/setup.sh
```
Or download directly from the live docs page:
```bash
curl -fsSL https://thefreeintelligencecompany.github.io/tee-inference-marketplace-protocol/setup.sh | bash
```

### 2. Verify Live H200 Hardware Attestation (Zero Tokens Needed)
Cryptographically verifies the live Intel TDX v4 DCAP quote, pinned `MRTD`/`RTMR3`, and live TLS SPKI before touching any faucet:
```bash
~/.local/bin/timp-demo verify
```

### 3. Check Wallet & Balances / Fund on Base Sepolia
```bash
~/.local/bin/timp-demo wallet
~/.local/bin/timp-demo status
```
Free testnet faucets (Base Sepolia):
- **USDC:** https://faucet.circle.com/ (choose Base Sepolia)
- **ETH (gas):** https://portal.cdp.coinbase.com/products/faucet or https://www.alchemy.com/faucets/base-sepolia

### 4. Run Verified Inference
- **Interactive Typo session** (auto-starts & stops the verifying proxy): `~/.local/bin/timp-demo`
- **One-shot verified prompt:** `~/.local/bin/timp-demo -p "Explain in one sentence why hardware attestation matters."`
- **Standalone OpenAI-compatible proxy** (`http://127.0.0.1:8787/v1`, key `timp-local`): `~/.local/bin/timp-demo up`

### 5. Inspect Live Cryptographic Receipts (`/timp/proof`)
```bash
PROXY_ROOT="${TIMP_PROXY_URL:-http://127.0.0.1:8787/v1}"
PROXY_ROOT="${PROXY_ROOT%/v1}"
TOKEN="${TIMP_API_KEY:-timp-local}"
printf 'url = "%s/timp/proof"\nheader = "Authorization: Bearer %s"\n' "$PROXY_ROOT" "$TOKEN" | curl -sS --max-time 5 -K -
```

### 6. Reclaim Expired Channels & Withdraw Unused Testnet USDC
```bash
~/.local/bin/timp-demo reclaim
~/.local/bin/timp-demo withdraw <0xDestination> --dry-run
```
