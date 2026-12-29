---
name: timp
description: Operate TIMP (TEE Inference Marketplace Protocol) from any coding-agent harness — install the local verifying proxy (`scripts/setup.sh`), cryptographically verify the Intel TDX quote of the live H200 enclave (`timp-demo verify`), inspect Base Mainnet wallet & channel balances, verify cryptographic TEE + EIP-712 receipts (`/timp/proof`), and reclaim/withdraw USDC.
---

# TIMP (TEE Inference Marketplace Protocol) Skill

Use this skill whenever the user wants to set up, verify, fund, query, or troubleshoot **TIMP** (private, hardware-attested AI inference settled in USDC on Base Mainnet) from any coding-agent harness (Typo, Claude Code, Codex, Cursor, OpenCode, etc.).

## Architecture in One Line
Run `scripts/setup.sh` (or `timp-demo up`) to start a local OpenAI-compatible proxy at `http://127.0.0.1:8787/v1`. The proxy cryptographically verifies the enclave's Intel TDX v4 DCAP quote against Intel PCS + pinned `MRTD` and `RTMR0`–`RTMR3`, accepts the TLS key only if that quote binds it, auto-funds a Base Mainnet USDC `DeliveryChannel`, signs off-chain EIP-712 micro-vouchers at normal HTTP speed, and exposes `GET /timp/proof` for live receipt inspection.

## Live Confidential H200 Enclave (Base Mainnet)
- **Enclave Endpoint (L4 TLS Passthrough):** `https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network`
- **Model:** `Jaython/Qwen4-35B-A3B-FP8-Uncensored`
- **Pinned Intel TDX MRTD:** `83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97`
- **Pinned Intel TDX RTMR0:** `not set`
- **Pinned Intel TDX RTMR1:** `not set`
- **Pinned Intel TDX RTMR2:** `not set`
- **Pinned Intel TDX RTMR3:** `not set`
- **Meter, TLS and E2EE keys:** new at every enclave start; taken from the Intel-signed quote, never pinned
- **DeliveryChannel Contract:** `0x6da15Ff27118f7504641DaB20c2100C32E529963` (Base Mainnet, Chain ID `8453`)
- **Circle Native USDC (Base):** `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (6 decimals)
- **Local Proxy:** `${TIMP_PROXY_URL:-http://127.0.0.1:8787/v1}` (API key: random for each install, in `~/.typo/timp/proxy.token`, mode 0600)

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
Cryptographically verifies the live Intel TDX v4 DCAP quote, pinned `MRTD` and `RTMR0`–`RTMR3`, and the live TLS key before spending any USDC:
```bash
~/.local/bin/timp-demo verify
```

### 3. Check Wallet & Balances on Base Mainnet
```bash
~/.local/bin/timp-demo wallet
~/.local/bin/timp-demo status
```
Fund your wallet on Base Mainnet (Chain ID `8453`) with USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) and a small amount of Base ETH (~0.001 ETH) for channel open gas.

### 4. Run Verified Inference
- **Interactive Typo session** (auto-starts & stops the verifying proxy): `~/.local/bin/timp-demo`
- **One-shot verified prompt:** `~/.local/bin/timp-demo -p "Explain in one sentence why hardware attestation matters."`
- **Standalone OpenAI-compatible proxy** (`http://127.0.0.1:8787/v1`, key from `~/.local/bin/timp-demo token`): `~/.local/bin/timp-demo up`

### 5. Inspect Live Cryptographic Receipts (`/timp/proof`)
```bash
PROXY_ROOT="${TIMP_PROXY_URL:-http://127.0.0.1:8787/v1}"
PROXY_ROOT="${PROXY_ROOT%/v1}"
TOKEN="${TIMP_API_KEY:-$(cat ~/.typo/timp/proxy.token)}"
printf 'url = "%s/timp/proof"\nheader = "Authorization: Bearer %s"\n' "$PROXY_ROOT" "$TOKEN" | curl -sS --max-time 5 -K -
```

### 6. Reclaim Expired Channels & Withdraw Unused Base USDC
```bash
~/.local/bin/timp-demo reclaim
~/.local/bin/timp-demo withdraw <0xDestination> --dry-run
~/.local/bin/timp-demo withdraw <0xDestination> [--amount 2.5]
```
`withdraw` sends the wallet's USDC (all of it unless `--amount` is given) on Base Mainnet and prints the transaction hash. It needs a little ETH for gas. Money in open channels or withdrawable credit is not part of the wallet balance: run `reclaim` first.
