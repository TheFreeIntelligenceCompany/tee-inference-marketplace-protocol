# TIMP Plugins for Hermes Agent

Run **hardware-attested private AI inference** (Intel TDX + NVIDIA H200 Confidential Computing) settled in native USDC on **Base mainnet** directly inside [Hermes Agent](https://github.com/NousResearch/hermes-agent).

Two complementary, zero-config plugins are included:

| Plugin | Kind | What it adds to Hermes |
|---|---|---|
| `timp-provider` | `model-provider` | First-class `--provider timp` (alias `tee`) LLM backend backed by a lazily-started local verifying proxy (`Jaython/Qwen4-35B-A3B-FP8-Uncensored` on Base mainnet). |
| `timp` | `standalone` | 4 agent tools (`timp_status`, `timp_proof`, `timp_verify_provider`, `timp_private_inference`), `/timp` in-chat slash command, `hermes timp` CLI, and bundled `timp` skill. |

Regular Hermes users who don't use TIMP see **zero interruption** — no wallet is created and no local proxy is started until you explicitly run `/timp setup` or select `--provider timp`.

## One-Line Install

```bash
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/master/plugins/hermes/install.sh | bash
```

Then enable in Hermes:

```bash
hermes plugins enable timp
hermes plugins enable timp-provider
```

## Quick Start Inside Hermes

1. **Create & fund your Base wallet** (or automatically reuse `~/.typo/timp/wallet.key` if you already set up TIMP in Typo):
   ```text
   /timp setup
   ```
   Send **$1–$5 USDC** + **~$0.05 Base ETH** (for gas) to the displayed Base address.
2. **Use TIMP as your main Hermes model:**
   ```bash
   hermes --provider timp -m Jaython/Qwen4-35B-A3B-FP8-Uncensored
   ```
   Or keep your regular model (Claude/GPT/OpenRouter) and delegate sensitive prompts on demand using the `timp_private_inference` tool.
3. **Inspect live cryptographic proofs or withdraw unused USDC anytime:**
   - `/timp status` — wallet address, live Base ETH/USDC balances, verifier & proxy health
   - `/timp proof` — live Intel TDX + NVIDIA H200 + TLS SPKI + EIP-712 receipt
   - `/timp verify [url]` — zero-cost provider attestation check
   - `/timp reclaim` — reclaim expired payment channels
   - `/timp withdraw <0xDestination>` — safe dry-run preview (`--confirm` to broadcast)

## Base Mainnet Production Defaults

Zero environment variables are required. Both plugins bundle the verified Base mainnet market policy and default to:

- **Chain:** Base mainnet (`8453`, `https://base-rpc.publicnode.com`)
- **ProviderMarket:** `0x15753349264a3b813348ce38493f13859ab264f4`
- **MarketChannel:** `0xb93dd3c9570d60fa8cf316b9cdf8a73430aba7d2`
- **USDC:** `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`
- **Model:** `Jaython/Qwen4-35B-A3B-FP8-Uncensored`

All defaults can be overridden with `TIMP_RPC_URL`, `TIMP_MARKET_ADDRESS`, `TIMP_CONTRACT_ADDRESS`, `TIMP_MARKET_POLICY`, `TIMP_WALLET_KEY_FILE`, or `TIMP_PROXY_URL`. With `TIMP_PROXY_URL`, set `TIMP_API_KEY` to the bearer token of that proxy.

## Running Tests

```bash
python3 -m unittest plugins/hermes/tests/test_hermes_plugin.py
```

For the live Base mainnet H200 integration test (uses an existing funded wallet):

```bash
TIMP_LIVE_TEST=1 TIMP_WALLET_KEY_FILE=~/.typo/timp/wallet.key \
  python3 -m unittest plugins/hermes/tests/test_hermes_plugin.py
```
