# TIMP — TEE Inference Marketplace Protocol

> **Verifiable, private AI inference settled in USDC on Base — zero native token, zero blockchain latency on the inference hot path.**

TIMP is an open protocol for buying and selling confidential LLM inference directly between buyers (apps, developers, coding agents) and independent GPU TEE providers. Buyers verify hardware attestation (**Intel TDX** / **NVIDIA Confidential Computing**), pin TLS directly into the enclave, and stream OpenAI-compatible completions and coding `tool_calls` at normal HTTP speed using off-chain EIP-712 micro-vouchers. On-chain settlement on Base is atomic: `DeliveryChannel.sol` refuses to release USDC unless the provider's keeper posts the buyer-encrypted output on-chain (`RecoveryData`), guaranteeing that **if you paid, you can always decrypt your response**.

---

## Live Base Sepolia Testnet Evidence

| Artifact | Value / Link |
| :--- | :--- |
| **Network** | Base Sepolia (`chainId: 84532`) |
| **`DeliveryChannel` Contract** | [`0xA54538446Add7a6cCbb62087eA9a433eA712806e`](https://sepolia.basescan.org/address/0xA54538446Add7a6cCbb62087eA9a433eA712806e) |
| **Circle Testnet USDC** | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` |
| **Signed Provider Registry** | [`protocol/deployments/base-sepolia-registry.json`](protocol/deployments/base-sepolia-registry.json) (EIP-191 signer: `0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7`) |
| **8-Job Batch Settlement (`settleMany`)** | [`0x23f6a7df...e63135`](https://sepolia.basescan.org/tx/0x23f6a7df5f462474a2d4c4c59949c8959be24e549127b383dfac6caf16e63135) — **`78,776` gas/job (~`$0.00118/job`)**, 4/4 fuzzed outputs decrypted identically from Base logs |
| **2-Turn Coding-Agent Tool Loop (`typo`)** | [`0x53236053...7bf7ac`](https://sepolia.basescan.org/tx/0x53236053f2b1f40fd9fd0340aaecdfb85ae6e40e645fac30c53a830f9c7bf7ac) — **`$0.001435` total** across `read` tool call + final answer |
| **Intel TDX Hardware Appraisal** | Live Phala `dstack-0.6.7` CVM appraised `UpToDate` (0 advisories) via `dcap-qvl` (`verified_dcap_v3`) + L4 SNI TLS SPKI pinning (`-8788s`) |
| **Automated Verification** | **220/220 Python tests** (unit, Hypothesis fuzz, chaos, SSE/tool-calling) · **34/34 Foundry tests** (fuzz + deep invariants) · **`./protocol/devnet.sh --smoke` PASS** |

---

## The open market

Anybody can list a machine, and each buyer's own program checks its hardware and software before money or a prompt leaves:

Providers pay a listing fee and a share of each answer, at most 5%. The market is in beta on Base mainnet:

| Contract | Address on Base |
| :--- | :--- |
| Listings and bonds (`ProviderMarket`) | [`0x15753349264a3b813348ce38493f13859ab264f4`](https://basescan.org/address/0x15753349264a3b813348ce38493f13859ab264f4) |
| Buyer deposits and payments (`MarketChannel`) | [`0xb93dd3c9570d60fa8cf316b9cdf8a73430aba7d2`](https://basescan.org/address/0xb93dd3c9570d60fa8cf316b9cdf8a73430aba7d2) |
| Blocked software (`SoftwareBlocklist`) | [`0xa564b3c4ececb4b6500c1560e088c60509b750ad`](https://basescan.org/address/0xa564b3c4ececb4b6500c1560e088c60509b750ad) |

The published [policy file](protocol/website/policy.json) names the models, provider software and hardware that a buyer's
program accepts. The testnet evidence and quickstarts below belong to the earlier setup with fixed providers.

- **Website and documentation:** [freepi-inference-market.vercel.app](https://freepi-inference-market.vercel.app)
- **Buy, sell or run a keeper:** [`protocol/spec/MARKET.md`](protocol/spec/MARKET.md)
- **Programs to copy, one for each role:** [`protocol/examples/`](protocol/examples/README.md)
- **Launch a market:** [`protocol/spec/LAUNCH.md`](protocol/spec/LAUNCH.md)
- **Stop broken software:** [`protocol/spec/INCIDENT.md`](protocol/spec/INCIDENT.md)
- **What each participant can do today:** [`protocol/spec/STORIES.md`](protocol/spec/STORIES.md)

## How It Works

```mermaid
flowchart LR
  Buyer["Buyer / Coding Agent\n(SDK · CLI · MCP · Typo · Claude)"]
  Proxy["Local Proxy (timp up)\nDCAP + SPKI Pin + EIP-712 Vouchers"]
  Enclave["TEE Enclave (Intel TDX + GPU CC)\nTLS Termination · vLLM · 4-Bucket Meter"]
  Outbox["Encrypted Outbox\n(SealedBox Ciphertext + Receipts)"]
  Keeper["Keeper Service\n(settleMany up to 16 jobs)"]
  Chain["Base DeliveryChannel.sol\n(USDC Escrow + RecoveryData Logs)"]

  Buyer -- "OpenAI SSE + tool_calls\n(127.0.0.1)" --> Proxy
  Proxy -- "Pinned Enclave TLS\n(0 chain txs/request)" --> Enclave
  Enclave -- "Streamed Tokens + EIP-712 Receipt" --> Proxy
  Enclave -- "Encrypted ClaimEnvelope" --> Outbox
  Outbox --> Keeper
  Keeper -- "settleMany()" --> Chain
  Chain -. "On-chain RecoveryData\n(if HTTP drops)" .-> Proxy
```

1. **Attest & Pin:** The buyer fetches the provider's hardware quote (measurements, `meter` address, TLS public key hash, E2EE key and fresh nonce), verifies it via Intel PCS (`dcap-qvl`) against a signed provider registry, and pins the TLS socket directly into the enclave.
2. **Fund Once, Stream at HTTP Speed:** The buyer opens a small USDC `DeliveryChannel` on Base (or uses gasless `openChannelWithPermit` in the latest contract). Every subsequent prompt signs an off-chain EIP-712 `JobVoucher` with a worst-case micro-USDC ceiling—**zero on-chain writes on the inference hot path**.
3. **4-Bucket Disjoint Metering:** Inside the enclave, the provider meters `[uncached_input, cached_input, visible_output, reasoning_output]` tokens (critical for prefix-cached coding agents and reasoning models), seals the completion to the buyer's X25519 key, and signs an EIP-712 `FinalReceipt`.
4. **Atomic Settlement & Recovery:** Keepers batch up to **16 claims** into a single `DeliveryChannel.settleMany(...)` call on Base. The contract releases USDC **only** when the buyer-encrypted output is emitted in `RecoveryData` logs. After channel expiry, buyers reclaim unused USDC (`close` / `withdraw` / `withdrawToWithSig`).

---

## Quickstarts

### 1. Local Full-Stack Devnet (Single Command)
Spins up local Anvil, deploys `MockUSDC` + `DeliveryChannel`, boots a TLS provider, funds a buyer channel, runs `timp` proxy + keeper, settles a batch, and verifies on-chain decryption:

```bash
./protocol/devnet.sh --smoke
```

### 2. Buyers: Use TIMP From Any App or Coding Agent

**Option A — OpenAI-Compatible Local Proxy (`timp up`):**
```bash
# Start local proxy against Base Sepolia + signed provider registry (strict Intel PCS DCAP)
./protocol/scripts/timp-up-sepolia.sh

# Point any OpenAI SDK, curl, Cursor, or coding agent at it:
export OPENAI_BASE_URL=http://127.0.0.1:18799/v1
export OPENAI_API_KEY="$(cat ~/.typo/timp/proxy.token)"  # made by the script
```

**Option B — Drop-In Python SDK (`from timp import OpenAI`):**
```python
from timp import OpenAI

with OpenAI(
    rpc_url="https://sepolia.base.org",
    contract="0xA54538446Add7a6cCbb62087eA9a433eA712806e",
    registry_path="protocol/deployments/base-sepolia-registry.json",
    registry_signer="0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7",
) as client:
    for chunk in client.chat.completions.create(
        model="deepseek/deepseek-v4.1-flash-1017",
        messages=[{"role": "user", "content": "Hello from a verified TEE!"}],
        stream=True,
    ):
        print(chunk.choices[0].delta.content or "", end="", flush=True)
```

**Option C — Claude Code Slash Commands & Portable Agent Skill:**
```bash
./protocol/integrations/install.sh
```
Installs `~/.agents/skills/timp/SKILL.md`, `~/.local/bin/timp-helper`, and native Claude Code slash commands **`/timp`**, **`/proof`**, and **`/keeper`**. See [`protocol/integrations/README.md`](protocol/integrations/README.md).

**Option D — MCP Server (`timp mcp`):**
Exposes `timp_chat`, `timp_models`, `timp_status`, and `timp_reclaim` over stdio JSON-RPC 2.0 for any MCP-compatible host.

### 3. GPU TEE Providers (`protocol/enclave/`)
Requirements for full hardware confidentiality: **Intel TDX** CPU + **NVIDIA H100 / H200 / B200** (Confidential Computing), Docker, L4 SNI TLS passthrough on port `8788`, and a Base address for USDC payouts.

- **Reproducible enclave image:** Built automatically via [`.github/workflows/enclave-image.yml`](.github/workflows/enclave-image.yml) (`SOURCE_DATE_EPOCH=0`, non-root, pinned deps) or locally with [`protocol/enclave/build_reproducible.sh`](protocol/enclave/build_reproducible.sh).
- **GPU TEE Compose (local `vLLM` + `nvattest`):** [`protocol/enclave/docker-compose.gpu-tdx.yml`](protocol/enclave/docker-compose.gpu-tdx.yml) (GPU checked at boot by the measured dstack image, loopback `vLLM`, `--disable-log-requests`, zero external API hop).
- **CPU TDX Compose (Phala `dstack`):** [`protocol/enclave/docker-compose.dstack.yml`](protocol/enclave/docker-compose.dstack.yml) (see [`protocol/enclave/DSTACK_SPIKE.md`](protocol/enclave/DSTACK_SPIKE.md) for the `-8788s` SNI passthrough rule).

### 4. Keepers & Public Status API (`protocol/keeper/`)
Runs `KeeperService.settle_once()` with batch-economics guardrails (`--min-batch-size`, `--max-batch-wait-seconds`, `--deadline-urgency-seconds`, `--max-batch-bytes`, L1+L2 gas ratio checks) and serves CORS-enabled `GET /healthz` and `GET /api/status` (zero secrets exposed):
- Deployable to Railway or Docker via [`protocol/keeper/Dockerfile`](protocol/keeper/Dockerfile) and [`protocol/keeper/railway.json`](protocol/keeper/railway.json).

---

## Security, Privacy & Honest Limitations

### What TIMP Guarantees
- **Solidity escrow safety:** ~460 LOC across [`BilateralChannel.sol`](protocol/contracts/src/BilateralChannel.sol) and [`DeliveryChannel.sol`](protocol/contracts/src/DeliveryChannel.sol); 0 CRITICAL / 0 HIGH findings across multiple independent audits (Codex `gpt-6.2-astra` and Claude Fable 5.2).
- **Confidentiality in GPU TEE mode:** Enclave-terminated TLS (SPKI-pinned) + hardware-encrypted RAM/VRAM (`Intel TDX + NVIDIA CC`) + zero buyer plaintext on provider disk + buyer-encrypted on-chain `RecoveryData` (`X25519 + XSalsa20-Poly1305` SealedBox).
- **Fair exchange:** Providers cannot charge above signed ceilings or collect USDC without posting encrypted output on Base; mid-stream disconnects commit conservative chunk-bounded partial claims so neither side can free-ride.

### Honest Caveats & Pre-Mainnet Roadmap
1. **Testnet status:** Live on Base Sepolia; an external smart contract audit is required before Base Mainnet USDC.
2. **Today's CPU TDX smoke box vs. GPU TEE:** Today's live Phala `dstack` CVM (`timp-tdx-smoke`) runs inside Intel TDX and forwards model inference to RedPill (`deepseek/deepseek-v4.1-flash-1017`). Moving to a dedicated **H100/H200 GPU TEE** running [`docker-compose.gpu-tdx.yml`](protocol/enclave/docker-compose.gpu-tdx.yml) closes that last upstream hop and binds pinned HuggingFace weights to `RTMR3`.
3. **Gasless `openChannelWithPermit` / `withdrawToWithSig`:** Implemented and Foundry-tested (`34/34` passing) in `BilateralChannel.sol` + `timp.wire`, ready for the next Base deployment + relayer wiring (the currently deployed `0xA545...806e` uses standard `open()`).
4. **Fundamental boundaries:** Silicon root of trust (Intel + NVIDIA); network/on-chain metadata (IP, timing, deposit/charge amounts, ciphertext length) remains visible; single-response on-chain recovery is capped at `32 KB` (`MAX_PACKAGE`).

---

## Repository Map

| Directory / File | Contents |
| :--- | :--- |
| [`protocol/`](protocol/README.md) | **TIMP v1 implementation** — Solidity contracts, Python `timp` package (`wire`, `enclave`, `provider`, `buyer`, `recovery`, `keeper`, `registry`, `client`, `sdk`, `cli`, `mcp_server`, `devnet`), tests, enclave Docker/compose, and Railway keeper |
| [`protocol/FRONTEND_SPEC.md`](protocol/FRONTEND_SPEC.md) | Self-contained web frontend specification (Base Sepolia addresses, `viem` EIP-191 verifier, `/api/status` & `/timp/proof` schemas) |
| [`protocol/BASE_SEPOLIA.md`](protocol/BASE_SEPOLIA.md) | Base Sepolia deployment & smoke-test guide |
| [`protocol/enclave/DSTACK_SPIKE.md`](protocol/enclave/DSTACK_SPIKE.md) | Live Phala `dstack-0.6.7` Intel TDX spike report & reproducible image guide |
| [`protocol/integrations/README.md`](protocol/integrations/README.md) | Portable Agent Skill (`SKILL.md`), `timp-helper`, and Claude Code `/timp`, `/proof`, `/keeper` commands |
| [`A/`](A/README.md) – [`D/`](D/README.md), [`designs/`](designs/README.md), [`integration/`](integration/README.md), [`hardware/`](hardware/README.md) | Foundational protocol research phases, TLA+ formal model, 6 contract design comparisons, [`VERIFICATION.md`](VERIFICATION.md), and [`INVARIANTS.md`](INVARIANTS.md) |
