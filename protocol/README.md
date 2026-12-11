# TIMP v1 Protocol (`protocol/`)

Production scaffold for the **TEE Inference Marketplace Protocol (TIMP) v1** bilateral terminal-receipt settlement protocol.

The shared wire package (`timp.wire`) defines the exact EIP-712 domain, deterministic channel ID, low-s secp256k1 signatures, micro-USDC pricing, buyer-bound delivery encryption (`SealedBox` + `XChaCha20-Poly1305`), and JSON transport helpers shared by all four runtime components.

## Components

1. **`contracts/`** — EVM settlement contracts (`BilateralChannel` and `DeliveryChannel`) for a known non-rebasing exact-transfer ERC-20 token (e.g. USDC):
   - `open(salt, terms, deposit)` escrows buyer funds under immutable `ChannelTerms`.
   - `claim(...)` verifies buyer `JobVoucher` and TEE meter `FinalReceipt` EIP-712 signatures, enforces package/release Keccak commitments and spending caps, credits the provider, and emits `Delivered` + `RecoveryData`.
   - `settleMany(entries)` batches 1–8 claims with per-entry isolation (`Skipped` on invalid rows).
   - `close(channel)` and `withdraw()` return unused deposit after `deadline` and release accrued credits.

2. **`provider/`** — Confidential inference gateway & TEE metering sidecar:
   - Reads confirmed channel funding and pins `ChannelTerms` before admitting jobs.
   - Maintains a durable SQLite WAL admission journal reserving `ceiling` capacity per pending job.
   - Runs inference, counts disjoint `[uncached, cached, visible, reasoning]` tokens inside the measured boundary, seals output with `encrypt_delivery`, signs `FinalReceipt` with the enrolled `meter` key, and persists the `ClaimEnvelope` to its outbox before returning the fast-path response over HTTP.

3. **`buyer/`** — Buyer wallet, fast-path verifier, and on-chain recovery client:
   - Opens and funds bilateral channels with its X25519 `reader` public key.
   - Deduplicates job IDs and tracks outstanding `JobVoucher` ceilings in a local SQLite WAL journal.
   - Verifies provider fast-path `ClaimEnvelope` responses offline (signatures, commitments, charge <= ceiling) and decrypts with `decrypt_delivery`.
   - Recovers missed responses by scanning canonical `Delivered` and `RecoveryData` logs from `DeliveryChannel` and decrypting with the buyer's X25519 private key.

4. **`keeper/`** — Settlement relayer and outbox drainer:
   - Polls the provider outbox for pending `ClaimEnvelope` records.
   - Batches up to 8 envelopes into `DeliveryChannel.settleMany` (or falls back to single `claim`) with margin before `valid_until`.
   - Tracks canonical inclusion, retries on transient failures or reorgs, and reconciles `settled` / `expired` job state back to the provider journal.

## Enclave Deployment Recipe (`enclave/`)

The `enclave/` directory packages the provider inference runtime and meter signer for hardware-attested TEE execution:

1. **Measured boundary**: Bundle the inference runtime, tokenizer, model manifest hash, TLS termination, and metering/encryption module into a single reproducible container image whose digest is pinned in the attestation policy.
2. **Ephemeral meter keypair**: Generate the secp256k1 `meter` signing key inside the enclave on boot (never persisted to host disk) and bind its public key + TLS key into the hardware attestation quote (Intel TDX / AMD SEV-SNP / NVIDIA Confidential Computing).
3. **Evidence publication**: Expose the fresh attestation bundle at an unauthenticated endpoint so buyers can verify the hardware quote, measurement digest, and enrolled `meter` address before calling `open(...)`.
4. **Sealed output & outbox handoff**: Perform `encrypt_delivery` and `sign_receipt` inside the enclave; emit only the encrypted `ClaimEnvelope` (never plaintext) to the untrusted host outbox for HTTP fast-path delivery and `keeper/` on-chain settlement.
5. **Channel enrollment**: Buyers pin the attested `meter` address in `ChannelTerms.meter`; the settlement contract enforces `meter` signatures on every `claim`.

## Shared Wire API

Import directly from `timp` or `timp.wire`:

- **Types**: `MeterCounts`, `ChannelTerms`, `JobVoucher`, `FinalReceipt`, `ClaimEnvelope`
- **EIP-712 & Signing**: `channel_id`, `domain_separator`, `typed_digest`, `voucher_digest`, `receipt_digest`, `sign_digest`, `recover_signer`, `sign_voucher`, `verify_voucher`, `sign_receipt`, `verify_receipt`, `address_from_pubkey`, `address_from_privkey`, `request_id`
- **Pricing**: `compute_charge`
- **Encryption**: `delivery_aad`, `encrypt_delivery`, `decrypt_delivery`
- **JSON Transport**: `envelope_to_dict`, `envelope_from_dict`, `terms_to_dict`, `terms_from_dict`, `voucher_to_dict`, `voucher_from_dict`

## Buyer DX: CLI, Python SDK, and MCP Server

All three buyer interfaces share a single DRY core (`timp.TimpClient`) that auto-discovers providers, opens and reuses USDC channels within budget, verifies enclave claims off-chain, and auto-recovers on-chain.

### CLI (`timp up` / `timp chat`)

```bash
export TIMP_RPC_URL="https://sepolia.base.org" TIMP_CONTRACT_ADDRESS="0x..." TIMP_PROVIDERS="https://provider.example:8788" TIMP_BUYER_PRIVATE_KEY="0x..."
timp chat --model timp-dev-v1 "Summarize TIMP bilateral channels in one sentence."
timp up --port 8787  # Auto-pilot OpenAI proxy (prints OPENAI_BASE_URL & OPENAI_API_KEY)
```

### Python SDK (`from timp import OpenAI`)

```python
from timp import OpenAI
with OpenAI(rpc_url="https://sepolia.base.org", contract="0x...", providers=["https://provider.example:8788"]) as client:
    print(client.chat.completions.create(model="timp-dev-v1", messages=[{"role": "user", "content": "Hello!"}]).choices[0].message.content)
```

### MCP Server (`timp mcp`)

```bash
export TIMP_RPC_URL="https://sepolia.base.org" TIMP_CONTRACT_ADDRESS="0x..." TIMP_PROVIDERS="https://provider.example:8788" TIMP_BUYER_PRIVATE_KEY="0x..."
timp mcp  # Exposes timp_chat, timp_models, timp_status, and timp_reclaim over JSON-RPC 2.0 stdio
# Or invoke directly: python -m timp.mcp_server
```

## Quickstart: Single-Command Devnet

`timp.devnet` (wrapped by `./devnet.sh`) boots a complete, self-contained local TIMP v1 stack inside a fresh temporary directory and cleans up all processes and state on exit:

1. Compiles `contracts/` via `forge build` if Foundry artifacts are missing.
2. Starts a local Cancun `anvil` node (`chain_id=31337`), deploys `MockUSDC` and `DeliveryChannel`, and funds a fresh buyer account with ETH + USDC.
3. Launches a TLS-enabled `ProviderServer` with a persistent temporary cert/key, bearer-authenticated `/v1/outbox`, and either `DeterministicDevBackend` (default) or an OpenAI-compatible upstream (`--upstream-url`).
4. Enrolls the provider's TLS SPKI pin in `BuyerWallet` (`allow_unverified_dev_attestation=True` for local devnet) and opens a funded channel on-chain.
5. Starts an OpenAI-compatible `BuyerProxyServer` (Bearer token `timp-dev-key`, SPKI-pinned HTTPS to the provider, and chain-pinned background reconciliation).
6. Runs `KeeperService` bound to the devnet provider's TLS SPKI pin, outbox bearer header, and `(provider, meter)` identity.

> **Note:** Run the devnet, Anvil, and test suites on your Mac Studio, Linux box, or dedicated dev host (not a battery/laptop environment).

### Interactive Devnet

```bash
# From protocol/
./devnet.sh
```

Or invoke the Python module directly:

```bash
uv run --python 3.12 python -m timp.devnet \
  --anvil-port 8545 \
  --provider-port 8788 \
  --proxy-port 8787 \
  --deposit 1000000 \
  --keeper-interval 3.0
```

Send an OpenAI-compatible request through the SPKI-pinned buyer proxy (zero on-chain transactions on the inference hot path):

```bash
curl -s -D - http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer timp-dev-key" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: devnet-demo-001" \
  -d '{
    "model": "timp-dev-v1",
    "messages": [{"role": "user", "content": "Hello TIMP devnet!"}],
    "max_completion_tokens": 32,
    "temperature": 0
  }'
```

### Connecting a Real OpenAI-Compatible Upstream (vLLM, SGLang, OpenRouter)

```bash
TIMP_UPSTREAM_API_KEY="sk-or-..." ./devnet.sh \
  --upstream-url https://openrouter.ai/api/v1 \
  --upstream-model meta-llama/llama-3.3-70b-instruct:tee
```

### Automated Live Smoke Test (`--smoke`)

Runs a full end-to-end live verification on ephemeral ports (2 OpenAI `/v1/chat/completions` calls with `Idempotency-Key`, 0 pre-settlement block delta, idempotent retry without double-charge, keeper batch settlement + outbox drain, and `RecoveryReader` decryption from on-chain `RecoveryData` logs), prints a JSON report, and exits `0`:

```bash
./devnet.sh --smoke
```

## Base Sepolia Testnet & Standalone CLIs

For deploying `DeliveryChannel.sol` to **Base Sepolia** (chain ID `84532`), running the live E2E + OP-Stack L1/L2 gas calibration smoke test (`protocol/scripts/base_sepolia_smoke.py`), and operating a multi-process deployment, see **[BASE_SEPOLIA.md](./BASE_SEPOLIA.md)**.

All scripts and standalone CLIs read private keys and bearer tokens **only** from environment variables or protected key files (never via secret CLI value flags), pin `--expected-chain-id` (default `84532` in `base_sepolia_smoke.py`), and preserve recovery state (`--state-dir` with `buyer.db`, `reader.key`, and keeper WAL) on exit.

Each runtime component also ships as a standalone Python module CLI (run from repo root with `uv run --project protocol ...` or from `protocol/` with `uv run ...`):

- **Provider Gateway** — `python -m timp.provider` (env-configured TLS HTTP/HTTPS server, SQLite WAL admission journal, outbox, and `dev` or `openai` upstream backend such as vLLM or OpenRouter).
- **Buyer Wallet & Proxy** — `python -m timp.buyer <open-channel|resume-intents|proxy|status|close|withdraw>` (funds channels with `--expected-chain-id 84532`, resumes interrupted open intents via `resume-intents`, runs the SPKI-pinned OpenAI-compatible proxy using `TIMP_PROXY_TOKEN` from env, and manages channel lifecycle).
- **Settlement Keeper** — `python -m timp.keeper` (polls pinned provider outboxes using `TIMP_KEEPER_PRIVATE_KEY` and `TIMP_OUTBOX_TOKEN` from env, enforces `--expected-chain-id`, batches 1–8 claims into `settleMany` with a durable `--tx-state-path` WAL, and supports `--once` and `--close-expired`).
- **On-Chain Recovery** — `python -m timp.recovery` (scans canonical `Delivered` + `RecoveryData` logs with `--expected-chain-id` and decrypts paid outputs using `--reader-key-file` or `TIMP_READER_PRIVATE_KEY`).

## Testing & Fuzzing

Run Foundry contract tests/fuzzing and Python unit/integration suites on your Mac Studio, Linux host, or CI runner:

```bash
# 1. Solidity unit & fuzz tests (from protocol/contracts/)
cd protocol/contracts
forge build
forge test -vv
forge test --fuzz-runs 1000

# 2. Python protocol unit & security regression tests (from protocol/)
cd protocol
uv run --python 3.12 python -m unittest discover -s tests -p "test_*.py" -v

# Focused runs (recommended during iteration)
uv run --python 3.12 python -m unittest tests.test_wire -v
uv run --python 3.12 python -m unittest tests.test_journal -v
uv run --python 3.12 python -m unittest tests.test_security_regressions -v
uv run --python 3.12 python -m unittest tests.test_e2e_anvil -v

# 3. Single-command devnet live smoke test
./devnet.sh --smoke
```
