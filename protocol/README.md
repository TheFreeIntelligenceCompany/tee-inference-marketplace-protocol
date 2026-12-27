# TIMP v1 Protocol (`protocol/`)

Implementation of the **TEE Inference Marketplace Protocol (TIMP) v1** — bilateral USDC payment channels with atomic encrypted on-chain delivery recovery, hardware TEE attestation (Intel TDX + NVIDIA Confidential Computing), streaming OpenAI-compatible SSE + `tool_calls`, EIP-191 signed provider discovery, and a unified Buyer DX layer (CLI, Python SDK, MCP server, and coding-agent integrations).

---

## Module Architecture

| Module | Path | Responsibility |
| :--- | :--- | :--- |
| **Smart Contracts** | [`contracts/src/BilateralChannel.sol`](contracts/src/BilateralChannel.sol), [`DeliveryChannel.sol`](contracts/src/DeliveryChannel.sol) | USDC escrow, `open` + gasless `openChannelWithPermit` (EIP-2612 + EIP-712), `claim`, `settleMany` (up to `MAX_BATCH=16` with per-entry isolation & `260k` gas reserve), `RecoveryData` emission, `close`, `withdraw`, `withdrawTo`, and gasless `withdrawToWithSig` (EOA + EIP-1271). |
| **Wire & Crypto** | [`timp/wire.py`](timp/wire.py) | EIP-712 domain/vouchers/receipts/open/withdraw/permit signing & low-s verification, `canonical_request_job_id` (binding `tools`/`tool_choice`), UTF-8 byte-bounded `compute_worst_case_ceiling` (with `tools` & `image_url` allowances), 4-bucket pricing, and `SealedBox` (`X25519 + XSalsa20-Poly1305`) + `XChaCha20-Poly1305` delivery encryption. |
| **TEE Enclave Signer** | [`timp/enclave.py`](timp/enclave.py) | `LocalDevSigner` (devnet) and `DstackTdxSigner` (`secp256k1` meter and P-256 TLS keys made at each start, Intel TDX v4 quote binding `report_data`, and NVIDIA `nvattest attest --device gpu --verifier remote` NRAS appraisal). |
| **Provider Gateway** | [`timp/provider.py`](timp/provider.py) | Standalone TLS `ProviderServer` (worker-thread TLS handshake timeout, wall-clock deadlines, SQLite WAL `AdmissionJournal` with zero buyer plaintext on disk, streaming SSE + `tool_calls` with margin guards and conservative partial-disconnect claims, `DeterministicDevBackend`, `OpenAICompatBackend`). |
| **Buyer & Recovery** | [`timp/buyer.py`](timp/buyer.py), [`timp/recovery.py`](timp/recovery.py) | `BuyerWallet` (SQLite `0600`, mandatory `Idempotency-Key`, `opened_block` persistence, `verified_dcap_v4` Intel PCS `dcap-qvl` appraisal, repeated after 24 hours or a policy change, 256 KiB SSE parser, extra-choice rejection) and `RecoveryReader` (`get_logs_chunked` with HTTP `413`/`414` span halving & `429`/`503` backoff). |
| **Provider Registry** | [`timp/registry.py`](timp/registry.py) | `ProviderRegistry` & `ProviderEntry` — EIP-191 signed manifest verification, rollback protection (`min_updated_at`), strict HTTPS + redirect-downgrade guard, `MRTD`/`RTMR3`/SPKI/`meter`/`require_gpu_attestation` allowlists, and TTL health failover. |
| **Buyer DX Layer** | [`timp/client.py`](timp/client.py), [`timp/sdk.py`](timp/sdk.py), [`timp/cli.py`](timp/cli.py), [`timp/mcp_server.py`](timp/mcp_server.py) | Shared `TimpClient` (auto-discovery, auto-DCAP from signed registry, auto-channel funding with a cap on locked money and a daily limit, pre-voucher-only failover, `proof_snapshot()`), `from timp import OpenAI` (`stream=True`), `timp up` loopback OpenAI proxy (`GET /timp/proof`, `/v1/models`, `/v1/chat/completions`), and stdio `timp mcp`. |
| **Keeper & Status API** | [`timp/keeper.py`](timp/keeper.py), [`keeper/runner.py`](keeper/runner.py) | `KeeperService` (offline validation, origin-to-`(provider, meter)` binding, `fsync` + `flock` `PendingTxIntent` WAL with safe `broadcast_confirmed` recovery, batch economics + deadline-urgency bypass + `110 KB` byte cap + L1 fee allowance) and the Docker service `runner.py` for one or many providers, with webhook alerts, exposing secret-free `/healthz` and `/api/status`. |
| **Enclave & Integrations** | [`enclave/`](enclave/DSTACK_SPIKE.md), [`integrations/`](integrations/README.md), [`scripts/`](scripts/) | Reproducible `Dockerfile`, `build_reproducible.sh`, `docker-compose.dstack.yml`, `docker-compose.gpu-tdx.yml`, Base Sepolia deploy/smoke/launcher scripts, portable Agent Skill (`SKILL.md`), and Claude Code `/timp`, `/proof`, `/keeper` commands. |

---

## Quickstart: Single-Command Local Devnet

```bash
# Automated end-to-end smoke (Anvil + contracts + TLS provider + buyer proxy + keeper + recovery)
./devnet.sh --smoke

# Interactive local devnet
./devnet.sh

# The mainnet provider settings on a simulated H200 (add --smoke for a one-off test)
uv run python scripts/gpu_simulator.py
```

---

## Live Base Sepolia Usage

### Start Local Auto-Pilot Proxy (Strict Intel PCS DCAP)
```bash
# Uses ~/.typo/timp/wallet.key and protocol/deployments/base-sepolia-registry.json
./scripts/timp-up-sepolia.sh
```
When `dcap-qvl` is installed in `.venv`, `timp up --registry` automatically constructs `make_dcap_tdx_attestation_verifier(...)` from the EIP-191 signed registry's `MRTD` and `RTMR3` measurements and pins the enclave TLS SPKI as `verified_dcap_v4`. The pin counts for 24 hours under the same policy; after that, after a policy change, or when the provider restarts with new keys, the provider is verified again before any prompt is sent.

### Inspect Live Proof (`GET /timp/proof`)
```bash
printf 'url = "http://127.0.0.1:18799/timp/proof"\nheader = "Authorization: Bearer %s"\n' "$(cat ~/.typo/timp/proxy.token)" | curl -sS -K - | jq .
```

### Run Python SDK (`from timp import OpenAI`)
```python
from timp import OpenAI

with OpenAI(
    rpc_url="https://sepolia.base.org",
    contract="0xA54538446Add7a6cCbb62087eA9a433eA712806e",
    registry_path="deployments/base-sepolia-registry.json",
    registry_signer="0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7",
) as client:
    resp = client.chat.completions.create(
        model="deepseek/deepseek-v4.1-flash-1017",
        messages=[{"role": "user", "content": "Hello TIMP!"}],
    )
    print(resp.choices[0].message.content)
```

### Run MCP Server (`timp mcp`)
```bash
timp mcp
# Exposes: timp_chat, timp_models, timp_status, timp_reclaim
```

---

## Running Tests

```bash
# Python test suite (220 tests: unit, Hypothesis fuzz, chaos, SSE, tool_calls, registry, keeper)
cd protocol && uv run pytest -q

# Foundry contract suite (34 tests: unit, fuzz, deep invariants, gasless permit & withdraw)
cd protocol/contracts && forge test

# Extended fuzz profile
cd protocol/contracts && FOUNDRY_PROFILE=fuzz forge test
```

---

## Additional Guides
- [`spec/MARKET.md`](spec/MARKET.md) — The open market: buying, selling, keepers. Also [`spec/LAUNCH.md`](spec/LAUNCH.md) and [`spec/INCIDENT.md`](spec/INCIDENT.md)
- [`BASE_SEPOLIA.md`](BASE_SEPOLIA.md) — Base Sepolia deployment & smoke testing
- [`enclave/DSTACK_SPIKE.md`](enclave/DSTACK_SPIKE.md) — Live Phala `dstack-0.6.7` TDX & reproducible image guide
- [`FRONTEND_SPEC.md`](FRONTEND_SPEC.md) — Web dashboard & playground specification
- [`integrations/README.md`](integrations/README.md) — Agent Skill & Claude Code `/timp`, `/proof`, `/keeper` setup
