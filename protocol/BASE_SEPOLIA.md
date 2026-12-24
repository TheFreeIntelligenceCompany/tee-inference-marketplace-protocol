# Base Sepolia Deployment & Operator Guide

Step-by-step runbook for deploying `DeliveryChannel.sol` to **Base Sepolia** (chain ID `84532`), running the live E2E + OP-Stack L1/L2 gas calibration smoke test, and operating the Provider, Buyer Proxy, Keeper, and Recovery Reader as independent processes.

---

## Prerequisites & Faucets

### Tooling

- **Foundry** (`forge`, `cast`): <https://book.getfoundry.sh/getting-started/installation>
- **uv** + Python 3.12+: <https://docs.astral.sh/uv/>
- **jq** (optional, for inspecting JSON outputs)
- A **Base Sepolia HTTPS RPC URL** (e.g. `https://sepolia.base.org`, Alchemy, QuickNode, or Coinbase CDP).

### Funding Testnet Accounts

You can use a single funded EOA for solo testing (buyer = provider = keeper) or separate EOAs for each role.

1. **Base Sepolia ETH** (for contract deployment, `approve`/`open`, and `settleMany` gas):
   - Coinbase CDP Faucet: <https://portal.cdp.coinbase.com/products/faucet>
   - Alchemy Faucet: <https://www.alchemy.com/faucets/base-sepolia>
   - QuickNode Faucet: <https://faucet.quicknode.com/base/sepolia>
2. **Circle Testnet USDC on Base Sepolia** (`0x036CbD53842c5426634e7929541eC2318f3dCF7e`, 6 decimals):
   - Circle Faucet: <https://faucet.circle.com> (select **Base Sepolia**)
   - `$0.01` USDC (`10000` micro-USDC) is enough for the default smoke test.

---

## Step 1: Deploy `DeliveryChannel.sol`

Export your RPC URL and deployer private key (never commit private keys to git). Optionally set `BASESCAN_API_KEY` to auto-verify on Basescan.

```bash
export BASE_SEPOLIA_RPC="https://sepolia.base.org"
export PRIVATE_KEY="0x..."
# Optional: auto-verify on Basescan
# export BASESCAN_API_KEY="..."

./protocol/scripts/deploy_base_sepolia.sh
```

What the script does:
- Defaults `TOKEN_ADDRESS` to official Circle Base Sepolia USDC (`0x036CbD53842c5426634e7929541eC2318f3dCF7e`).
- Verifies the RPC returns chain ID `84532` before broadcasting (pass `--allow-any-chain` only for local Anvil testing).
- Runs `forge script script/Deploy.s.sol:Deploy --rpc-url "$BASE_SEPOLIA_RPC" --broadcast` (when `BASESCAN_API_KEY` is set, exports `ETHERSCAN_API_KEY` in the environment and passes only `--verify`, never exposing the API key in process arguments).
- Writes the deployed contract metadata to `protocol/deployments/base-sepolia.json`:

```json
{
  "chain_id": 84532,
  "token": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  "delivery_channel": "0x...",
  "tx_hash": "0x...",
  "timestamp": "2026-..."
}
```

Save the deployed contract address for Steps 2 and 3:

```bash
export TIMP_CONTRACT_ADDRESS="$(jq -r .delivery_channel protocol/deployments/base-sepolia.json)"
```

---

## Step 2: Run the Live E2E & Gas Calibration Smoke Test

`protocol/scripts/base_sepolia_smoke.py` verifies the full TIMP v1 lifecycle on Base Sepolia (or local Anvil) and measures exact L2 + OP-Stack L1 settlement gas costs for Spike 2 calibration.

### Default 2-Request Testnet Smoke (`$0.01` deposit)

Secrets are read **only** from environment variables (`BUYER_PRIVATE_KEY` / `PRIVATE_KEY`, optional `PROVIDER_PRIVATE_KEY`, `KEEPER_PRIVATE_KEY`, `TIMP_UPSTREAM_API_KEY`) or protected `--*-key-file` paths — never via CLI value flags. By default the runner pins `--expected-chain-id 84532` and preserves its recovery state directory (`buyer.db`, `reader.key`, `provider.db`, `keeper-tx-state.json`) on exit so funded channels and decryption keys are never lost.

```bash
export BUYER_PRIVATE_KEY="$PRIVATE_KEY"
# Optional separate role keys (defaults to BUYER_PRIVATE_KEY for solo testing):
# export PROVIDER_PRIVATE_KEY="0x..."
# export KEEPER_PRIVATE_KEY="0x..."

uv run --project protocol python protocol/scripts/base_sepolia_smoke.py \
  --rpc-url "$BASE_SEPOLIA_RPC" \
  --expected-chain-id 84532 \
  --contract "$TIMP_CONTRACT_ADDRESS" \
  --num-requests 2 \
  --deposit 10000 \
  --confirmations 2 \
  --state-dir ./timp-data/smoke-2 \
  --out protocol/deployments/base-sepolia-smoke-2.json
```

### Batch-of-8 Gas Calibration Run

```bash
uv run --project protocol python protocol/scripts/base_sepolia_smoke.py \
  --rpc-url "$BASE_SEPOLIA_RPC" \
  --expected-chain-id 84532 \
  --contract "$TIMP_CONTRACT_ADDRESS" \
  --num-requests 8 \
  --deposit 10000 \
  --confirmations 2 \
  --state-dir ./timp-data/smoke-8 \
  --out protocol/deployments/base-sepolia-smoke-8.json
```

### Local Anvil Run

Pass `--expected-chain-id 31337` and `--confirmations 0` when running against an auto-mining local Anvil node. Optionally add `--cleanup-state` to delete the auto-created temp state directory after a **successful** local Anvil run (`--cleanup-state` is always ignored on non-local chains, explicit `--state-dir`, or failed runs):

```bash
export BUYER_PRIVATE_KEY="$PRIVATE_KEY"

uv run --project protocol python protocol/scripts/base_sepolia_smoke.py \
  --rpc-url "http://127.0.0.1:8545" \
  --expected-chain-id 31337 \
  --contract "$TIMP_CONTRACT_ADDRESS" \
  --num-requests 8 \
  --confirmations 0 \
  --cleanup-state
```

### What the Smoke Runner Verifies

1. **Chain ID & preflight balances**: fails fast if `eth_chainId != --expected-chain-id` before any transaction, then checks buyer USDC `>= --deposit`, buyer ETH `> 0`, and keeper ETH `> 0`.
2. **Durable state & channel open**: persists `reader.key` (`0600`), `buyer.db`, `provider.db`, and `keeper-tx-state.json` in `--state-dir` (or a retained temp dir reported as `state_dir` in stderr and the JSON report), starts a local TLS `ProviderServer` (`allow_unverified_dev_attestation=True` for pre-CVM smoke), enrolls its SPKI pin, and opens a funded channel on-chain.
3. **Zero hot-path writes & idempotency**: sends `--num-requests` OpenAI `/v1/chat/completions` requests with `Idempotency-Key`, verifies `buyer_nonce_delta == 0` and `keeper_nonce_delta == 0`, and verifies an idempotent retry returns the cached response with no double-charge.
4. **Batch settlement**: calls `KeeperService.settle_once()` to settle all jobs in one `settleMany` transaction and drains the provider outbox after `--confirmations` blocks.
5. **Trustless recovery**: runs `RecoveryReader` against on-chain `RecoveryData` logs and asserts byte-for-byte plaintext equality with every HTTP response.
6. **L1 + L2 gas calibration**: reports `state_dir`, `gas_used`, `gas_per_job`, `effective_gas_price_wei`, OP-Stack `l1_fee_wei`, `total_l2_fee_wei`, `total_fee_eth`, and `total_fee_eth_per_job`.

---

## Step 3: Run Provider, Buyer Proxy, and Keeper as 3 Independent Processes

For multi-process testnet operation, run each role in its own terminal using the standalone `timp` module CLIs.

### Shared Environment

```bash
export TIMP_RPC_URL="$BASE_SEPOLIA_RPC"
export TIMP_CONTRACT_ADDRESS="$(jq -r .delivery_channel protocol/deployments/base-sepolia.json)"
export TIMP_OUTBOX_TOKEN="timp-base-sepolia-outbox-secret"
export TIMP_PROXY_TOKEN="timp-base-sepolia-proxy-secret"
export TIMP_PROVIDER_ADDRESS="0x..." # Provider payout EOA
```

### Terminal 1: Provider (`python -m timp.provider`)

#### Option A: OpenRouter TEE Upstream (`deepseek/deepseek-v4.1-flash-1017:tee`)

```bash
mkdir -p ./timp-data

TIMP_HOST=127.0.0.1 \
TIMP_PORT=8788 \
TIMP_SIGNER_MODE=dev \
TIMP_TLS_ENABLED=1 \
TIMP_TLS_CERT_PATH=./timp-data/provider-cert.pem \
TIMP_TLS_KEY_PATH=./timp-data/provider-key.pem \
TIMP_CHAIN_ID=84532 \
TIMP_CONTRACT_ADDRESS="$TIMP_CONTRACT_ADDRESS" \
TIMP_RPC_URL="$TIMP_RPC_URL" \
TIMP_CONFIRMATIONS=2 \
TIMP_PROVIDER_ADDRESS="$TIMP_PROVIDER_ADDRESS" \
TIMP_OUTBOX_TOKEN="$TIMP_OUTBOX_TOKEN" \
TIMP_JOURNAL_PATH=./timp-data/provider.db \
TIMP_BACKEND=openai \
TIMP_UPSTREAM_URL="https://openrouter.ai/api/v1" \
TIMP_UPSTREAM_MODEL="deepseek/deepseek-v4.1-flash-1017:tee" \
TIMP_MODEL_ID="deepseek/deepseek-v4.1-flash-1017:tee" \
TIMP_UPSTREAM_API_KEY="sk-or-..." \
uv run --project protocol python -m timp.provider
```

#### Option B: Local vLLM Upstream

Replace the upstream variables with your vLLM server:

```bash
TIMP_BACKEND=openai \
TIMP_UPSTREAM_URL="http://127.0.0.1:8000" \
TIMP_UPSTREAM_MODEL="Qwen/Qwen2.5-7B-Instruct" \
TIMP_MODEL_ID="Qwen/Qwen2.5-7B-Instruct" \
# (keep the same TIMP_HOST, TIMP_PORT, TIMP_TLS_*, TIMP_CHAIN_ID, TIMP_CONTRACT_ADDRESS, TIMP_RPC_URL, TIMP_OUTBOX_TOKEN, TIMP_JOURNAL_PATH)
uv run --project protocol python -m timp.provider
```

Inspect the provider's attested `meter` address and TLS SPKI pin (needed by the Buyer and Keeper):

```bash
curl -sk https://127.0.0.1:8788/v1/attestation | jq '{meter: .meter, tls_pubkey_sha256: .tls_pubkey_sha256}'
```

Export those values for Terminals 2 and 3:

```bash
export TIMP_METER_ADDRESS="$(curl -sk https://127.0.0.1:8788/v1/attestation | jq -r .meter)"
export TIMP_TLS_PIN="$(curl -sk https://127.0.0.1:8788/v1/attestation | jq -r .tls_pubkey_sha256)"
```

### Terminal 2: Buyer Wallet & OpenAI Proxy (`python -m timp.buyer`)

All signing keys and bearer tokens are supplied via environment variables (`TIMP_BUYER_PRIVATE_KEY`, `TIMP_PROXY_TOKEN`) or protected key files (`--reader-key-file`), never as CLI argument values.

1. Open and fund a channel on Base Sepolia (auto-generates `./timp-data/reader.key` with mode `0600` on first run):

```bash
export TIMP_BUYER_PRIVATE_KEY="0x..."

uv run --project protocol python -m timp.buyer open-channel \
  --db ./timp-data/buyer.db \
  --reader-key-file ./timp-data/reader.key \
  --rpc-url "$TIMP_RPC_URL" \
  --expected-chain-id 84532 \
  --contract "$TIMP_CONTRACT_ADDRESS" \
  --provider-url "https://127.0.0.1:8788" \
  --provider-addr "$TIMP_PROVIDER_ADDRESS" \
  --meter-addr "$TIMP_METER_ADDRESS" \
  --model "deepseek/deepseek-v4.1-flash-1017:tee" \
  --deposit 100000 \
  --deadline-seconds 86400 \
  --confirmations 2 \
  --allow-unverified-dev-attestation
```

If `open-channel` is interrupted or fails after broadcasting an approval/open transaction, **do not re-run `open-channel`** (which would create a second channel). Resume pending open intents instead:

```bash
uv run --project protocol python -m timp.buyer resume-intents \
  --db ./timp-data/buyer.db \
  --reader-key-file ./timp-data/reader.key \
  --rpc-url "$TIMP_RPC_URL" \
  --expected-chain-id 84532
```

2. Start the OpenAI-compatible Buyer Proxy (reads `TIMP_PROXY_TOKEN` from the environment):

```bash
export TIMP_PROXY_TOKEN="$TIMP_PROXY_TOKEN"

uv run --project protocol python -m timp.buyer proxy \
  --db ./timp-data/buyer.db \
  --reader-key-file ./timp-data/reader.key \
  --chain-id 84532 \
  --contract "$TIMP_CONTRACT_ADDRESS" \
  --provider-url "https://127.0.0.1:8788" \
  --host 127.0.0.1 \
  --port 8787 \
  --reconcile-rpc "$TIMP_RPC_URL" \
  --reconcile-chain-id 84532 \
  --allow-unverified-dev-attestation
```

3. Send a test chat completion through the proxy:

```bash
curl -s -D - http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer $TIMP_PROXY_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: base-sepolia-demo-001" \
  -d '{
    "model": "deepseek/deepseek-v4.1-flash-1017:tee",
    "messages": [{"role": "user", "content": "Say hello from Base Sepolia in one sentence."}],
    "max_completion_tokens": 64,
    "temperature": 0
  }'
```

Check wallet channel status at any time:

```bash
uv run --project protocol python -m timp.buyer status \
  --db ./timp-data/buyer.db \
  --reader-key-file ./timp-data/reader.key
```

### Terminal 3: Settlement Keeper (`python -m timp.keeper`)

Run the keeper with a durable `--tx-state-path` WAL, pinned `--expected-chain-id 84532`, and pinned provider TLS + `(provider, meter)` identity. Supply `TIMP_KEEPER_PRIVATE_KEY` and `TIMP_OUTBOX_TOKEN` via environment variables (never on the command line):

```bash
export TIMP_KEEPER_PRIVATE_KEY="0x..."
export TIMP_OUTBOX_TOKEN="$TIMP_OUTBOX_TOKEN"

uv run --project protocol python -m timp.keeper \
  --rpc-url "$TIMP_RPC_URL" \
  --expected-chain-id 84532 \
  --contract "$TIMP_CONTRACT_ADDRESS" \
  --provider-url "https://127.0.0.1:8788" \
  --tls-pin "$TIMP_TLS_PIN" \
  --allowed-provider "$TIMP_PROVIDER_ADDRESS" \
  --allowed-meter "$TIMP_METER_ADDRESS" \
  --tx-state-path ./timp-data/keeper-tx-state.json \
  --quarantine-path ./timp-data/keeper-quarantine.json \
  --confirmations 2 \
  --poll-interval 5.0 \
  --max-batch 8
```

Add `--once` to execute a single settlement cycle, print the JSON summary, and exit.

### Recovering a Settled Delivery On-Chain (`python -m timp.recovery`)

If the buyer missed an HTTP response after settlement, decrypt it directly from canonical `DeliveryChannel` `RecoveryData` logs using the `x-timp-channel` and `x-timp-job` IDs and the buyer's X25519 reader key file (`--reader-key-file` or `TIMP_READER_PRIVATE_KEY` env var):

```bash
uv run --project protocol python -m timp.recovery \
  --rpc-url "$TIMP_RPC_URL" \
  --expected-chain-id 84532 \
  --contract "$TIMP_CONTRACT_ADDRESS" \
  --channel "0x<channel_id>" \
  --job "0x<job_id>" \
  --reader-key-file ./timp-data/reader.key \
  --from-block "<channel_open_block>" \
  --confirmations 2
```

### Closing Expired Channels & Withdrawing Credits

After a channel's `deadline` passes, return unused buyer deposit and withdraw accrued USDC credits:

```bash
uv run --project protocol python -m timp.buyer close \
  --db ./timp-data/buyer.db \
  --reader-key-file ./timp-data/reader.key \
  --rpc-url "$TIMP_RPC_URL" \
  --expected-chain-id 84532 \
  --contract "$TIMP_CONTRACT_ADDRESS" \
  --channel "0x<channel_id>"

uv run --project protocol python -m timp.buyer withdraw \
  --db ./timp-data/buyer.db \
  --reader-key-file ./timp-data/reader.key \
  --rpc-url "$TIMP_RPC_URL" \
  --expected-chain-id 84532 \
  --contract "$TIMP_CONTRACT_ADDRESS"
```
