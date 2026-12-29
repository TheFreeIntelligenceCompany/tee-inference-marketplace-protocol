# TIMP (TEE Inference Marketplace Protocol) — Frontend Interface Specification

> **Purpose:** Self-contained specification for building the public web interface for **TIMP v1** (verifiable, private AI inference settled with USDC payment channels on Base). Hand this document directly to an AI coding agent (e.g., Claude) to build the frontend with zero guesswork.

---

## 1. Product Goal & Audience

TIMP lets developers run private LLM inference inside hardware-attested **Intel TDX / NVIDIA Confidential Computing enclaves** and pay per-token in **USDC** at normal HTTP speed (zero blockchain transactions on the inference hot path, batched on-chain settlement, and encrypted on-chain delivery recovery).

The web frontend serves two visitors:
1. **Curious visitors / evaluators:** Instantly see live cryptographic proof that a real Intel TDX enclave is serving DeepSeek on Base Sepolia, inspect real settled batch transactions and gas economics (`$0.00118/job`), and verify the EIP-191 signed provider registry right in the browser.
2. **Developers / buyers:** Browse attested providers, copy a 1-line `timp up` or Python `from timp import OpenAI` snippet, and optionally chat live against their local `timp up` proxy (`http://127.0.0.1:8787`) with real-time SSE token streaming and receipt inspection.

---

## 2. Live Network & Protocol Constants (Base Sepolia)

| Parameter | Value |
| :--- | :--- |
| **Network** | Base Sepolia (`chainId: 84532`) |
| **Block Explorer** | `https://sepolia.basescan.org` |
| **Public RPC (read-only)** | `https://sepolia.base.org` |
| **`DeliveryChannel` Contract** | `0xA54538446Add7a6cCbb62087eA9a433eA712806e` |
| **Circle Testnet USDC** | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` (6 decimals; `1 USDC = 1_000_000 micro-USDC`) |
| **Signed Provider Registry URL** | `https://raw.githubusercontent.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/master/protocol/deployments/base-sepolia-registry.json` |
| **Pinned Registry Signer (EIP-191)** | `0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7` |
| **Live Phala Intel TDX Provider** | `https://a3b492c8b219852854d5443d1fb0a0e20650a945-8788s.dstack-pha1-prod5.phala.network` |
| **Verified `MRTD`** | `2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70` |
| **Verified `RTMR3`** | `b3eb0137857d7ec16af6776219e15cf7c8708caaace92154d2a39d87512b17b14423607d6196cfd7f933869b4a941c4e` |
| **Verified Enclave Meter** | `0x205cD21c5DC3D79a78296E4Ac1461183358679fF` |
| **Verified TLS SPKI SHA-256** | `0xaffe9f788dde935df691d0d10640b0d2e458206a362309e1472ea5a04694f00f` |
| **Example 8-Job Settlement Tx** | `0x23f6a7df5f462474a2d4c4c59949c8959be24e549127b383dfac6caf16e63135` (Block `70431126`, `630,214` gas = `78,776` gas/job) |
| **Optional Keeper Status API** | Configured via `NEXT_PUBLIC_KEEPER_STATUS_URL` (e.g. `https://<keeper>.up.railway.app/api/status`) |

---

## 3. Recommended Tech Stack

- **Framework:** Next.js (App Router) or Vite + React + TypeScript
- **Styling:** Tailwind CSS (clean, technical, editorial aesthetic — high contrast, crisp monospace for hashes/measurements/gas, no generic neon AI-slop gradients)
- **Web3 / Crypto:** `viem` (lightweight, zero-bloat EIP-191 signature verification + Base Sepolia read-only `publicClient`)
- **State / Data:** TanStack Query or native `fetch` with SWR-style polling (`15s` for keeper status, `60s` for registry)

---

## 4. Information Architecture (4 Views / Tabs)

### View 1: Live Protocol Overview & Attestation Proof (Default Landing View)
A high-trust "show, don't tell" hero + live telemetry strip:
1. **Hero Section:**
   - Headline: *Verifiable, Private AI Inference on Base.*
   - 3-step visual flow diagram:
     1. **Pin TEE** — Verify Intel TDX / H100 quote (`MRTD` + `RTMR3`) & TLS SPKI pin.
     2. **Stream at HTTP Speed** — Sign off-chain EIP-712 micro-vouchers; zero on-chain writes per prompt.
     3. **Batch Settle & Recover** — Keepers batch up to 16 claims (`~78.8k` gas/job); encrypted outputs are recoverable from Base logs if a connection drops.
   - Primary CTA: **Try Live Playground** | Secondary CTA: **Quickstart CLI (`timp up`)**
2. **Live Telemetry Strip (4 KPI Cards):**
   - **Active Attested Providers:** Count from verified `registry.json` + green `EIP-191 Verified` badge.
   - **Intel TDX DCAP Status:** `UpToDate` (0 advisories) + clickable `MRTD` / `RTMR3` drawer.
   - **Settlement Efficiency:** Live `avg_gas_per_job` from Keeper API (fallback to verified Base Sepolia benchmark `78,776 gas/job · ~$0.0012`).
   - **Settled Volume:** Live `jobs_settled` & `total_charge_micro_usdc` from Keeper API (or on-chain `DeliveryChannel` contract reads).
3. **Recent Settled Batches Table:**
   - Columns: `Tx Hash` (links to BaseScan), `Block`, `Jobs in Batch`, `Gas Used`, `Gas / Job`, `Time`.
   - Seeded with live Keeper `/api/status` `recent_settlements` (and gracefully falls back to the verified Base Sepolia anchor txs `0x23f6a7df...` and `0x4a69867f...` if the Keeper URL is not configured).

### View 2: Provider Directory & Measurement Verifier
Fetches `base-sepolia-registry.json`, **verifies its EIP-191 signature in the browser**, and displays every provider:
- **Client-Side Verification Banner:**
  - Shows `Manifest v1 · Signed by 0x5811...86a7 · Signature Valid ✓` (or a prominent red warning if tampered/invalid).
  - Expandable "How this is verified" popover showing the exact canonical JSON payload and recovered Ethereum address.
- **Filters:** Search by model name, filter by `All` / `GPU TEE (H100)` / `CPU TDX`.
- **Provider Cards:**
  - Provider ID, Region, Model chips (`deepseek/deepseek-v4.1-flash-1017`), TEE badge (`Intel TDX` or `Intel TDX + NVIDIA H100 CC`).
  - Pricing: Input / Output per 1M tokens formatted in USD (e.g. `$0.50 / 1M in · $1.50 / 1M out`).
  - Cryptographic Identity Table (with copy buttons): `MRTD`, `RTMR3`, `Enclave Meter`, `TLS SPKI SHA-256`, `DeliveryChannel`.
  - **Quick Connect Drawer:** Pre-filled copyable snippets for:
    - **CLI Proxy:** `timp up --registry <url> --registry-signer 0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7`
    - **Python SDK:**
      ```python
      from timp import OpenAI
      client = OpenAI(
          registry_url="https://raw.githubusercontent.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/master/protocol/deployments/base-sepolia-registry.json",
          registry_signer="0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7",
      )
      for chunk in client.chat.completions.create(
          model="deepseek/deepseek-v4.1-flash-1017",
          messages=[{"role": "user", "content": "Hello from a verified TEE!"}],
          stream=True,
      ):
          print(chunk.choices[0].delta.content or "", end="", flush=True)
      ```
    - **MCP (Claude / Cursor):** `timp mcp` JSON config block.

### View 3: Interactive Private Chat Playground
Two clean modes so the page is **immediately useful even before installing `timp`**:
1. **Local Auto-Pilot Mode (Live SSE Streaming):**
   - Connects directly from the browser to the user's local `timp up` proxy (`http://127.0.0.1:8787`, configurable in a small settings input).
   - The proxy answers `403` to every web page unless the user allowed the page's origin (see 5.3).
   - Auto-detects if `127.0.0.1:8787/healthz` is reachable:
     - **If reachable:** Shows green `Local TIMP Proxy Connected` pill, lets the user pick a model, send prompts with `stream: true`, renders live SSE tokens (including collapsible `reasoning_content` for DeepSeek reasoning models), and displays a side-by-side **Cryptographic Receipt Inspector** (`job_id`, `channel_id`, `actual_charge` in micro-USDC, `witness_sig`, and `receipt` JSON).
     - **If not reachable:** Shows a friendly 2-command setup card (`pip install -e ./protocol` + `timp up --registry ... --allow-origin <origin of this page>`) with a **"Retry Connection"** button and a **"View Recorded Base Sepolia Proof"** demo mode.
2. **Recorded Proof Mode (Zero-Setup Fallback):**
   - Lets any website visitor step through a real recorded Base Sepolia execution (prompt -> signed EIP-712 voucher -> streamed DeepSeek response -> EIP-712 `FinalReceipt` -> Base Sepolia `settleMany` tx `0x23f6a7df...` -> X25519 on-chain log decryption proof).

### View 4: Run a Provider / Run a Keeper (Operator Tab)
Clean copy-paste cards for supply-side operators:
- **CPU Intel TDX Provider (Phala Cloud):** Link to `protocol/enclave/docker-compose.dstack.yml`, `build_reproducible.sh`, and note on Phala's `-8788s` L4 SNI TLS passthrough port.
- **GPU H100 TDX Provider (Local vLLM + `nvattest`):** Link to `protocol/enclave/docker-compose.gpu-tdx.yml` (the measured dstack image checks the GPU at boot).
- **Always-On Keeper (Railway / Docker):** Link to `protocol/keeper/Dockerfile` + `protocol/keeper/railway.json` and required env vars.

---

## 5. Exact API & Data Schemas

### 5.1 Signed Provider Registry (`base-sepolia-registry.json`)
```json
{
  "version": 1,
  "updated_at": "2026-12-11T18:55:00Z",
  "providers": [
    {
      "provider_id": "phala-tdx-base-sepolia-1",
      "url": "https://a3b492c8b219852854d5443d1fb0a0e20650a945-8788s.dstack-pha1-prod5.phala.network",
      "models": ["deepseek/deepseek-v4.1-flash-1017"],
      "chain_id": 84532,
      "contract_address": "0xA54538446Add7a6cCbb62087eA9a433eA712806e",
      "expected_mrtd": "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
      "expected_rtmr3": "b3eb0137857d7ec16af6776219e15cf7c8708caaace92154d2a39d87512b17b14423607d6196cfd7f933869b4a941c4e",
      "expected_tls_pubkey_sha256": "0xaffe9f788dde935df691d0d10640b0d2e458206a362309e1472ea5a04694f00f",
      "expected_meter_address": "0x205cD21c5DC3D79a78296E4Ac1461183358679fF",
      "price_per_1m_input_micro_usdc": 500000,
      "price_per_1m_output_micro_usdc": 1500000,
      "priority": 10,
      "gpu_model": null,
      "require_gpu_attestation": false,
      "region": "phala-pha1-prod5"
    }
  ],
  "signer": "0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7",
  "signature": "0x..."
}
```

#### Client-Side EIP-191 Verification (`viem`)
The manifest signature is computed over **canonical JSON** (recursive sorted keys, no spaces, excluding top-level `signature` and `signer` keys):
```ts
import { verifyMessage } from "viem";

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`);
  return `{${entries.join(",")}}`;
}

export async function verifyRegistryManifest(
  manifest: Record<string, unknown>,
  expectedSigner: `0x${string}`,
): Promise<boolean> {
  const { signature, signer, ...body } = manifest;
  if (typeof signature !== "string" || !signature.startsWith("0x")) return false;
  if (typeof signer === "string" && signer.toLowerCase() !== expectedSigner.toLowerCase()) {
    return false;
  }
  const message = canonicalJson(body);
  return verifyMessage({
    address: expectedSigner,
    message,
    signature: signature as `0x${string}`,
  });
}
```

### 5.2 Keeper Public Status API (`GET /api/status`)
Served with `Access-Control-Allow-Origin: *` by `protocol/keeper/runner.py`:
```json
{
  "status": "ok",
  "uptime_seconds": 3612,
  "started_at": 1797012000,
  "chain_id": 84532,
  "contract_address": "0xA54538446Add7a6cCbb62087eA9a433eA712806e",
  "keeper_address": "0x5811Ee3aFB4B09c8843ddf88Da4B8e79eE0586a7",
  "provider_urls": [
    "https://a3b492c8b219852854d5443d1fb0a0e20650a945-8788s.dstack-pha1-prod5.phala.network"
  ],
  "providers": [
    {
      "url": "https://a3b492c8b219852854d5443d1fb0a0e20650a945-8788s.dstack-pha1-prod5.phala.network:443",
      "state": "ok",
      "down_since": null,
      "draining": false,
      "jobs_near_deadline": 0,
      "jobs_expired_unpaid": 0,
      "listing_id": null,
      "listing_paid_until": null
    }
  ],
  "problems": [],
  "registry_url": "https://raw.githubusercontent.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/master/protocol/deployments/base-sepolia-registry.json",
  "metrics": {
    "cycles_total": 240,
    "batches_settled": 12,
    "jobs_settled": 96,
    "total_charge_micro_usdc": 6480,
    "total_deferred": 4,
    "avg_gas_per_job": 78776,
    "last_cycle_at": 1797015612,
    "last_error": null
  },
  "recent_settlements": [
    {
      "tx_hash": "0x23f6a7df5f462474a2d4c4c59949c8959be24e549127b383dfac6caf16e63135",
      "timestamp": 1797015600,
      "jobs_in_cycle": 8,
      "block_number": 70431126,
      "gas_used": 630214,
      "effective_gas_price_wei": 6000000
    }
  ]
}
```

`state` is `ok`, `unreachable`, `unverified` or `unknown` (not contacted yet). `problems` holds the texts of the
present alerts. `/healthz` has the same `providers` and `problems`.

### 5.3 Local `timp up` Streaming Chat API (`POST http://127.0.0.1:8787/v1/chat/completions`)
- **Allowed pages:** `timp up --allow-origin https://your-site.example` (repeatable, or comma-separated in `TIMP_PROXY_ALLOW_ORIGIN`). The origin must match exactly: scheme, host and port, no path, no `*`. The proxy echoes it in `Access-Control-Allow-Origin`. Any other `Origin`, and any `Host` that is not loopback, gets `403` on every route, `OPTIONS` included. A blocked page cannot read that answer: `fetch` fails as if the proxy were not running, so show the setup card. Programs that send no `Origin` need no setting.
- Standard OpenAI request body:
  ```json
  {
    "model": "deepseek/deepseek-v4.1-flash-1017",
    "messages": [{"role": "user", "content": "Explain Intel TDX in 2 sentences."}],
    "max_tokens": 256,
    "stream": true
  }
  ```
- Response is standard `text/event-stream` (`data: {...}\n\n` ... `data: [DONE]\n\n`).
- The final JSON chunk before `[DONE]` includes an optional `"timp"` metadata object (`job_id`, `channel_id`, `actual_charge`, `receipt`, `witness_sig`) for display in the Receipt Inspector.

### 5.4 Minimal `DeliveryChannel` On-Chain Read ABI (Optional Direct Chain Stats)
```ts
export const DELIVERY_CHANNEL_READ_ABI = [
  {
    name: "credit",
    type: "function",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    name: "Delivered",
    type: "event",
    inputs: [
      { name: "channel", type: "bytes32", indexed: true },
      { name: "job", type: "bytes32", indexed: true },
      { name: "packageHash", type: "bytes32", indexed: false },
      { name: "amount", type: "uint128", indexed: false },
    ],
  },
] as const;
```

---

## 6. Security & UX Guardrails for the Frontend

1. **Never ask for raw private keys in the browser.** All signing happens inside the user's local `timp up` proxy (or read-only inspection in the browser).
2. **Never call the Phala provider's `/v1/healthz` directly from browser JS expecting trusted TLS pinning** — browsers cannot verify custom SPKI pins; clearly label browser-side pings as "liveness only" and emphasize that `timp` enforces hardware DCAP + SPKI pinning.
3. **Graceful Degradation:** Every panel must render cleanly even if `NEXT_PUBLIC_KEEPER_STATUS_URL` is unset or `127.0.0.1:8787` is not running locally.
4. **Copyability & Links:** Every hash (`MRTD`, `RTMR3`, `SPKI`, `tx_hash`, `contract_address`) should be truncated cleanly (`0x2a6743...c2b70`) with a 1-click copy button and (for on-chain values) a BaseScan Sepolia link.
