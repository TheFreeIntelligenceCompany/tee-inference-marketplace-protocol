# Live Phala Cloud `dstack-0.6.7` Intel TDX Spike Report

**Date:** December 11, 2026
**CVM:** `timp-tdx-smoke` (`tdx.small`, 1 vCPU, 2 GiB RAM, 20 GiB ZFS disk, `$0.058/hr`, SSH disabled)
**Node / OS:** `prod5` (`US-WEST-1`), `dstack-0.6.7` (`os_image_hash: e6cd2f2dad00b90830f6e4b647d98056e580590adbf70b3449830c6e69de7ca5`)
**App ID:** `a3b492c8b219852854d5443d1fb0a0e20650a945`
**Backend:** `OpenAICompatBackend` → `https://api.redpill.ai/v1` (`deepseek/deepseek-v4.1-flash-1017`)

---

## 1. What Worked Out of the Box

1. **`DstackTdxSigner` against live `/var/run/dstack.sock`:**
   - Connected on the first boot with zero code changes.
   - Derived deterministic hardware-rooted `secp256k1` meter address (`0x205cD21c5DC3D79a78296E4Ac1461183358679fF`) and P-256 TLS key (`tls_pubkey_sha256: 0xaffe9f788dde935df691d0d10640b0d2e458206a362309e1472ea5a04694f00f`).
   - Generated a fresh **5,010-byte Intel TDX v4 hardware quote** binding `report_data = sha256(b"timp.attest.v1\x00" || meter_address || tls_pubkey_sha256 || nonce)`.
2. **End-to-End Enclave TLS (L4 SNI Passthrough) & SPKI Pinning:**
   - Peer certificate SPKI SHA-256 read over the public gateway matched `tls_pubkey_sha256` inside the signed TDX quote (`SPKI MATCH: True`).
3. **Live Buyer Cryptographic Appraisal (`dcap-qvl==0.7.1` + Intel PCS):**
   - `dcap_qvl.get_collateral_and_verify(quote_bytes)` returned **`status: UpToDate`**, **`advisory_ids: []`**.
   - Observed TDX quote measurements:
     - `MRTD`: `2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70`
     - `RTMR3`: `0dca8ac161dda1781a734fcde2297d9104bd454f2deccc40e3482fc2d6d8485cfb53e00087bdfa6bae2068d6f976d268`
   - `BuyerWallet.enroll_provider_tls_pin(..., allow_unverified_dev_attestation=False)` **succeeded end-to-end** against the live CVM using `verify_dcap_tdx_attestation(...)`.

---

## 2. Real-World Discrepancies & Edge Cases Discovered

These are the exact differences between our local assumptions and live Phala Cloud `dstack-0.6.7` behavior that we caught before running full integration tests:

| # | Expected | Actual Live `dstack-0.6.7` Behavior | Action / Rule |
| --- | --- | --- | --- |
| 1 | `https://<app-id>-8788.<gateway>` proxies TLS to port `8788` | `-8788` expects **plaintext HTTP** from the container and returns `Empty reply from server` when `TIMP_TLS_ENABLED=1`. **`-8788s`** (trailing `s`) performs **L4 SNI TLS passthrough** directly into the enclave! | Always use **`https://<app-id>-8788s.<gateway>`** as the buyer/keeper provider URL when `TIMP_TLS_ENABLED=1`. |
| 2 | `phala` API keys | Two distinct keys exist: **`phak_...`** (`cloud-api.phala.com`, `X-API-Key`) manages CVMs; **`sk-rp-...`** (`api.redpill.ai`, `Authorization: Bearer`) is the RedPill inference API key. | Keep `PHALA_CLOUD_API_KEY` (`phak_...`) strictly for `phala deploy` and `TIMP_UPSTREAM_API_KEY` (`sk-rp-...`) inside CVM encrypted env. |
| 3 | Docker Compose size | Phala Cloud enforces a **200 KB maximum** on `docker-compose.yml` + pre-launch script. | For production / GPU CVMs, publish a digest-pinned image to GHCR/Docker Hub (`protocol/enclave/Dockerfile`) rather than embedding source in compose. |
| 4 | `cli.py` / `mcp_server.py` DCAP factory | Both imported `make_dcap_tdx_attestation_verifier` from `timp.buyer`, which was not yet exported. | **Fixed** in `protocol/timp/buyer.py` (added `make_dcap_tdx_attestation_verifier` wrapping `verify_dcap_tdx_attestation`). |
| 5 | `dcap-qvl==0.7.1` Python object API | `PyVerifiedReport` exposes `status`, `advisory_ids`, `ppid`, and `to_json()` (not a `.report` attribute); `verify_dcap_tdx_attestation` already parses `quote_bytes` cleanly and reads `verified.status`. | Documented; callers inspecting raw `MRTD`/`RTMR3` from `dcap_qvl` should parse `json.loads(verified.to_json())["report"]["TD10"]`. |
| 6 | Phala Cloud `LEVEL_1` workspace tier | `can_create_gpu_cvm: false` on `LEVEL_1` (CPU TDX CVMs like `tdx.small` work immediately with the $5 credit). | Request GPU CVM tier upgrade in Phala Cloud when moving from Step 0 (CPU TDX) to Step 1 (H100 GPU TEE). |

---

## 3. Ready-to-Use Live Endpoint & Env Policy for Integration Testing

Once `DeliveryChannel.sol` is deployed to Base Sepolia, update the CVM's `TIMP_RPC_URL` and `TIMP_CONTRACT_ADDRESS` (via `phala deploy --cvm-id f2f32b3b-3c8f-4581-a3a8-886fa338f451 ...`) and point any buyer (`timp up`, `from timp import OpenAI`, or `timp mcp`) at:

```bash
export TIMP_PROVIDERS="https://a3b492c8b219852854d5443d1fb0a0e20650a945-8788s.dstack-pha1-prod5.phala.network"
export TIMP_EXPECTED_MEASUREMENTS='{"mrtd":["2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70"],"rtmr3":["0dca8ac161dda1781a734fcde2297d9104bd454f2deccc40e3482fc2d6d8485cfb53e00087bdfa6bae2068d6f976d268"]}'
```

---

## 4. Reproducible Enclave Image Builds & Digest-Pinned Compose

To stay well under Phala Cloud's **200 KB** compose limit and let trustless buyers verify `MRTD` + `RTMR3` end-to-end without inline source tarballs:

1. **Runtime inputs.** The Dockerfile pins the Python image index by digest. The base supplies CA certificates and the PyNaCl wheel supplies libsodium. `requirements-linux-amd64.txt` includes the exact wheel hashes for direct and transitive dependencies. When the direct pins in `requirements-enclave.txt` change, regenerate the lock with `./protocol/enclave/lock_wheels.sh` and review the diff.
2. **Verify an image.** From the clean release checkout, create a Buildx builder matching CI and compare two uncached builds.
   ```bash
   docker buildx create --name timp-repro --driver docker-container \
     --driver-opt image=moby/buildkit@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
   BUILDER=timp-repro LOAD=0 ./protocol/enclave/build_reproducible.sh
   ```
   Compare the printed manifest digest against the advertised digest. The script targets Linux AMD64 and normalizes layer timestamps. Omit `LOAD=0` to load the image into Docker. For releases, CI uses `skopeo copy --preserve-digests` to publish the verified archive only after the digests match. Local checks do not require registry credentials.
3. **Deploy with `docker-compose.dstack.yml` (<4 KB):**
   - Requires `TIMP_PROVIDER_IMAGE` pinned by `@sha256:...` digest, mounts `/var/run/dstack.sock`, and exposes port `8788` for Phala's **`-8788s`** L4 SNI TLS passthrough route (`https://<app-id>-8788s.<gateway>`).

---

## 5. Turnkey H100 GPU TDX Deployment (`docker-compose.gpu-tdx.yml`)

Once the Phala Cloud workspace is upgraded to GPU CVM access, `protocol/enclave/docker-compose.gpu-tdx.yml` deploys a self-contained H100 Confidential Computing + Intel TDX CVM with **zero external inference API hop**:

- **Loopback-only local `vllm`:** `vllm` binds strictly to `127.0.0.1:8000` (`--no-enable-prefix-caching` enabled by default for M-12 tenant isolation) with no published port 8000.
- **Shared netns & enclave TLS:** `timp-provider` attaches via `network_mode: "service:vllm"`, sends prompts to `http://127.0.0.1:8000`, and exposes only port `8788` (`-8788s` L4 SNI TLS passthrough).
- **Mandatory GPU attestation (`nvattest`):** Sets `TIMP_REQUIRE_GPU_ATTESTATION=1` and `TIMP_ENABLE_GPU_ATTESTATION=1` so startup fails fast unless NVIDIA `nvattest` is available (baked into a GPU-CC image variant or bind-mounted from `/usr/local/bin/nvattest`), binding live H100 CC evidence into `/v1/attestation` alongside the Intel TDX quote.
