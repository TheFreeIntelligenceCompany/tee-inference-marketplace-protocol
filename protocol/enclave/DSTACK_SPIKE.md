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
   - Generated a fresh **5,010-byte Intel TDX v4 hardware quote** binding `report_data = sha256(b"timp.attest.v1\x00" || meter_address || tls_pubkey_sha256 || nonce)`. That was the binding at the time of this test; the current one is `timp.attest.v2`, which also covers the E2EE key.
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

1. **Minimal pinned runtime (`requirements-enclave.txt` + `Dockerfile`):**
   - `protocol/enclave/requirements-enclave.txt` pins only the runtime dependencies from `protocol/pyproject.toml` (`coincurve`, `cryptography`, `pynacl`, `web3`), excluding `pytest`/`hypothesis` dev bloat.
   - `protocol/enclave/Dockerfile` builds deterministically (`SOURCE_DATE_EPOCH=0`, `--no-cache-dir`, `PYTHONHASHSEED=0`, normalized mtimes, non-root `uid=10001`), copies only `pyproject.toml`, `README.md`, and `timp/`, and exposes port `8788` with a TLS-aware `/healthz` healthcheck.
2. **Build & publish a digest-pinned image (`build_reproducible.sh`):**
   ```bash
   IMAGE_REPO=ghcr.io/<org>/timp-provider IMAGE_TAG=v1 PUSH=1 \
     BASE_IMAGE=python:3.12-slim-bookworm@sha256:<base-digest> \
     ./protocol/enclave/build_reproducible.sh
   ```
   The script runs BuildKit with `--no-cache`, `SOURCE_DATE_EPOCH=0`, and `--platform linux/amd64`, prints `TIMP_PROVIDER_IMAGE=<repo>@sha256:...`, and outputs the exact reproduction command for independent verifiers.
3. **Deploy with `docker-compose.dstack.yml` (<4 KB):**
   - Requires `TIMP_PROVIDER_IMAGE` pinned by `@sha256:...` digest, mounts `/var/run/dstack.sock`, and exposes port `8788` for Phala's **`-8788s`** L4 SNI TLS passthrough route (`https://<app-id>-8788s.<gateway>`).

---

## 5. Turnkey H100 GPU TDX Deployment (`docker-compose.gpu-tdx.yml`)

Once the Phala Cloud workspace is upgraded to GPU CVM access, `protocol/enclave/docker-compose.gpu-tdx.yml` deploys a self-contained H100 Confidential Computing + Intel TDX CVM with **zero external inference API hop**:

- **Loopback-only local `vllm`:** `vllm` binds strictly to `127.0.0.1:8000` (`--no-enable-prefix-caching` enabled by default for M-12 tenant isolation) with no published port 8000.
- **Shared netns & enclave TLS:** `vllm` and `timp-provider` join the `network` service (`network_mode: "service:network"`), so either can restart alone. The provider sends prompts to `http://127.0.0.1:8000`, and `network` publishes only port `8788` (`-8788s` L4 SNI TLS passthrough).
- **GPU attestation:** the GPU is checked at boot by the measured dstack image, which attests it before it releases keys and refuses a GPU without confidential mode (`gpu_policy.attest_gpu`, on by default; `scripts/dump_enclave_pins.py` refuses an app-compose that turns it off). The compose files set `TIMP_REQUIRE_GPU_ATTESTATION: "0"` and `TIMP_ENABLE_GPU_ATTESTATION: "1"`: the provider adds NVIDIA evidence to `/v1/attestation` when `nvattest` is available, and starts without it.

---

## 6. Deploying With Every Value Measured

`RTMR3` covers the text of the compose file, not the values of `${VAR}` placeholders. Render the template first so image digests, the upstream URL, the model and the rates are part of the measured text. Only `HF_TOKEN`, `TIMP_OUTBOX_TOKEN`, `TIMP_RPC_URL` and `TIMP_UPSTREAM_API_KEY` stay as placeholders for Phala's encrypted environment. Rendering fails if an image is not pinned by `@sha256`.

```bash
python3 enclave/render_compose.py enclave/docker-compose.gpu-tdx.yml > compose.rendered.yml
```

Pass `compose.rendered.yml` to `phala deploy`. Then pin all five registers from the live quote. `MRTD` is the firmware, `RTMR0` the VM configuration, `RTMR1` the kernel, `RTMR2` the kernel command line and root filesystem, and `RTMR3` the application. A guest with a modified kernel can write any value into `RTMR3`, so `MRTD` + `RTMR3` alone does not identify the software.

- Registry entries take `expected_mrtd` and `expected_rtmr0` to `expected_rtmr3`.
- `TIMP_EXPECTED_MEASUREMENTS` takes the keys `mrtd` and `rtmr0` to `rtmr3`.
- On Base mainnet (chain 8453), clients refuse a policy that is missing any of the five.
- Do not pin the meter key or the TLS key. Both are new at each start; clients take them from the verified quote. The keeper follows with a `keeper.json` entry that holds `payee` and these five `measurements` (`MAINNET_RELEASE.md` section 6).

Changing the instance size changes `RTMR0`; changing the dstack OS image changes `RTMR1` and `RTMR2`. Update the registry entry in both cases.
