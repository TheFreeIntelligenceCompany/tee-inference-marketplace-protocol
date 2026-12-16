# Live Phala Cloud Intel TDX + NVIDIA H200 Verification Record

**Date:** 2026-12-15  
**Branch:** `feat/phala-h100-verifiable-inference`  
**Deployment:** `timp-qwen-gpu-v2` (Phala Cloud `dstack-0.6.7`, `is_dev: false`, `enabled_ssh_access: false`, `public_logs: false`, `public_tcbinfo: true`, `restrict_mode: true`, `secure_time: true`, `storage_discard: false`)  
**Endpoint (L4 TLS Passthrough):** `https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network`

## 1. Verified Identities & Measurements

- **Enclave Meter (`DstackTdxSigner`):** `0x9355166e067b85b745e66006Ec11B1FBE63e1b7D`
- **Enclave-Terminated TLS SPKI SHA-256:** `0x636781c7e0f758048db932a0cd74b93761c85d134909338bfbcdba4303b77629`
- **Intel TDX v4 DCAP (`dcap-qvl` + Intel PCS):**
  - `status`: `UpToDate` (`advisories: []`)
  - `MRTD`: `83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97`
  - `RTMR3`: `fb400c324b1cc016613d2e7d5ae17d51c1453f2902387e0594404b7166b02f94bd1e12f0e609fb588dfb011ee5b1140e`
- **NVIDIA H200 CC (`nvattest 2.1.0 --verifier local` + TIMP strict 8-field policy):**
  - `result_code`: `0`
  - `hwmodel`: `GH100 A01 GSP BROM`
  - `ueid`: `500834517176836060605520546938472738103519262653`
  - `driver_version`: `595.91.07`
  - `vbios_version`: `96.00.D0.00.03`
  - `secboot`: `True` | `dbgstat`: `disabled` | `measres`: `success`
  - `attestation-report`, `driver-rim`, `vbios-rim`: all `status=valid`, `ocsp=good`, `ocsp-nonce-matches=True`, `ocsp-response-valid=True`
  - `driver-rim-version-match`: `True` | `vbios-rim-version-match`: `True`
- **Verified Model Manifest (`Qwen/Qwen2.5-7B-Instruct`, HF commit `a09a35458c702b33eeacc393d103063234e8bc28`):**
  - `model_id`: `sha256:4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7`
  - `runtime_id`: `0x759d4078cad22530c4e1b115fd10f10c91a26d9e0fa73c754fd2592f606dccf4`
  - Loaded via `verified_loader.py` from read-only `/model-snapshot` into private `/dev/shm` tmpfs, privileges dropped to `10001:10001`, served offline on `127.0.0.1:8000` with prefix caching disabled.

## 2. Live End-to-End Proofs (Base Sepolia, `DeliveryChannel` `0xA54538446Add7a6cCbb62087eA9a433eA712806e`)

| Check | Result | Evidence |
|---|---|---|
| Enclave TLS SPKI & unified TDX/GPU nonce | **PASS** | Live TLS SPKI matches quote; 32-byte buyer challenge bound into both TDX `report_data` and NVIDIA SPDM report |
| Intel TDX v4 DCAP + NVIDIA H200 CC local appraisal | **PASS** | `UpToDate` (`advisories: []`) and all 8 strict NVIDIA OCSP + RIM checks `True` |
| Unfunded channel refusal | **PASS** | `HTTP 404` (`channel_not_funded`) before generation |
| Unsupported parameter refusal (`top_k=5`) | **PASS** | `HTTP 400` (`strict_settings_invalid`), zero charge |
| Tampered `model_id` commitment refusal | **PASS** | `HTTP 400` (`request_binding_mismatch`), zero charge |
| Live confidential H200 inference + signed receipt | **PASS** | Channel `0x169ff55c8e6d89fac628b72aff39408d0ddfe97c92486cb305b5a7e11d766512` (open tx `0x973a12b36fc76868d11c0762aa181f9fb8ffcbd6d98e8a302711e919b328b11c`), job `0x13ddd80edfcc01378602332db62c8ed9ea2961a73f229b0a7e9c81a94a7f1a44`, `HTTP 200`, `TIMP_H200_CONFIRMED` (`41 uncached / 9 visible`), outer EIP-712 receipt & inner `SignedExecutionStatement` verified against enclave meter |
| On-chain Base Sepolia settlement & `RecoveryData` | **PASS** | Claim tx `0x3af2546da5f2e38395888e3b44101e7fb4fcc519879e687614465be67cef9fe2` (block `72189782`, `Delivered: 23 micro-USDC`, `RecoveryData: 1234 bytes`); third-party decryption rejected (`CryptoError`) |

## 3. v2 Roadmap Note: Optimistic Settlement (`DeliveryAck`)

In v1, `DeliveryChannel.claim()` always emits the encrypted completion package (`RecoveryData`) on-chain to guarantee fair exchange (a seller cannot collect payment while withholding the completion). While no plaintext is ever posted on-chain, emitting ciphertext on every job exposes approximate length metadata, incurs calldata gas, and leaves encrypted blobs permanently on-chain.

For **v2**, introduce optimistic settlement:
- **Happy path:** After receiving the HTTP response and verifying `SignedExecutionStatement`, the buyer returns a 65-byte EIP-712 `DeliveryAck(channel, job, packageHash)`. The seller settles on-chain with the ack + receipt and **zero ciphertext on-chain**.
- **Fallback path:** If the buyer does not return a `DeliveryAck`, the seller falls back to the existing `claim()` emitting encrypted `RecoveryData` on-chain, preserving zero-trust fair exchange and buyer recovery.
