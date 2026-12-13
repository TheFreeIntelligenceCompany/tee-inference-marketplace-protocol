# Single H100 trial on December 12, 2026

**Isolated inference worked. Buyer verification of the running workload remains unproven.** A single confidential H100 served synthetic Qwen requests before and after an engine restart. A separate verifier accepted the Intel and NVIDIA evidence for fresh challenges. Neither report identifies the specific model, engine or request that produced an answer.

## What ran

- Google Compute Engine Spot `a3-highgpu-1g` in `us-central1-a`, Ubuntu 24.04 image `ubuntu-2404-noble-amd64-v20261210`, kernel `7.0.0-1021-gcp`, Intel TDX and one NVIDIA H100 80 GB. The driver reported version 580.196.07, confidential mode on, developer mode off and persistence enabled.
- The [Qwen2.5-7B-Instruct candidate](../conformance/qwen-7b-candidate.json) at revision `a09a35458c702b33eeacc393d103063234e8bc28`. The Mac Studio streamed 15,242,788,168 bytes. All 11 file sizes and SHA-256 digests matched, including four weight shards. The guest checked its own separate downloads against the same manifest.
- The [trial launcher](verified_loader.py) and [Dockerfile](Dockerfile.h100-trial) from the source recorded in `b5c1ceb3ecbe3ebeefe3594323734727eeaaba46`. The local Linux amd64 image had ID `sha256:5890c0953185fd741d5115e485fc4665314e1042f70f11b03d86c8c58c8b565e`. This was a local build with vLLM 0.8.5. We did not publish it or certify a registry digest.
- The container ran with networking disabled, no published ports, no Docker log driver, a read-only root and a read-only source mount. After verifying and copying the files to private memory, the launcher dropped privileges. We observed a root-owned staged directory with mode 0555 and 11 files, UID 10001, no effective capabilities, no new privileges and only the loopback interface. The guest itself retained operator access through Google IAP and outbound connectivity for setup.

## Observations

The first two startup attempts loaded the weights and then failed to import a compiled library from the non-executable temporary directory. vLLM placed its own Triton cache under `/tmp/.cache/vllm`. Setting `VLLM_CACHE_ROOT` to `/run/timp-compiler/vllm` directed compilation to the existing private executable memory mount. The general temporary directory stayed non-executable.

Each row below represents one start of the corrected container on the same VM. Readiness is elapsed time from Docker's start timestamp until an in-container probe observed the expected model on `/v1/models`. The probe checked about once per second. Response timings include reading the complete reply or stream, with one request of each type per start. Both used a synthetic chat request, temperature 0 and a 12-token limit. Four requests are insufficient to estimate production performance.

| Engine start | Readiness | Standard request | Streaming request |
| --- | ---: | ---: | ---: |
| First successful start | 126.8 s | 0.294 s | 0.041 s |
| Restart on the same guest | 131.4 s | 0.290 s | 0.040 s |

All four responses returned HTTP 200 and nonempty content with a stop reason. Both streams included a final completion marker. The probes checked the returned model label. They did not inspect the engine's final sampling parameters or sign and settle the answers.

Two additional isolated launches used separate copies of the snapshot. A one-bit change to the first weight shard and a one-bit change to `tokenizer.json` each caused exit code 1 with an artifact digest mismatch before vLLM started.

## What the buyer could verify

For each capture the verifier supplied a fresh 32-byte random challenge. The guest used the challenge as the NVIDIA nonce and appended 32 zero bytes for the Intel report data. The first capture preceded engine startup. The second was during the engine restart. Both used the same guest boot.

- On the Mac Studio, Google's [TDX verifier](https://github.com/google/go-tdx-guest) at `e38a164` verified both quotes, including the expected challenges, Google host registry and project, zone and instance binding. The separate quote check used Intel collateral and revocation lists. The first quote failed validation against the second challenge.
- NVIDIA Attestation SDK 2.1.0 collected evidence on Linux amd64. The Mac Studio used local appraisal in a Linux ARM64 container with the same SDK version and the [TIMP buyer verifier](../timp/gpu_verification.py). Both captures passed. A one-bit nonce change and the first report paired with the second challenge produced NVIDIA error 504 and buyer rejection. The diagnostic derived device identity expectations from the appraisal. It did not establish an independently approved device identity.
- The guest measurements matched across the captures. In particular, RTMR3 contained 48 zero bytes in both. This Ubuntu setup supplied no RTMR3 measurement of the launcher, container image, model or configuration. Matching challenges do not establish that a specific protected GPU session served a request from that engine.

## What remains

Use a measured workload and independent device policy before relying on this design. Bind the protected device connection, worker, TLS, meter and execution keys to the verified workload and challenge. Then check the parameters actually used by the engine and verify signed delivery and recovery through the full TIMP path. The isolated engine had no TIMP provider, production traffic, funded channel or keeper. The trial did not establish privacy against the operator, cross-buyer GPU isolation or resistance to side channels.

The VM and its three auto-delete disks were removed after testing. The project inventory then showed zero VM instances, persistent disks and reserved IP addresses. Raw hardware reports and identifiers are excluded from this document.
