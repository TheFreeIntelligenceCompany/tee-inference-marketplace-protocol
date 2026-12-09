# GPUs for DeepSeek V4.1 Flash

## Which machine to request

For one confidential replica, request a **single-node Intel TDX VM with four B200s** on an attested, protected fabric. NVIDIA lists a four-GPU vLLM profile for the October 17 checkpoint and a separate four-GPU experimental SGLang recipe. Four ranks give a useful test of model sharding, claims from every device and the interconnect. **Two B300 SXM6-AC GPUs** are a smaller alternative for the October checkpoint's specific vLLM profile. Obtain the exact runtime, available guest HBM, protected topology and evidence format from the provider before reserving. The published model profiles establish ordinary inference feasibility. Their confidential operation and performance remain experiments. [NVIDIA NIM 2.1.6 support matrix](https://docs.nvidia.com/nim/large-language-models/2.1.6/reference/support-matrix) · [NVIDIA confidential configurations](https://docs.nvidia.com/confidential-computing/containers/v1.1.0/supported-platforms)

| Experiment | Hardware and runtime evidence | Constraint that affects the decision |
| --- | --- | --- |
| Small TEE bring-up | Google Cloud A3 High, one H100, Intel TDX | Use a small model to validate CPU and GPU evidence. This VM size cannot hold the original Flash checkpoint in GPU memory. |
| Full Flash-1017 on fewer GPUs | 2 × B300 SXM6-AC, FP8, TP2, NVIDIA vLLM profile starting `6f594572` | Confirm that the VM can expose two protected ranks in one supported partition. |
| Full Flash-1017 on Blackwell | 4 × B200, FP8, TP4, vLLM profile `8f128cda`; SGLang also lists TP4/EP4 | Confirm host RAM for Engram placement, measured image, collective transport and switch coverage. |
| Full Flash-1017 on Hopper | 4 × H200, FP8, vLLM TP4 profile `451a05e3`; 8 × H200 for the separate SGLang profile | Same model, different runtime requirements. Confirm protected PCIe data path and fabric threat assumptions separately. |
| Existing H100 capacity | 8 × H100 80 GB, FP8, vLLM TP8 profile `2a66fc65` | A rental with eight ordinary H100s establishes only the conventional baseline. Protected PCIe and fabric exposure depend on the deployment. |
| Original September model with CPU offload | vLLM documents one GB300 DGX Station with 252 GB HBM and 496 GB host memory | Recipe places Engram tables and expert weights in host memory. Useful for ordinary development. Host access, offload latency and CPU attestation matter for a confidential trial. |

The October profiles above are versioned in the NVIDIA matrix. The GB300 Station measurement belongs to the original checkpoint and the vLLM authors' environment. An eight-B200 deployment can run two four-GPU workers or separate prefill and decode. Record the layout when comparing throughput. [NVIDIA NIM profiles](https://docs.nvidia.com/nim/large-language-models/2.1.6/reference/support-matrix) · [vLLM model recipe](https://recipes.vllm.ai/deepseek-ai/DeepSeek-V4.1-Flash) · [NVIDIA Dynamo serving layouts](https://docs.nvidia.com/dynamo/v1.7.0/recipes/deepseek-v4-1-flash)

## What we measured remotely

We read metadata for all 48 Safetensors shards in each of the original and October 17 releases. Their totals match at **510,296,708,312 bytes** per release, about **475.25 GiB**. Each shard name was cross-checked against the pinned tensor index. The manifest records the digest reported by the publishing service. We did not fetch or independently hash half a terabyte of tensors. Run `python3 hardware/weights.py` to reproduce the inventory. [Pinned results](checkpoints.json) · [Original model](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash/tree/314113f8a7dadb388215396ba5fbee2c610a04d6) · [October checkpoint](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017/tree/08c8657f02291e11b6f6b63e0e16014f8e748518)

The 552B backbone, 196B Engram table and sparse activation explain why active parameters per token are misleading for procurement. Disk bytes alone also miss runtime repacking, replicated layers, workspaces, allocator reservations and concurrent KV caches. The paper gives 890 bytes/token for its compressed global KV representation. At 1,048,576 tokens that is approximately 0.87 GiB per sequence for that component alone. Pin the loader's host placement and budget for download and conversion. The Dynamo configuration requests 512 GiB of host memory per four-GPU worker, a 200 GiB shared-memory volume and separate model storage. [DeepSeek model card](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash) · [Dynamo prerequisites](https://docs.nvidia.com/dynamo/v1.7.0/recipes/deepseek-v4-1-flash)

## Where to obtain access

| Route | How to obtain it | Best first use |
| --- | --- | --- |
| Google Cloud | In a billing-enabled project request regional preemptible H100 quota for the target provisioning model, select a supported zone, create `a3-highgpu-1g` with TDX using Spot or Flex-start and enable GPU confidential mode. For HGX B200 or GB300 NVL72, contact the Google account team for eligibility. | One-H100 verifier bring-up, followed by a separately approved multi-GPU experiment. [GPU VM guide](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/create-a-confidential-vm-instance-with-gpu) · [Quota types](https://docs.cloud.google.com/confidential-computing/confidential-vm/quotas) |
| Confidential AI | Request a quote or reservation via the provider's pricing page. As listed November 30, B200 capacity is by request at $6.50/GPU-hour. B300 is listed at $7.50/GPU-hour with a 7–365 day reservation and advance invoicing. Four B200s would be $26/hour at list price. Two B300s for seven days would be $2,520 if that exact allocation is offered. | Ask for single-node TDX with raw CPU/GPU/switch evidence and encrypted NVLink. Confirm allocation granularity, duration and total quote. The price list is vendor evidence of an offering, not a stock reservation. [Provider pricing and terms](https://confidential.ai/pricing) |
| Microsoft Azure | Request NCCadsH100v5 regional quota in a paid subscription, choose a supported confidential guest image and use AMD SEV-SNP plus NVIDIA H100 verification. | Alternate CPU trust root. The Phase A Intel quote checker needs an independent SNP verifier for this route. [Azure confidential GPU options](https://learn.microsoft.com/en-us/azure/confidential-computing/gpu-options) |

Request a conventional control on the same GPU and interconnect, with matched driver, firmware, runtime and model. Require raw evidence for each rank, measured loader, protected fabric status, and a channel binding to the actual service. Start with short prompts, then sweep context and concurrency up to the desired workload. Record per-rank peak HBM, host RAM, prefill and decode throughput, time to first token, inter-token gaps, p95 latency, failed requests, batching and the full node rental cost. A commercial break-even point requires measured billable token throughput under both modes. This research used public sources and local tests. It incurred no cloud charges.

## Live public evidence obtained without renting GPUs

On December 9, the NEAR attestation API returned **three worker bundles labeled DeepSeek-V4.1-Flash-1017**, using a newly generated 32-byte challenge. The buyer-side DCAP verifier independently fetched Intel collateral, accepted all three CPU quotes with current TCB status and no advisories, checked that debug was off, and verified the signing-key/challenge concatenation inside REPORTDATA. NVIDIA `nvattest 2.1.0` running in local-verifier mode accepted eight distinct device identities per bundle, reporting secure boot, debug disabled, a valid report signature and successful measurements. Raw evidence travels through the provider. Appraisal runs against vendor trust roots on the verifier side. [Observed results](public-result.json) · [Verification client](public_evidence.py) · [NEAR API protocol](https://github.com/nearai/nearai/blob/main/docs/cloud/verification.md)

The three quotes bind the **same service signing key**. The model label and the CPU/GPU evidence sharing a nonce do not establish which code loaded a particular weight shard or which rank served a request. No pinned workload appraisal, switch evidence, independently verified host-device pairing or production settlement key was supplied to this experiment. A synthetic completion request without credentials returned HTTP 401. There was no live inference sample or matched non-confidential control. This is stronger evidence for device appraisal than for model identity.

The [curated archive](public-sample.json.gz) holds the three CPU quotes, public collateral, challenge, public key and raw per-device evidence. It omits unrelated provider metadata. The replay test checks CPU signatures at the observation time and the hashes of the exact GPU input. For a fresh production result, install the pinned A dependencies and supply the Linux NVIDIA verifier. Omitting the optional verifier runs CPU validation and records raw GPU evidence for later appraisal.

```sh
uv run --python 3.12 --with-requirements A/requirements.txt python -m unittest discover -s hardware -v
uv run --python 3.12 --with-requirements A/requirements.txt python hardware/public_evidence.py .cache/fresh-hardware --nvattest /usr/bin/nvattest
```

To repeat the GPU verification on the supplied sample, decompress the archive, serialize the `gpu-0.json` array to a file, and use the nonce recorded in the results.

```sh
python3 -c 'import gzip,json; data=json.load(gzip.open("hardware/public-sample.json.gz","rt")); print(json.dumps(data["gpu-0.json"]))' > /tmp/timp-gpu-evidence.json
nonce="$(python3 -c 'import json; print(json.load(open("hardware/public-result.json"))["nonce"])')"
nvattest attest --device gpu --verifier local --gpu-evidence-source file \
  --gpu-evidence-file /tmp/timp-gpu-evidence.json --nonce "$nonce" --format json
```

NVIDIA's local verifier uses current reference measurements and revocation information. A later historical replay can therefore reach a different policy result. [NVIDIA Attestation Suite](https://github.com/NVIDIA/attestation-sdk)

## Commercial benchmark target

At the posted B200 rental of $26/hour for four devices, an output-only service charging $1.20 per million output tokens would need to **sell about 6,019 output tokens/second averaged over the entire rental** to cover the GPUs alone. At 50% occupied time, the active workload would have to deliver roughly 12,037 tokens/second. Two B300s at $15/hour give corresponding targets of 3,472 and 6,944. These are break-even targets derived from the quoted GPU and output rates. They are not observed model performance. Input and cache revenue, host/storage costs, reservation length, unsold capacity and settlement fees change the decision. Use concurrent, paid, successfully delivered throughput for the comparison. [Vendor price assumptions](https://confidential.ai/pricing) · [Paired benchmark](../A/A5-performance.md)
