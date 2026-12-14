# Google Confidential Space H100 experiment

**A buyer verified the exact container and a fresh workload key after a CUDA calculation on one H100.** Use the `nvidia` target to reproduce the successful experiment. The earlier Ubuntu VM proved that Qwen could run. This separate test proves that a buyer can identify a measured CUDA diagnostic through Google Cloud Attestation. The subsequent [Qwen and Typo demonstration](QWEN_DEMO.md) settled a public arithmetic prompt on Base Sepolia. The [private worker qualification](PRIVATE_QUALIFICATION.md) tracks the additional protections required before using confidential conversations.

| Workload | Production Confidential Space image | Observed result |
| --- | --- | --- |
| First Debian CUDA build | 261200 | Exited before proof service startup. Underlying error unknown. |
| Instrumented Debian CUDA build | 261200 and 261100, one launch each | CUDA initialization returned 801 on both. No proof issued. |
| NVML device diagnostic | 261200 | Verified one H100 was visible and the buyer accepted the image and key. |
| NVIDIA CUDA 13.2 Ubuntu build | 261200 | The required GPU calculation passed. The buyer accepted the image and key and rejected all three altered cases. |

The diagnostic has no inference endpoint, wallet, prompt handling or settlement code. Keep it behind a private tunnel. Raw attestation tokens contain infrastructure identifiers and must stay out of logs, commits and reports.

## Why the earlier measurement was empty

Intel TDX provides runtime measurement registers. Software inside the guest has to extend a register with the events that matter to the verifier. The [Ubuntu trial](../H100_TRIAL_RESULTS.md) started Docker after boot without a measured application launcher. Its two quotes contained 48 zero bytes in RTMR3. That result said nothing about which container ran. Extending a register with a seller-supplied hash after launch would still leave the buyer without evidence that trusted startup code enforced that hash.

[Confidential Space](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/deploy-workloads) uses a hardened launcher and [Google-signed claims](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims) about the image, boot environment and GPU. The buyer trusts Google Cloud Attestation to appraise the underlying evidence. This experiment does not read RTMR3 or require it to change.

## Challenge and response

1. Before the run, the buyer obtains the expected single-platform container manifest digest from a trusted build and pins the full registry reference with that digest. The Google project is a separate policy input. Never copy the expected values from a response.
2. Both the NVIDIA and default Debian images must finish a fixed CUDA calculation successfully before starting the proof service. A separate image built with the `device` target starts the service after NVIDIA's management library (NVML) finds exactly one H100. These images have different digests. The service creates a fresh Ed25519 key pair in memory. TCP port 22 carries only this diagnostic HTTP service through Google IAP. There is no SSH server in the workload.
3. The buyer draws 32 random bytes and supplies their lowercase hexadecimal encoding to the proof endpoint. The workload asks the [local attestation service](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/connect-external-resources) for an OIDC token for the fixed audience `https://timp.invalid/gcp-cs-probe/v1`. The sole nonce is the lowercase hexadecimal SHA-256 digest of the ASCII bytes `TIMP-CS-PROBE-V1`, a single zero byte, the raw challenge and the raw 32-byte public key, in that order.
4. The service signs the exact compact token bytes with its in-memory key. The buyer checks Google's signature, token validity, audience, nonce, workload policy and the signature from the advertised key. This links a live response to a key under the measured program's control. A relay could pass the response through. The diagnostic key does not secure a subsequent inference connection.

## What Phala provides

[Phala's dstack software](https://github.com/Dstack-TEE/dstack/blob/next/docs/security/security-model.md) records a launch configuration hash, GPU policy and a hash of the boot-time NVIDIA appraisal in a measured event log. A buyer can replay the log against a verified quote, compare the configuration against a reviewed deployment and check the exact NVIDIA evidence bytes. The [earlier TIMP dstack experiment](../DSTACK_SPIKE.md) also exercised hardware-derived meter and TLS keys. That CPU gateway used an external inference backend. It cannot establish that a local H100 ran the model.

Google's signed container digest can identify a workload without a Phala account. TIMP must separately check the NVIDIA evidence, tie the protected device session to the worker and serving keys, and verify the actual model and settings. Google documents that `cc_mode` covers the driver only. A valid Google token alone cannot replace those checks.

## Build and repeat the experiment

Use the files in this directory on a build machine with Docker Buildx and crane. The test build cross-compiled from an ARM64 Mac for a Linux amd64 VM. The Dockerfile builds both executables from source. We used crane 0.20.6. The build fetches Debian compiler packages, so treat each new image digest as a new candidate for review.

To exercise the required CUDA calculation on the NVIDIA CUDA 13.2 Ubuntu base, select the `nvidia` target. The startup diagnostic checks the driver API version, persistence mode and two shared libraries. It cannot authorize a proof. The calculation must complete on one H100 and produce a score of 25 for the service to start.

```sh
docker buildx build --target nvidia --platform linux/amd64 --provenance=false -t timp-cs-local:nvidia-v1 --output type=docker,dest=../timp-cs-nvidia-v1.tar -f Dockerfile.cuda .
```

```sh
crane digest --tarball ../timp-cs-nvidia-v1.tar
```

For comparison only, the default Debian build below returned 801 on both tested releases.

```sh
docker buildx build --platform linux/amd64 --provenance=false -t timp-cs-local:cuda-v2 --output type=docker,dest=../timp-cs-final.tar -f Dockerfile.cuda .
```

```sh
crane digest --tarball ../timp-cs-final.tar
```

To isolate hardware visibility from CUDA execution, use the following separate build. Use a distinct tag and independently compute the digest of this second archive. Never enroll the device diagnostic digest for an inference workload.

```sh
docker buildx build --target device --platform linux/amd64 --provenance=false -t timp-cs-local:device-v1 --output type=docker,dest=../timp-cs-device-v1.tar -f Dockerfile.cuda .
```

```sh
crane digest --tarball ../timp-cs-device-v1.tar
```

Use the digest from crane for the manifest that crane will push from this archive. Docker's build output can report a different manifest digest because the registry client serializes the manifest again. Compare the private registry digest with the local crane digest before launch. The SHA-256 of the tar archive and the Docker image configuration ID are different identifiers.

Follow the [Google H100 deployment instructions](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/deploy-workloads) with the production Confidential Space image, Secure Boot, TDX, one Spot H100, driver installation enabled, an absolute termination time, deletion on termination and auto-delete disks. Use a dedicated keyless service account with the Confidential Computing Workload User role on the project and Artifact Registry Reader on the private repository. Allow only IAP ingress to TCP 22. Keep command and environment overrides and project SSH keys disabled. This synthetic diagnostic permits serial log redirection so startup failures can be identified by stage. Do not carry this logging policy into an inference image.

Forward the IAP tunnel to the verifier's loopback port 23491. Set PROJECT to the approved project ID, IMAGE to the full private registry reference including the digest and DIGEST to the expected sha256-prefixed manifest digest. Run the buyer with the protocol's Python dependencies.

```sh
python verify.py --url http://127.0.0.1:23491 --project "$PROJECT" --image "$IMAGE" --digest "$DIGEST" --negative-controls
```

Stop the tunnel, remove the test VM with its auto-delete disks and check the project inventory. Revoke both temporary roles. The private image and keyless account can be retained for another test.

## Trial record for December 12, 2026

We used the production image `confidential-space-261200` with Secure Boot on a Spot `a3-highgpu-1g` in `us-central1-a`. We checked the effective network rules on the VM. Only IAP could reach TCP 22. The build machine and buyer were separate from the cloud VM. We compared the local manifest digest with the private registry value before every launch.

The first image at source revision `83ddf39` started and exited with code 1. Google reported adding GPU evidence to the attestation request. Container logs were disabled, so the cause of the exit is unknown. The VM and disks were deleted. We then added fixed diagnostic stages, checked the token audience before release, initialized the GPU result buffer and moved the Go build inside the Dockerfile.

The focused Studio tests used synthetic tokens and a simulated launcher socket. They exercised issuer and audience checks, rejection of a different signing key with the trusted key ID, expired evidence, nonces, image identity, command and environment overrides, Secure Boot, debug status, GPU count and mode. The native CUDA check without a driver exited 1. These checks cannot substitute for a live token or a protected GPU session.

The second image, built from `933a3e8`, had the registry manifest digest below. On `confidential-space-261200`, the launcher reported a successful device attestation binding and enabled the GPU ready state. The workload then reported `cuda_probe: init curesult=801`. [NVIDIA defines 801](https://docs.nvidia.com/cuda/cuda-driver-api/cuda_driver_api/group__CUDA__TYPES.html) as an unsupported operation. The failure occurred at `cuInit(0)`, before inspecting the device or submitting a kernel. This result does not identify the underlying cause. The service remained closed, so the buyer received no proof on this run.

```text
sha256:d04bd072f1fe19e9011b2d65942930847d1d54252c8f262d5d5d6d919ab2f6fc
```

We repeated the CUDA experiment on `confidential-space-261100` with the exact same workload digest. It also returned 801 at initialization. Both production images loaded driver 595.58.03. The [Ubuntu run](../H100_TRIAL_RESULTS.md) used driver 580.196.07, a different OS and a different container, so that comparison does not isolate a driver regression.

We then built the separate NVML device diagnostic from `6abeb2b` and launched it on `confidential-space-261200`. Its local and private registry digests matched.

```text
sha256:f3ba7254d35ca508ffef5802d41355486fe6bc79b060b05905f2dc330a99af7f
```

The Studio buyer verified Google's signature, the expected project, the exact image reference and digest above, Secure Boot, a usable non-debug Confidential Space image, Intel TDX, a single H100, driver CC mode ON and single GPU passthrough. It verified the nonce derived from its new challenge and the workload public key, then verified the workload signature over the same token. Three local changes to that live proof or its expected inputs were rejected.

| Change | Expected and observed rejection |
| --- | --- |
| Change one bit of the buyer challenge | Nonce mismatch |
| Change the approved image reference and digest together | Image digest mismatch |
| Change one bit of the workload public key | Nonce mismatch |

The image's entrypoint requires NVML to identify exactly one H100 before the service starts. That check exercises device discovery, not GPU computation. Google appraised the hardware evidence. The buyer did not independently verify a fresh NVIDIA report from this specific process. No raw token or customer data was retained in this report.

### NVIDIA CUDA image comparison

The last configuration used the pinned NVIDIA CUDA 13.2.0 Ubuntu 24.04 base and `confidential-space-261200`. The build included the CUDA runtime and OpenSSL. We compared the binaries extracted from the two CUDA images. The GPU calculation and Go service each matched their counterpart byte for byte. The NVIDIA variant added an independent startup diagnostic and changed the base system and library search path. The difference in behavior does not isolate which individual library caused it.

| Artifact | SHA-256 |
| --- | --- |
| NVIDIA workload manifest from `4f9531d` | `c0e30e7e2be6e12b336542ca3f4ae5bccf52c27b55ac363208fbea3af481b982` |
| CUDA calculation executable | `87c030b37e10d87d9102a0f22a604fb8e69ad9148490af22433a4d11303b04ae` |
| Proof server executable | `e7d4bf144879f7acd59fb2f56dfb2cb82852735f10dd0a80a37add2282ec1843` |

**Live result.** The NVIDIA container reported CUDA driver API version 13020 and found both `libcudart.so.13` and `libcrypto.so.3`. The host launcher reported starting the persistence daemon, but the NVML persistence query returned disabled. We did not determine why those observations differed. Do not treat persistence across requests or restarts as established.

The measured entrypoint runs the [CUDA check](cuda/cuda_probe.c) before starting the proof server. It checks for one H100, initializes the output to −1, launches a kernel to calculate the dot product of (1, 2, 3, 4) and (2, −1, 3, 4), synchronizes and requires exactly 25. There is no CPU fallback. The successful response from this pinned image is evidence that the check passed at startup. The token itself contains no signed numerical calculation result.

The Mac Studio verifier accepted the Google signature, expected image and project, production TDX and GPU claims, fresh nonce and Ed25519 signature. It rejected the same three changes listed above. The proof is for startup and key possession. It does not bind an individual application request to the GPU.

## Next qualification step

Use the NVIDIA runtime as the starting point for the [verified loader](../verified_loader.py). Pin the exact Qwen snapshot and vLLM runtime, protect the loaded files against mutation, and bind the verified workload to the buyer's encrypted connection, meter and execution key. Require independent NVIDIA verification tied to that worker and a receipt for the requested model and the settings actually used. Test restart, invalid evidence, cross-buyer isolation, outbound access and plaintext retention before accepting private prompts. Keep this diagnostic outside the production buyer trust policy.

## Cleanup and cost

All five Confidential Space VMs and their auto-delete disks were removed. The final inventory showed no instances, disks or reserved IP addresses in the dedicated project. We verified that the temporary project and repository grants had been removed. The private repository retains four image versions, and the keyless service account remains available for later tests.

The five intervals from VM creation to confirmed deletion totaled about 17 minutes. At the observed [Spot rate](https://cloud.google.com/spot-vms/pricing?hl=en) of $6.59 per hour and [confidential computing surcharge](https://cloud.google.com/confidential-computing/confidential-vm/pricing) of $0.44 per hour, the compute estimate is about $2 for this series. This estimate excludes the earlier Ubuntu trial, ancillary costs and any retained storage. It is not a billing statement.
