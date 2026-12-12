# TIMP confidential inference prototypes

The existing Base Sepolia registry describes a CPU gateway. It does not qualify the model execution path. Keep private prompts off the experimental profile. Use synthetic inputs until a specific deployment has passed hardware and privacy qualification.

These components exercise independent parts of the [review plan](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/49bfb1784e41d54c6b034d38b18a8354c33ecf21/docs/artifacts/confidential-inference-review/TIMP-review.md). The existing wallet and provider do not automatically issue the new execution record. A successful settlement or TLS connection does not establish model identity.

## Independently checking a model

Obtain an approved repository revision independently of the seller. The [first reference candidate](conformance/qwen-7b-candidate.json) uses [Qwen2.5-7B-Instruct at a pinned revision](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/tree/a09a35458c702b33eeacc393d103063234e8bc28). The two commands below derive the identity independently from local Git objects. They hash ordinary files and take each weight shard's expected SHA-256 and size from its Git LFS pointer. They do not fetch or inspect the actual weight bytes.

Run from the protocol directory in the project's Python environment with a local clone containing the exact commit. Use Node 24 for the second check, which is specific to the pinned Qwen candidate.

```sh
MODEL_REVISION=a09a35458c702b33eeacc393d103063234e8bc28
python -m timp.hf_manifest "$MODEL_GIT_REPO" \
  --revision "$MODEL_REVISION" --quantization none
node conformance/check_qwen_candidate.mjs "$MODEL_GIT_REPO"
```

Then materialize a local snapshot containing regular files, including the weight shards and index, tokenizer, template and generation defaults. Supply the independently approved SHA-256 model identifier with the sha256 prefix.

```sh
python -m timp.model_manifest "$MODEL_SNAPSHOT" \
  --revision "$MODEL_REVISION" --quantization none \
  --expected-model-id "$EXPECTED_MODEL_ID"
```

Omit the expected ID only when deriving a candidate identity from an independent source. The revision is a provenance label. The command hashes the local files and does not contact the publisher to authenticate the label. A match describes the snapshot at verification time. Establishing that the running engine consumed those bytes requires a measured launcher with an immutable source throughout loading and use. A mutable model cache does not satisfy this requirement.

The descriptor format follows the research implementation in [D/identity.mjs](../D/identity.mjs). Synthetic mode exists for reference vectors only. This prototype targets indexed safetensors snapshots. It does not support arbitrary custom model code.

## Hardware evidence

For an entry requiring GPU verification, the buyer must have an authenticated TDX verifier and an independently approved GPU policy. The proposed registry field `gpu_policy` specifies `ueid`, `hwmodel`, `driver_version` and `vbios_version`. An untrusted seller cannot establish the reference values. Review those values before trusting a signed registry. The verifier uses the buyer's local `nvattest` binary to appraise raw evidence. Reported success flags from the seller do not suffice.

The experimental check applies to GPU-required registry entries used by `TimpClient`. A display name such as `gpu_model` cannot replace the signed device identity. The prototype does not persist the buyer's full policy with each voucher. Keep the same independently approved registry throughout a job, including retries. Do not assume that a bare endpoint, a direct wallet call or a different client inherits these checks.

The experimental seller option `TIMP_NVATTEST_VERIFIER=local-pinned` uses `TIMP_GPU_POLICY_JSON` with the same four public reference fields for its own check. Keep GPU evidence collection and the mandatory startup check enabled. A seller's local check cannot replace buyer verification. Transporting the evidence and sharing a challenge do not prove which physical device executed a job. This still needs an observed protected device connection, worker association and a measured workload.

The NVIDIA command and claim formats require confirmation on the target hardware. Tests with mocked command output cover rejection and parsing only. Do not relax the verifier if a particular release emits a different schema. Capture the version and sanitized example first, then add a tested version-specific parser.

### First confidential H100 trial

Use an isolated test environment with synthetic inputs and no funded channel. Record the approved host, duration, spending cap, stop condition and operator responsible for teardown before provisioning. A CPU gateway that forwards to another inference service cannot substitute for this trial.

1. Start from the [GPU template](enclave/docker-compose.gpu-tdx.yml). The stock [provider image](enclave/Dockerfile) omits `nvattest` and the template omits the two local verification settings. Build a candidate image containing a pinned verifier. Supply `TIMP_NVATTEST_VERIFIER` and `TIMP_GPU_POLICY_JSON` inside the provider service. Record image digests and exact software versions. Never publish expanded environment files, RPC credentials, outbox tokens or raw logs.
2. Account for every input to both containers. Compare the resolved configuration against the measured boot log and the quote. Record the guest image, MRTD, RTMRs, device allocation, cache and log controls, local upstream and allowed outbound destinations. Mark unmeasured values as unresolved. The stock mutable HF cache and floating revision cannot qualify.
3. Use a separate buyer machine to issue a fresh challenge. Check the live TLS key, meter, CPU evidence, then the NVIDIA evidence for exactly one device. Require independent evidence connecting the protected GPU session to the worker. Record which links are missing. Keep the profile unqualified if any are missing.
4. Record time to readiness and first synthetic response. Capture the settings the engine applied. Repeat with a new challenge after restarting the workload. Check that old evidence is rejected, cached state stays isolated across buyers and synthetic markers do not survive in operator-visible files or logs.
5. Stop at the approved limit regardless of test status. Have the authorized operator confirm the end of billing. Report each case against the [acceptance matrix](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/tree/8c92842422bf97fca6717b16925495bf82de1bdd/protocol/conformance/qualification) with the tested revision, deployment profile and sanitized evidence.

## Effective settings and evidence

The opt-in provider setting `strict_settings=True` validates the supported request subset and disallows lowering a requested output limit without a new agreement. The check reaches the request passed to the backend. A separate measured engine adapter must confirm what vLLM actually applied. The default provider keeps the legacy behavior.

The offline execution record in [execution_evidence.py](timp/execution_evidence.py) uses the original salted request commitment and four independently approved identities for the model, runtime, effective settings and buyer policy. The buyer must retain these expectations together with the channel, job, workload generation, attestation reference and approved execution signer. Never derive the expected signer from the recovered record alone.

The workload signs the result and usage inside the encrypted delivery. The existing meter signs the outer job, counters, ciphertext hash and release hash. On recovery the buyer must check canonical events, validate the encrypted package and charge, decrypt it, and verify the inner signature and prior context. Keep settlement status separate from execution verification. A rejected inner signature does not undo an on-chain payment.

The settlement events expose the total charge. Different combinations of token counts can cost the same amount. Checking the exact counters requires the corresponding signed receipt, which the direct and batch test transactions include in their input. A buyer with only the events can recover the delivery but cannot infer those counters from the amount alone.

## Qualification still required

1. Capture fresh TDX, GPU and worker evidence on the same confidential H100 with a synthetic request. Establish the actual device connection and the identities of the measured keys.
2. Reproduce the guest and workload, verify the effective configuration and block unapproved outbound traffic. Exercise the immutable model loader, final engine settings, private logging and cross-buyer isolation.
3. Bind fresh evidence to real jobs across all clients, streaming, retries and recovery. Verify key rotation, interruption, cancellation and post-restart behavior. Check that no private data reaches the seller, keeper or public recovery metadata.
4. Run the hardware acceptance cases and obtain independent review before qualifying this deployment. Larger GPU topologies need separate evidence.
