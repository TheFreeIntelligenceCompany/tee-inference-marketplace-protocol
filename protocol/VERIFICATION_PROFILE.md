# TIMP confidential inference prototypes

The existing Base Sepolia registry describes a CPU gateway. It does not qualify the model execution path. Keep private prompts off the experimental profile. Use synthetic inputs until a specific deployment has passed hardware and privacy qualification.

These components exercise independent parts of the [review plan](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/49bfb1784e41d54c6b034d38b18a8354c33ecf21/docs/artifacts/confidential-inference-review/TIMP-review.md). The existing wallet and provider do not automatically issue the new execution record. A successful settlement or TLS connection does not establish model identity.

## Independently checking a model

Obtain an approved repository revision independently of the seller. Materialize a local snapshot containing regular files, including the weight shards and index, tokenizer, template and generation defaults. The command below runs from the protocol directory using the project's Python environment. Supply a full commit ID, a local model directory and a separately approved SHA-256 model identifier with the sha256 prefix.

```sh
python -m timp.model_manifest "$MODEL_SNAPSHOT" \
  --revision "$MODEL_REVISION" --quantization none \
  --expected-model-id "$EXPECTED_MODEL_ID"
```

Omit the expected ID only when deriving a candidate identity from an independent source. The revision is a provenance label. The command hashes the local files and does not contact the publisher to authenticate the label. A match describes the snapshot at verification time. Establishing that the running engine consumed those bytes requires a measured launcher with an immutable source throughout loading and use. A mutable model cache does not satisfy this requirement.

The descriptor format follows the research implementation in [D/identity.mjs](../D/identity.mjs). Synthetic mode exists for reference vectors only. This prototype targets indexed safetensors snapshots. It does not support arbitrary custom model code.

## Hardware evidence

For an entry requiring GPU verification, the buyer must have an authenticated TDX verifier and an independently approved GPU policy. The proposed registry field `gpu_policy` specifies `ueid`, `hwmodel`, `driver_version` and `vbios_version`. An untrusted seller cannot establish the reference values. Review those values before trusting a signed registry. The verifier uses the buyer's local `nvattest` binary to appraise raw evidence. Reported success flags from the seller do not suffice.

The experimental seller option `TIMP_NVATTEST_VERIFIER=local-pinned` uses `TIMP_GPU_POLICY_JSON` with the same four public reference fields for its own check. Keep GPU evidence collection and the mandatory startup check enabled. A seller's local check cannot replace buyer verification. Transporting the evidence and sharing a challenge do not prove which physical device executed a job. This still needs an observed protected device connection, worker association and a measured workload.

The NVIDIA command and claim formats require confirmation on the target hardware. Tests with mocked command output cover rejection and parsing only. Do not relax the verifier if a particular release emits a different schema. Capture the version and sanitized example first, then add a tested version-specific parser.

## Effective settings and evidence

The opt-in provider setting `strict_settings=True` validates the supported request subset and disallows lowering a requested output limit without a new agreement. The check reaches the request passed to the backend. A separate measured engine adapter must confirm what vLLM actually applied. The default provider keeps the legacy behavior.

The offline execution record in [execution_evidence.py](timp/execution_evidence.py) uses the original salted request commitment and four independently approved identities for the model, runtime, effective settings and buyer policy. The buyer must retain these expectations together with the channel, job, workload generation, attestation reference and approved execution signer. Never derive the expected signer from the recovered record alone.

The workload signs the result and usage inside the encrypted delivery. The existing meter signs the outer job, counters, ciphertext hash and release hash. On recovery the buyer must check canonical events, validate the encrypted package and charge, decrypt it, and verify the inner signature and prior context. Keep settlement status separate from execution verification. A rejected inner signature does not undo an on-chain payment.

## Qualification still required

1. Capture fresh TDX, GPU and worker evidence on the same confidential H100 with a synthetic request. Establish the actual device connection and the identities of the measured keys.
2. Reproduce the guest and workload, verify the effective configuration and block unapproved outbound traffic. Exercise the immutable model loader, final engine settings, private logging and cross-buyer isolation.
3. Bind fresh evidence to real jobs across all clients, streaming, retries and recovery. Verify key rotation, interruption, cancellation and post-restart behavior. Check that no private data reaches the seller, keeper or public recovery metadata.
4. Run the hardware acceptance cases and obtain independent review before qualifying this deployment. Larger GPU topologies need separate evidence.
