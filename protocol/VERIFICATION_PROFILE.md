# TIMP confidential inference prototypes

The existing Base Sepolia registry describes a CPU gateway. It does not qualify the model execution path. Keep private prompts off the experimental profile. Use synthetic inputs until a specific deployment has passed hardware and privacy qualification.

The [trial 41 H100 baseline](enclave/gcp_cs_probe/private-trial-41.json) verified two live sessions on the restricted controller without a purchase. Its [candidate record](enclave/gcp_cs_probe/private-candidate-41.json) counts two hardware passes, 15 software-only results, six blocked cases and 26 untested cases. The [observed channels](enclave/gcp_cs_probe/PRIVATE_CHANNELS.md) remain insufficient to admit customer conversations.

The [private qualification report](enclave/gcp_cs_probe/PRIVATE_QUALIFICATION.md) describes an experimental worker serving Qwen on one confidential H100 in Google Confidential Space. Fifteen earlier synthetic purchases settled on Base Sepolia across ten trials. The [latest tool order](enclave/gcp_cs_probe/private-trial-39.json) verified a synthetic argument without executing the tool. The [latest Typo order](enclave/gcp_cs_probe/private-trial-38.json) required a signed match to the observed VM before funding or disclosure. It used separate collector and keeper outboxes and a 16,384-byte encrypted delivery. The monitoring policy accepted the sampled export. In the [preceding stream](enclave/gcp_cs_probe/private-trial-37.json), it rejected an export with unexpected connection location labels after the private interval. All four serial consoles were unchanged between the post-attestation baseline and the end of the purchase. Buyers appraised the measured runtime, pinned model and fresh GPU evidence before funding and verified each signed execution statement, encrypted delivery and settlement. The [run record](enclave/gcp_cs_probe/private-acceptance.json) scores these trials against the [49-case acceptance matrix](conformance/qualification/acceptance_cases.csv). It reports 37 cases with hardware evidence, seven with software evidence only, three with test-chain evidence without a fresh hardware test and two blocked. The [debug refusal](enclave/gcp_cs_probe/private-trial-36.json) used a separate, non-serving image. The records span several revisions and profiles and do not form a single qualifying run. The standard provider remains unqualified for private requests.

The [public settlement vectors](conformance/qualification/private-vectors.json) reproduce the buyer, seller and keeper checks offline. The report's [proprietary optimizations section](enclave/gcp_cs_probe/PRIVATE_QUALIFICATION.md#providers-with-proprietary-optimizations) describes a proposed review policy. The trial has no third-party runtime approval service.

These components exercise the [review plan](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/49bfb1784e41d54c6b034d38b18a8354c33ecf21/docs/artifacts/confidential-inference-review/TIMP-review.md). An earlier public experiment's [Qwen order and evidence](enclave/gcp_cs_probe/QWEN_DEMO.md) connected measured workload identity, independent NVIDIA appraisal, model and settings checks, and paid Base Sepolia recovery in a single trial. The standard provider still limits that record to the local synthetic profile. The experimental H100 worker has a separate entry point.

In an earlier [single-H100 trial](enclave/H100_TRIAL_RESULTS.md), the isolated Qwen engine handled standard and streaming requests before and after restart. The independent verifier accepted fresh hardware reports. Both quotes contained an all-zero RTMR3. That trial could not identify the application using RTMR3 or independently link the GPU to the worker's keys.

In a separate earlier [Google Confidential Space diagnostic](enclave/gcp_cs_probe/README.md), a buyer verified Google's signature over the expected NVIDIA-based container digest and a challenge tied to its signing key. The image required an H100 CUDA calculation to pass before serving a proof. The verifier rejected a changed challenge, image digest and public key. This was a startup diagnostic. It did not run Qwen or attest a buyer request. Combining these two trials into a claim of verified private inference would be incorrect.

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

To require GPU appraisal for every inference request made with the packaged client, set `require_gpu_attestation=True` on `TimpConfig` or the SDK's `OpenAI` constructor. Supply a buyer-approved registry and a cryptographic TDX verifier. Pin the signer for a registry file or URL. If you supply an existing client to the SDK, enable this setting on that client as well. Automatic selection and retries use only GPU-required entries for the model, chain and contract. A nonempty configured provider list further restricts automatic selection. An explicit per-request URL must match an eligible registry entry and use HTTPS. Missing prerequisites stop the request before channel funding. The option defaults to false for compatibility. A registry entry that requires GPU appraisal continues to require it even with the global option off.

This option checks evidence for the selected GPU policy. It does not add the private Qwen worker's model, settings, encryption or execution-receipt guarantees to the packaged provider. The caller must supply a real TDX verifier. A callback that unconditionally returns success defeats that check.

The experimental check applies to GPU-required registry entries used by `TimpClient`. A display name such as `gpu_model` cannot replace the signed device identity. For new requests with a GPU requirement, the buyer binds its local retry record to a digest of the selected channel and registry policy. Reusing that idempotency key requires the same request and policy, including after a wallet restart. This protects a pending job from being silently retried under weaker policy. The digest cannot reconstruct historical policy or vendor evidence. Preserve the independently approved policy separately. Older unbound records cannot establish what policy applied if the original registry is gone. Do not assume that a bare endpoint, a direct wallet call or a different client inherits these checks.

The experimental seller option `TIMP_NVATTEST_VERIFIER=local-pinned` uses `TIMP_GPU_POLICY_JSON` with the same four public reference fields for its own check. Keep GPU evidence collection and the mandatory startup check enabled. A seller's local check cannot replace buyer verification. Transporting the evidence and sharing a challenge do not prove which physical device executed a job. This still needs an observed protected device connection, worker association and a measured workload.

The [archived NVIDIA diagnostic](tests/test_archived_nvidia.py) exercised the local CLI with a single public, historical report using `nvattest` 2.1.0.1795211591 on Linux ARM64. The verifier accepted its recorded challenge and rejected a one-bit change. The diagnostic derives transient policy values from that same report, so it checks compatibility only. It makes no claim about a live worker, a fresh challenge or independent approval.

Run this optional check from the repository root in a separate Linux test environment with the reviewed NVIDIA CLI and access to vendor certificate status and reference measurements. It does not need an attached GPU. Vendor collateral status may change. Inspect the [NVIDIA SDK return codes](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/api/group__return__codes.html) before qualifying a different SDK release.

```sh
TIMP_TEST_ARCHIVED_NV=1 python3 protocol/tests/test_archived_nvidia.py -v
```

Confirm the actual evidence format, device assignment and verifier version on the target host. Record discrepancies and sanitized examples before adding support for any new format.

### First confidential H100 trial

Use an isolated test environment with synthetic inputs and no funded channel. Record the approved host, duration, spending cap, stop condition and operator responsible for teardown before provisioning. A CPU gateway that forwards to another inference service cannot substitute for this trial.

First use the [isolated engine trial](enclave/H100_ENGINE_TRIAL.md) to check model staging and offline loading. Its private network has no provider. The integrated trial below requires a separate reviewed provider connection and egress controls.

1. Start from the [GPU template](enclave/docker-compose.gpu-tdx.yml). The stock [provider image](enclave/Dockerfile) omits `nvattest` and the template omits the two local verification settings. Build a candidate image containing a pinned verifier. Supply `TIMP_NVATTEST_VERIFIER` and `TIMP_GPU_POLICY_JSON` inside the provider service. Record image digests and exact software versions. Never publish expanded environment files, RPC credentials, outbox tokens or raw logs.
2. Account for every input to both containers. Compare the resolved configuration against the measured boot log and the quote. Record the guest image, MRTD, RTMRs, device allocation, cache and log controls, local upstream and allowed outbound destinations. Mark unmeasured values as unresolved. The stock mutable HF cache and floating revision cannot qualify.
3. Use a separate buyer machine to issue a fresh challenge. Check the live TLS key, meter, CPU evidence, then the NVIDIA evidence for exactly one device. Require independent evidence connecting the protected GPU session to the worker. Record which links are missing. Keep the profile unqualified if any are missing.
4. Record time to readiness and first synthetic response. Capture the settings the engine applied. Repeat with a new challenge after restarting the workload. Check that old evidence is rejected, cached state stays isolated across buyers and synthetic markers do not survive in operator-visible files or logs.
5. Stop at the approved limit regardless of test status. Have the authorized operator confirm the end of billing. Report each case against the [acceptance matrix](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/tree/8c92842422bf97fca6717b16925495bf82de1bdd/protocol/conformance/qualification) with the tested revision, deployment profile and sanitized evidence.

## Effective settings and evidence

The opt-in provider setting `strict_settings=True` validates the supported request subset and disallows lowering a requested output limit without a new agreement. The check reaches the request passed to the backend. A separate measured engine adapter must confirm what vLLM actually applied. The default provider keeps the legacy behavior.

The experimental execution record in [execution_evidence.py](timp/execution_evidence.py) uses the original salted request commitment and four independently approved identities for the model, runtime, effective settings and buyer policy. The buyer must retain these expectations together with the channel, job, workload generation, attestation reference and approved execution signer. Never derive the expected signer from the recovered record alone.

The workload signs the result and usage inside the encrypted delivery. The existing meter signs the outer job, counters, ciphertext hash and release hash. On recovery the buyer must check canonical events, validate the encrypted package and charge, decrypt it, and verify the inner signature and prior context. Keep settlement status separate from execution verification. A rejected inner signature does not undo an on-chain payment.

The settlement events expose the total charge. Different combinations of token counts can cost the same amount. Checking the exact counters requires the corresponding signed receipt, which the direct and batch test transactions include in their input. A buyer with only the events can recover the delivery but cannot infer those counters from the amount alone.

### Buyer records and delivery checks

The [wallet approval](timp/execution_approval.py) is available only for synthetic jobs on chain 31337 with ordinary externally owned buyer accounts. It uses the same job commitment as the provider. The approval record contains the salted request commitment, model, runtime, settings and base policy identifiers, workload generation, evidence reference and execution signer. It does not store raw requests, outputs, request salts or private keys. The caller must retain the original request and salt privately to resubmit it. Recovery needs the existing wallet database and keys.

1. Use `SyntheticApproval.from_request` with the buyer's approved inputs and a fresh private salt. Submit the resulting job ID and approval to `BuyerWallet.authorize_job` before forwarding anything to the seller. The wallet saves the approval and voucher in one SQLite transaction. An exact pending retry returns the existing signature. Changed terms, missing records and expired retries fail.
2. For an immediate reply, pass the claim envelope to `BuyerWallet.verify_synthetic_delivery` with the expected channel and job. Use only the result returned by that method. A valid outer receipt alone cannot mark a retained synthetic job delivered. The signed result, approved context and billed usage must agree. Partial and cancelled records are unsupported.
3. After a restart, use `list_synthetic_jobs` and `get_synthetic_approval` on the reopened wallet. Recover each paid package using `RecoveryReader.recover` and pass it to `BuyerWallet.verify_synthetic_recovery` with the intended channel and job. An expired authorization can still identify a payment made before expiry. This prototype retains an attestation reference only. Full historical hardware evidence and revocation checks remain necessary for live jobs.

The first synthetic authorization adds an approval table and a nullable column on vouchers in the same transaction. Existing legacy vouchers remain unmarked. A marked voucher requires its approval even through the generic delivery API. Both wallet verification methods save a SHA-256 digest of the first accepted signed statement. A different statement for that job fails even if both signatures are valid. The lower-level `verify_recovered_execution` function checks a supplied snapshot without updating the wallet. Recheck settlement after a reorganization. Remembering an answer neither establishes finality nor reverses a charge.

The [synthetic provider](timp/provider.py) calculates an upper bound on delivery size before reserving capacity or generating the answer. Its deterministic renderer supplies the exact text and finish reason. The estimate uses the canonical encoding, a fixed-size signature, maximum-width usage counters and encryption overhead. A final check enforces the 32,768-byte limit on delivery. This method is specific to the deterministic backend. A real engine needs a bound on the output it can produce, including reasoning and tool arguments.

### Reproduce the local lifecycle

Use a disposable environment with Foundry, Anvil, Python 3.12 and uv. From the repository root, build the local contracts and run the focused tests.

```sh
(cd protocol/contracts && forge build)
uv run --project protocol pytest -q \
  protocol/tests/test_synthetic_execution.py \
  protocol/tests/test_synthetic_lifecycle_anvil.py \
  protocol/tests/test_wallet_execution_approval.py \
  protocol/tests/test_execution_approval.py \
  protocol/tests/test_execution_recovery_anvil.py \
  protocol/tests/test_tenant_privacy.py
```

- The [provider profile](timp/synthetic_execution.py) requires chain 31337, strict settings, the deterministic backend and the local development meter. It rejects streaming and mandatory tool calls. The buyer derives the committed policy from its base policy, approved execution signer, workload generation and attestation reference. The provider must derive the same digest with its active signing key before admission. An ordinary provider cannot enable the profile by request or environment variable. The test chooses synthetic values for runtime, policy, attestation reference and execution key. None is a hardware measurement.
- In the [lifecycle test](tests/test_synthetic_lifecycle_anvil.py) a buyer retains its own expectations before submitting each voucher. The test first checks that an unapproved generation cannot create a claim. It discards both responses from the approved workers, and the keeper uses the reopened seller outbox to settle both jobs in one transaction. The buyer reopens its wallet, uses its retained reader key and checks two distinct execution signers. The channel meter stays the same. The test then replaces the settlement block, rejects the old evidence and verifies that repeated outbox entries do not pay twice on the replacement chain. The buyer uses the reopened wallet without separate approval files.
- The [recovery verifier](timp/execution_recovery.py) requires a buyer-controlled chain view with historical state, transaction input and receipts. Apply the intended confirmation policy in the recovery reader first. The verifier supports direct `claim` and `settleMany` transactions for externally owned buyer accounts with a unique matching job. The retained reader key must correspond to the public key funded on the channel. Contract-based buyer signatures and indirect calls are unsupported. Reorganizations after verification need a new check.
- The [tenant test](tests/test_tenant_privacy.py) checks cache separation, encrypted replay and synthetic conversation markers in selected journal files and diagnostics. It cannot establish GPU memory isolation, side-channel resistance or deletion after a guest crash.

## Qualification still required

The [frozen procedure for the guarded Qwen worker](enclave/gcp_cs_probe/private-plan-41.json) starts all 49 cases without credit. This build pins the original buyer approval through payment and separates the launcher's evidence request and public funding lookup from the controller and plaintext inference process. The [channel inventory](enclave/gcp_cs_probe/PRIVATE_CHANNELS.md) describes the remaining platform and monitoring assumptions. The [earlier retained export](enclave/gcp_cs_probe/private-trial-40-followup.json) contains unexplained network samples. A missing string in collected logs cannot establish that an operator lacked access to the plaintext.

1. Extend the [private worker binding](enclave/gcp_cs_probe/PRIVATE_QUALIFICATION.md) to the normal provider. Verify the protected connection across VM restart and rotation, including the production transport and signing keys. The trials used a sealed request and an IAP tunnel.
2. Reproduce the guest and workload, verify the effective configuration and block unapproved outbound traffic. Exercise the immutable model loader, final engine settings, private logging and cross-buyer isolation.
3. Bind fresh evidence to real jobs across all clients, streaming, retries and recovery. Verify key rotation, interruption, cancellation and post-restart behavior. Check that no private data reaches the seller, keeper or public recovery metadata.
4. Complete the [49-case matrix](conformance/qualification/acceptance_cases.csv) under an agreed hardware procedure on one revision and profile. The [current record](enclave/gcp_cs_probe/private-acceptance.json) mixes revisions and profiles, includes 10 cases supported only by software or historical chain evidence and two more cases that remain blocked, and carries no certification. Wider observation of seller-accessible systems including monitoring, an independent operator review and distinct administrative domains remain outstanding. Larger GPU topologies need separate evidence.

## Implementation status by review item

The [participant contract](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/8c92842422bf97fca6717b16925495bf82de1bdd/protocol/spec/participants.md) and [49 planned cases](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/8c92842422bf97fca6717b16925495bf82de1bdd/protocol/conformance/qualification/acceptance_cases.csv) were merged into master. No case has been certified on the target deployment. This table distinguishes available software from the evidence needed for qualification.

| Plan item | Available for review | Remaining work |
| --- | --- | --- |
| T01–T02 | [Earlier H100 trial results](enclave/H100_TRIAL_RESULTS.md) cover two captures, engine startup, streaming and restart. The [private report](enclave/gcp_cs_probe/PRIVATE_QUALIFICATION.md) adds fresh attestation across consecutive inference-child launches, without a VM reboot. | Reproduce the full deployment and bind the protected device connection to the normal provider and its signing keys. |
| T03–T05 | [Merged participant responsibilities, acceptance cases and model fixtures](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/pull/1) | Finalize interoperability rules. The [public vectors](conformance/qualification/private-vectors.json) cover valid and invalid settlement envelopes and do not establish independent implementation compatibility. |
| T06 | [Python](timp/hf_manifest.py) and [JavaScript](conformance/check_qwen_candidate.mjs) derived the same Qwen identity. The earlier measured worker loaded the verified 11-file snapshot for the two public testnet jobs. The private worker checked the staged files at boot and the JavaScript descriptor check matched the same manifest. | Repeat the worker’s boot checks for altered weights, tokenizers, templates, adapters and defaults on each new profile. |
| T07–T08 | [Local NVIDIA verification](timp/gpu_verification.py) and independent TDX checks rejected stale evidence. The private buyers appraised fresh nonce-bound H100 reports against Google's signed claims and refused an old approval, a revoked generation and a denied runtime. | The buyer now supports an optional independently supplied H100 identifier. Exercise this option on hardware with a second physical device and alternative firmware. Extend the binding to the normal provider and its signing keys. |
| T09–T11 | Fixed trial configuration, pinned base and [loader](enclave/verified_loader.py) exercised with real weights on one H100. The private worker ran inside a measured Confidential Space image reconstructed offline from locked artifacts. | Measure and reproduce the whole deployment and bind readiness and key lifetimes to the verified worker. |
| T12–T14 | [Strict backend request normalization](timp/settings.py), [versioned execution records](timp/execution_evidence.py) and [live scheduler admission checks](enclave/gcp_cs_probe/qwen_engine.py) | Generalize beyond the fixed profile. Finalize formats and enforce a live-engine delivery size budget before accepting work. |
| T15–T16 | Optional buyer-wide GPU requirement in the SDK, selected registry GPU policy, wallet retry checks and atomic synthetic approval storage | Enforce an approved deployment on every entry point. Retain complete historical approvals, collateral and evidence in the buyer wallet. |
| T17–T18 | Opt-in synthetic provider, delivery size checks, signed non-streaming responses and encrypted outbox | Wire measured inference to production signing. Reconcile stream content, reasoning, tools, incomplete work, cancellations and charges. |
| T19–T21 | Unchanged contract, direct and batch Anvil settlement, historical buyer verification, lost replies, reorganization and duplicate tests. Fifteen synthetic purchases settled on Base Sepolia in the [private trials](enclave/gcp_cs_probe/PRIVATE_QUALIFICATION.md), including a claim reconciled after a failed event read. The [live cancellation](enclave/gcp_cs_probe/private-trial-35.json) stopped a stream after the buyer verified its first fragment and returned the full deposit. | Qualify gas and batch limits with representative workloads, meter rotation, finality, uncertain transactions and keeper acknowledgement failures. |
| T22–T25 | Offline single-engine restrictions, synthetic separation and retry tests. The private worker added kernel socket, descriptor and mapping checks and its image was reproduced offline. | Enforce measured provider egress, restricted administration and diagnostics, build reproduction, memory cleanup, leases, revocation and in-flight key changes. |
| T26–T28 | Local integration, an earlier [Typo order through buyer, GCP provider and separate keeper](enclave/gcp_cs_probe/QWEN_DEMO.md) with its [partial record](enclave/gcp_cs_probe/typo-acceptance.json), and the [latest private record](enclave/gcp_cs_probe/private-acceptance.json) covering fifteen settlements across [ten paid trials](enclave/gcp_cs_probe/PRIVATE_QUALIFICATION.md) | Complete the 49 cases on one revision and profile, resolve the two blocked cases, test independent operators and obtain independent review. |
| T29–T32 | Deferred until single-GPU qualification | Separately qualify larger topologies, interconnects and models, measure comparable cost and performance, and complete independent review. |
