# TIMP implementation plan for confidential, verifiable inference

**Review draft · 12 December 2026 · TEE Inference Marketplace Protocol**

**Decision requested.** Can four independent teams implement the buyer, seller, keeper and protocol contracts below and demonstrate that a seller cannot read conversations and a buyer can verify the model and settings used for each answer? Assess the single-GPU proposal first. Identify changes needed before freezing the interfaces or spending money on hardware.

**Source baseline.** [TheFreeIntelligenceCompany/tee-inference-marketplace-protocol at 65f6883](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/tree/65f68831e5aef7565e39f670fc96579bf5cdbb08). All paths refer to this revision. This document proposes future work. No hardware has been provisioned or qualified for this plan, no implementation has been approved, and no test result in the acceptance matrix is claimed.

## 1. What the reviewer should decide

Return a written review. For each concern, give the section or task ID, consequence for the buyer or seller, supporting evidence, proposed change and a test that would distinguish success from failure. Separate release blockers from items that can wait. Identify assumptions that require a live hardware experiment. Do not provision infrastructure, change the repository or initiate transactions as part of this review.

| ID | Question to resolve | Proposed decision |
| --- | --- | --- |
| R1 | What must be observed on a real confidential H100 before freezing the wire format? | Capture CPU and GPU evidence, measured configuration, device association, engine settings and cold-start behavior first. |
| R2 | What links this buyer connection to the GPU that actually executes this request? | Combine fresh evidence with an approved launcher that verifies the protected device session and accounts for every worker. A shared challenge alone cannot establish attachment. |
| R3 | How can a buyer identify the approved model without a TIMP registry? | Reproduce a complete manifest from an independently pinned repository revision. Verify the same bytes that the engine consumes. |
| R4 | How does a buyer know the settings the engine used? | Agree on normalized settings before sending private data. Reject changes and verify the actual engine parameters before signing the result. |
| R5 | Can the existing Solidity contracts remain unchanged? | Prototype a versioned job commitment and signed execution record inside the encrypted delivery. Prove size, recovery and payment semantics before adopting it. |
| R6 | Who can access private information after restart, cancellation or failure? | Review the entire data lifecycle, including caches, temporary storage, support access, remote dependencies and diagnostics. |
| R7 | What remains verifiable after a seller disappears or a key rotates? | Retain buyer-side evidence and a self-contained signed execution record in the encrypted recovery package. Define historical verification and revocation rules. |
| R8 | Can each participant be developed independently? | Freeze versioned data contracts and publish shared positive, negative, interruption and recovery fixtures before integrating implementations. |

End the review with a recommendation to proceed, revise or hold each of the participant interfaces. Name the first experiment that would resolve each outstanding hardware question.

## 2. Guarantees and boundaries

The buyer must be able to answer two questions at different times. **Before disclosure**, is the connection protected all the way to the approved inference workload? **After execution**, does the evidence associate this answer with the approved model, settings, request and payment?

| ID | Guarantee | Required outcome |
| --- | --- | --- |
| G1 | Model identity | The buyer checks the exact model artifacts independently of the seller. |
| G2 | Settings | The engine uses the agreed effective parameters, defaults and precision. |
| G3 | Prompt confidentiality | The seller, host operator and keeper cannot read prompts under the approved threat model. |
| G4 | Completion confidentiality | The same protection covers answers, reasoning content and tool calls, including during recovery. |
| G5 | Execution integrity | The approved workload authenticates the association between job, model, runtime, settings and returned bytes. |
| G6 | Buyer payment protection | Settlement cannot exceed the signed ceiling or pay a job twice. |
| G7 | Seller payment protection | With adequate reserved funds and valid evidence, the seller can claim before expiry without another buyer signature. |
| G8 | Delivery recovery | With its keys and available canonical chain history, the buyer can recover and verify settled results after disconnecting. |
| G9 | Tenant isolation | Buyers cannot recover each other's conversations or reuse another buyer's private inference state. |
| G10 | Permissionless participation | Buyers can choose independent sellers and keepers without mandatory TIMP-operated discovery or approval. |
| G11 | Independent verification | Another implementation can reproduce identifiers, verify evidence and interpret failures from the specification and fixtures. |
| G12 | Safe upgrades | An unapproved change to the model, runtime, device set, configuration or key invalidates prior approval for new jobs. |

**Trust assumptions.** Buyers rely on the chosen hardware roots, firmware, approved measured software, the source they trust for the model revision, their own device and key custody. Settlement relies on the blockchain, token, channel terms, finality and access to recovery history. Buyers select their own trusted reference values. The seller cannot unilaterally supply both an identity and the authority that approves it.

**Limits.** Hardware evidence supports a conditional claim about execution by the approved workload. It is not a mathematical proof of each generated token. Neither identical outputs across GPU batches nor elimination of all physical and timing side channels is promised. Timing, network identifiers, usage, ciphertext sizes and payments may reveal metadata. Availability, claim submission before expiry and chain inclusion remain separate obligations. A buyer who deliberately sends a verified answer to a third-party tool places that disclosure outside TIMP.

## 3. Starting evidence and missing work

| Existing evidence at the baseline | What it establishes | What remains |
| --- | --- | --- |
| [Testnet limitations](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/README.md#L112-L123) and [registry](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/protocol/deployments/base-sepolia-registry.json#L4-L21) | The documented CPU test deployment forwards inference to RedPill. Its registry entry does not require GPU attestation. | Qualify an entirely local confidential GPU path. Retain the CPU deployment as a separate test profile. |
| [Buyer policy](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/protocol/timp/registry.py#L573-L582) and [evidence producer](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/protocol/timp/enclave.py#L541-L579) | The CPU quote binds the challenge, TLS key and meter. GPU policy checks reported status flags. | Independently verify the GPU evidence, device use, loaded identity and keys as one approved execution environment. |
| [GPU deployment template](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/protocol/enclave/docker-compose.gpu-tdx.yml#L20-L51) | Separate vLLM container, a mutable model cache and a revision default of main. | Verify artifacts inside the loading boundary, eliminate mutable inputs and authenticate effective configuration. |
| [Phase A loaded identity](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/A/A2-identity.md) and [Phase D identifiers](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/D/README.md#d1-model-standardization) | Fixture loaders check bytes and independent implementations agree on an identifier. | Integrate a real model family, immutable loading and a verified GPU runtime. |
| [Request commitment](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/protocol/timp/wire.py#L315-L349) and [provider limits](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/protocol/timp/provider.py#L3109-L3138) | The buyer binds a model name and selected settings. The provider can reduce the token limit according to capacity, price and package size. | Agree on the actual settings and never silently lower an authorized limit in the strict profile. |
| [Settlement checks](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/protocol/contracts/src/BilateralChannel.sol#L337-L374) and [recovery event](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/protocol/contracts/src/DeliveryChannel.sol#L36-L48) | Existing authorization and meter signatures bind a job and encrypted package. Recovery publishes encrypted bytes and release material. | Demonstrate recoverable execution evidence within the existing package limit. Contract payment alone cannot establish model correctness. |

## 4. Independent participant contracts

The protocol specifies the exchange. The buyer approves it, the seller operates the hardware, the confidential workload processes private content, and the keeper relays encrypted claims. The seller operator and the workload have different permissions. The settlement contract enforces only the rules encoded on-chain.

### 4.1 Buyer

**Owns** the model and runtime policy, hardware approval, wallet, spending authorization, private request, decryption key, verification evidence and recovery state.

**Receives** candidate endpoints, advertised terms, signed or independently pinned reference data, hardware evidence, the model and runtime manifests, streamed or complete delivery, and canonical chain events.

**Must do**

1. Resolve the expected model independently and select an approved runtime, hardware profile, maximum rate and verification policy. Treat a seller advertisement as a candidate.
2. Send a fresh challenge without private content. Validate the hardware, software, model, configuration, worker inventory, signing identities and live TLS peer before disclosure. Verify the same authenticated destination will receive the request.
3. Check channel terms against the approved seller, meter, reader, chain, contract, deadline and rates before funding or reusing a channel. Reserve capacity and persist one authorization per logical request.
4. Compute expected settings and the blinded job commitment. Authorize a bounded amount. Send the private request only through the verified connection.
5. Verify signatures, usage, cost, job, encrypted package, execution evidence and the returned content. Keep streamed content provisional until the relevant evidence has been checked. Do not run consequential tool calls from provisional content.
6. Preserve enough private evidence for retries and recovery without placing prompts or decryption keys in diagnostics. Validate a recovered response using the same execution rules as a direct response.

**Failure contract.** Reject incompatible profiles, missing evidence, stale approval, unsupported settings, unaffordable work or changed identities. Permit another qualified seller before authorization. After authorization, reconcile the original job and never silently issue a second payable job. A missing or invalid execution record must remain distinguishable from an unpaid transaction.

**Lifecycle.** Discover → verify environment and connection → confirm channel → authorize once → receive provisional or complete result → verify delivery. Track settlement separately because settlement and client receipt can occur in either order.

**Owned code.** `protocol/timp/{buyer,client,sdk,cli,mcp_server,recovery}.py`. Add buyer-side verification modules for policy, hardware, execution and lifecycle as needed. Keep the shared registry schema under protocol ownership.

**Independent completion test.** A buyer interoperates with the reference seller, refuses an unapproved connection before sending a synthetic marker, verifies delivery, restarts and independently recovers a settled job.

### 4.2 Seller and confidential workload

**Operator rights.** Provision hardware, choose approved deployments, advertise capacity and prices, observe permitted aggregates, drain or restart workloads, receive payment and withdraw funds. The operator must have no plaintext inspection, guest administration, unrestricted signing or private key export capability in a qualified workload.

**Workload inputs.** Approved deployment, model artifacts, attached hardware, buyer challenges, authorized encrypted requests, channel state and settlement acknowledgements.

**Workload outputs.** Public capabilities and terms, hardware and loaded model evidence, protected responses, signed execution records and encrypted claims available to the keeper.

1. Start only the approved guest, launcher and inference engine. Verify the device inventory and model bytes. Establish effective configuration and protected keys before becoming ready.
2. Bind evidence to this workload generation, its protected connection, the model loaded and the device actually used. Stop accepting new private work when approval changes.
3. Verify funding, buyer voucher, ceiling, job, rate schedule, expiry and remaining settlement margin. Reserve funds atomically across concurrent requests. Deduplicate retries.
4. Compare the normalized settings with engine parameters. Reject any unapproved change before generation. Meter the actual work and enforce the agreed disclosure, cancellation and partial-delivery policy.
5. Sign the execution record, encrypt it with the completion for the buyer, and sign the existing settlement receipt over the resulting package. Durably journal the encrypted claim before acknowledging final delivery. Retain no seller-readable private content.
6. Reconcile confirmed payment. Preserve pending claims across restarts and support alternate submission if the first keeper is unavailable. Clear private execution state on completion, error and cancellation.

**Lifecycle.** Provision → verify boot and devices → verify and load model → establish keys and readiness → serve → drain → stop. Per job, admit → reserve → execute → encrypt and sign → persist → submit → reconcile. Expired, rejected and incomplete jobs must have explicit outcomes.

**Owned code.** `protocol/timp/{provider,enclave}.py`, `protocol/enclave/`, the measured launcher and engine adapter.

**Independent completion test.** A seller serves a reference buyer and produces a claim accepted by the reference keeper, including after a disconnect. Operator-visible outputs contain no synthetic conversation markers.

### 4.3 Keeper

**Owns** authorized outbox access, claim validation, batching, submission, durable transaction reconciliation and acknowledgement. A keeper has no authority to select the model, verify private conversation content, sign on the buyer's behalf or redirect payment.

**Receives** provider origin, chain and channel identifiers, authorized voucher, signed meter receipt, usage, encrypted package, release material and chain state. **Returns** per-job settlement, skip, rejection, pending or retry outcomes and confirmed settlement coordinates.

1. Poll bounded pages from the authorized origin. Check channel, provider, meter, domain, signatures, package hashes, ceiling, capacity, deadlines and prior settlement.
2. Batch within byte, gas and deadline budgets. Isolate invalid entries. Preserve direct submission by a seller or another relayer that has the valid claim.
3. Persist transaction intent before submission. Reconcile unknown outcomes and reorganizations before retrying. Acknowledge per job against canonical settlement according to the configured finality policy.
4. Keep prompts, plaintext answers, inference parameters, buyer decryption keys and workload signing keys out of the interface. Rate, timing, usage and ciphertext length remain visible.

**Lifecycle.** Discover → validate → queue → submit → confirm → finalize → acknowledge. Separate duplicates, permanent invalidity, expired claims, temporary failures and uncertain outcomes.

**Owned code.** `protocol/timp/keeper.py` and `protocol/keeper/runner.py`. Contract changes require a separate review if T19 proves they are necessary.

**Independent completion test.** A keeper settles mixed valid and invalid fixtures from multiple origins, resumes after restart, reconciles a duplicate and survives a simulated reorganization without access to plaintext.

### 4.4 Protocol and settlement rules

**Owns** version negotiation, canonical encodings, identity and policy fields, proof formats, capability negotiation, rate units, counter semantics, signature domains, errors, conformance vectors and chain compatibility.

- Publish role-specific requirements using MUST, SHOULD and MAY. Associate every MUST with a test ID or hardware procedure.
- Treat the registry as discovery. A buyer can supply its own endpoint, manifest, trusted measurements and policy. No TIMP-operated online approval service is mandatory.
- Define a strict confidential execution profile separately from existing software development and CPU gateway profiles. Keep legacy jobs replayable under their original rules and label their assurance accurately.
- Keep on-chain duties explicit. The contract validates the buyer voucher, authorized meter signature, job uniqueness, package commitments, deadline, price and available balance. The buyer checks hardware and execution. The keeper cannot substitute for either.
- Own shared definitions in `protocol/timp/wire.py`, the registry schema in `protocol/timp/registry.py`, protocol specifications and common fixtures. Assign one integrator to shared files.

**Independent completion test.** Two implementations calculate identical identifiers and signatures for fixed inputs, reject the same invalid vectors, and complete the authorization, delivery and recovery flow without undocumented state.

## 5. Interfaces that teams can implement separately

These are proposed fields and behaviors. Freeze the precise serialization only after the H100 evidence trial. Each artifact needs a version, canonical byte representation, identifier, validation rules, example, negative vector and compatibility policy.

| Interface | Producer → consumer | Required behavior |
| --- | --- | --- |
| GET /healthz | Seller → operator and buyer | Distinguish startup, ready, draining and unavailable. Never expose private job data. |
| GET /v1/quote | Seller → buyer | Bind offer expiry, seller, meter, model and runtime identities, rates, limits, chain and contract to the approved session. |
| GET /v1/attestation | Workload → buyer | Answer a fresh challenge with verifiable evidence. No private input required. |
| GET /v1/manifests/{digest} | Optional mirror → buyer | Proposed public manifest retrieval. Buyer independently checks the expected digest. |
| GET /v1/capabilities | Seller → buyer | Proposed profile, settings and limits discovery. Consider folding into the quote if it always travels together. |
| POST /v1/infer and /v1/chat/completions | Buyer ↔ workload | One authorized job, identical execution policy for streaming and normal delivery, explicit partial outcomes. |
| GET /v1/outbox | Workload → keeper | Bounded authenticated delivery of opaque claims, durable across restarts. |
| POST /v1/outbox/ack | Keeper → workload | Idempotent per-job reconciliation against canonical settlement. |
| Delivered and RecoveryData | Contract → buyer and keeper | Match transaction, channel, job and canonical block. Verify the encrypted package, decrypt and validate execution evidence. |

### Shared records

| Proposed record | Fields to standardize |
| --- | --- |
| ModelManifest | Schema, repository and immutable revision, architecture, sorted artifact descriptors with path, role, byte length and SHA-256, shard index, tokenizer, template, quantization and scales, generation configuration, adapters and required code. Separate provenance metadata from byte identity so mirrors can agree. |
| RuntimeManifest | Guest and image digests, launcher, engine, CUDA and relevant dependencies, precision, parallelism, configuration, cache, logging, egress, remote code and metering policy. |
| AttestationBundle | Fresh challenge, signed CPU quote and event log, per-device evidence and inventory, model and runtime hashes, configuration, generation, TLS public key identity, meter address, execution public key and authenticated validity information. |
| EffectiveSettings | Token limit, sampling parameters, penalties, seed semantics, ordered stops, reasoning mode, tool schemas and choice, parallel calls, response format and all applicable defaults. Unsupported fields fail explicitly. |
| Job authorization | Domain-separated versioned commitment to the request, private salt, selected model, runtime, settings and policy. Preserve the existing voucher's channel, job, ceiling and expiry. |
| ExecutionReceipt | Channel, job, model, runtime, settings, generation, evidence reference, private request and response commitments, uncached input, cached input, visible output and reasoning counts, completion or partial status, and protected workload signature. |
| ClaimEnvelope | Existing voucher, meter-signed settlement receipt, encrypted package and release material. Keep private evidence within buyer encryption. |

Define field widths, units, absent versus null, Unicode and numeric canonicalization, ordering, maximum lengths, duplicate fields, unknown critical fields and signature domains. Publish independent encoding vectors. Never put unsalted hashes of guessable private messages on-chain.

### Order of operations and recovery

1. The buyer stores its policy, approved evidence, generation and the expected terms before authorizing a job. The attested session must be live at disclosure. A quote about a public key alone does not demonstrate possession.
2. Both parties compute the same job from the agreed model, runtime, settings and private request. The buyer signs the existing voucher. The seller verifies and reserves it once.
3. The measured engine confirms the execution parameters and signs an inner execution record over the job and actual result. The response commitment excludes its own signature. Encrypt the record and response together for the channel reader.
4. The meter signs the existing outer receipt over the job, counters, encrypted package hash and release hash. This order avoids a circular dependency between the inner proof and its ciphertext.
5. The buyer compares the decrypted record to its prior approval and the received text, tool calls, reasoning and completion status. The keeper can submit the outer claim independently.
6. After a disconnect the buyer pairs canonical recovery events, decrypts, validates the inner signature against retained evidence and recomputes the billed amount. The event alone does not contain the whole signed execution history. Define a portable buyer evidence export. If history is unavailable, report what was recovered and what could not be verified.
7. Review whether a contract-valid payment can coexist with rejected execution evidence. Under an unchanged contract the approved meter must enforce all required execution checks before signing. A buyer-side rejection cannot reverse settlement. Require a separate decision if stronger on-chain enforcement is needed.

### Failure and compatibility rules

| Condition | Required result |
| --- | --- |
| Unapproved profile, stale evidence, wrong keys or invalid configuration | No private request. Attempt another approved seller only before authorization. |
| Unsupported setting or lower capacity than requested | Reject or negotiate a new explicit agreement. Never silently change an issued job. |
| Uncertain response after authorization | Resume the same job or recover it. Keep the reservation until reconciled. |
| Partial stream or cancellation | Record the verified prefix and permitted charge separately from a full completion. Never execute incomplete tool calls. |
| Invalid proof after delivery | Do not label the result verified. Preserve evidence and distinguish actual chain payment from execution status. |
| Restart, policy revocation or key change | Reverify before new work. Preserve historical evidence separately. A changed meter needs a compatible new channel. |
| Rollback of a release | Disable new admissions to the affected profile. Drain valid prior claims and preserve buyer recovery. Never downgrade a strict request. |

## 6. Implementation sequence and ownership

The IDs below are proposed work items, not issued tickets. Start T01 and T03 together after obtaining any required hardware budget approval. Only T01 requires hardware provisioning. Draft the interfaces immediately and freeze the evidence format after T02. The branches can then advance in parallel against fixtures.

### Stage A · Real hardware and common specification

| ID | Owner | Deliverable and acceptance gate | Depends on |
| --- | --- | --- | --- |
| T01 | Seller | Establish a time-bounded, synthetic-only H100 confidential TDX environment using the existing GPU template and one pinned Qwen/Qwen2.5-7B-Instruct revision. Confirm provider access, budget and teardown plan first. | Hardware access and spending approval |
| T02 | Seller + buyer | Capture real CPU and GPU evidence, protected device identity, boot and configuration measurements, engine startup, cold-start timings, stream and restart behavior. Record actual versions and repeatability constraints. | T01 |
| T03 | Protocol | Publish participant responsibilities, trust boundaries, public versus private data, lifecycles, errors and a requirement-to-test map. | None |
| T04 | Protocol | Specify canonical schemas, capability negotiation, settings, domain separation, error handling and version coexistence using real evidence. | T02, T03 |
| T05 | Conformance | Provide reference buyers, sellers and encrypted keeper claims. Publish valid, invalid, partial and recovery vectors. Mark synthetic evidence so production policy always rejects it. | T04 |

### Stage B · Hardware, model and runtime identity

| ID | Owner | Deliverable and acceptance gate | Depends on |
| --- | --- | --- | --- |
| T06 | Protocol | Derive a full model manifest from a pinned Hugging Face revision in two implementations. Check every required artifact role. | T04 |
| T07 | Buyer | Verify GPU evidence locally using vendor-signed evidence, reference integrity measurements, certificates, revocation information and challenge freshness. Treat signed remote appraisal as a separate optional policy. | T02, T04 |
| T08 | Buyer + seller | Associate CPU evidence, protected device communication, assigned workers, fresh challenge, TLS, meter and execution keys. Hold qualification if the deployment cannot establish this association. | T07 |
| T09 | Seller + protocol | Pin and measure guest, images, launcher, engine, model selection, endpoints, devices, cache, logging, egress and metering configuration. Document what is outside the guest measurements. | T02, T04 |
| T10 | Seller | Place the verified launcher inside the inference container. Verify and load an immutable model source. Prove later file changes cannot affect the loaded identity. | T06, T09 |
| T11 | Seller | Make readiness depend on successful loading, worker registration and protected keys. Reissue evidence after restart or relevant changes. | T08, T10 |

**Hardware decision.** Prefer buyer-local GPU evidence verification. Verify signed appraisal tokens directly if a buyer elects the online NVIDIA service. Document availability and collateral-refresh dependencies. Never accept an unsigned success flag. Establish which exact signed claims and device-session observations support the single-GPU profile before freezing it. See [NVIDIA GPU claims](https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/gpu_claims.html), [H100 protected communication](https://developer.nvidia.com/blog/?p=68661) and the [dstack verification checklist](https://github.com/Dstack-TEE/dstack/blob/next/docs/security/security-model.md). Recheck the versions installed in T01.

**Manifest decision.** Use the approved repository and full immutable commit to enumerate the inventory. For large files, validate published LFS SHA-256 identifiers where available. Ordinary Git blob IDs use a different scheme. Read and hash their actual bytes. The loader must check every artifact it consumes. The proposed first implementation verifies a pre-staged snapshot inside the engine boundary, removes write access and disables runtime downloads before startup. Evaluate a verified read-only image such as dm-verity with a buyer-approved root if the platform supports it. A read-only container view of an operator-mutable source is insufficient. See [Hugging Face file identity](https://huggingface.co/docs/huggingface_hub/package_reference/file_download).

### Stage C · Authorization, execution, settlement and recovery

| ID | Owner | Deliverable and acceptance gate | Depends on |
| --- | --- | --- | --- |
| T12 | Protocol | Define engine capability and parameter normalization vectors with explicit defaults, ranges and unsupported combinations. | T04, T05 |
| T13 | Seller | Verify parameters at the vLLM execution boundary after all defaults and transformations. Reject differences before generation. | T10, T12 |
| T14 | Protocol | Version the job commitment and execution receipt. Specify blinded private inputs and the inner and outer signature order. | T04, T12 |
| T15 | Buyer | Enforce independent hardware, model and runtime policy on every admission path including cached pins and direct URLs. | T06, T08, T09 |
| T16 | Buyer | Integrate wallet, SDK, CLI, proxy and MCP behavior. Save approved evidence, reject downgrades and preserve idempotency across restart. | T14, T15 |
| T17 | Seller | Verify normalized job contents, meter engine work, seal proof and response, sign the claim and persist it durably. | T11, T13, T14 |
| T18 | Buyer + seller | Compare streamed content, reasoning and tool calls with signed delivery. Specify provisional results, partial status, disconnect billing and cancellation. | T16, T17 |
| T19 | Protocol + keeper | Demonstrate unchanged contract compatibility for direct and batch claims, package size, gas, legacy channels and meter rotation. Document any unresolved settlement guarantee. | T14 |
| T20 | Buyer | Recover and verify execution evidence from events and retained buyer state without a live seller. Include key rotation and historical approval. | T14, T19 |
| T21 | Keeper | Reconcile mixed batches, duplicate jobs, interruptions, uncertain transactions and reorganizations without private data. | T19 |

**Engine decision.** Choose the generation-default policy explicitly. The [vLLM 0.8.5 server documentation](https://docs.vllm.ai/en/v0.8.5/getting_started/quickstart.html) describes repository generation defaults. Include those in the approved profile or explicitly select the approved engine defaults. Compare realized parameters with the authorization. Test evidence consistency rather than identical output across batches.

**Size decision.** The contract permits at most 32,768 encrypted bytes per package. Measure serialization, encryption, proof, tool calls, reasoning and partial-result overhead. Keep large hardware evidence in the buyer's durable evidence store and bind it by authenticated reference. Reject requests without a supportable delivery budget. Test the keeper's current 110,000-byte default batch budget separately from the contract's 16-entry maximum. No contract migration is assumed.

### Stage D · Privacy and live qualification

| ID | Owner | Deliverable and acceptance gate | Depends on |
| --- | --- | --- | --- |
| T22 | Seller | Enforce measured startup and serving network rules, remove guest administration and restrict signing, quote and diagnostic access. | T09, T10 |
| T23 | Seller | Isolate tenants and enforce memory, cache, storage and cancellation cleanup. Test crashes, concurrent buyers and restarts. | T17, T22 |
| T24 | Seller + conformance | Pin dependencies and publish source, build recipe, independent rebuild comparison and the mapping to the measured deployment. | T09, T22 |
| T25 | Buyer + seller | Define lease validity, policy epochs, stale collateral, revocation, in-flight requests, history, restarts and key rotation. | T11, T15 |
| T26 | Conformance | Run every participant against shared fixtures, then exercise integrated software settlement and failure recovery. | T05, T18, T20, T21, T23, T25 |
| T27 | Conformance | Run the complete real H100 qualification with synthetic data. Archive sanitized evidence, versions, measurements, outcomes and exceptions. | T24, T26 |
| T28 | Independent reviewer | Review implementation, residual assumptions and live evidence. Resolve material findings before any production claim. | T27 |

**Network policy.** Prefer pre-staged weights. Permit controlled model distribution only at startup if required. Isolate chain reads to approved RPC operations. Restrict collateral refresh and any optional appraisal calls to the approved verification component. Disable external inference, unrestricted DNS and network access, telemetry and unapproved downloads. Check the effective policy and controls governing every security-relevant environment variable. Do not assume a compose hash authenticates arbitrary external values.

**Data policy.** Keep prompts, completions, tool calls and inference caches within protected memory for the required processing lifetime. Disable shared prefix caching in the first profile. Review temporary files, crash output, diagnostic logs, operator consoles, provider.db and memory reuse. Only approved encrypted claims and necessary metadata may persist outside that boundary. Report measured timing effects separately from conversation isolation.

### Stage E · Expansion after single-GPU qualification

| ID | Priority | Deliverable and acceptance gate | Depends on |
| --- | --- | --- | --- |
| T29 | P1 | Qualify all participating devices, worker membership, shard mapping, confidential interconnects and failure behavior on one multi-GPU host. | T27 |
| T30 | P1 | Qualify a production-sized model against its actual precision, memory, architecture, worker and topology requirements. DeepSeek requires its own evidence. | T29 |
| T31 | P1 | Compare cost and performance for matched confidential and conventional deployments. Start with the single GPU and repeat for the larger model. | T27, then T30 |
| T32 | P1 | Complete independent multi-GPU acceptance and review. Multi-host execution needs a separate approved profile. | T28, T29, T30, T31 |

Build on [Phase A multi-GPU research](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/65f68831e5aef7565e39f670fc96579bf5cdbb08/A/A3-multi-gpu.md). Measure cold boot, model verification and loading, initial and repeat appraisal, first token, throughput, concurrency, receipt latency and bytes, settlement gas and cost per million input and output tokens. Report exact hardware, workload, sample sizes and percentiles. Cost, dates and performance thresholds remain TBD until paired measurements exist.

## 7. Acceptance matrix

Each case below is planned. Record pass, fail, blocked or untested, the revision, profile, evidence type, expected and observed outcome, and a sanitized artifact reference. Software tests must never be counted as hardware qualification.

| Hardware case | Expected result |
| --- | --- |
| H01 Approved TDX and H100 | Accept only the validated configuration. |
| H02 Missing CPU evidence | Reject before private disclosure. |
| H03 Missing GPU evidence or status flags alone | Reject before private disclosure. |
| H04 Expired evidence | Reject and require new evidence. |
| H05 Unapproved firmware or device state | Reject. |
| H06 Unapproved software measurement | Reject. |
| H07 Inconsistent device, session or worker inventory | Reject. |
| H08 Wrong live connection identity | Send no private request. |
| H09 Workload restart | Reverify before a new job. |
| H10 Revoked identity | Reject new work and apply historical policy to older jobs. |
| H11 Development evidence on strict path | Reject without downgrade. |

| Model and settings case | Expected result |
| --- | --- |
| M01 Approved pinned model | Accept and verify identity. |
| M02 Different weight shard | Reject. |
| M03 Changed tokenizer | Reject. |
| M04 Changed template | Reject. |
| M05 Changed quantization | Reject. |
| M06 Unapproved adapter | Reject. |
| M07 Changed defaults | Reject or explicitly renegotiate before authorization. |
| M08 Unsupported sampling field | Reject clearly. |
| M09 Reduced effective token limit | Require new agreement. |
| M10 Model replacement | Prevent substitution and invalidate prior approval for a new load. |
| M11 Two manifest implementations | Produce identical IDs for the same approved contents. |
| M12 Different GPU batch sizes | Validate execution commitments without assuming identical text. |

| Privacy case | Expected result |
| --- | --- |
| P01 Normal completion | No synthetic conversation marker in seller-accessible outputs. |
| P02 Streaming | Same protection for all deltas and intermediate state. |
| P03 Tool calls and reasoning | No private arguments or reasoning in operational outputs. |
| P04 Cancellation | Release private state under the declared policy. |
| P05 Crash | No plaintext in diagnostics, temporary storage or persistent journal. |
| P06 Restart | No previous conversation visible to a subsequent buyer. |
| P07 Overlapping buyer prompts | Confirm disabled shared prefix reuse and inspect isolation observations. |
| P08 Concurrent buyers | Independent contexts and no cross-delivery. |
| P09 Public recovery | Intended reader decrypts. A different reader cannot. |
| P10 Keeper | No plaintext in outbox, transaction state or reports. |
| P11 Monitoring | Approved metadata only. |
| P12 Unapproved outbound policy | Reject the environment. |

| Settlement and recovery case | Expected result |
| --- | --- |
| S01 Valid claim | Correct amount credited to the agreed seller. |
| S02 Above ceiling | Rejected. |
| S03 Duplicate claim | No duplicate payment. |
| S04 Buyer leaves after authorization | Valid completed work remains claimable and recoverable. |
| S05 Seller leaves after durable delivery | Available claim remains recoverable through the defined submission path. |
| S06 Keeper restarts | Pending transaction reconciled. |
| S07 Ambiguous transaction result | No additional unauthorized charge. |
| S08 Altered completion | Buyer rejects it. |
| S09 Incorrect execution evidence | Buyer reports verification failure separately from payment state. |
| S10 Interrupted stream | Only explicitly authorized partial delivery may be charged. |
| S11 Seller unavailable during recovery | Verify the recovered package using previously saved evidence. |
| S12 Near-limit answer | Enforce byte budget including the proof. |
| S13 Existing v1 channel | Preserve legacy behavior with an explicit assurance level. |
| S14 Mixed batch | Other valid jobs settle independently. |

### Execution and review gates

1. Start with focused regressions for canonical encoding, evidence policy, unsupported settings and failure transitions. Use the Mac Studio for automated code and contract tests per project working agreements.
2. Run each participant independently against reference fixtures. Extend existing registry, streaming, tool-call, keeper, recovery and contract tests in place.
3. Exercise local settlement with synthetic inputs, an ephemeral chain and a test token. Include recovery after restart, interruption, invalid claims and the existing partial-delivery cases.
4. Qualify one actual H100 with one independent buyer, one seller and one keeper. Derive the model independently, verify the running workload, submit a synthetic request, verify evidence, settle on the approved test network and recover after taking the seller offline. Record negative cases alongside the successful case.
5. Obtain independent review of the exact measured software, trust assumptions, evidence and recovery semantics. Review production funds and deployment separately. A failed profile is unavailable for new strict requests while valid historical claims remain recoverable.

## 8. Release decisions

| Gate | Evidence required | Permitted scope |
| --- | --- | --- |
| Research | T01 and T02 observations | Synthetic hardware experiments only. |
| Verified testnet | Independent checks, immutable model loading, execution evidence and T27 results | Only named deployments, models, software versions and settings tested. |
| Single-GPU production candidate | T28, privacy, economic and recovery evidence plus independent settlement readiness | Only the reviewed single-GPU profile, subject to release approval. |
| Multi-GPU candidate | T32 and a reviewed topology and model inventory | Only the qualified distributed configuration. |

The first complete demonstration is one independent buyer, one seller, one confidential H100, one pinned model, one keeper and one settled job that the buyer can recover and verify without the seller. The review should identify any reason this demonstration would give a misleading impression of the broader guarantees.
