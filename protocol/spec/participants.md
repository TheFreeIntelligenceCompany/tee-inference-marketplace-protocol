# TIMP participant contracts and interfaces

**Status.** Proposal draft. Reading rules, labels and the acceptance map are in [README.md](README.md). Everything below is **proposed** and unimplemented unless marked **v1** with a baseline code path or test.

The protocol specifies the exchange. The buyer approves it. The seller operates the hardware. The confidential workload processes private content. The keeper relays encrypted claims. The seller operator and the workload have different permissions. The settlement contract enforces only the rules encoded on-chain.

## Roles and permissions

| Participant | Owns or controls | MUST NOT |
| --- | --- | --- |
| Buyer | Model and runtime policy, hardware approval, wallet, spending authorization, private request, decryption key, verification evidence and recovery state. | — |
| Seller operator | Hardware provisioning, approved deployment choice, capacity and price advertisement, permitted aggregates, drain and restart, payment receipt and withdrawal. | Inspect plaintext, administer the guest, sign without restriction or export private keys in a qualified workload (P01-P05). |
| Confidential workload | Processing of private content inside the approved environment. Distinct permissions from the operator. | Emit seller-readable private content (P01-P05). |
| Keeper | Authorized outbox access, claim validation, batching, submission, durable transaction reconciliation and acknowledgement. | Select the model, verify private conversation content, sign on the buyer's behalf or redirect payment (G6, G7). |
| Settlement contract | On-chain checks only. | Substitute for buyer verification (G5). |

## Public and private data

| Data | Visible to |
| --- | --- |
| Prompts and private request fields | Buyer and workload only (P01). |
| Completions, reasoning content, tool call arguments and results | Buyer and workload only, including during recovery (P02, P03, P09). |
| Buyer decryption keys | Buyer only. |
| Request salt and inference parameters | Buyer and verified workload only. |
| Workload signing keys | Workload only. Never present in the keeper interface (P10). |
| Channel, job, ceiling, rates, usage counters, ciphertext package and its hashes, release material and timing | Seller operator, keeper and public chain history (P11). |
| Registry entries, advertisements, manifests and evidence | Public. The registry is discovery only and carries no approval authority (G10). |

An unsalted hash of a guessable private message MUST NOT be placed on-chain (G3).

## Buyer contract

**Owns.** Model and runtime policy, hardware approval, wallet, spending authorization, private request, decryption key, verification evidence and recovery state.

**Receives.** Candidate endpoints, advertised terms, signed or independently pinned reference data, hardware evidence, model and runtime manifests, streamed or complete delivery and canonical chain events.

**Obligations.**

1. The buyer MUST resolve the expected model independently and MUST select an approved runtime, hardware profile, maximum rate and verification policy. A seller advertisement is a candidate and not an approval (G1, G10, M01, M11).
2. The buyer MUST send a fresh challenge without private content. The buyer MUST validate the hardware, software, model, configuration, worker inventory, signing identities and live TLS peer before disclosure (H01-H08). The buyer MUST verify that the same authenticated destination will receive the request (H08). A quote about a public key alone does not demonstrate possession.
3. The buyer MUST check channel terms against the approved seller, meter, reader, chain, contract, deadline and rates before funding or reusing a channel (S01, S02). The buyer MUST reserve capacity and MUST persist one authorization per logical request (S03, S07).
4. The buyer MUST compute the expected settings and the blinded job commitment and MUST authorize a bounded amount (G6). The buyer MUST send the private request only through the verified connection (H08).
5. The buyer MUST verify signatures, usage, cost, job, encrypted package, execution evidence and returned content (S08, S09). Streamed content stays provisional until the relevant evidence has been checked. The buyer MUST NOT run consequential tool calls from provisional content (P03, S10).
6. The buyer MUST preserve enough private evidence for retries and recovery and MUST NOT place prompts or decryption keys in diagnostics (P05). The buyer MUST validate a recovered response under the same execution rules as a direct response (S11).

**Failure contract.** The buyer MUST reject incompatible profiles, missing evidence, stale approval, unsupported settings, unaffordable work and changed identities (H02-H07, M07-M09). The buyer MAY attempt another qualified seller before authorization. After authorization the buyer MUST reconcile the original job and MUST NOT silently issue a second payable job (S03, S04, S07). A missing or invalid execution record MUST remain distinguishable from an unpaid transaction (S09).

**Lifecycle.** Discover → verify environment and connection → confirm channel → authorize once → receive provisional or complete result → verify delivery. Settlement is tracked separately because settlement and client receipt can occur in either order.

**Owned code.** v1 paths `protocol/timp/buyer.py`, `protocol/timp/client.py`, `protocol/timp/sdk.py`, `protocol/timp/cli.py`, `protocol/timp/mcp_server.py` and `protocol/timp/recovery.py`. Buyer-side verification modules for policy, hardware, execution and lifecycle are proposed additions. The shared registry schema in `protocol/timp/registry.py` stays under protocol ownership.

**Independent completion test.** Proposed and untested. A buyer interoperates with the reference seller, refuses an unapproved connection before sending a synthetic marker, verifies delivery, restarts and independently recovers a settled job.

## Seller and confidential workload contract

**Operator rights.** Provision hardware, choose approved deployments, advertise capacity and prices, observe permitted aggregates, drain or restart workloads, receive payment and withdraw funds. The operator MUST have no plaintext inspection, guest administration, unrestricted signing or private key export capability in a qualified workload (P01-P05).

**Workload inputs.** Approved deployment, model artifacts, attached hardware, buyer challenges, authorized encrypted requests, channel state and settlement acknowledgements.

**Workload outputs.** Public capabilities and terms, hardware and loaded model evidence, protected responses, signed execution records and encrypted claims available to the keeper.

**Obligations.**

1. The workload MUST start only the approved guest, launcher and inference engine. It MUST verify the device inventory and the model bytes and MUST establish the effective configuration and protected keys before becoming ready (H01, H06, M01).
2. The workload MUST bind evidence to this workload generation, its protected connection, the model loaded and the device actually used (H07). It MUST stop accepting new private work when approval changes (G12, H09, H10).
3. The workload MUST verify funding, the buyer voucher, the ceiling, the job, the rate schedule, expiry and the remaining settlement margin. It MUST reserve funds atomically across concurrent requests ([concurrent reservations procedure](README.md#additional-conformance-procedures)) and MUST deduplicate retries (S03).
4. The workload MUST compare the normalized settings with the engine parameters and MUST reject any unapproved change before generation (M07-M09). It MUST meter the actual work and enforce the agreed disclosure, cancellation and partial-delivery policy (S10).
5. The workload MUST sign the execution record, encrypt it with the completion for the buyer and sign the existing settlement receipt over the resulting package (G5). It MUST durably journal the encrypted claim before acknowledging final delivery (S05). It MUST retain no seller-readable private content (P01-P05).
6. The workload MUST reconcile confirmed payment and MUST preserve pending claims across restarts ([seller restart procedure](README.md#additional-conformance-procedures)). It SHOULD support alternate submission when the first keeper is unavailable (G10, S05). It MUST clear private execution state on completion, error and cancellation (P04, P05, P06).

**Lifecycle.** Provision → verify boot and devices → verify and load model → establish keys and readiness → serve → drain → stop. Per job the states are admit → reserve → execute → encrypt and sign → persist → submit → reconcile. Expired, rejected and incomplete jobs MUST have explicit outcomes.

**Owned code.** v1 paths `protocol/timp/provider.py`, `protocol/timp/enclave.py` and `protocol/enclave/`. The measured launcher and the engine adapter are proposed additions.

**v1 notes.** The admission journal persists reservations in SQLite WAL. The design requires private content to stay out of the journal (`test_restart_persistence` and `test_capacity_enforcement_and_release` in `protocol/tests/test_journal.py`). The v1 preflight in `protocol/timp/provider.py` may reduce `max_tokens` to fit capacity and package size. The strict profile forbids silent reduction after authorization (M09). The v1 GPU deployment template `protocol/enclave/docker-compose.gpu-tdx.yml` uses a mutable model cache and a revision default of `main`. Both are disallowed under the strict profile (M01, M10).

**Independent completion test.** Proposed and untested. A seller serves a reference buyer and produces a claim accepted by the reference keeper, including after a disconnect. Operator-visible outputs contain no synthetic conversation markers.

## Keeper contract

**Owns.** Authorized outbox access, claim validation, batching, submission, durable transaction reconciliation and acknowledgement. The keeper has no authority to select the model, verify private conversation content, sign on the buyer's behalf or redirect payment.

**Receives.** Provider origin, chain and channel identifiers, authorized voucher, signed meter receipt, usage, encrypted package, release material and chain state. **Returns.** Per-job settlement, skip, rejection, pending or retry outcomes and confirmed settlement coordinates.

**Obligations.**

1. The keeper MUST poll bounded pages from the authorized origin and MUST check channel, provider, meter, domain, signatures, package hashes, ceiling, capacity, deadlines and prior settlement (S01-S03).
2. The keeper SHOULD batch within byte, gas and deadline budgets. It MUST isolate invalid entries (S14) and MUST preserve direct submission by a seller or another relayer that holds the valid claim (S05, G10).
3. The keeper MUST persist transaction intent before submission (S06). It MUST reconcile unknown outcomes and reorganizations before retrying (S07) and MUST acknowledge per job against canonical settlement according to the configured finality policy.
4. The keeper MUST keep prompts, plaintext answers, inference parameters, buyer decryption keys and workload signing keys out of the interface (P10). Rate, timing, usage and ciphertext length MAY remain visible (P11).

**Lifecycle.** Discover → validate → queue → submit → confirm → finalize → acknowledge. The keeper MUST separate duplicates, permanent invalidity, expired claims, temporary failures and uncertain outcomes (S03, S06, S07, S14).

**Owned code.** v1 paths `protocol/timp/keeper.py` and `protocol/keeper/runner.py`. Contract changes require a separate review if the settlement-compatibility task proves them necessary.

**v1 notes.** `KeeperService` already validates envelopes offline, binds origins to `(provider, meter)`, persists `PendingTxIntent` in a WAL and batches under byte and gas budgets (`test_wal_persisted_before_send_raw_transaction_and_survives_crash` in `test_cli_and_sepolia_smoke.py`, `test_keeper_gas_bounded_batch_partitioning_for_max_size_packages` in `test_security_regressions.py`).

**Independent completion test.** Proposed and untested. A keeper settles mixed valid and invalid fixtures from multiple origins, resumes after restart, reconciles a duplicate and survives a simulated reorganization without access to plaintext.

## Protocol and settlement rules

**Owns.** Version negotiation, canonical encodings, identity and policy fields, proof formats, capability negotiation, rate units, counter semantics, signature domains, errors, conformance vectors and chain compatibility.

- The protocol MUST publish role-specific requirements with MUST, SHOULD and MAY and MUST associate every MUST with a test ID or hardware procedure (G11).
- The registry is discovery. A buyer MAY supply its own endpoint, manifest, trusted measurements and policy. No TIMP-operated online approval service is mandatory (G10).
- The strict confidential execution profile MUST be defined separately from the existing software development and CPU gateway profiles. Legacy jobs MUST remain replayable under their original rules and MUST be labeled with their accurate assurance level (S13, H11).
- On-chain duties stay explicit. The contract validates the buyer voucher, the authorized meter signature, job uniqueness, package commitments, deadline, price and available balance (v1 `protocol/contracts/src/BilateralChannel.sol`). The buyer checks hardware and execution. The keeper cannot substitute for either (G5, G6, G7).
- Shared definitions live in `protocol/timp/wire.py` and the registry schema in `protocol/timp/registry.py`. One integrator owns shared files.

**v1 on-chain errors.** The existing claim checks include `ChannelInactive`, `InvalidClaimWindow`, `InvalidOrPaidJob`, `InvalidAuthorization`, `InvalidReceipt`, `InvalidPackageSize`, `InvalidDelivery` and `CapExceeded` in `protocol/contracts/src/BilateralChannel.sol`, exercised by `protocol/contracts/test/DeliveryChannel.t.sol`. The strict profile adds execution-evidence errors off-chain and does not change this set by itself.

**Independent completion test.** Proposed and untested. Two implementations calculate identical identifiers and signatures for fixed inputs, reject the same invalid vectors and complete the authorization, delivery and recovery flow without undocumented state.

## Interfaces

| Interface | Producer → consumer | Required behavior | Status |
| --- | --- | --- | --- |
| `GET /healthz` | Seller → operator and buyer | Distinguish startup, ready, draining and unavailable. Never expose private job data (P11). | v1 exists on provider and keeper surfaces. The four-state contract is proposed. |
| `GET /v1/quote` | Seller → buyer | Bind offer expiry, seller, meter, model and runtime identities, rates, limits, chain and contract to the approved session. | v1 serves a quote in `protocol/timp/provider.py`. Binding the extended offer to the approved session is proposed. |
| `GET /v1/attestation` | Workload → buyer | Answer a fresh challenge with verifiable evidence. No private input required (H01-H08). | v1 produces a CPU quote, event log, TLS binding and reported GPU flags in `protocol/timp/enclave.py`. The strict bundle is proposed. |
| `GET /v1/manifests/{digest}` | Optional mirror → buyer | Public manifest retrieval. The buyer independently checks the expected digest (M01, M11). | proposed, unimplemented |
| `GET /v1/capabilities` | Seller → buyer | Profile, settings and limits discovery. May fold into the quote if it always travels together (G2). | proposed, unimplemented |
| `POST /v1/infer` and `POST /v1/chat/completions` | Buyer ↔ workload | One authorized job. Identical execution policy for streaming and normal delivery. Explicit partial outcomes (S10). | Both endpoints exist in v1 (`protocol/timp/provider.py`, `test_provider_and_buyer_wallet_streaming_e2e` in `test_streaming_sse.py`). The strict job policy is proposed. |
| `GET /v1/outbox` | Workload → keeper | Bounded authenticated delivery of opaque claims, durable across restarts (P10, S05). | v1 (`protocol/timp/provider.py`, `test_m1_expired_envelopes_do_not_block_live_outbox_and_pagination_works` in `test_security_regressions.py`). |
| `POST /v1/outbox/ack` | Keeper → workload | Idempotent per-job reconciliation against canonical settlement. | v1 (`test_h1_ack_does_not_abort_in_progress_reservation_or_suppress_unpaid_claim` in `test_security_regressions.py`). |
| `Delivered` and `RecoveryData` | Contract → buyer and keeper | Match transaction, channel, job and canonical block. Both parties reconcile public commitments. Only the buyer decrypts the package and verifies private execution evidence (S05, S11, P09). | v1 events in `protocol/contracts/src/DeliveryChannel.sol`. Execution-evidence validation is proposed. |

## Shared records

All records are **proposed** and unimplemented except where a v1 element is named. Each artifact needs a version, a canonical byte representation, an identifier, validation rules, an example, a negative vector and a compatibility policy.

| Record | Fields to standardize | Status |
| --- | --- | --- |
| ModelManifest | Schema, repository and immutable revision, architecture, sorted artifact descriptors with path, role, byte length and SHA-256, shard index, tokenizer, template, quantization and scales, generation configuration, adapters and required code. Provenance metadata stays separate from byte identity so mirrors can agree. | proposed (M01-M06, M11) |
| RuntimeManifest | Guest and image digests, launcher, engine, CUDA and relevant dependencies, precision, parallelism, configuration, cache, logging, egress, remote code and metering policy. | proposed (H06, M10) |
| AttestationBundle | Fresh challenge, signed CPU quote and event log, per-device evidence and inventory, model and runtime hashes, configuration, generation, TLS public key identity, meter address, execution public key and authenticated validity information. | proposed (H01-H08) |
| EffectiveSettings | Token limit, sampling parameters, penalties, seed semantics, ordered stops, reasoning mode, tool schemas and choice, parallel calls, response format and all applicable defaults. Unsupported fields fail explicitly (M08). | proposed (M07-M09). v1 binds model, messages, `max_tokens`, `temperature`, `cache_salt`, `tools`, `tool_choice` and `parallel_tool_calls` in `canonical_request_job_id` in `protocol/timp/wire.py`. |
| Job authorization | Domain-separated versioned commitment to the request, private salt, selected model, runtime, settings and policy. Preserve the existing voucher's channel, job, ceiling and expiry. | proposed versioned commitment. v1 voucher and `canonical_request_job_id` exist in `protocol/timp/wire.py` (`test_voucher_digest_and_signature_roundtrip`, `test_channel_id_and_request_id_determinism` in `test_wire.py`). |
| ExecutionReceipt | Channel, job, model, runtime, settings, generation, evidence reference, private request and response commitments, uncached input, cached input, visible output and reasoning counts, completion or partial status and the protected workload signature. | proposed (G5, S08, S09). No v1 equivalent. |
| ClaimEnvelope | Existing voucher, meter-signed settlement receipt, encrypted package and release material. Private evidence stays within buyer encryption. | v1 envelope exists (`test_streamed_outbox_claim_has_valid_receipt_and_decryptable_payload` in `test_streaming_sse.py`). The embedded execution record is proposed. |

Canonicalization MUST define field widths, units, absent versus null, Unicode and numeric canonicalization, ordering, maximum lengths, duplicate fields, unknown critical fields and signature domains (G11). Independent encoding vectors MUST be published. An unsalted hash of a guessable private message MUST NOT go on-chain (G3).

## Order of operations and recovery

1. The buyer stores its policy, the approved evidence, the generation and the expected terms before authorizing a job. The attested session MUST be live at disclosure (H04, H08).
2. Both parties compute the same job from the agreed model, runtime, settings and private request. The buyer signs the existing voucher. The seller verifies it and reserves it once (S03). In v1, `canonical_request_job_id` binds a model name, messages and selected parameters. Binding a particular runtime and artifact inventory is proposed.
3. The measured engine confirms the execution parameters and signs an inner execution record over the job and the actual result. The response commitment excludes its own signature. The record and the response are encrypted together for the channel reader (G5). Proposed.
4. The meter signs the existing outer receipt over the job, counters, encrypted package hash and release hash. This order avoids a circular dependency between the inner proof and its ciphertext. v1 outer receipt exists in `protocol/timp/wire.py` (`test_receipt_digest_and_signature_roundtrip` in `test_wire.py`).
5. The buyer compares the decrypted record to its prior approval and the received text, tool calls, reasoning and completion status (S08, S09). The keeper can submit the outer claim independently (S05).
6. After a disconnect the buyer pairs canonical recovery events, decrypts, validates the inner signature against retained evidence and recomputes the billed amount (S11). The event alone does not contain the whole signed execution history. A portable buyer evidence export MUST be defined. If history is unavailable the buyer MUST report what was recovered and what could not be verified.
7. A contract-valid payment can coexist with rejected execution evidence under the unchanged contract. The approved meter MUST enforce all required execution checks before signing. A buyer-side rejection cannot reverse settlement. Stronger on-chain enforcement requires a separate decision.

### Recovery before and after authorization

- Before authorization the buyer MAY attempt another approved seller and MUST NOT have sent private content to a failed candidate (H02-H08).
- After authorization an uncertain response MUST resume the same job or recover it. The seller MUST keep the reservation until reconciled (S04, S07).
- The buyer MUST persist one authorization per logical request and MUST NOT issue a second payable job for it (S03, S07).

## Failure and compatibility rules

| Condition | Required result | Cases |
| --- | --- | --- |
| Unapproved profile, stale evidence, wrong keys or invalid configuration | No private request. Attempt another approved seller only before authorization. | H01-H08 |
| Unsupported setting or lower capacity than requested | Reject or negotiate a new explicit agreement. Never silently change an issued job. | M07-M09 |
| Uncertain response after authorization | Resume the same job or recover it. Keep the reservation until reconciled. | S04, S07 |
| Partial stream or cancellation | Record the verified prefix and the permitted charge separately from a full completion. Never execute incomplete tool calls. | S10, P03, P04 |
| Invalid proof after delivery | Do not label the result verified. Preserve evidence and distinguish actual chain payment from execution status. | S08, S09 |
| Restart, policy revocation or key change | Reverify before new work. Preserve historical evidence separately. A changed meter needs a compatible new channel. | H09, H10, G12 |
| Rollback of a release | Disable new admissions to the affected profile. Drain valid prior claims and preserve buyer recovery. Never downgrade a strict request. | G12, S13 |
