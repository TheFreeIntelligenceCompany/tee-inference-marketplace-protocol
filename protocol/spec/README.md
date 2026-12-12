# TIMP specification — strict confidential execution profile

**Status.** Proposal draft. This directory specifies the proposed participant contracts from the [confidential inference review](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/49bfb1784e41d54c6b034d38b18a8354c33ecf21/docs/artifacts/confidential-inference-review/TIMP-review.md). The baseline source revision is `65f68831e5aef7565e39f670fc96579bf5cdbb08`. This document records obligations for independent implementations. It does not claim that proposed behavior is implemented or tested.

This file covers guarantees, trust boundaries and the requirement-to-test map. Participant responsibilities, field visibility, lifecycles, interfaces, errors and recovery live in [participants.md](participants.md).

Use the [acceptance matrix and run checker](../conformance/qualification/README.md) to record results. The [synthetic model inventory](../conformance/model_inventory/README.md) supplies known bytes for manifest tests. Neither qualifies a live deployment.

## Reading rules

Every statement is labeled in one of two ways.

- **v1** marks behavior that exists at the baseline. Each v1 claim names a code path or a test verified at the baseline.
- **proposed** marks a draft requirement for independent review. Proposed behavior is unimplemented and untested unless a named v1 test already exercises part of it.

Normative keywords follow RFC 2119.

- **MUST** marks an absolute requirement. Every MUST names the acceptance cases or procedures that check it.
- **SHOULD** marks a requirement that an implementation may waive only for a documented reason.
- **MAY** marks an allowed option.

Acceptance case identifiers use the prefixes H for hardware evidence, M for model and settings, P for privacy and S for settlement and recovery. Guarantee identifiers use the prefix G. Every acceptance case in this specification is planned and untested. No hardware has been provisioned and no acceptance result is claimed.

The wire format is not frozen. Field lists name required information and not serialization. The precise serialization will be frozen after the real H100 evidence trial.

## Guarantees

The buyer must answer two questions at two different times. Before disclosure, is the connection protected all the way to the approved inference workload? After execution, does the evidence associate the answer with the approved model, settings, request and payment?

| ID | Guarantee | Required outcome | Cases |
| --- | --- | --- | --- |
| G1 | Model identity | The buyer checks the exact model artifacts independently of the seller. | M01-M06, M10, M11 |
| G2 | Settings | The engine uses the agreed effective parameters, defaults and precision. | M07-M09 |
| G3 | Prompt confidentiality | The seller, the host operator and the keeper cannot read prompts under the approved threat model. | P01, P02, P07, P08, P12 |
| G4 | Completion confidentiality | The same protection covers answers, reasoning content and tool calls, including during recovery. | P02, P03, P09 |
| G5 | Execution integrity | The approved workload authenticates the association between job, model, runtime, settings and returned bytes. | S08, S09, M12 |
| G6 | Buyer payment protection | Settlement cannot exceed the signed ceiling or pay a job twice. | S02, S03, S07 |
| G7 | Seller payment protection | With adequate reserved funds and valid evidence, the seller can claim before expiry without another buyer signature. | S04, S05 |
| G8 | Delivery recovery | With its keys and available canonical chain history, the buyer can recover and verify settled results after disconnecting. | S05, S11, P09 |
| G9 | Tenant isolation | Buyers cannot recover each other's conversations or reuse another buyer's private inference state. | P06, P07, P08, P09 |
| G10 | Permissionless participation | Buyers can choose independent sellers and keepers without mandatory TIMP-operated discovery or approval. | design rule, see participants.md |
| G11 | Independent verification | Another implementation can reproduce identifiers, verify evidence and interpret failures from the specification and fixtures. | M11 covers model IDs only. Other encodings require the cross-implementation procedure below. |
| G12 | Safe upgrades | An unapproved change to the model, runtime, device set, configuration or key invalidates prior approval for new jobs. | H09, H10, M10 |

## Trust assumptions

Buyers rely on the chosen hardware roots, the firmware, the approved measured software, the source they trust for the model revision, their own device and their key custody. Settlement relies on the blockchain, the token, the channel terms, finality and access to recovery history. Buyers select their own trusted reference values. The seller cannot unilaterally supply both an identity and the authority that approves it.

## Limits

Hardware evidence supports a conditional claim about execution by the approved workload. It is not a mathematical proof of each generated token. Neither identical outputs across GPU batches nor elimination of all physical and timing side channels is promised. Timing, network identifiers, usage, ciphertext sizes and payments may reveal metadata. Availability, claim submission before expiry and chain inclusion remain separate obligations. A buyer who deliberately sends a verified answer to a third-party tool places that disclosure outside TIMP.

## Requirement-to-test map

Each row is one planned acceptance case. The status column applies to the strict profile. The v1 evidence column names tests that exist at the baseline and already exercise adjacent behavior. Existing v1 evidence does not satisfy a strict case.

### Hardware evidence

| Case | Requirement | Status | Existing v1 evidence |
| --- | --- | --- | --- |
| H01 | The buyer MUST accept only a validated TDX and H100 configuration. | untested | `test_verify_measurement_allowlist_passes_and_rejects_mismatches` and `test_verify_measurement_allowlist_nested_and_tdx_quote` in `protocol/tests/test_registry.py` cover CPU measurements only. |
| H02 | The buyer MUST reject a connection with missing CPU evidence before private disclosure. | untested | `test_h2_dcap_verifier_rejects_missing_or_empty_expected_measurements` in `protocol/tests/test_audit_round4.py`. |
| H03 | The buyer MUST reject missing GPU evidence and MUST NOT accept reported status flags alone. | untested | `test_verify_measurement_allowlist_enforces_gpu_attestation` in `test_registry.py`, `test_require_gpu_attestation_fails_closed_and_output_cap_default` in `test_streaming_sse.py`, `test_m11_empty_dstack_quote_never_reports_hardware_attested` in `test_audit_round2.py` and `test_m11_dstack_nonempty_unappraised_quote_sets_hardware_attested_false` in `test_audit_round3.py` cover flags only. Real GPU evidence is not yet verified. |
| H04 | The buyer MUST reject expired evidence and require new evidence. | untested | none |
| H05 | The buyer MUST reject unapproved firmware or device state. | untested | none |
| H06 | The buyer MUST reject an unapproved software measurement. | untested | `test_h2_dcap_rejects_compose_hash_only_policy` and `test_h2_dcap_rejects_unapproved_mrtd_rtmr3_despite_approved_compose_hash` in `protocol/tests/test_audit_round5.py` cover CPU measurements. |
| H07 | The buyer MUST reject an inconsistent device, session or worker inventory. | untested | none |
| H08 | The buyer MUST send no private request to a wrong live connection identity. | untested | `test_h2_enclave_tls_attestation_pinning_accepts_match_and_rejects_mismatch` in `test_audit_round2.py` covers SPKI pinning. |
| H09 | The buyer MUST reverify after a workload restart before a new job. | untested | none |
| H10 | The buyer MUST reject new work under a revoked identity and apply the historical policy to older jobs. | untested | none |
| H11 | The buyer MUST reject development evidence on a strict path without downgrade. | untested | `test_dev_attestation_pin_persists_as_dev_unverified_and_is_rejected_in_strict_mode` in `test_recovery_rpc_resilience.py`, `test_strict_mode_rejects_dev_unverified_pins_even_with_hardware_shaped_report` in `test_dx_streaming_registry.py`, `test_h2_buyer_wallet_rejects_reusing_legacy_or_dev_pins_in_strict_mode` in `test_audit_round4.py` and `test_h4_legacy_verified_dcap_v2_pin_rejected_and_reappraised_to_v3` in `test_dx_streaming_registry.py`. |

### Model and settings

| Case | Requirement | Status | Existing v1 evidence |
| --- | --- | --- | --- |
| M01 | The seller MUST load and the buyer MUST verify an approved pinned model. | untested | none. Fixture loaders in `A/` and identifier experiments in `D/` exist outside `protocol/`. |
| M02 | A different weight shard MUST be rejected. | untested | none |
| M03 | A changed tokenizer MUST be rejected. | untested | none |
| M04 | A changed template MUST be rejected. | untested | none |
| M05 | A changed quantization MUST be rejected. | untested | none |
| M06 | An unapproved adapter MUST be rejected. | untested | none |
| M07 | Changed defaults MUST be rejected or explicitly renegotiated before authorization. | untested | `test_h3_tampered_request_parameters_rejected_by_provider` in `test_security_regressions.py` covers tampered parameters. |
| M08 | An unsupported sampling field MUST fail clearly. | untested | `test_validation_rejects_invalid_inputs` in `test_wire.py` covers wire validation only. |
| M09 | A reduced effective token limit MUST require a new agreement. An issued job MUST NOT change silently. | untested | v1 caps `max_tokens` to capacity in `protocol/timp/provider.py` (`test_h4_preflight_ceiling_check_blocks_underfunded_prompt_and_caps_output` in `test_security_regressions.py`). The strict profile forbids that silent reduction. |
| M10 | Model replacement MUST be prevented and MUST invalidate prior approval for a new load. | untested | `test_m10_upstream_model_mismatch_rejected` in `test_audit_round2.py` covers a mismatched upstream response only. |
| M11 | Two manifest implementations MUST produce identical identifiers for the same approved contents. | untested | none |
| M12 | Execution commitments MUST validate across different GPU batch sizes without assuming identical text. | untested | none |

### Privacy

| Case | Requirement | Status | Existing v1 evidence |
| --- | --- | --- | --- |
| P01 | A normal completion MUST leave no synthetic conversation marker in seller-accessible outputs. | untested | none |
| P02 | Streaming MUST give all deltas and intermediate state the same protection. | untested | `test_idempotent_stream_does_not_persist_plaintext_on_disk` in `test_streaming_sse.py` covers disk persistence only. |
| P03 | Tool calls and reasoning MUST NOT expose private arguments or reasoning in operational outputs. | untested | none |
| P04 | Cancellation MUST release private state under the declared policy. | untested | `test_pre_delta_failure_releases_reservation_without_leaking` in `test_streaming_sse.py` covers reservation release before deltas. |
| P05 | A crash MUST leave no plaintext in diagnostics, temporary storage or the persistent journal. | untested | none |
| P06 | A restart MUST leave no previous conversation visible to a subsequent buyer. | untested | none |
| P07 | Overlapping buyer prompts MUST NOT share prefix reuse. Isolation observations MUST be inspected. | untested | none |
| P08 | Concurrent buyers MUST have independent contexts and no cross-delivery. | untested | `test_concurrent_reservation_races_shared_and_separate_connections` in `test_journal.py` covers reservation isolation only. |
| P09 | In public recovery the intended reader MUST decrypt and a different reader MUST NOT. | untested | `test_tamper_rejection_wrong_reader` and `test_tamper_rejection_wrong_release_key` in `test_wire.py` cover package binding. |
| P10 | The keeper MUST NOT see plaintext in the outbox, transaction state or reports. | untested | Structural. The keeper handles encrypted packages only. `test_keeper_isolates_bad_provider_and_malformed_row_and_persists_quarantine` in `test_security_regressions.py`. |
| P11 | Monitoring MUST expose approved metadata only. | untested | `test_healthz_exposes_last_reconcile_error` in `test_cli_and_sepolia_smoke.py` covers the keeper health surface. |
| P12 | An unapproved outbound policy MUST cause the environment to be rejected. | untested | none |

### Settlement and recovery

| Case | Requirement | Status | Existing v1 evidence |
| --- | --- | --- | --- |
| S01 | A valid claim MUST credit the correct amount to the agreed seller. | untested | `test_full_lifecycle_inference_batch_settle_recovery_and_withdraw` in `test_e2e_anvil.py`, `test_base_sepolia_smoke_end_to_end_anvil` in `test_cli_and_sepolia_smoke.py` and `testFuzzClaimCreditsActualOnly` in `protocol/contracts/test/DeliveryChannel.t.sol`. |
| S02 | A claim above the ceiling MUST be rejected. | untested | `testDustZeroChargeAndCapBounds` and `testFuzz_PricingAndCaps` in `DeliveryChannel.t.sol` and `test_fuzz_ceiling_always_bounds_actual_charge` in `test_wire_ceiling.py`. |
| S03 | A duplicate claim MUST NOT pay twice. | untested | `testReplayAndCrossChannelHopRejected` in `DeliveryChannel.t.sol`, `test_duplicate_job_rejection` in `test_journal.py` and `test_idempotent_retry_stream_no_double_charge` in `test_streaming_sse.py`. |
| S04 | If the buyer leaves after authorization, valid completed work MUST remain claimable and recoverable. | untested | `test_dropped_response_idempotent_retry_spki_keeper_and_recovery` in `test_fuzz_and_chaos.py` and `test_non_streaming_tool_calls_e2e_and_recovery` in `test_tool_calling.py`. The execution-record variant is untested. |
| S05 | If the seller leaves after durable delivery, the claim MUST remain recoverable through the defined submission path. | untested | `testForwardedClaimEmitsRecoveryData` in `DeliveryChannel.t.sol`. Claims are permissionless in v1. |
| S06 | A keeper restart MUST reconcile the pending transaction. | untested | `test_wal_persisted_before_send_raw_transaction_and_survives_crash` in `test_cli_and_sepolia_smoke.py` and `test_retained_unsent_intent_recovers_on_next_cycle_and_settles_different_batch` in `test_keeper_economics.py`. |
| S07 | An ambiguous transaction result MUST NOT cause an additional unauthorized charge. | untested | `test_ambiguous_send_timeout_and_failed_nonce_lookup_retain_intent` and `test_send_timeout_does_not_split_batch_or_clear_intent_same_cycle` in `test_keeper_economics.py` and `test_ambiguous_post_send_timeout_does_not_failover_or_double_charge` in `test_dx_streaming_registry.py`. |
| S08 | The buyer MUST reject an altered completion. | untested | `test_stream_verification_rejects_tampered_tool_calls` in `test_tool_calling.py` and the `test_tamper_rejection_*` family in `test_wire.py`. No signed execution record exists in v1. |
| S09 | Incorrect execution evidence MUST be reported as a verification failure separately from payment state. | untested | none. No signed execution record exists in v1. |
| S10 | An interrupted stream MUST charge only explicitly authorized partial delivery. | untested | `test_mid_stream_disconnect_commits_collectible_claim_envelope`, `test_partial_disconnect_uses_conservative_lower_bound_counts`, `test_single_27_byte_chunk_disconnect_charges_one_visible_token` and `test_partial_commit_respects_chain_time_expiry` in `test_streaming_sse.py`. |
| S11 | With the seller unavailable, the buyer MUST verify the recovered package using previously saved evidence. | untested | `test_recovery_reader_respects_from_block_and_to_block_bounds` and `test_try_recover_once_handles_opened_block_none` in `test_dx_streaming_registry.py`. Execution-evidence validation is untested. |
| S12 | A near-limit answer MUST fit the byte budget including the proof. | untested | `testPackageSizeBounds` in `DeliveryChannel.t.sol`, `test_keeper_gas_bounded_batch_partitioning_for_max_size_packages` in `test_security_regressions.py` and `test_max_batch_bytes_splits_large_package_batches` in `test_keeper_economics.py`. The proof-inclusive budget is unmeasured. |
| S13 | An existing v1 channel MUST keep legacy behavior under an explicit assurance label. | untested | `test_default_config_submits_immediately_backward_compat` in `test_keeper_economics.py`. |
| S14 | In a mixed batch the valid jobs MUST settle independently. | untested | `testSettleManyPartialFailureEmitsSkippedWithReason` and `testFuzz_SettleManyMixedValidity` in `DeliveryChannel.t.sol` and `test_m17_invalid_earlier_outbox_row_does_not_suppress_valid_second_row` in `test_audit_round3.py`. |

## Fixtures and independence

Shared positive, negative, interruption and recovery fixtures MUST be published before implementations integrate (G11). Synthetic evidence MUST be marked so that production policy always rejects it (H11). Software tests MUST NOT be counted as hardware qualification.

## Additional conformance procedures

The 49-case matrix does not cover these three obligations. Record separate results before qualifying a deployment.

- **Concurrent reservations.** Start two distinct jobs on a channel that can fund only one ceiling. Check that only one is admitted, then release its reservation under the expiry rules and check that the next eligible job can start.
- **Seller restart.** Restart after journaling but before acknowledgement. Confirm that the same encrypted claim is available, can settle once and disappears from the pending queue after canonical confirmation.
- **Independent implementations.** Exchange positive and negative vectors for every versioned record and signature domain between two implementations. Compare canonical bytes, identifiers, verification outcomes and error categories. M11 covers only the model manifest.
