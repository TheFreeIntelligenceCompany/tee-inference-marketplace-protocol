# What the two release 44 trials can establish

**Decision recorded on December 14, 2026 before either launch.** These trials can establish how the buyer, provider and keeper work together. They earn no attestation or privacy qualification credit and cannot authorize customer traffic.

## Frozen tests

The [operator plan](private-plan-44-operator.json) pins [buyer e194c74](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/tree/e194c74116ae6582b1bde0df94a7f77ee611c622/protocol). The [stricter buyer 7f28c0a](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/7f28c0a5335e70ed2a5040866f6444b77f96ac99/protocol/enclave/gcp_cs_probe/private_gpu_policy.py) is separate.

1. **VM 44** must complete two proofs with the exact unfunded-channel refusal between them. No wallet, order, voucher or payment is involved.
2. **VM 45** may handle one synthetic Typo purchase using Base Sepolia test tokens only after all mandatory [replacement checks](PRIVATE_RESTART.md). Verify delivery, payment, recovery and refund separately.

Preserve every refusal or gap. The [full-boot decision](PRIVATE_OUTBOUND.md) applies independently of transaction success.

Against the earlier Python policy, 14 synthetic regression cases failed. Eight omitted one required field, two supplied false version flags, two supplied numeric version flags and two repeated missing fields through the signed client. These simulations establish no real hardware failure or disclosure. After the change, 204 focused tests passed. The [reviewed change](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/pull/4) also accepted one public archive using its historical challenge. No fresh hardware was involved.

## Independent reviewer record for a future trial

Freeze the reviewer’s criteria, source, verifier and capture method separately before launch. The frozen baseline cannot supply these values. Keep the completed record with the buyer. Exclude raw reports, credentials, user content, private keys and device identifiers from shared findings.

| Record for one session | Independent result |
| --- | --- |
| Reviewer, administration, date and UTC time | TBD |
| Buyer challenge, TLS and derived nonce checks | TBD |
| Google-signed TDX launch, boot, GPU and firmware match | TBD |
| Proof reference, runtime, model and effective settings | TBD |
| Evidence schema, verifier versions and trust inputs | TBD |
| Canonical GPU evidence SHA-256 | TBD |
| Frozen and strict decisions, discrepancies and coverage | TBD |
| Detached signature or timestamp reference for saved findings | TBD |

Generate a new 32-byte challenge. [Derive the GPU nonce](qwen_link.py) from the approved identity including the challenge, TLS-bound settings and session keys. [Verify Google’s nonce](verify.py) using the challenge derived from the identity and GPU envelope, plus the proof public key. Verify the Google token, proof signature and NVIDIA report, including freshness and device agreement. Matching an archived nonce cannot prove freshness.

Hash the whole GPU evidence object using [`canonical_evidence_sha256`](qwen_gpu.py). Sort JSON keys, preserve list order, use compact separators, escape non-ASCII characters, reject nonfinite numbers and record the SHA-256 hex of the ASCII serialization. Separately sign or timestamp the digest of the exact saved findings.

Require boolean `true` on all eight fields of the same locally verified claim. Each dot below separates a certificate chain from its field.

| NVIDIA claim field | Value |
| --- | --- |
| `x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-nonce-matches` | TBD |
| `x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-response-valid` | TBD |
| `x-nvidia-gpu-driver-rim-cert-chain.x-nvidia-cert-ocsp-nonce-matches` | TBD |
| `x-nvidia-gpu-driver-rim-cert-chain.x-nvidia-cert-ocsp-response-valid` | TBD |
| `x-nvidia-gpu-vbios-rim-cert-chain.x-nvidia-cert-ocsp-nonce-matches` | TBD |
| `x-nvidia-gpu-vbios-rim-cert-chain.x-nvidia-cert-ocsp-response-valid` | TBD |
| `x-nvidia-gpu-driver-rim-version-match` | TBD |
| `x-nvidia-gpu-vbios-rim-version-match` | TBD |

The buyer returns a reduced summary. Retaining these values before that reduction requires a separately reviewed capture change. Compare both policies on one result without rerunning the verifier or granting approval. Record missing evidence as incomplete. Reject false, mistyped or mismatched values. A seller-visible disclosure fails privacy even if other records are missing.

## Conditional reporting example

Use only after independently confirming the stated observations. Replace each TBD with evidence.

> On TBD the synthetic Typo transaction settled for TBD micro-units of test USDC. The buyer’s delivery result was TBD. The [seller-visible channels](PRIVATE_CHANNELS.md) we examined were TBD. Some traffic remains unattributed. Whether the seller could read the conversation remains unresolved.
