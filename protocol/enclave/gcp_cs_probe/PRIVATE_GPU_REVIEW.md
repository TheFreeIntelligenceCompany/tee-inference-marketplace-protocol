# Buyer record for one H100 proof

This December 14, 2026 addendum implements the record format for a **future, separately planned observation** in the [reviewer worksheet](https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol/blob/3a98671b4ad30d6a07608521539730af8cce6c94/protocol/enclave/gcp_cs_probe/PRIVATE_TRIAL_SCOPE.md). It leaves both frozen trials unchanged. Release 44 remains unqualified.

An independent reviewer may use [the reference command](private_gpu_review.py) or implement the format below. Record which implementation, source revision, verifier, trust inputs and clock you used. The reviewer must control the host, the policy, the challenge and the original evidence. Running our software under our administration cannot establish that independence.

## How the buyer records the first baseline proof

The [strict trial plan](private-plan-46.json) records the first of the buyer’s three sessions on the initial H100. Calling [collect_for_buyer](private_trial_gate.py) with `record_gpu=True` writes the reduced review in the buyer’s private directory under a filename derived from the approved VM name. The criteria digest identifies the buyer’s pinned trial plan. The complete public identity from that same closed proof becomes the first baseline entry. The [replacement check](private_baseline.py) compares the next machine with this entry and with the other two sessions. It checks signer, meter and encryption key fingerprints even though the reduced review omits them.

An incomplete appraisal, a missing close or failure to persist the record prevents the baseline from being accepted. Preserve the original review file, including an incomplete record. Do not launch a separate reviewer session as part of this three-session test. The standalone command below is for an independent observation outside the trial.

## Prepare the reviewer’s machine

Use a reviewed buyer checkout with its dependencies, the pinned local NVIDIA verifier and a checked loopback tunnel. The buyer uses Google’s verification keys and verifies the GPU report locally. One run handles one proof. It sends only public challenge and close frames to the worker. It never opens a wallet, funds a channel or submits a conversation.

- Set `INSTANCE_PIN` to the independently observed [instance name and numeric ID](private_instance_pin.py) separated by a colon.
- Set `CRITERIA_SHA256` to the lowercase SHA-256 hex of the exact bytes of the reviewer’s criteria. Sign or timestamp those bytes before launch. The command checks the supplied digest’s format. It cannot authenticate or date the underlying criteria.
- Set `NEW_FILE` to an unused path in a reviewer-owned directory with mode `0700`. Use a trusted path on a private filesystem. Retain each attempt separately, including interruptions.

Run from this directory with the reviewed protocol package on the Python import path.

```sh
python3 -B private_gpu_review.py --expected-instance "$INSTANCE_PIN" --criteria-sha256 "$CRITERIA_SHA256" --output "$NEW_FILE"
```

## Read the result

The command reserves a fresh file with mode `0600` before connecting. Existing files, symlinks at the destination, an unsafe parent directory or malformed criteria stop the command before a session. On a saved result, standard output contains only `outcome` and `sha256` in JSON. Check the exit status and recompute SHA-256 over the exact file bytes. Independently sign or timestamp the digest and keep the record private. Digests may link observations across records.

Only exit zero with a matching digest and `observed` means the probe completed. A refusal, a lost connection or missing cleanup acknowledgment yields `incomplete` and nonzero exit. The command syncs both the file and its directory before reporting success. An interruption or storage error may leave no usable result, even if a file looks complete. Preserve it as an unsuccessful attempt. Never use the record to grant access, to authorize payment or to replace a fresh proof.

## Version 1 format

Encode one JSON object as ASCII with sorted keys at every level, compact separators and no trailing newline. Reject duplicate and additional keys. Digests below use 64 lowercase hexadecimal characters, with an additional `sha256:` prefix only on `runtime` and `model`.

| Required field | Value |
| --- | --- |
| `schema` | The literal string `timp.private.gpu-review.v1`. |
| `criteria_sha256` | The reviewer’s criteria digest. |
| `outcome` | Either `observed` or `incomplete`. |
| `proof_sha256` | [`digest(b"proof", bundle).hex()`](qwen_link.py) when the signed bundle reaches the local GPU check. Otherwise null. |
| `evidence_sha256` | [`canonical_evidence_sha256`](qwen_gpu.py) over the full GPU evidence envelope, including the collection result. Null if unavailable. |
| `nonce_sha256` | SHA-256 of the raw 32 bytes of the GPU nonce derived from the identity. Null if unavailable. |
| `signals` | Null unless the verifier process exits successfully and returns a parsed integer result code with exactly one claim object. Then the eight-field object below, including on a nonzero result code. |
| `shared_claim_checks` | Null before that claim. True only for a zero result code and successful [shared checks](../../timp/gpu_verification.py) including required H100 fields. Otherwise false. |
| `strict_claim_checks` | Null before that claim. True only if the shared checks pass and all eight results are true. Otherwise false. |
| `session` | Null for `incomplete`. Otherwise the nine values below from the [verified summary](private_restart.py). |

The GPU evidence and nonce digests are computed before invoking the local verifier. They may exist even if the executable is unavailable. A nonzero result code rejects the proof even when all eight values are true. A temporary file cleanup failure preserves the local check results but leaves the session incomplete. Neither boolean alone records a full buyer decision.

### Certificate and version fields

Each key is a literal JSON string. A dot joins a certificate chain name to a nested field. Preserve boolean values. Record an absent field as the string `missing` and a mistyped field as `invalid`. Never copy arbitrary values from an invalid result.

- `x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-nonce-matches`
- `x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-response-valid`
- `x-nvidia-gpu-driver-rim-cert-chain.x-nvidia-cert-ocsp-nonce-matches`
- `x-nvidia-gpu-driver-rim-cert-chain.x-nvidia-cert-ocsp-response-valid`
- `x-nvidia-gpu-vbios-rim-cert-chain.x-nvidia-cert-ocsp-nonce-matches`
- `x-nvidia-gpu-vbios-rim-cert-chain.x-nvidia-cert-ocsp-response-valid`
- `x-nvidia-gpu-driver-rim-version-match`
- `x-nvidia-gpu-vbios-rim-version-match`

### Session fields

Copy exactly `runtime`, `model`, `profile_sha256`, `policy_sha256`, `settings_sha256`, `challenge_sha256`, `certificate_sha256`, `instance_name_sha256` and `instance_id_sha256`. Keep raw attestations, inputs, keys and device identifiers out of this record.

The [buyer](private_client.py) must verify the fresh signed launch, instance, TLS connection, model, 128-token single-sequence settings and local GPU claim. The proof reference must match that same session. The [nine negative controls](private_attestation.py) cover H02 through H08, H10 and H11. These are separate from the eight NVIDIA signal values. A missing control or missing close acknowledgment prevents an observed result even when all eight signals are true.

The record cannot prove the implementation’s integrity, the reviewer’s independence or the absence of seller-readable content in other channels. It gives no qualification credit.
