# Buyer checks across a replacement worker

**Release 44 experiment for H09 and P06.** Apply these checks to the single H100, Qwen2.5-7B-Instruct, 128-token, one-sequence worker in [the frozen release](private-plan-44.json). Record the baseline on the no-order VM. Compare it on the separate conditional purchase VM before opening a channel. Keep each proof-only check separate from the unfunded-channel diagnostic and any purchase. No proof-only result can qualify a paid case.

## Question and scope

Can a buyer verify a fresh worker after a machine replacement and refuse reuse of the previous session’s identity? The buyer must still verify each new session from its own trusted release and the expected machine name and numeric ID. A signed record from the old machine cannot authorize the new job.

Each probe stops at the public challenge, verification and cleanup acknowledgment. No wallet, order, reader key, saved authorization, synthetic conversation or payment is needed. Use the existing buyer checks for Google launch claims and local NVIDIA evidence. Take the instance pins from an independent deployment record. Require both the new VM ID and the new boot checks. A different certificate by itself is insufficient.

## What the buyer keeps

After successful verification and cleanup, keep only a versioned, canonical summary. Include the trusted runtime, model and profile identifiers and digests of the public connection and session fields below. Retain the SHA-256 of those exact summary bytes in the buyer’s own records. Keep raw tokens, certificates and device reports out of the summary. A summary obtained from the seller or a digest supplied alongside it by the seller cannot establish that the buyer made the first observation.

The previous summary can disqualify an observation. It can never make a new proof acceptable. The post-replacement buyer must apply the full live policy even if the summary is present. There is no import into the approval cache or payment path.

## Running the buyer check

Run [the restart client](private_restart.py) from the buyer’s reviewed checkout in the same environment as the private trial buyer. Use an independently established tunnel and a fresh name and numeric ID from the deployment observer for each connection. The variables below denote the two independent pins, the buyer’s own output path and the digest the buyer retained separately. Do not obtain the digest from the seller.

After the first instance is ready, run the following proof-only command.

```sh
python3 -B private_restart.py record --expected-instance "$FIRST_NAME:$FIRST_ID" --output "$BASELINE"
```

Retain the returned `summary_sha256` separately. The client writes a new file with mode 0600 after the peer acknowledges cleanup. It refuses an existing path. Never treat an output from a failed invocation as a baseline.

Confirm removal of the first instance and its disks independently. Connect the buyer to the replacement and compare its verified identity with the original record.

```sh
python3 -B private_restart.py compare --previous "$BASELINE" --previous-sha256 "$BASELINE_SHA256" --expected-instance "$SECOND_NAME:$SECOND_ID"
```

A `fresh_identity` result refers only to the two verified observations. The separate lifecycle record must establish the replacement order. The client never sends a conversation or issues a voucher. Its [software tests](test_private_boot_replacement.py) use synthetic identities. They include an exact file round trip, output refusal on a missing cleanup acknowledgment, stale key and role exchange checks, and refusal to compare a reused VM ID. No two-machine result has been recorded.

## Tests agreed before a live run

In software fixtures, vary one field at a time while leaving the rest eligible. For two valid observations, require all stable values to match and every listed fresh value to change. Treat a missing field, malformed value, absent acknowledgment or missing observation as inconclusive or failed. Do not infer a pass from an exception unrelated to the intended check.

| Changed input or observation | Required result |
| --- | --- |
| Previous summary bytes differ from the buyer’s saved digest, or the summary is missing, malformed or has unknown fields | Refuse comparison before connecting. |
| Runtime digest, model manifest or complete static 128-token policy changes | Refuse this pair. A release change requires a new baseline. |
| Google’s signed instance differs from the independent target | Refuse that live proof. |
| Second machine has the original numeric ID, even if its name differs | Refuse to call it a machine replacement. |
| An old proof is presented for a new challenge or a different TLS connection | Refuse the stale proof. Repeat the buyer’s live negative controls on each boot. |
| The challenge, certificate digest or TLS public key repeats | Refuse the pair. A newly issued certificate over the same key must fail. |
| Worker encryption key or model generation repeats | Refuse the pair. |
| Meter or execution signing address repeats, including an exchange of the two roles | Refuse the pair. Compare the underlying address bytes, independent of letter case. |
| A boot fingerprint for crash, restart or overlap repeats across boots, including a change of position | Refuse the pair. The fingerprints must be extracted from the accepted TLS certificate. |
| The proof reference repeats or a probe does not acknowledge cleanup | Refuse the pair. |
| All checks above succeed | Report a fresh identity under the same release for the two observations. Record the independent lifecycle evidence separately. |

A software fixture exercises the buyer’s decisions. A hardware claim additionally requires two distinct authenticated instances, recorded shutdown or removal of the first before the second launch, and evidence of both successful live checks. A changed identity does not establish that the GPU erased previous data, that a host administrator cannot observe metadata, or that no prior content reached a later buyer. P06 requires a separate isolation observation.
