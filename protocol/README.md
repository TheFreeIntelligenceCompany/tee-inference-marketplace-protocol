# TIMP v1 Protocol (`protocol/`)

Production scaffold for the **TEE Inference Marketplace Protocol (TIMP) v1** bilateral terminal-receipt settlement protocol.

The shared wire package (`timp.wire`) defines the exact EIP-712 domain, deterministic channel ID, low-s secp256k1 signatures, micro-USDC pricing, buyer-bound delivery encryption (`SealedBox` + `XChaCha20-Poly1305`), and JSON transport helpers shared by all four runtime components.

## Components

1. **`contracts/`** — EVM settlement contracts (`BilateralChannel` and `DeliveryChannel`) for a known non-rebasing exact-transfer ERC-20 token (e.g. USDC):
   - `open(salt, terms, deposit)` escrows buyer funds under immutable `ChannelTerms`.
   - `claim(...)` verifies buyer `JobVoucher` and TEE meter `FinalReceipt` EIP-712 signatures, enforces package/release Keccak commitments and spending caps, credits the provider, and emits `Delivered` + `RecoveryData`.
   - `settleMany(entries)` batches 1–8 claims with per-entry isolation (`Skipped` on invalid rows).
   - `close(channel)` and `withdraw()` return unused deposit after `deadline` and release accrued credits.

2. **`provider/`** — Confidential inference gateway & TEE metering sidecar:
   - Reads confirmed channel funding and pins `ChannelTerms` before admitting jobs.
   - Maintains a durable SQLite WAL admission journal reserving `ceiling` capacity per pending job.
   - Runs inference, counts disjoint `[uncached, cached, visible, reasoning]` tokens inside the measured boundary, seals output with `encrypt_delivery`, signs `FinalReceipt` with the enrolled `meter` key, and persists the `ClaimEnvelope` to its outbox before returning the fast-path response over HTTP.

3. **`buyer/`** — Buyer wallet, fast-path verifier, and on-chain recovery client:
   - Opens and funds bilateral channels with its X25519 `reader` public key.
   - Deduplicates job IDs and tracks outstanding `JobVoucher` ceilings in a local SQLite WAL journal.
   - Verifies provider fast-path `ClaimEnvelope` responses offline (signatures, commitments, charge <= ceiling) and decrypts with `decrypt_delivery`.
   - Recovers missed responses by scanning canonical `Delivered` and `RecoveryData` logs from `DeliveryChannel` and decrypting with the buyer's X25519 private key.

4. **`keeper/`** — Settlement relayer and outbox drainer:
   - Polls the provider outbox for pending `ClaimEnvelope` records.
   - Batches up to 8 envelopes into `DeliveryChannel.settleMany` (or falls back to single `claim`) with margin before `valid_until`.
   - Tracks canonical inclusion, retries on transient failures or reorgs, and reconciles `settled` / `expired` job state back to the provider journal.

## Enclave Deployment Recipe (`enclave/`)

The `enclave/` directory packages the provider inference runtime and meter signer for hardware-attested TEE execution:

1. **Measured boundary**: Bundle the inference runtime, tokenizer, model manifest hash, TLS termination, and metering/encryption module into a single reproducible container image whose digest is pinned in the attestation policy.
2. **Ephemeral meter keypair**: Generate the secp256k1 `meter` signing key inside the enclave on boot (never persisted to host disk) and bind its public key + TLS key into the hardware attestation quote (Intel TDX / AMD SEV-SNP / NVIDIA Confidential Computing).
3. **Evidence publication**: Expose the fresh attestation bundle at an unauthenticated endpoint so buyers can verify the hardware quote, measurement digest, and enrolled `meter` address before calling `open(...)`.
4. **Sealed output & outbox handoff**: Perform `encrypt_delivery` and `sign_receipt` inside the enclave; emit only the encrypted `ClaimEnvelope` (never plaintext) to the untrusted host outbox for HTTP fast-path delivery and `keeper/` on-chain settlement.
5. **Channel enrollment**: Buyers pin the attested `meter` address in `ChannelTerms.meter`; the settlement contract enforces `meter` signatures on every `claim`.

## Shared Wire API

Import directly from `timp` or `timp.wire`:

- **Types**: `MeterCounts`, `ChannelTerms`, `JobVoucher`, `FinalReceipt`, `ClaimEnvelope`
- **EIP-712 & Signing**: `channel_id`, `domain_separator`, `typed_digest`, `voucher_digest`, `receipt_digest`, `sign_digest`, `recover_signer`, `sign_voucher`, `verify_voucher`, `sign_receipt`, `verify_receipt`, `address_from_pubkey`, `address_from_privkey`, `request_id`
- **Pricing**: `compute_charge`
- **Encryption**: `delivery_aad`, `encrypt_delivery`, `decrypt_delivery`
- **JSON Transport**: `envelope_to_dict`, `envelope_from_dict`, `terms_to_dict`, `terms_from_dict`, `voucher_to_dict`, `voucher_from_dict`
