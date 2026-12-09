# Interactive inference settlement · experimental protocol draft

This draft describes the terminal-receipt path exercised by the hybrid experiment. It uses one EVM settlement contract for a known, exact-transfer, non-rebasing token. A buyer funds a channel for one provider and then selects jobs as the conversation proceeds. The provider may settle those jobs individually or together. [Contract selection and tradeoffs](README.md)

## Enrollment and authorization

1. The buyer selects a provider, meter signer, 32-byte buyer decryption public key, claim deadline and four integer rates. The channel ID is the Keccak digest of the ABI encoding of chain ID, contract address, buyer, salt, terms and deposit. The buyer opens the channel. The wallet and provider check confirmed funding and pin these terms before admitting work. [Channel and terms](channel/src/BilateralChannel.sol)
2. The buyer assigns a fresh nonzero job ID and signs an EIP-712 `JobVoucher(channel, job, ceiling, validUntil)`. The domain is `BilateralChannel`, version `1`, for the selected chain ID and verifying contract. The contract accepts low-s secp256k1 signatures from the enrolled addresses. The wallet deduplicates logical requests across providers and persistently tracks its outstanding ceilings. The provider's admission journal reserves enough remaining capacity for this ceiling before execution. A voucher alone does not reserve capacity on-chain. [Wallet and journal](channel/client.py)
3. For confidential service, the buyer also needs a fresh evidence chain from the protected transport and meter key through the model loader, model bytes, execution ranks and fabric. The contract trusts the enrolled meter. The local HTTP integration verifies a software execution fixture, and the public GPU observations independently cover only part of that evidence chain. [Attestation experiments](../A/README.md) · [Public hardware evidence](../hardware/README.md)

## Delivery and payment

| Item | Rule |
| --- | --- |
| Receipt | The enrolled meter signs `FinalReceipt(channel, job, uncached, cached, visible, reasoning, packageHash, releaseHash)` in the voucher domain. The four counters are disjoint uint32 token counts. Both hashes use Keccak-256. |
| Price | Multiply each count by its channel rate in micro-USDC per million tokens, sum the four products and floor once after division by one million. A payable claim requires a positive charge, a charge at most the ceiling, and a ceiling at most the remaining deposit. |
| Encrypted delivery | Encrypt the output for the channel reader and wrap the package with the committed release key. Persist the entire claim envelope before delivery. The buyer can verify the two signatures, terms and commitments and decrypt off-chain. The on-chain package length is 40 through 32,768 bytes. |
| Submission | Anyone may call `claim`, or submit one through eight entries to `settleMany`. The chain timestamp must be strictly before the voucher expiry, which must be at or before the channel deadline. A valid claim consumes its channel/job ID once, credits the provider and emits both the paid amount and the encrypted recovery data. A row that fails ordinary validation emits `Skipped` in a surviving batch transaction. |
| Expiry | At or after the channel deadline, anyone can close it and credit the unused deposit to the buyer. Each credited party calls `withdraw` for its balance. |

The wire types, encodings and signature checks live in the [base contract](channel/src/BilateralChannel.sol). The hybrid overrides pricing and emits the recovery bytes in the [delivery contract](hybrid/src/DeliveryChannel.sol). The [buyer verifier](hybrid/fast_path.py) decodes the same claim without an RPC call.

## Failure and recovery

The keeper retains the envelope, submits with time to retry and checks the outcomes for each job. The returning buyer reads canonical `Delivered` and `RecoveryData` logs from the settlement address, matches channel, job and package commitment, and decrypts with its private key. Reading those logs also works when another contract forwarded the claim. Reorganization requires rechecking inclusion. Retention for the agreed interval and custody of the buyer's key are explicit dependencies. [Forwarding experiment](hybrid/README.md)

Releasing a response privately before settlement gives the provider unpaid exposure until finality. Public calldata on a failed transaction or losing fork can also expose release material. Admission limits, claim margins and retained copies bound particular failures. A malicious enrolled meter can still sign fabricated work. The cumulative streaming checkpoint, cross-host journal fencing and measured GPU-to-settlement signer binding remain separate research items. [Failure bounds and counterexamples](../INVARIANTS.md) · [Recovery model](../C/README.md)

For a working client, the [two-job HTTP example](../integration/proxy_settlement/README.md) runs the buyer and provider flow, settles both jobs and compares each recovered answer to the HTTP body received before payment.
