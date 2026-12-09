# Reusable bilateral channels

Fund two buyer-to-provider channels once. The buyer signs an independent spending ceiling for each job. A provider calculates actual metered usage, seals the output to the buyer, and stores a fully signed claim in its durable outbox. A relayer can submit the claim without either party online. The contract debits the actual amount, keeps the channel open for other jobs, and returns all unused capacity after a fixed deadline.

## Run

```sh
designs/channel/run.sh
```

Requires Foundry and uv. The runner uses the same Solidity 0.8.28 Cancun optimizer, 200 runs and IR settings as B, plus B's pinned Python environment, mock token and buyer-bound envelope. It runs seven Foundry tests, including 256 fuzz inputs, followed by a clean loopback-only Anvil workload and a separate failure trial. The runner prints fresh JSON to standard output. Use `--out` to replace the recorded [result.json](result.json) or `--out /path/to/result.json` for a separate result file.

## Authorization and recovery

1. The buyer opens a channel to an immutable provider, metering signer, X25519 reader and four-rate schedule. Opening checks that the full exact-transfer token deposit arrived. Funding an unrelated channel cannot draw on these funds.
2. The wallet reads confirmed state, atomically accounts for its existing pending caps in SQLite, and signs a job voucher containing the channel ID, salted job commitment, ceiling, and expiration. The provider separately verifies the signature, canonical funding, available capacity, expected channel terms, and deadline margin. Its own journal enforces the same aggregate cap before it accepts work.
3. The provider encrypts the result with B's X25519 sealed box and an outer authenticated envelope keyed by a random release. The meter signs the channel, job, counters, ciphertext hash and release hash in the same EIP-712 settlement domain as the voucher. The provider saves the complete claim as a single SQLite outbox value. The benchmark's trusted software meter generates synthetic counts and output.
4. A keeper sends the stored call. The contract authenticates both signatures and the envelope, calculates the cost as `uncached × rate[0] + cached × rate[1] + visible × rate[2] + reasoning × rate[3]`, and checks it against both the signed ceiling and reserved capacity. A nullifier for the channel and job rejects repeated payment.
5. The observer finds the channel/job event in confirmed history, verifies the successful direct transaction and absence of an anchor change, then recovers the ciphertext and release from its calldata. The buyer's retained X25519 key is required to decrypt. Anyone can close the channel from the deadline onward. The contract credits the buyer and providers individually, and each party can withdraw its own credit without the other party's cooperation.

The wallet also rejects reuse of a logical job ID across all channels in the same deployment. This is an honest-wallet policy. A wallet that deliberately signs two vouchers using the same opaque job ID in different channels can pay both providers. Separate valid commitments against separately funded channels remain independently enforceable. The on-chain nullifier and the provider outbox are scoped to the channel. Providers cannot use a voucher from one channel in another. [EIP-712](https://eips.ethereum.org/EIPS/eip-712), [B delivery and escrow](../../B/README.md), [C recovery](../../C/README.md).

The Solidity interface is in [BilateralChannel.sol](src/BilateralChannel.sol). [client.py](client.py) provides `Observer`, `Journal`, `Wallet`, and `Provider`. [run_channel.py](run_channel.py) provides the measured loopback launcher and keeper submission example. x402 batch-settlement also prefunds a channel and moves authorizations off chain. Its cumulative voucher represents a total owed, while these independent vouchers bind a job ceiling to a metering receipt and complete encrypted delivery. [x402 EVM batch settlement](https://github.com/x402-foundation/x402/blob/main/specs/schemes/batch-settlement/scheme_batch_settlement_evm.md).

## Measured workload

[integration/workload.json](../../integration/workload.json) specifies eight 1,024-byte jobs alternating between two providers. Four jobs use each funded channel. Each channel holds 6,000 fixture micro-USDC. Each job authorizes at most 1,200 and costs 1,000. The eight jobs were authorized, admitted and staged in sequence while chain height stayed constant. After this phase a keeper submitted eight claims. Both providers received 4,000 and the buyer withdrew the remaining 4,000. A fresh observer recovered all eight plaintexts by channel and job after closing and withdrawals.

The measurement counts two funding transactions, eight claims, two closes and three withdrawals. The replay and forwarder transactions ran on a separate local chain. Gas is the receipt `gasUsed` sum. Calldata length includes function selectors and arguments. Contract deployments, token mint, native fee funding and the shared ERC-20 allowance are excluded. Repeated runs can vary slightly in gas because the fresh signatures, ciphertext and addresses change the number of zero calldata bytes. See the exact recorded values in [result.json](result.json) and the matching per-job-slot run in [baseline_cost.json](../../integration/baseline_cost.json).

## Failure evidence and limits

| Failure or condition | Result |
| --- | --- |
| Wallet/provider restart or parallel requests | SQLite persists job reservations and sealed calldata. A transaction lock covers the confirmed read and pending-cap check for all workers using the same database. Duplicate and over-capacity admissions were rejected. |
| Buyer and provider session stop after sealing | A fresh relayer opened the outbox and submitted the claim. The buyer recovered from chain history using the reader key. |
| Provider disappears before sealing | The outbox contains no complete claim. The buyer recovered the abandoned channel's remaining capacity at deadline. Already-earned credit stayed with the provider. |
| Same job replay | A mined repeat of the same active-channel claim had status 0 and left spent capacity unchanged. The negative run also paid two correctly signed channel-specific vouchers that shared the same job identifier. |
| Chain replacement | The observer refused unconfirmed funding. A synthetic reorg orphaned a delivery. The observer rejected it until the keeper re-included the durable call in a different block. |
| Alternative receiver reads the published envelope | The outer release can unwrap the sealed box. A different private key cannot open the inner envelope. |
| Accepted transaction forwarded through another contract | The payment succeeded. The base observer rejected recovery because its transaction decoder expects a direct `claim` call addressed to this channel contract. Wrapper-aware recovery or publishing the envelope in a channel-emitted event fixes this boundary. |

The normal observer uses the RPC node's `finalized` tag. Anvil uses a one-block confirmation depth and local time advancement. The observer checks that its pin stayed canonical across reads. RPC integrity, durable shared journals, adequate inclusion margin and historical transaction availability are external assumptions. A provider can lose work if it disappears before persisting the envelope or misses the submission deadline. The buyer exit is bounded by the immutable deadline. There is a single final checkpoint per job, and this design publishes the entire bounded envelope in each paid claim. Archive and key loss can prevent future recovery. [EIP-1898](https://eips.ethereum.org/EIPS/eip-1898).

An actor using disjoint reservation journals can oversell work against one channel. The contract still enforces the deposit and per-job cap, while a later valid voucher may become unpayable. Reconciliation is intentionally conservative while receipts are unconfirmed. A deep reorg beyond the admission policy can invalidate journal decisions. Binding an independently verified TEE meter to the loaded model and to correct encryption remains a prerequisite to trusting the counts and result. A buyer can read a leaked release for its own ciphertext from a reverted transaction or losing fork. Complete ciphertext and the public release preserve confidentiality from third parties under the encryption assumptions. They do not hide metadata or guarantee payment atomicity on orphaned history.

The experiment supports channel reuse as an admission mechanism. Each job still pays to publish its complete package on chain. Batch settlement and event-based retrieval change that cost and delivery envelope separately.
