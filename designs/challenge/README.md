# Optimistic availability escrow

**Decision.** This candidate is suitable for a buyer who can maintain a ciphertext archive or delegate timely availability checks. On the common eight-job workload it used 9 transactions, 6,500 calldata bytes and 1,314,466 gas. A buyer offline throughout the challenge window lost one paid response when both archives disappeared. The strict requirement that every paid response remain recoverable after indefinite disconnection excludes this candidate under those assumptions. [Measured traces](result.json)

## Mechanism

1. The buyer prepays a lane per provider. Four fixed, disjoint slots in each lane each hold 1,500 micro-USDC. The lane commits to the buyer’s X25519 key, price schedule, meter signer, expiration and provider. This moves the two funding transactions before inference.
2. Off-chain the buyer signs one job authorization for a slot, capped at 1,200. The measured runtime would seal the private output to the buyer with an additional one-time release key, sign that key’s hash, the ciphertext commitment, job and four actual counters, and hand the ciphertext to an archive. This implementation uses B’s encryption and mock meter. Anyone can submit a signed terminal offer. Four offers to one provider fit in a single transaction. Settlement enforces the signatures and recomputes 1,000 micro-USDC from the counters.
3. The offer publishes the 32-byte release material and ciphertext hash. The ciphertext itself remains off-chain. A buyer verifies the hash, removes the outer encryption with the release and decrypts the inner package with their private key. A third-party watcher can verify the ciphertext hash without learning the output.
4. Anyone can post a 250 micro-USDC bond and challenge a missing package during the next 24 hours. The provider or an archive has one hour from that challenge to publish the exact ciphertext in a successful transaction. The contract verifies its hash, pays the original provider and awards the bond to the successful publisher. A copied publication in a public mempool could capture the small publisher bounty. The payment recipient and ciphertext commitment stay fixed.
5. After an unanswered challenge, anyone can finalize a full 1,500-unit refund and return the bond. Unchallenged offers can be finalized after 24 hours. Unused slots refund after the lane deadline. The provider and buyer withdraw their credits in batch. Calls after a deadline cannot revive a closed slot.

Ethereum’s off-chain data storage guide describes this hash, challenge and on-chain publication pattern. FairSwap supplies a different way to judge a disputed digital good. Here the judge checks ciphertext availability and trusts the approved measured runtime to produce the correct encrypted inference and counters. There is no cryptographic proof of model execution on-chain. [Ethereum data storage strategies](https://ethereum.org/developers/docs/data-availability/blockchain-data-storage-strategies/) · [FairSwap](https://eprint.iacr.org/2018/740) · [Contract](src/ChallengeEscrow.sol) · [B encryption](../../B/exchange.py)

## Eight-job measurements

The shared workload reserves 12,000 micro-USDC across two providers and generates eight 1,024-byte private responses. Rates of 3, 1, 2 and 4 apply to 100 uncached, 100 cached, 200 visible and 50 hidden tokens. The Foundry settings match Phase B. Each row ran on a fresh, local Cancun Anvil chain. Two local directories simulate a buyer archive and a separately retained publisher copy. These directories provide no evidence of actual operator independence.

| Scenario | Transactions | Calldata bytes | Gas | Provider payment | Buyer refund | Responses recovered |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Normal | 9 | 6,500 | 1,314,466 | 8,000 | 4,000 | 8 |
| One forced publication from retained mirror | 11 | 7,884 | 1,437,417 | 8,000 | 4,000 | 8 |
| One unanswered challenge | 12 | 6,640 | 1,487,203 | 7,000 | 5,000 | 7 |
| One provider stalls before proposing | 9 | 5,860 | 1,265,708 | 7,000 | 5,000 | 7 |
| Both copies lost for one job, watcher returns late | 10 | 6,536 | 1,338,672 | 8,000 | 4,000 | 7 |

The normal run counted two lane deposits, two batched terminal submissions, two batched finalizations and three withdrawals. Both normal and forced paths decrypt from the buyer’s surviving archive or successful publication transaction and reject a different private key. Forced publication adds 1,384 bytes across the two added transactions for the 1 KiB plaintext case. The unanswered path includes bond repayment and keeper withdrawal. The late-watcher row includes a mined, reverted challenge. Every stored row has the receipt’s gas used, input bytes, status and paid fee in wei. Deployment, test token mints, native gas bootstrapping, reusable ERC-20 allowances and time-travel RPCs are excluded. Setup transaction receipts other than deployments are listed separately. Fresh cryptographic material changes the zero-byte distribution and hence gas by a small amount. [Actual receipts](result.json) · [Common inputs](../../integration/workload.json)

Actual local transaction fees totaled 0.001689655 ETH on the normal path and 0.001827712 ETH with one forced publication. These are Anvil fee settings. At an illustrative 0.01 gwei and $2,000/ETH, their corresponding settlement costs would be about $0.0263 and $0.0287 across eight $0.001 jobs. The 250-unit bond is $0.00025 at the assumed peg. A single valid forced publication used 105,719 gas, which would cost about $0.00211 in that same scenario. This bond cannot cover the publisher’s gas even in that low-fee example. It limits concurrent challenges only in proportion to an adversary’s available stake. An actual service would need a calibrated bond, aggregate challenge policy, fee subsidy or cheaper settlement layer.

## Boundaries tested

- A buyer or delegated watcher must detect, fund and submit a challenge in time. A watcher that checks availability once must retain the bytes for the buyer or enforce a service-level retention agreement. Erasure after a valid sample or after the window permits permanent loss.
- A provider or retaining publisher must monitor the challenge and have bounded-size ciphertext available within an hour. A challenged provider disappearing with the last copy can lose payment. A buyer who had already received the released output may gain a free response if every possible publisher disappears. Seeing release material in the mempool before a final claim further requires a finality assumption.
- A challenge locks 250 additional micro-USDC per disputed slot, returned on timeout or transferred on publication. No provider bond is required. The provider waits up to 24 hours without a challenge, and nearly 25 hours if challenged near the boundary. An unclaimed three-day experimental lane refunds after its original deadline.
- Finalization and publication require chain liveness and a funded sender. A third party can submit either. The native cost and copies retained by watchers are substantive dependencies. Historical chain data must also remain available to retrieve a forced publication.
- Each lane slot can settle once. Provider execution still needs a durable off-chain admission record to avoid doing duplicate work for competing vouchers. Quantities, prices, time, parties and ciphertext length are public; prompts and responses are private in the test.
- Only terminal checkpoints are supported in this candidate. Phase B’s cumulative-prefix settlement is a separate design. Production requirements also include finalized funding, reorganization handling, token deployment checks and a hardware-bound meter key. [Phase B analysis](../../B/README.md) · [Phase A trust boundary](../../A/README.md)

## Reproduce

From the repository root, run `designs/challenge/run.sh`. It compiles Solidity 0.8.28 with optimizer 200 and via-IR, runs seven Foundry tests including a 256-input conservation fuzz test, and executes five fresh ephemeral Anvil trials. Dependencies use the Phase B lockfile. To save a fresh report separately, run `uv run --project B --frozen python designs/challenge/experiment.py > /tmp/challenge-replay.json` after compiling. [Negative and boundary tests](test/ChallengeEscrow.t.sol) · [Foundry output](foundry-results.txt) · [Buyer and keeper retrieval](keeper.py) · [Experiment](experiment.py)
