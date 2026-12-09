# Settlement and fair exchange

A buyer funded 1,500 micro-USDC, signed a 1,200 ceiling, and disconnected. A relay submitted the provider's two cumulative receipts on a local EVM. The provider withdrew 1,000 and the buyer recovered the remaining 500. A fresh reader of the canonical transaction history located the paid response by slot ID and decrypted it with the buyer's private key. The experiment used a six-decimal token fixture, generated signing keys and synthetic output. [EVM results](results/evm.json)

**Decision.** Keep cumulative ceilings, per-provider funding and buyer-bound key release as research candidates. For direct transaction submissions, retained calldata supports recovery of small outputs. Its cost exceeds a $0.001 request across much of the fee sensitivity analysis. A production design still needs a genuine attested execution-to-encryption path, durable anti-fork state and an economical availability guarantee.

## Reproduce

Use Foundry with Forge and Anvil, uv, and CPython 3.12 or 3.13. The recorded environment used Foundry 1.10.0, solc 0.8.28, the Cancun gas schedule and Python 3.13.18 on arm64 macOS. The first invocation downloads pinned Python dependencies and the Solidity compiler. The script starts and tears down a fresh Anvil on loopback. It prints fresh measurements and preserves the recorded evidence files.

```sh
cd B
./run.sh
```

| Evidence | Reproduce from this directory |
|---|---|
| Seven Solidity regressions and one stateful Foundry invariant | `forge test --fuzz-seed 0x42` |
| Ten Python boundary tests for privacy, publication, budgets and concurrent reservations | `uv run --frozen python -m unittest -v test_research` |
| Signed bytes through a deployed EVM contract, archive recovery, reorganization, storage loss and gas | `forge build && uv run --frozen python local_evm.py` |
| Signature verification and full-prefix delivery at five offered rates | `uv run --frozen python stream.py` |

The two Python experiments accept `--out <file.json>` to save a new sample. Gas varies slightly with random calldata bytes. CPU and local filesystem timings depend on host load. [Foundry output](results/foundry.txt) · [EVM and storage](results/evm.json) · [Streaming](results/stream.json)

## B1 · Prefunded channels

**Hypothesis.** A buyer can reserve a finite balance for a provider, then authorize inference without a chain round trip during generation.

The x402 EVM batch-settlement scheme offers funded channels, increasing voucher ceilings, per-request maxima, delayed unilateral withdrawals, and claim aggregation with separate payout. It allows an authorized receiver to claim within its ceiling. The voucher alone establishes spending authority. This prototype needs an additional predicate over a signed meter, encrypted bytes and the release material. We implemented that predicate in an isolated contract with a distinct EIP-712 domain. An x402 integration would require a new negotiated scheme or a settlement extension that enforces the predicate on every route to funds. Connecting an existing unconditioned receiver claim would bypass delivery. [Pinned x402 EVM scheme](https://github.com/x402-foundation/x402/blob/b823aa5a723532c51abbad9396f85229a2f6398f/specs/schemes/batch-settlement/scheme_batch_settlement_evm.md) · [EIP-712](https://eips.ethereum.org/EIPS/eip-712)

`open` transfers the deposit to escrow and freezes provider, signer, buyer X25519 key, prices and deadline. The slot ID binds chain, contract, buyer, salt, deposit and every term. A voucher signs the slot, the salted request commitment and a cumulative maximum in token base units. Anyone can relay a valid claim. The contract credits the named provider and lets that provider withdraw. The buyer can pre-open several slots before choosing a prompt. Each slot serves one request. Running out of funded slots puts a deposit transaction on the request path.

**Evidence and decision.** Opening a slot took about 220,000 gas. Funding a second provider from unavailable funds reverted. Retain x402's cumulative accounting pattern and keep the conditional-claim contract experimental. This contract has no x402 wire compatibility, cross-request batch claim, smart-contract-wallet signature handling or reusable balance. The fixed token must implement exact transfers with six decimal places. Actual USDC introduces issuer pause, blacklist and upgrade controls that can delay withdrawal. [Contract](src/DeliveryEscrow.sol) · [Foundry tests](test/DeliveryEscrow.t.sol) · [Circle's contract source](https://github.com/circlefin/stablecoin-evm)

## B2 · Correct release and buyer-only decryption

**Hypothesis.** A finalized provider credit can require publication of both a retrievable response and usable buyer-specific decryption material. The measured signer must bind its own encryption of its own inference output and its own meter to the canonical request.

1. The buyer chooses a private random 32-byte salt and commits to the policy and prompt. The policy input should canonically encode model, tokenizer, runtime and sampling settings. The chain sees only the salted commitment.
2. The fixture encrypts the entire committed output prefix and context to the slot's X25519 key with a libsodium sealed box. It wraps those bytes with a fresh 32-byte release key, random 24-byte nonce and XChaCha20-Poly1305. Associated data binds the slot, job and reader. Each prefix gets independent encryption.
3. The meter signs the four cumulative counters, terminal flag, slot, job, hash of the encrypted package and hash of the release key. Before releasing, the provider validates the registered signer, reader, payout identity, prices, remaining funding, signature and inclusion margin, then reserves the slot in its journal. Generation, counters, encryption and signing share a trust boundary in the proposed design.
4. The contract checks both EIP-712 signatures, commitments, deadline, counters and cap in one claim. The claim call frame contains the complete ciphertext and release when the escrow creates the credit. The buyer discovers the latest delivery by slot, reads its calldata, checks the hash and decrypts. A public observer can unwrap the outer layer after release. The inner layer requires the buyer's private key.

FairSwap enforces a buyer-verifiable predicate for a digital good via a contract adjudicator and compact evidence. A buyer usually cannot commit in advance to the digest of a stochastic inference response. The signer supplies the relation between the job, actual inference, meter, chosen reader and sealed package in this experiment. The EVM verifies commitments and signatures. A compromised signer could bind unusable bytes or fabricated inference. This experiment has software-generated keys and no hardware quote. Public metadata includes payer/provider, timestamps, lengths, counts and prices. Protection of the private prompt, reader key, salts and enclave memory is an explicit assumption. [FairSwap paper](https://eprint.iacr.org/2018/740) · [Sealed boxes](https://doc.libsodium.org/public-key_cryptography/sealed_boxes) · [XChaCha20-Poly1305](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)

**Evidence and decision.** Altered ciphertext, release material, signatures and counters fail. A public observer with the correct release and actual associated data recovers only the sealed box. Retain the property *finalized payment implies publication of a usable package*, conditional on the signer, canonical chain, reader key and archive. Publication can precede finality. Data in a pending, reverted or orphaned transaction can still be read. If a valid claim misses the deadline, the buyer can obtain a free copy. A provider needs a claim-inclusion margin, liquid gas and an upper bound on unfinalized work. With one unsettled request the loss can reach the value of the entire completed request. A rolling authorization bounds newly authorized work and does not itself bound accumulated unpaid receipts. [Cryptographic implementation](exchange.py) · [Reader and visibility checks](test_research.py) · [Canonical-history recovery](local_evm.py)

## B3 · Streaming authorization

**Hypothesis.** Spending ahead within a bounded window reduces buyer signing work at high output rates. Cumulative authorizations let a provider keep a single voucher.

Every run processes four logical seconds with eight tokens per chunk. Independent interval authorizations sign each contiguous range and retain all signatures. Exact cumulative vouchers sign the new total before each chunk. Rolling vouchers authorize up to 250 ms of tokens ahead and refill when half the window remains. All three verify recoverable secp256k1 signatures and enforce the same final budget. The first strategy is an off-chain comparison. The contract accepts the two cumulative strategies. The simulation uses one micro-unit per token. [x402 voucher model](https://github.com/x402-foundation/x402/blob/b823aa5a723532c51abbad9396f85229a2f6398f/specs/schemes/batch-settlement/scheme_batch_settlement_evm.md) · [Benchmark code](stream.py)

| Offered tokens/s | Per-chunk signatures | Exact cumulative signatures | Rolling signatures | Maximum rolling headroom in tokens | Full-prefix delivery CPU over 4 logical seconds |
|---:|---:|---:|---:|---:|---:|
| 50 | 25 | 25 | 25 | 13 | 31 ms |
| 100 | 50 | 50 | 25 | 25 | 66 ms |
| 250 | 125 | 125 | 31 | 63 | 175 ms |
| 500 | 250 | 250 | 31 | 125 | 382 ms |
| 1,000 | 500 | 500 | 31 | 250 | 909 ms |

**Evidence and decision.** At 1,000 tokens/s, authorizing the stream consumed 39.25 ms of CPU for independent ranges, 37.95 ms for exact cumulative and 2.40 ms for rolling. The CPU numbers are medians of five unpaced runs. The separate delivery pass encrypts, signs, verifies and decrypts each full prefix. Each eight-token checkpoint repeated the prefix, sending 4,110,000 encrypted bytes for 16,000 plaintext bytes. Its p95 CPU time was 2.344 ms per checkpoint in this single run. Tests reject overlapping ranges, stale ceilings, wrong jobs and wrong signers. Use rolling cumulative vouchers for further experiments. Full-prefix recovery becomes expensive as streams grow. A production candidate needs append-only chunks and a verifiable availability commitment. These traces exclude GPU generation, network RTT, wallet UI latency and chain inclusion. [Raw samples](results/stream.json)

A second harness drove actual wall-clock arrivals at 50, 100, 250, 500 and 1,000 tokens/second through this authorization logic, receipt signing, full-prefix encryption and buyer decryption. At 1,000 offered tokens/second for two seconds, rolling authorization used 15 buyer signatures and delivered 997.02 tokens/second with 4.125 ms p95 processing time per eight-token checkpoint. Per-chunk and exact cumulative authorization each used 250 signatures. All three completed each nonterminal checkpoint before its next scheduled arrival in that run. This tests one CPU stream, with no inference time, network transfer, hardware wallet or finality latency. Run `uv run --project B --frozen python B/paced_stream.py` from the repository root. [Wall-clock results](results/paced.json)

## B4 · Variable pricing and unilateral refunds

**Hypothesis.** An authorization ceiling and a signed actual meter are sufficient to settle under budget and release unused funds without another buyer signature.

Immutable rates apply to **disjoint** uncached input, cached input, visible output and private reasoning counts. Clients starting with aggregate input/output counters must subtract their subsets exactly once. Each of the four cumulative counts must never regress. The contract computes actual cost, caps it by voucher and deposit, and pays only the change from previously credited cost. A trusted terminal receipt returns the unused deposit to the buyer's withdrawable balance in the same transaction. A lower subsequent voucher cannot revoke an outstanding higher one. The buyer must treat each ceiling as live until the slot closes or expires. [x402 dynamic pricing](https://github.com/x402-foundation/x402/blob/b823aa5a723532c51abbad9396f85229a2f6398f/specs/schemes/batch-settlement/scheme_batch_settlement_evm.md)

**Evidence and decision.** Rates of 3, 1, 2 and 4 micro-USDC times final counters of 100, 100, 200 and 50 produce 1,000. With 410 previously credited, the final increment was 590. The buyer withdrew 500 from the 1,500 deposit. Attempts to exceed the signed maximum, use a ceiling above funding, or replace a decreasing category with a higher-priced one reverted. Retain immutable rates and integer cumulative accounting. Cancellation requires a canonical final meter for the agreed billable prefix. Delayed or lost terminal receipts leave unused funds locked until the deadline. Price precision here is integer micro-USDC per token. Sub-micro-unit tariffs require a defined rational scale and rounding rule. [Executable example](local_evm.py) · [Meter regressions](test/DeliveryEscrow.t.sol)

## B5 · Data availability after disconnection

**Hypothesis.** Publishing a complete encrypted prefix with its claim permits unilateral recovery despite loss of provider storage. A hash alone cannot reconstruct missing bytes.

| Mechanism exercised | Measured cost for a 4,096-byte plaintext | Observed outcome |
|---|---|---|
| Single content-addressed storage directory, assumed separately operated | 4,300 encrypted bytes | Deleting its only copy made recovery from storage impossible |
| Three storage directories | 12,900 encrypted bytes written | Deleting the first copy left a valid recoverable replica. Losing all copies removed storage recovery |
| Full calldata fallback on every successful claim | 5,060 bytes total transaction calldata, approximately 245,000 gas | Buyer recovered from the contract's event and canonical transaction bytes with only local buyer secrets |

**Evidence and decision.** Use full calldata as a reference for small-output recovery. The limit is 32,768 encrypted bytes and 32,564 plaintext bytes with this framing. Over-limit encryption raises an error. Enforce a byte budget before accepting a request. A token limit alone cannot guarantee a bound on encoded response bytes. A claimed checkpoint contains the whole purchased prefix, including the bytes associated with any earlier skipped vouchers. The local filesystem experiment models loss of stores on one machine. Independent operators, network retrieval and correlated outages remain unmeasured. A production guarantee requires a specified retention horizon and at least one reachable archive containing event history and transaction bodies throughout that horizon. Ethereum's history expiry work and finite blob retention make an unqualified permanent-retrieval claim untenable. [Storage trials](local_evm.py) · [Ethereum data storage strategies](https://ethereum.org/developers/docs/data-availability/blockchain-data-storage-strategies/) · [Draft EIP-4444](https://eips.ethereum.org/EIPS/eip-4444) · [EIP-4844](https://eips.ethereum.org/EIPS/eip-4844)

**Forwarded claims.** The tested reader requires the outer transaction to target the escrow and decodes a top-level `claim`. The contract also accepts internal calls. A smart-account, multicall or forwarding contract can submit the same bytes in an internal call frame, including bytes constructed during execution. The `Delivered` event carries only a hash. A standard transaction-and-receipt archive can therefore be insufficient for this reader even after a successful payment. Recovery for arbitrary callers would require an archive that can replay or trace internal inputs plus a compatible reader, or an escrow that publishes the required bytes in its own event or state. The measured recovery guarantee is conditional on direct submission and retained history. [Reader implementation](local_evm.py)

## B6 · Dispute economics

**Hypothesis.** Even a single unilateral settlement can cost more than the request. An admission policy must price the worst-case recovery path.

For a 1,024-byte response, Anvil measured 194,836 gas for the first and final claim and 52,308 for the provider's withdrawal. The table applies `247144 × assumed_gwei × 10^-9 × 2000` to those measured gas units. ETH at $2,000 and the fee levels below are scenario inputs. This table covers a provider collecting a $0.001 request. Buyer funding, buyer withdrawal, any L2 data posting charge and off-chain storage are additional. The contract has no challenge arbitration fee. A timed release, an invalid claim and an accepted claim have different costs. [EIP-1559 fee mechanism](https://eips.ethereum.org/EIPS/eip-1559) · [Scenario data](results/evm.json)

| Effective gas price in gwei | Claim and withdrawal in USD | Multiple of request revenue |
|---:|---:|---:|
| 0.001 | 0.000494 | 0.494× |
| 0.01 | 0.004943 | 4.943× |
| 1 | 0.494288 | 494.288× |
| 20 | 9.885760 | 9,885.760× |

**Evidence and decision.** Break-even for this path is approximately 0.00202 gwei. A rejected wrong-release claim consumed 53,556 gas paid by its submitter. Expiring an abandoned slot consumed 74,582 gas. There is no contract-funded challenge bounty and no obligation for the other party to answer an invalid claim. A malicious party can still impose delay, opportunity cost or a need to submit one's own valid claim. Require funded capacity before costly inference, cap concurrent reservations, and size any minimum economically collectible amount against bytes, gas and remaining time. Delay/on-chain aggregation may amortize fixed costs but creates a larger amount at risk. This prototype accumulates provider credits for one withdrawal, but always publishes a full prefix per claim. It cannot make unrelated individual $0.001 fallback claims economical at 1 gwei. Correlated outages and fee spikes remain material.

## B7 · Concurrency, replay and reorganization

**Hypothesis.** Funded provider-specific slots plus monotonic cumulative accounting prevent reuse of collateral and duplicate payment. Admission also needs one durable job reservation per slot before execution begins.

The provider validates final funding, available ceiling, identity and deadline, then uses the reservation journal before admitting a job. Two worker connections raced to assign distinct jobs to the same slot. Exactly one job was accepted and remained bound when the journal reopened. An idempotent same-job reservation still needs execution deduplication in the worker. A buyer could sign two conflicting first-job authorizations for the same unused slot. If both acquired valid meter signatures, the first canonical claim would bind the slot, and the other job could go unpaid. The on-chain state enforces one winner. A shared and rollback-resistant admission history is necessary to keep competing work from starting. SQLite gives the local race a single writer. Cross-host replicated consensus, clone fencing and restoration after data loss need separate evidence. [Admission journal](admission.py) · [SQLite isolation](https://www.sqlite.org/isolation.html) · [Concurrent test](test_research.py)

**Evidence and decision.** Seven Solidity examples cover over-cap, underfunding, early withdrawal, failed verification, stale counters, replay, cross-provider and cross-chain claims, and deadline boundaries. Stateful Foundry checks ran 128 traces of 48 actions each. In all 6,144 calls aggregate locked funds plus credits equaled custody, all payments fit signed caps and deposits, and each provider's withdrawable and withdrawn balances equaled its own earnings. Forge probes optional invariant-selection interfaces and logs warnings for the absent optional hooks. Its selector table confirms that all five intended actions ran. [Recorded Forge run](results/foundry.txt) · [Test handler and invariants](test/DeliveryEscrow.t.sol)

Anvil reverted a snapshot after funding and the escrow disappeared. It also reverted a partial-to-final settlement, mined a different block and accepted the original final receipt once on the replacement history. The buyer recovered the package by slot ID from that history. Reject pre-final funding for compute admission, retain claim evidence until finality, and reconcile logs by block hash. Anvil models branch replacement. A real chain's finality and censorship behavior were outside this local run. Claims require inclusion strictly before the slot deadline. Expiry is permissionless starting at the deadline; it credits the residual to the buyer. A buyer or provider can withdraw its own credits independently, subject to a working token and chain. [Reorganization experiment](local_evm.py) · [Ethereum finality](https://ethereum.org/developers/docs/consensus-mechanisms/pos/#finality)

## Remaining decision gates

- Verify that the measured runtime derives counters and an append-only private output from the same execution, encrypts to the funded reader, and exclusively controls its signing key. Require canonical encoding of the private request commitment across implementations. Neither the contract nor a generic signature can determine whether a model actually generated the claimed output.
- Demonstrate cross-worker anti-fork state and select an inclusion/finality margin. Provider recovery needs signed authority covering each billable prefix, a retained claim package and transaction inclusion before expiry. Buyer recovery needs the correct private key, reachable history and a functioning token.
- Establish an availability horizon, maximum output size and financially viable fallback on the intended chain. Admission must decline a request outside those limits. Validate the business case with actual network fees and realistic inference traffic before choosing a settlement mechanism.
