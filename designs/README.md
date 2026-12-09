# Which contract structure earned a place in the protocol?

**Use the event-based bilateral channel as the reference for interactive inference.** Fund a reusable allocation per provider, authorize jobs individually off-chain and allow a permissionless keeper to present one receipt or a batch. Publish buyer-encrypted recovery data from the settlement contract itself. This combination handles prompts chosen after funding, a returning buyer, an offline provider after durable handoff, and a relayer that forwards an internal contract call. On the shared workload it cut the baseline's gas by about 53%. [Hybrid implementation and tests](hybrid/README.md)

**For a known queue, the precommitted batch is cheaper.** It used six transactions and 668,565 gas, including payouts, to settle eight 1 KiB jobs. Its buyer must commit the eight job IDs before funding. The current recovery client also assumes direct submission. Both conditions matter for agentic workloads whose next prompt depends on the previous answer. [Batch implementation and fallback](batch/README.md)

## Matched eight-job experiment

One buyer starts with 12,000 micro-USDC of mock collateral. Two providers alternate. Each job reserves 1,500, authorizes at most 1,200 and earns 1,000 for the same four disjoint token counts. Each response is 1 KiB before encryption. Every row in the normal scenario recovered eight buyer-readable outputs, paid 8,000 to providers and returned 4,000 to the buyer. The local chain uses the Cancun gas schedule, Solidity 0.8.28 and 200 optimizer runs with IR. The meter is a software fixture. [Workload](../integration/workload.json) · [Comparison validator](compare.py)

| Design | Transactions | Calldata bytes | Gas | Gas/job | Break-even gwei |
| --- | ---: | ---: | ---: | ---: | ---: |
| Per-request escrow | 19 | 18,508 | 3,117,748 | 389,718 | 0.00128 |
| Two minimal-proxy vaults | 23 | 18,652 | 3,416,756 | 427,094 | 0.00117 |
| Bilateral channel | 15 | 16,636 | 1,615,217 | 201,902 | 0.00248 |
| Batch | 6 | 14,552 | 668,565 | 83,571 | 0.00598 |
| Availability challenge | 9 | 6,500 | 1,314,466 | 164,308 | 0.00304 |
| Dynamic batch + recovery events | 8 | 16,928 | 1,463,514 | 182,939 | 0.00273 |

Break-even values assume $2,000/ETH, $0.001 per job, and that settlement can consume the full inference revenue. They exclude compute, storage, data publication fees on other chains and capital costs.

Counts include operational transactions from funding to final withdrawal. Initial contract deployment, token minting, native gas funding and the buyer's first ERC-20 allowance are common setup exclusions. The clone row includes creation of both vaults and a second allowance. The challenge row's happy path has no bonded challenge. Its failure scenarios record the bond and identify setup exclusions separately. Timing and expense for retaining data, watching a chain, waiting for a deadline, and supplying collateral are outside the gas totals. Those differences can dominate a deployment decision. Network fees and modern calldata floors can diverge from Cancun. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)

| Candidate | Who can select jobs after funding? | What gets a returning buyer the output? | What the comparison teaches |
| --- | --- | --- | --- |
| [Per-request escrow](../B/README.md) | Buyer can fill a previously opened one-job slot | Direct claim calldata containing a complete encrypted prefix | Simple control with bounded financial exposure per slot. Repeated funding dominates the small-job workload. |
| [Minimal-proxy vaults](clones/README.md) | Same as the control | Same direct transaction reader | Two custody addresses add deployments, approvals and separate buyer withdrawals. Choose clones for segregation, where those costs have a purpose. |
| [Reusable channel](channel/README.md) | Buyer signs each job against confirmed provider capacity | Direct claim plus inclusion and archive checks | Two funds cover all eight jobs. Wallet and provider journals check outstanding ceilings before work. An ordinary reader can miss internally submitted claim data. |
| [Precommitted batch](batch/README.md) | Buyer fixes the authorized jobs at funding | Direct aggregate publication or a two-sibling individual proof with its package | Lowest measured gas for known work. Falling back for every leaf increases calldata and cost. |
| [Availability challenge](challenge/README.md) | Jobs fill funded lanes under the candidate's voucher rules | Archive download, or a timely bonded challenge followed by forced publication | Lowest happy-path calldata. With all copies of one package lost and the watcher offline, all eight jobs were paid and only seven remained retrievable. |
| [Dynamic batch with recovery events](hybrid/README.md) | Buyer signs individual jobs after funding | Per-job canonical event containing buyer-bound ciphertext and release | Eight responses were delivered off-chain before the block advanced. Batching then paid both providers, and event recovery also worked through a forwarded claim. |

The optimistic experiment's forced-publication run recovered all eight outputs in 11 transactions and used 1,437,417 gas. A successful challenge that went unanswered paid only seven jobs and returned the other job's funds. The 24-hour watch window, one-hour answer window, bond and continued storage are part of its service terms. A watcher cannot recreate data after every copy disappears. [All five challenge outcomes](challenge/result.json)

## Economic threshold

The reference B claim and provider withdrawal for a single 1 KiB output were also priced against a real read-only Base mainnet snapshot. At block 68,026,419, the execution, L1 publication and operator components together produced an estimate of **$0.00212**, using the sampled ETH/USD spot price. That exceeds the $0.001 request value before compute and buyer costs. This combines local execution gas with the remote fee oracle. It is an estimate for that single baseline path and moment, not a fee measured on a broadcast transaction or a price for the other five designs. The oracle client can refresh the inputs. [Measured inputs](tooling/base-fee.json) · [Read-only fee tool](tooling/base_fee.py) · [Base fee components](https://docs.base.org/base-chain/network-information/network-fees)

## Interactive settlement sequence

```mermaid
sequenceDiagram
    participant B as Buyer wallet
    participant P as Provider and meter
    participant K as Keeper
    participant C as Settlement contract
    B->>C: Prefund a provider allocation
    B->>P: Appraise session and sign job ceiling
    P->>P: Reserve capacity, run model, store signed claim
    P-->>B: Encrypted output and release over the private channel
    B->>B: Check voucher, receipt and charge, then decrypt
    P-->>K: Durable claim envelope
    K->>C: Present one claim or a batch before expiry
    C-->>B: Emit encrypted recovery record per paid job
    C-->>P: Credit actual metered charge
    K->>C: Close expired allocation
    C-->>B: Credit unused balance
```

Confirmed funding can precede many user requests. The provider needs a callable settlement path after the buyer disconnects, and the returning buyer needs a canonical recovery path after the provider disappears. Billing begins from the signed counters and accepted authorization. The research journal's acknowledgement establishes a local cancellation boundary; enforcing that boundary in a production execution session is still open.

## What belongs on-chain

- **Custody, authority and expiry.** Use exact-transfer accounting for the selected token. Bind buyer, provider, meter, reader key, rates, version and deadline to the channel. Bind every voucher to its chain, contract, channel, job and ceiling. A job can pay at most once in its channel. A wallet also needs to deduplicate its own logical requests across providers.
- **A verifiable settlement predicate.** Verify authority, actual charge and delivery commitment together. Use disjoint counters so cached input and hidden reasoning are charged once. The hybrid uses micro-USDC per million tokens and floors once per terminal job. Positive charges below the token base unit need an explicitly agreed dust policy.
- **Direct and batched submission.** A keeper can amortize transaction overhead without acquiring custody. The provider retains a unilateral single-claim path. A skipped or reverted claim can expose its release bytes. Credit only successful jobs, keep a deadline margin, and bound the value of work released before finality.
- **An observable recovery record.** A job-indexed event with encrypted bytes and buyer-bound release survives arbitrary forwarding in the prototype. Archive availability for the promised retention period, the buyer's private key and canonical finality remain necessary. Enforce a size limit that makes the advertised fallback affordable.

## What belongs in the surrounding tooling

| Component | Responsibility and evidence |
| --- | --- |
| Buyer wallet and provider admission journal | Reserve locally against confirmed funding. Reject simultaneous overcommit and replay. Store a durable claim package before releasing output. The channel tests independent provider journals, restart, replay and chain replacement. [Wallet and observer](channel/client.py) |
| Attestation and pricing policy | Pin model and runtime bytes, every participating rank, fabric, recipient and receipt signer. Select acceptable collateral age and firmware. Obtain fresh attestation before releasing private prompts. The public production evidence established CPU and GPU state; model-to-key binding still needs a controlled deployment. [Verification evidence](../hardware/README.md) |
| Off-chain delivery | Verify a prepared voucher and receipt before paying credit to the provider on-chain. In the hybrid test, the buyer verified the price, both signatures and ciphertext, then decrypted each HTTP response before a chain write. Finality, durable relay and funding checks protect the provider after release. [Fast-path verifier](hybrid/fast_path.py) |
| Indexer and recovery client | Track finalized events by contract, channel and job, handle reorgs, validate publication hashes and decrypt for the authorized buyer. The event reader recovered the output when the outer transaction input contained only a selector. [Hybrid reader](hybrid/measure.py) |
| Market proxy | Discover signed quotes, apply buyer-local runtime and spending policies and expose an OpenAI-compatible API. The Phase D proxy uses its own development ledger. A [thin chat adapter](../integration/proxy_settlement/README.md) connects a signed CPU inference to this exact contract and verifies both HTTP responses against recovered event data. Integrating the full market router and production attested transport remains open. [Proxy and adapters](../D/README.md) |

## Decision boundary

The hybrid is a reference for the next specification draft. Ratifying it still depends on live measured code controlling the signing key, multi-GPU fabric and loader verification, bounded and paid archive retention, streaming receipt integration, cross-host journal fencing and realistic throughput under confidential operation. A production contract would also need a security review, a target-chain fee/finality model and deployment-specific token behavior tests. The fixed batch merits its own negotiated settlement mode for prepaid known queues. A buyer accepting challenge-based availability must opt into that weaker offline guarantee.

Run `./check-designs.sh` from the repository to compile and test all candidates, execute the measurements on fresh Anvil chains and validate the resulting balances, recovery counts and costs. Run `python3 designs/compare.py` to read the stored comparison without dependencies or network access.
