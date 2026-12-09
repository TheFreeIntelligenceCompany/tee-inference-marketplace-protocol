# TEE inference marketplace protocol research

This repository asks what a buyer can verify, what a provider can collect after a disconnect, and how much evidence belongs in a settlement contract. It contains executable experiments, their measurements and decisions. The GPU and contract work have separate acceptance criteria.

## Research map

| Phase | Questions covered | Evidence |
| --- | --- | --- |
| [A · Verifiable inference](A/README.md) | A1–A6. Attestation, loaded bytes, all-rank coverage, metering, overhead and key lifecycle | CPU model with signed meters, real archived TDX evidence, GPU verifier and paired workload runner |
| [B · Settlement and fair exchange](B/README.md) | B1–B7. Prefunding, encrypted delivery, streaming ceilings, variable price, retrieval, disputes and concurrency | Solidity escrow, Foundry invariants, local Anvil recovery, stream timings and gas by payload size |
| [C · Reliability](C/README.md) | C1–C7. Disappearance, migration, cancellation, privacy, economic abuse and formal checking | Process crashes, concurrent writers, encrypted spills, 14 disconnect cuts and a TLA+ model with negative controls |
| [D · Market interoperability](D/README.md) | D1–D7. Model identifiers, discovery, prices, cache affinity, engines, buyer proxy and governance | Runnable HTTP marketplace with multiple providers, engine adapters, rebuild witnesses and buyer policies |
| [Cross-phase integration](integration/README.md) | Does the meter drive the contract and can the returning buyer recover the result? | Cold and cached requests using a real software inference path, signed vouchers and a local EVM |
| [DeepSeek hardware](hardware/README.md) | What hardware can serve V4.1 Flash and where can a researcher obtain a confidential VM? | Pinned release inventories, versioned deployment profiles, access routes and cost assumptions |

The second fleet built [six contract designs and a decision record](designs/README.md). The [interactive protocol draft](designs/PROTOCOL.md) describes how to fund a provider, authorize work, settle a batch and recover an answer. The [verification record](VERIFICATION.md) links directly to the measured results, including the [live CPU trials with vLLM and SGLang](D/engine-trials/README.md).

The [invariant register](INVARIANTS.md) links the ten desired guarantees to the evidence and names where each can fail. Hardware acceptance requires an independently measured launcher, fresh CPU and device evidence, reference values for the precise deployment, and a protected transport bound to the service. The software signer in the local tests is a deliberate trust assumption.

## Reproduce the local research

Install Git, uv, Node.js 22 or newer, Foundry (`forge` and `anvil`), a JDK and curl. The first run fetches the pinned Python packages, Solidity compiler and TLC jar. Run the following from the checkout.

```sh
./check-research.sh
./check-designs.sh
```

To exercise one complete buyer journey, run `./integration/proxy_settlement/run.sh`. A local chat client receives two metered CPU-model answers, then checks them against the payloads recovered after a single batch settlement. [Chat-to-settlement example](integration/proxy_settlement/README.md)

Every phase has a shorter command in its own README. Recorded JSON and test reports are included alongside the experiments. Repeated EVM runs use fresh keys and ciphertext, which slightly change calldata gas. Local wall-clock timings depend on the host. All blockchain experiments use an ephemeral chain and mock USDC. Nothing deploys to a funded network.

## What the priority experiments establish

1. **Hardware-attested model identity.** The CPU experiment executes the pinned artifact bytes, rejects substitution and signs usage. Local verification accepted three fresh public TDX worker quotes and eight Hopper reports per bundle for a DeepSeek-labeled service. An independently established link to the selected model bytes, switch fabric and request remains open.
2. **Atomic inference settlement.** A successful local claim transfers a bounded amount to provider credit and publishes the buyer-bound encrypted result and release. Public transaction visibility, chain reorganization, unavailable archives and a malicious meter all limit the guarantee.
3. **Streaming channels.** A signed spending window bounds authorization headroom and reduces wallet signatures. An additional limit on unsettled work is needed to bound provider loss. Full-prefix snapshots give a simple recovery point at increasing bandwidth cost. A meaningful comparison includes the price of archive retention and forced recovery.
4. **Disconnect recovery.** Confirmed funding, a pre-signed job voucher and a retained checkpoint can finish after either peer leaves. The bounded TLA+ run covers 11,120 distinct states. Both an archive-omission counterexample and a missed-claim-deadline counterexample are reproducible.
5. **Commercial-scale overhead.** The benchmark harness and sourcing guide are ready. There are no paired live confidential/conventional measurements. Commercial competitiveness and failover behavior on a real fabric remain open.
