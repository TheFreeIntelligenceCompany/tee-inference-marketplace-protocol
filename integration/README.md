# From a metered inference to a recoverable EVM claim

Build the Phase B contracts with `(cd B && forge build)`, then run from the repository root.

```sh
uv run --project B --frozen --with 'cryptography==46.0.5' python integration/attested_delivery.py
```

Two pre-authorized requests execute the actual Phase A integer model on CPU. The translator checks the session lease and metering signature, binds visible token IDs to the request, separates cached and uncached input, and seals a full response to the buyer. An ephemeral Anvil chain verifies the buyer voucher and the translator's EIP-712 signature. A relay presents the ciphertext and release material, then the buyer recovers the response from the transaction. The cold call earned 18 micro-units and the warm call earned 14 against identical 40-unit authorizations. Both trials rejected a modified metering receipt. [Observed output](result.json)

The translator is a software fixture with its own signing key. Hardware acceptance requires measuring that exact translator and binding its settlement signing key, network session key, request policy and buyer key to the same fresh attestation. A software-signed meter, a mock six-decimal token and a local chain make this a boundary and accounting experiment. The Phase D proxy exercises a separate development wallet. Its JSON wire format is an independent candidate. A deployable protocol still needs the same bindings and units at both boundaries.

## Chat through the recommended contract

The [complete local HTTP example](proxy_settlement/README.md) accepts a small OpenAI-compatible chat request, executes the pinned Phase A model, maps its signed meter to the hybrid contract and returns the verified response. The buyer observed both HTTP responses before any settlement block advanced. Two requests later settled together for 39 micro-USDC; the provider withdrew 39 and the buyer recovered the remaining 61. It uses a thin adapter and Phase D's real response normalizer. The full market-routing proxy still uses its development ledger.

## Contract comparison workload

The control case funds eight independent jobs across two alternating providers. Each job has a 1,500-unit reserve, a 1,200-unit signed ceiling, a 1,000-unit actual charge and 1 KiB of private pseudorandom response data. The test retrieves and decrypts every response before the providers and buyer withdraw their credits. Funding, claims and withdrawals enter the total. Deployment, initial allowance, mint and native gas setup are excluded. The stored run took 19 transactions and 3,117,748 gas. Fresh ciphertext changes the exact gas. [Shared workload](workload.json) · [Measured baseline](baseline_cost.json)

```sh
(cd B && forge build)
uv run --project B --frozen python integration/baseline_cost.py
```
