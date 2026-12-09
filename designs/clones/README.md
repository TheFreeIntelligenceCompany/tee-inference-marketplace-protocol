# Deployment experiment · separate vaults

**Question.** What changes when each buyer selects a separate custody address for every provider but keeps the same payment and delivery predicate?

The factory deploys an immutable ERC-1167 proxy at a CREATE2 address derived from the caller and label. Each proxy delegates to the baseline escrow deployed for the selected token. A proxy holds its own balance, slot records, credits and EIP-712 domain. The factory cannot upgrade implementations or redirect custody. Choosing one vault per provider is a wallet convention. Other buyers can also open their own slots at that address. The original token's pause and issuer rules still apply. [Factory](src/VaultFactory.sol) · [ERC-1167](https://eips.ethereum.org/EIPS/eip-1167) · [CREATE2](https://eips.ethereum.org/EIPS/eip-1014)

**Experiment.** The buyer starts with exactly 12,000 micro-units and creates two vaults. Four 1 KiB jobs go through each. The test recovers all eight results from direct claim transactions, empties both vaults, and checks each provider received 4,000 and the buyer received 4,000. A claim delivered to the wrong vault fails. Foundry tests caller namespaces, address prediction, duplicate creation, fixed implementation code and independent storage, including 256 randomized value pairs. [Measured case](result.json) · [EVM driver](measure.py) · [Foundry tests](test/VaultFactory.t.sol)

The recorded lifecycle used **23 transactions and 3,416,756 gas**. The economics include both vault creations and the second ERC-20 approval. The common initial allowance, implementation/factory deployment and the disposable negative-test branch are excluded. The comparison control uses a singleton and takes 19 transactions. Existing vaults amortize setup, but splitting custody still requires a buyer payout from each address. The test does not establish improved protection against a shared implementation defect. Select separate vaults when independent custody addresses or wallet policies are an actual requirement. For this workload the singleton is less costly to operate.

```sh
designs/clones/run.sh
```
