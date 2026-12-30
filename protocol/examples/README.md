# Reference programs

One small program for each role in the open market. Read them to learn the protocol, and copy them to start your own.

| Program | Role | Shows |
| --- | --- | --- |
| [`consumer.py`](consumer.py) | Buys answers | Limits on spending, streaming, repeating a request without paying twice, reading a paid answer back from the chain, refunds |
| [`seller.py`](seller.py) | Sells answers of one machine | Checking the machine, a test purchase, listing, keeping price and fee right, collecting, draining, leaving |
| [`keeper.py`](keeper.py) | Turns finished answers into payments | The outbox, asking the contract first, batches, stuck transactions, final payments |

`common.py` holds what the seller and the keeper share. The important part is `Machine`: it sends a secret only to a
machine that passed the policy, and only on the TLS key that the hardware report names.

## Try all three on your computer

It needs Python 3.12 or 3.13 and [Foundry](https://getfoundry.sh). Run this in the `protocol` folder:

```
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dcap]'
python examples/demo.py
```

The contracts, the provider and the three programs are the real ones. The chain is local and the hardware is simulated,
so it costs nothing.

```
consumer ── question, signed permission to pay ──> machine
consumer <── answer, signed receipt ────────────── machine
                                                      │ outbox: encrypted answer, permission, receipt
seller ── lists and drains the machine                v
                                                   keeper ── settleMany ──> payment contract
seller <───────────── collects the earnings ──────────────────────────────────┘
```

## On Base

Install `timp` and `nvattest` and download `policy.json` as in
[Ask your first question](../website/docs-src/quickstart.md). Then make a key for each role with `timp key new FILE`.
`TIMP_RPC_URL` is your blockchain node.

**Consumer.** The key needs a few USDC and a little ETH.

```
export TIMP_RPC_URL=https://mainnet.base.org
python examples/consumer.py ask "Explain a hash in two sentences."
python examples/consumer.py status
python examples/consumer.py refund
```

Without a prompt, `ask` holds a conversation. A deposit can be refunded two hours after it was made.

**Seller.** Start your machine first, as in [List a machine](../website/docs-src/sell.md). The key is the one of the
address that the machine pays. It needs the bond, the fee and a little ETH.

```
python examples/seller.py --url https://YOUR_HOST:8788 run --bond-usdc 100 --buyer-key-file ~/.timp-keys/buyer-key
```

It keeps running. Once a minute it repairs the listing if the machine has another price, renews it in time, collects,
and warns you when no keeper settles your jobs. To leave, stop it, keep the keeper running and use `leave` in place of
`run`. Seven days later, `withdraw ID` returns the bond.

**Keeper.** Write `keeper.json` as in [Get paid](../website/docs-src/keeper.md). The key is one of its own, with a little
ETH.

```
python examples/keeper.py --providers ~/.timp-keys/keeper.json
```

## What the full programs add

- `timp up` gives every program on your computer the OpenAI interface, so a consumer needs no Python.
- `timp market` has more commands for a seller: a daily key, a larger bond, a move to another address.
- `python -m timp.keeper` reads the same `keeper.json`, with more settings. It adds gas budgets, alerts, a ledger for bills, and it copes
  with unreliable nodes. Use it to earn money for others.
