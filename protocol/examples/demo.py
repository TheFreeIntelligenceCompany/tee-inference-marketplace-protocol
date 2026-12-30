#!/usr/bin/env python3
"""Run the seller, the consumer and the keeper together on this computer. Costs nothing.

    python examples/demo.py

Needs Foundry (`anvil` and `forge`). The contracts, the provider and the three programs are the real ones.
Only the chain is local, and the hardware is simulated, see `scripts/market_simulator.py`.
"""

from __future__ import annotations

from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import re
import sys

EXAMPLES = Path(__file__).resolve().parent
sys.path[:0] = [str(EXAMPLES), str(EXAMPLES.parent / "scripts")]

from market_simulator import OUTBOX_TOKEN, LocalMarket, Provider, local_market  # noqa: E402

import consumer  # noqa: E402
import keeper  # noqa: E402
import seller  # noqa: E402


class Setup:
    """The files that each participant has on its own computer."""

    def __init__(self, market: LocalMarket) -> None:
        self.market = market
        self.policy = market.dir / "example-policy.json"
        self.policy.write_text(json.dumps({**market.policy_data, "market": market.contract.address}), "utf-8")
        self.common = ["--rpc-url", market.rpc_url]
        self.buyer, self.buyer_key = market.wallet()
        self.keeper_account, self.keeper_key = market.wallet()
        self.wallet = market.dir / "example-consumer.db"

    def sell(self, machine: Provider, *args: str) -> int:
        own = ["--policy", str(self.policy), "--key-file", str(machine.key_file), "--url", machine.url]
        return seller.main([*self.common, *own, *args])

    def buy(self, *args: str) -> int:
        own = ["--policy", str(self.policy), "--key-file", str(self.buyer_key), "--wallet", str(self.wallet)]
        return consumer.main([*self.common, *own, "--confirmations", "1", *args])

    def keep(self, *machines: Provider, options: tuple[str, ...] = ()) -> int:
        providers = self.market.dir / "example-keeper.json"
        providers.write_text(json.dumps({
            m.url: {"outbox_token": OUTBOX_TOKEN, "market_policy": self.policy.name, "payee": m.account.address}
            for m in machines
        }), "utf-8")
        own = ["--providers", str(providers), "--key-file", str(self.keeper_key), "--confirmations", "1", "--once"]
        return keeper.main([*self.common, *own, *options])

    def credit(self, machine: Provider) -> int:
        return int(self.market.channel.functions.credit(machine.account.address).call())


def main() -> int:
    with local_market() as market:
        setup = Setup(market)
        machine = market.provider()

        print("\n== The seller lists its machine")
        setup.sell(machine, "run", "--bond-usdc", "100", "--once")

        print("\n== The consumer asks, and knows only the policy")
        shown = io.StringIO()
        with redirect_stderr(shown):
            setup.buy("ask", "Is this market open?")
        print(shown.getvalue().strip())
        channel, job = re.search(r"channel (0x\w+), job (0x\w+)", shown.getvalue()).groups()  # type: ignore[union-attr]

        print("\n== The keeper turns the answer into a payment")
        setup.keep(machine)
        market.w3.provider.make_request("evm_mine", [])  # type: ignore[arg-type]
        setup.keep(machine)  # Tells the machine that the payment is final.

        print("\n== The consumer reads the paid answer back from the chain, without the provider")
        setup.buy("recover", channel, job)

        print("\n== The seller collects and leaves")
        setup.sell(machine, "leave")
        print("\nAll three programs worked together.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
