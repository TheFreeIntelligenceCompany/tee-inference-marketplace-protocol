#!/usr/bin/env python3
"""Reference seller: list one machine in the open market, keep the listing right, and collect the earnings.

    python examples/seller.py --url https://HOST:8788 run --bond-usdc 100   # posts the bond
    python examples/seller.py --url https://HOST:8788 leave                 # drain, collect, leave
    python examples/seller.py withdraw ID                                   # 7 days later

The machine itself must run the provider image that buyers approve, so a seller writes no server. See
"List a machine" in the documentation for how to start one. `run` compares the machine with the chain
once a minute and sends only the transactions that are missing, so it can be stopped at any time.

It holds the payee's key, which owns the bond and the earnings. The keeper does not need this key.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import time
from typing import Any

from common import Machine, Sender, connect, load_account
from eth_account.messages import encode_defunct
from web3 import Web3
from web3.logs import DISCARD

from timp import TimpClient, TimpConfig
from timp.market import MARKET_ABI, AttestedTerms, Listing, MarketPolicy, model_key, read_blocked, read_listings
from timp.recovery import DELIVERY_CHANNEL_ABI

TOKEN_ABI = [
    {"type": "function", "name": "approve", "stateMutability": "nonpayable",
     "inputs": [{"name": "spender", "type": "address"}, {"name": "amount", "type": "uint256"}],
     "outputs": [{"name": "", "type": "bool"}]},
    {"type": "function", "name": "allowance", "stateMutability": "view",
     "inputs": [{"name": "owner", "type": "address"}, {"name": "spender", "type": "address"}],
     "outputs": [{"name": "", "type": "uint256"}]},
]
DAY = 86_400
KEEPER_WARNING_SECONDS = 1_800


def log(text: str) -> None:
    print(time.strftime("%H:%M:%S"), text, flush=True)


def usdc(micro: int) -> str:
    return f"{micro / 1_000_000:.6f} USDC"


class Seller:
    def __init__(self, rpc_url: str, policy: MarketPolicy, account: Any) -> None:
        self.w3, self.policy, self.account = connect(rpc_url, policy), policy, account
        self.sender = Sender(self.w3, account)
        self.listed = False  # Whether this program has seen the listing.
        self.registered = False  # Whether it has sent one that may not be visible yet.
        if policy.market is None:
            raise ValueError("the policy does not name the market")
        self.rpc_url = rpc_url
        self.market = self.w3.eth.contract(address=policy.market, abi=MARKET_ABI)
        self.payments = self.w3.eth.contract(address=policy.contract, abi=DELIVERY_CHANNEL_ABI)
        self.token = self.w3.eth.contract(address=self.market.functions.token().call(), abi=TOKEN_ABI)

    # -- Listing ---------------------------------------------------------------------------------

    def listing_of(self, url: str) -> Listing | None:
        """Our listing for this address, whatever its model. One that has left the market is not found."""
        for model in self.policy.models:
            for item in read_listings(self.w3, self.market.address, model, expired=True, sample=False):
                if item.provider == self.account.address and item.url == url:
                    return item
        return None

    def pay_market(self, amount: int) -> None:
        """Let the market take exactly `amount` in the next call."""
        spender = self.market.address
        if self.token.functions.allowance(self.account.address, spender).call() < amount:
            self.sender.send(self.token.functions.approve(spender, amount))

    def register(self, url: str, terms: AttestedTerms, bond: int) -> None:
        least = max(self.market.functions.minBond().call(), self.policy.min_bond)
        if bond < least:
            raise ValueError(f"the bond must be at least {usdc(least)}")
        fee = self.market.functions.feeFor(bond).call()
        log(f"listing {url}: bond {usdc(bond)}, which comes back, and fee {usdc(fee)} for 30 days")
        self.pay_market(bond + fee)
        call = self.market.functions.register(model_key(terms.model), list(terms.rates), url.encode(), bond)
        self.registered = True
        try:
            self.sender.send(call)
        except Exception:
            self.registered = self.sender.unfinished is not None  # False if it certainly had no effect.
            raise
        # Another node may not show it yet, and a second look too early would post a second bond.
        while (item := self.listing_of(url)) is None:
            time.sleep(1)
        log(f"listed with number {item.id}")

    def tick(self, machine: Machine, *, bond: int | None, renew_days: int, collect_from: int) -> None:
        """Compare the machine with the chain, and repair what differs."""
        self.sender.begin()
        terms = machine.check()
        # A buyer refuses blocked software, so do not pay for a listing that nobody can use.
        if self.policy.blocklist:
            blocked = read_blocked(self.w3, self.policy.blocklist, sorted(terms.approvals))
            if blocked:
                names = ", ".join(self.policy.approvals[item] for item in blocked)
                raise RuntimeError(f"buyers no longer use this machine; blocked: {names}. Move to newer software")

        state = machine.request("GET", "/v1/drain", f"TIMP-Drain {self.drain_authorization(machine)}")
        item = self.listing_of(machine.url)
        if item is None:
            # `leave` may be at work in another window. Do not post a new bond behind its back.
            if self.listed:
                raise RuntimeError("the listing has left the market; start this program again to post a new bond")
            if self.registered:
                raise RuntimeError("the new listing is not visible yet; if this goes on, look at the last transaction")
            if state["draining"]:
                raise RuntimeError("the machine is draining and refuses work; restart it before you list it")
            if bond is None:
                raise ValueError("this machine is not listed; give --bond-usdc to list it")
            self.register(machine.url, terms, bond)
        elif item.model != model_key(terms.model):
            raise RuntimeError(f"listing {item.id} is for another model; `leave` with it, then list again")
        else:
            if item.rates != terms.rates:  # Buyers refuse a machine whose price is not the listed one.
                call = self.market.functions.update(item.id, list(terms.rates), machine.url.encode())
                self.sender.send(call)
                log(f"listing {item.id} now shows the prices {terms.rates}")
            left = item.paid_until - self.w3.eth.get_block("latest")["timestamp"]
            if left < renew_days * DAY:
                fee = self.market.functions.feeFor(item.bond).call()
                self.pay_market(fee)
                self.sender.send(self.market.functions.renew(item.id))
                log(f"listing {item.id} renewed for 30 days, {usdc(fee)}")

        self.listed = True

        self.watch_keeper(state)
        self.collect(collect_from)

    # -- Money -----------------------------------------------------------------------------------

    def drain_authorization(self, machine: Machine) -> str:
        """Prove to this start of the machine that we are its payee. A restart makes the proof worthless."""
        meter = (machine.terms or machine.check()).meter
        signed = self.account.sign_message(encode_defunct(text=f"TIMP drain {meter}"))
        return Web3.to_hex(signed.signature)

    def watch_keeper(self, state: dict[str, Any]) -> None:
        """A finished answer that no keeper settles in time is never paid."""
        first = state["first_deadline"]
        if first and first - self.w3.eth.get_block("latest")["timestamp"] < KEEPER_WARNING_SECONDS:
            log(f"WARNING: {state['unsettled_jobs']} job(s) are not settled and the first is lost soon. Is a keeper running?")
        if state["lost_jobs"]:
            log(f"WARNING: {state['lost_jobs']} job(s) worth {usdc(state['lost_micro_usdc'])} ended without payment")

    def collect(self, at_least: int = 1) -> int:
        """Move settled earnings from the payment contract to the payee."""
        if self.payments.functions.credit(self.account.address).call() < at_least:
            return 0
        receipt = self.sender.send(self.payments.functions.withdraw())
        events = self.payments.events.Withdrawn().process_receipt(receipt, errors=DISCARD)
        moved = sum(event["args"]["amount"] for event in events)
        log(f"collected {usdc(moved)}")
        return moved

    # -- Leaving ---------------------------------------------------------------------------------

    def drain(self, machine: Machine, poll_seconds: float = 3.0) -> int:
        """Stop new work and wait until every job is settled or has ended. Only a restart ends a drain.

        Return the number of jobs that ended unpaid meanwhile, because no keeper settled them.
        """
        signature = self.drain_authorization(machine)
        state = machine.request("POST", "/v1/drain", "", {"signature": signature})
        before = state["lost_jobs"]
        shown = None
        while state["safe_to_stop"] is not True:
            now = (state["running_requests"], state["unsettled_jobs"])
            if now != shown:
                log(f"draining: {now[0]} running, {now[1]} not settled")
                shown = now
            time.sleep(poll_seconds)
            state = machine.request("GET", "/v1/drain", f"TIMP-Drain {signature}")
        lost = int(state["lost_jobs"] - before)
        if lost:
            log(f"WARNING: {lost} job(s) ended without payment during the drain")
        log("no work is left on the machine; it can be stopped")
        return lost

    def leave(self, url: str) -> None:
        """Take the listing off the market. The bond stays locked for 7 days."""
        self.sender.begin()
        self.collect()
        item = self.listing_of(url)
        if item is None:
            raise ValueError(f"{url} has no listing of {self.account.address}")
        self.sender.send(self.market.functions.exit(item.id))
        free = self.market.functions.get(item.id).call()[2]
        log(f"left. From {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(free))}: seller.py withdraw {item.id}")

    def withdraw(self, listing_id: int) -> None:
        self.sender.begin()
        bond = self.market.functions.get(listing_id).call()[3]
        self.sender.send(self.market.functions.withdraw(listing_id, self.account.address))
        log(f"the bond of {usdc(bond)} is back")


def buy_one_answer(seller: Seller, machine: Machine, buyer_key_file: str) -> None:
    """The hardware check does not prove that the model and the payments work. A purchase does."""
    terms = machine.terms or machine.check()
    key_file = Path(buyer_key_file).expanduser()
    config = TimpConfig(
        rpc_url=seller.rpc_url, contract_address="", provider_urls=(), private_key=key_file.read_text("utf-8").strip(),
        market_policy=seller.policy, db_path=f"{key_file}.wallet.db",
    )
    with TimpClient(config) as buyer:
        question = [{"role": "user", "content": "Reply with one word."}]
        # One key for each start of the machine, so that a restart of this program buys nothing again.
        answer = buyer.chat(
            terms.model, question, max_tokens=16, provider_url=machine.url, unlisted=True,
            idempotency_key=f"seller-test-{terms.meter}",
        )
    log(f"bought a test answer for {usdc(answer.charge_micro_usdc)}")


def parser() -> argparse.ArgumentParser:
    out = argparse.ArgumentParser(description="Sell answers of one machine in the open market.")
    env = os.environ.get
    out.add_argument("--rpc-url", default=env("TIMP_RPC_URL"), help="your blockchain node (TIMP_RPC_URL)")
    out.add_argument("--policy", default=env("TIMP_MARKET_POLICY", "policy.json"), help="the policy that your buyers use")
    out.add_argument("--key-file", default="~/.timp-keys/owner-key", help="key of the address that the machine pays")
    out.add_argument("--url", help="https://host[:port] of the machine")
    actions = out.add_subparsers(dest="action", required=True)
    run = actions.add_parser("run", help="list the machine and look after it")
    run.add_argument("--bond-usdc", type=float, help="needed to list it the first time")
    run.add_argument("--buyer-key-file", help="another key with a little money, for a test purchase before listing")
    run.add_argument("--renew-days", type=int, default=5, help="renew when fewer days are paid")
    run.add_argument("--collect-usdc", type=float, default=1.0, help="collect when this much is settled")
    run.add_argument("--every", type=float, default=60.0, help="seconds between two looks")
    run.add_argument("--once", action="store_true")
    leave = actions.add_parser("leave", help="drain the machine, collect, and leave the market")
    leave.add_argument("--machine-is-gone", action="store_true", help="do not drain; its unsettled jobs are lost")
    back = actions.add_parser("withdraw", help="take the bond back, 7 days after leaving")
    back.add_argument("id", type=int)
    return out


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if not args.rpc_url:
        raise SystemExit("give --rpc-url or set TIMP_RPC_URL")
    if args.action != "withdraw" and not args.url:
        raise SystemExit("give --url")
    policy = MarketPolicy.load(args.policy)
    policy.require_tools()
    seller = Seller(args.rpc_url, policy, load_account(args.key_file))
    if args.action == "withdraw":
        seller.withdraw(args.id)
        return 0
    machine = Machine(seller.w3, policy, args.url, seller.account.address)
    if args.action == "leave":
        lost = 0 if args.machine_is_gone else seller.drain(machine)
        seller.leave(machine.url)
        return int(lost > 0)

    if args.buyer_key_file and seller.listing_of(machine.url) is None:
        buy_one_answer(seller, machine, args.buyer_key_file)
    bond = None if args.bond_usdc is None else round(args.bond_usdc * 1_000_000)
    while True:
        try:
            seller.tick(machine, bond=bond, renew_days=args.renew_days, collect_from=round(args.collect_usdc * 1_000_000))
        except Exception as exc:
            if args.once:
                raise
            log(f"{type(exc).__name__}: {exc}")  # Nothing is remembered, so the next look starts afresh.
        if args.once:
            return 0
        time.sleep(args.every)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        sys.exit(130)
