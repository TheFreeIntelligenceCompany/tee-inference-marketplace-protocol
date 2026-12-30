#!/usr/bin/env python3
"""Reference keeper: turn finished answers into payments for the providers that give you a token.

    python examples/keeper.py --providers keeper.json

`keeper.json` has the form that `python -m timp.keeper` reads too. This program takes only these fields:

    {"https://HOST:8788": {"outbox_token": "...", "market_policy": "policy.json", "payee": "0x..."}}

This program speaks the protocol directly, so that it shows what a keeper is:

    1. check the machine, then read its outbox:  GET /v1/outbox
    2. leave out what the contract would refuse
    3. pay up to 16 jobs in one transaction:     settleMany(entries)
    4. when the payment is deep enough, say so:  POST /v1/outbox/ack

It keeps no file. The outbox says what is to do and the contract says what is done, so it can stop at any
moment and start again. If its last transaction still waits then, it pays nothing until that one is done. The contract pays each job once and always pays the provider, so a keeper can waste
its own gas but can neither pay twice nor take the money. `python -m timp.keeper` is the one for production: it
adds gas budgets, alerts, a ledger for bills and recovery on unreliable nodes.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

from common import Machine, Sender, connect, load_account
from web3.exceptions import ContractLogicError
from web3.logs import DISCARD

from timp import ClaimEnvelope, envelope_from_dict
from timp.buyer import GasFeeTooHighError
from timp.market import MarketPolicy
from timp.recovery import DELIVERY_CHANNEL_ABI

MAX_BATCH_JOBS = 16  # Limit of the contract.
MAX_BATCH_BYTES = 110_000  # Encrypted answers in one transaction, to stay below the gas limit of a transaction.
PAGE = 32
ACK_ITEMS = 50
URGENT_SECONDS = 900  # A job that ends within this time is never held for a larger batch.
LOW_ETH_WEI = 10**15
FIELDS = {"outbox_token", "market_policy", "payee"}


def log(text: str) -> None:
    print(time.strftime("%H:%M:%S"), text, flush=True)


@dataclass(frozen=True)
class Job:
    envelope: ClaimEnvelope
    finished_at: int
    draining: bool

    @property
    def key(self) -> tuple[bytes, bytes]:
        return self.envelope.channel, self.envelope.receipt.job


class Keeper:
    def __init__(self, rpc_url: str, providers: Path, account: Any, *, confirmations: int, min_batch: int, max_wait: float):
        self.account, self.confirmations, self.min_batch, self.max_wait = account, confirmations, min_batch, max_wait
        self.machines: list[tuple[Machine, str]] = []
        contracts = set()
        for url, entry in json.loads(providers.read_text("utf-8")).items():
            if set(entry) != FIELDS:  # A limit that is ignored in silence would cost money.
                raise ValueError(f"{url} must have exactly the fields {sorted(FIELDS)}, not {sorted(entry)}")
            policy = MarketPolicy.load(providers.parent / entry["market_policy"])
            policy.require_tools()
            if not self.machines:
                self.w3 = connect(rpc_url, policy)
                self.sender = Sender(self.w3, account)
            contracts.add((policy.chain_id, policy.contract))
            self.machines.append((Machine(self.w3, policy, url, entry["payee"]), f"Bearer {entry['outbox_token']}"))
        if len(contracts) != 1:
            raise ValueError("give at least one provider, and one payment contract for all; run a keeper for each contract")
        self.contract = self.w3.eth.contract(address=contracts.pop()[1], abi=DELIVERY_CHANNEL_ABI)

    def cycle(self) -> int:
        """Look at every provider once. Return the number of jobs that were paid."""
        self.sender.begin()
        if self.w3.eth.get_balance(self.account.address) < LOW_ETH_WEI:
            log(f"WARNING: {self.account.address} has little ETH left for gas")
        jobs: list[Job] = []
        for machine, token in self.machines:
            jobs += self.payable_jobs(machine, token)
        jobs.sort(key=lambda job: job.envelope.valid_until)  # The first one to end goes first.
        if not self.is_time(jobs):
            return 0
        return sum(self.settle(batch) for batch in batches(jobs))

    # -- 1 and 4: the outbox of one machine ------------------------------------------------------

    def outbox(self, machine: Machine, token: str) -> Iterator[Job]:
        path = f"/v1/outbox?limit={PAGE}"
        cursor = ""
        while True:  # To the end: finished jobs at the front must not hide the ones behind them.
            page = machine.request("GET", path + cursor, token)
            for item in page["items"]:
                try:
                    yield Job(envelope_from_dict(item["envelope"]), int(item["created_at"]), page["draining"] is True)
                except (KeyError, TypeError, ValueError) as exc:
                    log(f"{machine.url}: skipped a malformed job: {exc}")
            if not page["next_cursor"]:
                return
            cursor = f"&cursor={page['next_cursor']}"

    def payable_jobs(self, machine: Machine, token: str) -> list[Job]:
        """Return the jobs that the contract would pay now, and tell the machine which ones are paid for good."""
        payable: list[Job] = []
        paid: list[tuple[bytes, bytes]] = []
        # An error ends the look at this machine. The jobs that were read before it are still paid.
        try:
            for job in self.outbox(machine, token):
                if self.contract.functions.paidJob(*job.key).call():
                    paid.append(job.key)
                elif self.would_pay(job, machine.url):
                    payable.append(job)
            self.acknowledge(machine, token, paid)
        except Exception as exc:
            log(f"{machine.url}: {type(exc).__name__}: {exc}")
        return payable

    def acknowledge(self, machine: Machine, token: str, paid: list[tuple[bytes, bytes]]) -> None:
        # A block can still be replaced. Until it is deep enough, the machine keeps the job.
        deep = max(0, self.w3.eth.block_number - self.confirmations)
        final = [key for key in paid if self.contract.functions.paidJob(*key).call(block_identifier=deep)]
        for start in range(0, len(final), ACK_ITEMS):
            items = [{"channel": "0x" + c.hex(), "job": "0x" + j.hex()} for c, j in final[start : start + ACK_ITEMS]]
            # The machine looks at the chain itself. If its node is behind, it lists the job again.
            machine.request("POST", "/v1/outbox/ack", token, {"items": items})

    # -- 2: ask the contract ---------------------------------------------------------------------

    def would_pay(self, job: Job, url: str) -> bool:
        """`claim` checks both signatures, the counted tokens, the deposit and the deadline. A call costs nothing.

        ponytail: one call for each job and cycle; check signatures locally first if outboxes grow to thousands.
        """
        try:
            self.contract.functions.claim(*job.envelope.as_claim_args()).call({"from": self.account.address})
            return True
        except ContractLogicError as exc:
            log(f"{url}: the contract refuses job 0x{job.key[1].hex()[:16]}: {exc}")
            return False

    def is_time(self, jobs: list[Job]) -> bool:
        """Several jobs in one transaction cost less gas each, but no job may wait until it ends."""
        now = time.time()
        return bool(jobs) and (
            len(jobs) >= self.min_batch
            or jobs[0].envelope.valid_until - now < URGENT_SECONDS
            or any(job.draining or now - job.finished_at >= self.max_wait for job in jobs)
        )

    # -- 3: pay ----------------------------------------------------------------------------------

    def settle(self, batch: list[Job]) -> int:
        call = self.contract.functions.settleMany([job.envelope.as_claim_args() for job in batch])
        # Never use the node's estimate: `settleMany` also succeeds when it skips a job for lack of gas.
        gas = 100_000 + sum(285_000 + 32 * len(job.envelope.encrypted) for job in batch)
        try:
            receipt = self.sender.send(call, gas=gas)
        except GasFeeTooHighError as exc:  # Nothing was sent. Smaller transactions may stay below the limit.
            if len(batch) == 1:
                log(f"job 0x{batch[0].key[1].hex()[:16]} waits: {exc}")
                return 0
            half = len(batch) // 2
            return self.settle(batch[:half]) + self.settle(batch[half:])
        paid = self.contract.events.Delivered().process_receipt(receipt, errors=DISCARD)
        amount = sum(event["args"]["amount"] for event in paid)
        log(f"paid {len(paid)} of {len(batch)} job(s), {amount / 1_000_000:.6f} USDC, 0x{receipt['transactionHash'].hex()}")
        return len(paid)


def batches(jobs: list[Job]) -> Iterator[list[Job]]:
    batch: list[Job] = []
    size = 0
    for job in jobs:
        length = len(job.envelope.encrypted)
        if batch and (len(batch) == MAX_BATCH_JOBS or size + length > MAX_BATCH_BYTES):
            yield batch
            batch, size = [], 0
        batch.append(job)
        size += length
    if batch:
        yield batch


def parser() -> argparse.ArgumentParser:
    out = argparse.ArgumentParser(description="Turn finished answers into payments for providers.")
    out.add_argument("--rpc-url", default=os.environ.get("TIMP_RPC_URL"), help="your blockchain node (TIMP_RPC_URL)")
    out.add_argument("--providers", type=Path, default=Path("keeper.json"))
    out.add_argument("--key-file", default="~/.timp-keys/keeper-key", help="a key of its own, with some ETH for gas")
    out.add_argument("--confirmations", type=int, default=15, help="blocks after which a payment is final")
    out.add_argument("--min-batch", type=int, default=1, help="wait for this many jobs")
    out.add_argument("--max-wait", type=float, default=300.0, help="but hold no job for more than these seconds")
    out.add_argument("--every", type=float, default=15.0, help="seconds between two cycles")
    out.add_argument("--once", action="store_true")
    return out


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if not args.rpc_url:
        raise SystemExit("give --rpc-url or set TIMP_RPC_URL")
    keeper = Keeper(
        args.rpc_url, args.providers.expanduser(), load_account(args.key_file),
        confirmations=args.confirmations, min_batch=args.min_batch, max_wait=args.max_wait,
    )
    log(f"keeper {keeper.account.address} works for {len(keeper.machines)} provider(s)")
    while True:
        try:
            keeper.cycle()
        except Exception as exc:
            if args.once:
                raise
            log(f"{type(exc).__name__}: {exc}")
        if args.once:
            return 0
        time.sleep(args.every)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        sys.exit(130)
