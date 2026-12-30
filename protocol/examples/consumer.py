#!/usr/bin/env python3
"""Reference consumer: buy private answers in the open market.

    python examples/consumer.py ask "Explain a hash in two sentences."
    python examples/consumer.py status
    python examples/consumer.py recover CHANNEL JOB   # read a paid answer back from the chain
    python examples/consumer.py refund                # take back deposits that have ended

`TimpClient` finds a provider, checks its hardware and software, opens a deposit, signs a permission
for each request and verifies the signed answer. This program adds what an application must do itself:
set limits, repeat a request without paying twice, show the cost, and take unused money back.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
import time
from typing import Any
import uuid

from timp import TimpClient, TimpConfig
from timp.buyer import IdempotencyConflictError
from timp.client import ProviderInferenceError
from timp.recovery import RecoveryReader

ATTEMPTS = 3


@dataclass(frozen=True)
class Answer:
    text: str
    cost_micro_usdc: int
    channel: str
    job: str
    finish_reason: str


def open_client(args: argparse.Namespace) -> TimpClient:
    return TimpClient(
        TimpConfig(
            rpc_url=args.rpc_url,
            market_policy=args.policy,  # Names the chain, the market and the payment contract.
            contract_address="",
            provider_urls=(),
            private_key=Path(args.key_file).expanduser().read_text("utf-8").strip(),
            db_path=Path(args.wallet).expanduser(),
            budget_micro_usdc=round(args.budget_usd * 1_000_000),  # Most money locked in deposits.
            daily_micro_usdc=round(args.daily_usd * 1_000_000),  # Most money spent in 24 hours.
            confirmations=args.confirmations,
        )
    )


def ask(
    client: TimpClient,
    model: str,
    messages: list[dict[str, Any]],
    *,
    max_tokens: int = 512,
    key: str,
    show: Callable[[str], None] = lambda text: None,
) -> Answer:
    """Stream one answer to `show`. Its text is final only when this returns, because the signature comes last.

    Every attempt has the same key, so the provider sends the stored answer again and is paid once. A new
    key would be a new payment.
    """
    if not key.strip():
        raise ValueError("the key is empty, so every attempt would be a new payment")
    text = ""
    for attempt in range(1, ATTEMPTS + 1):
        received = ""
        finish = "unknown"
        receipt: dict[str, Any] = {}
        try:
            for chunk in client.chat_stream(model, messages, max_tokens=max_tokens, idempotency_key=key):
                choice = chunk["choices"][0] if chunk.get("choices") else {}
                received += choice.get("delta", {}).get("content") or ""
                if received.startswith(text):  # A repeated answer starts from its beginning.
                    show(received[len(text) :])
                    text = received
                finish = choice.get("finish_reason") or finish
                receipt = chunk.get("timp") or receipt
            # The client gives a cost only after all checks. A stored answer names it in its first chunk already.
            if "actual_charge" not in receipt:
                raise RuntimeError("the answer ended without a signed receipt")
            if received != text:
                raise RuntimeError("the repeated answer differs from the text that was already shown")
            return Answer(received, receipt["actual_charge"], receipt["channel_id"], receipt["job_id"], finish)
        except ProviderInferenceError:
            # Raised after the permission to pay was signed. Earlier faults are handled inside the client.
            if attempt == ATTEMPTS:
                raise
            time.sleep(attempt)
    raise AssertionError("unreachable")


def recover(client: TimpClient, channel_hex: str, job_hex: str) -> tuple[str, int]:
    """Return a paid answer and its price without the provider.

    The contract pays a provider only together with the encrypted answer, so this works for every paid job.
    It needs the wallet file and the reader key: only that key opens the answer.
    """
    channel_id, job = (bytes.fromhex(value.removeprefix("0x")) for value in (channel_hex, job_hex))
    channel = client.wallet.get_channel(channel_id)
    reader = RecoveryReader(client.w3, client.config.contract_address, confirmations=client.config.confirmations)
    found = reader.recover(channel_id, job, client.wallet.reader_sk, from_block=channel.opened_block or 0)
    # A node can invent logs. The signature of the machine cannot be invented.
    paid = client.wallet.signed_charge(client.w3, channel_id, job, found.tx_hash, package_hash=found.package_hash)
    answer = json.loads(found.plaintext)
    if "statement" in answer:  # A machine that also signs its settings puts the answer inside that statement.
        answer = answer["statement"]["result"]
    return answer["content"], paid


def usd(micro: int) -> str:
    return f"{micro / 1_000_000:.6f} USDC"


def parser() -> argparse.ArgumentParser:
    out = argparse.ArgumentParser(description="Buy private answers in the open market.")
    env = os.environ.get
    out.add_argument("--rpc-url", default=env("TIMP_RPC_URL"), help="your blockchain node (TIMP_RPC_URL)")
    out.add_argument("--policy", default=env("TIMP_MARKET_POLICY", "policy.json"), help="software and hardware you accept")
    out.add_argument("--key-file", default="~/.timp-keys/key", help="made by `timp key new`")
    out.add_argument("--wallet", default="~/.timp/wallet.db", help="records deposits and answers; the same file as for `timp`")
    out.add_argument("--budget-usd", type=float, default=1.0)
    out.add_argument("--daily-usd", type=float, default=1.0)
    out.add_argument("--confirmations", type=int, default=2)
    actions = out.add_subparsers(dest="action", required=True)
    question = actions.add_parser("ask", help="buy one answer, or hold a conversation if there is no prompt")
    question.add_argument("prompt", nargs="?")
    question.add_argument("--model", help="default: the only model of the policy")
    question.add_argument("--max-tokens", type=int, default=512)
    question.add_argument("--key", help="repeat an earlier request without paying twice")
    actions.add_parser("status", help="show money and deposits")
    back = actions.add_parser("recover", help="read a paid answer back from the chain")
    back.add_argument("channel")
    back.add_argument("job")
    actions.add_parser("refund", help="take back deposits that have ended")
    return out


def run_ask(client: TimpClient, args: argparse.Namespace) -> int:
    models = list(client.config.market_policy.models)
    if args.model is None and len(models) != 1:
        raise ValueError(f"name one of these with --model: {', '.join(models)}")
    model = args.model or models[0]
    messages: list[dict[str, Any]] = []
    while True:
        try:
            prompt = args.prompt or input("> ").strip()
        except EOFError:
            return 0
        if not prompt:
            return 0
        messages.append({"role": "user", "content": prompt})
        key = args.key.strip() if args.key is not None else f"consumer-{uuid.uuid4().hex}"
        try:
            answer = ask(
                client, model, messages, max_tokens=args.max_tokens, key=key,
                show=lambda text: print(text, end="", flush=True),
            )
        except IdempotencyConflictError:
            raise  # The key belongs to another question.
        except BaseException:  # Ctrl-C too.
            record = client.wallet.get_idempotency_record(key) if key.strip() else None
            if record is not None:
                print("\n[This request may have been paid.", file=sys.stderr)
                if len(messages) == 1:  # A later question depends on the conversation, which ends here.
                    print(f"To get its answer without a second payment, ask the same again with --key {key}", file=sys.stderr)
                print(
                    f"Once a keeper has settled it: recover 0x{record.channel_id.hex()} 0x{record.job_id.hex()}]",
                    file=sys.stderr,
                )
            raise
        messages.append({"role": "assistant", "content": answer.text})
        print(f"\n[{usd(answer.cost_micro_usdc)}, channel {answer.channel}, job {answer.job}]", file=sys.stderr)
        if answer.finish_reason == "length":
            print("[the answer was cut at --max-tokens]", file=sys.stderr)
        if args.prompt:
            return 0
        args.key = None  # It named the first request only.


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if not args.rpc_url:
        raise SystemExit("give --rpc-url or set TIMP_RPC_URL")
    with open_client(args) as client:
        client.on_notice = lambda _kind, text: print(f"[{text}]", file=sys.stderr)
        if args.action == "ask":
            return run_ask(client, args)
        if args.action == "status":
            now = client.status()
            print(f"{now.buyer_address} on chain {now.chain_id}")
            print(f"wallet: {usd(now.usdc_balance_micro)}, {now.eth_balance_wei / 10**18:.6f} ETH")
            print(f"open deposits: {usd(now.total_remaining_micro_usdc)} in {len(now.active_channels)} channel(s)")
            print(f"ready to refund: {usd(now.expired_micro_usdc + now.credit_micro_usdc)}")
            return 0
        if args.action == "recover":
            text, paid = recover(client, args.channel, args.job)
            print(text)
            print(f"[paid {usd(paid)}]", file=sys.stderr)
            return 0
        result = client.reclaim()
        print(f"closed {len(result.closed_channels)} deposit(s), received {usd(result.withdrawn_micro_usdc)}")
        for error in result.errors:
            print(f"error: {error}", file=sys.stderr)
        return int(bool(result.errors))


if __name__ == "__main__":
    raise SystemExit(main())
