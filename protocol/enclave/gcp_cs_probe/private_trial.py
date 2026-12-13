"""Synthetic-only driver for the IAP testbed. No production traffic or mainnet."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time

from coincurve import PrivateKey
from nacl.public import PrivateKey as Reader
from nacl.exceptions import CryptoError

from private_client import SettledButUnverified, StartupError, connect, prove, purchase, recover, restore
from private_attestation import _revoked_values
from private_engine import validate_chat
from private_receipt import SELLER
from private_frame_scan import PrivateFrameScanner
from private_transport import receive, send
from qwen_chain import Chain
from qwen_keeper import KEEPER
from qwen_link import digest, encode
from timp.wire import address_from_privkey, envelope_from_dict, envelope_to_dict, voucher_from_dict


def report(**observations):
    print(json.dumps(observations, sort_keys=True), flush=True)


def synthetic(case):
    if case in ("single", "paired"):
        return validate_chat({"messages": [{"role": "user",
                                             "content": "Reply with the first five prime numbers."}],
                              "tools": []}, 32)
    if case not in ("one", "two", "leave", "cancel", "tool"):
        raise ValueError("unknown synthetic case")
    marker = secrets.token_hex(16)
    chat = {"messages": [
        {"role": "system", "content": "Follow the requested format precisely. Answer concisely."},
        {"role": "user", "content": "Repeat only this code, without extra words. " + marker}
    ], "tools": []}
    if case == "tool":
        chat["messages"][-1]["content"] = "Call lookup with code " + marker
        chat["tools"].append({"type": "function", "function": {
            "name": "lookup", "description": "Look up the entry for one code.",
            "parameters": {"type": "object", "properties": {"code": {"type": "string"}},
                           "required": ["code"], "additionalProperties": False}}})
    return validate_chat(chat, 128)


def batch_size_for_case(case):
    return 2 if case == "paired" else 1


def limit_for_case(case):
    return 32 if case in ("typo", "single", "paired") else 128


def flags(root, markers):
    """Run locally as a test observer, never send a search term to the seller."""
    required = [m.encode() for m in markers if m]
    if not required or not root.is_dir() or root.is_symlink():
        raise ValueError("missing observation inputs")
    checked = 0
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
            raise ValueError("unsafe observation path")
        raw = path.read_bytes()
        if any(marker in raw for marker in required):
            raise ValueError("private marker observed")
        checked += 1
    if not checked:
        raise ValueError("no observable files")
    return {"files_checked": checked, "markers": 0}


def scan_claim(chain, outbox, voucher, marker):
    """Compare a local synthetic marker against the canonical keeper submission."""
    from private_relay import status
    # status verifies the persisted claim against both contract events and
    # the transaction. The marker never enters any lookup argument.
    public = status(outbox, channel=voucher.channel, job=voucher.job)
    if public["state"] != "settled":
        raise ValueError("unconfirmed public observation")
    txid = public["tx"]
    tx = chain.w3.eth.get_transaction(txid)
    receipt = chain.w3.eth.get_transaction_receipt(txid)
    if (not receipt["logs"] or receipt["status"] != 1 or not tx["input"]
            or bytes(tx["hash"]) != bytes.fromhex(txid[2:])
            or bytes(receipt["transactionHash"]) != bytes(tx["hash"])):
        raise ValueError("incomplete public observation")
    fields = [encode(public), bytes(tx["input"])]
    for event in receipt["logs"]:
        fields.append(bytes(event["data"]))
        fields.extend(bytes(topic) for topic in event["topics"])
    if any(marker.encode() in field or bytes.fromhex(marker) in field for field in fields):
        raise ValueError("private marker observed")
    return len(receipt["logs"])


def accept_record(path, record):
    from private_relay import store
    if set(record) != {"envelope", "meter", "buyer"}:
        raise ValueError("unexpected relay data")
    env = envelope_from_dict(record["envelope"])
    if encode(envelope_to_dict(env)) != encode(record["envelope"]):
        raise ValueError("unapproved envelope fields")
    created = store(path, env, buyer=record["buyer"], meter=record["meter"])
    if type(created) is not bool:
        raise ValueError("relay store did not report whether it created a record")
    return env, created


def collect(path, count):
    if not 1 <= count <= 8:
        raise ValueError("invalid order count")
    seen = []
    created = 0
    deadline = time.monotonic() + 900
    while created < count and time.monotonic() < deadline:
        with connect() as peer:
            peer.settimeout(25)
            send(peer, {"pull": seen})
            record = receive(peer)["record"]
        if record is None:
            continue
        env, is_new = accept_record(path, record)
        claim_id = digest(b"public-claim", record).hex()
        if claim_id not in seen:
            seen.append(claim_id)
        if is_new:
            created += 1
        report(durable=is_new, channel=env.channel.hex(), job=env.receipt.job.hex())
    if created != count:
        raise TimeoutError("missing orders")


def read_key(root, name):
    directory = root.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid()
            or directory.st_mode & 0o077):
        raise ValueError("untrusted test directory")
    with os.fdopen(os.open(root/name, os.O_RDONLY | os.O_NOFOLLOW), "rb") as key:
        info = os.fstat(key.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size != 32 or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError("untrusted test credential")
        return key.read()


def accounts(root, expected):
    buyer, reader = PrivateKey(read_key(root, "buyer")), Reader(read_key(root, "reader"))
    if address_from_privkey(buyer) != expected or expected in (SELLER, KEEPER):
        raise ValueError("wrong test account")
    return buyer, reader


def verify_paid(chain, runtime, limit, reader, root, case, observed=None, *, batch_size=1):
    try:
        result, env, public = recover(chain, runtime, limit, reader, root, keeper=KEEPER,
                                      batch_size=batch_size)
    except SettledButUnverified as exc:
        report(**exc.settlement, settled=True, verified=False)
        raise
    if observed is not None and observed != (result, env):
        raise ValueError("chain package differs from streamed delivery")
    auth = restore(root, reader)
    chat = auth["payload"]["chat"]
    if case in ("single", "paired"):
        if encode(chat) != encode(synthetic(case)):
            raise ValueError("archived chat differs from the fixed batch trial")
        if (not isinstance(result.get("content"), str) or not result["content"].strip()
                or result.get("finish_reason") not in ("stop", "length")):
            raise ValueError("paired-profile response is incomplete or empty")
    elif case != "typo":
        marker = chat["messages"][-1]["content"].split()[-1]
        if case == "tool":
            calls = result.get("tool_calls", [])
            if len(calls) != 1 or calls[0]["function"] != {"name": "lookup", "arguments": {"code": marker}}:
                raise ValueError("tool result did not match authorized call")
        elif marker not in result["content"]:
            raise ValueError("synthetic test answer did not include marker")
    try:
        from timp.wire import decrypt_delivery
        decrypt_delivery(env.encrypted, env.release_key, env.channel, env.receipt.job, Reader.generate())
    except (CryptoError, ValueError):
        pass
    else:
        raise ValueError("wrong reader accepted")
    report(**public, verified=True, wrong_reader_rejected=True, counters=env.receipt.counters.as_tuple())
    return {key: result[key] for key in ("content", "finish_reason", "usage")}


def buyer_case(args):
    case = args.case
    limit = limit_for_case(case)
    batch_size = batch_size_for_case(case)
    buyer, reader = accounts(args.keys, args.buyer)
    chain = Chain(buyer, SELLER)
    root = args.keys / case
    if args.action == "refund":
        from private_refund import refund_trial
        report(**refund_trial(chain, args.runtime, limit, reader, root, case,
                              batch_size=batch_size))
        return
    if args.action == "recover":
        verify_paid(chain, args.runtime, limit, reader, root, case, batch_size=batch_size)
        return
    if args.action == "scan":
        auth = restore(root, reader)
        voucher = voucher_from_dict(auth["payload"]["voucher"])
        marker = auth["payload"]["chat"]["messages"][-1]["content"].split()[-1]
        if not re.fullmatch("[0-9a-f]{32}", marker):
            raise ValueError("expected synthetic marker")
        paid = int(chain.contract.functions.paidJob(voucher.channel, voucher.job).call())
        events = scan_claim(chain, args.outbox, voucher, marker) if paid else 0
        report(**flags(args.outbox.parent, [marker, marker.encode().hex()]),
               paid=paid, claim_events_checked=events)
        return
    if root.exists():
        raise ValueError("case already started")
    with connect() as peer:
        approved = prove(peer, args.runtime, limit, controls=True, revoked=args.revoked,
                         batch_size=batch_size)
        report(proof="accepted", controls=approved[1]["rejected"])
        root.mkdir(mode=0o700)
        def place(chat):
            action = {"leave": "disconnect", "cancel": "cancel"}.get(case, "complete")
            frame_observer = None
            if case in ("one", "two", "tool") and action == "complete":
                marker = chat["messages"][-1]["content"].split()[-1]
                if not re.fullmatch(r"[0-9a-f]{32}", marker):
                    raise ValueError("invalid synthetic observation input")
                frame_observer = PrivateFrameScanner(marker)
            purchase_options = {"action": action, "revoked": args.revoked}
            if frame_observer is not None:
                purchase_options["frame_observer"] = frame_observer
            received = purchase(peer, approved, chat, chain, buyer, reader, root,
                                **purchase_options)
            observation = (frame_observer.summary() if frame_observer is not None else None)
            report(funding=chain.open_tx, action=action, **(
                {"frame_observation": observation} if observation is not None else {}
            ))
            if received is not None:
                return verify_paid(chain, args.runtime, limit, reader, root, case, received,
                                   batch_size=batch_size)
        if case == "typo":
            from private_typo import exercise
            exercise(args.typo, place)
            report(typo_output_matched=True)
        else:
            place(synthetic(case))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=("health", "prove", "collect", "buy", "recover", "scan", "refund"))
    p.add_argument("--runtime")
    p.add_argument("--keys", type=Path)
    p.add_argument("--buyer")
    p.add_argument("--typo", type=Path)
    p.add_argument("--outbox", type=Path)
    p.add_argument("--count", type=int, default=1)
    p.add_argument("--case", choices=("typo", "one", "two", "leave", "cancel", "tool", "single", "paired"))
    p.add_argument("--revoked", action="append", default=[], metavar="IDENTIFIER",
                   help="deny an exact local attestation identifier (repeatable)")
    args = p.parse_args()
    try:
        args.revoked = tuple(sorted(_revoked_values(args.revoked)))
    except ValueError as exc:
        p.error(str(exc))
    if args.action == "collect":
        collect(args.outbox, args.count)
    elif args.action == "health":
        with connect() as peer:
            send(peer, {"health": True})
            if receive(peer) != {"ready": True}:
                raise ValueError("not ready")
            report(ready=True)
    elif args.action == "prove":
        if args.case not in (None, "single", "paired"):
            p.error("prove supports only the single and paired 32-token profiles")
        batch_size = batch_size_for_case(args.case or "single")
        with connect() as peer:
            try:
                execution, auth = prove(peer, args.runtime, 32, controls=True,
                                        revoked=args.revoked, batch_size=batch_size)
            except StartupError as exc:
                report(stage=str(exc))
                raise
            except RuntimeError as exc:
                # Only fixed, pre-order failure names are public diagnostics.
                if str(exc) in ("worker rejected launch", "worker rejected isolate", "worker rejected attest"):
                    report(stage=str(exc))
                raise
            started = time.monotonic()
            send(peer, {"probe": "finish"})
            response = receive(peer, 128)
            if response != {"probe": "closed"}:
                for reason in ("reap", "timeout", "rescan", "changed", "cleanup"):
                    if response == {"probe": reason}:
                        report(stage=reason)
                raise ValueError("probe cleanup unconfirmed")
            report(proof="accepted", controls=auth["rejected"], ref=execution.attestation_ref.hex(),
                   probe_close_roundtrip_ms=round((time.monotonic() - started) * 1000))
    else:
        if (not args.keys or not args.case or not args.buyer or not args.runtime
                or (args.action == "buy" and args.case == "typo" and not args.typo)):
            p.error("missing test identity, runtime, case or Typo binary")
        buyer_case(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        report(failed=type(exc).__name__)
        sys.exit(1)
