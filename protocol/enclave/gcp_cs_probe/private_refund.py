"""Recover the buyer's unused balance from one expired private trial channel.

This module never handles a buyer signing key. The caller supplies an already
authorized testnet ``Chain`` instance and the reader key used to open the
locally sealed trial approval. Refund authority comes from that approval and
the canonical channel state; a public job/channel selector alone is not enough.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import stat
import time
from typing import Any, Callable

from eth_utils import keccak, to_checksum_address
from web3 import Web3

from private_events import read_logs
from private_engine import profile

from private_client import SettledButUnverified, recover as recover_private_claim
from private_receipt import CHAIN_ID, CONTRACT, DEPOSIT, RATES, SELLER
from qwen_chain import DELIVERY_CHANNEL_ADDRESS, TEST_USDC_ADDRESS, _accepted_claim_entries
from nacl.public import SealedBox
from private_transport import decode
from qwen_keeper import KEEPER
from timp.wire import (
    AUTH_EOA_ONLY,
    FinalReceipt,
    MeterCounts,
    channel_id,
    compute_charge,
    terms_from_dict,
    verify_receipt,
    verify_voucher,
    voucher_from_dict,
)

STATE_FILE = "refund.state.json"
_MAX_APPROVAL_BYTES = 4 * 1024 * 1024


def _directory(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("unsafe approval directory")


def _state_path(root: Path) -> Path:
    _directory(root)
    return root / STATE_FILE


def _read_state(path: Path) -> dict[str, Any] | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1
                or info.st_size > 16_384):
            raise ValueError("unsafe refund journal")
        value = json.loads(f.read().decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("malformed refund journal")
    return value


def _write_state(path: Path, state: dict[str, Any]) -> None:
    _directory(path.parent)
    temp = path.parent / ("." + STATE_FILE + "." + secrets.token_hex(8))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(json.dumps(state, sort_keys=True, separators=(",", ":")).encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def _checksum(value: str) -> str:
    try:
        return to_checksum_address(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid address in approval") from exc


def _tx_hash(value: Any) -> str:
    return value if isinstance(value, str) and value.startswith("0x") else Web3.to_hex(value)


def _event_args(log: Any) -> Any:
    return log["args"] if isinstance(log, dict) else log.args


def _event_value(args: Any, name: str, index: int) -> Any:
    if isinstance(args, dict):
        return args[name]
    return getattr(args, name) if hasattr(args, name) else args[index]


def _check_transaction(chain: Any, tx_hash: Any, block_number: int, *, include_receipt: bool = False) -> Any:
    tx = chain.w3.eth.get_transaction(tx_hash)
    receipt = chain.w3.eth.get_transaction_receipt(tx_hash)
    if (int(receipt["status"] if isinstance(receipt, dict) else receipt.status) != 1
            or _checksum(tx["to"] if isinstance(tx, dict) else tx.to) != _checksum(chain.contract_address)):
        raise ValueError("refund transaction is not a successful contract call")
    receipt_block = int(receipt["blockNumber"] if isinstance(receipt, dict) else receipt.blockNumber)
    tx_block = int(tx["blockNumber"] if isinstance(tx, dict) else tx.blockNumber)
    if receipt_block != block_number or tx_block != block_number:
        raise ValueError("refund transaction block mismatch")
    block = chain.w3.eth.get_block(block_number)
    block_hash = block["hash"] if isinstance(block, dict) else block.hash
    receipt_hash = receipt["blockHash"] if isinstance(receipt, dict) else receipt.blockHash
    tx_hash_at_block = tx["blockHash"] if isinstance(tx, dict) else tx.blockHash
    if (bytes(block_hash) != bytes(receipt_hash)
            or bytes(block_hash) != bytes(tx_hash_at_block)):
        raise ValueError("refund transaction is not canonical")
    return (tx, receipt) if include_receipt else tx


def _paged_logs(chain: Any, event: Any, start_block: int, filters: dict[str, Any]) -> list[Any]:
    return read_logs(event, start_block, int(chain.w3.eth.block_number), filters)


def _find_channel_close(chain: Any, start_block: int, channel: bytes, amount: int) -> tuple[str, int]:
    logs = _paged_logs(chain, chain.contract.events.Closed(), start_block, {"channel": channel})
    matching = [log for log in logs
                if bytes(_event_value(_event_args(log), "channel", 0)) == channel
                and int(_event_value(_event_args(log), "returned", 1)) == amount]
    if len(logs) != 1 or len(matching) != 1:
        raise ValueError("channel close event is missing or ambiguous")
    log = matching[0]
    tx_hash = log["transactionHash"] if isinstance(log, dict) else log.transactionHash
    block = int(_event_value(log, "blockNumber", 1) if isinstance(log, dict) else log.blockNumber)
    tx = _check_transaction(chain, tx_hash, block)
    return _tx_hash(tx_hash), block


def _find_withdrawal(chain: Any, start_block: int, amount: int) -> tuple[str, int]:
    logs = _paged_logs(chain, chain.contract.events.Withdrawn(), start_block,
                       {"account": chain.buyer})
    matching = [log for log in logs
                if _checksum(_event_value(_event_args(log), "account", 0)) == chain.buyer
                and int(_event_value(_event_args(log), "amount", 1)) == amount]
    if len(matching) != 1:
        raise ValueError("buyer refund withdrawal is missing or ambiguous")
    log = matching[0]
    tx_hash = log["transactionHash"] if isinstance(log, dict) else log.transactionHash
    block = int(log["blockNumber"] if isinstance(log, dict) else log.blockNumber)
    tx = _check_transaction(chain, tx_hash, block)
    sender = tx["from"] if isinstance(tx, dict) else tx["from"]
    if _checksum(sender) != chain.buyer:
        raise ValueError("refund withdrawal was not submitted by buyer")
    return _tx_hash(tx_hash), block


def _find_delivery(chain: Any, start_block: int, channel: bytes, job: bytes) -> tuple[str, int, int]:
    logs = _paged_logs(chain, chain.contract.events.Delivered(), start_block,
                       {"channel": channel, "job": job})
    matching = [log for log in logs
                if bytes(_event_value(_event_args(log), "channel", 0)) == channel
                and bytes(_event_value(_event_args(log), "job", 1)) == job]
    if len(logs) != 1 or len(matching) != 1:
        raise ValueError("selected trial delivery is missing or ambiguous")
    log = matching[0]
    tx_hash = log["transactionHash"] if isinstance(log, dict) else log.transactionHash
    block = int(log["blockNumber"] if isinstance(log, dict) else log.blockNumber)
    _check_transaction(chain, tx_hash, block)
    amount = int(_event_value(_event_args(log), "amount", 3))
    if amount <= 0:
        raise ValueError("selected delivery has an invalid settled amount")
    return _tx_hash(tx_hash), block, amount


def _restore_approval(root: Path, reader: Any) -> dict[str, Any]:
    _directory(root)
    dirfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory_info = os.fstat(dirfd)
        if (directory_info.st_uid != os.getuid() or directory_info.st_mode & 0o077
                or not stat.S_ISDIR(directory_info.st_mode)):
            raise ValueError("unsafe approval directory")
        fd = os.open("approval.sealed", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd)
    finally:
        os.close(dirfd)
    with os.fdopen(fd, "rb") as sealed_file:
        file_info = os.fstat(sealed_file.fileno())
        if (not stat.S_ISREG(file_info.st_mode) or file_info.st_uid != os.getuid()
                or file_info.st_mode & 0o077 or file_info.st_nlink != 1
                or not 1 <= file_info.st_size <= _MAX_APPROVAL_BYTES):
            raise ValueError("unsafe sealed trial approval")
        auth = decode(SealedBox(reader).decrypt(sealed_file.read(_MAX_APPROVAL_BYTES)))
    if not isinstance(auth, dict) or not isinstance(auth.get("payload"), dict):
        raise ValueError("invalid sealed trial approval")
    return auth


def _validate(chain: Any, auth: dict[str, Any], reader: Any, case: str, *,
              batch_size: int = 1) -> tuple[dict[str, Any], Any, Any, bytes, bytes, int]:
    if case not in ("typo", "one", "two", "leave", "cancel", "tool", "single", "paired"):
        raise ValueError("unknown synthetic trial case")
    expected_batch = 2 if case == "paired" else 1
    if batch_size != expected_batch:
        raise ValueError("selected case has a different batch profile")
    if int(chain.w3.eth.chain_id) != CHAIN_ID:
        raise ValueError("unexpected refund chain")
    if (_checksum(chain.contract_address) != _checksum(DELIVERY_CHANNEL_ADDRESS)
            or _checksum(CONTRACT) != _checksum(DELIVERY_CHANNEL_ADDRESS)
            or _checksum(chain.token_address) != _checksum(TEST_USDC_ADDRESS)
            or _checksum(chain.provider) != _checksum(SELLER)
            or _checksum(chain.token_address) != _checksum(chain.contract.functions.token().call())):
        raise ValueError("unexpected refund deployment")
    payload = auth["payload"]
    required = {"chat", "salt", "terms", "voucher", "voucher_sig", "settings",
                "buyer", "channel_salt", "deposit"}
    if set(payload) != required:
        raise ValueError("unexpected sealed approval fields")
    if case in ("single", "paired"):
        from private_trial import synthetic
        approved_profile = profile(32, batch_size=batch_size)
        fixed_chat = synthetic(case)
        try:
            signed_profile = auth["proof"]["identity"]["settings"]["profile"]
            payload_profile = payload["settings"]["profile"]
        except (KeyError, TypeError) as exc:
            raise ValueError("approval is missing its signed batch profile") from exc
        if signed_profile != approved_profile or payload_profile != approved_profile:
            raise ValueError("approval batch profile does not match the selected case")
        if payload["chat"] != fixed_chat:
            raise ValueError("approval chat differs from the fixed batch trial")
    if _checksum(payload["buyer"]) != chain.buyer or type(payload["deposit"]) is not int or payload["deposit"] != DEPOSIT:
        raise ValueError("refund buyer or deposit mismatch")
    terms = terms_from_dict(payload["terms"])
    if (_checksum(terms.provider) != _checksum(SELLER) or terms.provider != chain.provider
            or terms.rates != RATES or terms.auth_mode != AUTH_EOA_ONLY
            or bytes(terms.reader) != bytes(reader.public_key)
            or type(terms.deadline) is not int):
        raise ValueError("unsupported sealed channel terms")
    if type(auth.get("start_block")) is not int or auth["start_block"] < 0:
        raise ValueError("approval has no valid channel search window")
    try:
        salt = bytes.fromhex(payload["channel_salt"])
        voucher = voucher_from_dict(payload["voucher"])
        signature = bytes.fromhex(payload["voucher_sig"])
    except (TypeError, ValueError, KeyError) as exc:
        raise ValueError("malformed sealed voucher") from exc
    if len(salt) != 32 or len(signature) != 65 or voucher.channel == b"\x00" * 32:
        raise ValueError("malformed sealed channel binding")
    channel = channel_id(CHAIN_ID, CONTRACT, chain.buyer, salt, terms, DEPOSIT)
    if (bytes(voucher.channel) != channel or voucher.ceiling != DEPOSIT
            or voucher.valid_until > terms.deadline
            or not verify_voucher(chain.separator, voucher, signature, chain.buyer)):
        raise ValueError("buyer voucher does not bind the selected channel")
    if not isinstance(payload["chat"], dict) or not payload["chat"].get("messages"):
        raise ValueError("approval is not a synthetic trial request")
    selected_job = bytes(voucher.job)
    if len(selected_job) != 32 or selected_job == b"\x00" * 32:
        raise ValueError("invalid selected trial job")
    return payload, terms, voucher, channel, selected_job, int(auth["start_block"])


def _journal_matches(state: dict[str, Any], *, channel: bytes, job: bytes,
                     buyer: str, amount: int, start_block: int) -> bool:
    expected = {"version": 1, "channel": channel.hex(), "job": job.hex(),
                "buyer": buyer, "amount": amount, "start_block": start_block}
    return all(state.get(key) == value for key, value in expected.items())


def _decoded_field(value: Any, name: str, index: int) -> Any:
    if isinstance(value, dict):
        return value[name]
    if isinstance(value, (tuple, list)):
        return value[index]
    raise ValueError("malformed canonical claim input")


def _verify_unverified_settlement(chain: Any, settlement: Any, *, start_block: int,
                                  channel: bytes, job: bytes, spent: int,
                                  event_tx: str, event_block: int,
                                  event_amount: int, voucher: Any,
                                  voucher_sig: bytes, meter: str) -> int:
    """Verify on-chain payment independently when private result checks failed."""
    fields = {"tx", "amount", "block", "channel", "job"}
    if not isinstance(settlement, dict) or set(settlement) != fields:
        raise ValueError("unverified settlement evidence is malformed")
    if (event_block < start_block or settlement["tx"] != event_tx or settlement["channel"] != channel.hex()
            or settlement["job"] != job.hex()
            or type(settlement["amount"]) is not int or settlement["amount"] != event_amount
            or type(settlement["block"]) is not int or settlement["block"] != event_block):
        raise ValueError("unverified settlement does not match canonical delivery")
    tx, mined = _check_transaction(chain, event_tx, event_block, include_receipt=True)
    tx_input = tx["input"] if isinstance(tx, dict) else tx.input
    sender = tx["from"] if isinstance(tx, dict) else tx["from"]
    if _checksum(sender) != _checksum(KEEPER):
        raise ValueError("unverified settlement has an unexpected keeper")
    tx_hash = tx["hash"] if isinstance(tx, dict) else tx.hash
    mined_hash = mined["transactionHash"] if isinstance(mined, dict) else mined.transactionHash
    if _tx_hash(tx_hash).lower() != event_tx.lower() or _tx_hash(mined_hash).lower() != event_tx.lower():
        raise ValueError("unverified settlement transaction reference mismatch")
    function, args = chain.contract.decode_function_input(tx_input)
    accepted = _accepted_claim_entries(chain.contract, mined, getattr(function, "fn_name", ""), args)
    matching = []
    for entry, delivered, recovery in accepted.values():
        entry_channel = bytes(_decoded_field(entry, "channel", 0))
        receipt = _decoded_field(entry, "receipt", 4)
        claim_job = bytes(_decoded_field(receipt, "job", 0))
        if entry_channel == channel and claim_job == job:
            matching.append((entry, receipt, delivered, recovery))
    if len(matching) != 1:
        raise ValueError("unverified settlement has no unique accepted input row")
    entry, receipt, delivered, recovery = matching[0]
    counts = _decoded_field(receipt, "counters", 1)
    ceiling = int(_decoded_field(entry, "ceiling", 1))
    valid_until = int(_decoded_field(entry, "validUntil", 2))
    submitted_voucher = bytes(_decoded_field(entry, "voucher", 3))
    witness = bytes(_decoded_field(entry, "witness", 5))
    encrypted = bytes(_decoded_field(entry, "encrypted", 6))
    release = bytes(_decoded_field(entry, "release", 7))
    package_hash = bytes(_decoded_field(receipt, "packageHash", 2))
    release_hash = bytes(_decoded_field(receipt, "releaseHash", 3))
    if (valid_until != voucher.valid_until or submitted_voucher != voucher_sig
            or voucher.channel != channel or voucher.job != job or voucher.ceiling != ceiling
            or not 0 < ceiling <= DEPOSIT or event_amount > ceiling
            or package_hash != bytes(delivered.args.packageHash)
            or int(delivered.args.amount) != event_amount
            or keccak(encrypted) != package_hash or keccak(release) != release_hash
            or bytes(recovery.args.encrypted) != encrypted or bytes(recovery.args.release) != release
            or not verify_voucher(chain.separator, voucher, submitted_voucher, chain.buyer)
            or not verify_receipt(chain.separator, channel,
                                  FinalReceipt(job, MeterCounts(*[int(v) for v in counts]),
                                               package_hash, release_hash), witness, meter)):
        raise ValueError("unverified claim input does not match the selected trial")
    computed = compute_charge(counts, RATES)
    if (computed != event_amount or chain.amount is None
            or int(chain.amount) != event_amount or int(spent) != event_amount):
        raise ValueError("unverified claim amount does not match canonical spend")
    if not chain.contract.functions.paidJob(channel, job).call():
        raise ValueError("unverified delivery is not marked paid")
    return event_amount


def refund_trial(chain: Any, runtime: str, limit: int, reader: Any, approval_root: Path,
                 case: str, *, recovery: Callable[..., Any] | None = None,
                 batch_size: int = 1) -> dict[str, Any]:
    """Close and withdraw one expired synthetic trial's unused buyer deposit.

    ``chain`` must be an already-authorized buyer ``qwen_chain.Chain``. No
    transaction is sent until the encrypted local approval, signed voucher,
    channel state, job settlement and pre-existing buyer credit are checked.
    The durable journal makes a completed withdrawal recognizable after a
    process restart and prevents a second withdrawal attempt.
    """
    root = Path(approval_root)
    path = _state_path(root)
    auth = _restore_approval(root, reader)
    payload, terms, voucher, channel, job, start_block = _validate(
        chain, auth, reader, case, batch_size=batch_size)

    state = chain.contract.functions.state(channel).call()
    terms_raw, buyer, deposited, spent, closed = state
    if (_checksum(buyer) != chain.buyer or int(deposited) != DEPOSIT
            or _checksum(terms_raw[0]) != terms.provider
            or _checksum(terms_raw[1]) != _checksum(terms.meter)
            or bytes(terms_raw[2]) != bytes(reader.public_key)
            or int(terms_raw[3]) != terms.deadline
            or tuple(int(x) for x in terms_raw[4]) != RATES
            or int(terms_raw[5]) != AUTH_EOA_ONLY):
        raise ValueError("on-chain channel differs from sealed buyer approval")
    if int(chain.w3.eth.get_block("latest")["timestamp"]) < terms.deadline:
        raise ValueError("trial channel has not expired")

    paid = bool(chain.contract.functions.paidJob(channel, job).call())
    settlement_verified = False
    private_execution_verified = False
    settlement_tx = None
    settlement_block = None
    settlement_amount = None
    if paid:
        recover_fn = recovery or recover_private_claim
        tx_hash, event_block, event_amount = _find_delivery(chain, start_block, channel, job)
        try:
            if batch_size == 1:
                recovered = recover_fn(chain, runtime, limit, reader, root,
                                       keeper=KEEPER, tx_hash=tx_hash)
            else:
                recovered = recover_fn(chain, runtime, limit, reader, root,
                                       keeper=KEEPER, tx_hash=tx_hash,
                                       batch_size=batch_size)
        except SettledButUnverified as exc:
            amount = _verify_unverified_settlement(
                chain, exc.settlement, start_block=start_block,
                channel=channel, job=job, spent=int(spent),
                event_tx=tx_hash, event_block=event_block,
                event_amount=event_amount, voucher=voucher,
                voucher_sig=bytes.fromhex(payload["voucher_sig"]), meter=terms.meter)
            settlement_verified = True
            settlement_tx, settlement_block, settlement_amount = tx_hash, event_block, amount
        else:
            if not isinstance(recovered, tuple) or len(recovered) != 3:
                raise ValueError("private claim recovery returned invalid evidence")
            _, envelope, public = recovered
            amount = int(chain.amount if chain.amount is not None else public.get("amount", 0))
            if (bytes(envelope.channel) != channel or bytes(envelope.receipt.job) != job
                    or int(public.get("amount", -1)) != amount or amount <= 0
                    or int(spent) != amount or amount > DEPOSIT or amount != event_amount
                    or public.get("tx") != tx_hash or public.get("block") != event_block):
                raise ValueError("settlement does not match the selected trial job")
            settlement_verified = True
            private_execution_verified = True
            settlement_tx, settlement_block, settlement_amount = tx_hash, event_block, amount
    else:
        amount = 0
        if int(spent) != 0:
            raise ValueError("channel has spend from an unknown or unrecovered job")
    refund_amount = DEPOSIT - amount
    if not 0 < refund_amount <= DEPOSIT:
        raise ValueError("trial has no refundable balance")

    state_file = _read_state(path)
    expected_journal = dict(version=1, channel=channel.hex(), job=job.hex(),
                            buyer=chain.buyer, amount=refund_amount,
                            start_block=start_block,
                            settlement_verified=settlement_verified,
                            private_execution_verified=private_execution_verified,
                            settlement_tx=settlement_tx,
                            settlement_block=settlement_block,
                            settlement_amount=settlement_amount)
    if state_file is not None and not _journal_matches(
            state_file, channel=channel, job=job, buyer=chain.buyer,
            amount=refund_amount, start_block=start_block):
        raise ValueError("refund journal does not match selected trial")

    credit = int(chain.contract.functions.credit(chain.buyer).call())
    if not bool(closed):
        if credit != 0 or state_file is not None:
            raise ValueError("unexpected buyer credit before channel close")
        close_tx, close_receipt = chain._send(chain.contract.functions.close(channel))
        if int(close_receipt["status"] if isinstance(close_receipt, dict) else close_receipt.status) != 1:
            raise ValueError("channel close failed")
        close_event_tx, close_block = _find_channel_close(chain, start_block, channel, refund_amount)
        if _tx_hash(close_tx) != close_event_tx:
            raise ValueError("channel close receipt differs from canonical event")
        close_tx = close_event_tx
        state = chain.contract.functions.state(channel).call()
        if not bool(state[4]):
            raise ValueError("channel did not close")
        closed = True
        credit = int(chain.contract.functions.credit(chain.buyer).call())
    else:
        close_tx, close_block = _find_channel_close(chain, start_block, channel, refund_amount)

    if credit not in (0, refund_amount):
        raise ValueError("buyer has unrelated or unexpected channel credit")
    token_balance = int(chain.token.functions.balanceOf(chain.buyer).call())

    # A zero credit is idempotently complete only when our durable intent
    # proves the exact previous withdrawal and its token balance delta.
    if credit == 0:
        if state_file is None:
            raise ValueError("closed refund has no matching durable journal")
        if state_file.get("stage") not in ("withdraw_intent", "complete"):
            raise ValueError("refund journal has an invalid stage")
        before = state_file.get("balance_before")
        intent_block = state_file.get("intent_block")
        if type(before) is not int or type(intent_block) is not int:
            raise ValueError("refund journal lacks withdrawal reconciliation data")
        tx_hash, block = _find_withdrawal(chain, intent_block, refund_amount)
        if token_balance - before != refund_amount:
            raise ValueError("withdrawal token balance delta mismatch")
        if state_file.get("withdraw_tx") not in (None, tx_hash):
            raise ValueError("refund journal transaction mismatch")
        state_file.update(expected_journal, stage="complete", close_tx=close_tx,
                          close_block=close_block, withdraw_tx=tx_hash,
                          withdraw_block=block, balance_before=before,
                          intent_block=intent_block)
        _write_state(path, state_file)
        return {"channel": channel.hex(), "job": job.hex(), "amount": refund_amount,
                "close_tx": close_tx, "close_block": close_block,
                "withdraw_tx": tx_hash, "withdraw_block": block,
                "settlement_verified": bool(state_file.get("settlement_verified", False)),
                "private_execution_verified": bool(state_file.get("private_execution_verified", False)),
                "settlement_tx": state_file.get("settlement_tx")}

    if state_file is not None and state_file.get("stage") == "complete":
        raise ValueError("completed refund journal conflicts with on-chain credit")
    if state_file is None:
        state_file = dict(expected_journal, stage="ready", close_tx=close_tx,
                          close_block=close_block)
        _write_state(path, state_file)
    elif state_file.get("stage") not in ("ready", "withdraw_intent"):
        raise ValueError("refund journal has an invalid stage")

    if state_file.get("stage") == "withdraw_intent":
        raise RuntimeError("refund withdrawal is indeterminate; refusing to submit a second withdrawal")

    if credit != refund_amount:
        raise ValueError("buyer refund credit does not match approved unused balance")
    state_file.update(expected_journal, stage="withdraw_intent", close_tx=close_tx,
                      close_block=close_block, balance_before=token_balance,
                      intent_block=int(chain.w3.eth.block_number))
    _write_state(path, state_file)

    withdrawal_tx, withdrawal_receipt = chain._send(chain.contract.functions.withdraw())
    if int(withdrawal_receipt["status"] if isinstance(withdrawal_receipt, dict)
           else withdrawal_receipt.status) != 1:
        raise ValueError("buyer refund withdrawal failed")
    if int(chain.contract.functions.credit(chain.buyer).call()) != 0:
        raise ValueError("buyer refund credit was not cleared")
    balance_after = int(chain.token.functions.balanceOf(chain.buyer).call())
    if balance_after - token_balance != refund_amount:
        raise ValueError("withdrawal token balance delta mismatch")
    verified_tx, withdrawal_block = _find_withdrawal(
        chain, state_file["intent_block"], refund_amount)
    if verified_tx != _tx_hash(withdrawal_tx):
        raise ValueError("withdrawal receipt differs from canonical event")
    state_file.update(stage="complete", withdraw_tx=verified_tx,
                      withdraw_block=withdrawal_block)
    _write_state(path, state_file)
    return {"channel": channel.hex(), "job": job.hex(), "amount": refund_amount,
            "close_tx": close_tx, "close_block": close_block,
            "withdraw_tx": verified_tx, "withdraw_block": withdrawal_block,
            "settlement_verified": settlement_verified,
            "private_execution_verified": private_execution_verified,
            "settlement_tx": settlement_tx}
