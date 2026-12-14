"""Durable, ciphertext-only handoff and isolated Base Sepolia keeper runner.

The relay stores one signed encrypted claim and its public channel identities.
It never accepts prompt text, completions, buyer keys, or workload keys. The
keeper CLI uses the existing KeeperService transaction WAL and processes one
claim at a time so an uncertain send is reconciled before another is attempted.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from typing import Any, Callable, Mapping

from coincurve import PrivateKey
from eth_utils import keccak, to_checksum_address
from web3 import Web3

from private_events import read_logs

from qwen_chain import (
    CHAIN_ID,
    DELIVERY_CHANNEL_ADDRESS,
    MAX_TX_FEE_WEI,
    MAX_TX_GAS,
    RPC_URL,
    TEST_USDC_ADDRESS,
    _accepted_claim_entries,
)
from timp.keeper import KeeperService
from timp.recovery import DELIVERY_CHANNEL_ABI
from timp.wire import (
    AUTH_EOA_ONLY,
    ClaimEnvelope,
    JobVoucher,
    address_from_privkey,
    compute_charge,
    domain_separator,
    envelope_from_dict,
    envelope_to_dict,
    verify_receipt,
    verify_voucher,
)

DEPOSIT = 10_000  # 0.01 test USDC (six decimals)
RATES = (1_000_000, 0, 2_000_000, 0)
SELLER = "0x2E58DB06a32EAF5Bb9969cF118d6E88Aefdf5AC1"
MAX_ORDERS = 128
MAX_OUTBOX_BYTES = 8 * 1024 * 1024
MAX_ENVELOPE_BYTES = 96 * 1024
MAX_CLAIM_VALIDITY_SEC = 900
_DB_VERSION = 1


class RelayError(ValueError):
    """Sanitized relay failure suitable for a CLI result."""


def _checksum(value: Any, label: str) -> str:
    try:
        result = to_checksum_address(value)
    except Exception as exc:
        raise RelayError(f"invalid_{label}") from exc
    if int(result, 16) == 0:
        raise RelayError(f"invalid_{label}")
    return result


def _hex32(value: bytes | str, label: str) -> bytes:
    if isinstance(value, str):
        raw = value[2:] if value.startswith(("0x", "0X")) else value
        try:
            value = bytes.fromhex(raw)
        except ValueError as exc:
            raise RelayError(f"invalid_{label}") from exc
    if not isinstance(value, bytes) or len(value) != 32 or value == bytes(32):
        raise RelayError(f"invalid_{label}")
    return value


def _private_directory(path: Path, *, create: bool) -> Path:
    parent = path.parent
    try:
        if create:
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = parent.lstat()
    except Exception as exc:
        raise RelayError("outbox_directory_unavailable") from exc
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077):
        raise RelayError("unsafe_outbox_directory")
    return parent


def _lock(path: Path, *, create: bool):
    parent = _private_directory(path, create=create)
    lock_path = parent / f".{path.name}.lock"
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            os.close(fd)
            raise RelayError("unsafe_outbox_lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("outbox_lock_failed") from exc


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    except Exception as exc:
        raise RelayError("outbox_encoding_failed") from exc


def _read_db(path: Path) -> dict[str, Any]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {"version": _DB_VERSION, "orders": []}
    except Exception as exc:
        raise RelayError("outbox_unreadable") from exc
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > MAX_OUTBOX_BYTES):
        raise RelayError("unsafe_outbox_file")
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_pairs)
    except Exception as exc:
        raise RelayError("outbox_unreadable") from exc
    _validate_outbox(data)
    for order in data["orders"]:
        order.setdefault("reconciliation_floor", None)
    return data


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _validate_outbox(data: Any) -> None:
    """Validate every persisted field before exposing or rewriting order metadata."""
    if (not isinstance(data, dict) or set(data) != {"version", "orders"}
            or type(data.get("version")) is not int or data["version"] != _DB_VERSION
            or not isinstance(data.get("orders"), list)):
        raise RelayError("outbox_malformed")
    if len(data["orders"]) > MAX_ORDERS:
        raise RelayError("outbox_order_limit_exceeded")

    base_fields = {
        "channel", "job", "buyer", "meter", "envelope", "state", "tx", "block",
        "block_hash", "amount",
    }
    seen: set[tuple[str, str]] = set()
    for order in data["orders"]:
        if (not isinstance(order, dict)
                or set(order) not in (base_fields, base_fields | {"reconciliation_floor"})):
            raise RelayError("outbox_malformed")
        channel = _stored_hex32(order["channel"])
        job = _stored_hex32(order["job"])
        identity = (order["channel"], order["job"])
        if identity in seen:
            raise RelayError("duplicate_order_conflict")
        seen.add(identity)

        buyer = _stored_address(order["buyer"])
        meter = _stored_address(order["meter"])
        envelope_data = order["envelope"]
        if not isinstance(envelope_data, dict):
            raise RelayError("outbox_malformed")
        try:
            envelope = envelope_from_dict(envelope_data)
            # Compare the serialized values. Python equality conflates 1, True and 1.0.
            if _canonical_json(envelope_to_dict(envelope)) != _canonical_json(envelope_data):
                raise RelayError("outbox_malformed")
            _validate_envelope(envelope, buyer, meter)
        except RelayError:
            raise
        except Exception as exc:
            raise RelayError("outbox_malformed") from exc
        if envelope.channel != channel or envelope.receipt.job != job:
            raise RelayError("outbox_identity_mismatch")

        state = order["state"]
        if type(state) is not str or state not in {"pending", "settled"}:
            raise RelayError("outbox_malformed")
        floor = order.get("reconciliation_floor")
        if floor is not None and (type(floor) is not int or floor < 0):
            raise RelayError("outbox_malformed")

        if state == "pending":
            if any(order[field] is not None for field in ("tx", "block", "block_hash", "amount")):
                raise RelayError("outbox_malformed")
            continue

        _stored_hex32(order["tx"])
        _stored_hex32(order["block_hash"])
        block = order["block"]
        amount = order["amount"]
        expected_amount = compute_charge(envelope.receipt.counters, RATES)
        if (type(block) is not int or block < 0
                or type(amount) is not int or amount != expected_amount
                or amount <= 0 or amount > DEPOSIT):
            raise RelayError("outbox_malformed")


def _stored_hex32(value: Any) -> bytes:
    if type(value) is not str or len(value) != 66 or not value.startswith("0x"):
        raise RelayError("outbox_malformed")
    try:
        raw = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise RelayError("outbox_malformed") from exc
    if value != "0x" + raw.hex() or raw == bytes(32):
        raise RelayError("outbox_malformed")
    return raw


def _stored_address(value: Any) -> str:
    if type(value) is not str:
        raise RelayError("outbox_malformed")
    canonical = _checksum(value, "outbox_identity")
    if value != canonical:
        raise RelayError("outbox_malformed")
    return canonical


def _write_db(path: Path, data: dict[str, Any]) -> None:
    _validate_outbox(data)
    encoded = _canonical_json(data)
    if len(encoded) > MAX_OUTBOX_BYTES:
        raise RelayError("outbox_size_limit_exceeded")
    parent = path.parent
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix=f".{path.name}.", suffix=".tmp", dir=parent,
                                         delete=False) as handle:
            tmp_name = handle.name
            os.fchmod(handle.fileno(), 0o600)
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
        dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception as exc:
        raise RelayError("outbox_persist_failed") from exc
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _validate_envelope(envelope: ClaimEnvelope, buyer: str, meter: str) -> None:
    if not isinstance(envelope, ClaimEnvelope):
        raise RelayError("invalid_claim_envelope")
    if not envelope.encrypted:
        raise RelayError("empty_encrypted_delivery")
    if len(envelope.encrypted) > MAX_ENVELOPE_BYTES:
        raise RelayError("envelope_size_limit_exceeded")
    if envelope.ceiling != DEPOSIT:
        raise RelayError("unapproved_claim_ceiling")
    if keccak(envelope.encrypted) != envelope.receipt.package_hash:
        raise RelayError("package_commitment_mismatch")
    if keccak(envelope.release_key) != envelope.receipt.release_hash:
        raise RelayError("release_commitment_mismatch")
    sep = domain_separator(CHAIN_ID, DELIVERY_CHANNEL_ADDRESS)
    voucher = JobVoucher(envelope.channel, envelope.receipt.job, envelope.ceiling, envelope.valid_until)
    if not verify_voucher(sep, voucher, envelope.voucher_sig, buyer):
        raise RelayError("buyer_voucher_invalid")
    if not verify_receipt(sep, envelope.channel, envelope.receipt, envelope.witness_sig, meter):
        raise RelayError("meter_receipt_invalid")
    if compute_charge(envelope.receipt.counters, RATES) <= 0:
        raise RelayError("claim_charge_not_positive")


def store(path: Path, envelope: ClaimEnvelope, *, buyer: str, meter: str) -> bool:
    """Persist a new validated claim; return False for an identical duplicate."""
    path = Path(path)
    buyer = _checksum(buyer, "buyer")
    meter = _checksum(meter, "meter")
    _validate_envelope(envelope, buyer, meter)
    if envelope.valid_until > int(time.time()) + MAX_CLAIM_VALIDITY_SEC:
        raise RelayError("claim_validity_exceeds_demo_limit")
    serialized = envelope_to_dict(envelope)
    if len(_canonical_json(serialized)) > MAX_ENVELOPE_BYTES:
        raise RelayError("envelope_size_limit_exceeded")
    order_id = ("0x" + envelope.channel.hex(), "0x" + envelope.receipt.job.hex())
    fd = _lock(path, create=True)
    try:
        data = _read_db(path)
        existing = next((item for item in data["orders"]
                         if (item["channel"], item["job"]) == order_id), None)
        if existing is not None:
            if (existing["buyer"] == buyer and existing["meter"] == meter
                    and existing["envelope"] == serialized):
                return False
            raise RelayError("duplicate_order_conflict")
        if len(data["orders"]) >= MAX_ORDERS:
            raise RelayError("outbox_order_limit_exceeded")
        data["orders"].append({
            "channel": order_id[0], "job": order_id[1], "buyer": buyer, "meter": meter,
            "envelope": serialized, "state": "pending", "tx": None, "block": None,
            "block_hash": None, "amount": None, "reconciliation_floor": None,
        })
        _write_db(path, data)
        return True
    finally:
        os.close(fd)


def _find_order(data: dict[str, Any], channel: bytes, job: bytes) -> dict[str, Any]:
    matches = [item for item in data["orders"]
               if item["channel"] == "0x" + channel.hex() and item["job"] == "0x" + job.hex()]
    if not matches:
        raise RelayError("order_not_found")
    if len(matches) != 1:
        raise RelayError("duplicate_order_conflict")
    return matches[0]


def _public_order(item: Mapping[str, Any]) -> dict[str, Any]:
    return {key: item[key] for key in ("channel", "job", "buyer", "meter", "state", "tx", "block", "amount")}


def _public_fees(result: Mapping[str, Any]) -> dict[str, int | None]:
    """Report actual L2 execution gas and the RPC-reported L1 data fee separately."""
    l2_fee = result.get("l2_fee_wei")
    return {"l2_fee_wei": None if l2_fee is None else int(l2_fee),
            "l1_fee_wei": (None if result.get("l1_fee_wei") is None
                           else int(result["l1_fee_wei"]))}


def status(path: Path, *, channel: bytes, job: bytes) -> dict[str, Any]:
    """Return public durable state without exposing the stored claim body."""
    path = Path(path)
    channel = _hex32(channel, "channel")
    job = _hex32(job, "job")
    fd = _lock(path, create=False)
    try:
        order = dict(_find_order(_read_db(path), channel, job))
    finally:
        os.close(fd)
    if order["state"] == "settled":
        try:
            envelope = envelope_from_dict(order["envelope"])
            w3, contract = _connect()
            paid = _canonical_delivery(w3, contract, order, envelope,
                                       from_block=int(order["block"]))
        except Exception as exc:
            raise RelayError("settlement_status_unavailable") from exc
        if (paid is None or paid["tx"].lower() != str(order["tx"]).lower()
                or (order["block_hash"] is not None
                    and paid["block_hash"].lower() != str(order["block_hash"]).lower())):
            raise RelayError("settlement_not_canonical")
    if order["state"] == "settled":
        return {**_public_order(order), **_public_fees(paid)}
    return _public_order(order)


def _deployment() -> None:
    deployment_path = Path(__file__).resolve().parents[2] / "deployments" / "base-sepolia.json"
    try:
        cfg = json.loads(deployment_path.read_text(encoding="utf-8"))
        if (cfg.get("chain_id") != CHAIN_ID
                or _checksum(cfg.get("delivery_channel"), "deployment") != DELIVERY_CHANNEL_ADDRESS
                or _checksum(cfg.get("token"), "deployment") != TEST_USDC_ADDRESS):
            raise RelayError("deployment_address_mismatch")
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("deployment_unavailable") from exc


def _connect() -> tuple[Web3, Any]:
    _deployment()
    w3 = Web3(Web3.HTTPProvider(RPC_URL, request_kwargs={"timeout": 20}))
    try:
        if not w3.is_connected() or int(w3.eth.chain_id) != CHAIN_ID:
            raise RelayError("rpc_chain_mismatch")
        if not bytes(w3.eth.get_code(DELIVERY_CHANNEL_ADDRESS)):
            raise RelayError("delivery_contract_missing")
        contract = w3.eth.contract(address=DELIVERY_CHANNEL_ADDRESS, abi=DELIVERY_CHANNEL_ABI)
        if _checksum(contract.functions.token().call(), "token") != TEST_USDC_ADDRESS:
            raise RelayError("contract_token_mismatch")
        expected_domain = domain_separator(CHAIN_ID, DELIVERY_CHANNEL_ADDRESS)
        if bytes(contract.functions.domainSeparator().call()) != expected_domain:
            raise RelayError("contract_domain_mismatch")
        return w3, contract
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("rpc_unavailable_or_contract_invalid") from exc


def _canonical_delivery(
    w3: Web3,
    contract: Any,
    order: Mapping[str, Any],
    envelope: ClaimEnvelope,
    *,
    from_block: int | None = None,
    search_floor: int | None = None,
) -> dict[str, Any] | None:
    channel = bytes.fromhex(str(order["channel"])[2:])
    job = bytes.fromhex(str(order["job"])[2:])
    try:
        head = int(w3.eth.block_number)
        if from_block is None:
            floor = search_floor
            if floor is None:
                floor = order.get("reconciliation_floor")
            if floor is None:
                first_paid = _legacy_paid_job_floor(w3, contract, order, envelope)
            else:
                first_paid = _first_paid_block(w3, contract, channel, job, floor, head)
            start = end = first_paid
        else:
            start = end = int(from_block)
        filters = {"channel": channel, "job": job}
        delivered = read_logs(contract.events.Delivered(), start, end, filters)
        recovered = read_logs(contract.events.RecoveryData(), start, end, filters)
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("settlement_reconciliation_failed") from exc
    if not delivered and not recovered:
        return None
    if len(delivered) != 1 or len(recovered) != 1:
        raise RelayError("settlement_logs_ambiguous")
    paid = delivered[0]
    recovery = recovered[0]
    if (to_checksum_address(paid["address"]) != DELIVERY_CHANNEL_ADDRESS
            or to_checksum_address(recovery["address"]) != DELIVERY_CHANNEL_ADDRESS
            or bytes(paid["args"]["channel"]) != channel or bytes(paid["args"]["job"]) != job
            or bytes(recovery["args"]["channel"]) != channel or bytes(recovery["args"]["job"]) != job
            or bytes(paid["transactionHash"]) != bytes(recovery["transactionHash"])
            or bytes(paid["blockHash"]) != bytes(recovery["blockHash"])
            or int(paid["blockNumber"]) != start
            or int(recovery["blockNumber"]) != start
            or bytes(paid["args"]["packageHash"]) != envelope.receipt.package_hash
            or bytes(recovery["args"]["encrypted"]) != envelope.encrypted
            or bytes(recovery["args"]["release"]) != envelope.release_key):
        raise RelayError("settlement_event_mismatch")
    tx_hash = bytes(paid["transactionHash"])
    try:
        tx = w3.eth.get_transaction(tx_hash)
        receipt = w3.eth.get_transaction_receipt(tx_hash)
        block = w3.eth.get_block(int(receipt["blockNumber"]))
    except Exception as exc:
        raise RelayError("settlement_receipt_unavailable") from exc
    try:
        if to_checksum_address(tx["to"]) != DELIVERY_CHANNEL_ADDRESS:
            raise RelayError("settlement_transaction_target_mismatch")
        function, args = contract.decode_function_input(tx["input"])
        if function.fn_name not in {"claim", "settleMany"}:
            raise RelayError("settlement_transaction_function_unapproved")
        accepted = _accepted_claim_entries(contract, receipt, function.fn_name, args)
        matching_entries = []
        for entry, delivered_event, recovery_event in accepted.values():
            entry_channel = bytes(_record_field(entry, "channel", 0))
            claimed_receipt = _record_field(entry, "receipt", 4)
            entry_job = bytes(_record_field(claimed_receipt, "job", 0))
            counters = tuple(int(value) for value in _record_field(claimed_receipt, "counters", 1))
            matches = (
                entry_channel == channel and entry_job == job
                and int(_record_field(entry, "ceiling", 1)) == envelope.ceiling
                and int(_record_field(entry, "validUntil", 2)) == envelope.valid_until
                and bytes(_record_field(entry, "voucher", 3)) == envelope.voucher_sig
                and bytes(_record_field(entry, "witness", 5)) == envelope.witness_sig
                and bytes(_record_field(entry, "encrypted", 6)) == envelope.encrypted
                and bytes(_record_field(entry, "release", 7)) == envelope.release_key
                and counters == envelope.receipt.counters.as_tuple()
                and bytes(_record_field(claimed_receipt, "packageHash", 2)) == envelope.receipt.package_hash
                and bytes(_record_field(claimed_receipt, "releaseHash", 3)) == envelope.receipt.release_hash
                and bytes(delivered_event.transactionHash) == tx_hash
                and bytes(recovery_event.transactionHash) == tx_hash
                and bytes(delivered_event.blockHash) == bytes(receipt["blockHash"])
                and bytes(recovery_event.blockHash) == bytes(receipt["blockHash"])
                and int(delivered_event.blockNumber) == int(receipt["blockNumber"])
                and int(recovery_event.blockNumber) == int(receipt["blockNumber"])
                and int(delivered_event.args.amount) == int(paid["args"]["amount"])
                and bytes(delivered_event.args.packageHash) == envelope.receipt.package_hash
                and bytes(recovery_event.args.encrypted) == envelope.encrypted
                and bytes(recovery_event.args.release) == envelope.release_key
            )
            if matches:
                matching_entries.append(entry)
        if len(matching_entries) != 1:
            raise RelayError("settlement_transaction_input_mismatch")
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("settlement_transaction_input_malformed") from exc
    amount = int(paid["args"]["amount"])
    expected_amount = compute_charge(envelope.receipt.counters, RATES)
    if (int(receipt["status"]) != 1
            or bytes(tx["hash"]) != tx_hash
            or int(tx["blockNumber"]) != int(receipt["blockNumber"])
            or bytes(tx["blockHash"]) != bytes(receipt["blockHash"])
            or bytes(receipt["transactionHash"]) != tx_hash
            or bytes(receipt["blockHash"]) != bytes(paid["blockHash"])
            or int(receipt["blockNumber"]) != int(paid["blockNumber"])
            or int(receipt["blockNumber"]) != int(recovery["blockNumber"])
            or bytes(block["hash"]) != bytes(receipt["blockHash"])
            or amount != expected_amount or amount <= 0 or amount > DEPOSIT):
        raise RelayError("settlement_receipt_invalid")
    l2_fee_wei = int(receipt["gasUsed"]) * int(receipt["effectiveGasPrice"])
    l1_fee_raw = receipt.get("l1Fee")
    if isinstance(l1_fee_raw, str) and l1_fee_raw.startswith("0x"):
        l1_fee_wei = int(l1_fee_raw, 16)
    else:
        l1_fee_wei = None if l1_fee_raw is None else int(l1_fee_raw)
    return {"tx": Web3.to_hex(tx_hash), "block": int(receipt["blockNumber"]),
            "block_hash": Web3.to_hex(bytes(receipt["blockHash"])), "amount": amount,
            "l2_fee_wei": l2_fee_wei, "l1_fee_wei": l1_fee_wei}


def _record_field(value: Any, name: str, index: int) -> Any:
    if isinstance(value, Mapping):
        return value[name]
    if isinstance(value, (tuple, list)):
        return value[index]
    raise RelayError("settlement_record_malformed")


def _deployment_block(w3: Web3) -> int:
    """Read the pinned deployment transaction as the legacy-order scan anchor."""
    deployment_path = Path(__file__).resolve().parents[2] / "deployments" / "base-sepolia.json"
    try:
        cfg = json.loads(deployment_path.read_text(encoding="utf-8"))
        if (cfg.get("chain_id") != CHAIN_ID
                or _checksum(cfg.get("delivery_channel"), "deployment") != DELIVERY_CHANNEL_ADDRESS
                or _checksum(cfg.get("token"), "deployment") != TEST_USDC_ADDRESS):
            raise RelayError("deployment_address_mismatch")
        tx_hash = cfg["tx_hash"]
        receipt = w3.eth.get_transaction_receipt(tx_hash)
        if (int(receipt["status"]) != 1
                or _checksum(receipt["contractAddress"], "deployment") != DELIVERY_CHANNEL_ADDRESS):
            raise RelayError("deployment_receipt_invalid")
        block_number = int(receipt["blockNumber"])
        block = w3.eth.get_block(block_number)
        if bytes(block["hash"]) != bytes(receipt["blockHash"]):
            raise RelayError("deployment_not_canonical")
        return block_number
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("deployment_anchor_unavailable") from exc


def _first_paid_block(w3: Web3, contract: Any, channel: bytes, job: bytes,
                      lower_bound: int, head: int) -> int:
    """Find the canonical first paid block with logarithmic historical calls."""
    try:
        if (type(lower_bound) is not int or type(head) is not int
                or lower_bound < 0 or head < lower_bound):
            raise RelayError("reconciliation_floor_invalid")
        paid_call = contract.functions.paidJob(channel, job)

        def paid_at(block_number: int) -> bool:
            try:
                return bool(paid_call.call(block_identifier=block_number))
            except Exception as exc:
                raise RelayError("historical_paid_job_unavailable_use_archive_rpc") from exc

        if paid_at(lower_bound):
            return lower_bound
        if not paid_at(head):
            raise RelayError("paid_job_not_set_on_canonical_head")
        low, high = lower_bound, head
        while high - low > 1:
            middle = (low + high) // 2
            if paid_at(middle):
                high = middle
            else:
                low = middle
        return high
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("historical_paid_job_unavailable_use_archive_rpc") from exc


def _legacy_paid_job_floor(
    w3: Web3, contract: Any, order: Mapping[str, Any], envelope: ClaimEnvelope,
) -> int:
    """Recover an old order's exact first-paid block without scanning its history."""
    try:
        channel = bytes.fromhex(str(order["channel"])[2:])
        job = bytes.fromhex(str(order["job"])[2:])
        if (channel != bytes(envelope.channel) or job != bytes(envelope.receipt.job)
                or to_checksum_address(contract.address) != DELIVERY_CHANNEL_ADDRESS
                or int(w3.eth.chain_id) != CHAIN_ID):
            raise RelayError("reconciliation_floor_unavailable")
        deployment_block = _deployment_block(w3)
        return _first_paid_block(w3, contract, channel, job,
                                 deployment_block, int(w3.eth.block_number))
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("historical_paid_job_unavailable_use_archive_rpc") from exc


def _persist_reconciliation_floor(path: Path, channel: bytes, job: bytes, floor: int) -> dict[str, Any]:
    if type(floor) is not int or floor < 0:
        raise RelayError("reconciliation_floor_invalid")
    fd = _lock(path, create=False)
    try:
        data = _read_db(path)
        order = _find_order(data, channel, job)
        existing = order.get("reconciliation_floor")
        order["reconciliation_floor"] = floor if existing is None else min(existing, floor)
        _write_db(path, data)
        return dict(order)
    finally:
        os.close(fd)


def _validate_live_channel(
    contract: Any, order: Mapping[str, Any], env: ClaimEnvelope, *,
    block_identifier: int | None = None,
) -> bool:
    try:
        state_call = contract.functions.state(env.channel)
        paid_call = contract.functions.paidJob(env.channel, env.receipt.job)
        if block_identifier is None:
            terms, buyer, deposited, spent, closed = state_call.call()
            paid = bool(paid_call.call())
        else:
            terms, buyer, deposited, spent, closed = state_call.call(block_identifier=block_identifier)
            paid = bool(paid_call.call(block_identifier=block_identifier))
        seller = _checksum(terms[0], "seller")
        meter = _checksum(terms[1], "meter")
        buyer = _checksum(buyer, "buyer")
        rates = tuple(int(value) for value in terms[4])
        auth_mode = int(terms[5])
        deadline = int(terms[3])
    except Exception as exc:
        raise RelayError("channel_state_unavailable") from exc
    if buyer != order["buyer"] or meter != order["meter"]:
        raise RelayError("channel_identity_mismatch")
    if seller != SELLER or rates != RATES or auth_mode != AUTH_EOA_ONLY:
        raise RelayError("channel_terms_unapproved")
    if int(deposited) != DEPOSIT or int(spent) < 0 or int(spent) > DEPOSIT:
        raise RelayError("channel_funding_unapproved")
    if env.ceiling != DEPOSIT:
        raise RelayError("claim_ceiling_unapproved")
    if paid:
        return True
    if bool(closed):
        raise RelayError("channel_inactive")
    if env.valid_until > deadline or env.valid_until <= int(time.time()):
        raise RelayError("claim_expired_or_outside_channel_deadline")
    if env.ceiling > int(deposited) - int(spent):
        raise RelayError("claim_ceiling_exceeds_available_deposit")
    return False


def _persist_settlement(path: Path, channel: bytes, job: bytes, result: Mapping[str, Any]) -> dict[str, Any]:
    fd = _lock(path, create=False)
    try:
        data = _read_db(path)
        order = _find_order(data, channel, job)
        order.update({"state": "settled", "tx": result["tx"], "block": int(result["block"]),
                      "block_hash": result["block_hash"], "amount": int(result["amount"])})
        _write_db(path, data)
        return {**_public_order(order), **_public_fees(result)}
    finally:
        os.close(fd)


def run_keeper(
    path: Path,
    *,
    key_path: Path = Path("keeper-private/key"),
    keeper_key: PrivateKey | None = None,
    expected_keeper: str,
    channel: bytes | None = None,
    job: bytes | None = None,
    service_factory: Callable[..., Any] = KeeperService,
) -> dict[str, Any]:
    """Process one authorized order, reconciling any prior durable tx intent first."""
    path = Path(path)
    expected_keeper = _checksum(expected_keeper, "keeper")
    if keeper_key is None:
        keeper_key = load_keeper_key(Path(key_path))
    if not isinstance(keeper_key, PrivateKey):
        raise RelayError("invalid_keeper_key")
    keeper_address = address_from_privkey(keeper_key)
    if keeper_address != expected_keeper:
        raise RelayError("keeper_key_mismatch")

    lock_fd = _lock(path, create=False)
    pending_candidates: list[tuple[dict[str, Any], ClaimEnvelope]] = []
    try:
        data = _read_db(path)
        candidates = data["orders"]
        explicit_selector = channel is not None or job is not None
        if explicit_selector:
            if channel is None or job is None:
                raise RelayError("channel_and_job_must_be_paired")
            candidates = [_find_order(data, _hex32(channel, "channel"), _hex32(job, "job"))]
        previously_settled = False
        pending = [item for item in candidates if item["state"] != "settled"]
        if explicit_selector:
            order = candidates[0]
            previously_settled = order["state"] == "settled"
            try:
                env = envelope_from_dict(order["envelope"])
            except Exception as exc:
                raise RelayError("stored_claim_malformed") from exc
            _validate_envelope(env, order["buyer"], order["meter"])
        elif pending:
            scanned: list[tuple[dict[str, Any], ClaimEnvelope]] = []
            for item in pending:
                try:
                    candidate_env = envelope_from_dict(item["envelope"])
                except Exception as exc:
                    raise RelayError("stored_claim_malformed") from exc
                _validate_envelope(candidate_env, item["buyer"], item["meter"])
                scanned.append((item, candidate_env))
            now = int(time.time())
            pending_candidates = scanned
            payable = [(item, candidate_env) for item, candidate_env in scanned
                       if candidate_env.valid_until > now]
            expired = [(item, candidate_env) for item, candidate_env in scanned
                       if candidate_env.valid_until <= now]
            order, env = (payable or expired)[0]
        elif candidates:
            order = candidates[0]
            previously_settled = True
            try:
                env = envelope_from_dict(order["envelope"])
            except Exception as exc:
                raise RelayError("stored_claim_malformed") from exc
            _validate_envelope(env, order["buyer"], order["meter"])
        else:
            raise RelayError("no_pending_orders")
        if keeper_address in {SELLER, order["buyer"], order["meter"]}:
            raise RelayError("keeper_role_collision")
    finally:
        os.close(lock_fd)

    w3, contract = _connect()
    # Expired orders do not block payable work, but reconcile one already marked
    # paid on-chain before selecting a later order.
    now = int(time.time())
    expired_candidates = [(item, candidate_env) for item, candidate_env in pending_candidates
                          if candidate_env.valid_until <= now]
    expired_paid_order: tuple[dict[str, Any], ClaimEnvelope] | None = None
    if not explicit_selector and expired_candidates:
        for expired_order, expired_env in expired_candidates:
            try:
                expired_paid = bool(contract.functions.paidJob(
                    expired_env.channel, expired_env.receipt.job
                ).call())
            except Exception as exc:
                raise RelayError("paid_job_lookup_failed") from exc
            if expired_paid:
                expired_paid_order = (expired_order, expired_env)
                break
    if not explicit_selector and not previously_settled:
        if expired_paid_order is not None:
            order, env = expired_paid_order
        else:
            still_payable = [(item, candidate_env) for item, candidate_env in pending_candidates
                             if candidate_env.valid_until > int(time.time())]
            if still_payable:
                order, env = still_payable[0]
            elif expired_candidates:
                order, env = expired_candidates[0]
        if keeper_address in {SELLER, order["buyer"], order["meter"]}:
            raise RelayError("keeper_role_collision")
    # The KeeperService WAL lives beside the outbox and is reloaded before each run.
    wal_path = Path(path).with_name(Path(path).name + ".keeper-state.json")
    try:
        service = service_factory(
            w3, contract, private_key=keeper_key.secret, expected_chain_id=CHAIN_ID,
            tx_state_path=wal_path, confirmations=0, max_batch=1,
            gas_limit=MAX_TX_GAS, max_gas_per_cycle=MAX_TX_GAS,
            max_gas_per_provider_per_cycle=MAX_TX_GAS,
            # This is an L2 execution-gas cap; Base L1 data fees are reported separately.
            max_fee_per_gas_wei=MAX_TX_FEE_WEI // MAX_TX_GAS,
            max_priority_fee_per_gas_wei=min(20_000_000, MAX_TX_FEE_WEI // MAX_TX_GAS),
            max_fee_bumps=1,
        )
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("keeper_service_unavailable") from exc

    # A completed claim may have been mined just before a process termination.
    # Revalidate saved settlement coordinates on each keeper restart, so a reorg
    # cannot leave a stale local success blocking retry or misinforming the buyer.
    if previously_settled:
        paid = _canonical_delivery(w3, contract, order, env, from_block=int(order["block"]))
        if paid is not None:
            if (paid["tx"].lower() != str(order["tx"]).lower()
                    or (order["block_hash"] is not None
                        and paid["block_hash"].lower() != str(order["block_hash"]).lower())):
                raise RelayError("settled_record_chain_mismatch")
            intent = getattr(service, "_inflight_tx", None)
            if intent is not None:
                expected_calldata = service._compute_calldata_hash(
                    contract.functions.claim(*env.as_claim_args())
                )
                if (paid["tx"].lower() in [str(item).lower() for item in intent.tx_hashes]
                        and int(intent.chain_id) == CHAIN_ID
                        and intent.sender.lower() == keeper_address.lower()
                        and intent.calldata_hash == expected_calldata):
                    service._set_inflight_tx(None)
            return {**_public_order(order), **_public_fees(paid)}
        try:
            still_paid = bool(contract.functions.paidJob(env.channel, env.receipt.job).call())
        except Exception as exc:
            raise RelayError("paid_job_lookup_failed") from exc
        if still_paid:
            raise RelayError("paid_job_missing_canonical_delivery")
        fd = _lock(path, create=False)
        try:
            data = _read_db(path)
            stored = _find_order(data, env.channel, env.receipt.job)
            stored.update({"state": "pending", "tx": None, "block": None,
                           "block_hash": None, "amount": None})
            _write_db(path, data)
            order = stored
        finally:
            os.close(fd)

    # Pin channel and paid-job reads to the same head, then durably record that
    # head before any claim can be submitted. A later restart can scan from this
    # floor without guessing when the buyer created validUntil.
    observed_head = int(w3.eth.block_number)
    paid_job = _validate_live_channel(contract, order, env,
                                      block_identifier=observed_head)
    if paid_job:
        floor = order.get("reconciliation_floor")
        if floor is None:
            floor = _legacy_paid_job_floor(w3, contract, order, env)
        order = _persist_reconciliation_floor(path, env.channel, env.receipt.job, floor)
        paid = _canonical_delivery(w3, contract, order, env, search_floor=floor)
    else:
        floor = order.get("reconciliation_floor")
        if floor is None:
            floor = observed_head
        order = _persist_reconciliation_floor(path, env.channel, env.receipt.job, floor)
        paid = None
    if paid is not None:
        intent = getattr(service, "_inflight_tx", None)
        if intent is not None:
            tx_hex = Web3.to_hex(bytes.fromhex(paid["tx"][2:]))
            expected_calldata = service._compute_calldata_hash(
                contract.functions.claim(*env.as_claim_args())
            )
            if (tx_hex in [Web3.to_hex(bytes.fromhex(item.removeprefix("0x")))
                           for item in intent.tx_hashes]
                    and int(intent.chain_id) == CHAIN_ID
                    and intent.sender.lower() == keeper_address.lower()
                    and intent.calldata_hash == expected_calldata):
                service._set_inflight_tx(None)
        return _persist_settlement(path, env.channel, env.receipt.job, paid)
    if paid_job:
        raise RelayError("paid_job_missing_canonical_delivery")
    try:
        report = service.settle_envelopes([env], filter_expired=False, use_single_claim=True)
    except Exception as exc:
        # KeeperService has already persisted its tx intent before sending. Keep the
        # order pending and suppress provider/RPC exceptions that might include data.
        raise RelayError("settlement_pending_or_failed") from exc
    try:
        paid_now = bool(contract.functions.paidJob(env.channel, env.receipt.job).call())
    except Exception as exc:
        raise RelayError("paid_job_lookup_failed") from exc
    paid = _canonical_delivery(w3, contract, order, env) if paid_now else None
    if paid is None:
        # Do not trust a report alone; it can describe pending or skipped work.
        reason = "settlement_pending_or_unconfirmed"
        if getattr(report, "skipped", None):
            reason = "settlement_skipped_or_unconfirmed"
        raise RelayError(reason)
    return _persist_settlement(path, env.channel, env.receipt.job, paid)


def load_keeper_key(path: Path) -> PrivateKey:
    """Read a raw 32-byte key only from an owned private directory and mode-0600 file."""
    path = Path(path)
    try:
        parent = path.parent.lstat()
        info = path.lstat()
        if (stat.S_ISLNK(parent.st_mode) or stat.S_ISLNK(info.st_mode)
                or not stat.S_ISDIR(parent.st_mode) or not stat.S_ISREG(info.st_mode)
                or parent.st_uid != os.getuid() or info.st_uid != os.getuid()
                or stat.S_IMODE(parent.st_mode) & 0o077 or stat.S_IMODE(info.st_mode) != 0o600):
            raise RelayError("unsafe_keeper_key_permissions")
        raw = path.read_bytes()
        if len(raw) != 32:
            raise RelayError("invalid_keeper_key")
        return PrivateKey(raw)
    except RelayError:
        raise
    except Exception as exc:
        raise RelayError("keeper_key_unavailable") from exc


def _parse_hex32(text: str, name: str) -> bytes:
    result = _hex32(text, name)
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Durable encrypted TIMP keeper relay")
    sub = parser.add_subparsers(dest="mode", required=True)
    keeper = sub.add_parser("keeper", help="claim one durable order as the configured keeper")
    keeper.add_argument("--outbox", type=Path, required=True)
    keeper.add_argument("--key-file", type=Path, default=Path("keeper-private/key"))
    keeper.add_argument("--expected-keeper", required=True)
    keeper.add_argument("--channel")
    keeper.add_argument("--job")
    query = sub.add_parser("status", help="read public outbox status for a channel and job")
    query.add_argument("--outbox", type=Path, required=True)
    query.add_argument("--channel", required=True)
    query.add_argument("--job", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.mode == "status":
            result = status(args.outbox, channel=_parse_hex32(args.channel, "channel"),
                            job=_parse_hex32(args.job, "job"))
        else:
            from qwen_keeper import KEEPER
            if _checksum(args.expected_keeper, "keeper") != _checksum(KEEPER, "keeper"):
                raise RelayError("keeper_not_approved_by_trial_buyer")
            channel = _parse_hex32(args.channel, "channel") if args.channel is not None else None
            job = _parse_hex32(args.job, "job") if args.job is not None else None
            result = run_keeper(
                args.outbox, key_path=args.key_file, expected_keeper=args.expected_keeper,
                channel=channel, job=job,
            )
        sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    except RelayError as exc:
        sys.stderr.write(f"private_relay_error:{exc}\n")
        return 2
    except Exception:
        sys.stderr.write("private_relay_error:unexpected_failure\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
