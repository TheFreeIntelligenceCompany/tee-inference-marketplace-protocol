"""Minimal public-input keeper for the one-order Qwen Base Sepolia demo.

Reads only an encrypted ClaimEnvelope from stdin. The signing key is loaded from
the operator-owned ``keeper-private/key`` file and is never printed or logged.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any, Callable

from coincurve import PrivateKey
from eth_utils import to_checksum_address

from qwen_chain import Chain
from qwen_receipt import DEPOSIT, RATES, SELLER
from timp.wire import (
    AUTH_EOA_ONLY,
    ClaimEnvelope,
    JobVoucher,
    address_from_privkey,
    envelope_from_dict,
    verify_receipt,
    verify_voucher,
)

MAX_STDIN_BYTES = 96 * 1024
KEEPER = "0x2639Cf71f39365fcD17BA356616D64E3F1d28286"
_ENVELOPE_FIELDS = {
    "channel", "ceiling", "valid_until", "voucher_sig", "receipt",
    "witness_sig", "encrypted", "release_key",
}
_RECEIPT_FIELDS = {"job", "counters", "package_hash", "release_hash"}
_COUNTER_FIELDS = {"uncached", "cached", "visible", "reasoning"}


class KeeperError(ValueError):
    """A sanitized rejection that is safe to report without request contents."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise KeeperError("duplicate_json_key")
        result[key] = value
    return result


def _no_json_constants(value: str) -> None:
    raise KeeperError("invalid_json_number")


def parse_envelope(raw: bytes) -> ClaimEnvelope:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_STDIN_BYTES:
        raise KeeperError("invalid_envelope_size")
    try:
        obj = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_no_json_constants,
        )
    except KeeperError:
        raise
    except Exception as exc:
        raise KeeperError("invalid_envelope_json") from exc
    if not isinstance(obj, dict) or set(obj) != _ENVELOPE_FIELDS:
        raise KeeperError("invalid_envelope_fields")
    receipt = obj.get("receipt")
    if not isinstance(receipt, dict) or set(receipt) != _RECEIPT_FIELDS:
        raise KeeperError("invalid_receipt_fields")
    counters = receipt.get("counters")
    if not isinstance(counters, dict) or set(counters) != _COUNTER_FIELDS:
        raise KeeperError("invalid_counter_fields")
    try:
        envelope = envelope_from_dict(obj)
    except Exception as exc:
        raise KeeperError("invalid_claim_envelope") from exc
    if not envelope.encrypted:
        raise KeeperError("empty_encrypted_delivery")
    return envelope


def parse_bytes32(value: str, name: str) -> bytes:
    if not isinstance(value, str):
        raise KeeperError(f"invalid_{name}")
    encoded = value[2:] if value.startswith(("0x", "0X")) else value
    if len(encoded) != 64:
        raise KeeperError(f"invalid_{name}")
    try:
        result = bytes.fromhex(encoded)
    except ValueError as exc:
        raise KeeperError(f"invalid_{name}") from exc
    if result == b"\x00" * 32:
        raise KeeperError(f"invalid_{name}")
    return result


def parse_address(value: str, name: str) -> str:
    try:
        address = to_checksum_address(value)
    except Exception as exc:
        raise KeeperError(f"invalid_{name}") from exc
    if int(address, 16) == 0:
        raise KeeperError(f"invalid_{name}")
    return address


def load_keeper_key(path: Path = Path("keeper-private/key")) -> PrivateKey:
    """Read a raw 32-byte key from an owned, non-symlink, mode-0600 file."""
    try:
        parent = path.parent.lstat()
        info = path.lstat()
        if (stat.S_ISLNK(parent.st_mode) or stat.S_ISLNK(info.st_mode)
                or not stat.S_ISDIR(parent.st_mode) or not stat.S_ISREG(info.st_mode)
                or parent.st_uid != os.getuid() or info.st_uid != os.getuid()
                or stat.S_IMODE(parent.st_mode) & 0o077
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise KeeperError("unsafe_keeper_key_permissions")
        raw = path.read_bytes()
    except KeeperError:
        raise
    except Exception as exc:
        raise KeeperError("keeper_key_unavailable") from exc
    if len(raw) != 32:
        raise KeeperError("invalid_keeper_key")
    try:
        return PrivateKey(raw)
    except Exception as exc:
        raise KeeperError("invalid_keeper_key") from exc


def _state(chain: Any, channel: bytes) -> tuple[Any, str, int, int, bool]:
    try:
        state = chain.contract.functions.state(channel).call()
        terms, buyer, deposited, spent, closed = state
        return terms, to_checksum_address(buyer), int(deposited), int(spent), bool(closed)
    except Exception as exc:
        raise KeeperError("channel_lookup_failed") from exc


def _public_terms(terms: Any, expected_meter: str) -> None:
    try:
        seller = to_checksum_address(terms[0])
        meter = to_checksum_address(terms[1])
        rates = tuple(int(value) for value in terms[4])
        auth_mode = int(terms[5])
    except Exception as exc:
        raise KeeperError("invalid_onchain_channel_terms") from exc
    if seller != SELLER:
        raise KeeperError("unapproved_seller")
    if meter != expected_meter:
        raise KeeperError("meter_mismatch")
    if rates != RATES or auth_mode != AUTH_EOA_ONLY:
        raise KeeperError("unapproved_channel_terms")


def settle_envelope(
    raw: bytes,
    *,
    channel: bytes,
    job: bytes,
    meter: str,
    buyer: str,
    keeper_key: PrivateKey,
    chain_factory: Callable[[PrivateKey, str], Any] = Chain,
) -> dict[str, Any]:
    """Check public identifiers and current channel terms, then submit one claim."""
    envelope = parse_envelope(raw)
    expected_channel = parse_bytes32(channel.hex(), "channel")
    expected_job = parse_bytes32(job.hex(), "job")
    expected_meter = parse_address(meter, "meter")
    expected_buyer = parse_address(buyer, "buyer")
    keeper_address = address_from_privkey(keeper_key)
    if envelope.channel != expected_channel:
        raise KeeperError("channel_mismatch")
    if envelope.receipt.job != expected_job:
        raise KeeperError("job_mismatch")
    if keeper_address in {SELLER, expected_buyer, expected_meter}:
        raise KeeperError("keeper_role_collision")
    if keeper_address != KEEPER:
        raise KeeperError("keeper_key_mismatch")

    try:
        chain = chain_factory(keeper_key, SELLER)
    except Exception as exc:
        raise KeeperError("chain_unavailable") from exc
    terms, onchain_buyer, deposited, spent, closed = _state(chain, expected_channel)
    if int(onchain_buyer, 16) == 0 or closed:
        raise KeeperError("channel_inactive")
    if onchain_buyer != expected_buyer:
        raise KeeperError("buyer_mismatch")
    _public_terms(terms, expected_meter)
    if deposited != DEPOSIT or spent < 0 or spent > deposited:
        raise KeeperError("unapproved_channel_funding")
    if envelope.ceiling != DEPOSIT or envelope.ceiling > deposited - spent:
        raise KeeperError("claim_ceiling_exceeds_balance")
    if not verify_voucher(
        chain.separator,
        JobVoucher(expected_channel, expected_job, envelope.ceiling, envelope.valid_until),
        envelope.voucher_sig,
        expected_buyer,
    ):
        raise KeeperError("buyer_voucher_invalid")
    if not verify_receipt(chain.separator, expected_channel, envelope.receipt,
                          envelope.witness_sig, expected_meter):
        raise KeeperError("meter_receipt_invalid")
    try:
        if chain.contract.functions.paidJob(expected_channel, expected_job).call():
            raise KeeperError("job_already_paid")
    except KeeperError:
        raise
    except Exception as exc:
        raise KeeperError("job_lookup_failed") from exc

    try:
        tx = chain.settle(envelope)
    except Exception as exc:
        raise KeeperError("settlement_failed") from exc
    if not isinstance(tx, str) or not tx.startswith("0x") or chain.block is None or chain.amount is None:
        raise KeeperError("settlement_result_invalid")
    if type(chain.amount) is not int or not 0 < chain.amount <= DEPOSIT:
        raise KeeperError("settlement_amount_invalid")
    return {"tx": tx, "block": int(chain.block), "amount": chain.amount}


def _read_stdin() -> bytes:
    raw = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    if len(raw) > MAX_STDIN_BYTES:
        raise KeeperError("invalid_envelope_size")
    return raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="qwen_keeper")
    parser.add_argument("--channel", required=True, help="public funded channel bytes32")
    parser.add_argument("--job", required=True, help="public job bytes32")
    parser.add_argument("--meter", required=True, help="public meter EVM address")
    parser.add_argument("--buyer", required=True, help="public buyer EVM address")
    args = parser.parse_args(argv)
    try:
        expected_channel = parse_bytes32(args.channel, "channel")
        expected_job = parse_bytes32(args.job, "job")
        expected_meter = parse_address(args.meter, "meter")
        expected_buyer = parse_address(args.buyer, "buyer")
        key = load_keeper_key()
        result = settle_envelope(
            _read_stdin(), channel=expected_channel, job=expected_job,
            meter=expected_meter, buyer=expected_buyer, keeper_key=key,
        )
        sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    except Exception:
        sys.stderr.write("keeper rejected claim\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
