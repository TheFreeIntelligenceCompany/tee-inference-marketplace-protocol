"""Seller-direct payout of the Qwen demo's accrued Base Sepolia test-USDC credit."""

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
from qwen_receipt import SELLER
from timp.wire import address_from_privkey

MAX_EXPECTED_AMOUNT = 2000


class PayoutError(ValueError):
    """A sanitized payout rejection that does not disclose key or RPC data."""


def load_seller_key(private_dir: Path = Path("private")) -> PrivateKey:
    """Load only the seller's raw 32-byte key from an owned mode-0600 file."""
    path = private_dir / "seller"
    try:
        directory = private_dir.lstat()
        info = path.lstat()
        if (stat.S_ISLNK(directory.st_mode) or stat.S_ISLNK(info.st_mode)
                or not stat.S_ISDIR(directory.st_mode) or not stat.S_ISREG(info.st_mode)
                or directory.st_uid != os.getuid() or info.st_uid != os.getuid()
                or stat.S_IMODE(directory.st_mode) & 0o077
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise PayoutError("unsafe_private_key_permissions")
        raw = path.read_bytes()
    except PayoutError:
        raise
    except Exception as exc:
        raise PayoutError("seller_key_unavailable") from exc
    if len(raw) != 32:
        raise PayoutError("seller_key_invalid")
    try:
        key = PrivateKey(raw)
    except Exception as exc:
        raise PayoutError("seller_key_invalid") from exc
    if address_from_privkey(key) != to_checksum_address(SELLER):
        raise PayoutError("seller_key_address_mismatch")
    return key


def _receipt_value(receipt: Any, field: str) -> Any:
    return getattr(receipt, field) if hasattr(receipt, field) else receipt[field]


def execute_payout(
    expected_amount: int,
    *,
    seller_key: PrivateKey,
    chain_factory: Callable[[PrivateKey, str], Any] = Chain,
) -> dict[str, Any]:
    """Withdraw the seller's entire current credit directly to the seller wallet."""
    if type(expected_amount) is not int or not 1 <= expected_amount <= MAX_EXPECTED_AMOUNT:
        raise PayoutError("expected_amount_out_of_range")
    if not isinstance(seller_key, PrivateKey):
        raise PayoutError("invalid_seller_key")

    seller = to_checksum_address(SELLER)
    if address_from_privkey(seller_key) != seller:
        raise PayoutError("seller_key_address_mismatch")
    try:
        chain = chain_factory(seller_key, seller)
    except Exception as exc:
        raise PayoutError("chain_unavailable") from exc
    if (to_checksum_address(chain.buyer) != seller
            or to_checksum_address(chain.provider) != seller):
        raise PayoutError("chain_role_mismatch")

    try:
        credit_before = int(chain.contract.functions.credit(seller).call())
        if credit_before != expected_amount:
            raise PayoutError("credit_does_not_match_expected_amount")
        if not 1 <= credit_before <= MAX_EXPECTED_AMOUNT:
            raise PayoutError("seller_credit_out_of_range")
        balance_before = int(chain.token.functions.balanceOf(seller).call())
        function = chain.contract.functions.withdraw()
        # Simulate the same seller-originated call before asking the chain helper to send it.
        function.call({"from": seller})
    except PayoutError:
        raise
    except Exception as exc:
        raise PayoutError("withdrawal_preflight_failed") from exc

    try:
        tx_hash, receipt = chain._send(function)
    except Exception as exc:
        raise PayoutError("withdrawal_failed") from exc
    try:
        status = int(_receipt_value(receipt, "status"))
        block = int(_receipt_value(receipt, "blockNumber"))
        mined_hash = _receipt_value(receipt, "transactionHash")
        if not isinstance(tx_hash, str) or not tx_hash.startswith("0x"):
            raise PayoutError("withdrawal_transaction_reference_invalid")
        if "0x" + bytes(mined_hash).hex() != tx_hash.lower():
            raise PayoutError("withdrawal_transaction_reference_mismatch")
    except PayoutError:
        raise
    except Exception as exc:
        raise PayoutError("withdrawal_receipt_invalid") from exc
    if status != 1:
        raise PayoutError("withdrawal_transaction_failed")

    try:
        credit_after = int(chain.contract.functions.credit(seller).call())
        balance_after = int(chain.token.functions.balanceOf(seller).call())
    except Exception as exc:
        raise PayoutError("withdrawal_postcheck_failed") from exc
    if credit_after != 0:
        raise PayoutError("seller_credit_not_zero")
    if balance_after - balance_before != expected_amount:
        raise PayoutError("recipient_balance_delta_mismatch")
    return {"tx": tx_hash, "block": block, "amount": expected_amount}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="qwen_payout")
    parser.add_argument(
        "--amount", required=True, type=int,
        help="expected seller credit in micro test USDC (1..2000)",
    )
    args = parser.parse_args(argv)
    try:
        seller_key = load_seller_key()
        result = execute_payout(args.amount, seller_key=seller_key)
        sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    except Exception:
        sys.stderr.write("seller payout rejected\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
