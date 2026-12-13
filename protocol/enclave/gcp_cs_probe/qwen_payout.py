"""Seller-only payout of the Qwen demo's accrued Base Sepolia test-USDC credit."""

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
from web3.logs import DISCARD

from qwen_chain import Chain
from qwen_receipt import SELLER
from timp.wire import (
    address_from_privkey,
    sign_withdraw_to_request,
    verify_withdraw_to_request,
    withdraw_to_digest,
)

BUYER = "0xE51D7fC6d33445aE9a361717A2FEB2E2603B71E6"
MAX_EXPECTED_AMOUNT = 2000
SIGNATURE_TTL_SECONDS = 120

PAYOUT_ABI: list[dict[str, Any]] = [
    {
        "type": "function", "name": "credit", "stateMutability": "view",
        "inputs": [{"name": "account", "type": "address"}],
        "outputs": [{"name": "", "type": "uint256"}],
    },
    {
        "type": "function", "name": "withdrawNonces", "stateMutability": "view",
        "inputs": [{"name": "account", "type": "address"}],
        "outputs": [{"name": "", "type": "uint256"}],
    },
    {
        "type": "function", "name": "withdrawToDigest", "stateMutability": "view",
        "inputs": [
            {"name": "account", "type": "address"},
            {"name": "recipient", "type": "address"},
            {"name": "nonce", "type": "uint256"},
            {"name": "sigDeadline", "type": "uint256"},
        ],
        "outputs": [{"name": "", "type": "bytes32"}],
    },
    {
        "type": "function", "name": "withdrawToWithSig", "stateMutability": "nonpayable",
        "inputs": [
            {"name": "account", "type": "address"},
            {"name": "recipient", "type": "address"},
            {"name": "nonce", "type": "uint256"},
            {"name": "sigDeadline", "type": "uint256"},
            {"name": "sig", "type": "bytes"},
        ],
        "outputs": [{"name": "amount", "type": "uint256"}],
    },
    {
        "type": "event", "name": "WithdrawnTo", "anonymous": False,
        "inputs": [
            {"name": "account", "type": "address", "indexed": True},
            {"name": "recipient", "type": "address", "indexed": True},
            {"name": "amount", "type": "uint256", "indexed": False},
        ],
    },
]


class PayoutError(ValueError):
    """A sanitized payout rejection that does not disclose key or RPC data."""


def _load_private_key(path: Path) -> PrivateKey:
    try:
        directory = path.parent.lstat()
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
        raise PayoutError("private_key_unavailable") from exc
    if len(raw) != 32:
        raise PayoutError("private_key_invalid")
    try:
        return PrivateKey(raw)
    except Exception as exc:
        raise PayoutError("private_key_invalid") from exc


def load_role_keys(private_dir: Path = Path("private")) -> tuple[PrivateKey, PrivateKey]:
    """Load seller and buyer gas-relayer keys without accepting addresses as input."""
    seller_key = _load_private_key(private_dir / "seller")
    buyer_key = _load_private_key(private_dir / "buyer")
    if address_from_privkey(seller_key) != to_checksum_address(SELLER):
        raise PayoutError("seller_key_address_mismatch")
    if address_from_privkey(buyer_key) != to_checksum_address(BUYER):
        raise PayoutError("buyer_relayer_key_address_mismatch")
    if SELLER == BUYER:
        raise PayoutError("seller_and_buyer_must_be_distinct")
    return seller_key, buyer_key


def _event_value(log: Any, field: str) -> Any:
    args = log.args if hasattr(log, "args") else log["args"]
    return args[field]


def _log_address(log: Any) -> str:
    value = log.address if hasattr(log, "address") else log["address"]
    return to_checksum_address(value)


def execute_payout(
    expected_amount: int,
    *,
    seller_key: PrivateKey,
    buyer_key: PrivateKey,
    chain_factory: Callable[[PrivateKey, str], Any] = Chain,
) -> dict[str, Any]:
    """Withdraw exactly the caller-expected proceeds to the pinned seller wallet."""
    if type(expected_amount) is not int or not 1 <= expected_amount <= MAX_EXPECTED_AMOUNT:
        raise PayoutError("expected_amount_out_of_range")
    if not isinstance(seller_key, PrivateKey) or not isinstance(buyer_key, PrivateKey):
        raise PayoutError("invalid_role_key")

    seller = to_checksum_address(SELLER)
    buyer = to_checksum_address(BUYER)
    if address_from_privkey(seller_key) != seller or address_from_privkey(buyer_key) != buyer:
        raise PayoutError("key_address_mismatch")
    if seller == buyer:
        raise PayoutError("seller_and_buyer_must_be_distinct")

    try:
        chain = chain_factory(buyer_key, seller)
    except Exception as exc:
        raise PayoutError("chain_unavailable") from exc
    if (to_checksum_address(chain.buyer) != buyer
            or to_checksum_address(chain.provider) != seller):
        raise PayoutError("chain_role_mismatch")

    contract = chain.w3.eth.contract(address=chain.contract_address, abi=PAYOUT_ABI)
    token = chain.token
    try:
        current_credit = int(contract.functions.credit(seller).call())
        if current_credit != expected_amount:
            raise PayoutError("credit_does_not_match_expected_amount")
        if not 1 <= current_credit <= MAX_EXPECTED_AMOUNT:
            raise PayoutError("seller_credit_out_of_range")
        seller_balance_before = int(token.functions.balanceOf(seller).call())
        nonce = int(contract.functions.withdrawNonces(seller).call())
        timestamp = int(chain.w3.eth.get_block("latest")["timestamp"])
    except PayoutError:
        raise
    except Exception as exc:
        raise PayoutError("payout_preflight_failed") from exc

    recipient = seller
    deadline = timestamp + SIGNATURE_TTL_SECONDS
    local_digest = withdraw_to_digest(
        chain.separator, seller, recipient, nonce, deadline
    )
    try:
        onchain_digest = bytes(
            contract.functions.withdrawToDigest(seller, recipient, nonce, deadline).call()
        )
    except Exception as exc:
        raise PayoutError("withdrawal_digest_unavailable") from exc
    if len(onchain_digest) != 32 or onchain_digest != local_digest:
        raise PayoutError("withdrawal_digest_mismatch")

    signature = sign_withdraw_to_request(
        seller_key, chain.separator, seller, recipient, nonce, deadline
    )
    if not verify_withdraw_to_request(
        chain.separator, seller, recipient, nonce, deadline, signature
    ):
        raise PayoutError("seller_signature_invalid")
    function = contract.functions.withdrawToWithSig(
        seller, recipient, nonce, deadline, signature
    )
    try:
        simulated_amount = int(function.call({"from": buyer}))
    except Exception as exc:
        raise PayoutError("withdrawal_simulation_failed") from exc
    if simulated_amount != expected_amount:
        raise PayoutError("simulated_withdrawal_amount_mismatch")

    try:
        tx_hash, receipt = chain._send(function)
    except Exception as exc:
        raise PayoutError("withdrawal_failed") from exc
    status = int(receipt.status if hasattr(receipt, "status") else receipt["status"])
    block = int(receipt.blockNumber if hasattr(receipt, "blockNumber") else receipt["blockNumber"])
    if status != 1:
        raise PayoutError("withdrawal_transaction_failed")
    try:
        mined_hash = receipt.transactionHash if hasattr(receipt, "transactionHash") else receipt["transactionHash"]
        if "0x" + bytes(mined_hash).hex() != tx_hash.lower():
            raise PayoutError("withdrawal_transaction_reference_mismatch")
    except PayoutError:
        raise
    except Exception as exc:
        raise PayoutError("withdrawal_transaction_reference_invalid") from exc

    try:
        current_credit = int(contract.functions.credit(seller).call())
        seller_balance_after = int(token.functions.balanceOf(seller).call())
        logs = contract.events.WithdrawnTo().process_receipt(receipt, errors=DISCARD)
    except Exception as exc:
        raise PayoutError("withdrawal_verification_failed") from exc
    if current_credit != 0:
        raise PayoutError("seller_credit_not_zero")
    try:
        if int(contract.functions.withdrawNonces(seller).call()) != nonce + 1:
            raise PayoutError("withdrawal_nonce_not_consumed")
    except PayoutError:
        raise
    except Exception as exc:
        raise PayoutError("withdrawal_nonce_check_failed") from exc
    if seller_balance_after - seller_balance_before != expected_amount:
        raise PayoutError("recipient_balance_delta_mismatch")
    matching = [
        row for row in logs
        if _log_address(row) == to_checksum_address(chain.contract_address)
        and to_checksum_address(_event_value(row, "account")) == seller
        and to_checksum_address(_event_value(row, "recipient")) == seller
        and int(_event_value(row, "amount")) == expected_amount
    ]
    if len(matching) != 1:
        raise PayoutError("withdrawal_event_mismatch")
    if not isinstance(tx_hash, str) or not tx_hash.startswith("0x"):
        raise PayoutError("withdrawal_transaction_reference_invalid")
    return {"tx": tx_hash, "block": block, "amount": expected_amount}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="qwen_payout")
    parser.add_argument("--amount", required=True, type=int,
                        help="expected seller credit in micro test USDC (1..2000)")
    args = parser.parse_args(argv)
    try:
        seller_key, buyer_key = load_role_keys()
        result = execute_payout(
            args.amount, seller_key=seller_key, buyer_key=buyer_key
        )
        sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    except Exception:
        sys.stderr.write("seller payout rejected\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
