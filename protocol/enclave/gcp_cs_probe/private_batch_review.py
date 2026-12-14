"""Read-only historical replay checks for a public pair of settled deliveries.

The verifier reconstructs both canonical claims from their public transactions,
then uses historical ``eth_call`` only. It does not sign, construct, or send a
transaction. The CLI prints only a fixed summary of counts, byte lengths, and
block numbers.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import re
from typing import Any

from eth_utils import to_checksum_address

from private_relay import RATES, SELLER
from qwen_chain import (
    CHAIN_ID,
    DELIVERY_CHANNEL_ADDRESS,
    TEST_USDC_ADDRESS,
    DeliveryReader,
)
from qwen_keeper import KEEPER
from timp.wire import JobVoucher, compute_charge, domain_separator, verify_receipt, verify_voucher


class BatchReviewError(ValueError):
    """A sanitized refusal from the read-only historical replay check."""


@dataclass(frozen=True)
class DeliveryAnchor:
    buyer: str
    channel: bytes
    job: bytes
    tx_hash: str
    block: int
    amount: int


def _refuse() -> None:
    raise BatchReviewError("historical_replay_verification_failed")


def _address(value: Any) -> str:
    try:
        normalized = to_checksum_address(value)
    except Exception:
        _refuse()
    if normalized != value or int(normalized, 16) == 0:
        _refuse()
    return normalized


def _validate_anchor(anchor: DeliveryAnchor) -> None:
    if not isinstance(anchor, DeliveryAnchor):
        _refuse()
    _address(anchor.buyer)
    if (not isinstance(anchor.channel, bytes) or len(anchor.channel) != 32
            or anchor.channel == bytes(32)
            or not isinstance(anchor.job, bytes) or len(anchor.job) != 32
            or anchor.job == bytes(32)
            or not isinstance(anchor.tx_hash, str)
            or re.fullmatch(r"0x[0-9a-f]{64}", anchor.tx_hash) is None
            or type(anchor.block) is not int or anchor.block < 0
            or type(anchor.amount) is not int or anchor.amount <= 0):
        _refuse()


def _verify_reader(reader: Any, buyer: str) -> None:
    try:
        if type(reader.w3.eth.chain_id) is not int or reader.w3.eth.chain_id != CHAIN_ID:
            _refuse()
        if (_address(reader.contract.address) != DELIVERY_CHANNEL_ADDRESS
                or _address(reader.contract_address) != DELIVERY_CHANNEL_ADDRESS
                or _address(reader.token_address) != TEST_USDC_ADDRESS
                or _address(reader.provider) != SELLER
                or _address(reader.buyer) != buyer):
            _refuse()
        if not bytes(reader.w3.eth.get_code(DELIVERY_CHANNEL_ADDRESS)):
            _refuse()
        if _address(reader.contract.functions.token().call()) != TEST_USDC_ADDRESS:
            _refuse()
        expected_domain = domain_separator(CHAIN_ID, DELIVERY_CHANNEL_ADDRESS)
        if bytes(reader.contract.functions.domainSeparator().call()) != expected_domain:
            _refuse()
    except BatchReviewError:
        raise
    except Exception as exc:
        raise BatchReviewError("deployment_verification_failed") from exc


def _channel_state(reader: Any, anchor: DeliveryAnchor, block: int) -> tuple[Any, ...]:
    try:
        state = reader.contract.functions.state(anchor.channel).call(
            block_identifier=block)
        if not isinstance(state, (tuple, list)) or len(state) != 5:
            _refuse()
        terms, buyer, deposit, spent, closed = state
        rates = tuple(terms[4]) if isinstance(terms, (tuple, list)) and len(terms) == 6 else ()
        if (not isinstance(terms, (tuple, list)) or len(terms) != 6
                or _address(buyer) != anchor.buyer
                or _address(terms[0]) != SELLER
                or len(rates) != 4
                or any(type(rate) is not int or rate < 0 for rate in rates)
                or rates != RATES
                or type(terms[5]) is not int or terms[5] != 0
                or type(deposit) is not int or deposit < anchor.amount
                or type(spent) is not int or spent < 0 or spent > deposit
                or type(closed) is not bool or closed):
            _refuse()
        return tuple(state)
    except BatchReviewError:
        raise
    except Exception as exc:
        raise BatchReviewError("channel_state_verification_failed") from exc


def _field(value: Any, name: str) -> Any:
    try:
        return value[name]
    except (KeyError, TypeError, IndexError):
        return getattr(value, name)


def _hash32(value: Any) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
        _refuse()
    return bytes(value)


def _anchor_block_hash(reader: Any, anchor: DeliveryAnchor) -> bytes:
    try:
        tx_hash = bytes.fromhex(anchor.tx_hash[2:])
        tx = reader.w3.eth.get_transaction(anchor.tx_hash)
        receipt = reader.w3.eth.get_transaction_receipt(anchor.tx_hash)
        block = reader.w3.eth.get_block(anchor.block)
        status = _field(receipt, "status")
        tx_block = _field(tx, "blockNumber")
        receipt_block = _field(receipt, "blockNumber")
        block_number = _field(block, "number")
        tx_to = _address(_field(tx, "to"))
        block_hash = _hash32(_field(block, "hash"))
        if (type(status) is not int or status != 1
                or tx_to != DELIVERY_CHANNEL_ADDRESS
                or type(tx_block) is not int or tx_block != anchor.block
                or type(receipt_block) is not int or receipt_block != anchor.block
                or type(block_number) is not int or block_number != anchor.block
                or _hash32(_field(tx, "hash")) != tx_hash
                or _hash32(_field(receipt, "transactionHash")) != tx_hash
                or _hash32(_field(tx, "blockHash")) != block_hash
                or _hash32(_field(receipt, "blockHash")) != block_hash):
            _refuse()
        return block_hash
    except BatchReviewError:
        raise
    except Exception as exc:
        raise BatchReviewError("canonical_anchor_unavailable") from exc


def _verify_delivery(reader: Any, anchor: DeliveryAnchor) -> Any:
    try:
        envelope = reader.recover(anchor.tx_hash, anchor.channel, anchor.job)
        if (bytes(envelope.channel) != anchor.channel
                or bytes(envelope.receipt.job) != anchor.job
                or type(reader.amount) is not int or reader.amount != anchor.amount
                or type(reader.block) is not int or reader.block != anchor.block
                or int(compute_charge(envelope.receipt.counters, RATES)) != anchor.amount
                or int(envelope.ceiling) < anchor.amount):
            _refuse()
        state = _channel_state(reader, anchor, anchor.block)
        terms = state[0]
        separator = domain_separator(CHAIN_ID, DELIVERY_CHANNEL_ADDRESS)
        voucher = JobVoucher(anchor.channel, anchor.job, envelope.ceiling, envelope.valid_until)
        if (not verify_voucher(separator, voucher, envelope.voucher_sig, anchor.buyer)
                or not verify_receipt(separator, anchor.channel, envelope.receipt,
                                      envelope.witness_sig, terms[1])):
            _refuse()
        return envelope
    except BatchReviewError:
        raise
    except Exception as exc:
        raise BatchReviewError("delivery_verification_failed") from exc


def _paid(reader: Any, anchor: DeliveryAnchor, block: int) -> bool:
    try:
        value = reader.contract.functions.paidJob(anchor.channel, anchor.job).call(
            block_identifier=block)
        if type(value) is not bool:
            _refuse()
        return value
    except BatchReviewError:
        raise
    except Exception as exc:
        raise BatchReviewError("historical_paid_state_unavailable") from exc


def _batch_count(reader: Any, entries: tuple[tuple[Any, ...], ...], block: int) -> int:
    try:
        result = reader.contract.functions.settleMany(list(entries)).call(
            {"from": KEEPER}, block_identifier=block)
        if type(result) is not int or result < 0 or result > len(entries):
            _refuse()
        return result
    except BatchReviewError:
        raise
    except Exception as exc:
        raise BatchReviewError("historical_batch_call_failed") from exc


def review_settle_many_replay(reader: Any, prior: DeliveryAnchor,
                              current: DeliveryAnchor) -> dict[str, Any]:
    """Verify two canonical deliveries and replay settleMany at both block heights."""
    _validate_anchor(prior)
    _validate_anchor(current)
    if (prior.buyer != current.buyer or prior.block >= current.block
            or (prior.channel, prior.job) == (current.channel, current.job)):
        _refuse()
    _verify_reader(reader, prior.buyer)
    prior_block_hash = _anchor_block_hash(reader, prior)
    current_block_hash = _anchor_block_hash(reader, current)
    prior_envelope = _verify_delivery(reader, prior)
    current_envelope = _verify_delivery(reader, current)

    prepayment_block = current.block - 1
    current_state_before_claim = _channel_state(reader, current, prepayment_block)
    if current_state_before_claim[2] - current_state_before_claim[3] < current_envelope.ceiling:
        _refuse()
    if (not _paid(reader, prior, prior.block)
            or not _paid(reader, prior, prepayment_block)
            or _paid(reader, current, prepayment_block)
            or not _paid(reader, prior, current.block)
            or not _paid(reader, current, current.block)):
        _refuse()

    prior_entry, current_entry = prior_envelope.as_claim_args(), current_envelope.as_claim_args()
    accepted = [
        _batch_count(reader, (prior_entry,), prepayment_block),
        _batch_count(reader, (current_entry,), prepayment_block),
        _batch_count(reader, (prior_entry, current_entry), prepayment_block),
        _batch_count(reader, (current_entry, prior_entry), prepayment_block),
        _batch_count(reader, (prior_entry, current_entry), current.block),
    ]
    if accepted != [0, 1, 1, 1, 0]:
        _refuse()
    if (_anchor_block_hash(reader, prior) != prior_block_hash
            or _anchor_block_hash(reader, current) != current_block_hash):
        _refuse()
    return {
        "accepted_counts": accepted,
        "delivery_bytes": [len(prior_envelope.encrypted), len(current_envelope.encrypted)],
        "blocks": {"prior": prior.block, "current": current.block},
    }


def _parse_hex32(value: str) -> bytes:
    if not isinstance(value, str) or re.fullmatch(r"0x[0-9a-f]{64}", value) is None:
        raise argparse.ArgumentTypeError("invalid public bytes32 reference")
    return bytes.fromhex(value[2:])


class _Parser(argparse.ArgumentParser):
    def error(self, _message: str) -> None:
        raise BatchReviewError("invalid_public_arguments")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("--buyer", required=True)
    for prefix in ("prior", "current"):
        parser.add_argument(f"--{prefix}-channel", required=True, type=_parse_hex32)
        parser.add_argument(f"--{prefix}-job", required=True, type=_parse_hex32)
        parser.add_argument(f"--{prefix}-tx", required=True)
        parser.add_argument(f"--{prefix}-block", required=True, type=int)
        parser.add_argument(f"--{prefix}-amount", required=True, type=int)
    try:
        args = parser.parse_args(argv)
        buyer = _address(args.buyer)
        prior = DeliveryAnchor(buyer, args.prior_channel, args.prior_job,
                               args.prior_tx, args.prior_block, args.prior_amount)
        current = DeliveryAnchor(buyer, args.current_channel, args.current_job,
                                 args.current_tx, args.current_block, args.current_amount)
        reader = DeliveryReader(buyer, SELLER)
        summary = review_settle_many_replay(reader, prior, current)
        print(json.dumps({"ok": True, **summary}, sort_keys=True, separators=(",", ":")))
        return 0
    except Exception:
        print('{"ok":false,"error":"verification_failed"}')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
