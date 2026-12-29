"""Buyer-side verification of execution evidence recovered from DeliveryChannel."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import hashlib
from types import MappingProxyType
from typing import Any

from eth_utils import function_abi_to_4byte_selector, keccak, to_checksum_address
from hexbytes import HexBytes
from nacl.public import PrivateKey as X25519PrivateKey
from web3 import Web3
from web3.contract import Contract
from web3.logs import DISCARD

from .execution_evidence import decode_execution_package, verify_execution_statement
from .recovery import DELIVERY_CHANNEL_ABI, RecoveredDelivery
from .wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    compute_charge,
    decrypt_delivery,
    domain_separator,
    verify_receipt,
    verify_voucher,
)


_EXECUTION_CONTEXT_FIELDS = frozenset(
    {
        "channel",
        "job_id",
        "generation",
        "model_id",
        "runtime_id",
        "settings_id",
        "policy_id",
        "attestation_ref",
    }
)


class ExecutionRecoveryError(ValueError):
    """Raised when recovered execution evidence does not match buyer approval."""


@dataclass(frozen=True)
class BuyerExecutionApproval:
    """Buyer-retained approval and authorization needed to validate recovered work."""

    expected_context: Mapping[str, Any]
    buyer_address: str
    voucher: JobVoucher
    voucher_signature: bytes
    channel_terms: ChannelTerms
    historical_meter_address: str
    execution_signer: str
    expected_chain_id: int
    expected_contract_address: str
    rates: tuple[int, int, int, int]
    reader_private_key: X25519PrivateKey | bytes = field(repr=False)
    first_statement_hash: bytes | None = None

    def __post_init__(self) -> None:
        if isinstance(self.expected_context, Mapping):
            object.__setattr__(self, "expected_context", MappingProxyType(dict(self.expected_context)))
        try:
            object.__setattr__(self, "rates", tuple(self.rates))
        except TypeError:
            pass

    def verify_inner_result(self, plaintext: bytes, receipt: FinalReceipt) -> dict[str, Any]:
        """Check an inner statement after the caller authenticates the outer claim.

        No current approval authorizes payment for interrupted work. Decoding
        a signed partial record must not convey acceptance of that result.
        """
        if receipt.job != self.voucher.job or self.expected_context.get("job_id") != receipt.job:
            raise ExecutionRecoveryError("execution job differs from the approved voucher")
        if self.expected_context.get("channel") != self.voucher.channel:
            raise ExecutionRecoveryError("execution channel differs from the approved voucher")
        try:
            result = verify_execution_statement(
                decode_execution_package(plaintext),
                approved_signer=self.execution_signer,
                expected_context=self.expected_context,
                receipt_usage=receipt.counters,
            )
        except (ValueError, TypeError) as exc:
            raise ExecutionRecoveryError("execution evidence is invalid") from exc
        if result["status"] != "complete":
            raise ExecutionRecoveryError("buyer did not authorize an incomplete execution")
        if self.first_statement_hash is not None and hashlib.sha256(plaintext).digest() != self.first_statement_hash:
            raise ExecutionRecoveryError("execution result conflicts with the first accepted signed statement")
        return result


@dataclass(frozen=True)
class VerifiedExecutionRecovery:
    """Execution result verified against the chain claim and retained approval."""

    result: dict[str, Any]
    receipt: FinalReceipt
    amount: int
    transaction_hash: bytes


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ExecutionRecoveryError(message)


def _bytes(value: Any, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise ExecutionRecoveryError(f"{name} must be bytes")
    return bytes(value)


def _bytes32(value: Any, name: str) -> bytes:
    result = _bytes(value, name)
    if len(result) != 32:
        raise ExecutionRecoveryError(f"{name} must be exactly 32 bytes")
    return result


def _reader_public_key(private_key: X25519PrivateKey | bytes | bytearray) -> bytes:
    try:
        if isinstance(private_key, X25519PrivateKey):
            parsed = private_key
        elif isinstance(private_key, (bytes, bytearray)) and len(private_key) == 32:
            parsed = X25519PrivateKey(bytes(private_key))
        else:
            raise ValueError("unsupported reader key type or length")
    except Exception as exc:
        raise ExecutionRecoveryError("retained buyer reader key is invalid") from exc
    return bytes(parsed.public_key)


def _component(value: Any, name: str, index: int) -> Any:
    try:
        if isinstance(value, Mapping):
            return value[name]
        return value[index]
    except (KeyError, IndexError, TypeError) as exc:
        raise ExecutionRecoveryError(f"settlement transaction is missing {name}") from exc


def _contract_for(w3: Web3, approval: BuyerExecutionApproval) -> tuple[Contract, str]:
    try:
        expected_address = to_checksum_address(approval.expected_contract_address)
    except (TypeError, ValueError) as exc:
        raise ExecutionRecoveryError("approved contract address is invalid") from exc
    try:
        chain_id = int(w3.eth.chain_id)
    except Exception as exc:
        raise ExecutionRecoveryError("unable to read connected chain ID") from exc
    _require(chain_id == approval.expected_chain_id, "connected chain does not match buyer approval")
    contract = w3.eth.contract(address=expected_address, abi=DELIVERY_CHANNEL_ABI)
    return contract, expected_address


def _verify_delivery_transaction(
    w3: Web3,
    contract: Contract,
    contract_address: str,
    delivery: RecoveredDelivery,
    approval: BuyerExecutionApproval,
) -> tuple[Any, Any, Any, bytes]:
    tx_hash = _bytes32(delivery.tx_hash, "recovered transaction hash")
    try:
        transaction = w3.eth.get_transaction(tx_hash)
        transaction_receipt = w3.eth.get_transaction_receipt(tx_hash)
        block_number = int(transaction_receipt["blockNumber"])
        block = w3.eth.get_block(block_number)
    except Exception as exc:
        raise ExecutionRecoveryError("unable to read the canonical settlement transaction") from exc

    _require(bytes(transaction["hash"]) == tx_hash, "settlement transaction hash mismatch")
    _require(transaction["to"] is not None, "settlement transaction has no destination")
    try:
        transaction_to = to_checksum_address(transaction["to"])
    except (TypeError, ValueError) as exc:
        raise ExecutionRecoveryError("settlement transaction destination is invalid") from exc
    _require(transaction_to == contract_address, "settlement transaction used a different contract")
    tx_chain_id = transaction.get("chainId")
    _require(
        tx_chain_id is not None and int(tx_chain_id) == approval.expected_chain_id,
        "settlement transaction chain does not match buyer approval",
    )
    _require(int(transaction_receipt["status"]) == 1, "settlement transaction failed")
    _require(block_number == delivery.block_number, "recovered delivery block number mismatch")
    _require(
        int(transaction["blockNumber"]) == block_number,
        "settlement transaction block number mismatch",
    )
    _require(
        bytes(transaction["blockHash"]) == bytes(transaction_receipt["blockHash"]),
        "settlement transaction block hash mismatch",
    )
    _require(
        bytes(transaction_receipt["transactionHash"]) == tx_hash,
        "settlement receipt transaction hash mismatch",
    )
    _require(
        bytes(transaction_receipt["blockHash"]) == _bytes32(delivery.block_hash, "recovered block hash"),
        "settlement receipt block hash mismatch",
    )
    _require(bytes(block["hash"]) == bytes(transaction_receipt["blockHash"]), "settlement block is not canonical")
    try:
        chain_separator = domain_separator(approval.expected_chain_id, contract_address)
        onchain_separator = bytes(
            contract.functions.domainSeparator().call(block_identifier=block_number)
        )
    except Exception as exc:
        raise ExecutionRecoveryError("unable to verify the approved contract domain") from exc
    _require(onchain_separator == chain_separator, "contract EIP-712 domain does not match buyer approval")
    return transaction, transaction_receipt, block, chain_separator


def _verify_channel_approval(
    contract: Contract,
    block_number: int,
    approval: BuyerExecutionApproval,
) -> tuple[bytes, bytes, str]:
    if not isinstance(approval.expected_context, Mapping) or set(approval.expected_context) != _EXECUTION_CONTEXT_FIELDS:
        raise ExecutionRecoveryError("buyer approval must contain the complete execution context")
    if not isinstance(approval.voucher, JobVoucher):
        raise ExecutionRecoveryError("buyer approval is missing its signed job voucher")
    if not isinstance(approval.channel_terms, ChannelTerms):
        raise ExecutionRecoveryError("buyer approval is missing its channel terms")
    if approval.channel_terms.auth_mode != AUTH_EOA_ONLY:
        raise ExecutionRecoveryError("offline recovery does not support contract-based buyer signatures")
    try:
        channel = _bytes32(approval.expected_context["channel"], "approved channel")
        job = _bytes32(approval.expected_context["job_id"], "approved job")
        buyer_address = to_checksum_address(approval.buyer_address)
        historical_meter = to_checksum_address(approval.historical_meter_address)
        to_checksum_address(approval.execution_signer)
    except (TypeError, ValueError) as exc:
        if isinstance(exc, ExecutionRecoveryError):
            raise
        raise ExecutionRecoveryError("buyer approval contains an invalid identity") from exc

    _require(approval.channel_terms.meter == historical_meter, "historical meter differs from approved channel terms")
    try:
        rates = tuple(approval.rates)
        if len(rates) != 4 or any(isinstance(rate, bool) or not isinstance(rate, int) or rate < 0 for rate in rates):
            raise ValueError("rates must contain four non-negative integers")
    except (TypeError, ValueError) as exc:
        raise ExecutionRecoveryError("buyer approval has invalid rates") from exc
    _require(rates == approval.channel_terms.rates, "approved rates differ from approved channel terms")
    _require(approval.voucher.channel == channel and approval.voucher.job == job, "voucher differs from approved channel/job")

    try:
        raw_terms, onchain_buyer, deposited, _spent, _closed = contract.functions.state(channel).call(
            block_identifier=block_number
        )
    except Exception as exc:
        raise ExecutionRecoveryError("unable to read channel terms at the delivery block") from exc
    try:
        observed_terms = ChannelTerms(
            provider=raw_terms[0],
            meter=raw_terms[1],
            reader=bytes(raw_terms[2]),
            deadline=int(raw_terms[3]),
            rates=tuple(int(rate) for rate in raw_terms[4]),
            auth_mode=int(raw_terms[5]),
        )
    except Exception as exc:
        raise ExecutionRecoveryError("on-chain channel terms are invalid") from exc
    _require(to_checksum_address(onchain_buyer) == buyer_address, "on-chain channel buyer differs from retained approval")
    _require(observed_terms == approval.channel_terms, "historical channel terms differ from retained approval")
    _require(
        _reader_public_key(approval.reader_private_key) == observed_terms.reader,
        "retained buyer reader key does not match the funded channel reader",
    )
    _require(int(deposited) > 0, "channel was not funded at the delivery block")
    return channel, job, historical_meter


_Entry = tuple[int, int, bytes, bytes, FinalReceipt, bytes, bytes, bytes]
# A forwarding contract can put anything into its input, so the search has a bound.
_MAX_FORWARDED_CALLS = 64


def _call_entries(contract: Contract, data: bytes) -> Any:
    """Return the entries of a `claim` or `settleMany` call, or None for any other input."""
    try:
        function, decoded = contract.decode_function_input(data)
    except Exception:
        return None
    if function.fn_name == "claim":
        return [decoded]
    if function.fn_name != "settleMany":
        return None
    entries = _component(decoded, "entries", 0)
    if not isinstance(entries, (list, tuple)):
        raise ExecutionRecoveryError("settleMany input has invalid entries")
    return entries


def _matching_entries(entries: Any, channel: bytes, job: bytes) -> list[_Entry]:
    matches: list[_Entry] = []
    for entry in entries:
        entry_channel = _bytes32(_component(entry, "channel", 0), "transaction channel")
        raw_receipt = _component(entry, "receipt", 4)
        receipt_job = _bytes32(_component(raw_receipt, "job", 0), "transaction receipt job")
        if (entry_channel, receipt_job) != (channel, job):
            continue
        counters_raw = _component(raw_receipt, "counters", 1)
        if not isinstance(counters_raw, (list, tuple)) or len(counters_raw) != 4:
            raise ExecutionRecoveryError("transaction receipt has invalid counters")
        try:
            counters = MeterCounts(*(int(value) for value in counters_raw))
            ceiling = int(_component(entry, "ceiling", 1))
            valid_until = int(_component(entry, "validUntil", 2))
            voucher_signature = _bytes(_component(entry, "voucher", 3), "transaction voucher signature")
            receipt = FinalReceipt(
                job=receipt_job,
                counters=counters,
                package_hash=_bytes32(_component(raw_receipt, "packageHash", 2), "transaction package hash"),
                release_hash=_bytes32(_component(raw_receipt, "releaseHash", 3), "transaction release hash"),
            )
            witness = _bytes(_component(entry, "witness", 5), "transaction meter signature")
            encrypted = _bytes(_component(entry, "encrypted", 6), "transaction encrypted package")
            release = _bytes32(_component(entry, "release", 7), "transaction release key")
        except (TypeError, ValueError) as exc:
            if isinstance(exc, ExecutionRecoveryError):
                raise
            raise ExecutionRecoveryError("settlement transaction contains invalid claim data") from exc
        matches.append((ceiling, valid_until, voucher_signature, witness, receipt, encrypted, release, entry_channel))
    return matches


def _forwarded_entries(contract: Contract, data: bytes, channel: bytes, job: bytes) -> list[_Entry]:
    """Find the job in calls of this contract that another contract's call carries in its input."""
    matches: list[_Entry] = []
    attempts = 0
    for item in contract.abi:
        if item.get("type") != "function" or item.get("name") not in ("claim", "settleMany"):
            continue
        selector = function_abi_to_4byte_selector(item)
        at = data.find(selector)
        while at >= 0 and attempts < _MAX_FORWARDED_CALLS:
            attempts += 1
            try:
                matches += _matching_entries(_call_entries(contract, data[at:]) or [], channel, job)
            except ExecutionRecoveryError:
                pass  # These four bytes did not start a call.
            at = data.find(selector, at + 1)
    return matches


def _settlement_entry(
    contract: Contract,
    transaction: Any,
    channel: bytes,
    job: bytes,
) -> _Entry:
    data = bytes(HexBytes(transaction["input"]))
    entries = _call_entries(contract, data)
    matches = (
        _forwarded_entries(contract, data, channel, job)
        if entries is None
        else _matching_entries(entries, channel, job)
    )
    if not matches or any(match != matches[0] for match in matches):
        raise ExecutionRecoveryError("settlement transaction has missing or ambiguous channel/job entries")
    return matches[0]


def _verify_delivery_logs(
    contract: Contract,
    transaction_receipt: Any,
    delivery: RecoveredDelivery,
    channel: bytes,
    job: bytes,
    encrypted: bytes,
    release: bytes,
    receipt: FinalReceipt,
) -> None:
    try:
        delivered_logs = contract.events.Delivered().process_receipt(transaction_receipt, errors=DISCARD)
        recovery_logs = contract.events.RecoveryData().process_receipt(transaction_receipt, errors=DISCARD)
    except Exception as exc:
        raise ExecutionRecoveryError("unable to decode canonical delivery logs") from exc
    expected_address = to_checksum_address(contract.address)
    delivered = [
        log
        for log in delivered_logs
        if to_checksum_address(log["address"]) == expected_address
        and bytes(log["args"]["channel"]) == channel
        and bytes(log["args"]["job"]) == job
    ]
    recovery = [
        log
        for log in recovery_logs
        if to_checksum_address(log["address"]) == expected_address
        and bytes(log["args"]["channel"]) == channel
        and bytes(log["args"]["job"]) == job
    ]
    if len(delivered) != 1 or len(recovery) != 1:
        raise ExecutionRecoveryError("canonical settlement transaction has missing or ambiguous delivery logs")

    delivered_args = delivered[0]["args"]
    recovery_args = recovery[0]["args"]
    event_package_hash = _bytes32(delivered_args["packageHash"], "Delivered package hash")
    event_amount = int(delivered_args["amount"])
    event_encrypted = _bytes(recovery_args["encrypted"], "RecoveryData package")
    event_release = _bytes32(recovery_args["release"], "RecoveryData release key")
    _require(event_package_hash == receipt.package_hash == delivery.package_hash, "delivery package hash mismatch")
    _require(event_amount == delivery.amount, "Delivered amount differs from recovered amount")
    _require(event_encrypted == encrypted, "settlement input package differs from RecoveryData")
    _require(event_release == release, "settlement input release differs from RecoveryData")
    _require(keccak(encrypted) == receipt.package_hash, "encrypted package hash differs from signed receipt")
    _require(keccak(release) == receipt.release_hash == delivery.release_hash, "release hash differs from signed receipt")


def verify_recovered_execution(
    w3: Web3,
    recovered: RecoveredDelivery,
    approval: BuyerExecutionApproval,
) -> VerifiedExecutionRecovery:
    """Verify recovered plaintext against buyer approval and its canonical settlement.

    Recovery events carry the paid amount and encrypted package, but not the
    meter-signed usage counters. This verifier reads the canonical transaction
    identified by the delivery events to recover the signed receipt counters.
    The buyer's approval supplies all expected identities, terms, signatures,
    rates, and the reader key; none are inferred from seller data or calldata.
    """
    if not isinstance(w3, Web3):
        raise ExecutionRecoveryError("w3 must be a Web3 instance")
    if not isinstance(recovered, RecoveredDelivery):
        raise ExecutionRecoveryError("recovered value must be a verified RecoveredDelivery")
    if not isinstance(approval, BuyerExecutionApproval):
        raise ExecutionRecoveryError("buyer execution approval is required")
    if isinstance(approval.expected_chain_id, bool) or not isinstance(approval.expected_chain_id, int) or approval.expected_chain_id <= 0:
        raise ExecutionRecoveryError("approved chain ID must be a positive integer")
    if not isinstance(approval.voucher_signature, (bytes, bytearray)) or len(approval.voucher_signature) != 65:
        raise ExecutionRecoveryError("retained buyer voucher signature is invalid")
    if not isinstance(approval.reader_private_key, (X25519PrivateKey, bytes, bytearray)):
        raise ExecutionRecoveryError("retained buyer reader key is invalid")

    contract, contract_address = _contract_for(w3, approval)
    channel, job, meter_address = _verify_channel_approval(
        contract,
        int(recovered.block_number),
        approval,
    )
    _require(_bytes32(recovered.channel, "recovered channel") == channel, "recovered channel differs from buyer approval")
    _require(_bytes32(recovered.job, "recovered job") == job, "recovered job differs from buyer approval")

    transaction, transaction_receipt, block, separator = _verify_delivery_transaction(
        w3,
        contract,
        contract_address,
        recovered,
        approval,
    )
    ceiling, valid_until, voucher_signature, witness, receipt, encrypted, release, _ = _settlement_entry(
        contract,
        transaction,
        channel,
        job,
    )
    _require(receipt.job == approval.voucher.job, "settlement receipt differs from approved job")
    _require(ceiling == approval.voucher.ceiling, "settlement ceiling differs from buyer authorization")
    _require(valid_until == approval.voucher.valid_until, "settlement deadline differs from buyer authorization")
    _require(voucher_signature == bytes(approval.voucher_signature), "settlement voucher signature differs from retained authorization")
    _require(valid_until <= approval.channel_terms.deadline, "settlement voucher exceeds approved channel deadline")
    _require(int(block["timestamp"]) < valid_until, "settlement transaction was mined after voucher expiry")
    if not verify_voucher(separator, approval.voucher, voucher_signature, approval.buyer_address):
        raise ExecutionRecoveryError("buyer voucher signature is invalid")
    if not verify_receipt(separator, channel, receipt, witness, meter_address):
        raise ExecutionRecoveryError("meter receipt signature is invalid")

    _verify_delivery_logs(
        contract,
        transaction_receipt,
        recovered,
        channel,
        job,
        encrypted,
        release,
        receipt,
    )
    try:
        decrypted = decrypt_delivery(encrypted, release, channel, job, approval.reader_private_key)
    except Exception as exc:
        raise ExecutionRecoveryError("settlement package cannot be decrypted with the retained buyer key") from exc
    _require(decrypted == recovered.plaintext, "RecoveredDelivery plaintext differs from canonical settlement package")

    amount = compute_charge(receipt.counters, approval.rates)
    _require(amount > 0, "signed receipt has no billable usage")
    _require(amount <= ceiling, "signed receipt exceeds its buyer-authorized ceiling")
    _require(amount == recovered.amount, "signed receipt amount differs from Delivered amount")
    result = approval.verify_inner_result(decrypted, receipt)
    try:
        final_block = w3.eth.get_block(int(block["number"]))
    except Exception as exc:
        raise ExecutionRecoveryError("unable to recheck settlement block canonicality") from exc
    _require(
        bytes(final_block["hash"]) == bytes(block["hash"]),
        "settlement block is no longer canonical",
    )
    return VerifiedExecutionRecovery(
        result=result,
        receipt=receipt,
        amount=amount,
        transaction_hash=bytes(recovered.tx_hash),
    )


__all__ = [
    "BuyerExecutionApproval",
    "ExecutionRecoveryError",
    "VerifiedExecutionRecovery",
    "verify_recovered_execution",
]
