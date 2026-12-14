"""Read-only Base Sepolia evidence for a no-order unfunded-channel refusal.

This module uses the repository's pinned public RPC and deployment only. It
does not accept an RPC URL, load a wallet, sign, or submit a transaction.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Mapping

from eth_utils import keccak, to_checksum_address
from web3 import Web3

import private_baseline
import private_receipt
import qwen_chain
from qwen_link import digest, encode
from timp.recovery import DELIVERY_CHANNEL_ABI, ERC20_ABI


_CHECKPOINT_SCHEMA = "timp.private.unfunded.chain-checkpoint.v1"
_RESULT_SCHEMA = "timp.private.unfunded.chain-refusal.v1"
_MAX_AGE_SECONDS = 2100
_MAX_FUTURE_SKEW_SECONDS = 30
_ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
_ZERO_HASH = bytes(32)


def _fail() -> ValueError:
    return ValueError("unfunded chain evidence invalid")


def _exact_int(value: object) -> bool:
    return type(value) is int


def _hex_digest(value: object) -> bool:
    return (type(value) is str and len(value) == 64
            and all(char in "0123456789abcdef" for char in value))


def _block_hash(value: object) -> bool:
    return (type(value) is str and len(value) == 66 and value.startswith("0x")
            and all(char in "0123456789abcdef" for char in value[2:])
            and value != "0x" + "00" * 32)


def validate_checkpoint(value: object) -> dict:
    """Validate a strict public block reference without contacting an RPC."""
    try:
        if (type(value) is not dict or set(value) != {
                "schema", "chain_id", "block", "block_hash", "timestamp"}):
            raise ValueError
        if (value["schema"] != _CHECKPOINT_SCHEMA
                or type(value["schema"]) is not str
                or not _exact_int(value["chain_id"])
                or value["chain_id"] != private_receipt.CHAIN_ID
                or not _exact_int(value["block"]) or value["block"] <= 0
                or not _block_hash(value["block_hash"])
                or not _exact_int(value["timestamp"]) or value["timestamp"] <= 0):
            raise ValueError
        return {
            "schema": _CHECKPOINT_SCHEMA,
            "chain_id": private_receipt.CHAIN_ID,
            "block": value["block"],
            "block_hash": value["block_hash"],
            "timestamp": value["timestamp"],
        }
    except Exception as exc:
        raise _fail() from exc


def baseline_digest(baseline: object) -> str:
    """Return the hash of the canonical, independently validated baseline."""
    try:
        canonical = private_baseline.validate_baseline(baseline)
        return hashlib.sha256(encode(canonical)).hexdigest()
    except Exception as exc:
        raise _fail() from exc


def _validate_refusal_time(before: dict, after: dict, baseline: dict,
                           *, require_fresh: bool = False) -> None:
    if (before["timestamp"] > baseline["started"]
            or baseline["started"] - before["timestamp"] > _MAX_AGE_SECONDS
            or after["timestamp"] <= baseline["finished"]
            or after["timestamp"] - baseline["finished"] > _MAX_AGE_SECONDS
            or after["block"] <= before["block"]):
        raise _fail()
    if require_fresh:
        now = int(time.time())
        for ref in (before, after):
            if (ref["timestamp"] > now + _MAX_FUTURE_SKEW_SECONDS
                    or now - ref["timestamp"] > _MAX_AGE_SECONDS):
                raise _fail()


def validate_refusal(result: object, baseline: object) -> dict:
    """Offline validation for a freshly observed, bounded refusal record."""
    try:
        canonical_baseline = private_baseline.validate_baseline(baseline)
        if type(result) is not dict or set(result) != {
                "schema", "chain_id", "before", "after", "channel",
                "proof_digest", "baseline_sha256"}:
            raise ValueError
        if (type(result["schema"]) is not str or result["schema"] != _RESULT_SCHEMA
                or not _exact_int(result["chain_id"])
                or result["chain_id"] != private_receipt.CHAIN_ID):
            raise ValueError
        before = validate_checkpoint(result["before"])
        after = validate_checkpoint(result["after"])
        _validate_refusal_time(before, after, canonical_baseline)
        refusal = canonical_baseline["refusal"]["result"]
        if (result["channel"] != refusal["channel"]
                or result["proof_digest"] != refusal["proof_digest"]
                or not _hex_digest(result["channel"])
                or not _hex_digest(result["proof_digest"])
                or result["baseline_sha256"] != hashlib.sha256(
                    encode(canonical_baseline)).hexdigest()):
            raise ValueError
        return {
            "schema": _RESULT_SCHEMA,
            "chain_id": private_receipt.CHAIN_ID,
            "before": before,
            "after": after,
            "channel": refusal["channel"],
            "proof_digest": refusal["proof_digest"],
            "baseline_sha256": hashlib.sha256(encode(canonical_baseline)).hexdigest(),
        }
    except Exception as exc:
        raise _fail() from exc


def _connect():
    """Connect to the fixed RPC and verify the pinned deployment identity."""
    try:
        if (qwen_chain.RPC_URL != "https://sepolia.base.org"
                or qwen_chain.CHAIN_ID != private_receipt.CHAIN_ID):
            raise ValueError
        contract_address, token_address = qwen_chain._deployment()
        if (to_checksum_address(contract_address) != to_checksum_address(private_receipt.CONTRACT)
                or to_checksum_address(token_address) != to_checksum_address(
                    qwen_chain.TEST_USDC_ADDRESS)):
            raise ValueError
        w3 = Web3(Web3.HTTPProvider(
            "https://sepolia.base.org", request_kwargs={"timeout": 20},
        ))
        chain_id = w3.eth.chain_id
        if (not _exact_int(chain_id) or chain_id != private_receipt.CHAIN_ID
                or not w3.is_connected()):
            raise ValueError
        if not bytes(w3.eth.get_code(contract_address)):
            raise ValueError
        contract = w3.eth.contract(address=contract_address, abi=DELIVERY_CHANNEL_ABI)
        token = w3.eth.contract(address=token_address, abi=ERC20_ABI)
        if (to_checksum_address(contract.functions.token().call())
                != to_checksum_address(token_address)):
            raise ValueError
        if to_checksum_address(token.address) != to_checksum_address(token_address):
            raise ValueError
        return w3, contract, token
    except Exception as exc:
        raise _fail() from exc


def _block_ref(w3, number: int) -> dict:
    try:
        if not _exact_int(number) or number <= 0:
            raise ValueError
        block = w3.eth.get_block(number)
        block_number = block.number
        timestamp = block.timestamp
        if (not _exact_int(block_number) or not _exact_int(timestamp)
                or block_number <= 0 or timestamp <= 0):
            raise ValueError
        value = {
            "schema": _CHECKPOINT_SCHEMA,
            "chain_id": private_receipt.CHAIN_ID,
            "block": block_number,
            "block_hash": "0x" + bytes(block.hash).hex(),
            "timestamp": timestamp,
        }
        checked = validate_checkpoint(value)
        if checked["block"] != number:
            raise ValueError
        return checked
    except Exception as exc:
        raise _fail() from exc


def checkpoint() -> dict:
    """Return a recent canonical block reference from pinned Base Sepolia."""
    try:
        w3, _contract, _token = _connect()
        latest = w3.eth.get_block("latest")
        number = latest.number
        if not _exact_int(number) or number <= 0:
            raise ValueError
        candidate = _block_ref(w3, number)
        if candidate["block_hash"] != "0x" + bytes(latest.hash).hex():
            raise ValueError
        now = int(time.time())
        if (candidate["timestamp"] > now + _MAX_FUTURE_SKEW_SECONDS
                or now - candidate["timestamp"] > _MAX_AGE_SECONDS):
            raise ValueError
        return candidate
    except Exception as exc:
        raise _fail() from exc


def _has_shape(value: object, names: tuple[str, ...]) -> bool:
    if isinstance(value, Mapping):
        return set(value) == set(names)
    return isinstance(value, (tuple, list)) and len(value) == len(names)


def _field(value, name: str, index: int):
    if isinstance(value, Mapping):
        return value[name]
    if isinstance(value, (tuple, list)):
        return value[index]
    raise ValueError


def _is_empty_channel(state: object) -> bool:
    try:
        state_fields = ("terms", "buyer", "deposited", "spent", "closed")
        terms_fields = ("provider", "meter", "reader", "deadline", "rates", "authMode")
        if not _has_shape(state, state_fields):
            return False
        terms = _field(state, "terms", 0)
        if not _has_shape(terms, terms_fields):
            return False
        provider_value = _field(terms, "provider", 0)
        meter_value = _field(terms, "meter", 1)
        if type(provider_value) is not str or type(meter_value) is not str:
            return False
        provider = to_checksum_address(provider_value)
        meter = to_checksum_address(meter_value)
        reader_value = _field(terms, "reader", 2)
        deadline_value = _field(terms, "deadline", 3)
        rates = tuple(_field(terms, "rates", 4))
        auth_mode_value = _field(terms, "authMode", 5)
        deposited = _field(state, "deposited", 2)
        spent = _field(state, "spent", 3)
        buyer_value = _field(state, "buyer", 1)
        return (
            provider == _ZERO_ADDRESS and meter == _ZERO_ADDRESS
            and isinstance(reader_value, (bytes, bytearray))
            and bytes(reader_value) == _ZERO_HASH
            and _exact_int(deadline_value) and deadline_value == 0
            and len(rates) == 4 and all(_exact_int(rate) and rate == 0 for rate in rates)
            and _exact_int(auth_mode_value) and auth_mode_value == 0
            and type(buyer_value) is str
            and to_checksum_address(buyer_value) == _ZERO_ADDRESS
            and _exact_int(deposited) and deposited == 0
            and _exact_int(spent) and spent == 0
            and _field(state, "closed", 4) is False
        )
    except Exception:
        return False


def _observe_at(block: int, buyer: str, channel: str, *, w3=None,
                contract=None, token=None) -> tuple[int, int, object]:
    try:
        if (not _exact_int(block) or block <= 0 or type(buyer) is not str
                or type(channel) is not str or not _hex_digest(channel)):
            raise ValueError
        if w3 is None or contract is None or token is None:
            w3, contract, token = _connect()
        channel_bytes = bytes.fromhex(channel)
        native = w3.eth.get_balance(buyer, block_identifier=block)
        nonce = w3.eth.get_transaction_count(buyer, block_identifier=block)
        token_balance = token.functions.balanceOf(buyer).call(block_identifier=block)
        if any(not _exact_int(value) or value < 0
               for value in (native, nonce, token_balance)):
            raise ValueError
        state = contract.functions.state(channel_bytes).call(block_identifier=block)
        if native != 0 or nonce != 0 or token_balance != 0 or not _is_empty_channel(state):
            raise ValueError
        return native, nonce, state
    except Exception as exc:
        raise _fail() from exc


def _derive_buyer(proof_digest: str) -> str:
    try:
        seed = digest(b"unfunded-probe-buyer", {"proof": proof_digest})
        buyer = keccak(seed)[-20:]
        if buyer == bytes(20):
            raise ValueError
        return to_checksum_address("0x" + buyer.hex())
    except Exception as exc:
        raise _fail() from exc


def verify_refusal(before: object, baseline: object) -> dict:
    """Verify the no-order buyer remained unused at two distinct block heights."""
    try:
        canonical_baseline = private_baseline.validate_baseline(baseline)
        before_ref = validate_checkpoint(before)
        refusal = canonical_baseline["refusal"]["result"]
        proof_digest = refusal["proof_digest"]
        channel = refusal["channel"]
        if not _hex_digest(proof_digest) or not _hex_digest(channel):
            raise ValueError
        # Bind the pre-boot checkpoint to the baseline's first observation.
        if (before_ref["timestamp"] > canonical_baseline["started"]
                or canonical_baseline["started"] - before_ref["timestamp"]
                > _MAX_AGE_SECONDS):
            raise ValueError

        after_ref = validate_checkpoint(checkpoint())
        _validate_refusal_time(before_ref, after_ref, canonical_baseline,
                               require_fresh=True)
        w3, contract, token = _connect()
        for ref in (before_ref, after_ref):
            if _block_ref(w3, ref["block"]) != ref:
                raise ValueError
        buyer = _derive_buyer(proof_digest)
        _observe_at(before_ref["block"], buyer, channel,
                    w3=w3, contract=contract, token=token)
        _observe_at(after_ref["block"], buyer, channel,
                    w3=w3, contract=contract, token=token)
        # Detect a reorganization during historical reads.
        for ref in (before_ref, after_ref):
            if _block_ref(w3, ref["block"]) != ref:
                raise ValueError
        result = {
            "schema": _RESULT_SCHEMA,
            "chain_id": private_receipt.CHAIN_ID,
            "before": before_ref,
            "after": after_ref,
            "channel": channel,
            "proof_digest": proof_digest,
            "baseline_sha256": hashlib.sha256(encode(canonical_baseline)).hexdigest(),
        }
        return validate_refusal(result, canonical_baseline)
    except Exception as exc:
        raise _fail() from exc
