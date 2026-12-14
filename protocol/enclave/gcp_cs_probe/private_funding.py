"""Canonical public funding requests and proof-bound acknowledgments.

These helpers expose only the public channel terms needed for a fixed funding
read. The acknowledgment binds those terms to one attested proof reference.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from coincurve import PrivateKey
from eth_utils import to_checksum_address

from private_receipt import CHAIN_ID, CONTRACT, DEPOSIT, RATES, SELLER
from qwen_link import digest, encode
from timp.wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    address_from_privkey,
    recover_signer,
    sign_digest,
    terms_from_dict,
    terms_to_dict,
    voucher_from_dict,
    voucher_to_dict,
)

MAX_FUNDING_REQUEST_BYTES = 4096
MAX_FUNDING_ACK_BYTES = 256
_CHANNEL = re.compile(r"[0-9a-f]{64}\Z")
_SIGNATURE = re.compile(r"[0-9a-f]{130}\Z")
_PAYLOAD_FIELDS = frozenset({
    "chat", "salt", "channel_salt", "deposit", "buyer", "terms",
    "voucher", "voucher_sig", "settings",
})
_REQUEST_FIELDS = frozenset({"funding", "terms", "buyer"})
_TERMS_FIELDS = frozenset({"provider", "meter", "reader", "deadline", "rates", "auth_mode"})
_VOUCHER_FIELDS = frozenset({"channel", "job", "ceiling", "valid_until"})


def _bounded_encode(value: object, limit: int, reason: str) -> bytes:
    try:
        encoded = encode(value)
    except Exception:
        raise ValueError(reason) from None
    if len(encoded) > limit:
        raise ValueError(reason)
    return encoded


def _canonical_address(value: object, reason: str) -> str:
    if type(value) is not str:
        raise ValueError(reason)
    try:
        canonical = to_checksum_address(value)
    except (TypeError, ValueError):
        raise ValueError(reason) from None
    if canonical != value:
        raise ValueError(reason)
    return canonical


def _canonical_terms(value: object) -> tuple[ChannelTerms, dict[str, Any]]:
    if type(value) is not dict or set(value) != _TERMS_FIELDS:
        raise ValueError("invalid funding request")
    try:
        parsed = terms_from_dict(value)
        canonical = terms_to_dict(parsed)
        if encode(canonical) != encode(value):
            raise ValueError
        if (parsed.provider != SELLER or parsed.rates != RATES
                or parsed.auth_mode != AUTH_EOA_ONLY):
            raise ValueError
    except Exception:
        raise ValueError("invalid funding request") from None
    return parsed, canonical


def _validate_request(request: object, expected_meter: object | None) -> dict:
    _bounded_encode(request, MAX_FUNDING_REQUEST_BYTES, "invalid funding request")
    if type(request) is not dict or set(request) != _REQUEST_FIELDS:
        raise ValueError("invalid funding request")
    channel = request["funding"]
    if type(channel) is not str or _CHANNEL.fullmatch(channel) is None or channel == "0" * 64:
        raise ValueError("invalid funding request")
    terms, canonical_terms = _canonical_terms(request["terms"])
    buyer = _canonical_address(request["buyer"], "invalid funding request")
    if expected_meter is not None:
        meter = _canonical_address(expected_meter, "invalid funding request")
        if terms.meter != meter:
            raise ValueError("invalid funding request")
    canonical = {"funding": channel, "terms": canonical_terms, "buyer": buyer}
    _bounded_encode(canonical, MAX_FUNDING_REQUEST_BYTES, "invalid funding request")
    return canonical


def funding_request(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Extract the canonical public funding fields from a preflighted order."""
    if type(payload) is not dict or set(payload) != _PAYLOAD_FIELDS:
        raise ValueError("invalid funding request")
    if type(payload["deposit"]) is not int or payload["deposit"] != DEPOSIT:
        raise ValueError("invalid funding request")
    buyer = _canonical_address(payload["buyer"], "invalid funding request")
    terms, canonical_terms = _canonical_terms(payload["terms"])
    voucher = payload["voucher"]
    if type(voucher) is not dict or set(voucher) != _VOUCHER_FIELDS:
        raise ValueError("invalid funding request")
    try:
        parsed_voucher = voucher_from_dict(voucher)
        canonical_voucher = voucher_to_dict(parsed_voucher)
        if encode(canonical_voucher) != encode(voucher):
            raise ValueError
    except Exception:
        raise ValueError("invalid funding request") from None
    if parsed_voucher.channel == bytes(32):
        raise ValueError("invalid funding request")
    request = {
        "funding": parsed_voucher.channel.hex(),
        "terms": canonical_terms,
        "buyer": buyer,
    }
    return _validate_request(request, terms.meter)


def validate_funding(request: object, meter: str) -> dict:
    """Validate and detach one exact public request for the attested meter."""
    if meter is None:
        raise ValueError("invalid funding request")
    return _validate_request(request, meter)


def _proof_ref(value: object) -> bytes:
    if type(value) is not bytes or len(value) != 32:
        raise ValueError("invalid funding acknowledgment")
    return value


def _funding_digest(request: dict, proof_ref: bytes) -> bytes:
    return digest(b"private-funding-v1", {
        "chain": CHAIN_ID,
        "contract": CONTRACT,
        "deposit": DEPOSIT,
        "proof": proof_ref.hex(),
        "request": request,
    })


def sign_funding_ack(
    request: object, proof_ref: bytes, signer: PrivateKey | bytes,
) -> dict[str, str]:
    """Sign a funding acknowledgment with the execution signer, never the meter."""
    canonical = _validate_request(request, None)
    proof = _proof_ref(proof_ref)
    try:
        signer_address = address_from_privkey(signer)
    except Exception:
        raise ValueError("invalid funding acknowledgment") from None
    if signer_address == canonical["terms"]["meter"]:
        raise ValueError("invalid funding acknowledgment")
    try:
        signature = sign_digest(signer, _funding_digest(canonical, proof))
    except Exception:
        raise ValueError("invalid funding acknowledgment") from None
    reply = {"funded": signature.hex()}
    _bounded_encode(reply, MAX_FUNDING_ACK_BYTES, "invalid funding acknowledgment")
    return reply


def verify_funding_ack(
    reply: object,
    request: object,
    proof_ref: bytes,
    expected_signer: str,
) -> None:
    """Verify the exact low-s acknowledgment for this request and proof."""
    _bounded_encode(reply, MAX_FUNDING_ACK_BYTES, "invalid funding acknowledgment")
    canonical = _validate_request(request, None)
    proof = _proof_ref(proof_ref)
    expected = _canonical_address(expected_signer, "invalid funding acknowledgment")
    if expected == canonical["terms"]["meter"]:
        raise ValueError("invalid funding acknowledgment")
    if type(reply) is not dict or set(reply) != {"funded"}:
        raise ValueError("invalid funding acknowledgment")
    signature_hex = reply["funded"]
    if type(signature_hex) is not str or _SIGNATURE.fullmatch(signature_hex) is None:
        raise ValueError("invalid funding acknowledgment")
    try:
        recovered = recover_signer(_funding_digest(canonical, proof), bytes.fromhex(signature_hex))
    except Exception:
        raise ValueError("invalid funding acknowledgment") from None
    if recovered != expected:
        raise ValueError("invalid funding acknowledgment")
