"""Synthetic public T05/T14/T26 vectors for the private settlement protocol.

The deterministic keys are intentionally public and unsafe. These tests have no
hardware, network, wallet, or production assurance value.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path

import pytest
from coincurve import PrivateKey
from eth_utils import keccak
from nacl.public import PrivateKey as ReaderKey

import private_receipt
from private_receipt import CHAIN_ID, CONTRACT, DEPOSIT, RATES, SELLER, Session
from timp.execution_evidence import (
    decode_execution_package,
    encode_execution_package,
    sign_execution_statement,
)
from timp.wire import (
    AUTH_EOA_ONLY,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    channel_id,
    domain_separator,
    decrypt_delivery,
    encrypt_delivery,
    envelope_from_dict,
    envelope_to_dict,
    sign_receipt,
    sign_voucher,
    terms_to_dict,
    voucher_to_dict,
)


VECTOR_PATH = Path(__file__).parents[2] / "conformance" / "qualification" / "private-vectors.json"
_CONTENT = "Synthetic answer: 4."
_USAGE = {"uncached": 1, "cached": 0, "visible": 1, "reasoning": 0}
_RESULT = {
    "content": _CONTENT,
    "finish_reason": "stop",
    "usage": _USAGE,
    "tool_calls": None,
    "reasoning_content": None,
}


def _read() -> dict:
    return json.loads(VECTOR_PATH.read_text(encoding="utf-8"))


def _synthetic_keys(vectors: dict):
    """Derive disposable public fixture keys without serializing private bytes."""
    labels = vectors["key_labels"]
    buyer_key = PrivateKey(hashlib.sha256(labels["buyer"].encode()).digest())
    execution_key = PrivateKey(hashlib.sha256(labels["execution"].encode()).digest())
    meter_key = PrivateKey(hashlib.sha256(labels["meter"].encode()).digest())
    reader_key = ReaderKey(hashlib.sha256(labels["reader"].encode()).digest())
    return buyer_key, execution_key, meter_key, reader_key


def _identities(vectors: dict) -> tuple[bytes, bytes, bytes]:
    inputs = vectors["inputs"]
    return tuple(bytes.fromhex(inputs[name][2:]) for name in ("model_id", "runtime_id", "attestation_ref"))


def _build_case(vectors: dict):
    inputs = vectors["inputs"]
    if inputs["chain_id"] != CHAIN_ID or inputs["contract"] != CONTRACT:
        raise ValueError("vector settlement domain differs from the private demo protocol")
    if inputs["deposit"] != DEPOSIT:
        raise ValueError("vector deposit differs from the private demo protocol")
    buyer_key, execution_key, meter_key, reader_key = _synthetic_keys(vectors)
    model_id, runtime_id, attestation_ref = _identities(vectors)
    meter = address_from_privkey(meter_key)
    signer = address_from_privkey(execution_key)
    buyer = address_from_privkey(buyer_key)
    settings = inputs["settings"]
    session = Session(model_id, runtime_id, settings, attestation_ref, meter, signer)
    chat = inputs["chat"]
    salt = bytes.fromhex(inputs["salt"])
    channel_salt = bytes.fromhex(inputs["channel_salt"])
    terms = private_receipt.terms_from_dict(inputs["terms"])
    if terms_to_dict(terms) != inputs["terms"]:
        raise ValueError("vector channel terms are not canonical")
    if (
        terms.provider != SELLER
        or terms.meter != meter
        or terms.reader != bytes(reader_key.public_key)
        or terms.rates != RATES
        or terms.auth_mode != AUTH_EOA_ONLY
    ):
        raise ValueError("vector channel terms do not match the derived seller, meter, reader, and rates")
    channel = channel_id(inputs["chain_id"], inputs["contract"], buyer, channel_salt, terms, inputs["deposit"])
    job = session.job(chat, salt)
    voucher = JobVoucher(channel, job, inputs["deposit"], terms.deadline - 60)
    voucher_signature = sign_voucher(
        buyer_key, domain_separator(inputs["chain_id"], inputs["contract"]), voucher
    )
    payload = {
        "chat": chat,
        "salt": salt.hex(),
        "terms": terms_to_dict(terms),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": voucher_signature.hex(),
        "settings": settings,
        "buyer": buyer,
        "channel_salt": channel_salt.hex(),
        "deposit": inputs["deposit"],
    }
    frozen = vectors.get("valid", {})
    if frozen and (
        payload["buyer"] != frozen.get("buyer")
        or payload["voucher"] != frozen.get("voucher")
        or payload["voucher_sig"] != frozen.get("voucher_sig")
    ):
        raise ValueError("derived buyer voucher differs from the frozen public vector")

    def generate(_chat):
        return dict(_RESULT)

    valid = session.execute(payload, meter_key, execution_key, generate)
    _, _, _, parsed_terms, parsed_voucher, parsed_sig, _ = private_receipt._payload(payload)

    def envelope_for(status: str, result: dict, signature_mode: str = "valid") -> ClaimEnvelope:
        statement_result = {
            "status": status,
            "model": "sha256:" + model_id.hex(),
            "content": result["content"],
            "finish_reason": result["finish_reason"],
            "usage": result["usage"],
        }
        if result.get("tool_calls") is not None:
            statement_result["tool_calls"] = result["tool_calls"]
        if result.get("reasoning_content") is not None:
            statement_result["reasoning_content"] = result["reasoning_content"]
        statement = sign_execution_statement(
            execution_key,
            channel=parsed_voucher.channel,
            job_id=parsed_voucher.job,
            generation=session._generation,
            model_id=model_id,
            runtime_id=runtime_id,
            settings_id=session._settings_id,
            policy_id=session._policy_id,
            attestation_ref=attestation_ref,
            result=statement_result,
        )
        if signature_mode == "keep_original_signature":
            statement = replace(statement, signature=valid_statement.signature)
        encrypted, release_key = encrypt_delivery(
            parsed_voucher.channel,
            parsed_voucher.job,
            parsed_terms.reader,
            encode_execution_package(statement),
        )
        counters = MeterCounts(**result["usage"])
        receipt = FinalReceipt(
            job=parsed_voucher.job,
            counters=counters,
            package_hash=keccak(encrypted),
            release_hash=keccak(release_key),
        )
        return ClaimEnvelope(
            channel=parsed_voucher.channel,
            ceiling=parsed_voucher.ceiling,
            valid_until=parsed_voucher.valid_until,
            voucher_sig=parsed_sig,
            receipt=receipt,
            witness_sig=sign_receipt(
                meter_key,
                domain_separator(inputs["chain_id"], inputs["contract"]),
                parsed_voucher.channel,
                receipt,
            ),
            encrypted=encrypted,
            release_key=release_key,
        )

    valid_statement = decode_execution_package(
        decrypt_delivery(
            valid.encrypted, valid.release_key, valid.channel, job, reader_key
        )
    )
    partial = envelope_for("partial", {**_RESULT, "content": "Synthetic partial."})
    changed = envelope_for(
        "complete", {**_RESULT, "content": "Synthetic answer changed after signing."},
        "keep_original_signature",
    )
    return {
        "session": session,
        "payload": payload,
        "reader_key": reader_key,
        "model_id": model_id,
        "runtime_id": runtime_id,
        "attestation_ref": attestation_ref,
        "valid": valid,
        "partial": partial,
        "changed": changed,
    }


def _document(case: dict) -> dict:
    vectors = _read()
    session, payload = case["session"], case["payload"]
    valid, partial, changed = case["valid"], case["partial"], case["changed"]
    assert vectors["inputs"]["terms"] == payload["terms"]
    assert vectors["inputs"]["model_id"] == "0x" + case["model_id"].hex()
    assert vectors["inputs"]["runtime_id"] == "0x" + case["runtime_id"].hex()
    assert vectors["inputs"]["attestation_ref"] == "0x" + case["attestation_ref"].hex()
    _, _, settings_id, _ = private_receipt._settings(payload["settings"])
    vectors["valid"] = {
        "job_id": "0x" + bytes.fromhex(payload["voucher"]["job"][2:]).hex(),
        "settings_id": "0x" + settings_id.hex(),
        "policy_id": "0x" + session._policy_id.hex(),
        "buyer": payload["buyer"],
        "voucher": payload["voucher"],
        "voucher_sig": payload["voucher_sig"],
        "envelope": envelope_to_dict(valid),
        "expected_charge": session.check(payload, valid),
        "expected_recovery": session.recover(payload, valid, case["reader_key"]),
    }
    vectors["invalid"]["partial"]["envelope"] = envelope_to_dict(partial)
    vectors["invalid"]["changed_result_with_original_execution_signature"]["envelope"] = envelope_to_dict(changed)
    return vectors


def _write_vectors() -> None:
    vectors = _read()
    document = _document(_build_case(vectors))
    VECTOR_PATH.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def test_public_vectors_are_explicitly_synthetic_and_no_private_keys_are_persisted():
    vectors = _read()
    assert vectors["qualification"]["synthetic"] is True
    assert len(vectors["protocol_order"]) == 6
    assert not any("TBD" in json.dumps(value) for value in vectors.values())
    serialized = VECTOR_PATH.read_text(encoding="utf-8").lower()
    assert "private_key" not in serialized
    assert "secret_key" not in serialized
    assert vectors["qualification"]["key_derivation"].startswith("Tests derive deterministic")


def test_synthetic_vectors_are_rejected_by_hardware_proof_appraisal():
    import private_attestation

    vectors = _read()
    called = False

    def no_hardware_verifier(*_args):
        nonlocal called
        called = True
        raise AssertionError("synthetic vectors must fail before GPU appraisal")

    with pytest.raises(ValueError, match="proof fields"):
        private_attestation.appraise_private(
            vectors,
            b"synthetic-challenge",
            "sha256:" + "00" * 32,
            vectors["inputs"]["settings"]["profile"],
            b"synthetic-tls-der",
            {},
            no_hardware_verifier,
        )
    assert not called


def test_valid_job_settings_voucher_outer_claim_and_encrypted_recovery_match_vectors():
    vectors = _read()
    case = _build_case(vectors)
    valid = vectors["valid"]
    session, payload = case["session"], case["payload"]
    assert "0x" + session.job(payload["chat"], bytes.fromhex(payload["salt"])).hex() == valid["job_id"]
    _, _, settings_id, _ = private_receipt._settings(payload["settings"])
    assert "0x" + settings_id.hex() == valid["settings_id"]
    assert "0x" + session._policy_id.hex() == valid["policy_id"]
    assert payload["buyer"] == valid["buyer"]
    assert payload["voucher"] == valid["voucher"]
    assert payload["voucher_sig"] == valid["voucher_sig"]

    envelope = envelope_from_dict(valid["envelope"])
    assert session.check(payload, envelope) == valid["expected_charge"]
    frozen_statement = decode_execution_package(
        decrypt_delivery(
            envelope.encrypted,
            envelope.release_key,
            envelope.channel,
            bytes.fromhex(payload["voucher"]["job"][2:]),
            case["reader_key"],
        )
    )
    assert frozen_statement.version == 1
    assert frozen_statement.signer == session.signer
    recovered = session.recover(payload, envelope, case["reader_key"])
    assert recovered == valid["expected_recovery"]


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("chain_id",), 1),
        (("contract",), "0x1111111111111111111111111111111111111111"),
        (("deposit",), 9999),
        (("terms", "provider"), "0x1111111111111111111111111111111111111111"),
        (("terms", "meter"), "0x1111111111111111111111111111111111111111"),
        (("terms", "reader"), "0x" + "11" * 32),
        (("terms", "rates"), [1000001, 0, 2000000, 0]),
        (("terms", "deadline"), 1999999999),
        (("terms", "auth_mode"), 1),
    ],
)
def test_public_domain_and_terms_are_checked_instead_of_overwritten(path, value):
    vectors = deepcopy(_read())
    target = vectors["inputs"]
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(ValueError):
        _build_case(vectors)


def test_partial_signed_result_is_not_a_completed_buyer_authorized_job():
    vectors = _read()
    case = _build_case(vectors)
    envelope = envelope_from_dict(vectors["invalid"]["partial"]["envelope"])
    assert case["session"].check(case["payload"], envelope) > 0
    with pytest.raises(ValueError, match=vectors["invalid"]["partial"]["expected_rejection"]):
        case["session"].recover(case["payload"], envelope, case["reader_key"])


def test_changed_result_with_original_execution_signature_is_rejected():
    vectors = _read()
    case = _build_case(vectors)
    envelope = envelope_from_dict(
        vectors["invalid"]["changed_result_with_original_execution_signature"]["envelope"]
    )
    # The meter-signed outer claim is valid, but the result no longer matches
    # the execution key's inner signature.
    assert case["session"].check(case["payload"], envelope) > 0
    with pytest.raises(ValueError, match=vectors["invalid"]["changed_result_with_original_execution_signature"]["expected_rejection"]):
        case["session"].recover(case["payload"], envelope, case["reader_key"])


def test_modified_outer_receipt_is_rejected_before_keeper_broadcast():
    vectors = _read()
    case = _build_case(vectors)
    envelope = envelope_from_dict(vectors["valid"]["envelope"])
    altered_receipt = replace(
        envelope.receipt,
        counters=replace(envelope.receipt.counters, visible=envelope.receipt.counters.visible + 1),
    )
    with pytest.raises(ValueError, match="meter signature"):
        case["session"].check(case["payload"], replace(envelope, receipt=altered_receipt))


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--write-vectors"]:
        _write_vectors()
    else:
        raise SystemExit("usage: python test_private_vectors.py --write-vectors")
