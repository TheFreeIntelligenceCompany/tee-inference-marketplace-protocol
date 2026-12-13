"""Synthetic tests for fixed-length delivery and frozen legacy receipt behavior."""

from dataclasses import replace

import pytest
from eth_utils import keccak

import private_receipt
from private_delivery_controls import run_paid_private_delivery_controls
from private_receipt import Session
from test_private_receipt import ATTESTATION_REF, MODEL_ID, PROFILE, RUNTIME_ID, SETTINGS, _result, _setup
from timp.execution_evidence import (
    FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES,
    SignedExecutionStatement,
    decode_fixed_execution_package_v2,
    encode_execution_package,
    encrypted_fixed_execution_package_v2_size,
)
from timp.wire import (
    ClaimEnvelope,
    FinalReceipt,
    decrypt_delivery,
    domain_separator,
    encrypt_delivery,
    sign_receipt,
    terms_from_dict,
)


FIXED_BYTES = FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES


def _fixed_settings():
    return {
        **SETTINGS,
        "profile": {
            **PROFILE,
            "delivery": {"format": "fixed-v2", "encrypted_bytes": FIXED_BYTES},
        },
    }


def test_opted_in_session_emits_fixed_v2_ciphertext_and_recovers():
    settings = _fixed_settings()
    session, payload, reader, meter_key, signer_key = _setup(settings=settings)
    envelope = session.execute(payload, meter_key, signer_key, _result)

    assert len(envelope.encrypted) == FIXED_BYTES
    assert session.recover(payload, envelope, reader)["content"] == _result(None)["content"]

    plaintext = decrypt_delivery(envelope.encrypted, envelope.release_key,
                                 envelope.channel, envelope.receipt.job, reader)
    statement = decode_fixed_execution_package_v2(plaintext)
    assert statement.result["tool_calls"] == _result(None)["tool_calls"]
    assert len(plaintext) + 204 == FIXED_BYTES

    bad_padding = plaintext[:-1] + b"\x01"
    with pytest.raises(ValueError, match="padding"):
        decode_fixed_execution_package_v2(bad_padding)
    with pytest.raises(ValueError, match="frame or length"):
        decode_fixed_execution_package_v2(plaintext[:-1])
    with pytest.raises(ValueError, match="frame or length"):
        decode_fixed_execution_package_v2(encode_execution_package(statement))


def test_fixed_v2_hides_result_length_and_binds_selected_policy():
    settings = _fixed_settings()
    session, payload, reader, meter_key, signer_key = _setup(settings=settings)
    short = session.execute(payload, meter_key, signer_key, lambda _chat: {
        "content": "x", "finish_reason": "length", "usage": _result(None)["usage"]
    })
    long = session.execute(payload, meter_key, signer_key, lambda _chat: {
        "content": "x" * 5_000, "finish_reason": "length", "usage": _result(None)["usage"]
    })
    assert len(short.encrypted) == len(long.encrypted) == FIXED_BYTES

    legacy = Session(MODEL_ID, RUNTIME_ID, SETTINGS, ATTESTATION_REF,
                     session.meter, session.signer)
    assert session._settings_id != legacy._settings_id
    assert session._policy_id != legacy._policy_id
    assert session.job(payload["chat"], bytes.fromhex(payload["salt"])) != legacy.job(
        payload["chat"], bytes.fromhex(payload["salt"])
    )


@pytest.mark.parametrize("delivery", [
    None,
    {"format": "fixed-v1", "encrypted_bytes": FIXED_BYTES},
    {"format": "fixed-v2", "encrypted_bytes": FIXED_BYTES + 1},
    {"format": "fixed-v2", "encrypted_bytes": float(FIXED_BYTES)},
    {"format": "fixed-v2", "encrypted_bytes": True},
    {"format": "fixed-v2", "encrypted_bytes": FIXED_BYTES, "padding": "extra"},
])
def test_explicit_invalid_delivery_policy_is_rejected(delivery):
    settings = {**SETTINGS, "profile": {**PROFILE, "delivery": delivery}}
    with pytest.raises(ValueError, match="profile delivery"):
        _setup(settings=settings)


def test_v2_rejects_variable_length_and_v1_package_downgrade():
    session, payload, reader, meter_key, signer_key = _setup(settings=_fixed_settings())
    envelope = session.execute(payload, meter_key, signer_key, _result)
    shortened = replace(envelope, encrypted=envelope.encrypted[:-1])
    with pytest.raises(ValueError, match="fixed-v2 delivery size"):
        session.check(payload, shortened)

    terms = terms_from_dict(payload["terms"])
    plaintext = decrypt_delivery(envelope.encrypted, envelope.release_key,
                                 envelope.channel, envelope.receipt.job, reader)
    statement = decode_fixed_execution_package_v2(plaintext)
    v1_package = encode_execution_package(statement)
    padded_v1_package = v1_package + bytes(len(plaintext) - len(v1_package))
    downgraded_claims = []
    for package in (v1_package, padded_v1_package):
        v1_encrypted, release_key = encrypt_delivery(
            envelope.channel, envelope.receipt.job, terms.reader, package
        )
        receipt = FinalReceipt(
            job=envelope.receipt.job,
            counters=envelope.receipt.counters,
            package_hash=keccak(v1_encrypted),
            release_hash=keccak(release_key),
        )
        downgraded_claims.append(ClaimEnvelope(
            channel=envelope.channel,
            ceiling=envelope.ceiling,
            valid_until=envelope.valid_until,
            voucher_sig=envelope.voucher_sig,
            receipt=receipt,
            witness_sig=sign_receipt(
                meter_key, domain_separator(private_receipt.CHAIN_ID, private_receipt.CONTRACT),
                envelope.channel, receipt,
            ),
            encrypted=v1_encrypted,
            release_key=release_key,
        ))
    with pytest.raises(ValueError, match="fixed-v2 delivery size"):
        session.recover(payload, downgraded_claims[0], reader)
    assert len(downgraded_claims[1].encrypted) == FIXED_BYTES
    with pytest.raises(ValueError, match="fixed v2 execution package frame or length"):
        session.recover(payload, downgraded_claims[1], reader)


def test_fixed_v2_one_byte_over_refuses_before_execution_signing(monkeypatch):
    session, payload, _, meter_key, signer_key = _setup(settings=_fixed_settings())
    _, _, voucher, _, _ = session._preflight(payload)
    usage = _result(None)["usage"]
    base_result = {
        "status": "complete",
        "model": "sha256:" + session.model_id.hex(),
        "content": "",
        "finish_reason": "length",
        "usage": usage,
    }
    probe = SignedExecutionStatement(
        channel=voucher.channel,
        job_id=voucher.job,
        generation=session._generation,
        model_id=session.model_id,
        runtime_id=session.runtime_id,
        settings_id=session._settings_id,
        policy_id=session._policy_id,
        attestation_ref=session.attestation_ref,
        result=base_result,
        signer=session.signer,
        signature=b"\x00" * 65,
    )
    lower, upper = 0, FIXED_BYTES
    while lower <= upper:
        candidate = (lower + upper) // 2
        try:
            encrypted_fixed_execution_package_v2_size(
                replace(probe, result={**base_result, "content": "x" * candidate})
            )
        except ValueError:
            upper = candidate - 1
        else:
            lower = candidate + 1
    exact_content = "x" * upper

    exact = session.execute(payload, meter_key, signer_key, lambda _chat: {
        "content": exact_content, "finish_reason": "length", "usage": usage
    })
    assert len(exact.encrypted) == FIXED_BYTES

    called = False
    original = private_receipt.sign_execution_statement

    def spy(*args, **kwargs):
        nonlocal called
        called = True
        return original(*args, **kwargs)

    monkeypatch.setattr(private_receipt, "sign_execution_statement", spy)
    too_large = {"content": exact_content + "x", "finish_reason": "length", "usage": usage}
    with pytest.raises(ValueError, match="fixed v2 delivery limit"):
        session.execute(payload, meter_key, signer_key, lambda _chat: too_large)
    assert called is False


def test_paid_delivery_controls_decode_fixed_v2_without_mutating_claim():
    execution, payload, reader, meter_key, signer_key = _setup(settings=_fixed_settings())
    envelope = execution.execute(payload, meter_key, signer_key, _result)
    amount = execution.check(payload, envelope)
    report = run_paid_private_delivery_controls(
        execution, payload, envelope, reader, settled_amount=amount
    )
    assert report["execution_rejections"] == ["S08", "S09"]
    assert report["original_claim_unchanged"] is True


def test_explicit_legacy_settings_remain_variable_length_v1():
    session, payload, reader, meter_key, signer_key = _setup()
    envelope = session.execute(payload, meter_key, signer_key, _result)
    assert len(envelope.encrypted) != FIXED_BYTES
    assert session.recover(payload, envelope, reader)["content"] == _result(None)["content"]
