"""Crypto-backed regressions for private qualification cases M09 and S02/S08/S09/S12."""

from dataclasses import replace

import pytest
from coincurve import PrivateKey
from eth_utils import keccak
from nacl.exceptions import CryptoError

import private_receipt
from private_receipt import DEPOSIT, Session
from test_private_receipt import (
    ATTESTATION_REF,
    MODEL_ID,
    PROFILE,
    RUNTIME_ID,
    SETTINGS,
    _result,
    _setup,
)
from timp.execution_evidence import (
    SignedExecutionStatement,
    decode_execution_package,
    encode_execution_package,
    encrypted_execution_package_size,
)
from timp.wire import (
    MAX_PACKAGE,
    FinalReceipt,
    MeterCounts,
    compute_charge,
    decrypt_delivery,
    domain_separator,
    encrypt_delivery,
    sign_receipt,
    terms_from_dict,
    voucher_from_dict,
)


def _claim_with_inner_statement(session, payload, envelope, reader, meter_key, mutate):
    terms = terms_from_dict(payload["terms"])
    voucher = voucher_from_dict(payload["voucher"])
    package = decrypt_delivery(
        envelope.encrypted,
        envelope.release_key,
        voucher.channel,
        voucher.job,
        reader,
    )
    statement = decode_execution_package(package)
    changed_package = encode_execution_package(mutate(statement))
    encrypted, release_key = encrypt_delivery(
        voucher.channel, voucher.job, terms.reader, changed_package
    )
    receipt = FinalReceipt(
        job=voucher.job,
        counters=envelope.receipt.counters,
        package_hash=keccak(encrypted),
        release_hash=keccak(release_key),
    )
    witness_sig = sign_receipt(
        meter_key,
        domain_separator(private_receipt.CHAIN_ID, private_receipt.CONTRACT),
        voucher.channel,
        receipt,
    )
    return replace(
        envelope,
        encrypted=encrypted,
        release_key=release_key,
        receipt=receipt,
        witness_sig=witness_sig,
    )


def test_m09_worker_refuses_a_lower_effective_token_limit_before_generation():
    approved_settings = {
        **SETTINGS,
        "profile": {
            **PROFILE,
            "sampling": {**PROFILE["sampling"], "max_tokens": 128},
        },
    }
    approved, payload, _, meter_key, signer_key = _setup(settings=approved_settings)
    reduced_settings = {
        **SETTINGS,
        "profile": {
            **PROFILE,
            "sampling": {**PROFILE["sampling"], "max_tokens": 32},
        },
    }
    worker = Session(
        MODEL_ID,
        RUNTIME_ID,
        reduced_settings,
        ATTESTATION_REF,
        approved.meter,
        approved.signer,
    )
    calls = []

    with pytest.raises(ValueError, match="settings differ"):
        worker.execute(payload, meter_key, signer_key, lambda chat: calls.append(chat) or _result(chat))
    assert calls == []
    assert payload["settings"]["profile"]["sampling"]["max_tokens"] == 128


def test_s08_altered_real_ciphertext_is_rejected_after_outer_paid_receipt_checks():
    session, payload, reader, meter_key, signer_key = _setup()
    envelope = session.execute(payload, meter_key, signer_key, _result)
    changed_bytes = bytes((envelope.encrypted[0] ^ 1,)) + envelope.encrypted[1:]
    changed_receipt = replace(envelope.receipt, package_hash=keccak(changed_bytes))
    changed_witness = sign_receipt(
        meter_key,
        domain_separator(private_receipt.CHAIN_ID, private_receipt.CONTRACT),
        envelope.channel,
        changed_receipt,
    )
    altered = replace(
        envelope,
        encrypted=changed_bytes,
        receipt=changed_receipt,
        witness_sig=changed_witness,
    )

    # The separately valid meter receipt remains payable, while the buyer's
    # authenticated decryption detects the changed completion ciphertext.
    assert session.check(payload, altered) == session.check(payload, envelope)
    with pytest.raises((CryptoError, ValueError)):
        session.recover(payload, altered, reader)


def test_s09_paid_receipt_stays_distinct_from_wrong_execution_identity():
    session, payload, reader, meter_key, signer_key = _setup()
    envelope = session.execute(payload, meter_key, signer_key, _result)
    paid_amount = session.check(payload, envelope)
    wrong_identity = Session(
        MODEL_ID,
        RUNTIME_ID,
        SETTINGS,
        ATTESTATION_REF,
        session.meter,
        private_receipt.address_from_privkey(PrivateKey()),
    )

    assert session.check(payload, envelope) == paid_amount
    with pytest.raises(ValueError, match="job"):
        wrong_identity.recover(payload, envelope, reader)


def test_s09_valid_outer_payment_with_bad_inner_execution_signature_is_unverified():
    session, payload, reader, meter_key, signer_key = _setup()
    envelope = session.execute(payload, meter_key, signer_key, _result)

    def corrupt_signature(statement: SignedExecutionStatement) -> SignedExecutionStatement:
        flipped = bytes((statement.signature[0] ^ 1,)) + statement.signature[1:]
        return replace(statement, signature=flipped)

    bad_evidence = _claim_with_inner_statement(
        session, payload, envelope, reader, meter_key, corrupt_signature
    )
    assert session.check(payload, bad_evidence) == session.check(payload, envelope)
    with pytest.raises(ValueError, match="invalid secp256k1 signature|signature verification failed"):
        session.recover(payload, bad_evidence, reader)


def test_s02_meter_signed_claim_above_authorized_ceiling_is_rejected():
    session, payload, _, meter_key, signer_key = _setup()
    envelope = session.execute(payload, meter_key, signer_key, _result)
    over_ceiling = MeterCounts(uncached=DEPOSIT + 1, cached=0, visible=0, reasoning=0)
    charge = compute_charge(over_ceiling, private_receipt.RATES)
    assert charge > voucher_from_dict(payload["voucher"]).ceiling

    excessive_receipt = FinalReceipt(
        job=envelope.receipt.job,
        counters=over_ceiling,
        package_hash=envelope.receipt.package_hash,
        release_hash=envelope.receipt.release_hash,
    )
    excessive_witness = sign_receipt(
        meter_key,
        domain_separator(private_receipt.CHAIN_ID, private_receipt.CONTRACT),
        envelope.channel,
        excessive_receipt,
    )
    excessive = replace(envelope, receipt=excessive_receipt, witness_sig=excessive_witness)
    with pytest.raises(ValueError, match="claim charge exceeds the buyer voucher ceiling"):
        session.check(payload, excessive)


def test_s12_exact_max_package_is_accepted_and_next_byte_is_refused_before_signing(monkeypatch):
    session, payload, _, meter_key, signer_key = _setup()
    _, _, voucher, _, _ = session._preflight(payload)
    usage = {"uncached": 20, "cached": 0, "visible": 32, "reasoning": 0}
    base_result = {
        "status": "complete",
        "model": "sha256:" + session.model_id.hex(),
        "content": "",
        "finish_reason": "length",
        "usage": usage,
    }
    statement_fields = {
        "channel": voucher.channel,
        "job_id": voucher.job,
        "generation": session._generation,
        "model_id": session.model_id,
        "runtime_id": session.runtime_id,
        "settings_id": session._settings_id,
        "policy_id": session._policy_id,
        "attestation_ref": session.attestation_ref,
        "result": base_result,
    }
    probe = SignedExecutionStatement(
        **statement_fields, signer=session.signer, signature=b"\0" * 65
    )
    accepted_content_length = MAX_PACKAGE - encrypted_execution_package_size(probe)
    assert accepted_content_length > 0

    def generate(content_length):
        return lambda _chat: {
            "content": "x" * content_length,
            "finish_reason": "length",
            "usage": usage,
        }

    accepted = session.execute(
        payload, meter_key, signer_key, generate(accepted_content_length)
    )
    assert len(accepted.encrypted) == MAX_PACKAGE
    assert session.check(payload, accepted) > 0

    signed = False
    original_sign = private_receipt.sign_execution_statement

    def track_sign(*args, **kwargs):
        nonlocal signed
        signed = True
        return original_sign(*args, **kwargs)

    monkeypatch.setattr(private_receipt, "sign_execution_statement", track_sign)
    with pytest.raises(ValueError, match="package limit"):
        session.execute(payload, meter_key, signer_key, generate(accepted_content_length + 1))
    assert signed is False
