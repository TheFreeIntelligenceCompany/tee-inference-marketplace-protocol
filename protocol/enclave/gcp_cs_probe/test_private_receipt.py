from __future__ import annotations

from dataclasses import replace
import time

import pytest
from coincurve import PrivateKey
from eth_utils import keccak
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as ReaderKey

import private_receipt
from private_receipt import CHAIN_ID, CONTRACT, DEPOSIT, RATES, SELLER, Session
from timp.execution_evidence import encode_execution_package, sign_execution_statement
from timp.wire import (
    AUTH_EOA_ONLY,
    ClaimEnvelope,
    FinalReceipt,
    MeterCounts,
    ChannelTerms,
    JobVoucher,
    address_from_privkey,
    channel_id,
    domain_separator,
    encrypt_delivery,
    sign_voucher,
    sign_receipt,
    terms_to_dict,
    voucher_to_dict,
)


MODEL_ID = keccak(b"pinned public model manifest")
RUNTIME_ID = keccak(b"pinned measured runtime")
ATTESTATION_REF = keccak(b"fresh attestation digest")
PROFILE = {
    "model": {"id": "Qwen/Qwen2.5-7B-Instruct", "revision": "pinned"},
    "sampling": {"max_tokens": 32, "temperature": 0.0, "stop": []},
}
SETTINGS = {
    "profile": PROFILE,
    "generation": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    "tls_sha256": "ab" * 32,
    "isolation": {"prefix_caching": False},
    "privacy": {"private_chat": True},
}


def _setup(chat=None, settings=SETTINGS):
    buyer_key, signer_key, meter_key = PrivateKey(), PrivateKey(), PrivateKey()
    reader_key = ReaderKey.generate()
    buyer = address_from_privkey(buyer_key)
    meter = address_from_privkey(meter_key)
    signer = address_from_privkey(signer_key)
    terms = ChannelTerms(
        provider=SELLER,
        meter=meter,
        reader=bytes(reader_key.public_key),
        deadline=int(time.time()) + 3600,
        rates=RATES,
        auth_mode=AUTH_EOA_ONLY,
    )
    channel_salt = keccak(b"private channel salt")
    channel = channel_id(CHAIN_ID, CONTRACT, buyer, channel_salt, terms, DEPOSIT)
    session = Session(MODEL_ID, RUNTIME_ID, settings, ATTESTATION_REF, meter, signer)
    salt = keccak(b"private request salt")
    chat = chat or {
        "messages": [
            {"role": "system", "content": "Keep this confidential."},
            {"role": "user", "content": "Summarize my private note."},
        ],
        "tools": [{"type": "function", "function": {"name": "lookup", "parameters": {"type": "object"}}}],
    }
    job = session.job(chat, salt)
    voucher = JobVoucher(channel, job, DEPOSIT, terms.deadline - 60)
    sig = sign_voucher(buyer_key, domain_separator(CHAIN_ID, CONTRACT), voucher)
    payload = {
        "chat": chat,
        "salt": salt.hex(),
        "terms": terms_to_dict(terms),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": sig.hex(),
        "settings": settings,
        "buyer": buyer,
        "channel_salt": channel_salt.hex(),
        "deposit": DEPOSIT,
    }
    return session, payload, reader_key, meter_key, signer_key


def _result(_chat):
    return {
        "content": "I found the relevant item.",
        "finish_reason": "stop",
        "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": "{\"q\":\"private\"}"}}],
        "reasoning_content": "Private reasoning stays sealed.",
        "usage": {"uncached": 140, "cached": 0, "visible": 7, "reasoning": 4},
    }


def test_private_chat_tool_calls_and_reasoning_recover_only_for_reader_after_expiry(monkeypatch):
    session, payload, reader, meter_key, signer_key = _setup()
    seen = []

    def generate(chat):
        seen.append(chat)
        return _result(chat)

    envelope = session.execute(payload, meter_key, signer_key, generate)
    assert seen == [payload["chat"]]
    assert session.check(payload, envelope) > 0

    independent = Session(MODEL_ID, RUNTIME_ID, SETTINGS, ATTESTATION_REF, session.meter, session.signer)
    recovered = independent.recover(payload, envelope, reader)
    assert recovered["content"] == "I found the relevant item."
    assert recovered["tool_calls"] == _result(None)["tool_calls"]
    assert recovered["reasoning_content"] == "Private reasoning stays sealed."
    assert recovered["model"] == "sha256:" + MODEL_ID.hex()

    monkeypatch.setattr("private_receipt._now", lambda: payload["voucher"]["valid_until"] + 1)
    assert independent.recover(payload, envelope, reader)["content"] == recovered["content"]
    with pytest.raises(ValueError, match="expired"):
        independent.check(payload, envelope)


def test_job_is_stateless_and_commits_chat_attestation_meter_and_signer():
    session, payload, reader, meter_key, signer_key = _setup()
    # A fresh process/session can independently derive the same job without job() state.
    independent = Session(MODEL_ID, RUNTIME_ID, SETTINGS, ATTESTATION_REF, session.meter, session.signer)
    assert independent.job(payload["chat"], bytes.fromhex(payload["salt"])) == bytes.fromhex(
        payload["voucher"]["job"][2:]
    )
    envelope = session.execute(payload, meter_key, signer_key, _result)

    changed = Session(MODEL_ID, RUNTIME_ID, SETTINGS, keccak(b"other evidence"), session.meter, session.signer)
    with pytest.raises(ValueError, match="job"):
        changed.recover(payload, envelope, reader)
    changed_signer = Session(MODEL_ID, RUNTIME_ID, SETTINGS, ATTESTATION_REF, session.meter, address_from_privkey(PrivateKey()))
    with pytest.raises(ValueError, match="job"):
        changed_signer.recover(payload, envelope, reader)


def test_unknown_sampling_and_unapproved_generation_are_rejected():
    bad_settings = {**SETTINGS, "profile": {**PROFILE, "sampling": {**PROFILE["sampling"], "mystery_option": True}}}
    with pytest.raises(ValueError, match="unsupported sampling"):
        Session(MODEL_ID, RUNTIME_ID, bad_settings, ATTESTATION_REF, address_from_privkey(PrivateKey()), address_from_privkey(PrivateKey()))
    bad_settings = {**SETTINGS, "profile": {**PROFILE, "sampling": {**PROFILE["sampling"], "max_tokens": 64}}}
    with pytest.raises(ValueError, match="32 or 128"):
        Session(MODEL_ID, RUNTIME_ID, bad_settings, ATTESTATION_REF, address_from_privkey(PrivateKey()), address_from_privkey(PrivateKey()))


def test_settings_chat_and_pre_admission_cost_are_checked_before_generation():
    session, payload, _, meter_key, signer_key = _setup()
    called = False

    def generate(_chat):
        nonlocal called
        called = True
        return _result(_chat)

    payload["settings"] = {**SETTINGS, "generation": "ff" * 32}
    with pytest.raises(ValueError, match="settings"):
        session.execute(payload, meter_key, signer_key, generate)
    assert not called

    session, payload, _, meter_key, signer_key = _setup()
    payload["chat"] = {"messages": [{"role": "user", "content": "x" * 5000}], "tools": []}
    with pytest.raises(ValueError, match="context|ceiling|job"):
        session.execute(payload, meter_key, signer_key, generate)
    assert not called


def test_interrupted_or_partial_generation_never_creates_claim():
    session, payload, _, meter_key, signer_key = _setup()
    with pytest.raises(RuntimeError, match="stream interrupted"):
        session.execute(payload, meter_key, signer_key, lambda _chat: (_ for _ in ()).throw(RuntimeError("stream interrupted")))

    partial = {**_result(None), "finish_reason": "partial"}
    with pytest.raises(ValueError, match="finish_reason"):
        session.execute(payload, meter_key, signer_key, lambda _chat: partial)


def test_bad_usage_and_oversized_private_result_are_rejected_before_signing(monkeypatch):
    session, payload, _, meter_key, signer_key = _setup()
    bad_usage = {**_result(None), "usage": {"uncached": 140, "cached": 0, "visible": 33, "reasoning": 0}}
    with pytest.raises(ValueError, match="usage|tokens"):
        session.execute(payload, meter_key, signer_key, lambda _chat: bad_usage)

    import private_receipt
    signed = False
    original = private_receipt.sign_execution_statement

    def spy(*args, **kwargs):
        nonlocal signed
        signed = True
        return original(*args, **kwargs)

    monkeypatch.setattr(private_receipt, "sign_execution_statement", spy)
    huge = {**_result(None), "tool_calls": [{"arguments": "x" * 40_000}]}
    with pytest.raises(ValueError, match="package"):
        session.execute(payload, meter_key, signer_key, lambda _chat: huge)
    assert not signed


def test_keeper_and_reader_reject_tampering_and_wrong_reader():
    session, payload, reader, meter_key, signer_key = _setup()
    envelope = session.execute(payload, meter_key, signer_key, _result)
    altered = replace(envelope.receipt, counters=replace(envelope.receipt.counters, visible=8))
    with pytest.raises(ValueError, match="signature"):
        session.check(payload, replace(envelope, receipt=altered))
    with pytest.raises((CryptoError, ValueError)):
        session.recover(payload, envelope, ReaderKey.generate())
    assert session.recover(payload, envelope, reader)["content"] == _result(None)["content"]


def test_recovery_rejects_signed_usage_over_approved_output_cap():
    session, payload, reader, meter_key, signer_key = _setup()
    _, _, _, terms, voucher, voucher_sig, _ = private_receipt._payload(payload)

    # Construct a correctly signed and encrypted claim that a dishonest or
    # incompatible meter could produce. Its price is below the buyer ceiling,
    # but visible plus reasoning output exceeds the approved 32-token cap.
    usage = {"uncached": 140, "cached": 0, "visible": 29, "reasoning": 4}
    result = {
        "status": "complete",
        "model": "sha256:" + MODEL_ID.hex(),
        "content": "synthetic over-cap output",
        "finish_reason": "length",
        "usage": usage,
    }
    statement = sign_execution_statement(
        signer_key,
        channel=voucher.channel,
        job_id=voucher.job,
        generation=session._generation,
        model_id=MODEL_ID,
        runtime_id=RUNTIME_ID,
        settings_id=session._settings_id,
        policy_id=session._policy_id,
        attestation_ref=ATTESTATION_REF,
        result=result,
    )
    encrypted, release_key = encrypt_delivery(
        voucher.channel, voucher.job, terms.reader, encode_execution_package(statement)
    )
    receipt = FinalReceipt(
        job=voucher.job,
        counters=MeterCounts(**usage),
        package_hash=keccak(encrypted),
        release_hash=keccak(release_key),
    )
    envelope = ClaimEnvelope(
        channel=voucher.channel,
        ceiling=voucher.ceiling,
        valid_until=voucher.valid_until,
        voucher_sig=voucher_sig,
        receipt=receipt,
        witness_sig=sign_receipt(
            meter_key, domain_separator(CHAIN_ID, CONTRACT), voucher.channel, receipt
        ),
        encrypted=encrypted,
        release_key=release_key,
    )
    assert session.check(payload, envelope) < voucher.ceiling
    with pytest.raises(ValueError, match="output usage|tokens"):
        session.recover(payload, envelope, reader)
