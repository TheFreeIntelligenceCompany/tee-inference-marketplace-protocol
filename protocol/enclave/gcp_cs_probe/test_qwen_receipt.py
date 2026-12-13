from __future__ import annotations

from dataclasses import replace
import time

import pytest
from coincurve import PrivateKey
from eth_utils import keccak
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as ReaderKey

from qwen_receipt import (
    CHAIN_ID,
    CONTRACT,
    DEPOSIT,
    RATES,
    SELLER,
    Session,
)
from timp.wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    JobVoucher,
    address_from_privkey,
    channel_id,
    domain_separator,
    sign_voucher,
    terms_to_dict,
    voucher_from_dict,
    voucher_to_dict,
)

SETTINGS = {
    "model": "sha256:" + keccak(b"pinned model manifest").hex(),
    "generation_config": "vllm",
        "sampling": {
        "n": 1,
        "best_of": 1,
        "presence_penalty": 0.0,
        "frequency_penalty": 0.0,
        "repetition_penalty": 1.0,
        "temperature": 0.0,
        "top_p": 1.0,
        "top_k": -1,
        "min_p": 0.0,
        "seed": None,
        "stop": [],
        "stop_token_ids": [],
        "bad_words": [],
        "include_stop_str_in_output": False,
        "ignore_eos": False,
        "max_tokens": 32,
        "min_tokens": 0,
        "logprobs": None,
        "prompt_logprobs": None,
        "detokenize": True,
        "skip_special_tokens": True,
        "spaces_between_special_tokens": True,
        "truncate_prompt_tokens": None,
        "guided_decoding": None,
        "logit_bias": None,
        "allowed_token_ids": None,
        "extra_args": None,
        "logits_processors": None,
        "output_kind": "FINAL_ONLY",
    },
}


def _setup(prompt: str = "Say hello."):
    buyer_key, seller_key, meter_key = PrivateKey(), PrivateKey(), PrivateKey()
    reader_key = ReaderKey.generate()
    buyer = address_from_privkey(buyer_key)
    seller = SELLER
    meter = address_from_privkey(meter_key)
    signer = address_from_privkey(seller_key)
    model_id = keccak(b"pinned model manifest")
    runtime_id = keccak(b"pinned measured runtime")
    attestation_ref = keccak(b"fresh hardware evidence digest")
    channel_salt = keccak(b"buyer channel salt")
    terms = ChannelTerms(
        provider=seller,
        meter=meter,
        reader=bytes(reader_key.public_key),
        deadline=int(time.time()) + 3600,
        rates=RATES,
        auth_mode=AUTH_EOA_ONLY,
    )
    channel = channel_id(CHAIN_ID, CONTRACT, buyer, channel_salt, terms, DEPOSIT)
    session = Session(model_id, runtime_id, SETTINGS, attestation_ref, meter, signer)
    salt = keccak(b"buyer request salt")
    job = session.job(prompt, salt)
    voucher = JobVoucher(channel, job, DEPOSIT, terms.deadline - 60)
    signature = sign_voucher(
        buyer_key, domain_separator(CHAIN_ID, CONTRACT), voucher
    )
    payload = {
        "prompt": prompt,
        "salt": salt.hex(),
        "terms": terms_to_dict(terms),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": signature.hex(),
        "settings": SETTINGS,
        "buyer": buyer,
        "channel_salt": channel_salt.hex(),
        "deposit": DEPOSIT,
    }
    return session, payload, reader_key, meter_key, seller_key


def test_paid_claim_can_be_checked_and_recovered_after_voucher_expiry(monkeypatch):
    session, payload, reader_key, meter_key, seller_key = _setup()
    calls = []

    def generate(prompt):
        calls.append(prompt)
        return "Hello from the pinned Qwen model.", 46, 8

    envelope = session.execute(payload, meter_key, seller_key, generate)
    assert calls == [payload["prompt"]]
    assert session.check(payload, envelope) == 62
    independent_session = Session(
        session.model_id,
        session.runtime_id,
        session.settings,
        session.attestation_ref,
        session.meter,
        session.signer,
    )
    recovered = independent_session.recover(payload, envelope, reader_key)
    assert recovered["content"] == "Hello from the pinned Qwen model."
    assert recovered["model"] == "sha256:" + session.model_id.hex()
    assert recovered["usage"] == {
        "uncached": 46,
        "cached": 0,
        "visible": 8,
        "reasoning": 0,
    }

    # A result already settled on chain remains recoverable after its voucher window.
    voucher = voucher_from_dict(payload["voucher"])
    monkeypatch.setattr("qwen_receipt._now", lambda: voucher.valid_until + 1)
    assert independent_session.recover(payload, envelope, reader_key)["content"] == recovered["content"]
    with pytest.raises(ValueError, match="expired"):
        session.check(payload, envelope)


def test_invalid_buyer_voucher_is_rejected_before_inference():
    session, payload, _, meter_key, seller_key = _setup()
    payload["voucher_sig"] = (b"\x00" * 65).hex()
    called = False

    def generate(_prompt):
        nonlocal called
        called = True
        return "must not run", 1, 1

    with pytest.raises(ValueError, match="voucher signature"):
        session.execute(payload, meter_key, seller_key, generate)
    assert called is False


def test_wrong_terms_or_settings_are_rejected_before_inference():
    session, payload, _, meter_key, seller_key = _setup()
    payload["terms"] = {**payload["terms"], "rates": [1, 0, 2, 0]}
    called = False

    def generate(_prompt):
        nonlocal called
        called = True
        return "must not run", 1, 1

    with pytest.raises(ValueError, match="rates"):
        session.execute(payload, meter_key, seller_key, generate)
    assert called is False

    _, payload, _, meter_key, seller_key = _setup()
    payload["settings"] = {**SETTINGS, "temperature": 0.5}
    with pytest.raises(ValueError, match="settings"):
        session.execute(payload, meter_key, seller_key, generate)
    assert called is False


def test_keeper_rejects_tampered_receipt_and_wrong_reader_cannot_recover():
    session, payload, reader_key, meter_key, seller_key = _setup()
    envelope = session.execute(
        payload, meter_key, seller_key, lambda _prompt: ("answer", 20, 4)
    )
    changed_receipt = replace(
        envelope.receipt,
        counters=replace(envelope.receipt.counters, visible=5),
    )
    with pytest.raises(ValueError, match="signature"):
        session.check(payload, replace(envelope, receipt=changed_receipt))
    with pytest.raises((CryptoError, ValueError)):
        session.recover(payload, envelope, ReaderKey.generate())
    assert session.recover(payload, envelope, reader_key)["content"] == "answer"


def test_payload_binds_voucher_to_channel_terms_and_prompt_is_bounded():
    session, payload, _, _, _ = _setup()
    payload["channel_salt"] = keccak(b"different channel").hex()
    with pytest.raises(ValueError, match="channel"):
        session.check(payload, object())
    session, payload, _, _, _ = _setup()
    with pytest.raises(ValueError, match="UTF-8 bytes"):
        session.job("x" * 257, bytes.fromhex(payload["salt"]))


def test_job_rejects_a_different_attestation_reference_or_execution_key():
    session, payload, reader_key, meter_key, seller_key = _setup()
    changed_attestation = Session(
        session.model_id,
        session.runtime_id,
        session.settings,
        keccak(b"different attestation"),
        session.meter,
        session.signer,
    )
    changed_signer = Session(
        session.model_id,
        session.runtime_id,
        session.settings,
        session.attestation_ref,
        session.meter,
        address_from_privkey(PrivateKey()),
    )
    # The test obtains a valid delivery once, then checks the buyer-side context
    # from independent sessions that were never given the original job state.
    envelope = session.execute(
        payload, meter_key, seller_key, lambda _prompt: ("answer", 20, 4)
    )
    with pytest.raises(ValueError, match="job"):
        changed_attestation.recover(payload, envelope, reader_key)
    with pytest.raises(ValueError, match="job"):
        changed_signer.recover(payload, envelope, reader_key)
