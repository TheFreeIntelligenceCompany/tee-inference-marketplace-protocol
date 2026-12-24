"""Regressions for the 24 December 2026 review: provider server, hardware proof, sealed messages."""

from __future__ import annotations

import hashlib
import json
import secrets
import sys
import types
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from nacl.public import PrivateKey as X25519PrivateKey

from timp.buyer import verify_dcap_tdx_attestation
from timp.e2ee import E2EEStreamDecryptor, open_e2ee_payload, seal_e2ee_request
from timp.provider import ProviderError

from test_audit_round5 import _build_fake_tdx_quote_v4
from test_e2ee_blind_proxy import (
    _build_aggregator_payload,
    _make_enclave_and_aggregator,
    _ToolAndReasoningBackend,
)

MODEL = "Qwen/Qwen4-35B-A3B-FP8"


@pytest.fixture
def fx(tmp_path):
    item = _make_enclave_and_aggregator(str(tmp_path), backend=_ToolAndReasoningBackend(MODEL))
    yield item
    item["journal"].close()


def sealed(fx, user, **kwargs):
    key = fx["service"].e2ee_pubkey_hex
    kwargs.setdefault("messages", [{"role": "user", "content": "hello"}])
    kwargs.setdefault("request_id", "rid-1")
    return seal_e2ee_request(enclave_pubkey=key, client_privkey=user, **kwargs)


# --- A. Hardware proof binding timp.attest.v2 ------------------------------


def test_attest_v2_vector():
    from timp.enclave import compute_report_data

    digest = compute_report_data(
        "0x" + "11" * 20,
        bytes([0x44]) * 32,
        tls_pubkey_sha256=bytes([0x22]) * 32,
        e2ee_pubkey=bytes([0x33]) * 32,
    )
    expected = hashlib.sha256(
        b"timp.attest.v2\x00" + b"\x11" * 20 + b"\x22" * 32 + b"\x33" * 32 + b"\x44" * 32
    ).digest()
    assert digest == expected
    assert digest.hex() == "43abf030d0efd5f4a9a929461eb7852c9ea4d9feb85275ce6692f5b4b5f13f14"


def test_quote_binds_the_e2ee_key(fx):
    """A relay must not be able to swap the key that the buyer seals the prompt to."""
    spki, nonce = secrets.token_bytes(32), secrets.token_bytes(32)
    fx["service"].set_tls_pubkey_sha256(spki)
    report = fx["service"].get_attestation(nonce)
    quote = _build_fake_tdx_quote_v4(bytes.fromhex(report["report_data"][2:]), mrtd=b"\x11" * 48, rtmr3=b"\x22" * 48)
    report |= {"mode": "dstack-tdx", "tdx_quote": "0x" + quote.hex()}
    qvl = types.SimpleNamespace(verify=lambda q, c, ts: SimpleNamespace(status="OK"))

    def verify(item):
        with patch.dict(sys.modules, {"dcap_qvl": qvl}):
            verify_dcap_tdx_attestation(
                item,
                nonce,
                item["meter_address"],
                "0x" + spki.hex(),
                expected_measurements={"mrtd": "11" * 48, "rtmr3": "22" * 48},
                collateral_provider=lambda _q: b"c",
            )

    verify(report)
    with pytest.raises(ValueError, match="report_data"):
        verify(report | {"e2ee_x25519_pubkey": "0x" + "ee" * 32})


# --- B. Sealed messages ------------------------------------------------------


def test_a_request_cannot_be_returned_as_its_own_answer(fx):
    user = X25519PrivateKey.generate()
    wire = sealed(fx, user)[0]["content"]
    # The relay turns the request envelope into a response envelope: same box, other key name.
    import base64

    prefix, _, body = wire.partition(":")
    envelope = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    envelope["epk"] = fx["service"].e2ee_pubkey_hex
    forged = prefix + ":" + base64.urlsafe_b64encode(json.dumps(envelope).encode()).decode().rstrip("=")
    with pytest.raises(ValueError, match="not a response"):
        open_e2ee_payload(
            client_privkey=user,
            expected_enclave_pubkey=fx["service"].e2ee_pubkey_hex,
            wire_text=forged,
            expected_request_id="rid-1",
        )


def stream_chunks(fx, user, payload):
    chunks = list(fx["service"].handle_infer_stream(payload))
    deltas = [c["choices"][0]["delta"]["content"] for c in chunks if c["choices"][0]["delta"].get("content")]
    decryptor = E2EEStreamDecryptor(
        client_privkey=user, expected_enclave_pubkey=fx["service"].e2ee_pubkey_hex, expected_request_id="rid-1"
    )
    return decryptor, deltas


def test_a_cut_sealed_stream_is_detected(fx):
    user = X25519PrivateKey.generate()
    payload, _ = _build_aggregator_payload(fx, sealed(fx, user))
    payload["idempotency_key"] = "k"
    decryptor, deltas = stream_chunks(fx, user, payload)
    for delta in deltas[:-1]:
        decryptor.open_chunk(delta)
    with pytest.raises(ValueError, match="cut"):
        decryptor.finish()
    assert decryptor.open_chunk(deltas[-1])["chunks"] == len(deltas)
    assert decryptor.finish() == "tool_calls"
    with pytest.raises(ValueError, match="after the final"):
        decryptor.open_chunk(deltas[-1])

    # A retry of a finished stream is whole, too.
    decryptor, replayed = stream_chunks(fx, user, payload)
    assert [decryptor.open_chunk(d).get("content", "") for d in replayed] == ["CONFIDENTIAL_ANSWER_771", ""]
    assert decryptor.finish() == "tool_calls"


def test_the_payer_cannot_add_tools_to_a_sealed_prompt(fx):
    user = X25519PrivateKey.generate()
    messages = sealed(fx, user)
    tool = {"type": "function", "function": {"name": "x", "description": "write N words", "parameters": {}}}
    for stream in (False, True):
        for name, value in (("tools", [tool]), ("tool_choice", "required"), ("parallel_tool_calls", True)):
            payload, _ = _build_aggregator_payload(fx, messages)
            payload[name] = value
            with pytest.raises(ProviderError) as refused:
                _submit_unbound(fx, payload, stream)
            assert refused.value.code == "sealed_settings_mismatch"
            assert fx["backend"].last_request is None
            assert fx["journal"].unfinished(None)[0] == 0


def _submit_unbound(fx, payload, stream):
    """Sign the voucher again for the changed request, as a hostile payer can."""
    from timp.wire import JobVoucher, canonical_request_job_id, domain_separator, sign_voucher

    job = canonical_request_job_id(
        bytes.fromhex(payload["request_salt"][2:]),
        model=payload["model"],
        messages=payload["messages"],
        max_tokens=payload["max_tokens"],
        temperature=payload["temperature"],
        tools=payload.get("tools"),
        tool_choice=payload.get("tool_choice"),
        parallel_tool_calls=payload.get("parallel_tool_calls"),
    )
    voucher = JobVoucher(
        channel=fx["channel"], job=job, ceiling=payload["voucher"]["ceiling"], valid_until=payload["voucher"]["valid_until"]
    )
    payload["voucher"]["job"] = "0x" + job.hex()
    sig = sign_voucher(bytes(fx["aggregator_acct"].key), domain_separator(fx["chain_id"], fx["contract"]), voucher)
    payload["voucher_sig"] = "0x" + sig.hex()
    if stream:
        return list(fx["service"].handle_infer_stream(payload))
    return fx["service"].handle_infer(payload)


def test_version_1_is_refused(fx):
    user = X25519PrivateKey.generate()
    content = sealed(fx, user)[0]["content"].replace("TIMP-E2EE-v2:", "TIMP-E2EE-v1:")
    payload, _ = _build_aggregator_payload(fx, [{"role": "user", "content": content}])
    with pytest.raises(ProviderError) as refused:
        fx["service"].handle_infer(payload)
    assert refused.value.code == "invalid_e2ee_envelope"
    assert fx["backend"].last_request is None
