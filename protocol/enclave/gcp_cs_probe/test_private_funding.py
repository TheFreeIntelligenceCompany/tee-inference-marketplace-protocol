"""Synthetic tests for the public funding request and session-bound ack."""

import copy
import hashlib
import json

import pytest
from coincurve import PrivateKey
from eth_utils import to_checksum_address

import private_funding as funding
from private_receipt import CONTRACT, DEPOSIT, RATES, SELLER
from qwen_link import encode
from timp.wire import (
    AUTH_EOA_ONLY,
    HALF_ORDER,
    ChannelTerms,
    JobVoucher,
    address_from_privkey,
    recover_signer,
    terms_to_dict,
    voucher_to_dict,
)


EXECUTION_KEY = PrivateKey(bytes.fromhex("11" * 32))
OTHER_KEY = PrivateKey(bytes.fromhex("22" * 32))
METER_KEY = PrivateKey(bytes.fromhex("33" * 32))
EXECUTION = address_from_privkey(EXECUTION_KEY)
OTHER = address_from_privkey(OTHER_KEY)
METER = address_from_privkey(METER_KEY)
PROOF = bytes.fromhex("44" * 32)


def _payload():
    terms = ChannelTerms(
        provider=SELLER,
        meter=METER,
        reader=bytes.fromhex("55" * 32),
        deadline=2_000_000_000,
        rates=RATES,
        auth_mode=AUTH_EOA_ONLY,
    )
    voucher = JobVoucher(
        channel=bytes.fromhex("6a" * 32),
        job=bytes.fromhex("77" * 32),
        ceiling=DEPOSIT,
        valid_until=1_999_999_999,
    )
    return {
        "chat": {"messages": [{"role": "user", "content": "synthetic"}], "tools": []},
        "salt": "0x" + "88" * 32,
        "channel_salt": "0x" + "99" * 32,
        "deposit": DEPOSIT,
        "buyer": to_checksum_address("0x" + "aa" * 20),
        "terms": terms_to_dict(terms),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": "0x" + "ab" * 65,
        "settings": {"synthetic": True},
    }


def _request():
    return funding.funding_request(_payload())


def _expected_digest(request, proof_ref):
    obj = {
        "chain": funding.CHAIN_ID,
        "contract": funding.CONTRACT,
        "deposit": funding.DEPOSIT,
        "proof": proof_ref.hex(),
        "request": request,
    }
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(
        b"TIMP-CS-QWEN-V1/private-funding-v1\0" + encoded
    ).digest()


def _signature(reply):
    return bytes.fromhex(reply["funded"])


def test_funding_request_contains_only_canonical_public_fields_and_is_detached():
    payload = _payload()
    request = funding.funding_request(payload)
    assert set(request) == {"funding", "terms", "buyer"}
    assert request["funding"] == "6a" * 32
    assert request["buyer"] == payload["buyer"]
    assert request["terms"] == payload["terms"]
    assert "job" not in request and "voucher_sig" not in request
    request["terms"]["rates"][0] = 1
    assert payload["terms"]["rates"][0] == RATES[0]


@pytest.mark.parametrize("mutate", [
    lambda p: p.update(extra="unknown"),
    lambda p: p.pop("chat"),
    lambda p: p.update(deposit=True),
    lambda p: p["voucher"].update(extra=1),
    lambda p: p["voucher"].update(channel="0X" + "6a" * 32),
    lambda p: p["voucher"].update(channel="0x" + "00" * 32),
    lambda p: p["terms"].update(extra=1),
    lambda p: p["terms"].update(auth_mode=True),
    lambda p: p["terms"].update(deadline=True),
    lambda p: p["terms"]["rates"].__setitem__(0, True),
])
def test_funding_request_rejects_malformed_or_extended_payload(mutate):
    payload = _payload()
    mutate(payload)
    with pytest.raises(ValueError):
        funding.funding_request(payload)


def test_validate_funding_rejects_unbound_or_noncanonical_public_request():
    request = _request()
    detached = funding.validate_funding(request, METER)
    assert detached == request
    detached["terms"]["rates"].clear()
    assert request["terms"]["rates"] == list(RATES)

    bads = []
    bad = copy.deepcopy(request); bad["funding"] = "0x" + bad["funding"]; bads.append(bad)
    bad = copy.deepcopy(request); bad["funding"] = bad["funding"].upper(); bads.append(bad)
    bad = copy.deepcopy(request); bad["terms"]["provider"] = address_from_privkey(OTHER_KEY); bads.append(bad)
    bad = copy.deepcopy(request); bad["terms"]["rates"][1] = 1; bads.append(bad)
    bad = copy.deepcopy(request); bad["terms"]["auth_mode"] = 1; bads.append(bad)
    bad = copy.deepcopy(request); bad["terms"]["reader"] = "0X" + "55" * 32; bads.append(bad)
    bad = copy.deepcopy(request); bad["terms"]["deadline"] = True; bads.append(bad)
    bad = copy.deepcopy(request); bad["buyer"] = bad["buyer"].lower(); bads.append(bad)
    bad = copy.deepcopy(request); bad["extra"] = 0; bads.append(bad)
    for candidate in bads:
        with pytest.raises(ValueError):
            funding.validate_funding(candidate, METER)

    with pytest.raises(ValueError):
        funding.validate_funding(request, OTHER)
    with pytest.raises(ValueError):
        funding.validate_funding(request, None)


def test_sign_ack_matches_independent_digest_and_verifies_expected_execution_signer():
    request = _request()
    reply = funding.sign_funding_ack(request, PROOF, EXECUTION_KEY)
    assert set(reply) == {"funded"}
    assert len(reply["funded"]) == 130
    assert reply["funded"] == reply["funded"].lower()
    assert recover_signer(_expected_digest(request, PROOF), _signature(reply)) == EXECUTION
    funding.verify_funding_ack(reply, request, PROOF, EXECUTION)

    # Independently check qwen_link's domain-separated encoding and fixed bindings.
    assert _expected_digest(request, PROOF) == funding._funding_digest(request, PROOF)
    assert encode(request) == json.dumps(
        request, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()
    assert funding.CONTRACT == CONTRACT and funding.DEPOSIT == DEPOSIT


def test_ack_rejects_transfer_to_another_request_proof_or_session():
    request = _request()
    reply = funding.sign_funding_ack(request, PROOF, EXECUTION_KEY)
    extended = copy.deepcopy(request)
    extended["unapproved"] = "must not be signed"
    with pytest.raises(ValueError):
        funding.sign_funding_ack(extended, PROOF, EXECUTION_KEY)
    changed_requests = []
    bad = copy.deepcopy(request); bad["funding"] = "6b" * 32; changed_requests.append(bad)
    bad = copy.deepcopy(request); bad["buyer"] = address_from_privkey(OTHER_KEY); changed_requests.append(bad)
    bad = copy.deepcopy(request); bad["terms"]["deadline"] += 1; changed_requests.append(bad)
    for candidate in changed_requests:
        with pytest.raises(ValueError):
            funding.verify_funding_ack(reply, candidate, PROOF, EXECUTION)
    with pytest.raises(ValueError):
        funding.verify_funding_ack(reply, request, bytes.fromhex("45" * 32), EXECUTION)
    with pytest.raises(ValueError):
        funding.verify_funding_ack(reply, request, PROOF, OTHER)
    with pytest.raises(ValueError):
        funding.verify_funding_ack(reply, request, PROOF, METER)


@pytest.mark.parametrize(("field", "replacement"), [
    ("CHAIN_ID", funding.CHAIN_ID + 1),
    ("CONTRACT", to_checksum_address("0x" + "01" * 20)),
    ("DEPOSIT", funding.DEPOSIT + 1),
])
def test_ack_binds_fixed_chain_contract_and_deposit(monkeypatch, field, replacement):
    request = _request()
    reply = funding.sign_funding_ack(request, PROOF, EXECUTION_KEY)
    monkeypatch.setattr(funding, field, replacement)
    with pytest.raises(ValueError):
        funding.verify_funding_ack(reply, request, PROOF, EXECUTION)


@pytest.mark.parametrize("reply_mutation", [
    lambda r: r.update(extra="x"),
    lambda r: r.update(funded="0x" + r["funded"]),
    lambda r: r.update(funded=r["funded"].upper()),
    lambda r: r.update(funded="00"),
])
def test_verify_ack_rejects_malformed_reply(reply_mutation):
    request = _request()
    reply = funding.sign_funding_ack(request, PROOF, EXECUTION_KEY)
    reply_mutation(reply)
    with pytest.raises(ValueError):
        funding.verify_funding_ack(reply, request, PROOF, EXECUTION)


def test_verify_ack_rejects_high_s_signature():
    request = _request()
    reply = funding.sign_funding_ack(request, PROOF, EXECUTION_KEY)
    sig = bytearray(_signature(reply))
    s = int.from_bytes(sig[32:64], "big")
    high_s = (2 * HALF_ORDER + 1) - s
    sig[32:64] = high_s.to_bytes(32, "big")
    sig[64] = 27 if sig[64] == 28 else 28
    reply["funded"] = bytes(sig).hex()
    with pytest.raises(ValueError):
        funding.verify_funding_ack(reply, request, PROOF, EXECUTION)


@pytest.mark.parametrize("proof", [b"", bytearray(b"x" * 32), b"x" * 31, b"x" * 33])
def test_ack_rejects_malformed_proof_reference(proof):
    with pytest.raises(ValueError):
        funding.sign_funding_ack(_request(), proof, EXECUTION_KEY)


def test_ack_rejects_meter_key_as_execution_signer_and_invalid_expected_signer():
    request = _request()
    with pytest.raises(ValueError):
        funding.sign_funding_ack(request, PROOF, METER_KEY)
    reply = funding.sign_funding_ack(request, PROOF, EXECUTION_KEY)
    with pytest.raises(ValueError):
        funding.verify_funding_ack(reply, request, PROOF, "0x" + "00" * 20)


def test_request_and_reply_size_limits_are_enforced():
    request = _request()
    oversized_request = copy.deepcopy(request)
    oversized_request["funding"] = "a" * 5000
    with pytest.raises(ValueError):
        funding.validate_funding(oversized_request, METER)
    oversized_reply = {"funded": "00" * 65, "x": "y" * 256}
    assert len(encode(oversized_reply)) > 256
    with pytest.raises(ValueError):
        funding.verify_funding_ack(oversized_reply, request, PROOF, EXECUTION)
