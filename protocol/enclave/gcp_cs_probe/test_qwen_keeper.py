"""Fail-closed input and identity checks for the isolated keeper CLI."""

from __future__ import annotations

import json

import pytest
from coincurve import PrivateKey
from eth_utils import keccak

import qwen_keeper
from qwen_keeper import KeeperError, load_keeper_key, parse_envelope, settle_envelope
from qwen_receipt import CHAIN_ID, CONTRACT, DEPOSIT, RATES, SELLER
from timp.wire import (
    AUTH_EOA_ONLY,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    domain_separator,
    envelope_to_dict,
    sign_receipt,
    sign_voucher,
)


class _Call:
    def __init__(self, value):
        self.value = value

    def call(self):
        return self.value


class _Functions:
    def __init__(self, state):
        self._state = state
        self.paid_job = False

    def state(self, channel):
        return _Call(self._state)

    def paidJob(self, channel, job):
        return _Call(self.paid_job)


class _Chain:
    def __init__(self, state, separator):
        self.contract = type("Contract", (), {"functions": _Functions(state)})()
        self.separator = separator
        self.block = None
        self.amount = None
        self.settle_calls = 0

    def settle(self, envelope):
        self.settle_calls += 1
        self.block = 987
        self.amount = 3
        return "0x" + "a" * 64


@pytest.fixture
def valid_case(monkeypatch):
    buyer_key = PrivateKey(b"b" * 32)
    meter_key = PrivateKey(b"m" * 32)
    keeper_key = PrivateKey(b"k" * 32)
    monkeypatch.setattr(qwen_keeper, "KEEPER", address_from_privkey(keeper_key))
    buyer = address_from_privkey(buyer_key)
    meter = address_from_privkey(meter_key)
    channel = b"c" * 32
    job = b"j" * 32
    separator = domain_separator(CHAIN_ID, CONTRACT)
    voucher = JobVoucher(channel, job, DEPOSIT, 4_000_000_000)
    encrypted = b"e" * 40
    release = b"r" * 32
    receipt = FinalReceipt(job, MeterCounts(1, 0, 1, 0), keccak(encrypted), keccak(release))
    envelope = ClaimEnvelope(
        channel, DEPOSIT, voucher.valid_until,
        sign_voucher(buyer_key, separator, voucher), receipt,
        sign_receipt(meter_key, separator, channel, receipt), encrypted, release,
    )
    terms = (SELLER, meter, b"x" * 32, voucher.valid_until + 60, RATES, AUTH_EOA_ONLY)
    state = (terms, buyer, DEPOSIT, 0, False)
    chain = _Chain(state, separator)
    calls = []

    def factory(key, seller):
        calls.append((key, seller))
        return chain

    public = {"channel": channel, "job": job, "meter": meter, "buyer": buyer}
    raw = json.dumps(envelope_to_dict(envelope), separators=(",", ":")).encode()
    return raw, public, keeper_key, chain, calls, factory, envelope


def test_valid_encrypted_envelope_uses_only_keeper_as_claim_relayer(valid_case):
    raw, public, keeper_key, chain, calls, factory, _ = valid_case
    result = settle_envelope(raw, keeper_key=keeper_key, chain_factory=factory, **public)
    assert result == {"tx": "0x" + "a" * 64, "block": 987, "amount": 3}
    assert len(calls) == 1 and calls[0][1] == SELLER
    assert chain.settle_calls == 1


def test_wrong_keeper_key_rejected_before_connecting(valid_case):
    raw, public, _, chain, calls, factory, _ = valid_case
    with pytest.raises(KeeperError, match="keeper_key_mismatch"):
        settle_envelope(raw, keeper_key=PrivateKey(b"z" * 32), chain_factory=factory, **public)
    assert calls == [] and chain.settle_calls == 0


def test_channel_mismatch_never_constructs_a_chain_or_sends(valid_case):
    raw, public, keeper_key, chain, calls, factory, _ = valid_case
    public["channel"] = b"z" * 32
    with pytest.raises(KeeperError, match="channel_mismatch"):
        settle_envelope(raw, keeper_key=keeper_key, chain_factory=factory, **public)
    assert calls == [] and chain.settle_calls == 0


@pytest.mark.parametrize("field", ["buyer", "meter"])
def test_keeper_cannot_also_be_buyer_or_meter(valid_case, field):
    raw, public, keeper_key, chain, calls, factory, _ = valid_case
    public[field] = address_from_privkey(keeper_key)
    with pytest.raises(KeeperError, match="keeper_role_collision"):
        settle_envelope(raw, keeper_key=keeper_key, chain_factory=factory, **public)
    assert calls == [] and chain.settle_calls == 0


def test_keeper_cannot_also_be_seller(valid_case, monkeypatch):
    raw, public, keeper_key, chain, calls, factory, _ = valid_case
    monkeypatch.setattr(qwen_keeper, "SELLER", address_from_privkey(keeper_key))
    with pytest.raises(KeeperError, match="keeper_role_collision"):
        settle_envelope(raw, keeper_key=keeper_key, chain_factory=factory, **public)
    assert calls == [] and chain.settle_calls == 0


def test_job_mismatch_never_constructs_a_chain_or_sends(valid_case):
    raw, public, keeper_key, chain, calls, factory, _ = valid_case
    public["job"] = b"z" * 32
    with pytest.raises(KeeperError, match="job_mismatch"):
        settle_envelope(raw, keeper_key=keeper_key, chain_factory=factory, **public)
    assert calls == [] and chain.settle_calls == 0


@pytest.mark.parametrize("field,reason", [("meter", "meter_mismatch"), ("buyer", "buyer_mismatch")])
def test_onchain_meter_and_buyer_must_match_public_expectations(valid_case, field, reason):
    raw, public, keeper_key, chain, calls, factory, _ = valid_case
    public[field] = address_from_privkey(PrivateKey(b"z" * 32))
    with pytest.raises(KeeperError, match=reason):
        settle_envelope(raw, keeper_key=keeper_key, chain_factory=factory, **public)
    assert chain.settle_calls == 0


@pytest.mark.parametrize("raw", [b"", b"{", b"[]", b"{}", b"null"])
def test_malformed_envelopes_are_rejected_without_chain_or_send(valid_case, raw):
    _, public, keeper_key, chain, calls, factory, _ = valid_case
    with pytest.raises(KeeperError):
        settle_envelope(raw, keeper_key=keeper_key, chain_factory=factory, **public)
    assert calls == [] and chain.settle_calls == 0


def test_prompt_fields_are_rejected_without_chain_or_send(valid_case):
    raw, public, keeper_key, chain, calls, factory, envelope = valid_case
    extra = envelope_to_dict(envelope)
    extra["prompt"] = "private buyer input must never reach the keeper"
    raw = json.dumps(extra).encode()
    with pytest.raises(KeeperError, match="invalid_envelope_fields"):
        settle_envelope(raw, keeper_key=keeper_key, chain_factory=factory, **public)
    assert calls == [] and chain.settle_calls == 0


def test_duplicate_json_keys_are_rejected(valid_case):
    raw, *_ = valid_case
    raw = raw[:-1] + b',"channel":"0x' + b"00" * 32 + b'"}'
    with pytest.raises(KeeperError, match="duplicate_json_key"):
        parse_envelope(raw)


def test_keeper_key_requires_private_owned_directory_and_mode_0600(tmp_path):
    private = tmp_path / "keeper-private"
    private.mkdir(mode=0o700)
    key_path = private / "key"
    key_path.write_bytes(b"s" * 32)
    private.chmod(0o700)
    key_path.chmod(0o600)
    assert load_keeper_key(key_path).secret == b"s" * 32


def test_keeper_key_rejects_group_or_world_readable_mode(tmp_path):
    private = tmp_path / "keeper-private"
    private.mkdir(mode=0o700)
    key_path = private / "key"
    key_path.write_bytes(b"s" * 32)
    private.chmod(0o700)
    key_path.chmod(0o640)
    with pytest.raises(KeeperError, match="unsafe_keeper_key_permissions"):
        load_keeper_key(key_path)
