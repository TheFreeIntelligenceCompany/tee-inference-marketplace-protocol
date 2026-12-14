"""Offline checks for public-chain evidence of the unfunded boot refusal."""

import time

import pytest

import private_baseline
import private_unfunded_chain as chain
from test_private_baseline import _fixtures


def _valid(monkeypatch):
    baseline, _replacement, _observations = _fixtures(monkeypatch)
    now = int(time.time())
    baseline["started"] = now - 40
    baseline["finished"] = now - 30
    return baseline


def _checkpoint(block, timestamp):
    return {
        "schema": "timp.private.unfunded.chain-checkpoint.v1",
        "chain_id": 84532,
        "block": block,
        "block_hash": "0x" + f"{block:064x}",
        "timestamp": timestamp,
    }


def _stub_canonical_reads(monkeypatch, refs):
    sentinel = object()
    monkeypatch.setattr(chain, "_connect", lambda: (sentinel, sentinel, sentinel))
    by_number = {ref["block"]: ref for ref in refs}
    monkeypatch.setattr(chain, "_block_ref", lambda _w3, number: by_number[number])


def _observe_zero(block, buyer, channel, *, seen=None):
    if seen is not None:
        seen.append((block, buyer, channel))
    state = _empty_channel()
    if block <= 0 or not buyer or not channel:
        raise ValueError("not an unused buyer")
    return 0, 0, state


def test_verify_refusal_reads_zero_buyer_state_at_two_canonical_blocks(monkeypatch):
    baseline = _valid(monkeypatch)
    before = _checkpoint(900, baseline["started"] - 2)
    after = _checkpoint(920, baseline["finished"] + 2)
    assert before["timestamp"] <= baseline["started"]
    assert baseline["started"] - before["timestamp"] <= 2100
    assert after["timestamp"] > baseline["finished"]
    assert after["timestamp"] - baseline["finished"] <= 2100
    assert after["block"] > before["block"]
    canonical_baseline = private_baseline.validate_baseline(baseline)
    chain._validate_refusal_time(before, after, canonical_baseline)
    monkeypatch.setattr(chain, "checkpoint", lambda: after)
    _stub_canonical_reads(monkeypatch, (before, after))
    seen = []

    monkeypatch.setattr(
        chain, "_observe_at",
        lambda block, buyer, channel, **_kwargs: _observe_zero(
            block, buyer, channel, seen=seen),
    )

    result = chain.verify_refusal(before, baseline)

    assert result["schema"] == "timp.private.unfunded.chain-refusal.v1"
    assert result["before"] == before and result["after"] == after
    assert result["channel"] == baseline["refusal"]["result"]["channel"]
    assert result["proof_digest"] == baseline["refusal"]["result"]["proof_digest"]
    assert [item[0] for item in seen] == [900, 920]
    assert seen[0][1:] == seen[1][1:]
    assert chain.validate_refusal(result, baseline) == result


def _empty_channel():
    return {
        "terms": {
            "provider": "0x0000000000000000000000000000000000000000",
            "meter": "0x0000000000000000000000000000000000000000",
            "reader": bytes(32),
            "deadline": 0,
            "rates": (0, 0, 0, 0),
            "authMode": 0,
        },
        "buyer": "0x0000000000000000000000000000000000000000",
        "deposited": 0,
        "spent": 0,
        "closed": False,
    }


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(chain_id=True),
    lambda b: b.update(block=10.5),
    lambda b: b.update(block_hash="0x" + "00" * 32),
    lambda b: b.update(timestamp=True),
])
def test_validate_checkpoint_refuses_noncanonical_fields(mutate):
    value = _checkpoint(10, 100)
    mutate(value)
    with pytest.raises(ValueError, match="unfunded chain evidence invalid"):
        chain.validate_checkpoint(value)


@pytest.mark.parametrize("change", [
    lambda b, before, after: (b.update(started=before["timestamp"] + 2101),
                              b.update(finished=before["timestamp"] + 2102)),
    lambda b, before, after: (b.update(started=before["timestamp"] - 1),
                              b.update(finished=before["timestamp"] + 1)),
    lambda b, before, after: (b.update(started=after["timestamp"] - 1),
                              b.update(finished=after["timestamp"])),
    lambda b, before, after: (b.update(started=after["timestamp"] - 2102),
                              b.update(finished=after["timestamp"] - 2101)),
])
def test_validate_refusal_rejects_stale_or_misordered_blocks(monkeypatch, change):
    baseline = _valid(monkeypatch)
    before = _checkpoint(900, baseline["started"] - 2)
    after = _checkpoint(920, baseline["finished"] + 2)
    result = {
        "schema": "timp.private.unfunded.chain-refusal.v1",
        "chain_id": 84532,
        "before": before,
        "after": after,
        "channel": baseline["refusal"]["result"]["channel"],
        "proof_digest": baseline["refusal"]["result"]["proof_digest"],
        "baseline_sha256": chain.baseline_digest(baseline),
    }
    change(baseline, before, after)
    with pytest.raises(ValueError, match="unfunded chain evidence invalid"):
        chain.validate_refusal(result, baseline)


def test_offline_refusal_validation_accepts_saved_evidence_after_observation_window(
        monkeypatch):
    baseline = _valid(monkeypatch)
    before = _checkpoint(900, baseline["started"] - 2)
    after = _checkpoint(920, baseline["finished"] + 2)
    result = {
        "schema": "timp.private.unfunded.chain-refusal.v1",
        "chain_id": 84532,
        "before": before,
        "after": after,
        "channel": baseline["refusal"]["result"]["channel"],
        "proof_digest": baseline["refusal"]["result"]["proof_digest"],
        "baseline_sha256": chain.baseline_digest(baseline),
    }
    monkeypatch.setattr(chain.time, "time", lambda: after["timestamp"] + 2101)

    assert chain.validate_refusal(result, baseline) == result


def test_verify_refusal_rejects_nonzero_or_previously_used_buyer(monkeypatch):
    baseline = _valid(monkeypatch)
    before = _checkpoint(900, baseline["started"] - 2)
    after = _checkpoint(920, baseline["finished"] + 2)
    monkeypatch.setattr(chain, "checkpoint", lambda: after)
    _stub_canonical_reads(monkeypatch, (before, after))
    monkeypatch.setattr(
        chain, "_observe_at",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            ValueError("nonzero buyer state")),
    )

    with pytest.raises(ValueError, match="unfunded chain evidence invalid"):
        chain.verify_refusal(before, baseline)


def test_verify_refusal_rejects_a_populated_channel(monkeypatch):
    baseline = _valid(monkeypatch)
    before = _checkpoint(900, baseline["started"] - 2)
    after = _checkpoint(920, baseline["finished"] + 2)
    monkeypatch.setattr(chain, "checkpoint", lambda: after)
    _stub_canonical_reads(monkeypatch, (before, after))
    populated = _empty_channel()
    populated["deposited"] = 1
    monkeypatch.setattr(
        chain, "_observe_at",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            ValueError("populated channel")),
    )

    with pytest.raises(ValueError, match="unfunded chain evidence invalid"):
        chain.verify_refusal(before, baseline)


class _Call:
    def __init__(self, value):
        self.value = value

    def call(self, *, block_identifier):
        assert block_identifier == 920
        return self.value


def test_observe_at_uses_historical_block_for_all_unused_state_checks():
    buyer = "0x1111111111111111111111111111111111111111"
    class Eth:
        def get_balance(self, buyer, *, block_identifier):
            assert buyer == "0x1111111111111111111111111111111111111111"
            return 0

        def get_transaction_count(self, buyer, *, block_identifier):
            assert buyer == "0x1111111111111111111111111111111111111111"
            return 0

    class Functions:
        def balanceOf(self, buyer):
            assert buyer == "0x1111111111111111111111111111111111111111"
            return _Call(0)

        def state(self, channel):
            assert channel == bytes.fromhex("ab" * 32)
            return _Call(_empty_channel())

    class Contract:
        functions = Functions()

    class Token:
        functions = Functions()

    class Web3Stub:
        eth = Eth()

    assert chain._observe_at(
        920, buyer, "ab" * 32,
        w3=Web3Stub(), contract=Contract(), token=Token(),
    )[:2] == (0, 0)


@pytest.mark.parametrize("native,nonce,token_balance,state", [
    (1, 0, 0, _empty_channel()),
    (0, 1, 0, _empty_channel()),
    (0, 0, 1, _empty_channel()),
    (0, 0, 0, {**_empty_channel(), "closed": True}),
    (0, 0, 0, {**_empty_channel(), "unexpected": 0}),
    (0, 0, 0, {**_empty_channel(), "terms": {
        **_empty_channel()["terms"], "unexpected": 0}}),
])
def test_observe_at_fails_closed_on_any_used_buyer_or_channel(
        native, nonce, token_balance, state):
    class Eth:
        def get_balance(self, *_args, **_kwargs):
            return native

        def get_transaction_count(self, *_args, **_kwargs):
            return nonce

    class Functions:
        def balanceOf(self, _buyer):
            return _Call(token_balance)

        def state(self, _channel):
            return _Call(state)

    class Contract:
        functions = Functions()

    class Token:
        functions = Functions()

    class Web3Stub:
        eth = Eth()

    with pytest.raises(ValueError, match="unfunded chain evidence invalid"):
        chain._observe_at(
            920, "0x1111111111111111111111111111111111111111", "ab" * 32,
            w3=Web3Stub(), contract=Contract(), token=Token(),
        )


@pytest.mark.parametrize("field,bad_value", [
    ("native", False), ("native", 0.5), ("nonce", True),
    ("nonce", 0.9), ("token", False), ("token", 0.5),
])
def test_observe_at_rejects_non_integer_rpc_values(field, bad_value):
    class Eth:
        def get_balance(self, *_args, **_kwargs):
            return bad_value if field == "native" else 0

        def get_transaction_count(self, *_args, **_kwargs):
            return bad_value if field == "nonce" else 0

    class Functions:
        def balanceOf(self, _buyer):
            return _Call(bad_value if field == "token" else 0)

        def state(self, _channel):
            return _Call(_empty_channel())

    class Contract:
        functions = Functions()

    class Token:
        functions = Functions()

    class Web3Stub:
        eth = Eth()

    with pytest.raises(ValueError, match="unfunded chain evidence invalid"):
        chain._observe_at(
            920, "0x1111111111111111111111111111111111111111", "ab" * 32,
            w3=Web3Stub(), contract=Contract(), token=Token(),
        )


@pytest.mark.parametrize("number,timestamp", [(920.5, 100), (920, 100.25),
                                               (True, 100), (920, False)])
def test_block_reference_rejects_non_integer_rpc_identifiers(number, timestamp):
    class Block:
        hash = bytes.fromhex("ab" * 32)

    class Eth:
        def get_block(self, _number):
            block = Block()
            block.number = number
            block.timestamp = timestamp
            return block

    class Web3Stub:
        eth = Eth()

    with pytest.raises(ValueError, match="unfunded chain evidence invalid"):
        chain._block_ref(Web3Stub(), 920)


def test_verify_refusal_rejects_a_block_reorganization(monkeypatch):
    baseline = _valid(monkeypatch)
    before = _checkpoint(900, baseline["started"] - 2)
    after = _checkpoint(920, baseline["finished"] + 2)
    monkeypatch.setattr(chain, "checkpoint", lambda: after)
    sentinel = object()
    monkeypatch.setattr(chain, "_connect", lambda: (sentinel, sentinel, sentinel))
    calls = {}

    def block_ref(_w3, number):
        calls[number] = calls.get(number, 0) + 1
        ref = before if number == before["block"] else after
        if number == after["block"] and calls[number] > 1:
            ref = {**ref, "block_hash": "0x" + "ff" * 32}
        return ref

    monkeypatch.setattr(chain, "_block_ref", block_ref)
    monkeypatch.setattr(chain, "_observe_at", lambda *_args, **_kwargs: None)

    with pytest.raises(ValueError, match="unfunded chain evidence invalid"):
        chain.verify_refusal(before, baseline)


def test_live_verify_refuses_a_stale_preboot_checkpoint(monkeypatch):
    baseline = _valid(monkeypatch)
    before = _checkpoint(900, baseline["started"] - 2)
    after = _checkpoint(920, baseline["finished"] + 2)
    monkeypatch.setattr(chain, "checkpoint", lambda: after)
    monkeypatch.setattr(chain.time, "time", lambda: before["timestamp"] + 2101)

    with pytest.raises(ValueError, match="unfunded chain evidence invalid"):
        chain.verify_refusal(before, baseline)
