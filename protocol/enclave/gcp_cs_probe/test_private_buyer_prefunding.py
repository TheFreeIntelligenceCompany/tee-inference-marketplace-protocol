"""Buyer ordering for public funding confirmation before sealed disclosure."""

from copy import deepcopy
import io
from types import SimpleNamespace

from coincurve import PrivateKey
import pytest

import private_client as client
import private_funding as funding
from private_transport import send
from qwen_link import encode
from test_private_client import _purchase_fixture


def _outgoing(monkeypatch):
    frames = []
    real_send = client.send

    def record(peer, frame):
        frames.append(frame)
        real_send(peer, frame)

    monkeypatch.setattr(client, "send", record)
    return frames


def _set_reply(peer, reply):
    peer.ins = io.BytesIO()
    send(peer.ins, reply)
    peer.ins.seek(0)


def test_buyer_sends_public_funding_then_one_bound_ack_then_one_sealed_order(
        tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    frames = _outgoing(monkeypatch)
    observed = []
    observer = SimpleNamespace(observe=observed.append)

    assert client.purchase(
        peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
        action="disconnect", frame_observer=observer,
    ) is None

    expected = funding.validate_funding(
        funding.funding_request(payload), approved[0].meter)
    assert frames[0] == expected
    assert set(frames[0]) == {"funding", "terms", "buyer"}
    assert set(frames[1]) == {"sealed"}
    assert [set(frame) for frame in observed] == [{"sealed"}]
    assert encode(frames[0]).find(payload["chat"]["messages"][-1]["content"].encode()) < 0
    assert chain.opens == 1
    assert len(frames) == 2


@pytest.mark.parametrize("bad_ack", ["malformed", "wrong-signer", "wrong-proof", "replayed-request"])
def test_invalid_fake_or_replayed_funding_ack_never_sends_sealed_order(
        tmp_path, monkeypatch, bad_ack):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    request = funding.validate_funding(
        funding.funding_request(payload), approved[0].meter)
    proof_ref = approved[0].attestation_ref
    signer_key = approved[0]._test_signer_key
    if bad_ack == "malformed":
        reply = {"funded": "a" * 130}
    elif bad_ack == "wrong-signer":
        reply = funding.sign_funding_ack(request, proof_ref, PrivateKey())
    elif bad_ack == "wrong-proof":
        reply = funding.sign_funding_ack(request, b"x" * 32, signer_key)
    else:
        replay = deepcopy(request)
        replay["funding"] = "ab" * 32
        reply = funding.sign_funding_ack(replay, proof_ref, signer_key)
    _set_reply(peer, reply)
    frames = _outgoing(monkeypatch)

    with pytest.raises(ValueError):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")

    assert chain.opens == 1
    assert len(frames) == 1
    assert frames[0] == request


@pytest.mark.parametrize("changed", ["execution-settings", "payload-buyer", "approval-context"])
def test_live_mutation_while_waiting_for_ack_blocks_sealed_disclosure(
        tmp_path, monkeypatch, changed):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    execution = approved[0]
    original_receive = client.receive

    def mutate_after_ack(peer_arg, limit=None):
        reply = original_receive(peer_arg, limit)
        if changed == "execution-settings":
            execution.settings["privacy"]["private_chat"] = False
        elif changed == "payload-buyer":
            payload["buyer"] = funding.SELLER
        else:
            context = execution._buyer_approval_context
            execution._buyer_approval_context = context._replace(runtime="sha256:" + "01" * 32)
        return reply

    monkeypatch.setattr(client, "receive", mutate_after_ack)
    frames = _outgoing(monkeypatch)

    with pytest.raises(ValueError):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")

    assert chain.opens == 1
    assert frames and set(frames[0]) == {"funding", "terms", "buyer"}
    assert all(set(frame) != {"sealed"} for frame in frames)
