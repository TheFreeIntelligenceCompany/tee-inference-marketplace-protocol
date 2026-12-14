"""Synthetic controller ordering tests; no network or payment service is used."""

from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
from types import SimpleNamespace

from coincurve import PrivateKey
from eth_abi import encode as abi
import pytest

import private_worker as worker
from private_funding import (sign_funding_ack, validate_funding,
                             verify_funding_ack as _verify_funding_ack)
from private_receipt import RATES, SELLER
from qwen_link import digest, encode
from timp.wire import ChannelTerms, address_from_privkey, terms_to_dict


def _run_order(monkeypatch, mode):
    events = []
    meter_key, signer_key = PrivateKey(), PrivateKey()
    buyer = address_from_privkey(PrivateKey())
    terms = ChannelTerms(
        SELLER, address_from_privkey(meter_key),
        bytes(range(32)), 1_900_000_000, RATES,
    )
    valid_request = {
        "funding": "ab" * 32,
        "terms": terms_to_dict(terms),
        "buyer": buyer,
    }
    request = ({**valid_request, "terms": {"unsupported": True}}
               if mode == "invalid_terms" else valid_request)
    sealed = {"sealed": "synthetic-padded-ciphertext"}
    inbound = [sealed, sealed] if mode == "sealed_first" else [request, sealed]
    identity = {"meter": terms.meter, "signer": address_from_privkey(signer_key)}
    evidence, proof = {"evidence": True}, {"proof": True}
    bundle = {"identity": identity, "gpu": evidence, "google": proof}
    proof_ref = digest(b"proof", bundle)
    ack = sign_funding_ack(valid_request, proof_ref, signer_key)
    if mode == "forged_ack":
        ack = {"funded": "00" * 65}

    def checked_funding(value, expected_meter):
        events.append(("validate_funding", value))
        return validate_funding(value, expected_meter)

    def verify_funding_ack(value, canonical, proof_ref, expected_signer):
        events.append(("verify_funding_ack", value))
        return _verify_funding_ack(value, canonical, proof_ref, expected_signer)
    proc = SimpleNamespace(returncode=0)
    src, dst, peer = object(), object(), object()
    server = SimpleNamespace(
        model_path="synthetic-model", der=b"\x01", deliveries=SimpleNamespace(put=lambda _: None),
        broker=None,
    )

    def channel_state(_lease, channel):
        events.append(("broker_funding", channel))
        if mode == "silent_helper":
            raise TimeoutError("silent helper")
        if mode in ("zero_channel", "zero_cleanup"):
            return bytes(416)
        if mode == "zero_wrong_width":
            return bytes(415)
        if mode == "zero_bytearray":
            return bytearray(416)
        amount = 9_999 if mode == "invalid_payment" else 10_000
        return abi(
            ["(address,address,bytes32,uint64,uint32[4],uint8)", "address",
             "uint128", "uint128", "bool"],
            [terms.as_tuple(), buyer, amount, 0, False],
        )

    server.broker = SimpleNamespace(
        available=lambda: True,
        google=lambda _challenge: (events.append(("google",)) or (5, proof)),
        funding=channel_state,
    )

    @contextmanager
    def child(_path, **_kwargs):
        def checkpoint():
            events.append(("checkpoint",))
            return proc
        try:
            yield src, dst, checkpoint
        except BaseException:
            raise
        else:
            events.append(("cleanup",))
            proc.returncode = 1 if mode == "zero_cleanup" else 0
            if mode == "zero_cleanup":
                raise RuntimeError("synthetic child cleanup failure")

    def send(stream, frame):
        if stream is peer:
            events.append(("send_peer", frame))
        elif stream is dst:
            events.append(("send_child", frame))
        else:
            raise AssertionError("unexpected output stream")

    def receive(stream, _limit=None):
        assert stream is peer
        value = inbound.pop(0)
        events.append(("receive_peer", value))
        return value

    def waiting(_src, _seconds, *_args):
        events.append(("child_reply", ack))
        return ack

    def validate_ciphertext(frame, field):
        events.append(("validate_ciphertext", field))
        if field != "sealed" or frame != sealed:
            raise ValueError("invalid private ciphertext frame")

    monkeypatch.setattr(worker, "child", child)
    monkeypatch.setattr(worker, "await_admission", lambda *_: identity)
    monkeypatch.setattr(worker, "gpu_nonce", lambda *_: b"nonce")
    monkeypatch.setattr(worker, "bound_challenge", lambda *_: b"google-challenge")
    monkeypatch.setattr(worker, "send", send)
    monkeypatch.setattr(worker, "receive", receive)
    monkeypatch.setattr(worker, "waiting", waiting)
    monkeypatch.setattr(worker, "validate_private_ciphertext", validate_ciphertext)
    monkeypatch.setattr(worker, "validate_funding", checked_funding)
    monkeypatch.setattr(worker, "verify_funding_ack", verify_funding_ack)
    monkeypatch.setattr(worker, "relay", lambda *_: events.append(("relay",)) or None)
    monkeypatch.setattr("qwen_gpu.collect", lambda *_: evidence)
    worker.order(
        server, peer,
        dict(challenge="ab" * 32, runtime="sha256:" + "cd" * 32,
             transport="padded-v1", max_tokens=32),
    )
    return events, request, sealed, ack


def test_controller_checks_public_funding_and_ack_before_sealed_disclosure(monkeypatch):
    events, request, sealed, ack = _run_order(monkeypatch, "valid")
    kinds = [event[0] for event in events]
    child_public = next(i for i, event in enumerate(events)
                        if event[0] == "send_child" and event[1] == request)
    child_sealed = next(i for i, event in enumerate(events)
                        if event[0] == "send_child" and event[1] == sealed)
    peer_ack = next(i for i, event in enumerate(events)
                    if event[0] == "send_peer" and event[1] == ack)
    broker_reads = [i for i, event in enumerate(events) if event[0] == "broker_funding"]
    assert len(broker_reads) == 1
    assert kinds.index("validate_funding") < broker_reads[0] < child_public < peer_ack < child_sealed
    assert kinds.index("verify_funding_ack") < peer_ack < child_sealed
    assert kinds.count("relay") == 1
    assert not any(event[0] == "broker_funding" and i > child_sealed
                   for i, event in enumerate(events))


@pytest.mark.parametrize("mode", ["sealed_first", "invalid_terms"])
def test_invalid_or_early_private_frame_is_rejected_before_broker_read(monkeypatch, mode):
    events, request, sealed, _ack = _run_order(monkeypatch, mode)
    assert not any(event[0] == "broker_funding" for event in events)
    assert not any(event[0] == "send_child" and event[1] in (request, sealed)
                   for event in events)
    assert not any(event[0] == "relay" for event in events)
    assert any(event == ("send_peer", {"rejected": "funding"}) for event in events)


@pytest.mark.parametrize("mode", ["invalid_payment", "silent_helper"])
def test_unconfirmed_payment_never_reaches_child_or_peer_ack(monkeypatch, mode):
    events, request, sealed, ack = _run_order(monkeypatch, mode)
    assert sum(event[0] == "broker_funding" for event in events) == 1
    assert not any(event[0] == "send_child" and event[1] in (request, sealed)
                   for event in events)
    assert not any(event[0] == "send_peer" and event[1] == ack
                   for event in events)
    assert not any(event[0] == "relay" for event in events)


def test_forged_child_ack_stops_before_buyer_ack_and_sealed_frame(monkeypatch):
    events, request, sealed, ack = _run_order(monkeypatch, "forged_ack")
    assert sum(event[0] == "broker_funding" for event in events) == 1
    assert any(event[0] == "send_child" and event[1] == request for event in events)
    assert not any(event[0] == "send_peer" and event[1] == ack
                   for event in events)
    assert not any(event[0] == "send_child" and event[1] == sealed for event in events)
    assert not any(event[0] == "relay" for event in events)


def test_exact_zero_channel_state_is_rejected_only_after_clean_close(monkeypatch):
    events, request, sealed, ack = _run_order(monkeypatch, "zero_channel")
    child_finish = next(i for i, event in enumerate(events)
                        if event[0] == "send_child" and event[1] == {"probe": "finish"})
    cleanup = next(i for i, event in enumerate(events) if event == ("cleanup",))
    refusal = next(i for i, event in enumerate(events)
                   if event == ("send_peer", {"rejected": "unfunded_channel"}))
    assert events.index(("broker_funding", bytes.fromhex(request["funding"]))) < child_finish
    assert child_finish < cleanup < refusal
    assert not any(event[0] == "send_child" and event[1] in (request, sealed)
                   for event in events)
    assert not any(event[0] == "send_peer" and event[1] == ack for event in events)
    assert not any(event[0] == "relay" for event in events)
    refusals = [event[1] for event in events if event[0] == "send_peer"
                and type(event[1]) is dict and "rejected" in event[1]]
    assert refusals == [{"rejected": "unfunded_channel"}]


@pytest.mark.parametrize("mode", ["invalid_payment", "zero_wrong_width", "zero_bytearray",
                                  "silent_helper", "zero_cleanup"])
def test_only_exact_zero_bytes_can_use_unfunded_channel_refusal(monkeypatch, mode):
    events, _request, sealed, _ack = _run_order(monkeypatch, mode)
    assert not any(event == ("send_peer", {"rejected": "unfunded_channel"})
                   for event in events)
    assert any(event == ("send_peer", {"rejected": "funding"}) for event in events)
    assert not any(event[0] == "send_child" and event[1] == sealed for event in events)


def test_child_rejects_funded_channel_mismatch_before_generation(monkeypatch):
    import private_compute
    import private_engine
    import private_isolation
    from nacl.public import PrivateKey as Reader

    from private_client import authorize
    from private_funding import funding_request, verify_funding_ack
    from private_receipt import Session
    from private_transport import PRIVATE_TRANSPORT_VERSION, receive, seal_private_order, send
    from qwen_link import session

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "timp"))
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "enclave"))
    generated = []

    class Engine:
        def __init__(self, _path):
            pass

        def _warmup(self):
            pass

        def generate_chat(self, chat, _limit, _emit, _cancelled):
            generated.append(chat)
            return {"content": "unexpected", "finish_reason": "stop",
                    "usage": {"uncached": 1, "cached": 0, "visible": 1, "reasoning": 0}}

    monkeypatch.setattr(private_engine, "PrivateEngine", Engine)
    monkeypatch.setattr(private_isolation, "before_warmup", lambda: None)
    monkeypatch.setattr(private_isolation, "install", lambda: None)
    monkeypatch.setattr(private_compute, "check_restrictions", lambda: None)

    with ThreadPoolExecutor(max_workers=1) as executor, ExitStack() as files:
        def pipe():
            read_fd, write_fd = os.pipe()
            return (files.enter_context(os.fdopen(read_fd, "rb", buffering=0)),
                    files.enter_context(os.fdopen(write_fd, "wb", buffering=0)))

        child_in, parent_to_child = pipe()
        parent_from_child, child_out = pipe()

        def run_child():
            try:
                private_compute.run_child(child_in, child_out, "/synthetic-model")
            finally:
                child_out.close()

        future = executor.submit(run_child)
        hello = {"der": "01", "challenge": "ab" * 32,
                 "runtime": "sha256:" + "cd" * 32, "max_tokens": 32,
                 "transport": "padded-v1"}
        send(parent_to_child, hello)
        assert receive(parent_from_child) == {"stage": "warm"}
        identity = receive(parent_from_child)["identity"]
        proof = {"identity": identity, "google": {}, "gpu": {}}
        send(parent_to_child, proof)

        execution = session(proof, session_factory=Session)
        reader, buyer = Reader.generate(), PrivateKey()
        chat = {"messages": [{"role": "user", "content": "synthetic channel mismatch"}],
                "tools": []}
        funding_payload, _, _ = authorize(execution, chat, buyer, reader)
        actual_payload, _, _ = authorize(execution, chat, buyer, reader)
        approved_public = funding_request(funding_payload)
        actual_public = funding_request(actual_payload)
        assert encode(approved_public) != encode(actual_public)
        send(parent_to_child, approved_public)
        acknowledgment = receive(parent_from_child)
        verify_funding_ack(
            acknowledgment, approved_public, digest(b"proof", proof), identity["signer"],
        )
        send(parent_to_child, seal_private_order(actual_payload, identity["box"]))
        with pytest.raises(ValueError, match="funding request differs from approved order"):
            future.result(timeout=5)
        with pytest.raises(EOFError):
            receive(parent_from_child)

    assert generated == []
