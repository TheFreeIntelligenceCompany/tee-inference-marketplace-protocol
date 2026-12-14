"""Restart-bound identity and stale sealed-request regression (synthetic only)."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path

import pytest
from coincurve import PrivateKey
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as Reader

import private_compute
import private_engine
import private_isolation
from private_client import authorize
from private_funding import funding_request, verify_funding_ack
from private_receipt import Session
from private_transport import PRIVATE_TRANSPORT_VERSION, receive, seal_private_order, send
from qwen_link import digest, session


def test_restart_requires_fresh_identity_and_rejects_stale_request(monkeypatch):
    """Same model across warmups does not make an old proof/request reusable."""
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "timp"))
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "enclave"))
    events = []
    generations = []
    warmups = 0

    class Engine:
        def __init__(self, path):
            events.append("warm")

        def _warmup(self):
            events.append("confined-warmup")

        def generate_chat(self, chat, cap, emit, cancelled):
            generations.append(chat)
            raise AssertionError("stale request reached generation")

    monkeypatch.setattr(private_engine, "PrivateEngine", Engine)
    monkeypatch.setattr(private_isolation, "before_warmup", lambda: None)
    monkeypatch.setattr(private_isolation, "install", lambda: None)
    monkeypatch.setattr(private_compute, "check_restrictions", lambda: None)

    class Child:
        def __init__(self, executor, files):
            nonlocal warmups
            warmups += 1
            self.files = files
            self.incoming, self.parent_send = self._pipe()
            self.parent_receive, self.outgoing = self._pipe()

            def run():
                with self.outgoing:
                    private_compute.run_child(self.incoming, self.outgoing, "/synthetic")

            self.future = executor.submit(run)
            send(self.parent_send, {
                "der": "01",
                "challenge": f"{warmups:02x}" * 32,
                "runtime": "sha256:" + "cd" * 32,
                "max_tokens": 32,
                "transport": PRIVATE_TRANSPORT_VERSION,
            })
            assert receive(self.parent_receive) == {"stage": "warm"}
            self.identity = receive(self.parent_receive)["identity"]

        def _pipe(self):
            read_fd, write_fd = os.pipe()
            return (
                self.files.enter_context(os.fdopen(read_fd, "rb", buffering=0)),
                self.files.enter_context(os.fdopen(write_fd, "wb", buffering=0)),
            )

        def reject(self, bundle_or_request, error_type, error_match=None):
            send(self.parent_send, bundle_or_request)
            self.parent_send.close()  # A wrongly accepted proof cannot block awaiting a request.
            with pytest.raises(EOFError):
                receive(self.parent_receive)
            with pytest.raises(error_type, match=error_match):
                self.future.result(timeout=5)

    reader = Reader.generate()
    buyer = PrivateKey()
    with ThreadPoolExecutor(max_workers=3) as executor, ExitStack() as files:
        first = Child(executor, files)
        h1 = first.identity
        proof1 = {"identity": h1, "google": {}, "gpu": {}}
        execution1 = session(proof1, session_factory=Session)
        chat = {"messages": [{"role": "user", "content": "synthetic restart check"}], "tools": []}
        stale_payload, _, _ = authorize(execution1, chat, buyer, reader)
        stale_request = seal_private_order(stale_payload, h1["box"])

        # A changed model claim cannot pass the child's exact live identity check.
        changed_model = {**h1, "model": "sha256:" + "ef" * 32}
        first.reject({"identity": changed_model, "google": {}, "gpu": {}},
                     ValueError, "identity mismatch")

        second = Child(executor, files)
        h2 = second.identity
        assert h2["model"] == h1["model"]  # both warmups use the approved model
        assert h2["settings"]["generation"] != h1["settings"]["generation"]
        assert h2["box"] != h1["box"]
        assert h2["meter"] != h1["meter"]
        assert h2["signer"] != h1["signer"]

        # The old simulated proof is not an appraisal for this new execution.
        second.reject(proof1, ValueError, "identity mismatch")

        third = Child(executor, files)
        h3 = third.identity
        assert h3["model"] == h1["model"]
        fresh_proof = {"identity": h3, "google": {}, "gpu": {}}
        send(third.parent_send, fresh_proof)
        # Approve and acknowledge a fresh public channel first. A stale sealed
        # order must then fail at decryption under the new execution key.
        execution3 = session(fresh_proof, session_factory=Session)
        fresh_payload, _, _ = authorize(execution3, chat, buyer, reader)
        public = funding_request(fresh_payload)
        send(third.parent_send, public)
        acknowledgment = receive(third.parent_receive)
        verify_funding_ack(acknowledgment, public, digest(b"proof", fresh_proof), h3["signer"])
        send(third.parent_send, stale_request)
        third.parent_send.close()
        with pytest.raises(EOFError):
            receive(third.parent_receive)
        with pytest.raises(CryptoError):
            third.future.result(timeout=5)

        probe = Child(executor, files)
        send(probe.parent_send, {"identity": probe.identity, "google": {}, "gpu": {}})
        send(probe.parent_send, {"probe": "finish"})
        assert probe.future.result(timeout=5) is None
        with pytest.raises(EOFError):
            receive(probe.parent_receive)

    assert events == ["warm", "confined-warmup"] * 4
    assert generations == []
