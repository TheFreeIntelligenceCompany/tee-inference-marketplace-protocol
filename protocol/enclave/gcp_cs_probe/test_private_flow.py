"""A synthetic engine, real anonymous pipes, stream signatures and v1 encryption."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
import secrets
from pathlib import Path

from coincurve import PrivateKey
from nacl.public import PrivateKey as Reader
import pytest

import private_compute
import private_engine
import private_isolation
from private_client import authorize, finish
from private_receipt import Session
from private_transport import receive, send
from qwen_buyer import seal
from qwen_link import encode, session


@pytest.mark.parametrize("limit", (32, 128))
def test_private_handoff(monkeypatch, limit):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2]/"timp"))
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2]/"enclave"))
    order = []
    canary = secrets.token_hex(15)

    class Engine:
        def __init__(self, path):
            order.append("warmup")

        def _warmup(self):
            order.append("confined-warmup")

        def generate_chat(self, chat, cap, emit, cancelled):
            assert cap == limit and not cancelled()
            assert chat == private_engine.validate_chat(chat, cap)
            assert chat["messages"][0]["content"] == canary
            order.append("infer")
            emit("hello ")
            emit(canary)
            return dict(content="hello "+canary, finish_reason="stop",
                        usage=dict(uncached=20, cached=0, visible=16, reasoning=0))

    monkeypatch.setattr(private_engine, "PrivateEngine", Engine)
    monkeypatch.setattr(private_isolation, "before_warmup", lambda: order.append("accept-deny"))
    monkeypatch.setattr(private_isolation, "install", lambda: order.append("confined"))
    monkeypatch.setattr(private_compute, "check_restrictions", lambda: None)
    reader = Reader.generate()
    with ThreadPoolExecutor(max_workers=1) as executor, ExitStack() as files:
        def pipe():
            r, w = os.pipe()
            return (files.enter_context(os.fdopen(r, "rb", buffering=0)),
                    files.enter_context(os.fdopen(w, "wb", buffering=0)))
        incoming, dst = pipe()
        src, outgoing = pipe()

        def run():
            with outgoing:
                private_compute.run_child(incoming, outgoing, "/fake")
        worker = executor.submit(run)
        send(dst, dict(der="01", challenge="ab"*32, runtime="sha256:"+"cd"*32, max_tokens=limit))
        try:
            assert receive(src) == {"stage": "warm"}
            h = receive(src)["identity"]
        except EOFError:
            worker.result()
            raise
        assert order == ["accept-deny", "warmup", "confined", "confined-warmup"]
        proof = dict(identity=h, google={}, gpu={})
        send(dst, proof)
        execution = session(proof, session_factory=Session)
        chat = {"messages": [{"role": "user", "content": canary}], "tools": []}
        payload, _, _ = authorize(execution, chat, PrivateKey(), reader)
        request = seal(payload, h["box"])
        assert canary.encode() not in encode(request)
        send(dst, request)
        try:
            funding = receive(src)
            assert set(funding) == {"terms", "buyer", "funding"}
            assert canary.encode() not in encode(funding)
            send(dst, {"authorized": True})
            frames = [receive(src) for _ in range(3)]
        finally:
            worker.result(timeout=5)
        assert canary.encode() not in encode(frames)
        assert order == ["accept-deny", "warmup", "confined", "confined-warmup", "infer"]
        record = frames.pop()
        assert set(record) == {"envelope", "buyer", "meter"}
        frames.append({"envelope": record["envelope"]})
        import io
        peer = io.BytesIO()
        for frame in frames:
            send(peer, frame)
        peer.seek(0)
        result, _ = finish(peer, execution, payload, reader)
        assert result["content"] == "hello " + canary
