"""The child keeps model failures and partial answers off its public pipe."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from threading import Event
from pathlib import Path

from coincurve import PrivateKey
from nacl.public import PrivateKey as Reader
import pytest

import private_compute
import private_engine
import private_isolation
from private_client import authorize
from private_funding import funding_request, verify_funding_ack
from private_receipt import Session
from private_transport import (PRIVATE_TRANSPORT_VERSION, decrypt_delta,
                              decode, receive, seal_private_order, send)
from qwen_link import digest, session
from timp.wire import voucher_from_dict


class _ObservedPipe:
    """Capture bytes as the child writes them to its actual outbound pipe."""

    def __init__(self, stream):
        self.stream = stream
        self.data = bytearray()

    def write(self, data):
        written = self.stream.write(data)
        self.data.extend(memoryview(data)[:written])
        return written

    def flush(self):
        return self.stream.flush()

    def close(self):
        return self.stream.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


def _pipe(files):
    read_fd, write_fd = os.pipe()
    return (files.enter_context(os.fdopen(read_fd, "rb", buffering=0)),
            files.enter_context(os.fdopen(write_fd, "wb", buffering=0)))


def _install_synthetic_child(monkeypatch, engine_type, events):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "timp"))
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "enclave"))
    monkeypatch.setattr(private_engine, "PrivateEngine", engine_type)
    monkeypatch.setattr(private_isolation, "before_warmup", lambda: events.append("prewarm-check"))
    monkeypatch.setattr(private_isolation, "install", lambda: events.append("filter"))
    monkeypatch.setattr(private_compute, "check_restrictions", lambda: events.append("self-check"))
    real_keys = private_compute.keys

    def tracked_keys():
        events.append("keys")
        return real_keys()

    monkeypatch.setattr(private_compute, "keys", tracked_keys)


def _start_child(files, executor, prompt):
    child_in, parent_to_child = _pipe(files)
    parent_from_child, child_out = _pipe(files)
    observed = _ObservedPipe(child_out)

    def run():
        with observed:
            private_compute.run_child(child_in, observed, "/synthetic-model")

    future = executor.submit(run)
    hello = dict(der="01", challenge="ab" * 32, runtime="sha256:" + "cd" * 32,
                 max_tokens=128, transport=PRIVATE_TRANSPORT_VERSION)
    send(parent_to_child, hello)
    assert receive(parent_from_child) == {"stage": "warm"}
    identity = receive(parent_from_child)["identity"]
    proof = {"identity": identity, "google": {}, "gpu": {}}
    execution = session(proof, session_factory=Session)
    reader = Reader.generate()
    chat = {"messages": [{"role": "user", "content": prompt}], "tools": []}
    payload, _, _ = authorize(execution, chat, PrivateKey(), reader)
    send(parent_to_child, proof)
    request = seal_private_order(payload, identity["box"])
    assert prompt.encode() not in str(request).encode()
    public = funding_request(payload)
    assert prompt.encode() not in str(public).encode()
    send(parent_to_child, public)
    acknowledgment = receive(parent_from_child)
    verify_funding_ack(acknowledgment, public, digest(b"proof", proof), identity["signer"])
    assert prompt.encode() not in str(acknowledgment).encode()
    send(parent_to_child, request)
    return parent_to_child, parent_from_child, observed, future, execution, payload, reader


def _outbound_frames(raw):
    frames, offset = [], 0
    while offset < len(raw):
        assert len(raw) - offset >= 4
        size = int.from_bytes(raw[offset:offset + 4], "big")
        offset += 4
        assert size > 0 and size <= len(raw) - offset
        frames.append(decode(bytes(raw[offset:offset + size])))
        offset += size
    return frames


def _assert_no_plaintext_or_final(raw, markers):
    frames = _outbound_frames(raw)
    for marker in markers:
        encoded = marker.encode()
        assert encoded not in raw
        assert all(encoded not in repr(frame).encode() for frame in frames)
    assert all("envelope" not in frame for frame in frames)
    return frames


def test_confined_warmup_failure_sends_only_bounded_stage_before_keys(monkeypatch):
    marker = "synthetic-confined-warmup-secret"
    events = []

    class Engine:
        def __init__(self, path):
            events.append("initial-warmup")

        def _warmup(self):
            raise RuntimeError(marker)

    _install_synthetic_child(monkeypatch, Engine, events)
    with ThreadPoolExecutor(max_workers=1) as executor, ExitStack() as files:
        child_in, parent_to_child = _pipe(files)
        parent_from_child, child_out = _pipe(files)
        observed = _ObservedPipe(child_out)

        def run():
            with observed:
                private_compute.run_child(child_in, observed, "/synthetic-model")

        future = executor.submit(run)
        send(parent_to_child, dict(der="01", challenge="ab" * 32,
                                   runtime="sha256:" + "cd" * 32, max_tokens=128,
                                   transport=PRIVATE_TRANSPORT_VERSION))
        frames = [receive(parent_from_child), receive(parent_from_child)]
        assert frames == [{"stage": "warm"}, {"failure": "warmup"}]
        with pytest.raises(RuntimeError, match=marker):
            future.result(timeout=5)
        with pytest.raises(EOFError):
            receive(parent_from_child)
        assert _assert_no_plaintext_or_final(observed.data, [marker]) == frames
    assert events == ["prewarm-check", "initial-warmup", "filter", "self-check"]


def test_model_failure_before_answer_never_sends_error_or_claim(monkeypatch):
    prompt = "synthetic-private-prompt-before-model-error"
    exception = "synthetic-private-model-exception"
    events = []

    class Engine:
        def __init__(self, path):
            events.append("initial-warmup")

        def _warmup(self):
            events.append("confined-warmup")

        def generate_chat(self, chat, cap, emit, cancelled):
            assert cap == 128 and chat["messages"][0]["content"] == prompt
            raise ValueError(exception)

    _install_synthetic_child(monkeypatch, Engine, events)
    with ThreadPoolExecutor(max_workers=1) as executor, ExitStack() as files:
        *pipes, observed, future, _execution, _payload, _reader = _start_child(
            files, executor, prompt)
        parent_from_child = pipes[1]
        with pytest.raises(ValueError, match=exception):
            future.result(timeout=5)
        with pytest.raises(EOFError):
            receive(parent_from_child)
        frames = _assert_no_plaintext_or_final(observed.data, [prompt, exception])
        assert all("failure" not in frame for frame in frames)
    assert events == ["prewarm-check", "initial-warmup", "filter", "self-check",
                      "confined-warmup", "keys"]


@pytest.mark.parametrize("error_type", [MemoryError, TimeoutError])
def test_partial_delta_then_error_is_encrypted_and_never_claimed(monkeypatch, error_type):
    prompt = "synthetic-private-prompt-after-partial"
    partial = "synthetic-private-partial-answer"
    exception = "synthetic-private-error-after-partial"
    events = []

    class Engine:
        def __init__(self, path):
            events.append("initial-warmup")

        def _warmup(self):
            events.append("confined-warmup")

        def generate_chat(self, chat, cap, emit, cancelled):
            assert cap == 128 and chat["messages"][0]["content"] == prompt
            emit(partial)
            raise error_type(exception)

    _install_synthetic_child(monkeypatch, Engine, events)
    with ThreadPoolExecutor(max_workers=1) as executor, ExitStack() as files:
        (_parent_to_child, parent_from_child, observed, future, execution,
         payload, reader) = _start_child(files, executor, prompt)
        delta = receive(parent_from_child)
        assert set(delta) == {"delta"}
        voucher = voucher_from_dict(payload["voucher"])
        assert decrypt_delta(delta, voucher.job, 0, reader, execution.signer) == partial
        with pytest.raises(error_type, match=exception):
            future.result(timeout=5)
        with pytest.raises(EOFError):
            receive(parent_from_child)
        frames = _assert_no_plaintext_or_final(observed.data, [prompt, partial, exception])
        assert [frame for frame in frames if "delta" in frame] == [delta]


def test_cancel_after_encrypted_partial_delta_never_claims(monkeypatch):
    prompt = "synthetic-private-prompt-before-cancel"
    partial = "synthetic-private-partial-before-cancel"
    events = []
    continue_generation = Event()

    class Engine:
        def __init__(self, path):
            events.append("initial-warmup")

        def _warmup(self):
            events.append("confined-warmup")

        def generate_chat(self, chat, cap, emit, cancelled):
            assert cap == 128 and chat["messages"][0]["content"] == prompt
            emit(partial)
            assert continue_generation.wait(timeout=5)
            return dict(content=partial, finish_reason="stop",
                        usage=dict(uncached=20, cached=0, visible=8, reasoning=0))

    _install_synthetic_child(monkeypatch, Engine, events)
    with ThreadPoolExecutor(max_workers=1) as executor, ExitStack() as files:
        (parent_to_child, parent_from_child, observed, future, execution,
         payload, reader) = _start_child(files, executor, prompt)
        delta = receive(parent_from_child)
        assert set(delta) == {"delta"}
        voucher = voucher_from_dict(payload["voucher"])
        assert decrypt_delta(delta, voucher.job, 0, reader, execution.signer) == partial
        send(parent_to_child, {"cancel": True})
        continue_generation.set()
        with pytest.raises(InterruptedError):
            future.result(timeout=5)
        with pytest.raises(EOFError):
            receive(parent_from_child)
        frames = _assert_no_plaintext_or_final(observed.data, [prompt, partial])
        assert [frame for frame in frames if "delta" in frame] == [delta]
