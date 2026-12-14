"""Narrow serving paths. Fixtures send only synthetic public IDs, never orders."""
import contextlib
import io
import os
import socket
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

import build_private_layer as build
import private_worker as worker
from private_transport import decode

PROOF = dict(token="one.two.three", public_key="ab"*32, signature="cd"*64)
STATE = b"x" * 416
CHALLENGE = b"p" * 32
CHANNEL = b"c" * 32


def test_services_enter_measured_image():
    for name in ("private_broker", "private_fixed_services", "private_serving_filter",
                 "private_service_filter"):
        assert f"opt/timp/{name}.py" in build.SOURCE_ALLOWLIST.values()


def test_funding_sends_only_channel_bytes():
    from test_private_worker import TERMS, BUYER, abi, terms_to_dict

    expected = abi(["(address,address,bytes32,uint64,uint32[4],uint8)", "address",
                    "uint128", "uint128", "bool"], [TERMS.as_tuple(), BUYER, 10000, 0, False])
    assert len(expected) == len(STATE)
    sent = []
    broker = SimpleNamespace(funding=lambda i, ch: sent.append((i, ch)) or expected)
    req = {"funding": CHANNEL.hex(), "terms": terms_to_dict(TERMS), "buyer": BUYER}
    worker.confirm_funding(req, broker, 4)
    assert sent == [(4, CHANNEL)]
    with pytest.raises(ValueError):
        worker.confirm_funding(dict(req, debug="must not leave"), broker, 4)
    assert len(sent) == 1
    broker.funding = lambda *_: STATE
    with pytest.raises(ValueError, match="unfunded"):
        worker.confirm_funding(req, broker, 4)


@pytest.mark.parametrize("where", ["start", "filter", "died"])
def test_no_rehearsal_tls_or_admission_without_egress_controls(monkeypatch, where, capsys):
    events = []
    import private_broker
    private_serving_filter = SimpleNamespace(install_serving_policy=None)
    monkeypatch.setitem(sys.modules, "private_serving_filter", private_serving_filter)

    def fail():
        raise RuntimeError("unexpected sensitive detail")

    @contextlib.contextmanager
    def launch():
        if where == "start":
            fail()
        try:
            yield SimpleNamespace(require_alive=fail if where == "died" else lambda: None)
        finally:
            events.append("reaped")

    def protect(listener):
        assert listener is target.socket
        events.append("filter")
        if where == "filter":
            fail()

    target = SimpleNamespace(socket=object(), server_activate=lambda: events.append("activate"),
                             serve_forever=lambda: events.append("serve"))
    monkeypatch.setitem(sys.modules, "qwen_stage", SimpleNamespace(stage_model=lambda: "/model"))
    monkeypatch.setitem(sys.modules, "private_model_controls", SimpleNamespace(
        run=lambda _: ["M02", "M03", "M04", "M05", "M06", "M07", "M10"]))
    monkeypatch.setattr(worker.os, "getresuid", lambda: (10001,) * 3, raising=False)
    monkeypatch.setattr(private_broker, "launch", launch)
    monkeypatch.setattr(private_serving_filter, "install_serving_policy", protect)
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: events.append("rehearsal"))
    monkeypatch.setattr(worker, "server_context", lambda **kw: events.append("tls"))
    with pytest.raises(SystemExit) as stopped:
        worker.start(target)
    assert stopped.value.code == 75
    assert events == ([] if where == "start" else ["filter", "reaped"])
    assert capsys.readouterr() == ("", "")


def test_launcher_socket_is_the_one_supplied(monkeypatch):
    import qwen_worker
    questions = []

    class Launcher:
        def settimeout(self, seconds):
            assert seconds == 20

        def connect(self, path):
            questions.append(path)

        def sendall(self, data):
            questions.append(data)

        def makefile(self, *args):
            return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\none.two.three")

        def close(self):
            questions.append("closed")

    def no_new_socket(*a, **kw):
        raise AssertionError("unexpected new socket")
    monkeypatch.setattr(socket, "socket", no_new_socket)
    result = qwen_worker.google(CHALLENGE, launcher_socket=Launcher())
    assert result["token"] == PROOF["token"]
    assert questions[0] == "/run/container_launcher/teeserver.sock"
    assert questions[1].startswith(b"POST /v1/token HTTP/1.1\r\n")
    assert decode(questions[2])["audience"] == "https://timp.invalid/gcp-cs-probe/v1"
    assert questions[-1] == "closed"


class FakeServices:
    def __init__(self):
        self.calls = []

    def google(self, lease, challenge):
        self.calls.append(("google", lease, challenge))
        if challenge == b"!"*32:
            raise ValueError("synthetic private detail")
        return PROOF

    def funding(self, lease, channel):
        self.calls.append(("funding", lease, channel))
        return STATE


@contextlib.contextmanager
def exchange(handler):
    import private_broker as b
    child_in, to_child = os.pipe()
    from_child, child_out = os.pipe()
    errors = []
    def run():
        try:
            handler(child_in, child_out)
        except BaseException as exc:
            errors.append(type(exc))
        finally:
            os.close(child_in)
            os.close(child_out)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        with os.fdopen(to_child, "wb", buffering=0) as dst, os.fdopen(from_child, "rb", buffering=0) as src:
            process = SimpleNamespace(stdin=dst, stdout=src, poll=lambda: None if t.is_alive() else 1)
            yield b.Broker(process)
    finally:
        t.join(3)
        assert not t.is_alive() and not errors


def test_two_sessions_cannot_mix_requests_or_use_one_lease_twice():
    import private_broker as b
    services = FakeServices()
    with exchange(lambda src, dst: b.serve(services, src, dst)) as client:
        with pytest.raises(ValueError):
            client.google(CHALLENGE + b"extra")
        with pytest.raises(ValueError):
            client.funding(0, CHANNEL)
        assert not services.calls
        first, proof = client.google(CHALLENGE)
        second, proof2 = client.google(b"d"*32)
        assert (first, second, proof, proof2) == (0, 1, PROOF, PROOF)
        assert client.funding(second, CHANNEL) == STATE
        with pytest.raises(ValueError):
            client.funding(second, CHANNEL)
        assert client.funding(first, CHANNEL) == STATE
        assert services.calls == [("google", 0, CHALLENGE), ("google", 1, b"d"*32),
                                  ("funding", 1, CHANNEL), ("funding", 0, CHANNEL)]


def test_no_network_retry_after_refusal_and_bounded_service_lifetime():
    import private_broker as b
    services = FakeServices()
    with exchange(lambda src, dst: b.serve(services, src, dst)) as client:
        with pytest.raises(ValueError) as exc:
            client.google(b"!" * 32)
        assert "private detail" not in str(exc.value)
        with pytest.raises(ValueError):
            client.funding(0, CHANNEL)
        for i in range(1, 32):
            assert client.google(CHALLENGE) == (i, PROOF)
        with pytest.raises(ValueError):
            client.google(CHALLENGE)
        assert len(services.calls) == 32


@pytest.mark.parametrize("defect", ["eof", "wrong", "short", "wrong_padding", "oversize", "timeout"])
def test_broken_pipe_never_recovers_or_reuses_a_response(defect, monkeypatch):
    import private_broker as b
    monkeypatch.setattr(b, "_DEADLINE", 0.5)
    requests = []
    def corrupt(src, dst):
        os.write(dst, b._READY)
        req = os.read(src, 34)
        requests.append(req)
        if defect == "eof":
            return
        if defect == "timeout":
            assert not os.read(src, 1)
            return
        size = b._PROOF_SIZE
        body = b.encode(PROOF)
        padded = body.ljust(size, b"\x00")
        if defect == "wrong":
            req = req[:-1] + b"z"
        if defect == "wrong_padding":
            padded = padded[:-1] + b"x"
        size_field = size + 1 if defect == "oversize" else len(body)
        frame = req + size_field.to_bytes(4, "big") + padded
        b._write(dst, frame[:-1] if defect == "short" else frame)
    with exchange(corrupt) as client:
        with pytest.raises(ValueError):
            client.google(CHALLENGE)
        with pytest.raises(ValueError):
            client.google(CHALLENGE)
    assert requests == [b"G\x00" + CHALLENGE]


def test_no_fallback_after_broker_death(monkeypatch):
    import private_broker as b
    seen = []
    class Process:
        stdin = io.BytesIO()
        stdout = io.BytesIO()
        def __init__(self, argv, **kw):
            assert argv == [sys.executable, "-I", "-B", "-u", "/opt/timp/private_broker.py"]
            assert kw["close_fds"] and kw["stderr"] == subprocess.DEVNULL
            assert kw["stdin"] == kw["stdout"] == subprocess.PIPE
            assert kw["bufsize"] == 0
            seen.append("spawn")
        def wait(self, timeout):
            return 1
        def poll(self):
            return 1
    monkeypatch.setattr(subprocess, "Popen", Process)
    with pytest.raises(ValueError):
        with b.launch():
            pytest.fail("dead broker admitted")
    assert seen == ["spawn"]
