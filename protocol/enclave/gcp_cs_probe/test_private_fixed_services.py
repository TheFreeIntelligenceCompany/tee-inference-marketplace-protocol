"""Synthetic tests for the fixed services helper; no external traffic."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import private_fixed_services as fixed


CHANNEL = bytes(range(32))
CHALLENGE = bytes(reversed(range(32)))
TOKEN = "a.b.c"
PUBLIC_KEY = "ab" * 32
SIGNATURE = "cd" * 64
STATE = bytes(range(256)) + bytes(range(160))


class FakeSocket:
    def __init__(self, family=socket.AF_INET):
        self.family = family
        self.address = None
        self.timeout = None
        self.closed = False

    def settimeout(self, value):
        self.timeout = value

    def connect(self, address):
        self.address = address

    def close(self):
        self.closed = True

    def fileno(self):
        return 100 + int(self.family)


class FakeTLS:
    def __init__(self, response):
        self.response = response
        self.request = b""
        self.closed = False

    def sendall(self, data):
        self.request = data

    def close(self):
        self.closed = True


class FakeHeaders:
    def __init__(self, values=()):
        self.values = values

    def get_all(self, name, default=None):
        if name.lower() == "content-type":
            return ["application/json"]
        return list(self.values) if name.lower() == "content-length" and self.values else default or []

    def get(self, _name, default=None):
        return default


class FakeResponse:
    spec = {}

    def __init__(self, stream):
        self.stream = stream
        self.status = self.spec.get("status", 200)
        self.msg = FakeHeaders(self.spec.get("content_lengths", ()))

    def begin(self):
        return None

    def read(self, _limit):
        return self.spec["body"]

    def close(self):
        return None


def _services(*, google_fn=None):
    slots = tuple(fixed._Lease(FakeSocket(socket.AF_UNIX), FakeSocket()) for _ in range(fixed.MAX_LEASES))
    service = fixed.FixedServices(slots, "8.8.8.8", object())
    if google_fn is not None:
        return service, google_fn
    return service


def test_prepare_api_limits_and_validation_happen_before_worker(monkeypatch):
    calls = []
    service = _services()
    monkeypatch.setattr(fixed.qwen_worker, "google", lambda *args, **kwargs: calls.append((args, kwargs)))
    for lease in (True, -1, fixed.MAX_LEASES, "0"):
        with pytest.raises(fixed.FixedServiceError, match="^invalid fixed service request$"):
            service.google(lease, CHALLENGE)
    for challenge in (bytearray(CHALLENGE), memoryview(CHALLENGE), b"x" * 31, b"x" * 33):
        with pytest.raises(fixed.FixedServiceError, match="^invalid fixed service request$"):
            service.google(0, challenge)
    with pytest.raises(fixed.FixedServiceError, match="^invalid fixed service request$"):
        service.funding(0, b"x" * 31)
    assert calls == []


def test_google_is_canonical_single_use_and_funding_requires_success(monkeypatch):
    service = _services()
    calls = []

    def google(challenge, *, launcher_socket):
        calls.append((challenge, launcher_socket))
        return {"token": TOKEN, "public_key": PUBLIC_KEY, "signature": SIGNATURE}

    monkeypatch.setattr(fixed.qwen_worker, "google", google)
    result = service.google(2, CHALLENGE)
    assert result == {"token": TOKEN, "public_key": PUBLIC_KEY, "signature": SIGNATURE}
    assert calls == [(CHALLENGE, service._leases[2].launcher)]
    with pytest.raises(fixed.FixedServiceError, match="^fixed service unavailable$"):
        service.google(2, CHALLENGE)
    with pytest.raises(fixed.FixedServiceError, match="^fixed service unavailable$"):
        service.funding(3, CHANNEL)

    monkeypatch.setattr(fixed.FixedServices, "_read_channel_state", lambda self, sock, channel: STATE)
    assert service.funding(2, CHANNEL) == STATE
    with pytest.raises(fixed.FixedServiceError, match="^fixed service unavailable$"):
        service.funding(2, CHANNEL)


@pytest.mark.parametrize("bad_result", [
    {"token": TOKEN, "public_key": PUBLIC_KEY, "signature": SIGNATURE, "extra": "x"},
    {"token": "a.b", "public_key": PUBLIC_KEY, "signature": SIGNATURE},
    {"token": "é.a.b", "public_key": PUBLIC_KEY, "signature": SIGNATURE},
    {"token": TOKEN, "public_key": "AB" * 32, "signature": SIGNATURE},
    {"token": TOKEN, "public_key": PUBLIC_KEY, "signature": "zz" * 64},
])
def test_bad_google_response_is_sanitized_and_consumes_lease(monkeypatch, bad_result):
    service = _services()
    monkeypatch.setattr(fixed.qwen_worker, "google", lambda *_a, **_kw: bad_result)
    with pytest.raises(fixed.FixedServiceError, match="^fixed service unavailable$") as error:
        service.google(0, CHALLENGE)
    assert str(error.value) == "fixed service unavailable"
    assert error.value.__cause__ is None
    with pytest.raises(fixed.FixedServiceError, match="^fixed service unavailable$"):
        service.google(0, CHALLENGE)
    with pytest.raises(fixed.FixedServiceError, match="^fixed service unavailable$"):
        service.funding(0, CHANNEL)


def test_funding_request_pins_target_tls_hostname_and_exact_public_eth_call(monkeypatch):
    service = _services()
    raw_socket = FakeSocket()
    tls = FakeTLS(None)

    class Context:
        def wrap_socket(self, sock, *, server_hostname):
            assert sock is raw_socket
            assert server_hostname == fixed.FUNDING_HOST
            return tls

    service._context = Context()
    reply = {"id": 1, "jsonrpc": "2.0", "result": "0x" + STATE.hex()}
    FakeResponse.spec = {"status": 200, "body": json.dumps(reply, separators=(",", ":")).encode(),
                         "content_lengths": (str(len(json.dumps(reply, separators=(",", ":")).encode())),)}
    monkeypatch.setattr(fixed.http.client, "HTTPResponse", FakeResponse)
    result = service._read_channel_state(raw_socket, CHANNEL)
    assert result == STATE
    assert raw_socket.address == ("8.8.8.8", 443)
    request = tls.request
    headers, body = request.split(b"\r\n\r\n", 1)
    assert headers.startswith(b"POST / HTTP/1.1\r\n")
    assert b"Host: sepolia.base.org\r\n" in headers
    assert b"Proxy" not in headers
    payload = json.loads(body)
    expected_selector = fixed.keccak(text="state(bytes32)")[:4].hex()
    assert payload == {
        "id": 1,
        "jsonrpc": "2.0",
        "method": "eth_call",
        "params": [{"to": fixed.CONTRACT, "data": "0x" + expected_selector + CHANNEL.hex()}, "latest"],
    }
    assert tls.closed


@pytest.mark.parametrize("status,reply,content_lengths", [
    (302, {"id": 1, "jsonrpc": "2.0", "result": "0x" + STATE.hex()}, ()),
    (200, {"id": True, "jsonrpc": "2.0", "result": "0x" + STATE.hex()}, ()),
    (200, {"id": 1, "jsonrpc": "1.0", "result": "0x" + STATE.hex()}, ()),
    (200, {"id": 1, "jsonrpc": "2.0", "result": "0x" + "aa" * 415}, ()),
    (200, {"id": 1, "jsonrpc": "2.0", "result": "0x" + STATE.hex(), "error": {}}, ()),
    (200, {"id": 1, "jsonrpc": "2.0", "result": "0x" + STATE.hex()}, ("1", "1")),
])
def test_malformed_or_redirected_rpc_response_fails_closed(monkeypatch, status, reply, content_lengths):
    service = _services()
    raw_socket = FakeSocket()
    tls = FakeTLS(None)

    class Context:
        def wrap_socket(self, sock, *, server_hostname):
            return tls

    service._context = Context()
    FakeResponse.spec = {"status": status, "body": json.dumps(reply).encode(),
                         "content_lengths": content_lengths}
    monkeypatch.setattr(fixed.http.client, "HTTPResponse", FakeResponse)
    with pytest.raises((ValueError, json.JSONDecodeError)):
        service._read_channel_state(raw_socket, CHANNEL)
    assert tls.closed


def test_funding_attempt_failure_consumes_lease(monkeypatch):
    service = _services()
    monkeypatch.setattr(fixed.qwen_worker, "google", lambda *_a, **_kw: {
        "token": TOKEN, "public_key": PUBLIC_KEY, "signature": SIGNATURE,
    })
    service.google(1, CHALLENGE)
    attempts = []

    def fail(_sock, _channel):
        attempts.append(True)
        raise OSError("private details must not escape")

    monkeypatch.setattr(fixed.FixedServices, "_read_channel_state", lambda self, sock, channel: fail(sock, channel))
    with pytest.raises(fixed.FixedServiceError, match="^fixed service unavailable$") as error:
        service.funding(1, CHANNEL)
    assert "private details" not in str(error.value)
    with pytest.raises(fixed.FixedServiceError, match="^fixed service unavailable$"):
        service.funding(1, CHANNEL)
    assert len(attempts) == 1


def test_oversized_rpc_body_is_rejected(monkeypatch):
    service = _services()
    tls = FakeTLS(None)

    class Context:
        def wrap_socket(self, sock, *, server_hostname):
            return tls

    service._context = Context()
    FakeResponse.spec = {"status": 200, "body": b" " * (fixed.MAX_RPC_RESPONSE + 1)}
    monkeypatch.setattr(fixed.http.client, "HTTPResponse", FakeResponse)
    with pytest.raises(ValueError):
        service._read_channel_state(FakeSocket(), CHANNEL)
    assert tls.closed


def test_prepare_installs_real_audit_hook_in_disposable_subprocess():
    script = textwrap.dedent("""
        import socket
        import ssl
        import sys
        import private_fixed_services as fixed

        class SocketShape:
            def __init__(self, family):
                self.family = family

        original = socket.getaddrinfo
        socket.getaddrinfo = lambda *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))
        ]
        bundle = ssl.get_default_verify_paths().cafile
        if not bundle:
            raise SystemExit("no local CA bundle available for synthetic test")
        fixed.CA_BUNDLE = bundle
        services = fixed.prepare_services()
        socket.getaddrinfo = original
        assert len(services.sockets) == 64 and len({s.fileno() for s in services.sockets}) == 64
        try:
            socket.getaddrinfo("example.invalid", 443)
            raise AssertionError("DNS audit event was allowed")
        except PermissionError:
            pass
        try:
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            raise AssertionError("datagram socket was allowed")
        except PermissionError:
            pass
        try:
            sys.audit("socket.connect", SocketShape(socket.AF_INET), ("127.0.0.1", 443))
            raise AssertionError("wrong connect target was allowed")
        except PermissionError:
            pass
        sys.audit("socket.connect", SocketShape(socket.AF_INET), ("8.8.8.8", 443))
        sys.audit("socket.connect", SocketShape(socket.AF_UNIX), "/run/container_launcher/teeserver.sock")
        for lease in services._leases:
            lease.launcher.close()
            lease.funding.close()
    """).strip()
    result = subprocess.run(
        [sys.executable, "-B", "-c", script], check=False,
        capture_output=True, text=True, timeout=20,
        cwd=Path(fixed.__file__).resolve().parent,
    )
    assert result.returncode == 0, result.stderr or result.stdout


@pytest.mark.parametrize("address", ["224.0.0.1", "239.255.255.250", "8.8.8.8"])
def test_prepare_rejects_multicast_and_missing_audit_hook(monkeypatch, address):
    monkeypatch.setattr(fixed.socket, "getaddrinfo", lambda *a, **kw: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 443))
    ])
    created = []
    def create(family, _kind):
        sock = FakeSocket(family)
        created.append(sock)
        return sock
    monkeypatch.setattr(fixed.socket, "socket", create)
    class TLSContext:
        verify_mode = fixed.ssl.CERT_REQUIRED
        check_hostname = True
    monkeypatch.setattr(fixed.ssl, "create_default_context", lambda *a, **kw: TLSContext())
    monkeypatch.setattr(fixed.sys, "addaudithook", lambda hook: None)
    with pytest.raises(fixed.FixedServiceError, match="^fixed services unavailable$"):
        fixed.prepare_services()
    assert len(created) == (64 if address == "8.8.8.8" else 0)
    assert all(sock.closed for sock in created)


def test_slow_lease_stops_before_pipe_deadline_and_next_lease_survives(monkeypatch):
    import signal
    import time
    import private_broker

    assert 20 < fixed.SERVICE_TIMEOUT < private_broker._DEADLINE
    initial_handler = signal.getsignal(signal.SIGALRM)
    service = _services()
    monkeypatch.setattr(fixed, "SERVICE_TIMEOUT", 0.1)

    def google(challenge, **_kwargs):
        if challenge == CHALLENGE:
            time.sleep(1)
        return {"token": TOKEN, "public_key": PUBLIC_KEY, "signature": SIGNATURE}

    monkeypatch.setattr(fixed.qwen_worker, "google", google)
    with pytest.raises(fixed.FixedServiceError):
        service.google(0, CHALLENGE)
    assert service.google(1, bytes(32))["token"] == TOKEN

    def slow(*_):
        time.sleep(1)
        return STATE

    monkeypatch.setattr(fixed.FixedServices, "_read_channel_state", slow)
    with pytest.raises(fixed.FixedServiceError):
        service.funding(1, CHANNEL)
    assert service.google(2, bytes(32))["token"] == TOKEN
    assert signal.getsignal(signal.SIGALRM) is initial_handler
    assert signal.getitimer(signal.ITIMER_REAL) == (0, 0)
