"""Diagnostics return fixed categories only and always refuse an order."""
import socket
import sys

import pytest

import diagnose_private_setup as diagnostic
import private_isolation
import private_engine


@pytest.mark.skipif(sys.platform != "linux", reason="Linux local socket behavior")
def test_socket_description_omits_endpoint(tmp_path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        assert diagnostic.describe_socket(stream.fileno()) == "unbound_stream"
        stream.bind(str(tmp_path / "private"))
        assert diagnostic.describe_socket(stream.fileno()) == "bound_stream"
        stream.listen()
        assert diagnostic.describe_socket(stream.fileno()) == "listener_stream"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as datagram:
        assert diagnostic.describe_socket(datagram.fileno()) == "unbound_dgram"


@pytest.mark.parametrize("mode", [32, 128])
def test_diagnostic_is_never_an_order(monkeypatch, mode):
    calls = []
    monkeypatch.setattr(private_isolation, "note_sockets", lambda phase: None)
    monkeypatch.setattr(private_isolation, "before_warmup", lambda: calls.append("early"))
    monkeypatch.setattr(private_isolation, "install", lambda: calls.append("final"))
    monkeypatch.setattr(diagnostic, "inventory", lambda: [])
    class Engine:
        def __init__(self, path):
            private_isolation.note_sockets("cuda")
            if path == "fail":
                raise RuntimeError("sensitive test endpoint")
        def _warmup(self):
            calls.append("second")
    monkeypatch.setattr(private_engine, "PrivateEngine", Engine)
    assert diagnostic.setup(mode, "fail") == {
        "failure": "setup_diagnostic", "stage": "cuda",
        "result": "RuntimeError_unspecified", "sockets": [],
    }
    calls.clear()
    assert diagnostic.setup(mode, "ok") == {
        "failure": "setup_diagnostic", "stage": "complete", "result": "ok", "sockets": [],
    }
    assert calls == (["early"] if mode == 32 else []) + ["final", "second"]
