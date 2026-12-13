"""Framing and per-job stream integrity tests. No cloud or chain access."""
import io
import json
import os
import socket
import ssl
import threading

import pytest
from coincurve import PrivateKey
from nacl.public import PrivateKey as Reader
from nacl.exceptions import CryptoError
from timp.wire import address_from_privkey

from private_transport import (send, receive, decrypt_delta, encrypt_delta,
                               server_context, client_context)


def test_canonical_roundtrip():
    f = io.BytesIO()
    send(f, {"b": "two", "a": 1})
    send(f, {"next": True})
    f.seek(0)
    assert receive(f) == {"a": 1, "b": "two"}
    assert receive(f) == {"next": True}
    with pytest.raises(EOFError):
        receive(f)


@pytest.mark.parametrize("raw", [b"", b'{"a":1,"a":2}', b'{"x": NaN}', b'[]', b'{} ', b'x'*33])
def test_bad_frame(raw):
    with pytest.raises(ValueError):
        receive(io.BytesIO(len(raw).to_bytes(4, "big") + raw), 32)


def test_truncated_frame():
    with pytest.raises(EOFError):
        receive(io.BytesIO(b"\0\0\0\x05{}"))


def test_only_bound_reader_can_check_delta():
    key, reader = PrivateKey(), Reader.generate()
    job = bytes(range(32))
    frame = encrypt_delta(job, 3, "synthetic-canary", bytes(reader.public_key), key)
    assert "synthetic-canary" not in json.dumps(frame)
    signer = address_from_privkey(key)
    assert decrypt_delta(frame, job, 3, reader, signer) == "synthetic-canary"
    for args in [(job, 2, reader, signer), (os.urandom(32), 3, reader, signer),
                 (job, 3, Reader.generate(), signer), (job, 3, reader, address_from_privkey(PrivateKey()))]:
        with pytest.raises((ValueError, CryptoError)):
            decrypt_delta(frame, *args)


@pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="Linux ephemeral TLS key")
def test_ephemeral_server_pin():
    context, der = server_context()
    assert der != server_context()[1]
    a, b = socket.socketpair()
    def serve():
        with context.wrap_socket(a, server_side=True) as peer:
            send(peer, {"ok": True})
    thread = threading.Thread(target=serve)
    thread.start()
    with client_context().wrap_socket(b) as client:
        assert client.getpeercert(binary_form=True) == der
        assert client.version() == "TLSv1.3"
        assert receive(client) == {"ok": True}
    thread.join(3)
    assert not thread.is_alive()


def test_deposit_bounds():
    from qwen_chain import Chain
    for invalid in (True, 10_000.0, 999, 10_001):
        with pytest.raises(ValueError, match="deposit"):
            Chain.open(None, None, bytes(range(32)), deposit=invalid)
