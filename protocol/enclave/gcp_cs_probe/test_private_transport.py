"""Framing and per-job stream integrity tests. No cloud or chain access."""
import io
import base64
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


def test_private_order_uses_fixed_padded_sealed_frame_and_rejects_bad_frames():
    from nacl.public import SealedBox
    from private_transport import (PRIVATE_ORDER_PLAINTEXT_BYTES, open_private_order,
                                   seal_private_order, validate_private_ciphertext)
    from qwen_link import encode

    reader = Reader.generate()
    payload = {"chat": {"messages": [{"role": "user", "content": "synthetic"}], "tools": []},
               "salt": "ab" * 32}
    frame = seal_private_order(payload, bytes(reader.public_key).hex())
    ciphertext = validate_private_ciphertext(frame, "sealed")
    assert len(ciphertext) == PRIVATE_ORDER_PLAINTEXT_BYTES + 48
    assert len(encode(frame)) == 65533
    assert open_private_order(frame, reader) == payload

    padded = SealedBox(reader).decrypt(ciphertext)
    assert len(padded) == PRIVATE_ORDER_PLAINTEXT_BYTES
    plain = encode(payload)
    assert padded.startswith(plain) and padded[len(plain):] == b"\x00" * (len(padded) - len(plain))
    assert b"\x00" not in plain and plain.endswith(b"}")
    from qwen_buyer import seal as legacy_seal
    with pytest.raises(ValueError):
        open_private_order(legacy_seal(payload, bytes(reader.public_key).hex()), reader)

    altered = bytearray(ciphertext)
    altered[100] ^= 1
    bad_auth = {"sealed": base64.b64encode(altered).decode("ascii")}
    with pytest.raises(CryptoError):
        open_private_order(bad_auth, reader)
    for bad in ({"sealed": frame["sealed"][:-4]}, {"sealed": "!" * len(frame["sealed"])},
                {"sealed": frame["sealed"], "extra": True}):
        with pytest.raises(ValueError):
            validate_private_ciphertext(bad, "sealed")
    malformed = plain + b"\x00X" + b"\x00" * (PRIVATE_ORDER_PLAINTEXT_BYTES - len(plain) - 2)
    malformed_frame = {"sealed": base64.b64encode(SealedBox(reader.public_key).encrypt(malformed)).decode("ascii")}
    with pytest.raises(ValueError):
        open_private_order(malformed_frame, reader)
    too_large = {"prompt": "x" * PRIVATE_ORDER_PLAINTEXT_BYTES}
    with pytest.raises(ValueError):
        seal_private_order(too_large, bytes(reader.public_key).hex())


def test_delta_padding_unicode_boundaries_and_splitting():
    from nacl.public import SealedBox
    from private_transport import (PRIVATE_DELTA_PLAINTEXT_BYTES, encrypt_delta,
                                   split_delta_text, validate_private_ciphertext)

    key, reader = PrivateKey(), Reader.generate()
    job = bytes(range(32))
    signer = address_from_privkey(key)
    from qwen_link import encode
    overhead = len(encode({"job": job.hex(), "index": 0, "text": ""}))
    boundary = "x" * (PRIVATE_DELTA_PLAINTEXT_BYTES - 65 - overhead)
    one = encrypt_delta(job, 0, boundary, bytes(reader.public_key), key)
    ciphertext = validate_private_ciphertext(one, "delta")
    padded = SealedBox(reader).decrypt(ciphertext)
    assert len(padded) == PRIVATE_DELTA_PLAINTEXT_BYTES
    assert decrypt_delta(one, job, 0, reader, signer) == boundary
    assert len(split_delta_text(boundary, job, 0)) == 1
    assert len(split_delta_text(boundary + "x", job, 0)) == 2

    unicode_text = "é🧪\u0000" * 1000
    chunks = split_delta_text(unicode_text, job, 7)
    assert len(chunks) > 1
    frames = [encrypt_delta(job, 7 + i, part, bytes(reader.public_key), key)
              for i, part in enumerate(chunks)]
    assert all(len(validate_private_ciphertext(frame, "delta")) == PRIVATE_DELTA_PLAINTEXT_BYTES + 48
               for frame in frames)
    assert "".join(decrypt_delta(frame, job, 7 + i, reader, signer)
                   for i, frame in enumerate(frames)) == unicode_text
    from qwen_link import digest
    from timp.wire import sign_digest
    message = {"job": job.hex(), "index": 0, "text": "bad-padding"}
    signature = sign_digest(key, digest(b"private-delta", message))
    raw = signature + encode(message) + b"\x00X"
    padded = raw + b"\x00" * (PRIVATE_DELTA_PLAINTEXT_BYTES - len(raw))
    malformed = {"delta": base64.b64encode(
        SealedBox(reader.public_key).encrypt(padded)).decode("ascii")}
    with pytest.raises(ValueError, match="padding"):
        decrypt_delta(malformed, job, 0, reader, signer)
    with pytest.raises(ValueError):
        split_delta_text("🙂" * 100_000, job, 0, max_frames=1)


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
