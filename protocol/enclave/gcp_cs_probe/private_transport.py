"""Length-delimited canonical JSON on TLS or anonymous pipes.

TLS peer authentication happens through appraise_private before disclosure.
Stream frames have a second, end-to-end layer terminating only at the reader.
"""
import base64
from datetime import datetime, timedelta, timezone
import json
import os
import ssl

from nacl.public import PublicKey, SealedBox

from qwen_link import digest, encode
from timp.wire import recover_signer, sign_digest

MAX_FRAME = 3 * 1024 * 1024


def _read(stream, size):
    data = bytearray()
    while len(data) < size:
        part = stream.read(size - len(data))
        if not part:
            raise EOFError("incomplete frame")
        data.extend(part)
    return bytes(data)


def decode(raw):
    obj = json.loads(raw)
    if not isinstance(obj, dict) or encode(obj) != raw:
        raise ValueError("noncanonical message")
    return obj


def receive(stream, limit=MAX_FRAME):
    size = int.from_bytes(_read(stream, 4), "big")
    if not 0 < size <= limit:
        raise ValueError("frame length")
    return decode(_read(stream, size))


def send(stream, obj):
    raw = encode(obj)
    if not isinstance(obj, dict) or len(raw) > MAX_FRAME:
        raise ValueError("invalid frame")
    packet = len(raw).to_bytes(4, "big") + raw
    if hasattr(stream, "sendall"):
        stream.sendall(packet)
    else:
        view = memoryview(packet)
        while view:
            written = stream.write(view)
            if not written:
                raise EOFError("write failed")
            view = view[written:]
        stream.flush()


def encrypt_delta(job, index, text, reader, key):
    if not isinstance(text, str) or len(job) != 32:
        raise ValueError("invalid delta")
    message = {"job": job.hex(), "index": index, "text": text}
    signature = sign_digest(key, digest(b"private-delta", message))
    sealed = SealedBox(PublicKey(reader)).encrypt(signature + encode(message))
    return {"delta": base64.b64encode(sealed).decode("ascii")}


def decrypt_delta(frame, job, index, reader, signer):
    if set(frame) != {"delta"}:
        raise ValueError("invalid stream frame")
    data = SealedBox(reader).decrypt(base64.b64decode(frame["delta"], validate=True))
    body = decode(data[65:])
    if (set(body) != {"job", "index", "text"} or body["job"] != job.hex()
            or type(body["index"]) is not int or body["index"] != index
            or not isinstance(body["text"], str)
            or recover_signer(digest(b"private-delta", body), data[:65]) != signer):
        raise ValueError("unapproved stream frame")
    return body["text"]


def client_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # There is no public DNS name. Bind the *actual* DER to both attestations.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def server_context():
    """Keep the ephemeral TLS key off persistent storage and out of argv."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "timp.invalid")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1)).sign(key, hashes.SHA256()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    with os.fdopen(os.memfd_create("tls", os.MFD_CLOEXEC), "wb") as f:
        f.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        f.write(cert.public_bytes(ser.Encoding.PEM))
        f.flush()
        ctx.load_cert_chain(f"/proc/self/fd/{f.fileno()}")
    return ctx, cert.public_bytes(ser.Encoding.DER)
