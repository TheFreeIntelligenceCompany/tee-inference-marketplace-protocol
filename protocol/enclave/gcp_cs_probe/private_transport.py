"""Length-delimited canonical JSON on TLS or anonymous pipes.

TLS peer authentication happens through appraise_private before disclosure.
Stream frames have a second, end-to-end layer terminating only at the reader.
"""
import base64
import binascii
from datetime import datetime, timedelta, timezone
import json
import os
import re
import ssl

from nacl.public import PrivateKey, PublicKey, SealedBox

from qwen_link import digest, encode
from timp.wire import recover_signer, sign_digest

MAX_FRAME = 3 * 1024 * 1024
SEALED_BOX_OVERHEAD_BYTES = 48
PRIVATE_ORDER_PLAINTEXT_BYTES = 49_092
PRIVATE_ORDER_FRAME_LIMIT = 65_536
PRIVATE_TRANSPORT_VERSION = "padded-v1"
PRIVATE_DELTA_PLAINTEXT_BYTES = 4_096
PRIVATE_DELTA_SIGNATURE_BYTES = 65
PRIVATE_DELTA_MAX_FRAGMENTS = 512
# Private UUID OID. The extension value is a DER OCTET STRING of three SHA-256 digests.
_BOOT_FINGERPRINT_OID = "2.25.275340345035633482625176392504610736686"
_BOOT_FINGERPRINTS = ("P05", "P06", "P07")
_BOOT_FINGERPRINT_BYTES = 32
_BOOT_FINGERPRINT_PAYLOAD_BYTES = 2 + len(_BOOT_FINGERPRINTS) * _BOOT_FINGERPRINT_BYTES
_LOWER_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_PRIVATE_CIPHERTEXT_BYTES = {
    "sealed": PRIVATE_ORDER_PLAINTEXT_BYTES + SEALED_BOX_OVERHEAD_BYTES,
    "delta": PRIVATE_DELTA_PLAINTEXT_BYTES + SEALED_BOX_OVERHEAD_BYTES,
}
_PRIVATE_BASE64_CHARS = {
    field: 4 * ((_PRIVATE_CIPHERTEXT_BYTES[field] + 2) // 3)
    for field in _PRIVATE_CIPHERTEXT_BYTES
}


def validate_private_ciphertext(frame, field):
    """Validate an exact private frame and return its canonical ciphertext bytes."""
    if field not in ("sealed", "delta") or type(frame) is not dict or set(frame) != {field}:
        raise ValueError("invalid private ciphertext frame")
    encoded = frame[field]
    if not isinstance(encoded, str) or len(encoded) != _PRIVATE_BASE64_CHARS[field]:
        raise ValueError("invalid private ciphertext length")
    try:
        ciphertext = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid private ciphertext encoding") from exc
    if (len(ciphertext) != _PRIVATE_CIPHERTEXT_BYTES[field]
            or base64.b64encode(ciphertext).decode("ascii") != encoded):
        raise ValueError("noncanonical private ciphertext")
    return ciphertext


def _padded_private_json(value, size):
    if type(value) is not dict:
        raise ValueError("private order must be a JSON object")
    raw = encode(value)
    if not raw.endswith(b"}") or b"\x00" in raw or len(raw) > size:
        raise ValueError("private order does not fit the padded frame")
    return raw + b"\x00" * (size - len(raw))


def _open_padded_private_json(plaintext, size):
    if not isinstance(plaintext, bytes) or len(plaintext) != size:
        raise ValueError("padded private plaintext has the wrong length")
    raw = plaintext.rstrip(b"\x00")
    if not raw or not raw.endswith(b"}") or b"\x00" in raw:
        raise ValueError("malformed private zero padding")
    try:
        value = decode(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError("malformed padded private JSON") from exc
    if type(value) is not dict:
        raise ValueError("private plaintext must be a JSON object")
    return value


def seal_private_order(payload, box):
    """Seal canonical order JSON at the fixed size used by the private image."""
    try:
        key = bytes.fromhex(box) if isinstance(box, str) else bytes(box)
        if len(key) != 32:
            raise ValueError("invalid worker encryption key")
        plaintext = _padded_private_json(payload, PRIVATE_ORDER_PLAINTEXT_BYTES)
        ciphertext = SealedBox(PublicKey(key)).encrypt(plaintext)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid private order or worker key") from exc
    frame = {"sealed": base64.b64encode(ciphertext).decode("ascii")}
    validate_private_ciphertext(frame, "sealed")
    if len(encode(frame)) > PRIVATE_ORDER_FRAME_LIMIT:
        raise ValueError("padded private order exceeds the fixed frame limit")
    return frame


def open_private_order(frame, box):
    """Authenticate and open exactly one fixed-size private order frame."""
    ciphertext = validate_private_ciphertext(frame, "sealed")
    if not isinstance(box, PrivateKey):
        raise ValueError("invalid private worker key")
    plaintext = SealedBox(box).decrypt(ciphertext)
    return _open_padded_private_json(plaintext, PRIVATE_ORDER_PLAINTEXT_BYTES)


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
    if (not isinstance(text, str) or not isinstance(job, bytes) or len(job) != 32
            or type(index) is not int or not 0 <= index < PRIVATE_DELTA_MAX_FRAGMENTS):
        raise ValueError("invalid delta")
    message = {"job": job.hex(), "index": index, "text": text}
    signature = sign_digest(key, digest(b"private-delta", message))
    plaintext = signature + encode(message)
    if len(plaintext) > PRIVATE_DELTA_PLAINTEXT_BYTES:
        raise ValueError("delta exceeds the fixed private frame size; split it first")
    plaintext += b"\x00" * (PRIVATE_DELTA_PLAINTEXT_BYTES - len(plaintext))
    sealed = SealedBox(PublicKey(reader)).encrypt(plaintext)
    frame = {"delta": base64.b64encode(sealed).decode("ascii")}
    validate_private_ciphertext(frame, "delta")
    return frame


def split_delta_text(text, job, start_index, *, max_frames=PRIVATE_DELTA_MAX_FRAGMENTS):
    """Split Unicode text into signed JSON deltas that each fit one padded box."""
    if (not isinstance(text, str) or not isinstance(job, bytes) or len(job) != 32
            or type(start_index) is not int or not 0 <= start_index < PRIVATE_DELTA_MAX_FRAGMENTS
            or type(max_frames) is not int or not 1 <= max_frames <= PRIVATE_DELTA_MAX_FRAGMENTS):
        raise ValueError("invalid delta split request")
    result = []
    position = 0
    if not text:
        return [""]
    while position < len(text):
        index = start_index + len(result)
        if len(result) >= max_frames or index >= PRIVATE_DELTA_MAX_FRAGMENTS:
            raise ValueError("delta exceeds the private fragment limit")
        low, high, best = position + 1, min(len(text), position + PRIVATE_DELTA_PLAINTEXT_BYTES), position
        while low <= high:
            end = (low + high) // 2
            candidate = {"job": job.hex(), "index": index, "text": text[position:end]}
            if PRIVATE_DELTA_SIGNATURE_BYTES + len(encode(candidate)) <= PRIVATE_DELTA_PLAINTEXT_BYTES:
                best = end
                low = end + 1
            else:
                high = end - 1
        if best == position:
            raise ValueError("one Unicode character exceeds the fixed delta frame")
        result.append(text[position:best])
        position = best
    return result


def decrypt_delta(frame, job, index, reader, signer):
    if (not isinstance(job, bytes) or len(job) != 32 or type(index) is not int
            or not 0 <= index < PRIVATE_DELTA_MAX_FRAGMENTS):
        raise ValueError("invalid delta approval")
    data = SealedBox(reader).decrypt(validate_private_ciphertext(frame, "delta"))
    if len(data) != PRIVATE_DELTA_PLAINTEXT_BYTES:
        raise ValueError("padded delta plaintext has the wrong length")
    signed = data.rstrip(b"\x00")
    if len(signed) < PRIVATE_DELTA_SIGNATURE_BYTES:
        raise ValueError("malformed delta padding")
    signature, raw_body = signed[:PRIVATE_DELTA_SIGNATURE_BYTES], signed[PRIVATE_DELTA_SIGNATURE_BYTES:]
    if not raw_body.endswith(b"}") or b"\x00" in raw_body:
        raise ValueError("malformed delta padding")
    body = decode(raw_body)
    if (set(body) != {"job", "index", "text"} or body["job"] != job.hex()
            or type(body["index"]) is not int or body["index"] != index
            or not isinstance(body["text"], str)
            or recover_signer(digest(b"private-delta", body), signature) != signer):
        raise ValueError("unapproved stream frame")
    return body["text"]


def client_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # There is no public DNS name. Bind the *actual* DER to both attestations.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def validate_boot_fingerprints(fingerprints):
    if type(fingerprints) is not dict or set(fingerprints) != set(_BOOT_FINGERPRINTS):
        raise ValueError("invalid boot fingerprints")
    values = []
    for marker in _BOOT_FINGERPRINTS:
        value = fingerprints[marker]
        if (type(value) is not str or _LOWER_SHA256.fullmatch(value) is None
                or value == "0" * 64):
            raise ValueError("invalid boot fingerprints")
        values.append(value)
    if len(set(values)) != len(_BOOT_FINGERPRINTS):
        raise ValueError("invalid boot fingerprints")
    return {marker: fingerprints[marker] for marker in _BOOT_FINGERPRINTS}


def _boot_fingerprint_extension(fingerprints):
    from cryptography import x509
    from cryptography.x509.oid import ObjectIdentifier

    normalized = validate_boot_fingerprints(fingerprints)
    payload = b"\x04\x60" + b"".join(
        bytes.fromhex(normalized[marker]) for marker in _BOOT_FINGERPRINTS
    )
    return x509.UnrecognizedExtension(ObjectIdentifier(_BOOT_FINGERPRINT_OID), payload)


def read_boot_fingerprints(tls_der: bytes) -> dict[str, str]:
    """Read the strict optional startup fingerprint extension from certificate DER."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import ObjectIdentifier

        if type(tls_der) is not bytes or not tls_der or len(tls_der) > 1_048_576:
            raise ValueError
        cert = x509.load_der_x509_certificate(tls_der)
        oid = ObjectIdentifier(_BOOT_FINGERPRINT_OID)
        matches = [extension for extension in cert.extensions if extension.oid == oid]
        if len(matches) != 1:
            raise ValueError
        extension = matches[0]
        if extension.critical or not isinstance(extension.value, x509.UnrecognizedExtension):
            raise ValueError
        payload = extension.value.value
        if (type(payload) is not bytes or len(payload) != _BOOT_FINGERPRINT_PAYLOAD_BYTES
                or payload[:2] != b"\x04\x60"):
            raise ValueError
        raw = payload[2:]
        fingerprints = {
            marker: raw[index * _BOOT_FINGERPRINT_BYTES:(index + 1) * _BOOT_FINGERPRINT_BYTES].hex()
            for index, marker in enumerate(_BOOT_FINGERPRINTS)
        }
        return validate_boot_fingerprints(fingerprints)
    except Exception:
        raise ValueError("invalid TLS boot fingerprint certificate") from None


def server_context(*, boot_fingerprints=None):
    """Keep the ephemeral TLS key off persistent storage and out of argv."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "timp.invalid")])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1))
               .not_valid_after(now + timedelta(hours=1)))
    if boot_fingerprints is not None:
        extension = _boot_fingerprint_extension(boot_fingerprints)
        builder = builder.add_extension(extension, critical=False)
    cert = builder.sign(key, hashes.SHA256())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    with os.fdopen(os.memfd_create("tls", os.MFD_CLOEXEC), "wb") as f:
        f.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        f.write(cert.public_bytes(ser.Encoding.PEM))
        f.flush()
        ctx.load_cert_chain(f"/proc/self/fd/{f.fileno()}")
    return ctx, cert.public_bytes(ser.Encoding.DER)
