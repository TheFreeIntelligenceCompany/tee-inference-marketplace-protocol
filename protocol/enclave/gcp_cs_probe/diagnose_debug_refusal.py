"""Offline, non-serving check that a signed debug proof is refused by verify.py."""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping


_CHUNK_PREFIX = "TIMP-DEBUG-REFUSAL-V1"
_CHUNK_CHARS = 1024
_MAX_TOKEN_BYTES = 65_536
_MAX_PROOF_BYTES = _MAX_TOKEN_BYTES + 1024
_MAX_CIPHERTEXT_BYTES = _MAX_PROOF_BYTES + 48  # libsodium sealed-box overhead
_MAX_CHUNKS = 88
_CHUNK_RE = re.compile(r"TIMP-DEBUG-REFUSAL-V1:([0-9]{3})/([0-9]{3}):([A-Za-z0-9_-]+)\Z")
_HEX_32_RE = re.compile(r"[0-9a-f]{64}\Z")
_HEX_64_RE = re.compile(r"[0-9a-f]{128}\Z")
_INSTANCE_NAME_RE = re.compile(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_INSTANCE_ID_RE = re.compile(r"(?:0|[1-9][0-9]*)\Z")
_SUPPORT_ATTRIBUTES = frozenset({"EXPERIMENTAL", "USABLE", "STABLE", "LATEST"})
_DEBUG_REFUSAL = "confidential_space_debug_enabled"
_REJECTED = "debug refusal proof rejected"


class _Rejected(Exception):
    pass


def _reject() -> None:
    raise _Rejected()


def _validate_challenge(value: bytes) -> None:
    if type(value) is not bytes or len(value) != 32 or not any(value):
        _reject()


def _validate_box_public_key(value: bytes) -> None:
    if type(value) is not bytes or len(value) != 32 or not any(value):
        _reject()


def _proof_bytes(proof: object) -> bytes:
    if not isinstance(proof, Mapping) or set(proof) != {"token", "public_key", "signature"}:
        _reject()
    token, public_hex, signature_hex = proof.get("token"), proof.get("public_key"), proof.get("signature")
    if (type(token) is not str or not token.isascii() or not token
            or len(token) > _MAX_TOKEN_BYTES
            or type(public_hex) is not str or _HEX_32_RE.fullmatch(public_hex) is None
            or type(signature_hex) is not str or _HEX_64_RE.fullmatch(signature_hex) is None):
        _reject()
    try:
        from qwen_link import encode

        raw = encode(dict(proof))
    except Exception:
        _reject()
    if len(raw) > _MAX_PROOF_BYTES:
        _reject()
    return raw


def _encode_chunks(ciphertext: bytes) -> tuple[str, ...]:
    if type(ciphertext) is not bytes or not 48 < len(ciphertext) <= _MAX_CIPHERTEXT_BYTES:
        _reject()
    encoded = base64.urlsafe_b64encode(ciphertext).rstrip(b"=").decode("ascii")
    pieces = [encoded[offset:offset + _CHUNK_CHARS]
              for offset in range(0, len(encoded), _CHUNK_CHARS)]
    total = len(pieces)
    if not 0 < total <= _MAX_CHUNKS:
        _reject()
    return tuple(f"{_CHUNK_PREFIX}:{index:03d}/{total:03d}:{piece}"
                 for index, piece in enumerate(pieces))


def produce(
    challenge: bytes,
    buyer_box_public_key: bytes,
    *,
    proof_getter=None,
) -> tuple[str, ...]:
    """Fetch one Google proof, seal its canonical bytes, and return bounded chunks."""
    try:
        _validate_challenge(challenge)
        _validate_box_public_key(buyer_box_public_key)
        if proof_getter is None:
            from qwen_worker import google

            proof_getter = google
        if not callable(proof_getter):
            _reject()
        proof = proof_getter(challenge)
        plaintext = _proof_bytes(proof)
        from nacl.public import PublicKey, SealedBox

        ciphertext = SealedBox(PublicKey(buyer_box_public_key)).encrypt(plaintext)
        return _encode_chunks(ciphertext)
    except Exception:
        raise ValueError(_REJECTED) from None


def _ciphertext_from_chunks(chunks: object) -> bytes:
    if type(chunks) not in (list, tuple) or not 0 < len(chunks) <= _MAX_CHUNKS:
        _reject()
    pieces: list[str] = []
    expected_total = len(chunks)
    for index, chunk in enumerate(chunks):
        if type(chunk) is not str or len(chunk) > len(_CHUNK_PREFIX) + 1 + 3 + 1 + 3 + 1 + _CHUNK_CHARS:
            _reject()
        match = _CHUNK_RE.fullmatch(chunk)
        if match is None:
            _reject()
        actual_index, total, payload = match.groups()
        if int(actual_index) != index or int(total) != expected_total or not payload:
            _reject()
        if index < expected_total - 1 and len(payload) != _CHUNK_CHARS:
            _reject()
        if len(payload) > _CHUNK_CHARS:
            _reject()
        pieces.append(payload)
    encoded = "".join(pieces)
    try:
        ciphertext = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except Exception:
        _reject()
    if (base64.urlsafe_b64encode(ciphertext).rstrip(b"=").decode("ascii") != encoded
            or not 48 < len(ciphertext) <= _MAX_CIPHERTEXT_BYTES):
        _reject()
    return ciphertext


def _operator_pins(
    *, expected_project: str, expected_image: str, expected_digest: str,
    expected_instance_name: str, expected_instance_id: str,
) -> None:
    if (type(expected_project) is not str or not expected_project
            or type(expected_instance_name) is not str
            or _INSTANCE_NAME_RE.fullmatch(expected_instance_name) is None
            or type(expected_instance_id) is not str
            or _INSTANCE_ID_RE.fullmatch(expected_instance_id) is None):
        _reject()
    import verify

    verify._validate_expected_image(expected_image, expected_digest)


def _require_claims(
    claims: object,
    *, expected_project: str, expected_image: str, expected_digest: str,
    expected_instance_name: str, expected_instance_id: str,
) -> None:
    if not isinstance(claims, Mapping):
        _reject()
    if (claims.get("swname") != "CONFIDENTIAL_SPACE"
            or claims.get("dbgstat") != "enabled"
            or claims.get("secboot") is not True
            or claims.get("hwmodel") != "GCP_INTEL_TDX"):
        _reject()
    submods = claims.get("submods")
    if not isinstance(submods, Mapping):
        _reject()
    cs = submods.get("confidential_space")
    gce = submods.get("gce")
    container = submods.get("container")
    gpu_claim = submods.get("nvidia_gpu")
    if not isinstance(cs, Mapping) or not isinstance(gce, Mapping):
        _reject()
    attributes = cs.get("support_attributes")
    # Debug images can omit support attributes; when present the claim still
    # must use the documented type and enumeration.
    if ("support_attributes" in cs and
            (not isinstance(attributes, list)
             or any(type(item) is not str or item not in _SUPPORT_ATTRIBUTES for item in attributes))):
        _reject()
    if (gce.get("project_id") != expected_project
            or gce.get("instance_name") != expected_instance_name
            or gce.get("instance_id") != expected_instance_id):
        _reject()
    if not isinstance(container, Mapping):
        _reject()
    if (container.get("image_digest") != expected_digest
            or container.get("image_reference") != expected_image):
        _reject()
    import verify

    if (verify._nonempty_override(container.get("cmd_override"))
            or verify._nonempty_override(container.get("env_override"))):
        _reject()
    if not isinstance(gpu_claim, Mapping):
        _reject()
    gpus = gpu_claim.get("gpus")
    if (gpu_claim.get("cc_mode") != "ON" or gpu_claim.get("cc_feature") != "SPT"
            or not isinstance(gpus, list) or len(gpus) != 1
            or not isinstance(gpus[0], Mapping)
            or gpus[0].get("hwmodel") != "GCP_NVIDIA_H100"):
        _reject()


def appraise_refusal(
    chunks: object,
    buyer_private_key,
    challenge: bytes,
    *,
    expected_project: str,
    expected_image: str,
    expected_digest: str,
    expected_instance_name: str,
    expected_instance_id: str,
    jwks: Mapping[str, object],
    now: int | None = None,
) -> str:
    """Return only the expected debug refusal, never an approval or proof data."""
    try:
        _validate_challenge(challenge)
        _operator_pins(
            expected_project=expected_project, expected_image=expected_image,
            expected_digest=expected_digest, expected_instance_name=expected_instance_name,
            expected_instance_id=expected_instance_id,
        )
        from nacl.public import PrivateKey, SealedBox

        if type(buyer_private_key) is not PrivateKey or len(bytes(buyer_private_key)) != 32:
            _reject()
        ciphertext = _ciphertext_from_chunks(chunks)
        plaintext = SealedBox(buyer_private_key).decrypt(ciphertext)
        if len(plaintext) > _MAX_PROOF_BYTES:
            _reject()
        import verify
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from qwen_link import encode

        proof = verify._parse_json(plaintext)
        if not isinstance(proof, Mapping) or set(proof) != {"token", "public_key", "signature"}:
            _reject()
        if encode(dict(proof)) != plaintext:
            _reject()
        token, public_hex, signature_hex = proof.get("token"), proof.get("public_key"), proof.get("signature")
        if (type(token) is not str or not token.isascii() or not token
                or len(token) > _MAX_TOKEN_BYTES
                or type(public_hex) is not str or _HEX_32_RE.fullmatch(public_hex) is None
                or type(signature_hex) is not str or _HEX_64_RE.fullmatch(signature_hex) is None):
            _reject()
        public_key = bytes.fromhex(public_hex)
        signature = bytes.fromhex(signature_hex)
        claims = verify.verify_google_token(token, jwks=jwks, now=now)
        expected_nonce = verify.derive_nonce(challenge, public_key).hex()
        if verify._expected_nonce_claim(claims) != expected_nonce:
            _reject()
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, token.encode("ascii"))
        except (InvalidSignature, ValueError):
            _reject()
        _require_claims(
            claims, expected_project=expected_project, expected_image=expected_image,
            expected_digest=expected_digest, expected_instance_name=expected_instance_name,
            expected_instance_id=expected_instance_id,
        )
        try:
            verify.verify_proof(
                proof, challenge=challenge, expected_project=expected_project,
                expected_image=expected_image, expected_digest=expected_digest,
                jwks=jwks, now=now,
            )
        except verify.VerificationError as refusal:
            if refusal.reason != _DEBUG_REFUSAL:
                _reject()
            return _DEBUG_REFUSAL
        _reject()
    except Exception:
        raise ValueError(_REJECTED) from None
