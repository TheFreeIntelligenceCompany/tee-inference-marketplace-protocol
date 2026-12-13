"""Verify a synthetic Google Confidential Space H100 probe response.

This buyer checks the Google-signed workload claims and a challenge-bound
Ed25519 signature. It does not verify Intel/NVIDIA quote collateral or prove
that a model request ran on the attested GPU.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import secrets
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


GOOGLE_ISSUER = "https://confidentialcomputing.googleapis.com"
GOOGLE_JWKS_URL = (
    "https://www.googleapis.com/service_accounts/v1/metadata/jwk/"
    "signer@confidentialspace-sign.iam.gserviceaccount.com"
)
EXPECTED_AUDIENCE = "https://timp.invalid/gcp-cs-probe/v1"
PROBE_PREFIX = b"TIMP-CS-PROBE-V1\x00"
PROBE_HOST = "127.0.0.1"
PROBE_PORT = 23491
MAX_JWKS_BYTES = 1_048_576
MAX_TOKEN_BYTES = 65_536
MAX_RESPONSE_BYTES = MAX_TOKEN_BYTES + 1024
CLOCK_SKEW_SECONDS = 30
MAX_TOKEN_AGE_SECONDS = 300
MAX_TOKEN_LIFETIME_SECONDS = 3600

_HEX_32_RE = re.compile(r"[0-9a-f]{64}\Z")
_IMAGE_RE = re.compile(
    r"[a-z0-9]+(?:[.-][a-z0-9]+)*\.[a-z]{2,}"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+@sha256:[0-9a-f]{64}\Z"
)
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+\Z")


class VerificationError(Exception):
    """A sanitized, non-sensitive reason that verification was rejected."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def derive_nonce(challenge: bytes, public_key: bytes) -> bytes:
    """Return SHA256(prefix || raw challenge || raw Ed25519 public key)."""
    if not isinstance(challenge, bytes) or len(challenge) != 32:
        raise VerificationError("invalid_challenge")
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise VerificationError("invalid_public_key")
    return hashlib.sha256(PROBE_PREFIX + challenge + public_key).digest()


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise VerificationError("malformed_json")
        result[key] = value
    return result


def _reject_json_constant(_: str) -> None:
    raise VerificationError("malformed_json")


def _b64url_decode(value: Any) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        raise VerificationError("malformed_token")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception:
        raise VerificationError("malformed_token") from None


def _parse_jwt(token: Any) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    if not isinstance(token, str) or len(token.encode("utf-8", "ignore")) > MAX_TOKEN_BYTES:
        raise VerificationError("malformed_token")
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise VerificationError("malformed_token")
        encoded_header, encoded_claims, encoded_signature = parts
        header_obj = _parse_json(_b64url_decode(encoded_header))
        claims_obj = _parse_json(_b64url_decode(encoded_claims))
        signature = _b64url_decode(encoded_signature)
        if not isinstance(header_obj, dict) or not isinstance(claims_obj, dict):
            raise VerificationError("malformed_token")
        signed = f"{encoded_header}.{encoded_claims}".encode("ascii")
        return header_obj, claims_obj, signed, signature
    except VerificationError:
        raise
    except Exception:
        raise VerificationError("malformed_token") from None


def _google_rsa_key(header: Mapping[str, Any], jwks: Mapping[str, Any]) -> rsa.RSAPublicKey:
    if set(header) - {"alg", "kid", "typ"}:
        raise VerificationError("unsupported_token_header")
    if header.get("alg") != "RS256" or ("typ" in header and header.get("typ") != "JWT"):
        raise VerificationError("unsupported_token_algorithm")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise VerificationError("unknown_google_signing_key")
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        raise VerificationError("google_jwks_unavailable")
    matching = [entry for entry in keys if isinstance(entry, Mapping) and entry.get("kid") == kid]
    if len(matching) != 1:
        raise VerificationError("unknown_google_signing_key")
    entry = matching[0]
    if (
        entry.get("kty") != "RSA"
        or entry.get("alg", "RS256") != "RS256"
        or entry.get("use", "sig") != "sig"
        or ("key_ops" in entry and (not isinstance(entry["key_ops"], list) or "verify" not in entry["key_ops"]))
    ):
        raise VerificationError("invalid_google_signing_key")
    try:
        modulus = int.from_bytes(_b64url_decode(entry.get("n")), "big")
        exponent = int.from_bytes(_b64url_decode(entry.get("e")), "big")
        public_key = rsa.RSAPublicNumbers(exponent, modulus).public_key()
        if public_key.key_size < 2048:
            raise VerificationError("invalid_google_signing_key")
        return public_key
    except VerificationError:
        raise
    except Exception:
        raise VerificationError("invalid_google_signing_key") from None


def verify_google_token(
    token: str,
    *,
    jwks: Mapping[str, Any],
    now: int | None = None,
) -> dict[str, Any]:
    """Validate Google RS256 signature and OIDC identity/freshness claims."""
    header, claims, signed, signature = _parse_jwt(token)
    public_key = _google_rsa_key(header, jwks)
    try:
        public_key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError):
        raise VerificationError("invalid_google_token_signature") from None

    current_time = int(time.time()) if now is None else int(now)
    if claims.get("iss") != GOOGLE_ISSUER:
        raise VerificationError("google_issuer_mismatch")
    if claims.get("aud") != EXPECTED_AUDIENCE:
        raise VerificationError("google_audience_mismatch")
    issued_at = claims.get("iat")
    expires_at = claims.get("exp")
    if (
        isinstance(issued_at, bool)
        or not isinstance(issued_at, int)
        or isinstance(expires_at, bool)
        or not isinstance(expires_at, int)
    ):
        raise VerificationError("invalid_token_time")
    if issued_at > current_time + CLOCK_SKEW_SECONDS:
        raise VerificationError("token_issued_in_future")
    if issued_at < current_time - MAX_TOKEN_AGE_SECONDS:
        raise VerificationError("token_too_old")
    if expires_at <= current_time or expires_at <= issued_at:
        raise VerificationError("token_expired")
    if expires_at - issued_at > MAX_TOKEN_LIFETIME_SECONDS:
        raise VerificationError("token_lifetime_too_long")
    not_before = claims.get("nbf")
    if not_before is not None:
        if isinstance(not_before, bool) or not isinstance(not_before, int):
            raise VerificationError("invalid_token_time")
        if not_before > current_time + CLOCK_SKEW_SECONDS:
            raise VerificationError("token_not_yet_valid")
    return claims


def _expected_nonce_claim(claims: Mapping[str, Any]) -> str:
    value = claims.get("eat_nonce")
    if isinstance(value, str):
        return value
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], str):
        return value[0]
    raise VerificationError("nonce_missing_or_multiple")


def _nonempty_override(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, (dict, list, tuple, str)):
        return len(value) != 0
    return True


def _claim_object(parent: Mapping[str, Any], key: str, reason: str) -> Mapping[str, Any]:
    value = parent.get(key)
    if not isinstance(value, Mapping):
        raise VerificationError(reason)
    return value


def _validate_expected_image(expected_image: str, expected_digest: str) -> None:
    if not isinstance(expected_digest, str) or not _HEX_32_RE.fullmatch(expected_digest.removeprefix("sha256:")):
        raise VerificationError("invalid_expected_digest")
    if not expected_digest.startswith("sha256:"):
        raise VerificationError("invalid_expected_digest")
    if not isinstance(expected_image, str) or not _IMAGE_RE.fullmatch(expected_image):
        raise VerificationError("invalid_expected_image")
    if not expected_image.endswith("@" + expected_digest):
        raise VerificationError("image_digest_argument_mismatch")


def _validate_claims(
    claims: Mapping[str, Any],
    *,
    expected_project: str,
    expected_image: str,
    expected_digest: str,
) -> dict[str, object]:
    if claims.get("swname") != "CONFIDENTIAL_SPACE":
        raise VerificationError("not_confidential_space")
    if claims.get("dbgstat") != "disabled-since-boot":
        raise VerificationError("confidential_space_debug_enabled")
    if claims.get("secboot") is not True:
        raise VerificationError("secure_boot_not_enabled")
    if claims.get("hwmodel") != "GCP_INTEL_TDX":
        raise VerificationError("tdx_required")

    submods = _claim_object(claims, "submods", "required_claims_missing")
    cs_claims = _claim_object(submods, "confidential_space", "required_claims_missing")
    attributes = cs_claims.get("support_attributes")
    if not isinstance(attributes, list) or not all(isinstance(item, str) for item in attributes):
        raise VerificationError("production_image_claim_missing")
    if "USABLE" not in attributes or "EXPERIMENTAL" in attributes:
        raise VerificationError("production_image_not_usable")

    gce = _claim_object(submods, "gce", "required_claims_missing")
    if gce.get("project_id") != expected_project:
        raise VerificationError("project_mismatch")

    container = _claim_object(submods, "container", "required_claims_missing")
    if container.get("image_digest") != expected_digest:
        raise VerificationError("image_digest_mismatch")
    if container.get("image_reference") != expected_image:
        raise VerificationError("image_reference_mismatch")
    if _nonempty_override(container.get("cmd_override")):
        raise VerificationError("container_command_override_present")
    if _nonempty_override(container.get("env_override")):
        raise VerificationError("container_environment_override_present")

    gpu = _claim_object(submods, "nvidia_gpu", "gpu_claim_missing")
    if gpu.get("cc_mode") != "ON":
        raise VerificationError("gpu_confidential_mode_not_on")
    if gpu.get("cc_feature") != "SPT":
        raise VerificationError("gpu_single_passthrough_required")
    gpus = gpu.get("gpus")
    if not isinstance(gpus, list) or len(gpus) != 1 or not isinstance(gpus[0], Mapping):
        raise VerificationError("single_h100_required")
    if gpus[0].get("hwmodel") != "GCP_NVIDIA_H100":
        raise VerificationError("h100_required")

    return {
        "verified": True,
        "hardware": "GCP_INTEL_TDX",
        "gpu": "GCP_NVIDIA_H100",
        "cc_mode": "ON",
        "cc_feature": "SPT",
    }


def verify_proof(
    proof: Mapping[str, Any],
    *,
    challenge: bytes,
    expected_project: str,
    expected_image: str,
    expected_digest: str,
    jwks: Mapping[str, Any],
    now: int | None = None,
) -> dict[str, object]:
    """Validate the probe's Google token, nonce, workload signature and claims."""
    if not isinstance(proof, Mapping) or set(proof) != {"token", "public_key", "signature"}:
        raise VerificationError("malformed_proof")
    token = proof.get("token")
    public_key_hex = proof.get("public_key")
    signature_hex = proof.get("signature")
    if not isinstance(token, str) or not token.isascii() or len(token) > MAX_TOKEN_BYTES:
        raise VerificationError("malformed_proof")
    if not isinstance(public_key_hex, str) or not _HEX_32_RE.fullmatch(public_key_hex):
        raise VerificationError("invalid_public_key")
    if not isinstance(signature_hex, str) or not re.fullmatch(r"[0-9a-f]{128}\Z", signature_hex):
        raise VerificationError("invalid_workload_signature")
    public_key_bytes = bytes.fromhex(public_key_hex)
    workload_signature = bytes.fromhex(signature_hex)
    claims = verify_google_token(token, jwks=jwks, now=now)
    nonce = derive_nonce(challenge, public_key_bytes)
    if _expected_nonce_claim(claims) != nonce.hex():
        raise VerificationError("nonce_mismatch")

    _validate_expected_image(expected_image, expected_digest)
    summary = _validate_claims(
        claims,
        expected_project=expected_project,
        expected_image=expected_image,
        expected_digest=expected_digest,
    )
    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(workload_signature, token.encode("ascii"))
    except (InvalidSignature, ValueError):
        raise VerificationError("invalid_workload_signature") from None
    return summary


def run_negative_controls(
    proof: Mapping[str, Any],
    *,
    challenge: bytes,
    expected_project: str,
    expected_image: str,
    expected_digest: str,
    jwks: Mapping[str, Any],
    now: int | None = None,
) -> list[str]:
    """Offline negative controls against one already-verified proof."""
    base = {
        "challenge": challenge,
        "expected_project": expected_project,
        "expected_image": expected_image,
        "expected_digest": expected_digest,
        "jwks": jwks,
        "now": now,
    }
    public_key_bytes = bytes.fromhex(str(proof["public_key"]))
    changed_challenge = bytes([challenge[0] ^ 1]) + challenge[1:]
    digest_hex = expected_digest.removeprefix("sha256:")
    changed_digest = "sha256:" + ("b" if digest_hex[0] != "b" else "c") + digest_hex[1:]
    changed_public_key = bytes([public_key_bytes[0] ^ 1]) + public_key_bytes[1:]
    image_prefix = expected_image.rsplit("@", 1)[0]
    changed_image = f"{image_prefix}@{changed_digest}"
    cases = (
        ("nonce", "nonce_mismatch", dict(base, challenge=changed_challenge), proof),
        (
            "image_digest",
            "image_digest_mismatch",
            dict(base, expected_digest=changed_digest, expected_image=changed_image),
            proof,
        ),
        ("public_key", "nonce_mismatch", base, {**proof, "public_key": changed_public_key.hex()}),
    )
    rejected: list[str] = []
    for name, expected_reason, kwargs, candidate in cases:
        try:
            verify_proof(candidate, **kwargs)
        except VerificationError as exc:
            if exc.reason != expected_reason:
                raise VerificationError("negative_control_unexpected_rejection") from None
            rejected.append(name)
        else:
            raise VerificationError("negative_control_accepted")
    return rejected


def _read_json_response(response: Any, limit: int) -> Any:
    try:
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise VerificationError("response_too_large")
        return _parse_json(raw)
    except VerificationError:
        raise
    except Exception:
        raise VerificationError("invalid_response") from None


def _parse_json(raw: bytes) -> Any:
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_json_object,
            parse_constant=_reject_json_constant,
        )
    except VerificationError:
        raise
    except Exception:
        raise VerificationError("malformed_json") from None


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _fixed_network_opener() -> Any:
    return urllib_request.build_opener(
        urllib_request.ProxyHandler({}),
        _NoRedirectHandler(),
    )


def fetch_google_jwks() -> dict[str, Any]:
    """Fetch signing keys only from Google's fixed Confidential Space JWKS URI."""
    request = urllib_request.Request(GOOGLE_JWKS_URL, headers={"Accept": "application/json"})
    try:
        with _fixed_network_opener().open(request, timeout=10) as response:
            if response.status != 200:
                raise VerificationError("google_jwks_unavailable")
            result = _read_json_response(response, MAX_JWKS_BYTES)
    except VerificationError:
        raise
    except Exception:
        raise VerificationError("google_jwks_unavailable") from None
    if not isinstance(result, dict) or not isinstance(result.get("keys"), list):
        raise VerificationError("google_jwks_unavailable")
    return result


def _validate_probe_url(value: str) -> str:
    try:
        parsed = urllib_parse.urlsplit(value)
        if (
            parsed.scheme != "http"
            or parsed.hostname != PROBE_HOST
            or parsed.port != PROBE_PORT
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise VerificationError("probe_url_must_be_iap_loopback")
        return f"http://{PROBE_HOST}:{PROBE_PORT}"
    except VerificationError:
        raise
    except Exception:
        raise VerificationError("probe_url_must_be_iap_loopback") from None


def fetch_proof(url: str, challenge: bytes) -> dict[str, Any]:
    """Fetch a bounded proof over the fixed IAP-forwarded localhost listener."""
    base_url = _validate_probe_url(url)
    if not isinstance(challenge, bytes) or len(challenge) != 32:
        raise VerificationError("invalid_challenge")
    target = f"{base_url}/proof?challenge={challenge.hex()}"
    request = urllib_request.Request(target, headers={"Accept": "application/json"})
    try:
        with _fixed_network_opener().open(request, timeout=20) as response:
            if response.status != 200:
                raise VerificationError("proof_request_rejected")
            result = _read_json_response(response, MAX_RESPONSE_BYTES)
    except VerificationError:
        raise
    except urllib_error.HTTPError:
        raise VerificationError("proof_request_rejected") from None
    except Exception:
        raise VerificationError("proof_request_failed") from None
    if not isinstance(result, dict) or set(result) != {"token", "public_key", "signature"}:
        raise VerificationError("malformed_proof")
    return result


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="IAP-forwarded local probe URL")
    parser.add_argument("--digest", required=True, help="expected workload sha256:<64 lowercase hex>")
    parser.add_argument("--image", required=True, help="expected full repository@sha256:<64 lowercase hex>")
    parser.add_argument("--project", required=True, help="expected Google Cloud project ID")
    parser.add_argument(
        "--negative-controls",
        action="store_true",
        help="offline-reject changed nonce, expected image digest and workload key",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        _validate_probe_url(args.url)
        _validate_expected_image(args.image, args.digest)
        if not isinstance(args.project, str) or not args.project:
            raise VerificationError("invalid_expected_project")
        challenge = secrets.token_bytes(32)
        proof = fetch_proof(args.url, challenge)
        jwks = fetch_google_jwks()
        verify_proof(
            proof,
            challenge=challenge,
            expected_project=args.project,
            expected_image=args.image,
            expected_digest=args.digest,
            jwks=jwks,
        )
        if args.negative_controls:
            controls = run_negative_controls(
                proof,
                challenge=challenge,
                expected_project=args.project,
                expected_image=args.image,
                expected_digest=args.digest,
                jwks=jwks,
            )
        print(
            "verified: Google Confidential Space production TDX; one NVIDIA H100, "
            "CC ON, SPT; image and project matched; fresh proof and Ed25519 signature valid"
        )
        if args.negative_controls:
            print("negative controls rejected: " + ", ".join(controls))
        return 0
    except VerificationError as exc:
        print(f"rejected: {exc.reason}", file=sys.stderr)
        return 1
    except Exception:
        # Never expose tokens, claims, keys, challenges or HTTP response bodies.
        print("rejected: verification_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
