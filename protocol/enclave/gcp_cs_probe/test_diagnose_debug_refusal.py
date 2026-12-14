"""Synthetic signed fixtures for the non-serving debug refusal diagnostic."""

from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from nacl.public import PrivateKey as BoxPrivateKey
from nacl.signing import SigningKey


_NOW = 1_800_000_000
_PROJECT = "synthetic-debug-project"
_DIGEST = "sha256:" + "a" * 64
_IMAGE = "us-docker.pkg.dev/synthetic-debug-project/timp/probe@" + _DIGEST
_INSTANCE_NAME = "synthetic-debug-h100"
_INSTANCE_ID = "1234567890123456789"
_CHALLENGE = bytes(range(1, 33))


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.fixture(scope="module")
def signer_material():
    google_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    workload_key = SigningKey.generate()
    public_key = bytes(workload_key.verify_key)
    numbers = google_key.public_key().public_numbers()
    jwks = {"keys": [{
        "kty": "RSA", "kid": "synthetic-google-key", "alg": "RS256", "use": "sig",
        "n": _b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": _b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }]}
    return google_key, workload_key, public_key, jwks


def _make_proof(signer_material, *, dbgstat="enabled", changes=None):
    google_key, workload_key, public_key, _jwks = signer_material
    nonce = hashlib.sha256(b"TIMP-CS-PROBE-V1\x00" + _CHALLENGE + public_key).hexdigest()
    claims = {
        "iss": "https://confidentialcomputing.googleapis.com",
        "aud": "https://timp.invalid/gcp-cs-probe/v1",
        "iat": _NOW,
        "exp": _NOW + 300,
        "eat_nonce": nonce,
        "swname": "CONFIDENTIAL_SPACE",
        "dbgstat": dbgstat,
        "secboot": True,
        "hwmodel": "GCP_INTEL_TDX",
        "submods": {
            "confidential_space": {},
            "gce": {"project_id": _PROJECT, "instance_name": _INSTANCE_NAME,
                    "instance_id": _INSTANCE_ID},
            "container": {"image_reference": _IMAGE, "image_digest": _DIGEST,
                          "cmd_override": [], "env_override": {}},
            "nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT",
                           "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}]},
        },
    }
    for path, value in changes or ():
        target = claims
        for part in path[:-1]:
            target = target[part]
        target[path[-1]] = copy.deepcopy(value)
    header = {"alg": "RS256", "kid": "synthetic-google-key", "typ": "JWT"}
    enc_header = _b64url(json.dumps(header, separators=(",", ":")).encode("ascii"))
    enc_claims = _b64url(json.dumps(claims, separators=(",", ":")).encode("ascii"))
    signing_input = f"{enc_header}.{enc_claims}".encode("ascii")
    google_signature = google_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    token = f"{enc_header}.{enc_claims}.{_b64url(google_signature)}"
    return {"token": token, "public_key": public_key.hex(),
            "signature": workload_key.sign(token.encode("ascii")).signature.hex()}


def _operator_options(jwks, **overrides):
    return {
        "expected_project": _PROJECT,
        "expected_image": _IMAGE,
        "expected_digest": _DIGEST,
        "expected_instance_name": _INSTANCE_NAME,
        "expected_instance_id": _INSTANCE_ID,
        "jwks": jwks,
        "now": _NOW,
        **overrides,
    }


def _encrypted(diagnostic, proof, buyer_key):
    calls = []
    chunks = diagnostic.produce(
        _CHALLENGE, bytes(buyer_key.public_key),
        proof_getter=lambda challenge: calls.append(challenge) or proof,
    )
    assert calls == [_CHALLENGE]
    return chunks


def test_valid_debug_proof_is_sealed_and_only_exact_verifier_refusal_counts(signer_material):
    import diagnose_debug_refusal as diagnostic
    import verify

    _google, _workload, _public, jwks = signer_material
    proof = _make_proof(signer_material)
    buyer_key = BoxPrivateKey.generate()
    chunks = _encrypted(diagnostic, proof, buyer_key)

    with pytest.raises(verify.VerificationError) as refusal:
        verify.verify_proof(
            proof, challenge=_CHALLENGE, expected_project=_PROJECT,
            expected_image=_IMAGE, expected_digest=_DIGEST, jwks=jwks, now=_NOW,
        )
    assert refusal.value.reason == "confidential_space_debug_enabled"
    assert diagnostic.appraise_refusal(
        chunks, buyer_key, _CHALLENGE, **_operator_options(jwks),
    ) == "confidential_space_debug_enabled"
    assert all(type(chunk) is str and chunk.isascii() for chunk in chunks)
    assert proof["token"] not in "".join(chunks)


@pytest.mark.parametrize(("dbgstat", "changes", "options"), [
    ("disabled-since-boot", (), {}),
    ("enabled ", (), {}),
    ("enabled", ((("submods", "gce", "instance_name"), "other-instance"),), {}),
    ("enabled", ((("submods", "gce", "instance_id"), "1234567890123456788"),), {}),
    ("enabled", ((("submods", "nvidia_gpu", "gpus"), [{"hwmodel": "GCP_NVIDIA_H100"},
                                                               {"hwmodel": "GCP_NVIDIA_H100"}]),), {}),
    ("enabled", ((("submods", "confidential_space", "support_attributes"), None),), {}),
    ("enabled", ((("secboot",), False),), {}),
    ("enabled", ((("hwmodel",), "GCP_AMD_SEV"),), {}),
    ("enabled", ((("swname",), "GCE"),), {}),
    ("enabled", (), {"expected_project": "other-project"}),
    ("enabled", (), {"expected_digest": "sha256:" + "b" * 64,
                      "expected_image": "us-docker.pkg.dev/synthetic-debug-project/timp/probe@sha256:" + "b" * 64}),
    ("enabled", ((("aud",), "https://wrong.invalid"),), {}),
    ("enabled", ((("iss",), "https://wrong.invalid"),), {}),
])
def test_unbound_or_non_debug_claims_never_count(signer_material, dbgstat, changes, options):
    import diagnose_debug_refusal as diagnostic

    _google, _workload, _public, jwks = signer_material
    proof = _make_proof(signer_material, dbgstat=dbgstat, changes=changes)
    buyer_key = BoxPrivateKey.generate()
    chunks = _encrypted(diagnostic, proof, buyer_key)
    with pytest.raises(ValueError, match="debug refusal proof rejected"):
        diagnostic.appraise_refusal(
            chunks, buyer_key, _CHALLENGE, **_operator_options(jwks, **options),
        )


def test_bad_nonce_signature_time_and_key_material_fail_closed(signer_material):
    import diagnose_debug_refusal as diagnostic

    _google, _workload, _public, jwks = signer_material
    proof = _make_proof(signer_material)
    buyer_key = BoxPrivateKey.generate()
    chunks = _encrypted(diagnostic, proof, buyer_key)
    with pytest.raises(ValueError, match="debug refusal proof rejected"):
        diagnostic.appraise_refusal(
            chunks, buyer_key, bytes(reversed(range(1, 33))), **_operator_options(jwks),
        )
    with pytest.raises(ValueError, match="debug refusal proof rejected"):
        diagnostic.appraise_refusal(
            chunks, buyer_key, _CHALLENGE, **_operator_options(jwks, now=_NOW + 601),
        )
    with pytest.raises(ValueError, match="debug refusal proof rejected"):
        diagnostic.appraise_refusal(chunks, BoxPrivateKey.generate(), _CHALLENGE,
                                    **_operator_options(jwks))
    with pytest.raises(ValueError, match="debug refusal proof rejected"):
        diagnostic.produce(_CHALLENGE, bytes(32), proof_getter=lambda _challenge: proof)


def test_accepted_production_proof_is_not_a_debug_refusal(signer_material):
    import diagnose_debug_refusal as diagnostic
    import verify

    _google, _workload, _public, jwks = signer_material
    proof = _make_proof(
        signer_material, dbgstat="disabled-since-boot",
        changes=((("submods", "confidential_space", "support_attributes"), ["USABLE"]),),
    )
    accepted = verify.verify_proof(
        proof, challenge=_CHALLENGE, expected_project=_PROJECT,
        expected_image=_IMAGE, expected_digest=_DIGEST, jwks=jwks, now=_NOW,
    )
    assert accepted.get("verified") is True
    buyer_key = BoxPrivateKey.generate()
    chunks = _encrypted(diagnostic, proof, buyer_key)
    with pytest.raises(ValueError, match="debug refusal proof rejected"):
        diagnostic.appraise_refusal(chunks, buyer_key, _CHALLENGE, **_operator_options(jwks))


def test_modified_google_or_workload_signatures_never_count(signer_material):
    import diagnose_debug_refusal as diagnostic

    _google, _workload, _public, jwks = signer_material
    valid = _make_proof(signer_material)
    buyer_key = BoxPrivateKey.generate()
    for field, changed in (
        ("signature", "00" * 64),
        ("token", valid["token"][:-1] + ("A" if valid["token"][-1] != "A" else "B")),
    ):
        proof = dict(valid)
        proof[field] = changed
        chunks = _encrypted(diagnostic, proof, buyer_key)
        with pytest.raises(ValueError, match="debug refusal proof rejected"):
            diagnostic.appraise_refusal(chunks, buyer_key, _CHALLENGE, **_operator_options(jwks))


@pytest.mark.parametrize("mutation", ["reverse", "duplicate", "drop", "bad-prefix", "bad-index",
                                       "bad-base64", "oversized"])
def test_bad_chunk_sets_never_count(signer_material, mutation):
    import diagnose_debug_refusal as diagnostic

    _google, _workload, _public, jwks = signer_material
    proof = _make_proof(signer_material)
    buyer_key = BoxPrivateKey.generate()
    chunks = list(_encrypted(diagnostic, proof, buyer_key))
    if mutation == "reverse":
        chunks.reverse()
    elif mutation == "duplicate":
        chunks[1] = chunks[0]
    elif mutation == "drop":
        chunks.pop()
    elif mutation == "bad-prefix":
        chunks[0] = "X" + chunks[0][1:]
    elif mutation == "bad-index":
        chunks[0] = chunks[0].replace(":000/", ":999/", 1)
    elif mutation == "bad-base64":
        prefix, index, payload = chunks[0].split(":", 2)
        chunks[0] = f"{prefix}:{index}:!{payload[1:]}"
    elif mutation == "oversized":
        chunks[0] += "A"
    with pytest.raises(ValueError, match="debug refusal proof rejected"):
        diagnostic.appraise_refusal(chunks, buyer_key, _CHALLENGE, **_operator_options(jwks))


def test_producer_rejects_invalid_challenge_and_proof_shape(signer_material):
    import diagnose_debug_refusal as diagnostic

    proof = _make_proof(signer_material)
    buyer_key = BoxPrivateKey.generate()
    with pytest.raises(ValueError, match="debug refusal proof rejected"):
        diagnostic.produce(bytes(31), bytes(buyer_key.public_key), proof_getter=lambda _challenge: proof)
    with pytest.raises(ValueError, match="debug refusal proof rejected"):
        diagnostic.produce(_CHALLENGE, bytes(buyer_key.public_key),
                           proof_getter=lambda _challenge: {"token": "synthetic"})


def test_producer_defaults_to_one_qwen_google_call(monkeypatch, signer_material):
    import diagnose_debug_refusal as diagnostic
    import qwen_worker

    proof = _make_proof(signer_material)
    buyer_key = BoxPrivateKey.generate()
    calls = []

    def google(challenge):
        calls.append(challenge)
        return proof

    monkeypatch.setattr(qwen_worker, "google", google)
    chunks = diagnostic.produce(_CHALLENGE, bytes(buyer_key.public_key))
    assert calls == [_CHALLENGE]
    assert chunks and all(type(chunk) is str and chunk.isascii() for chunk in chunks)
