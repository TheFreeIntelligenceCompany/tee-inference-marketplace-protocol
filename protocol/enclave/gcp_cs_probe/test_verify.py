"""Offline verification tests for the GCP Confidential Space buyer probe."""

from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import time
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify


AUDIENCE = "https://timp.invalid/gcp-cs-probe/v1"
ISSUER = "https://confidentialcomputing.googleapis.com"
PROJECT = "synthetic-project"
IMAGE = "us-docker.pkg.dev/synthetic-project/timp/probe@sha256:" + "a" * 64
DIGEST = "sha256:" + "a" * 64
CHALLENGE = bytes(range(32))
NOW = int(time.time())


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _nonce(challenge: bytes, public_key: bytes) -> str:
    return hashlib.sha256(b"TIMP-CS-PROBE-V1\x00" + challenge + public_key).hexdigest()


def _claims(public_key: bytes, **overrides: object) -> dict[str, object]:
    claims: dict[str, object] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": NOW,
        "exp": NOW + 300,
        "eat_nonce": _nonce(CHALLENGE, public_key),
        "swname": "CONFIDENTIAL_SPACE",
        "dbgstat": "disabled-since-boot",
        "secboot": True,
        "hwmodel": "GCP_INTEL_TDX",
        "submods": {
            "confidential_space": {"support_attributes": ["STABLE", "USABLE"]},
            "gce": {"project_id": PROJECT},
            "container": {
                "image_reference": IMAGE,
                "image_digest": DIGEST,
                "cmd_override": [],
                "env_override": {},
            },
            "nvidia_gpu": {
                "cc_mode": "ON",
                "cc_feature": "SPT",
                "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}],
            },
        },
    }
    claims.update(overrides)
    return claims


class VerifyProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.google_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.workload_key = Ed25519PrivateKey.generate()
        cls.public_key = cls.workload_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        public_numbers = cls.google_key.public_key().public_numbers()
        cls.jwks = {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "synthetic-google-kid",
                    "alg": "RS256",
                    "use": "sig",
                    "n": _b64url(public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, "big")),
                    "e": _b64url(public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, "big")),
                }
            ]
        }

    def make_proof(
        self,
        *,
        claims: dict[str, object] | None = None,
        header: dict[str, object] | None = None,
        public_key: bytes | None = None,
        signature_key: Ed25519PrivateKey | None = None,
        token_signing_key: rsa.RSAPrivateKey | None = None,
    ) -> dict[str, str]:
        workload_public_key = self.public_key if public_key is None else public_key
        token_header = {"alg": "RS256", "kid": "synthetic-google-kid", "typ": "JWT"}
        token_header.update(header or {})
        token_claims = _claims(workload_public_key) if claims is None else claims
        encoded_header = _b64url(json.dumps(token_header, separators=(",", ":")).encode("utf-8"))
        encoded_claims = _b64url(json.dumps(token_claims, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{encoded_header}.{encoded_claims}".encode("ascii")
        google_signing_key = token_signing_key or self.google_key
        token_signature = google_signing_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        token = f"{encoded_header}.{encoded_claims}.{_b64url(token_signature)}"
        signing_key = signature_key or self.workload_key
        workload_signature = signing_key.sign(token.encode("ascii"))
        return {
            "token": token,
            "public_key": workload_public_key.hex(),
            "signature": workload_signature.hex(),
        }

    def verify(self, proof: dict[str, str], **overrides: object) -> dict[str, object]:
        options: dict[str, object] = {
            "challenge": CHALLENGE,
            "expected_project": PROJECT,
            "expected_image": IMAGE,
            "expected_digest": DIGEST,
            "jwks": self.jwks,
            "now": NOW,
        }
        options.update(overrides)
        return verify.verify_proof(proof, **options)

    def test_valid_google_signed_proof_passes_and_returns_sanitized_summary(self) -> None:
        proof = self.make_proof()

        result = self.verify(proof)

        self.assertIs(result["verified"], True)
        self.assertEqual(result["hardware"], "GCP_INTEL_TDX")
        self.assertEqual(result["gpu"], "GCP_NVIDIA_H100")
        self.assertNotIn(proof["token"], json.dumps(result))
        self.assertNotIn(proof["public_key"], json.dumps(result))
        self.assertNotIn(proof["signature"], json.dumps(result))

    def test_wrong_expected_project_image_or_digest_rejects(self) -> None:
        proof = self.make_proof()
        for overrides in (
            {"expected_project": "other-project"},
            {"expected_image": IMAGE.replace("/probe@", "/probe-other@")},
            {
                "expected_image": IMAGE.rsplit("@", 1)[0] + "@sha256:" + "b" * 64,
                "expected_digest": "sha256:" + "b" * 64,
            },
        ):
            with self.subTest(overrides=overrides), self.assertRaises(verify.VerificationError):
                self.verify(proof, **overrides)

    def test_production_tdx_and_exact_single_h100_claims_are_required(self) -> None:
        mutations = (
            (("swname",), "GCE", "not_confidential_space"),
            (("dbgstat",), "enabled", "confidential_space_debug_enabled"),
            (("secboot",), False, "secure_boot_not_enabled"),
            (("hwmodel",), "GCP_AMD_SEV", "tdx_required"),
            (("submods", "confidential_space", "support_attributes"), ["EXPERIMENTAL"], "production_image_not_usable"),
            (("submods", "confidential_space", "support_attributes"), ["STABLE"], "production_image_not_usable"),
            (("submods", "container", "cmd_override"), ["unexpected"], "container_command_override_present"),
            (("submods", "container", "env_override"), {"SYNTHETIC": "unexpected"}, "container_environment_override_present"),
            (("submods", "container", "image_digest"), "sha256:" + "b" * 64, "image_digest_mismatch"),
            (("submods", "nvidia_gpu", "cc_mode"), "DEVTOOLS", "gpu_confidential_mode_not_on"),
            (("submods", "nvidia_gpu", "cc_feature"), "MIG", "gpu_single_passthrough_required"),
            (("submods", "nvidia_gpu", "gpus"), [{"hwmodel": "GCP_NVIDIA_H100"}, {"hwmodel": "GCP_NVIDIA_H100"}], "single_h100_required"),
            (("submods", "nvidia_gpu", "gpus"), [{"hwmodel": "GCP_NVIDIA_A100"}], "h100_required"),
        )
        base = _claims(self.public_key)
        for path, value, expected_reason in mutations:
            claims = json.loads(json.dumps(base))
            target = claims
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path, value=value), self.assertRaises(verify.VerificationError) as caught:
                self.verify(self.make_proof(claims=claims))
            self.assertEqual(caught.exception.reason, expected_reason)

    def test_nonce_must_be_fresh_and_sole(self) -> None:
        base = _claims(self.public_key)
        for nonce in ("0" * 64, [base["eat_nonce"], "extra-nonce"]):
            claims = json.loads(json.dumps(base))
            claims["eat_nonce"] = nonce
            with self.subTest(nonce=nonce), self.assertRaises(verify.VerificationError):
                self.verify(self.make_proof(claims=claims))

    def test_expiration_issue_time_and_audience_are_checked(self) -> None:
        base = _claims(self.public_key)
        bad_claim_sets = (
            {"iat": NOW - 600},
            {"iat": NOW + 60},
            {"exp": NOW - 1},
            {"exp": NOW + 7200},
            {"aud": "https://attacker.invalid"},
            {"iss": "https://attacker.invalid"},
        )
        for mutation in bad_claim_sets:
            claims = dict(base)
            claims.update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(verify.VerificationError):
                self.verify(self.make_proof(claims=claims))

    def test_workload_signature_covers_exact_ascii_token(self) -> None:
        proof = self.make_proof()
        proof["signature"] = "00" * 64

        with self.assertRaises(verify.VerificationError):
            self.verify(proof)

    def test_token_cannot_select_an_external_jwks_url_or_algorithm(self) -> None:
        for header in (
            {"jku": "https://attacker.invalid/keys.json"},
            {"alg": "none"},
        ):
            with self.subTest(header=header), self.assertRaises(verify.VerificationError):
                self.verify(self.make_proof(header=header))

    def test_trusted_key_id_does_not_accept_signature_from_another_rsa_key(self) -> None:
        untrusted_signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        proof = self.make_proof(token_signing_key=untrusted_signing_key)

        with self.assertRaises(verify.VerificationError) as caught:
            self.verify(proof)

        self.assertEqual(caught.exception.reason, "invalid_google_token_signature")

    def test_bounded_proof_envelope_fits_maximum_token_and_rejects_overflow(self) -> None:
        proof = {
            "token": "a" * verify.MAX_TOKEN_BYTES,
            "public_key": "0" * 64,
            "signature": "0" * 128,
        }
        encoded = json.dumps(proof, separators=(",", ":")).encode("utf-8")

        self.assertEqual(verify.MAX_RESPONSE_BYTES, verify.MAX_TOKEN_BYTES + 1024)
        self.assertEqual(verify._read_json_response(io.BytesIO(encoded), verify.MAX_RESPONSE_BYTES), proof)
        with self.assertRaises(verify.VerificationError) as caught:
            verify._read_json_response(io.BytesIO(encoded + b" " * (verify.MAX_RESPONSE_BYTES + 1)), verify.MAX_RESPONSE_BYTES)
        self.assertEqual(caught.exception.reason, "response_too_large")

    def test_offline_negative_controls_reject_nonce_digest_and_key_changes(self) -> None:
        proof = self.make_proof()

        controls = verify.run_negative_controls(
            proof,
            challenge=CHALLENGE,
            expected_project=PROJECT,
            expected_image=IMAGE,
            expected_digest=DIGEST,
            jwks=self.jwks,
            now=NOW,
        )

        self.assertEqual(set(controls), {"nonce", "image_digest", "public_key"})

    def test_proof_json_rejects_extra_or_malformed_fields(self) -> None:
        proof = self.make_proof()
        for changed in (
            {**proof, "unexpected": "value"},
            {**proof, "public_key": "0X" + proof["public_key"]},
            {**proof, "signature": "f"},
        ):
            with self.subTest(changed=changed), self.assertRaises(verify.VerificationError):
                self.verify(changed)
if __name__ == "__main__":
    unittest.main()
