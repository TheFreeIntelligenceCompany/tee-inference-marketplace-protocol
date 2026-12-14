"""Offline end-to-end buyer proof checks with synthetic signed claims only."""

from __future__ import annotations

import base64
import json
import time
from types import SimpleNamespace

import pytest

import private_attestation
import private_client
import qwen_gpu
import qwen_buyer
from private_engine import profile
from private_release import release_plan
from private_transport import decode, encode
from qwen_gpu import canonical_evidence_sha256
from qwen_link import bound_challenge, gpu_nonce, identity
import test_private_attestation as attestation_fixtures
import test_qwen_gpu as gpu_fixtures
import test_verify as verify_fixtures


@pytest.fixture(scope="module")
def proof_signer():
    # Reuse the existing synthetic RSA/JWKS and workload-signing implementation
    # without collecting its unittest class as a second test suite.
    verify_fixtures.VerifyProofTests.setUpClass()
    return verify_fixtures.VerifyProofTests()


class _ProofPeer:
    def __init__(self, make_bundle):
        self._make_bundle = make_bundle
        self._incoming = bytearray()
        self.sent = []
        self.tls_der = b"synthetic buyer TLS certificate DER"
        self.bundle = None

    def getpeercert(self, binary_form=False):
        assert binary_form is True
        return self.tls_der

    def sendall(self, packet):
        size = int.from_bytes(packet[:4], "big")
        frame = decode(packet[4:4 + size])
        self.sent.append(frame)
        if len(self.sent) == 1:
            self.bundle = self._make_bundle(frame)
            raw = encode(self.bundle)
            self._incoming.extend(len(raw).to_bytes(4, "big") + raw)

    def read(self, size):
        if not self._incoming:
            return b""
        count = min(size, len(self._incoming))
        result = bytes(self._incoming[:count])
        del self._incoming[:count]
        return result


def _signed_bundle_builder(signer, case):
    runtime = release_plan()["expected_runtime"]
    selected = profile(128)
    meter = "0x" + "11" * 20
    signer_address = "0x" + "22" * 20
    gpu_ueid = "0x" + "01" * 20
    local_driver = "550.90"
    local_vbios = "96.00.5e.00.01"

    def build(hello):
        challenge = bytes.fromhex(hello["challenge"])
        tls_der = b"synthetic buyer TLS certificate DER"
        settings = private_attestation.bound_settings(selected, tls_der, "ab" * 32)
        worker_identity = identity(
            challenge, runtime, qwen_buyer.MODEL, settings,
            "ab" * 32, meter, signer_address,
        )
        evidence = {
            "result_code": 0,
            "evidences": [{
                "arch": "Hopper",
                "nonce": gpu_nonce(worker_identity).hex(),
                "evidence": base64.b64encode(b"synthetic NVAT report bytes").decode("ascii"),
                "certificate": base64.b64encode(b"synthetic NVAT certificate bytes").decode("ascii"),
            }],
        }

        claims = attestation_fixtures._launch_policy_claims()
        claims.update({
            "iss": verify_fixtures.ISSUER,
            "aud": verify_fixtures.AUDIENCE,
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
            "swversion": ["261200"],
        })
        claims["eat_nonce"] = verify_fixtures._nonce(
            bound_challenge(worker_identity, evidence), signer.public_key,
        )
        submods = claims["submods"]
        submods["gce"]["project_id"] = qwen_buyer.PROJECT
        submods["container"].update({
            "image_digest": runtime,
            "image_reference": qwen_buyer.IMAGE + "@" + runtime,
        })
        submods["nvidia_gpu"]["gpus"] = [{
            "hwmodel": "GCP_NVIDIA_H100",
            "ueid": gpu_ueid,
            "driver_version": local_driver,
            "vbios_version": local_vbios,
        }]

        if case == "missing-swversion":
            claims.pop("swversion")
        elif case == "wrong-swversion":
            claims["swversion"] = ["261201"]
        elif case == "expired":
            claims["iat"] = int(time.time()) - 60
            claims["exp"] = int(time.time()) - 1
        elif case == "wrong-nonce":
            claims["eat_nonce"] = "00" * 32
        elif case == "tdx-status":
            claims["tdx"]["gcp_attester_tcb_status"] = "OutOfDate"
        elif case == "measurement":
            submods["container"]["image_digest"] = "sha256:" + "ee" * 32

        signed_google = signer.make_proof(claims=claims)
        bundle = {"identity": worker_identity, "gpu": evidence, "google": signed_google}

        if case == "identity-after-signing":
            # Keep the inner GPU nonce consistent with the substituted identity;
            # the already signed Google nonce remains bound to the original one.
            bundle["identity"]["meter"] = "0x" + "33" * 20
            bundle["gpu"]["evidences"][0]["nonce"] = gpu_nonce(bundle["identity"]).hex()
        elif case == "gpu-evidence-after-signing":
            bundle["gpu"]["evidences"][0]["evidence"] = base64.b64encode(
                b"substituted synthetic NVAT report bytes",
            ).decode("ascii")
        return bundle

    def verify_nvat(raw_evidence, nonce):
        return {
            "verified": True,
            "hwmodel": private_attestation._HARDWARE_MODEL,
            "nonce": "0x" + nonce.hex(),
            "ueid": str(int(gpu_ueid, 16)),
            "driver_version": local_driver,
            "vbios_version": local_vbios,
            "evidence_sha256": canonical_evidence_sha256(raw_evidence),
        }

    return build, verify_nvat


def _setup(monkeypatch, signer, case):
    attestation_fixtures._use_synthetic_launch_policy(monkeypatch)
    monkeypatch.setattr(private_client.verify, "fetch_google_jwks", lambda: signer.jwks)
    build, verify_nvat = _signed_bundle_builder(signer, case)
    monkeypatch.setattr(private_client, "verify_nvidia", verify_nvat)
    return _ProofPeer(build)


def test_private_client_prove_accepts_signed_live_approval_and_rechecks(monkeypatch, proof_signer):
    peer = _setup(monkeypatch, proof_signer, "valid")
    runtime = release_plan()["expected_runtime"]

    execution, auth = private_client.prove(peer, runtime, 128, controls=True)
    private_client._check_live_approval(peer, execution, auth, ())

    assert auth["rejected"] == ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]
    assert len(peer.sent) == 1
    assert set(peer.sent[0]) == {"challenge", "runtime", "max_tokens", "transport"}


@pytest.mark.parametrize("case", [
    "missing-swversion",
    "wrong-swversion",
    "expired",
    "wrong-nonce",
    "tdx-status",
    "measurement",
    "identity-after-signing",
    "gpu-evidence-after-signing",
])
def test_private_client_prove_refuses_bad_signed_approval_without_private_frames(
        monkeypatch, proof_signer, case):
    peer = _setup(monkeypatch, proof_signer, case)
    runtime = release_plan()["expected_runtime"]

    with pytest.raises((ValueError, private_client.verify.VerificationError)):
        private_client.prove(peer, runtime, 128, controls=True)

    assert len(peer.sent) == 1
    assert set(peer.sent[0]) == {"challenge", "runtime", "max_tokens", "transport"}
    assert all(not ("funding" in frame or "sealed" in frame or "chat" in frame)
               for frame in peer.sent)


@pytest.mark.parametrize("case", [
    "valid",
    "missing-ocsp-response-valid",
    "missing-driver-rim-version-match",
])
def test_private_client_prove_requires_present_nvat_ocsp_and_rim_matches(
        monkeypatch, proof_signer, case):
    attestation_fixtures._use_synthetic_launch_policy(monkeypatch)
    monkeypatch.setattr(private_client.verify, "fetch_google_jwks", lambda: proof_signer.jwks)
    build, _ = _signed_bundle_builder(proof_signer, "valid")
    peer = _ProofPeer(build)
    invocations = []

    def run_nvat(command, **kwargs):
        invocations.append((command, kwargs))
        nonce = bytes.fromhex(command[command.index("--nonce") + 1])
        claims = gpu_fixtures._claims(nonce)
        claims.update({
            "ueid": str(int("01" * 20, 16)),
            "x-nvidia-gpu-driver-version": "550.90",
            "x-nvidia-gpu-vbios-version": "96.00.5e.00.01",
            "x-nvidia-gpu-driver-rim-version-match": True,
            "x-nvidia-gpu-vbios-rim-version-match": True,
        })
        report_chain = claims["x-nvidia-gpu-attestation-report-cert-chain"]
        if case == "missing-ocsp-response-valid":
            report_chain.pop("x-nvidia-cert-ocsp-response-valid")
        elif case == "missing-driver-rim-version-match":
            claims.pop("x-nvidia-gpu-driver-rim-version-match")
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"result_code": 0, "claims": [claims]}),
            stderr="synthetic verifier diagnostics are not surfaced",
        )

    monkeypatch.setattr(qwen_gpu.shutil, "which", lambda _name: "/buyer/nvattest")
    monkeypatch.setattr(qwen_gpu.subprocess, "run", run_nvat)

    runtime = release_plan()["expected_runtime"]
    if case == "valid":
        execution, auth = private_client.prove(peer, runtime, 128)
        assert execution is not None
        assert auth["gpu_appraisal"]["verified"] is True
    elif case == "missing-ocsp-response-valid":
        with pytest.raises(ValueError, match="(?i)ocsp|response validity"):
            private_client.prove(peer, runtime, 128)
    else:
        with pytest.raises(ValueError, match="(?i)rim|version"):
            private_client.prove(peer, runtime, 128)

    assert len(invocations) == 1
    command, kwargs = invocations[0]
    assert command[:4] == ["/buyer/nvattest", "attest", "--device", "gpu"]
    assert command[command.index("--nonce") + 1] == gpu_nonce(peer.bundle["identity"]).hex()
    assert command[command.index("--nonce") + 1] == peer.bundle["gpu"]["evidences"][0]["nonce"]
    assert kwargs["capture_output"] is True
    assert kwargs["timeout"] == qwen_gpu._VERIFY_TIMEOUT_SECONDS
    assert len(peer.sent) == 1
    assert set(peer.sent[0]) == {"challenge", "runtime", "max_tokens", "transport"}
    assert all(not ("funding" in frame or "sealed" in frame or "chat" in frame)
               for frame in peer.sent)
