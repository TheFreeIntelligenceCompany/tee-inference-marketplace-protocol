"""Signed buyer integration tests for strict local H100 appraisal."""

from __future__ import annotations

import hashlib
import json
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

import private_client
import private_gpu_policy
import private_restart
import qwen_gpu
from private_release import release_plan
from private_transport import encode
from qwen_link import digest, gpu_nonce
import test_private_attestation as attestation_fixtures
import test_private_boot_replacement as restart_fixtures
import test_private_signed_approval as signed_fixtures
import test_qwen_gpu as gpu_fixtures
from test_private_signed_approval import proof_signer


_EXPECTED_INSTANCE = "gpu-job-19:123456789"
_RIM_DRIVER = "x-nvidia-gpu-driver-rim-version-match"


def _install_nvat(monkeypatch, *, missing_rim=False):
    calls = []
    monkeypatch.setenv("TIMP_NVATTEST_BIN", "/buyer/nvattest")
    monkeypatch.setattr(qwen_gpu.shutil, "which", lambda name: name)

    def run(command, **kwargs):
        calls.append((command, kwargs))
        nonce = bytes.fromhex(command[command.index("--nonce") + 1])
        claims = gpu_fixtures._claims(nonce)
        claims.update({
            "ueid": str(int("01" * 20, 16)),
            "x-nvidia-gpu-driver-version": "550.90",
            "x-nvidia-gpu-vbios-version": "96.00.5e.00.01",
            "x-nvidia-gpu-driver-rim-version-match": True,
            "x-nvidia-gpu-vbios-rim-version-match": True,
        })
        if missing_rim:
            claims.pop(_RIM_DRIVER)
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"result_code": 0, "claims": [claims]}),
            stderr="synthetic local verifier diagnostics",
        )

    monkeypatch.setattr(qwen_gpu.subprocess, "run", run)
    return calls


def _signed_peer(monkeypatch, signer, *, case="valid"):
    attestation_fixtures._use_synthetic_launch_policy(monkeypatch)
    base_launch_claims = attestation_fixtures._launch_policy_claims

    def launch_claims_with_synthetic_instance():
        claims = base_launch_claims()
        claims["submods"]["gce"]["instance_id"] = "123456789"
        return claims

    monkeypatch.setattr(attestation_fixtures, "_launch_policy_claims",
                        launch_claims_with_synthetic_instance)
    monkeypatch.setattr(private_client.verify, "fetch_google_jwks", lambda: signer.jwks)
    der = restart_fixtures._synthetic_observation(1).der
    build, _ = signed_fixtures._signed_bundle_builder(signer, case, tls_der=der)
    peer = signed_fixtures._ProofPeer(build)
    peer.tls_der = der
    return peer


def _assert_private_review(review, peer):
    assert review.proof_sha256 == digest(b"proof", peer.bundle).hex()
    assert review.evidence_sha256 == qwen_gpu.canonical_evidence_sha256(peer.bundle["gpu"])
    assert review.nonce_sha256 == hashlib.sha256(
        gpu_nonce(peer.bundle["identity"]),
    ).hexdigest()
    assert review.shared_claim_checks is True
    assert review.strict_claim_checks is True
    assert len(review.signals) == 8
    assert all(type(value) is bool and value is True for value in review.signals.values())


def _assert_public_challenge_only(peer):
    assert len(peer.sent) == 1
    assert set(peer.sent[0]) == {"challenge", "runtime", "max_tokens", "transport"}
    assert all(not ({"funding", "sealed", "chat"} & set(frame)) for frame in peer.sent)


def test_signed_proof_binds_strict_gpu_review_without_exporting_review(
        monkeypatch, proof_signer):
    peer = _signed_peer(monkeypatch, proof_signer)
    calls = _install_nvat(monkeypatch)
    review = private_gpu_policy.GPUReview()

    execution, auth = private_client.prove(
        peer, release_plan()["expected_runtime"], 128, controls=True,
        expected_instance=_EXPECTED_INSTANCE, _gpu_review=review,
    )

    assert execution is not None
    _assert_private_review(review, peer)
    _assert_public_challenge_only(peer)
    assert len(calls) == 1
    assert set(auth) == {
        "proof", "challenge", "tls", "checked_at", "google_public_keys",
        "gpu_appraisal", "rejected",
    }
    assert set(auth["gpu_appraisal"]) == {
        "verified", "nonce", "ueid", "hwmodel", "driver_version",
        "vbios_version", "evidence_sha256",
    }
    assert "review" not in auth and "signals" not in auth
    assert "proof_sha256" not in auth and "evidence_sha256" not in auth
    assert "nonce_sha256" not in auth
    assert auth["rejected"] == ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]


def test_signed_proof_refuses_missing_rim_signal_but_retains_review_diagnostics(
        monkeypatch, proof_signer):
    peer = _signed_peer(monkeypatch, proof_signer)
    calls = _install_nvat(monkeypatch, missing_rim=True)
    review = private_gpu_policy.GPUReview()

    with pytest.raises(ValueError, match="(?i)rim|version"):
        private_client.prove(
            peer, release_plan()["expected_runtime"], 128, controls=True,
            expected_instance=_EXPECTED_INSTANCE, _gpu_review=review,
        )

    assert review.proof_sha256 == digest(b"proof", peer.bundle).hex()
    assert review.evidence_sha256 == qwen_gpu.canonical_evidence_sha256(peer.bundle["gpu"])
    assert review.nonce_sha256 == hashlib.sha256(
        gpu_nonce(peer.bundle["identity"]),
    ).hexdigest()
    assert review.signals[_RIM_DRIVER] == "missing"
    assert review.shared_claim_checks is True
    assert review.strict_claim_checks is False
    assert len(calls) == 1
    _assert_public_challenge_only(peer)


def test_wrong_google_challenge_is_refused_before_local_nvat(monkeypatch, proof_signer):
    peer = _signed_peer(monkeypatch, proof_signer, case="wrong-nonce")
    calls = _install_nvat(monkeypatch)
    review = private_gpu_policy.GPUReview()

    with pytest.raises((ValueError, private_client.verify.VerificationError)):
        private_client.prove(
            peer, release_plan()["expected_runtime"], 128, controls=True,
            expected_instance=_EXPECTED_INSTANCE, _gpu_review=review,
        )

    assert review.signals is None
    assert calls == []
    _assert_public_challenge_only(peer)


@pytest.mark.parametrize("missing", ["instance pin", "negative controls"])
def test_gpu_review_opt_in_requires_pin_and_controls_before_network(
        monkeypatch, proof_signer, missing):
    peer = _signed_peer(monkeypatch, proof_signer)
    calls = _install_nvat(monkeypatch)
    review = private_gpu_policy.GPUReview()
    kwargs = {"expected_instance": _EXPECTED_INSTANCE, "controls": True}
    if missing == "instance pin":
        kwargs["expected_instance"] = None
    else:
        kwargs["controls"] = False

    with pytest.raises(ValueError):
        private_client.prove(
            peer, release_plan()["expected_runtime"], 128,
            _gpu_review=review, **kwargs,
        )

    assert peer.sent == []
    assert calls == []
    assert review.signals is None


@pytest.mark.parametrize("result", ["closed", "missing-rim", "no-close"])
def test_review_cli_binds_the_signed_proof_and_waits_for_cleanup(
        monkeypatch, tmp_path, capsys, proof_signer, result):
    import private_gpu_review

    peer = _signed_peer(monkeypatch, proof_signer)
    calls = _install_nvat(monkeypatch, missing_rim=result == "missing-rim")
    transmit = peer.sendall

    def send(packet):
        transmit(packet)
        if peer.sent[-1] == {"probe": "finish"} and result == "closed":
            reply = encode({"probe": "closed"})
            peer._incoming.extend(len(reply).to_bytes(4, "big") + reply)

    monkeypatch.setattr(peer, "sendall", send)
    monkeypatch.setattr(private_restart, "connect", lambda: nullcontext(peer))
    tmp_path.chmod(0o700)
    output = tmp_path / "private-review.json"
    code = private_gpu_review.main([
        "--expected-instance", _EXPECTED_INSTANCE, "--criteria-sha256", "1" * 64,
        "--output", str(output),
    ])
    raw = output.read_bytes()
    record = json.loads(raw)
    log = capsys.readouterr()
    assert len(calls) == 1
    assert record["proof_sha256"] == digest(b"proof", peer.bundle).hex()
    assert record["evidence_sha256"] == qwen_gpu.canonical_evidence_sha256(peer.bundle["gpu"])
    assert record["nonce_sha256"] == hashlib.sha256(gpu_nonce(peer.bundle["identity"])).hexdigest()
    assert record["strict_claim_checks"] is (result != "missing-rim")
    assert record["signals"][_RIM_DRIVER] == ("missing" if result == "missing-rim" else True)
    assert record["outcome"] == ("observed" if result == "closed" else "incomplete")
    assert (code == 0) is (result == "closed")
    assert peer.sent[1:] == ([] if result == "missing-rim" else [{"probe": "finish"}])
    if result == "closed":
        assert record["session"]["certificate_sha256"] == hashlib.sha256(peer.tls_der).hexdigest()
    else:
        assert record["session"] is None
    for private in (peer.bundle["google"]["token"], peer.bundle["identity"]["challenge"],
                    peer.bundle["gpu"]["evidences"][0]["evidence"], _EXPECTED_INSTANCE):
        assert private not in raw.decode() + log.out + log.err
