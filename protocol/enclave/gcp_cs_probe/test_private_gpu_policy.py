"""Strict buyer checks for NVIDIA OCSP and RIM policy claims."""

import base64
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

import private_client
import qwen_gpu


NONCE = bytes.fromhex("12" * 32)


def _input_claims():
    claims = {
        "x-nvidia-device-type": "gpu", "secboot": True, "dbgstat": "disabled",
        "measres": "success", "eat_nonce": NONCE.hex(),
        "ueid": "GPU-0123456789abcdef", "hwmodel": "GH100 A01 GSP BROM",
        "x-nvidia-gpu-driver-version": "580.196.07",
        "x-nvidia-gpu-vbios-version": "96.00.9F.00.01",
        "x-nvidia-attestation-warning": False,
        "x-nvidia-gpu-attestation-report-nonce-match": True,
        "x-nvidia-gpu-attestation-report-signature-verified": True,
        "x-nvidia-gpu-attestation-report-cert-chain-fwid-match": True,
        "x-nvidia-gpu-driver-rim-signature-verified": True,
        "x-nvidia-gpu-vbios-rim-signature-verified": True,
        "x-nvidia-gpu-driver-rim-version-match": True,
        "x-nvidia-gpu-vbios-rim-version-match": True,
        "x-provider-verified": True,
    }
    for name in ("attestation-report", "driver-rim", "vbios-rim"):
        claims[f"x-nvidia-gpu-{name}-cert-chain"] = {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good",
            "x-nvidia-cert-ocsp-nonce-matches": True,
            "x-nvidia-cert-ocsp-response-valid": True,
        }
    evidence = {
        "result_code": 0,
        "evidences": [{
            "arch": "HOPPER", "nonce": NONCE.hex(),
            "evidence": base64.b64encode(b"synthetic-report").decode("ascii"),
            "certificate": base64.b64encode(b"synthetic-chain").decode("ascii"),
        }],
    }
    return evidence, claims


def _install_vendor_result(monkeypatch, evidence, claims, *, stdout=None, returncode=0):
    if stdout is None:
        stdout = json.dumps({"result_code": 0, "claims": [claims]})
    calls = []
    monkeypatch.setenv("TIMP_NVATTEST_BIN", "/buyer/nvattest")
    monkeypatch.setattr(qwen_gpu.shutil, "which", lambda name: name if name == "/buyer/nvattest" else None)

    def run(command, **kwargs):
        path = Path(command[command.index("--gpu-evidence-file") + 1])
        calls.append((command, kwargs, path))
        assert path.is_file()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert json.loads(path.read_text(encoding="ascii")) == evidence["evidences"]
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="PRIVATE_STDERR_SENTINEL")

    monkeypatch.setattr(qwen_gpu.subprocess, "run", run)
    return calls


def _require_cleanup(calls):
    assert len(calls) == 1
    path = calls[0][2]
    assert not path.exists()
    assert not path.parent.exists()


def test_buyer_verifies_one_local_nvat_result_and_returns_only_pinned_summary(monkeypatch):
    evidence, claims = _input_claims()
    calls = _install_vendor_result(monkeypatch, evidence, claims)

    result = private_client.verify_nvidia(evidence, NONCE)

    _require_cleanup(calls)
    assert calls[0][0][:4] == ["/buyer/nvattest", "attest", "--device", "gpu"]
    assert calls[0][0][calls[0][0].index("--verifier") + 1] == "local"
    assert calls[0][0][calls[0][0].index("--nonce") + 1] == NONCE.hex()
    assert calls[0][1]["timeout"] == 180
    assert result == {
        "verified": True, "nonce": "0x" + NONCE.hex(),
        "ueid": "GPU-0123456789abcdef", "hwmodel": "GH100 A01 GSP BROM",
        "driver_version": "580.196.07", "vbios_version": "96.00.9F.00.01",
        "evidence_sha256": qwen_gpu.canonical_evidence_sha256(evidence),
    }


@pytest.mark.parametrize(("chain", "field"), [
    ("attestation-report", "x-nvidia-cert-ocsp-nonce-matches"),
    ("attestation-report", "x-nvidia-cert-ocsp-response-valid"),
    ("driver-rim", "x-nvidia-cert-ocsp-nonce-matches"),
    ("driver-rim", "x-nvidia-cert-ocsp-response-valid"),
    ("vbios-rim", "x-nvidia-cert-ocsp-nonce-matches"),
    ("vbios-rim", "x-nvidia-cert-ocsp-response-valid"),
    ("driver-rim-version", "x-nvidia-gpu-driver-rim-version-match"),
    ("vbios-rim-version", "x-nvidia-gpu-vbios-rim-version-match"),
])
@pytest.mark.parametrize("bad", ["missing", False, 1])
def test_buyer_requires_every_ocsp_and_rim_match_signal(monkeypatch, chain, field, bad):
    evidence, claims = _input_claims()
    target = claims[f"x-nvidia-gpu-{chain}-cert-chain"] if chain in (
        "attestation-report", "driver-rim", "vbios-rim"
    ) else claims
    if bad == "missing":
        target.pop(field)
    else:
        target[field] = bad
    calls = _install_vendor_result(monkeypatch, evidence, claims)

    with pytest.raises(ValueError):
        private_client.verify_nvidia(evidence, NONCE)

    _require_cleanup(calls)


def test_stale_gpu_challenge_is_rejected_before_nvat(monkeypatch):
    evidence, claims = _input_claims()
    evidence["evidences"][0]["nonce"] = (bytes.fromhex("34" * 32)).hex()
    calls = _install_vendor_result(monkeypatch, evidence, claims)

    with pytest.raises(ValueError, match="nonce"):
        private_client.verify_nvidia(evidence, NONCE)

    assert calls == []


@pytest.mark.parametrize("failure", [
    "nonzero_result", "false_result", "zero_claims", "multiple_claims",
    "process_error", "oversized_stdout", "malformed_stdout",
])
def test_vendor_invocation_failures_are_sanitized_and_clean_temp_evidence(monkeypatch, failure):
    evidence, claims = _input_claims()
    result = {"result_code": 0, "claims": [claims], "private": "BUYER_PLAINTEXT_SENTINEL"}
    if failure == "nonzero_result":
        result["result_code"] = 2
    elif failure == "false_result":
        result["result_code"] = False
    elif failure == "zero_claims":
        result["claims"] = []
    elif failure == "multiple_claims":
        result["claims"] = [claims, claims]
    elif failure == "oversized_stdout":
        monkeypatch.setattr(qwen_gpu, "_MAX_EVIDENCE_BYTES", 32)
    stdout = "BUYER_PLAINTEXT_SENTINEL" if failure == "malformed_stdout" else json.dumps(result)
    calls = _install_vendor_result(monkeypatch, evidence, claims, stdout=stdout,
                                   returncode=int(failure == "process_error"))

    with pytest.raises(RuntimeError) as error:
        private_client.verify_nvidia(evidence, NONCE)

    _require_cleanup(calls)
    assert "BUYER_PLAINTEXT_SENTINEL" not in str(error.value)
    assert "PRIVATE_STDERR_SENTINEL" not in str(error.value)
