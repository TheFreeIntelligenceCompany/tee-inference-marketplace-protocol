from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest


PROTOCOL_DIR = Path(__file__).resolve().parents[2]
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

from enclave.gcp_cs_probe import qwen_gpu  # noqa: E402


NONCE = bytes.fromhex("12" * 32)


def _evidence(nonce: bytes = NONCE) -> dict:
    return {
        "result_code": 0,
        "result_message": "Ok",
        "evidences": [
            {
                "arch": "HOPPER",
                "nonce": nonce.hex(),
                "evidence": base64.b64encode(b"spdm-report").decode("ascii"),
                "certificate": base64.b64encode(b"certificate-chain").decode("ascii"),
            }
        ],
    }


def _claims(nonce: bytes = NONCE) -> dict:
    claims = {
        "x-nvidia-device-type": "gpu",
        "secboot": True,
        "dbgstat": "disabled",
        "measres": "success",
        "eat_nonce": nonce.hex(),
        "ueid": "GPU-0123456789abcdef",
        "hwmodel": qwen_gpu.H100_HWMODEL,
        "x-nvidia-gpu-driver-version": "580.196.07",
        "x-nvidia-gpu-vbios-version": "96.00.9F.00.01",
        "x-nvidia-gpu-attestation-warning": False,
    }
    for suffix in qwen_gpu.gpu_verification._VERIFIED_CLAIMS:
        claims[f"x-nvidia-gpu-{suffix}"] = True
    for component in qwen_gpu.gpu_verification._CERT_CHAINS:
        claims[f"x-nvidia-gpu-{component}-cert-chain"] = {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good",
            "x-nvidia-cert-ocsp-nonce-matches": True,
            "x-nvidia-cert-ocsp-response-valid": True,
        }
    return claims


def test_collect_uses_pinned_nvml_cli_and_preserves_raw_report() -> None:
    raw = _evidence()

    class Result:
        returncode = 0
        stdout = json.dumps(raw)
        stderr = "must not be surfaced"

    with patch.object(qwen_gpu.shutil, "which", return_value=qwen_gpu.NVATTEST_PATH), patch.object(
        qwen_gpu.subprocess, "run", return_value=Result()
    ) as run:
        result = qwen_gpu.collect(NONCE)

    assert result == raw
    command = run.call_args.args[0]
    assert command[:4] == [qwen_gpu.NVATTEST_PATH, "--format", "json", "collect-evidence"]
    assert "--gpu-evidence-source" in command
    assert command[command.index("--nonce") + 1] == NONCE.hex()
    assert run.call_args.kwargs["capture_output"] is True


@pytest.mark.parametrize(
    "raw",
    [
        {"result_code": 0, "evidences": []},
        {"result_code": 0, "evidences": [_evidence()["evidences"][0]] * 2},
        {"result_code": 1, "evidences": [_evidence()["evidences"][0]]},
        {"result_code": True, "evidences": [_evidence()["evidences"][0]]},
    ],
)
def test_collect_rejects_non_success_or_non_single_gpu(raw: dict) -> None:
    class Result:
        returncode = 0
        stdout = json.dumps(raw)
        stderr = "private driver detail"

    with patch.object(qwen_gpu.shutil, "which", return_value=qwen_gpu.NVATTEST_PATH), patch.object(
        qwen_gpu.subprocess, "run", return_value=Result()
    ):
        with pytest.raises((RuntimeError, ValueError)) as error:
            qwen_gpu.collect(NONCE)
    assert "private driver detail" not in str(error.value)


def test_collect_rejects_stale_nonce_and_invalid_evidence_bytes() -> None:
    stale = _evidence(bytes.fromhex("34" * 32))

    class StaleResult:
        returncode = 0
        stdout = json.dumps(stale)
        stderr = ""

    with patch.object(qwen_gpu.shutil, "which", return_value=qwen_gpu.NVATTEST_PATH), patch.object(
        qwen_gpu.subprocess, "run", return_value=StaleResult()
    ):
        with pytest.raises(ValueError, match="nonce"):
            qwen_gpu.collect(NONCE)

    malformed = _evidence()
    malformed["evidences"][0]["certificate"] = "not-base64!"

    class MalformedResult:
        returncode = 0
        stdout = json.dumps(malformed)
        stderr = ""

    with patch.object(qwen_gpu.shutil, "which", return_value=qwen_gpu.NVATTEST_PATH), patch.object(
        qwen_gpu.subprocess, "run", return_value=MalformedResult()
    ):
        with pytest.raises(ValueError, match="certificate"):
            qwen_gpu.collect(NONCE)


def test_verify_appraises_locally_and_returns_public_identity_claims() -> None:
    appraised = {"result_code": 0, "claims": [_claims()]}

    class Result:
        returncode = 0
        stdout = json.dumps(appraised)
        stderr = "must not be surfaced"

    with patch.object(qwen_gpu.shutil, "which", return_value="/buyer/nvattest"), patch.object(
        qwen_gpu.subprocess, "run", return_value=Result()
    ) as run:
        result = qwen_gpu.verify(_evidence(), NONCE)

    command = run.call_args.args[0]
    assert command[:4] == ["/buyer/nvattest", "attest", "--device", "gpu"]
    assert "local" in command
    assert command[command.index("--nonce") + 1] == NONCE.hex()
    assert result == {
        "verified": True,
        "nonce": "0x" + NONCE.hex(),
        "ueid": "GPU-0123456789abcdef",
        "hwmodel": qwen_gpu.H100_HWMODEL,
        "driver_version": "580.196.07",
        "vbios_version": "96.00.9F.00.01",
        "evidence_sha256": hashlib.sha256(
            json.dumps(_evidence(), sort_keys=True, separators=(",", ":")).encode("ascii")
        ).hexdigest(),
    }


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"eat_nonce": bytes.fromhex("56" * 32).hex()}, "nonce"),
        ({"hwmodel": "NVIDIA H100 SXM5"}, "hwmodel"),
        ({"x-nvidia-gpu-attestation-warning": True}, "warning"),
        ({"measres": "mismatch"}, "measurements"),
    ],
)
def test_verify_rejects_nonce_warning_measurement_and_non_h100_claims(changes: dict, message: str) -> None:
    claims = _claims()
    claims.update(changes)

    class Result:
        returncode = 0
        stdout = json.dumps({"result_code": 0, "claims": [claims]})
        stderr = "private verifier detail"

    with patch.object(qwen_gpu.shutil, "which", return_value="/buyer/nvattest"), patch.object(
        qwen_gpu.subprocess, "run", return_value=Result()
    ):
        with pytest.raises(ValueError, match=message):
            qwen_gpu.verify(_evidence(), NONCE)


def test_verify_rejects_stale_evidence_before_appraisal() -> None:
    with pytest.raises(ValueError, match="nonce"):
        qwen_gpu.verify(_evidence(bytes.fromhex("78" * 32)), NONCE)


def test_verify_rejects_expired_or_invalid_ocsp_status() -> None:
    claims = _claims()
    claims["x-nvidia-gpu-attestation-report-cert-chain"][
        "x-nvidia-cert-ocsp-response-valid"
    ] = False

    class Result:
        returncode = 0
        stdout = json.dumps({"result_code": 0, "claims": [claims]})
        stderr = "private verifier detail"

    with patch.object(qwen_gpu.shutil, "which", return_value="/buyer/nvattest"), patch.object(
        qwen_gpu.subprocess, "run", return_value=Result()
    ):
        with pytest.raises(ValueError, match="response validity check failed"):
            qwen_gpu.verify(_evidence(), NONCE)
