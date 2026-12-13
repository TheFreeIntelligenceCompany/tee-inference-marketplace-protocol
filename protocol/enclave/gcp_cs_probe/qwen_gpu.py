"""Collect and buyer-appraise one NVIDIA H100's raw evidence for the Qwen probe.

Collection runs inside the measured Linux/amd64 workload and uses NVIDIA's
NVAT 2.1.0 CLI with NVML as its live source. Buyer appraisal uses a separately
selected local ``nvattest`` executable; the provider never supplies that path.
The caller must compare this appraisal's UEID, driver and VBIOS with the
independently verified Google Confidential Space claims.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from timp import gpu_verification


NVATTEST_PATH = "/opt/nvat/bin/nvattest"
# NVAT identifies the measured boot ROM. Google separately authenticates
# the H100 SKU. Both attestations must name the same device.
H100_HWMODEL = "GH100 A01 GSP BROM"
_NONCE_SIZE = 32
_MAX_EVIDENCE_BYTES = 2 * 1024 * 1024
_COLLECT_TIMEOUT_SECONDS = 120
_VERIFY_TIMEOUT_SECONDS = 180


def _nonce_hex(nonce: bytes) -> str:
    if not isinstance(nonce, bytes) or len(nonce) != _NONCE_SIZE:
        raise ValueError("GPU evidence nonce must be exactly 32 bytes")
    return nonce.hex()


def _decode_nonce(value: Any) -> bytes:
    if not isinstance(value, str):
        raise ValueError("GPU evidence nonce is missing")
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    try:
        decoded = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("GPU evidence nonce is invalid") from exc
    if len(decoded) != _NONCE_SIZE:
        raise ValueError("GPU evidence nonce must be 32 bytes")
    return decoded


def _validated_evidences(evidence: Any, nonce: bytes) -> list[Mapping[str, Any]]:
    _nonce_hex(nonce)
    if not isinstance(evidence, Mapping) or type(evidence.get("result_code")) is not int:
        raise ValueError("NVIDIA evidence collection result is invalid")
    if evidence["result_code"] != 0:
        raise ValueError("NVIDIA evidence collection failed")
    items = evidence.get("evidences")
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], Mapping):
        raise ValueError("single-H100 policy requires exactly one NVIDIA evidence item")

    item = items[0]
    if str(item.get("arch", "")).casefold() != "hopper":
        raise ValueError("NVIDIA evidence is not from a Hopper GPU")
    if _decode_nonce(item.get("nonce")) != nonce:
        raise ValueError("NVIDIA evidence nonce does not match the fresh challenge")
    for name in ("evidence", "certificate"):
        encoded = item.get(name)
        if not isinstance(encoded, str) or not encoded:
            raise ValueError(f"NVIDIA evidence {name} is missing")
        try:
            decoded = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError(f"NVIDIA evidence {name} is invalid base64") from exc
        if not decoded or len(decoded) > _MAX_EVIDENCE_BYTES:
            raise ValueError(f"NVIDIA evidence {name} has an invalid size")
    return items


def _run_json(command: list[str], timeout: int, operation: str) -> Mapping[str, Any]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"NVIDIA {operation} could not run") from exc
    if completed.returncode != 0:
        raise RuntimeError(f"NVIDIA {operation} failed")
    if not isinstance(completed.stdout, str) or len(completed.stdout.encode("utf-8")) > _MAX_EVIDENCE_BYTES:
        raise RuntimeError(f"NVIDIA {operation} returned an invalid response")
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"NVIDIA {operation} returned malformed JSON") from exc
    if not isinstance(result, Mapping):
        raise RuntimeError(f"NVIDIA {operation} returned an invalid response")
    return result


def canonical_evidence_sha256(evidence: Mapping[str, Any]) -> str:
    """Hash the exact semantic JSON object using deterministic UTF-8 encoding."""
    try:
        serialized = json.dumps(
            evidence,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise ValueError("NVIDIA evidence is not canonical JSON data") from exc
    return hashlib.sha256(serialized).hexdigest()


def collect(nonce: bytes) -> dict[str, Any]:
    """Collect one fresh raw H100 report and certificate chain through NVML."""
    nonce_hex = _nonce_hex(nonce)
    binary = shutil.which(NVATTEST_PATH)
    if binary is None:
        raise RuntimeError("pinned NVIDIA NVAT 2.1.0 collector is unavailable")
    command = [
        binary,
        "--format",
        "json",
        "collect-evidence",
        "--device",
        "gpu",
        "--gpu-evidence-source",
        "nvml",
        "--nonce",
        nonce_hex,
    ]
    result = _run_json(command, _COLLECT_TIMEOUT_SECONDS, "evidence collection")
    if type(result.get("result_code")) is not int or result.get("result_code") != 0:
        raise RuntimeError("NVIDIA evidence collection failed")
    _validated_evidences(result, nonce)
    return dict(result)


def verify(evidence: dict[str, Any], nonce: bytes) -> dict[str, Any]:
    """Appraise collected evidence locally and return safe claims for CS joining.

    The result proves only that the buyer-local NVIDIA verifier accepted this
    nonce-bound report and its certificate/RIM/OCSP checks. The caller must
    require an exact UEID match against signature-verified Google CS claims.
    """
    nonce_hex = _nonce_hex(nonce)
    evidences = _validated_evidences(evidence, nonce)
    nvattest_bin = os.environ.get("TIMP_NVATTEST_BIN", "nvattest")
    if not isinstance(nvattest_bin, str) or not nvattest_bin.strip():
        raise ValueError("buyer-local NVIDIA verifier path is invalid")
    binary = shutil.which(nvattest_bin)
    if binary is None:
        raise RuntimeError("buyer-local NVIDIA verifier is unavailable")

    with tempfile.TemporaryDirectory(prefix="timp-qwen-gpu-evidence-") as directory:
        evidence_file = Path(directory) / "gpu-evidence.json"
        evidence_file.write_text(
            json.dumps(evidences, separators=(",", ":"), ensure_ascii=True),
            encoding="ascii",
        )
        command = [
            binary,
            "attest",
            "--device",
            "gpu",
            "--verifier",
            "local",
            "--gpu-evidence-source",
            "file",
            "--gpu-evidence-file",
            str(evidence_file),
            "--nonce",
            nonce_hex,
            "--format",
            "json",
        ]
        result = _run_json(command, _VERIFY_TIMEOUT_SECONDS, "local appraisal")

    if type(result.get("result_code")) is not int or result.get("result_code") != 0:
        raise RuntimeError("buyer-local NVIDIA verifier rejected GPU evidence")
    claims = result.get("claims")
    if not isinstance(claims, list) or len(claims) != 1 or not isinstance(claims[0], Mapping):
        raise RuntimeError("buyer-local NVIDIA verifier returned an invalid claim set")
    claim = claims[0]
    policy_fields = {
        "ueid": claim.get("ueid"),
        "hwmodel": H100_HWMODEL,
        "driver_version": claim.get("x-nvidia-gpu-driver-version"),
        "vbios_version": claim.get("x-nvidia-gpu-vbios-version"),
    }
    if any(not isinstance(value, str) or not value.strip() for value in policy_fields.values()):
        raise RuntimeError("buyer-local NVIDIA verifier omitted required H100 claims")
    gpu_verification._verify_appraised_claims(claim, nonce, policy_fields)

    return {
        "verified": True,
        "nonce": "0x" + nonce_hex,
        "ueid": policy_fields["ueid"],
        "hwmodel": policy_fields["hwmodel"],
        "driver_version": policy_fields["driver_version"],
        "vbios_version": policy_fields["vbios_version"],
        "evidence_sha256": canonical_evidence_sha256(evidence),
    }


__all__ = ["canonical_evidence_sha256", "collect", "verify"]
