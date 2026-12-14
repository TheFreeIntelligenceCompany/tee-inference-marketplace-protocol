"""Buyer policy for a single fresh H100 report.

The measured worker includes qwen_gpu.verify, which returns a summary without
the certificate flags. Keep the stricter check on the buyer and evaluate the
full output of one local invocation before reducing it to that same summary.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import qwen_gpu
from timp import gpu_verification


_OCSP_SIGNALS = (
    "x-nvidia-cert-ocsp-nonce-matches",
    "x-nvidia-cert-ocsp-response-valid",
)
_CERT_CHAINS = (
    "attestation-report",
    "driver-rim",
    "vbios-rim",
)
_RIM_VERSION_MATCHES = (
    "x-nvidia-gpu-driver-rim-version-match",
    "x-nvidia-gpu-vbios-rim-version-match",
)


@dataclass(slots=True)
class GPUReview:
    """One local observation. Never an identity, an approval or a verifier."""

    proof_sha256: str | None = None
    evidence_sha256: str | None = None
    nonce_sha256: str | None = None
    signals: dict[str, bool | str] | None = None
    shared_claim_checks: bool | None = None
    strict_claim_checks: bool | None = None


def _signal(container: Any, key: str) -> bool | str:
    if not isinstance(container, Mapping):
        return "invalid"
    if key not in container:
        return "missing"
    value = container[key]
    return value if type(value) is bool else "invalid"


def _signals(claim: Mapping[str, Any]) -> dict[str, bool | str]:
    # Project only these eight fields, even on rejection. A rejected value can
    # itself be arbitrary text, a device identifier or a nested object.
    signals = {key: _signal(claim, key) for key in _RIM_VERSION_MATCHES}
    for component in _CERT_CHAINS:
        name = f"x-nvidia-gpu-{component}-cert-chain"
        for key in _OCSP_SIGNALS:
            signals[f"{name}.{key}"] = _signal(claim.get(name, {}), key)
    return signals


def verify(evidence: Mapping[str, Any], nonce: bytes, *,
           _review: GPUReview | None = None) -> dict[str, Any]:
    """Require explicit success for every chain and firmware version check."""
    if _review is not None:
        if type(_review) is not GPUReview or _review.nonce_sha256 is not None:
            raise ValueError("a fresh buyer GPU review is required")
        qwen_gpu._nonce_hex(nonce)
        _review.nonce_sha256 = hashlib.sha256(nonce).hexdigest()
        _review.evidence_sha256 = qwen_gpu.canonical_evidence_sha256(evidence)

    evidences = qwen_gpu._validated_evidences(evidence, nonce)
    nvattest_bin = os.environ.get("TIMP_NVATTEST_BIN", "nvattest")
    if not nvattest_bin.strip():
        raise ValueError("buyer-local NVIDIA verifier path is invalid")
    binary = shutil.which(nvattest_bin)
    if binary is None:
        raise RuntimeError("buyer-local NVIDIA verifier is unavailable")

    with tempfile.TemporaryDirectory(prefix="timp-private-gpu-evidence-") as directory:
        evidence_file = Path(directory) / "gpu-evidence.json"
        fd = os.open(evidence_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as output:
            output.write(json.dumps(evidences, separators=(",", ":"), ensure_ascii=True))
        command = [
            binary, "attest", "--device", "gpu", "--verifier", "local",
            "--gpu-evidence-source", "file", "--gpu-evidence-file", str(evidence_file),
            "--nonce", nonce.hex(), "--format", "json",
        ]
        result = qwen_gpu._run_json(command, qwen_gpu._VERIFY_TIMEOUT_SECONDS, "local appraisal")
        # Capture the local decision while the evidence directory still exists.
        # A cleanup exception prevents the caller from receiving an approval.
        return _check_result(result, evidence, nonce, _review)


def _check_result(result: Mapping[str, Any], evidence: Mapping[str, Any],
                  nonce: bytes, _review: GPUReview | None) -> dict[str, Any]:
    if type(result.get("result_code")) is not int:
        raise RuntimeError("buyer-local NVIDIA verifier rejected GPU evidence")
    claims = result.get("claims")
    if not isinstance(claims, list) or len(claims) != 1 or not isinstance(claims[0], Mapping):
        raise RuntimeError("buyer-local NVIDIA verifier returned an invalid claim set")
    claim = claims[0]
    if _review is not None:
        _review.signals = _signals(claim)
        _review.shared_claim_checks = _review.strict_claim_checks = False
    if result["result_code"] != 0:
        raise RuntimeError("buyer-local NVIDIA verifier rejected GPU evidence")

    policy_fields = {
        "ueid": claim.get("ueid"),
        "hwmodel": qwen_gpu.H100_HWMODEL,
        "driver_version": claim.get("x-nvidia-gpu-driver-version"),
        "vbios_version": claim.get("x-nvidia-gpu-vbios-version"),
    }
    if any(not isinstance(value, str) or not value.strip() for value in policy_fields.values()):
        raise RuntimeError("buyer-local NVIDIA verifier omitted required H100 claims")

    gpu_verification._verify_appraised_claims(claim, nonce, policy_fields)
    if _review is not None:
        _review.shared_claim_checks = True
    for chain_name in _CERT_CHAINS:
        chain = claim[f"x-nvidia-gpu-{chain_name}-cert-chain"]
        for signal in _OCSP_SIGNALS:
            if chain.get(signal) is not True:
                raise ValueError("NVIDIA OCSP freshness and response checks are required")
    for signal in _RIM_VERSION_MATCHES:
        if claim.get(signal) is not True:
            raise ValueError("NVIDIA RIM version matches are required")

    if _review is not None:
        _review.strict_claim_checks = True
    return {
        "verified": True,
        "nonce": "0x" + nonce.hex(),
        **policy_fields,
        "evidence_sha256": qwen_gpu.canonical_evidence_sha256(evidence),
    }
