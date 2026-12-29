"""Buyer policy for a single fresh H100 report.

The measured worker includes qwen_gpu.verify, which returns a summary without
the certificate flags. Keep the stricter check on the buyer and evaluate the
full output of one local invocation before reducing it to that same summary.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from collections.abc import Mapping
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


def _local_claim(evidence: Mapping[str, Any], nonce: bytes) -> Mapping[str, Any]:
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

    if type(result.get("result_code")) is not int or result["result_code"] != 0:
        raise RuntimeError("buyer-local NVIDIA verifier rejected GPU evidence")
    claims = result.get("claims")
    if not isinstance(claims, list) or len(claims) != 1 or not isinstance(claims[0], Mapping):
        raise RuntimeError("buyer-local NVIDIA verifier returned an invalid claim set")
    return claims[0]


def verify(evidence: Mapping[str, Any], nonce: bytes) -> dict[str, Any]:
    """Require explicit success for every chain and firmware version check."""
    claim = _local_claim(evidence, nonce)
    policy_fields = {
        "ueid": claim.get("ueid"),
        "hwmodel": qwen_gpu.H100_HWMODEL,
        "driver_version": claim.get("x-nvidia-gpu-driver-version"),
        "vbios_version": claim.get("x-nvidia-gpu-vbios-version"),
    }
    if any(not isinstance(value, str) or not value.strip() for value in policy_fields.values()):
        raise RuntimeError("buyer-local NVIDIA verifier omitted required H100 claims")

    gpu_verification._verify_appraised_claims(claim, nonce, policy_fields)
    for chain_name in _CERT_CHAINS:
        chain = claim[f"x-nvidia-gpu-{chain_name}-cert-chain"]
        for signal in _OCSP_SIGNALS:
            if chain.get(signal) is not True:
                raise ValueError("NVIDIA OCSP freshness and response checks are required")
    for signal in _RIM_VERSION_MATCHES:
        if claim.get(signal) is not True:
            raise ValueError("NVIDIA RIM version matches are required")

    return {
        "verified": True,
        "nonce": "0x" + nonce.hex(),
        **policy_fields,
        "evidence_sha256": qwen_gpu.canonical_evidence_sha256(evidence),
    }
