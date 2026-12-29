"""Buyer-local NVIDIA GPU evidence appraisal.

This module treats the provider's GPU status fields as transport metadata only.
Acceptance requires NVIDIA's local ``nvattest`` verifier to appraise the raw
evidence and a buyer-selected profile to match the resulting claims.

This T07 implementation supports exactly one NVIDIA GPU and the evidence
shape consumed by ``nvattest``'s local verifier. It does not establish that the
GPU is attached to this TLS session, that a protected device session reaches
the measured workload, or that all workers are inventoried; those are T08/T09
deployment properties and must remain unqualified until separately measured.
The exact profile (UEID, hardware model, driver and VBIOS) must come from
buyer-controlled policy. Tests use synthetic appraiser output and are not
hardware qualification.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from collections.abc import Mapping
from typing import Any

import requests

from timp.buyer import CollateralError
from timp.enclave import compute_report_data

_POLICY_FIELDS = ("ueid", "hwmodel", "driver_version", "vbios_version")
_VERIFIED_CLAIMS = (
    "attestation-report-nonce-match",
    "attestation-report-signature-verified",
    "attestation-report-cert-chain-fwid-match",
    "driver-rim-signature-verified",
    "vbios-rim-signature-verified",
    "driver-rim-version-match",
    "vbios-rim-version-match",
)
_CERT_CHAINS = ("attestation-report", "driver-rim", "vbios-rim")


def _decode_hex(value: Any, name: str, expected_length: int) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"GPU attestation {name} must be hex")
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"GPU attestation {name} is invalid hex") from exc
    if len(raw) != expected_length:
        raise ValueError(f"GPU attestation {name} must be {expected_length} bytes")
    return raw


def gpu_report_data(
    meter_address: str, tls_spki_sha256: bytes, e2ee_pubkey: bytes, challenge: bytes
) -> bytes:
    """Recompute the nonce NVIDIA evidence must carry: the `timp.attest.v2` TDX report data."""
    if not isinstance(meter_address, str) or not meter_address.startswith("0x"):
        raise ValueError("GPU attestation meter address is invalid")
    try:
        meter = bytes.fromhex(meter_address[2:])
    except ValueError as exc:
        raise ValueError("GPU attestation meter address is invalid") from exc
    if len(meter) != 20:
        raise ValueError("GPU attestation meter address must be 20 bytes")
    if not isinstance(tls_spki_sha256, bytes) or len(tls_spki_sha256) != 32:
        raise ValueError("GPU attestation TLS SPKI must be 32 bytes")
    if not isinstance(challenge, bytes) or not 1 <= len(challenge) <= 64:
        raise ValueError("GPU attestation challenge must be 1 to 64 bytes")
    if not isinstance(e2ee_pubkey, bytes) or len(e2ee_pubkey) != 32:
        raise ValueError("GPU attestation E2EE key must be 32 bytes")
    return compute_report_data(
        meter_address, challenge, tls_pubkey_sha256=tls_spki_sha256, e2ee_pubkey=e2ee_pubkey
    )


def _claim(claims: Mapping[str, Any], suffix: str) -> Any:
    return claims.get(f"x-nvidia-gpu-{suffix}")


def _require(condition: bool, detail: str) -> None:
    if not condition:
        raise ValueError(f"NVIDIA GPU evidence rejected: {detail}")


# nvattest reads evidence from a stranger, so it gets none of the caller's keys, addresses or tokens.
_VERIFIER_ENV = (
    "PATH", "HOME", "TMPDIR", "LANG", "LD_LIBRARY_PATH", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
)  # fmt: skip


# nvattest exits with its result_code, cut to one byte. NVIDIA/attestation-sdk: codes in
# nv-attestation-sdk-cpp/include/nvat.h.in, exit status in nv-attestation-cli/src/attest.cpp.
# Rate limited, no connection, OCSP responder failed, OCSP refuses this computer: evidence cannot cause these.
_SERVICE_FAILURES = frozenset({15, 103, 202, 205})
# INTERNAL_ERROR (also how an unreachable service ends, see src/nv_http.cpp), RIM_FORBIDDEN and
# RIM_INTERNAL_ERROR. Evidence may cause these too, so they count only if NVIDIA does not answer us either.
_RIM = "https://rim.attestation.nvidia.com"
_UNCLEAR_FAILURES = {2: (_RIM, "https://ocsp.ndis.nvidia.com"), 101: (_RIM,), 102: (_RIM,)}
NVATTEST_SECONDS = 180
NVIDIA_PROBE_SECONDS = 10


def _nvidia_is_down(services: tuple[str, ...]) -> bool:
    """Ask NVIDIA ourselves. Nothing that a provider sends can change the answer."""
    # ponytail: only the first page is asked. A service that answers it and lets the real request time out
    # still counts as up, so the machine is refused. Ask a real certificate or RIM if that happens.
    for url in services:
        try:
            if requests.head(url, timeout=NVIDIA_PROBE_SECONDS, allow_redirects=False).status_code >= 500:
                return True
        except requests.exceptions.SSLError:
            continue  # It answers. A broken list of certificates here must not excuse a machine.
        except requests.RequestException:
            return True
    return False


def _appraise_with_nvattest(
    evidence: list[Any], nonce: bytes, nvattest_bin: str
) -> list[Mapping[str, Any]]:
    binary = shutil.which(nvattest_bin)
    if binary is None:
        raise CollateralError(
            f"buyer-local NVIDIA GPU verification requires {nvattest_bin!r} on PATH"
        )
    with tempfile.TemporaryDirectory(prefix="timp-gpu-evidence-") as directory:
        evidence_path = Path(directory) / "gpu-evidence.json"
        evidence_path.write_text(json.dumps(evidence, separators=(",", ":")), encoding="utf-8")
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
            str(evidence_path),
            "--nonce",
            nonce.hex(),
            "--format",
            "json",
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=NVATTEST_SECONDS,
                check=False,
                env={name: os.environ[name] for name in _VERIFIER_ENV if name in os.environ},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise CollateralError(f"buyer-local nvattest could not run: {type(exc).__name__}") from exc
    status = completed.returncode
    if status in _SERVICE_FAILURES or (
        status in _UNCLEAR_FAILURES and _nvidia_is_down(_UNCLEAR_FAILURES[status])
    ):
        raise CollateralError(f"NVIDIA's attestation services could not be used (nvattest exit {status})")
    if status != 0:
        raise RuntimeError("buyer-local nvattest rejected GPU evidence")
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("buyer-local nvattest returned malformed JSON") from exc
    if not isinstance(result, Mapping) or type(result.get("result_code")) is not int:
        raise RuntimeError("buyer-local nvattest returned an invalid result")
    if result["result_code"] != 0:
        raise RuntimeError("buyer-local nvattest did not successfully appraise GPU evidence")
    claims = result.get("claims")
    if not isinstance(claims, list) or len(claims) != 1 or not isinstance(claims[0], Mapping):
        raise RuntimeError("buyer-local nvattest did not return exactly one GPU claim set")
    return claims


def _verify_appraised_claims(
    claims: Mapping[str, Any], expected_nonce: bytes, policy: Mapping[str, Any]
) -> None:
    _require(claims.get("x-nvidia-device-type") == "gpu", "evidence is not a GPU")
    expected = {
        "ueid": policy["ueid"],
        "hwmodel": policy["hwmodel"],
        "x-nvidia-gpu-driver-version": policy["driver_version"],
        "x-nvidia-gpu-vbios-version": policy["vbios_version"],
    }
    # A policy may accept any unit of an approved model. The unit must still identify itself.
    if policy["ueid"] == "*":
        _require(isinstance(claims.get("ueid"), str) and bool(claims["ueid"]), "ueid")
        del expected["ueid"]
    for name, value in expected.items():
        _require(type(claims.get(name)) is type(value) and claims.get(name) == value, name)
    _require(claims.get("secboot") is True, "GPU secure boot is not enabled")
    _require(claims.get("dbgstat") == "disabled", "GPU debug mode is enabled")
    _require(claims.get("measres") == "success", "GPU measurements do not match vendor RIM")
    _require(
        claims.get("eat_nonce") in (expected_nonce.hex(), "0x" + expected_nonce.hex()),
        "GPU signed nonce mismatch",
    )
    for warning_key in (
        "x-nvidia-attestation-warning",
        "x-nvidia-gpu-attestation-warning",
    ):
        warning = claims.get(warning_key)
        _require(
            warning is None or (type(warning) is bool and warning is False),
            "NVIDIA attestation warning",
        )
    for suffix in _VERIFIED_CLAIMS:
        _require(_claim(claims, suffix) is True, f"local verification claim {suffix}")
    for component in _CERT_CHAINS:
        chain = _claim(claims, f"{component}-cert-chain")
        _require(isinstance(chain, Mapping), f"missing {component} certificate status")
        _require(chain.get("x-nvidia-cert-status") == "valid", f"{component} certificate invalid")
        _require(
            chain.get("x-nvidia-cert-ocsp-status") == "good",
            f"{component} revocation status not good",
        )
        for signal in (
            "x-nvidia-cert-ocsp-nonce-matches",
            "x-nvidia-cert-ocsp-response-valid",
        ):
            reason = (
                "OCSP nonce freshness check failed"
                if signal.endswith("nonce-matches")
                else "OCSP response validity check failed"
            )
            _require(chain.get(signal) is True, f"{component} {reason}")


def verify_collected_gpu_evidence(
    collected: Mapping[str, Any],
    expected_nonce: bytes,
    policy: Mapping[str, Any],
    *,
    nvattest_bin: str = "nvattest",
) -> None:
    """Locally appraise raw NVIDIA collection output for one pinned GPU.

    ``nvattest_bin`` is a local verifier choice. It must never be taken from
    the provider's evidence or registry metadata.
    """
    if not isinstance(policy, Mapping) or set(policy) != set(_POLICY_FIELDS) or any(
        not isinstance(policy.get(field), str) or not policy[field].strip()
        for field in _POLICY_FIELDS
    ):
        raise ValueError("buyer GPU policy must pin UEID, hardware model, driver and VBIOS")
    if not isinstance(nvattest_bin, str) or not nvattest_bin.strip():
        raise ValueError("nvattest_bin must be a non-empty local executable name")
    if not isinstance(expected_nonce, bytes) or len(expected_nonce) != 32:
        raise ValueError("NVIDIA GPU appraisal nonce must be exactly 32 bytes")
    if not isinstance(collected, Mapping) or type(collected.get("result_code")) is not int:
        raise ValueError("provider GPU evidence has an invalid collection result")
    if collected["result_code"] != 0:
        raise ValueError("provider GPU evidence collection failed")
    devices = collected.get("evidences")
    if not isinstance(devices, list) or len(devices) != 1 or not isinstance(devices[0], Mapping):
        raise ValueError("single-GPU policy requires exactly one GPU evidence item")
    claims = _appraise_with_nvattest(devices, expected_nonce, nvattest_bin)[0]
    _verify_appraised_claims(claims, expected_nonce, policy)


def verify_gpu_evidence(
    report: Mapping[str, Any],
    challenge: bytes,
    meter_address: str,
    tls_spki_sha256: bytes,
    policy: Mapping[str, Any] | None,
    *,
    nvattest_bin: str = "nvattest",
) -> None:
    """Locally appraise one GPU evidence item against an explicit buyer policy.

    The caller must run this only after authenticating the TDX quote which binds
    the same fresh challenge, meter address, live TLS SPKI and E2EE key.
    """
    if not isinstance(report, Mapping):
        raise ValueError("GPU attestation report must be a mapping")
    if not isinstance(policy, Mapping) or set(policy) != set(_POLICY_FIELDS):
        raise ValueError("buyer GPU policy must be configured")

    if not isinstance(challenge, bytes):
        raise ValueError("GPU attestation challenge must be bytes")
    challenge_b = challenge
    expected_nonce = gpu_report_data(
        meter_address,
        tls_spki_sha256,
        _decode_hex(report.get("e2ee_x25519_pubkey"), "E2EE key", 32),
        challenge_b,
    )
    if _decode_hex(report.get("nonce"), "challenge", len(challenge_b)) != challenge_b:
        raise ValueError("GPU evidence is not bound to the fresh buyer challenge")
    try:
        report_meter = report.get("meter_address")
        from eth_utils import to_checksum_address

        if to_checksum_address(str(report_meter)) != to_checksum_address(meter_address):
            raise ValueError("GPU evidence meter does not match authenticated TDX meter")
    except (TypeError, ValueError) as exc:
        raise ValueError("GPU evidence meter does not match authenticated TDX meter") from exc
    if _decode_hex(report.get("tls_pubkey_sha256"), "TLS SPKI", 32) != tls_spki_sha256:
        raise ValueError("GPU evidence TLS key does not match the live TLS peer")

    gpu_evidence = report.get("gpu_evidence")
    if not isinstance(gpu_evidence, Mapping) or gpu_evidence.get("collected") is not True:
        raise ValueError("provider did not supply raw GPU evidence")
    # Deliberately ignore gpu_evidence['verified']; it is an unauthenticated
    # provider assertion and cannot authorize a strict buyer connection.
    if _decode_hex(gpu_evidence.get("nonce"), "evidence nonce", 32) != expected_nonce:
        raise ValueError("GPU evidence nonce is not bound to the fresh challenge, TLS and meter")
    collected = gpu_evidence.get("evidence")
    verify_collected_gpu_evidence(
        collected, expected_nonce, policy, nvattest_bin=nvattest_bin
    )


__all__ = ["gpu_report_data", "verify_collected_gpu_evidence", "verify_gpu_evidence"]
