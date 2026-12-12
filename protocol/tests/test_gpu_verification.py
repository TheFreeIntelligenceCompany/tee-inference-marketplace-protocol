"""Buyer-side NVIDIA GPU evidence verification regressions."""

from __future__ import annotations

import hashlib
import json
import threading
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from timp.gpu_verification import verify_collected_gpu_evidence, verify_gpu_evidence
from timp.client import TimpClient
from timp.registry import ProviderEntry


POLICY = {
    "ueid": "GPU-0123456789abcdef",
    "hwmodel": "NVIDIA H100 80GB HBM3",
    "driver_version": "550.90.07",
    "vbios_version": "96.00.9F.00.01",
}
NONCE = bytes.fromhex("11" * 32)
TLS_SPKI = bytes.fromhex("22" * 32)
METER = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
REPORT_DATA = hashlib.sha256(
    b"timp.attest.v1\x00" + bytes.fromhex(METER[2:]) + TLS_SPKI + NONCE
).digest()


def _claims(nonce: bytes = REPORT_DATA) -> dict:
    gpu = {
        "x-nvidia-device-type": "gpu",
        "secboot": True,
        "dbgstat": "disabled",
        "measres": "success",
        "eat_nonce": nonce.hex(),
        "ueid": POLICY["ueid"],
        "hwmodel": POLICY["hwmodel"],
        "x-nvidia-gpu-driver-version": POLICY["driver_version"],
        "x-nvidia-gpu-vbios-version": POLICY["vbios_version"],
        "x-nvidia-gpu-attestation-warning": False,
    }
    for name in (
        "attestation-report-nonce-match",
        "attestation-report-signature-verified",
        "attestation-report-cert-chain-fwid-match",
        "driver-rim-signature-verified",
        "vbios-rim-signature-verified",
        "attestation-report-parsed",
        "driver-rim-schema-validated",
        "vbios-rim-schema-validated",
        "driver-rim-measurements-available",
        "vbios-rim-measurements-available",
        "driver-rim-fetched",
        "vbios-rim-fetched",
        "driver-rim-version-match",
        "vbios-rim-version-match",
        "vbios-index-no-conflict",
    ):
        gpu[f"x-nvidia-gpu-{name}"] = True
    for component in ("attestation-report", "driver-rim", "vbios-rim"):
        gpu[f"x-nvidia-gpu-{component}-cert-chain"] = {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good",
            "x-nvidia-cert-ocsp-nonce-matches": True,
            "x-nvidia-cert-ocsp-response-valid": True,
        }
    return {"result_code": 0, "claims": [gpu]}


def _report(*, nonce: bytes = REPORT_DATA, evidence: object | None = None) -> dict:
    return {
        "nonce": "0x" + NONCE.hex(),
        "tls_pubkey_sha256": "0x" + TLS_SPKI.hex(),
        "meter_address": METER,
        "gpu_evidence": {
            "available": True,
            "collected": True,
            "verified": True,
            "nonce": "0x" + nonce.hex(),
            "evidence": evidence if evidence is not None else {
                "result_code": 0,
                "evidences": [{"evidence": "synthetic"}],
            },
        },
    }


def test_gpu_verifier_runs_nvidia_local_verifier_and_checks_profile() -> None:
    expected_output = json.dumps(_claims())

    class Result:
        returncode = 0
        stdout = expected_output
        stderr = ""

    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ) as run:
        verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)

    cmd = run.call_args.args[0]
    assert cmd[:4] == ["/usr/bin/nvattest", "attest", "--device", "gpu"]
    assert "local" in cmd
    assert REPORT_DATA.hex() in cmd
    assert run.call_args.kwargs["timeout"] <= 180


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"nonce": bytes.fromhex("33" * 32)}, "fresh challenge"),
        ({"evidence": {"result_code": 0, "evidences": []}}, "one GPU"),
    ],
)
def test_gpu_verifier_rejects_stale_or_non_single_gpu_evidence(changes, message) -> None:
    report = _report(**changes)
    with pytest.raises(ValueError, match=message):
        verify_gpu_evidence(report, NONCE, METER, TLS_SPKI, POLICY)


def test_gpu_verifier_rejects_boolean_claims_when_local_appraisal_is_unavailable() -> None:
    with patch("timp.gpu_verification.shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="nvattest"):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)


def test_collected_verifier_requires_strict_success_code_and_single_device() -> None:
    with pytest.raises(ValueError, match="collection failed"):
        verify_collected_gpu_evidence(
            {"result_code": 1, "evidences": [{"evidence": "synthetic"}]},
            REPORT_DATA,
            POLICY,
        )
    with pytest.raises(ValueError, match="collection result"):
        verify_collected_gpu_evidence(
            {"result_code": True, "evidences": [{"evidence": "synthetic"}]},
            REPORT_DATA,
            POLICY,
        )
    with pytest.raises(ValueError, match="exactly one GPU"):
        verify_collected_gpu_evidence(
            {"result_code": 0, "evidences": [{}, {}]}, REPORT_DATA, POLICY
        )


def test_provider_verified_boolean_is_ignored_after_local_appraisal() -> None:
    output = json.dumps(_claims())

    class Result:
        returncode = 0
        stdout = output
        stderr = ""

    report = _report()
    report["gpu_evidence"]["verified"] = False
    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ):
        verify_gpu_evidence(report, NONCE, METER, TLS_SPKI, POLICY)


def test_gpu_required_entry_bypasses_cached_attestation_and_requests_fresh_proof() -> None:
    entry = ProviderEntry(
        provider_id="strict-gpu",
        url="https://gpu.example.test",
        models=["model-a"],
        chain_id=8453,
        contract_address="0x1111111111111111111111111111111111111111",
        require_gpu_attestation=True,
        gpu_model=POLICY["hwmodel"],
        gpu_policy=POLICY,
    )
    client = object.__new__(TimpClient)
    client.config = SimpleNamespace(provider_timeout_sec=20, allow_insecure_http=False)
    client._verified_entries_lock = threading.Lock()
    client._verified_entries = {client._entry_cache_key(entry)}
    calls = []
    client._enroll_pin_for_entry = lambda provider_url, **kwargs: calls.append(provider_url)

    client._verify_entry_allowlist(entry)

    assert calls == [entry.url]


def test_gpu_required_entry_rejects_dev_only_attestation_configuration() -> None:
    entry = ProviderEntry(
        provider_id="strict-gpu",
        url="https://gpu.example.test",
        models=["model-a"],
        chain_id=8453,
        contract_address="0x1111111111111111111111111111111111111111",
        require_gpu_attestation=True,
        gpu_policy=POLICY,
    )
    client = object.__new__(TimpClient)
    client.config = SimpleNamespace(
        allow_unverified_dev_attestation=True,
        attestation_verifier=None,
    )

    with pytest.raises(ValueError, match="authenticated TDX verification"):
        client._enroll_pin_for_entry(
            entry.url,
            expected_meter_addr=None,
            timeout=10,
            entry=entry,
        )


def test_gpu_verifier_rejects_wrong_device_policy_even_after_local_appraisal() -> None:
    output = json.dumps(_claims())

    class Result:
        returncode = 0
        stdout = output
        stderr = ""

    wrong_policy = {**POLICY, "ueid": "GPU-other"}
    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ):
        with pytest.raises(ValueError, match="ueid"):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, wrong_policy)


@pytest.mark.parametrize(
    "claim_update, message",
    [
        ({"x-nvidia-gpu-attestation-warning": True}, "warning"),
        ({"x-nvidia-attestation-warning": True}, "warning"),
        ({"x-nvidia-gpu-attestation-warning": 0}, "warning"),
        ({"x-nvidia-attestation-warning": 0}, "warning"),
        (
            {"x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-nonce-matches": False},
            "OCSP nonce",
        ),
        (
            {"x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-response-valid": False},
            "OCSP response",
        ),
        ({"eat_nonce": "00" * 32}, "signed nonce"),
        ({"x-nvidia-gpu-attestation-report-signature-verified": False}, "signature-verified"),
    ],
)
def test_gpu_verifier_rejects_negative_vendor_claims(claim_update, message) -> None:
    claims = _claims()
    gpu = claims["claims"][0]
    for path, value in claim_update.items():
        if "." in path:
            key, nested_key = path.split(".", 1)
            gpu[key][nested_key] = value
        else:
            gpu[path] = value
    output = json.dumps(claims)

    class Result:
        returncode = 0
        stdout = output
        stderr = ""

    with patch("timp.gpu_verification.shutil.which", return_value="/usr/bin/nvattest"), patch(
        "timp.gpu_verification.subprocess.run", return_value=Result()
    ):
        with pytest.raises(ValueError, match=message):
            verify_gpu_evidence(_report(), NONCE, METER, TLS_SPKI, POLICY)
