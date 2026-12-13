from __future__ import annotations

import json
import subprocess
import sys
from types import SimpleNamespace
from unittest import mock

from timp.enclave import DstackTdxSigner


POLICY = {
    "ueid": "GPU-TEST-UEID",
    "hwmodel": "NVIDIA H100 80GB HBM3",
    "driver_version": "550.90.07",
    "vbios_version": "96.00.5F.00.01",
}
COLLECTED = {
    "result_code": 0,
    "evidences": [{"arch": "HOPPER", "ueid": "GPU-TEST-UEID"}],
}
REPORT_DATA_HEX = "ab" * 32


def _collection_process() -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["nvattest"], returncode=0, stdout=json.dumps(COLLECTED), stderr=""
    )


def test_local_pinned_collects_raw_evidence_and_verifies_it(monkeypatch) -> None:
    monkeypatch.setenv("TIMP_GPU_POLICY_JSON", json.dumps(POLICY))
    monkeypatch.setenv("TIMP_NVATTEST_VERIFIER", "local-pinned")
    signer = DstackTdxSigner(
        socket_path="/nonexistent/dstack.sock",
        enable_gpu_attestation=True,
        nvattest_bin="nvattest",
    )
    verifier = mock.Mock(return_value=None)
    monkeypatch.setitem(
        sys.modules,
        "timp.gpu_verification",
        SimpleNamespace(verify_collected_gpu_evidence=verifier),
    )
    with (
        mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
        mock.patch("timp.enclave.subprocess.run", return_value=_collection_process()) as run,
    ):
        result = signer._collect_gpu_evidence(REPORT_DATA_HEX)

    assert result is not None
    assert result["collected"] is True
    assert result["verified"] is True
    assert result["evidence"] == COLLECTED
    command = run.call_args.args[0]
    assert command == [
        "/usr/bin/nvattest",
        "--format",
        "json",
        "collect-evidence",
        "--device",
        "gpu",
        "--nonce",
        REPORT_DATA_HEX,
    ]
    verifier.assert_called_once_with(
        COLLECTED,
        bytes.fromhex(REPORT_DATA_HEX),
        POLICY,
        nvattest_bin="nvattest",
    )


def test_local_pinned_missing_policy_fails_closed_without_diagnostics(monkeypatch) -> None:
    monkeypatch.delenv("TIMP_GPU_POLICY_JSON", raising=False)
    signer = DstackTdxSigner(
        socket_path="/nonexistent/dstack.sock",
        enable_gpu_attestation=True,
        gpu_verifier="local-pinned",
    )
    with (
        mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
        mock.patch("timp.enclave.subprocess.run", return_value=_collection_process()),
    ):
        result = signer._collect_gpu_evidence(REPORT_DATA_HEX)

    assert result is not None
    assert result["collected"] is True
    assert result["verified"] is False
    assert result["evidence"] == COLLECTED


def test_local_pinned_verification_failure_fails_closed(monkeypatch) -> None:
    monkeypatch.setenv("TIMP_GPU_POLICY_JSON", json.dumps(POLICY))
    signer = DstackTdxSigner(
        socket_path="/nonexistent/dstack.sock",
        enable_gpu_attestation=True,
        gpu_verifier="local-pinned",
    )
    verifier = mock.Mock(side_effect=ValueError("private verifier diagnostic"))
    monkeypatch.setitem(
        sys.modules,
        "timp.gpu_verification",
        SimpleNamespace(verify_collected_gpu_evidence=verifier),
    )
    with (
        mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
        mock.patch("timp.enclave.subprocess.run", return_value=_collection_process()),
    ):
        result = signer._collect_gpu_evidence(REPORT_DATA_HEX)

    assert result is not None
    assert result["collected"] is True
    assert result["verified"] is False
    assert result["evidence"] == COLLECTED
    assert "private verifier diagnostic" not in json.dumps(result)


def test_local_pinned_collection_failure_does_not_expose_stderr(monkeypatch) -> None:
    monkeypatch.setenv("TIMP_GPU_POLICY_JSON", json.dumps(POLICY))
    signer = DstackTdxSigner(
        socket_path="/nonexistent/dstack.sock",
        enable_gpu_attestation=True,
        gpu_verifier="local-pinned",
    )
    failed = subprocess.CompletedProcess(
        args=["nvattest"], returncode=1, stdout="", stderr="sensitive subprocess detail"
    )
    with (
        mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
        mock.patch("timp.enclave.subprocess.run", return_value=failed),
    ):
        result = signer._collect_gpu_evidence(REPORT_DATA_HEX)

    assert result is not None
    assert result["collected"] is False
    assert result["verified"] is False
    assert "sensitive subprocess detail" not in json.dumps(result)
