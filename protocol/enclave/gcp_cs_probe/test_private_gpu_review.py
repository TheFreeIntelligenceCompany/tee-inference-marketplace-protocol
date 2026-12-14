"""Fail-closed CLI records for proof-bound local GPU review."""

import hashlib
import importlib
import json
import os
import stat

import pytest

import private_gpu_policy
import private_restart
import qwen_gpu
import test_private_boot_replacement as restart_fixture
from private_boot_observation import _CONTROLS
from private_transport import read_boot_fingerprints
from test_private_gpu_policy import (
    NONCE,
    _input_claims,
    _install_vendor_result,
)


EXPECTED_INSTANCE = "synthetic:123"
CRITERIA_SHA256 = "a" * 64
_SESSION_FIELDS = (
    "runtime", "model", "profile_sha256", "policy_sha256", "settings_sha256",
    "challenge_sha256", "certificate_sha256", "instance_name_sha256",
    "instance_id_sha256",
)
_SIGNAL_KEYS = tuple(
    f"x-nvidia-gpu-{chain}-cert-chain.{signal}"
    for chain in ("attestation-report", "driver-rim", "vbios-rim")
    for signal in ("x-nvidia-cert-ocsp-nonce-matches",
                   "x-nvidia-cert-ocsp-response-valid")
) + (
    "x-nvidia-gpu-driver-rim-version-match",
    "x-nvidia-gpu-vbios-rim-version-match",
)


def _cli():
    # The CLI is supplied by the implementation under test; import lazily so
    # this regression file remains collectable before that module is added.
    return importlib.import_module("private_gpu_review")


def _install_observation(monkeypatch, *, evidence, claims, close=True,
                         proof_matches=True, vendor=True):
    observation = restart_fixture._synthetic_observation(1)
    observation.expected_instance = EXPECTED_INSTANCE
    observation.claims["submods"]["gce"] = {
        "instance_name": "synthetic", "instance_id": "123",
    }
    restart_fixture._trust_synthetic_claims(monkeypatch, [observation])
    summary = private_restart.summarize_observation(
        restart_fixture._Peer(observation.der), observation.execution,
        observation.auth, EXPECTED_INSTANCE,
    )
    report = {
        "proof": "accepted",
        "controls": list(_CONTROLS),
        "ref": summary["proof_sha256"],
        "probe_close_roundtrip_ms": 7,
        "boot_fingerprints": read_boot_fingerprints(observation.der),
    }
    if vendor:
        _install_vendor_result(monkeypatch, evidence, claims)
    else:
        monkeypatch.setattr(qwen_gpu.shutil, "which", lambda _name: None)

    calls = []

    def observe(expected_instance, *, _gpu_review=None):
        calls.append(expected_instance)
        assert expected_instance == EXPECTED_INSTANCE
        assert _gpu_review is not None
        try:
            private_gpu_policy.verify(evidence, NONCE, _review=_gpu_review)
        except (RuntimeError, ValueError):
            # The mocked proof path remains independently closed; the CLI
            # persists the local review's refusal state as incomplete.
            pass
        _gpu_review.proof_sha256 = summary["proof_sha256"]
        if not proof_matches:
            _gpu_review.proof_sha256 = "f" * 64
        if not close:
            raise ValueError("restart proof or cleanup was not confirmed")
        return summary, report

    monkeypatch.setattr(private_restart, "_observe_details", observe)
    return calls, summary, report


def _invoke(monkeypatch, tmp_path, capsys):
    parent = tmp_path / "private-output"
    parent.mkdir(mode=0o700)
    os.chmod(parent, 0o700)
    output = parent / "gpu-review.json"
    result = _cli().main([
        "--expected-instance", EXPECTED_INSTANCE,
        "--criteria-sha256", CRITERIA_SHA256,
        "--output", str(output),
    ])
    captured = capsys.readouterr()
    return result, output, captured


def _read_report(path):
    raw = path.read_bytes()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert raw and not raw.endswith(b"\n")
    report = json.loads(raw)
    assert json.dumps(report, sort_keys=True, separators=(",", ":")).encode() == raw
    assert set(report) == {
        "schema", "criteria_sha256", "outcome", "proof_sha256",
        "evidence_sha256", "nonce_sha256", "signals", "shared_claim_checks",
        "strict_claim_checks", "session",
    }
    assert report["schema"] == "timp.private.gpu-review.v1"
    assert report["criteria_sha256"] == CRITERIA_SHA256
    for private_value in ("GPU-0123456789abcdef", "580.196.07", "96.00.9F.00.01",
                          "synthetic-report", "synthetic-chain", NONCE.hex()):
        assert private_value not in raw.decode("utf-8")
    return report


def _assert_console_is_sanitized(captured, raw, outcome):
    output = captured.out + captured.err
    assert hashlib.sha256(raw).hexdigest() in output
    assert outcome in output
    for sentinel in ("PRIVATE_STDERR_SENTINEL", "BUYER_PLAINTEXT_SENTINEL",
                     "synthetic-token", NONCE.hex()):
        assert sentinel not in output and sentinel.encode() not in raw


def test_cli_writes_canonical_review_only_after_closed_proof(monkeypatch, tmp_path, capsys):
    evidence, claims = _input_claims()
    calls, summary, _report = _install_observation(
        monkeypatch, evidence=evidence, claims=claims,
    )

    code, path, captured = _invoke(monkeypatch, tmp_path, capsys)

    assert code == 0
    assert calls == [EXPECTED_INSTANCE]
    report = _read_report(path)
    raw = path.read_bytes()
    assert report["outcome"] == "observed"
    assert report["proof_sha256"] == summary["proof_sha256"]
    assert report["evidence_sha256"] == qwen_gpu.canonical_evidence_sha256(evidence)
    assert report["nonce_sha256"] == hashlib.sha256(NONCE).hexdigest()
    assert set(report["signals"]) == set(_SIGNAL_KEYS)
    assert all(report["signals"][key] is True for key in _SIGNAL_KEYS)
    assert report["shared_claim_checks"] is True
    assert report["strict_claim_checks"] is True
    assert report["session"] == {key: summary[key] for key in _SESSION_FIELDS}
    _assert_console_is_sanitized(captured, raw, "observed")


@pytest.mark.parametrize("failure", ["missing", "closure", "mismatch", "no-verifier"])
def test_incomplete_review_preserves_only_diagnostics(monkeypatch, tmp_path, capsys, failure):
    evidence, claims = _input_claims()
    if failure == "missing":
        claims["x-nvidia-gpu-driver-rim-cert-chain"].pop("x-nvidia-cert-ocsp-response-valid")
    calls, summary, _ = _install_observation(
        monkeypatch, evidence=evidence, claims=claims, close=failure != "closure",
        proof_matches=failure != "mismatch", vendor=failure != "no-verifier",
    )
    code, path, captured = _invoke(monkeypatch, tmp_path, capsys)
    assert code == 1 and calls == [EXPECTED_INSTANCE]
    report = _read_report(path)
    assert report["outcome"] == "incomplete" and report["session"] is None
    proof = "f" * 64 if failure == "mismatch" else summary["proof_sha256"]
    assert report["proof_sha256"] == proof
    assert report["evidence_sha256"] == qwen_gpu.canonical_evidence_sha256(evidence)
    assert report["nonce_sha256"] == hashlib.sha256(NONCE).hexdigest()
    if failure == "no-verifier":
        assert report["signals"] is None
        assert report["shared_claim_checks"] is None
        assert report["strict_claim_checks"] is None
    else:
        assert report["shared_claim_checks"] is True
        assert report["strict_claim_checks"] is (failure != "missing")
        expected = dict.fromkeys(_SIGNAL_KEYS, True)
        if failure == "missing":
            expected["x-nvidia-gpu-driver-rim-cert-chain.x-nvidia-cert-ocsp-response-valid"] = "missing"
        assert report["signals"] == expected
    _assert_console_is_sanitized(captured, path.read_bytes(), "incomplete")


def test_pre_appraisal_refusal_retains_no_unverified_fields(monkeypatch, tmp_path, capsys):
    def refuse(*args, **kwargs):
        raise ValueError("BUYER_PLAINTEXT_SENTINEL")

    monkeypatch.setattr(private_restart, "_observe_details", refuse)
    code, path, captured = _invoke(monkeypatch, tmp_path, capsys)
    report = _read_report(path)
    assert code == 1 and report["outcome"] == "incomplete"
    for field in set(report) - {"schema", "outcome", "criteria_sha256"}:
        assert report[field] is None
    _assert_console_is_sanitized(captured, path.read_bytes(), "incomplete")


def test_output_sync_failure_never_reports_success(monkeypatch, tmp_path, capsys):
    evidence, claims = _input_claims()
    _install_observation(monkeypatch, evidence=evidence, claims=claims)

    def fail_sync(_fd):
        raise OSError("PRIVATE_STDERR_SENTINEL")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_sync)
        code, path, captured = _invoke(monkeypatch, tmp_path, capsys)
    assert code == 1 and path.exists()
    assert not captured.out and "PRIVATE_STDERR_SENTINEL" not in captured.err


@pytest.mark.parametrize("invalid", ["existing", "symlink", "unsafe-parent", "digest"])
def test_invalid_output_or_criteria_refuses_before_observation_and_preserves_files(
        monkeypatch, tmp_path, capsys, invalid):
    cli = _cli()
    parent = tmp_path / "private-output"
    parent.mkdir(mode=0o700)
    os.chmod(parent, 0o700)
    output = parent / "gpu-review.json"
    target = tmp_path / "target.json"
    target.write_bytes(b"KEEP-EXISTING-BYTES")
    original = None
    if invalid == "existing":
        output.write_bytes(target.read_bytes())
        original = output.read_bytes()
    elif invalid == "symlink":
        output.symlink_to(target)
        original = target.read_bytes()
    elif invalid == "unsafe-parent":
        os.chmod(parent, 0o755)
    criteria = "x" if invalid == "digest" else CRITERIA_SHA256
    calls = []
    monkeypatch.setattr(private_restart, "_observe_details",
                        lambda *_args, **_kwargs: calls.append(True))

    try:
        code = cli.main([
            "--expected-instance", EXPECTED_INSTANCE,
            "--criteria-sha256", criteria,
            "--output", str(output),
        ])
    except SystemExit as error:
        code = error.code
    captured = capsys.readouterr()

    assert code not in (0, None)
    assert calls == []
    if invalid == "existing":
        assert output.read_bytes() == original
    elif invalid == "symlink":
        assert output.is_symlink() and target.read_bytes() == original
    else:
        assert not output.exists()
    assert "KEEP-EXISTING-BYTES" not in captured.out + captured.err


def test_recorder_revision_rejects_extra_argument_without_echo_or_observation(
        monkeypatch, tmp_path, capsys):
    parent = tmp_path / "private-output"
    parent.mkdir(mode=0o700)
    os.chmod(parent, 0o700)
    output = parent / "gpu-review.json"
    calls = []
    monkeypatch.setattr(private_restart, "_observe_details",
                        lambda *_args, **_kwargs: calls.append(True))

    try:
        code = _cli().main([
            "--expected-instance", EXPECTED_INSTANCE,
            "--criteria-sha256", CRITERIA_SHA256,
            "--output", str(output), "PRIVATE_EXTRA_ARGUMENT_SENTINEL",
        ])
    except SystemExit as error:
        code = error.code
    captured = capsys.readouterr()

    assert code not in (0, None)
    assert calls == []
    assert not output.exists()
    assert "PRIVATE_EXTRA_ARGUMENT_SENTINEL" not in captured.out + captured.err


def test_recorder_revision_directory_fsync_failure_never_reports_success(
        monkeypatch, tmp_path, capsys):
    evidence, claims = _input_claims()
    _install_observation(monkeypatch, evidence=evidence, claims=claims)
    real_fsync = os.fsync
    sync_order = []

    def fail_directory_sync(fd):
        kind = "directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
        sync_order.append(kind)
        if kind == "directory":
            raise OSError("PRIVATE_DIRECTORY_SYNC_SENTINEL")
        return real_fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_directory_sync)
        code, path, captured = _invoke(patch, tmp_path, capsys)

    assert code == 1
    assert path.exists()
    assert sync_order == ["file", "directory"]
    assert not captured.out
    assert "PRIVATE_DIRECTORY_SYNC_SENTINEL" not in captured.err
    assert "sha256" not in captured.out
