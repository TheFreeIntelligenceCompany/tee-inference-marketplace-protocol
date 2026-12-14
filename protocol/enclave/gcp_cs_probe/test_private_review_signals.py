"""Privacy-preserving diagnostics for buyer NVIDIA claim review."""

import hashlib
import json
from dataclasses import asdict

import pytest

import private_gpu_policy
import test_private_gpu_policy as gpu_fixture
import qwen_gpu


_SIGNALS = (
    "x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-nonce-matches",
    "x-nvidia-gpu-attestation-report-cert-chain.x-nvidia-cert-ocsp-response-valid",
    "x-nvidia-gpu-driver-rim-cert-chain.x-nvidia-cert-ocsp-nonce-matches",
    "x-nvidia-gpu-driver-rim-cert-chain.x-nvidia-cert-ocsp-response-valid",
    "x-nvidia-gpu-vbios-rim-cert-chain.x-nvidia-cert-ocsp-nonce-matches",
    "x-nvidia-gpu-vbios-rim-cert-chain.x-nvidia-cert-ocsp-response-valid",
    "x-nvidia-gpu-driver-rim-version-match",
    "x-nvidia-gpu-vbios-rim-version-match",
)


def _request(monkeypatch, change=None, *, stdout=None):
    evidence, claims = gpu_fixture._input_claims()
    if change:
        path, value = change
        if "." in path:
            container, key = path.rsplit(".", 1)
            target = claims[container]
        else:
            target, key = claims, path
        if value == "__missing__":
            target.pop(key)
        else:
            target[key] = value
    calls = gpu_fixture._install_vendor_result(
        monkeypatch, evidence, claims, stdout=stdout
    )
    return evidence, private_gpu_policy.GPUReview(), calls


def _review_signals(review):
    assert type(review.signals) is dict
    assert set(review.signals) == set(_SIGNALS)
    assert all(
        type(value) is bool
        or (type(value) is str and value in ("missing", "invalid"))
        for value in review.signals.values()
    )
    return review.signals


def test_valid_review_is_complete_but_contains_no_raw_vendor_output(monkeypatch):
    evidence, review, calls = _request(monkeypatch)

    result = private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)

    assert len(calls) == 1
    assert result == {
        "verified": True, "nonce": "0x" + gpu_fixture.NONCE.hex(),
        "ueid": "GPU-0123456789abcdef", "hwmodel": "GH100 A01 GSP BROM",
        "driver_version": "580.196.07", "vbios_version": "96.00.9F.00.01",
        "evidence_sha256": qwen_gpu.canonical_evidence_sha256(evidence),
    }
    signals = _review_signals(review)
    assert signals == dict.fromkeys(_SIGNALS, True)
    assert review.evidence_sha256 == qwen_gpu.canonical_evidence_sha256(evidence)
    assert review.nonce_sha256 == hashlib.sha256(gpu_fixture.NONCE).hexdigest()
    assert review.shared_claim_checks is True and review.strict_claim_checks is True
    record = repr(asdict(review))
    for raw in ("GPU-0123456789abcdef", "580.196.07", "96.00.9F.00.01",
                "synthetic-report", "synthetic-chain", "PRIVATE_STDERR_SENTINEL"):
        assert raw not in record


@pytest.mark.parametrize(("path", "value", "normalized", "shared"), [
    (_SIGNALS[0], "__missing__", "missing", True),
    (_SIGNALS[3], False, False, False),
    (_SIGNALS[6], "__missing__", "missing", True),
    (_SIGNALS[7], False, False, True),
    (_SIGNALS[6], 1, "invalid", True),
    (_SIGNALS[7], "true", "invalid", True),
])
def test_rejected_claims_record_only_normalized_signal_values(
    monkeypatch, path, value, normalized, shared
):
    evidence, review, calls = _request(monkeypatch, (path, value))

    with pytest.raises(ValueError):
        private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)

    assert len(calls) == 1
    signals = _review_signals(review)
    assert signals[path] == normalized
    assert review.shared_claim_checks is shared
    assert review.strict_claim_checks is False


def test_base_policy_failure_is_recorded_separately_from_strict_signals(monkeypatch):
    evidence, claims = gpu_fixture._input_claims()
    review = private_gpu_policy.GPUReview()
    claims["dbgstat"] = "enabled"
    calls = gpu_fixture._install_vendor_result(monkeypatch, evidence, claims)

    with pytest.raises(ValueError):
        private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)

    assert len(calls) == 1
    assert _review_signals(review) == dict.fromkeys(_SIGNALS, True)
    assert review.shared_claim_checks is False
    assert review.strict_claim_checks is False


def test_stale_nonce_and_malformed_nvat_leave_claim_review_unset(monkeypatch):
    evidence, claims = gpu_fixture._input_claims()
    evidence["evidences"][0]["nonce"] = (bytes.fromhex("34" * 32)).hex()
    calls = gpu_fixture._install_vendor_result(monkeypatch, evidence, claims)
    review = private_gpu_policy.GPUReview()
    with pytest.raises(ValueError, match="nonce"):
        private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)
    assert calls == []
    assert review.signals is None
    assert review.shared_claim_checks is None and review.strict_claim_checks is None

    evidence, claims = gpu_fixture._input_claims()
    calls = gpu_fixture._install_vendor_result(
        monkeypatch, evidence, claims, stdout="SYNTHETIC_MALFORMED_OUTPUT"
    )
    review = private_gpu_policy.GPUReview()
    with pytest.raises(RuntimeError) as error:
        private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)
    assert len(calls) == 1
    assert "SYNTHETIC_MALFORMED_OUTPUT" not in str(error.value)
    assert review.signals is None
    assert review.shared_claim_checks is None and review.strict_claim_checks is None


def test_review_record_cannot_be_reused_for_a_second_appraisal(monkeypatch):
    evidence, review, calls = _request(monkeypatch)
    private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)

    with pytest.raises(ValueError):
        private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)

    assert len(calls) == 1
    assert review.signals == dict.fromkeys(_SIGNALS, True)


def test_recorder_revision_nonzero_result_code_preserves_only_normalized_claim_signals(monkeypatch):
    evidence, claims = gpu_fixture._input_claims()
    review = private_gpu_policy.GPUReview()
    result = {
        "result_code": 2,
        "claims": [claims],
        "diagnostic": "PRIVATE_RESULT_SENTINEL",
    }
    calls = gpu_fixture._install_vendor_result(
        monkeypatch, evidence, claims, stdout=json.dumps(result)
    )

    with pytest.raises(RuntimeError) as error:
        private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)

    assert len(calls) == 1
    gpu_fixture._require_cleanup(calls)
    assert "PRIVATE_RESULT_SENTINEL" not in str(error.value)
    assert "PRIVATE_STDERR_SENTINEL" not in str(error.value)
    assert _review_signals(review) == dict.fromkeys(_SIGNALS, True)
    assert review.shared_claim_checks is False
    assert review.strict_claim_checks is False
    assert "PRIVATE_RESULT_SENTINEL" not in repr(asdict(review))


def test_recorder_revision_cleanup_error_keeps_completed_positive_checks(monkeypatch):
    evidence, claims = gpu_fixture._input_claims()
    review = private_gpu_policy.GPUReview()
    calls = gpu_fixture._install_vendor_result(monkeypatch, evidence, claims)
    original_temporary_directory = private_gpu_policy.tempfile.TemporaryDirectory

    class CleanupFailure:
        def __init__(self, *args, **kwargs):
            self.inner = original_temporary_directory(*args, **kwargs)

        def __enter__(self):
            return self.inner.__enter__()

        def __exit__(self, *exc_info):
            self.inner.__exit__(*exc_info)
            raise OSError("synthetic cleanup failure")

    monkeypatch.setattr(
        private_gpu_policy.tempfile, "TemporaryDirectory", CleanupFailure
    )
    with pytest.raises(OSError, match="synthetic cleanup failure"):
        private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)

    assert len(calls) == 1
    gpu_fixture._require_cleanup(calls)
    assert _review_signals(review) == dict.fromkeys(_SIGNALS, True)
    assert review.shared_claim_checks is True
    assert review.strict_claim_checks is True


@pytest.mark.parametrize("result", [
    {"result_code": False, "claims": [{"ueid": "PRIVATE_CLAIM_SENTINEL"}]},
    {"result_code": 0, "claims": [
        {"ueid": "PRIVATE_CLAIM_SENTINEL"}, {"ueid": "PRIVATE_CLAIM_SENTINEL"}
    ]},
])
def test_recorder_revision_malformed_result_or_multiple_claims_leave_signals_unset(
    monkeypatch, result
):
    evidence, claims = gpu_fixture._input_claims()
    review = private_gpu_policy.GPUReview()
    result["diagnostic"] = "PRIVATE_RESULT_SENTINEL"
    calls = gpu_fixture._install_vendor_result(
        monkeypatch, evidence, claims, stdout=json.dumps(result)
    )

    with pytest.raises(RuntimeError) as error:
        private_gpu_policy.verify(evidence, gpu_fixture.NONCE, _review=review)

    assert len(calls) == 1
    gpu_fixture._require_cleanup(calls)
    assert review.signals is None
    assert review.shared_claim_checks is None
    assert review.strict_claim_checks is None
    assert "PRIVATE_CLAIM_SENTINEL" not in str(error.value)
    assert "PRIVATE_RESULT_SENTINEL" not in str(error.value)
