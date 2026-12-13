import base64
import copy
import hashlib
import json
import re

import pytest

import private_attestation as private
from private_engine import profile

PROFILE = profile(32)


@pytest.mark.parametrize("expected", [
    "17" * 20,
    "0x" + "0" * 40,
    "0x" + "1" * 39,
    "0X" + "1" * 40,
    "0x" + "g" * 40,
    17,
])
def test_expected_gpu_ueid_is_strictly_validated_without_echo(expected):
    with pytest.raises(ValueError) as exc:
        private._validate_expected_ueid(expected)
    assert str(expected) not in str(exc.value)


def test_expected_gpu_ueid_is_normalized_and_checked_against_local_decimal_id():
    normalized = private._validate_expected_ueid("0x" + "0" * 39 + "A")
    assert normalized == "0x" + "0" * 39 + "a"
    private._require_expected_ueid({"ueid": "10"}, normalized)
    with pytest.raises(ValueError, match="UEID") as exc:
        private._require_expected_ueid({"ueid": "10"}, "0x" + "0" * 39 + "2")
    assert "0x" not in str(exc.value)


def test_appraise_private_checks_buyer_ueid_before_returning_session(monkeypatch):
    der = b"synthetic DER certificate"
    bundle = _bundle(private.bound_settings(PROFILE, der, "b" * 64))
    claims = _claims()
    monkeypatch.setattr(private, "_verified_claims", lambda *_args, **_kwargs: claims)
    monkeypatch.setattr(private, "_private_receipt_session", lambda: object)

    def appraise(received, _challenge, _runtime, _jwks, verify_nvidia, **_kwargs):
        from qwen_link import gpu_nonce
        verify_nvidia(received["gpu"], gpu_nonce(received["identity"]))
        return object()

    monkeypatch.setattr("qwen_buyer.appraise", appraise)
    expected = "0x" + "0" * 39 + "2"
    local = _local_for(bundle)

    with pytest.raises(ValueError, match="UEID") as exc:
        private.appraise_private(
            bundle, b"c" * 32, "sha256:" + "d" * 64, PROFILE, der,
            {"keys": []}, lambda *_args: local, expected_ueid=expected,
        )
    assert expected not in str(exc.value)


def test_appraise_private_accepts_normalized_buyer_ueid(monkeypatch):
    der = b"synthetic DER certificate"
    bundle = _bundle(private.bound_settings(PROFILE, der, "c" * 64))
    monkeypatch.setattr(private, "_verified_claims", lambda *_args, **_kwargs: _claims())
    monkeypatch.setattr(private, "_private_receipt_session", lambda: object)

    def appraise(received, _challenge, _runtime, _jwks, verify_nvidia, **_kwargs):
        from qwen_link import gpu_nonce
        verify_nvidia(received["gpu"], gpu_nonce(received["identity"]))
        return "approved"

    monkeypatch.setattr("qwen_buyer.appraise", appraise)
    assert private.appraise_private(
        bundle, b"c" * 32, "sha256:" + "d" * 64, PROFILE, der, {"keys": []},
        lambda *_args: _local_for(bundle), expected_ueid="0x" + "0" * 39 + "1",
    ) == "approved"


def test_bound_settings_pins_tls_and_requires_random_generation():
    der = b"synthetic DER certificate"
    generation = "a" * 64
    settings = private.bound_settings(PROFILE, der, generation)

    assert settings == {
        "profile": PROFILE,
        "generation": generation,
        "tls_sha256": hashlib.sha256(der).hexdigest(),
        "isolation": private.ISOLATION,
        "privacy": private.PRIVACY,
    }
    assert re.fullmatch(r"[0-9a-f]{64}", settings["tls_sha256"])


@pytest.mark.parametrize("generation", ["A" * 64, "a" * 63, "0x" + "a" * 64, 7])
def test_bound_settings_rejects_invalid_generation(generation):
    with pytest.raises(ValueError):
        private.bound_settings(PROFILE, b"cert", generation)


@pytest.mark.parametrize("profile_change", [
    {"runtime": {**PROFILE["runtime"], "max_num_seqs": 2}},
    {"runtime": {**PROFILE["runtime"], "enable_prefix_caching": True}},
    {"tokenizer": {**PROFILE["tokenizer"], "trust_remote_code": True}},
    {"request_options": {**PROFILE["request_options"], "tool_choice": "none"}},
])
def test_bound_settings_rejects_unapproved_execution_profile(profile_change):
    changed_profile = copy.deepcopy(PROFILE)
    changed_profile.update(profile_change)
    with pytest.raises(ValueError):
        private.bound_settings(changed_profile, b"cert", "a" * 64)


def test_bound_settings_rejects_empty_certificate():
    with pytest.raises(ValueError):
        private.bound_settings(PROFILE, b"", "a" * 64)


def test_qwen_link_uses_an_injected_receipt_factory():
    from qwen_link import session
    bundle = _bundle(private.bound_settings(PROFILE, b"cert", "a" * 64))
    seen = {}

    def factory(**kwargs):
        seen.update(kwargs)
        return "private session"

    assert session(bundle, session_factory=factory) == "private session"
    assert seen["settings"] == bundle["identity"]["settings"]
    assert len(seen["attestation_ref"]) == 32


@pytest.mark.parametrize("case", [
    (private._check_tdx_claim, lambda c: c.__setitem__("tdx", [{"gcp_attester_tcb_status": "UpToDate"}])),
    (private._check_tdx_claim, lambda c: c["tdx"].__setitem__("gcp_attester_tcb_status", "OutOfDate")),
    (private._check_tdx_claim, lambda c: c["tdx"].__setitem__("gcp_attester_tcb_date", "not-a-date")),
    (private._check_tdx_claim, lambda c: c["tdx"].__setitem__("tcb_evaluation_data_number", True)),
    (private._check_private_container_claim,
     lambda c: c["submods"]["container"].__setitem__("args", ["python3", "other.py"])),
])
def test_google_tdx_and_container_claims_fail_closed(case):
    check, change = case
    claims = copy.deepcopy(_claims())
    change(claims)
    with pytest.raises(ValueError):
        check(claims)


def _launch_policy_claims():
    claims = _claims()
    instance_name = "gpu-job-19"
    claims["submods"]["gce"]["instance_name"] = instance_name
    container = claims["submods"]["container"]
    container.pop("cmd_override", None)
    container.pop("env_override", None)
    container.update({
        "env": {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "HOSTNAME": instance_name},
        "restart_policy": "Never",
    })
    return claims


def _use_synthetic_launch_policy(monkeypatch):
    base_environment = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"}
    encoded = json.dumps(base_environment, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    monkeypatch.setattr(private, "_LIVE_BASE_ENV_COUNT", len(base_environment))
    monkeypatch.setattr(private, "_LIVE_BASE_ENV_SHA256", hashlib.sha256(encoded).hexdigest())


@pytest.mark.parametrize("overrides", [
    {},
    {"cmd_override": [], "env_override": {}},
    {"cmd_override": []},
    {"env_override": {}},
])
def test_live_launch_claims_accept_exact_pinned_environment(monkeypatch, overrides):
    _use_synthetic_launch_policy(monkeypatch)
    claims = _launch_policy_claims()
    claims["submods"]["container"].update(overrides)
    import verify
    monkeypatch.setattr(verify, "verify_google_token", lambda *args, **kwargs: claims)

    assert private._verified_claims(
        _bundle(private.bound_settings(PROFILE, b"cert", "d" * 64)), {"keys": []}, now=None,
    ) == claims


def test_live_launch_claims_reject_non_object_claims():
    with pytest.raises(ValueError, match="claims are missing"):
        private._check_live_launch_claims([])


@pytest.mark.parametrize("mutate", [
    lambda c: c["submods"]["container"].pop("env"),
    lambda c: c["submods"]["gce"].__setitem__("instance_name", "Bad_Instance"),
    lambda c: c["submods"]["container"]["env"].__setitem__("HOSTNAME", "other-vm"),
    lambda c: c["submods"]["container"]["env"].__setitem__("PATH", "/unexpected"),
    lambda c: c["submods"]["container"]["env"].__setitem__("UNAPPROVED", "value"),
    lambda c: c["submods"]["container"].__setitem__("env", ["PATH=/usr/bin:/bin"]),
    lambda c: c["submods"]["container"]["env"].__setitem__("PATH", 7),
    lambda c: c["submods"]["container"].__setitem__("restart_policy", "Always"),
    lambda c: c["submods"]["container"].__setitem__("cmd_override", {}),
    lambda c: c["submods"]["container"].__setitem__("cmd_override", ["/bin/sh"]),
    lambda c: c["submods"]["container"].__setitem__("cmd_override", None),
    lambda c: c["submods"]["container"].__setitem__("env_override", []),
    lambda c: c["submods"]["container"].__setitem__("env_override", {"PATH": "/tmp"}),
    lambda c: c["submods"]["container"].__setitem__("env_override", None),
    lambda c: c["submods"]["container"].pop("restart_policy"),
])
def test_live_launch_claims_reject_unpinned_environment_and_overrides(monkeypatch, mutate):
    _use_synthetic_launch_policy(monkeypatch)
    claims = _launch_policy_claims()
    mutate(claims)

    with pytest.raises(ValueError):
        private._check_live_launch_claims(claims)


def test_google_token_parser_rejects_duplicate_environment_keys():
    import verify

    with pytest.raises(verify.VerificationError, match="malformed_json"):
        verify._parse_json('{"env":{"PATH":"/bin","PATH":"/tmp"}}')


def test_historical_claim_verification_skips_live_launch_environment(monkeypatch):
    import verify
    claims = _claims()
    monkeypatch.setattr(verify, "verify_google_token", lambda *args, **kwargs: claims)
    monkeypatch.setattr(private, "_check_live_launch_claims",
                        lambda *_args: pytest.fail("historical approval ran the live launch check"))

    assert private._verified_claims(_bundle(private.bound_settings(PROFILE, b"cert", "e" * 64)),
                                    {"keys": []}, now=123) == claims


@pytest.mark.parametrize("monitoring", [
    None, {}, {"memory": True}, {"memory": 0}, {"memory": "false"},
    {"memory": False, "future_monitor": False}, [{"memory": False}],
])
def test_signed_monitoring_policy_required_before_gpu_or_purchase(monkeypatch, monitoring):
    import verify
    claims = _claims()
    cs = claims["submods"]["confidential_space"]
    if monitoring is None:
        cs.pop("monitoring_enabled", None)
    else:
        cs["monitoring_enabled"] = monitoring
    bundle = _bundle(private.bound_settings(PROFILE, b"cert", "b" * 64))
    monkeypatch.setattr(verify, "verify_google_token", lambda *args, **kw: claims)
    monkeypatch.setattr("qwen_buyer.appraise", lambda *args, **kw: pytest.fail("reached GPU appraisal"))
    with pytest.raises(ValueError, match="monitoring"):
        private.appraise_private(bundle, b"c" * 32, "sha256:" + "d" * 64,
                                 PROFILE, b"cert", {}, lambda *_: pytest.fail("reached GPU"))


def test_appraise_private_derives_generation_from_identity_settings(monkeypatch):
    der = b"synthetic DER certificate"
    generation = "b" * 64
    settings = private.bound_settings(PROFILE, der, generation)
    bundle = _bundle(settings)
    observed = {}

    class Session:
        pass

    def appraise(received, challenge, runtime, jwks, verify_nvidia, *, settings, session_factory):
        observed.update(settings=settings, factory=session_factory)
        from qwen_link import gpu_nonce
        verify_nvidia(received["gpu"], gpu_nonce(received["identity"]))
        return Session()

    def verifier(evidence, nonce):
        from qwen_gpu import canonical_evidence_sha256
        return {**_local_gpu(), "nonce": "0x" + nonce.hex(),
                "evidence_sha256": canonical_evidence_sha256(evidence)}

    monkeypatch.setattr(private, "_verified_claims", lambda *args, **kwargs: _claims())
    monkeypatch.setattr(private, "_private_receipt_session", lambda: Session)
    monkeypatch.setattr("qwen_buyer.appraise", appraise)

    result = private.appraise_private(bundle, b"c" * 32, "sha256:" + "d" * 64,
                                      PROFILE, der, {"keys": []}, verifier)

    assert isinstance(result, Session)
    assert observed["settings"] == settings
    assert observed["factory"] is Session


@pytest.mark.parametrize("mutate", [
    lambda b: b["identity"]["settings"].__setitem__("generation", "C" * 64),
    lambda b: b["identity"]["settings"].__setitem__("tls_sha256", "0" * 64),
    lambda b: b["identity"].__setitem__("box", "ff"),
    lambda b: b["identity"].__setitem__("meter", "0x0000000000000000000000000000000000000000"),
])
def test_appraise_private_rejects_tampered_identity_before_session(monkeypatch, mutate):
    der = b"synthetic DER certificate"
    bundle = _bundle(private.bound_settings(PROFILE, der, "d" * 64))
    mutate(bundle)
    monkeypatch.setattr(private, "_verified_claims", lambda *args, **kwargs: _claims())
    with pytest.raises(ValueError):
        private.appraise_private(bundle, b"c" * 32, "sha256:" + "d" * 64,
                                 PROFILE, der, {"keys": []}, lambda *_: {})


def test_appraise_private_rejects_certificate_mismatch_and_revoked_ueid(monkeypatch):
    der = b"synthetic DER certificate"
    bundle = _bundle(private.bound_settings(PROFILE, der, "e" * 64))
    monkeypatch.setattr(private, "_verified_claims", lambda *args, **kwargs: _claims())
    monkeypatch.setattr(private, "_private_receipt_session", lambda: object)
    def appraise(received, challenge, runtime, jwks, verify_nvidia, **kwargs):
        from qwen_link import gpu_nonce
        verify_nvidia(received["gpu"], gpu_nonce(received["identity"]))
        return object()
    monkeypatch.setattr("qwen_buyer.appraise", appraise)

    with pytest.raises(ValueError):
        private.appraise_private(bundle, b"c" * 32, "sha256:" + "d" * 64,
                                 PROFILE, b"different certificate", {"keys": []}, lambda *_: {})
    with pytest.raises(ValueError):
        private.appraise_private(bundle, b"c" * 32, "sha256:" + "d" * 64,
                                 PROFILE, der, {"keys": []}, lambda *_: {},
                                 revoked=("ueid:0x" + "1".zfill(40),))


def test_appraise_private_requires_tdx_and_google_gpu(monkeypatch):
    der = b"synthetic DER certificate"
    bundle = _bundle(private.bound_settings(PROFILE, der, "f" * 64))
    monkeypatch.setattr(private, "_private_receipt_session", lambda: object)
    monkeypatch.setattr("qwen_buyer.appraise", lambda *args, **kwargs: object())
    monkeypatch.setattr(private, "_verified_claims", lambda *args, **kwargs: {"submods": {}})
    with pytest.raises(ValueError):
        private.appraise_private(bundle, b"c" * 32, "sha256:" + "d" * 64,
                                 PROFILE, der, {"keys": []}, lambda *_: {})


def test_private_negative_controls_cover_qualification_failures(monkeypatch):
    claims = _claims()
    local = _local_gpu()
    bundle = _bundle(private.bound_settings(PROFILE, b"synthetic DER certificate", "1" * 64))
    monkeypatch.setattr(private, "_verified_claims", lambda *args, **kwargs: claims)
    import verify
    def verified_token(_token, *, jwks, now=None):
        if now is not None and now > claims["exp"]:
            raise verify.VerificationError("token_expired")
        return claims
    monkeypatch.setattr(verify, "verify_google_token", verified_token)

    rejected = private.run_private_negative_controls(
        bundle, b"c" * 32, "sha256:" + "d" * 64, PROFILE,
        b"synthetic DER certificate", {"keys": []}, _local_for(bundle),
    )

    assert rejected == ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]


def test_private_negative_controls_never_return_token_or_claims(monkeypatch):
    monkeypatch.setattr(private, "_verified_claims", lambda *args, **kwargs: _claims())
    result = private.run_private_negative_controls(
        _bundle(private.bound_settings(PROFILE, b"cert", "2" * 64)),
        b"c" * 32, "sha256:" + "d" * 64, PROFILE, b"cert", {"keys": []},
        _local_for(_bundle(private.bound_settings(PROFILE, b"cert", "2" * 64))),
    )
    assert all(isinstance(item, str) and item.startswith("H") for item in result)


@pytest.mark.parametrize("missing", ["cpu", "gpu", "seller-flag"])
def test_strict_private_appraisal_rejects_absent_raw_evidence_before_verifiers(monkeypatch, missing):
    der = b"synthetic DER certificate"
    bundle = _bundle(private.bound_settings(PROFILE, der, "3" * 64))
    local = _local_for(bundle)  # Simulate successful appraisal of the original fixture.
    calls = {"claims": 0, "nvidia": 0, "session": 0}

    def claims(*args, **kwargs):
        calls["claims"] += 1
        return _claims()

    def nvidia(*args, **kwargs):
        calls["nvidia"] += 1
        return local

    monkeypatch.setattr(private, "_verified_claims", claims)
    monkeypatch.setattr(private, "_private_receipt_session", lambda: calls.__setitem__("session", calls["session"] + 1))
    if missing == "cpu":
        bundle["google"].pop("token")
    elif missing == "gpu":
        bundle["gpu"]["evidences"] = []
    else:
        bundle["gpu"] = {"result_code": 0, "evidences": [], "verified": True}

    with pytest.raises(ValueError):
        private.appraise_private(bundle, b"c" * 32, "sha256:" + "d" * 64,
                                 PROFILE, der, {"keys": []}, nvidia)

    assert calls == {"claims": 0, "nvidia": 0, "session": 0}


def test_private_negative_controls_reject_missing_evidence_with_strict_appraisal(monkeypatch):
    attempts = []
    strict = private.appraise_private

    def observe(candidate, *args, **kwargs):
        attempts.append(("token" in candidate["google"], candidate["gpu"].get("verified"),
                         len(candidate["gpu"]["evidences"])))
        return strict(candidate, *args, **kwargs)

    monkeypatch.setattr(private, "appraise_private", observe)
    claims = _claims()
    bundle = _bundle(private.bound_settings(PROFILE, b"cert", "4" * 64))
    monkeypatch.setattr(private, "_verified_claims", lambda *args, **kwargs: claims)
    import verify
    def verified_token(_token, *, jwks, now=None):
        if now is not None and now > claims["exp"]:
            raise verify.VerificationError("token_expired")
        return claims
    monkeypatch.setattr(verify, "verify_google_token", verified_token)

    rejected = private.run_private_negative_controls(
        bundle, b"c" * 32, "sha256:" + "d" * 64, PROFILE, b"cert", {"keys": []},
        _local_for(bundle),
    )

    assert rejected == ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]

    assert attempts == [(False, None, 1), (True, None, 0), (True, True, 0)]


def _bundle(settings):
    from qwen_buyer import MODEL
    bundle = {
        "identity": {
            "challenge": "63" * 32,
            "runtime": "sha256:" + "d" * 64,
            "model": MODEL,
            "settings": settings,
            "box": "ab" * 32,
            "meter": "0x1111111111111111111111111111111111111111",
            "signer": "0x2222222222222222222222222222222222222222",
        },
        "gpu": {"result_code": 0, "evidences": []},
        "google": {"token": "synthetic.jwt.value", "public_key": "33" * 32, "signature": "44" * 64},
    }
    from qwen_link import gpu_nonce
    bundle["gpu"]["evidences"] = [{
        "arch": "Hopper", "nonce": gpu_nonce(bundle["identity"]).hex(),
        "evidence": base64.b64encode(b"synthetic raw GPU report").decode("ascii"),
        "certificate": base64.b64encode(b"synthetic certificate").decode("ascii"),
    }]
    return bundle


def _claims():
    from qwen_buyer import IMAGE, MODEL, PROJECT
    runtime = "sha256:" + "d" * 64
    return {
        "swname": "CONFIDENTIAL_SPACE", "dbgstat": "disabled-since-boot",
        "secboot": True, "hwmodel": "GCP_INTEL_TDX",
        "submods": {
            "confidential_space": {"support_attributes": ["USABLE"],
                                   "monitoring_enabled": {"memory": False}},
            "gce": {"project_id": PROJECT},
            "container": {"image_digest": runtime, "image_reference": IMAGE + "@" + runtime,
                          "args": ["python3", "-I", "-B", "-u", "/opt/timp/private_worker.py"],
                          "cmd_override": None, "env_override": None},
            "nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT", "gpus": [{
                "hwmodel": "GCP_NVIDIA_H100", "ueid": "0x" + "1".zfill(40),
                "driver_version": "550.90", "vbios_version": "96.00.5e.00.01",
            }]},
        },
        "tdx": {
            "gcp_attester_tcb_status": "UpToDate",
            "gcp_attester_tcb_date": "2026-12-13T00:00:00Z",
            "tcb_evaluation_data_number": 1,
            "project_number": "123456789",
        },
        "exp": 2_000_000_000,
    }


def _local_gpu():
    return {
        "verified": True, "nonce": "0x" + "55" * 32,
        "ueid": "1", "hwmodel": "GH100 A01 GSP BROM",
        "driver_version": "550.90", "vbios_version": "96.00.5e.00.01",
        "evidence_sha256": "a" * 64,
    }


def _local_for(bundle):
    from qwen_gpu import canonical_evidence_sha256
    from qwen_link import gpu_nonce
    return {**_local_gpu(), "nonce": "0x" + gpu_nonce(bundle["identity"]).hex(),
            "evidence_sha256": canonical_evidence_sha256(bundle["gpu"])}
