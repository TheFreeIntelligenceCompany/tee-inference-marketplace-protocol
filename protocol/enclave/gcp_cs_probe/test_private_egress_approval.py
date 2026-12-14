"""Buyer approval binds the fixed controller egress policy."""

from copy import deepcopy
from types import SimpleNamespace

import pytest
import verify

import private_attestation as attestation
from private_engine import profile


RUNTIME = "sha256:" + "d" * 64
TLS = b"synthetic DER certificate"
CHALLENGE = b"c" * 32


def _identity(settings):
    return {
        "challenge": CHALLENGE.hex(),
        "runtime": RUNTIME,
        "model": "sha256:" + "e" * 64,
        "settings": settings,
        "box": "a" * 64,
        "meter": "0x" + "1" * 40,
        "signer": "0x" + "2" * 40,
    }


def _bundle(settings):
    return {
        "identity": _identity(settings),
        "gpu": {"result_code": 0, "evidences": [{"synthetic": True}]},
        "google": {"token": "synthetic", "public_key": "synthetic", "signature": "synthetic"},
    }


@pytest.mark.parametrize("change", ["missing", "changed", "extra"])
def test_fresh_appraisal_rejects_unapproved_egress_before_evidence_or_attestation(monkeypatch, change):
    settings = attestation.bound_settings(profile(32), TLS, "a" * 64)
    privacy = settings["privacy"]
    if change == "missing":
        del privacy["serving_egress"]
    elif change == "changed":
        privacy["serving_egress"] = "dynamic-controller-network-v1"
    else:
        privacy["unreviewed"] = True
    bundle = _bundle(settings)

    monkeypatch.setattr(attestation, "_require_private_evidence",
                        lambda *_args: pytest.fail("egress policy was checked after evidence"))
    monkeypatch.setattr(attestation, "_verified_claims",
                        lambda *_args, **_kwargs: pytest.fail("egress policy was checked after attestation"))

    with pytest.raises(ValueError, match="settings"):
        attestation.appraise_private(
            bundle, CHALLENGE, RUNTIME, profile(32), TLS, {"keys": []},
            lambda *_args: pytest.fail("egress policy was checked after GPU appraisal"),
        )


@pytest.mark.parametrize("target", ["proof", "session"])
def test_live_recheck_rejects_missing_policy_before_tls_or_token_recheck(target):
    settings = attestation.bound_settings(profile(32), TLS, "a" * 64)
    changed = deepcopy(settings)
    del changed["privacy"]["serving_egress"]
    identity_settings = changed if target == "proof" else settings
    session_settings = changed if target == "session" else settings
    peer = SimpleNamespace(getpeercert=lambda **_kwargs: pytest.fail("settings checked after TLS"))
    execution = SimpleNamespace(settings=session_settings, _approval_peer=peer)
    auth = {
        "proof": {"identity": _identity(identity_settings), "google": {"token": "unused"}},
        "tls": TLS.hex(),
    }

    from private_client import _check_live_approval

    with pytest.raises(ValueError, match="settings"):
        _check_live_approval(peer, execution, auth, revoked=())


def test_negative_control_policy_check_requires_declared_egress(monkeypatch):
    settings = attestation.bound_settings(profile(32), TLS, "a" * 64)
    del settings["privacy"]["serving_egress"]
    identity = _identity(settings)
    monkeypatch.setattr(verify, "_validate_claims", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(attestation, "_check_tdx_claim", lambda *_args: None)
    monkeypatch.setattr(attestation, "_check_private_container_claim", lambda *_args: None)
    monkeypatch.setattr(attestation, "_gpu_claim", lambda *_args: {})
    monkeypatch.setattr(attestation, "_check_local_gpu", lambda *_args: None)
    monkeypatch.setattr(attestation, "_check_revocations", lambda *_args: None)

    with pytest.raises(ValueError, match="settings binding"):
        attestation._private_policy_check(
            {}, identity, {}, TLS, "a" * 64, {}, revoked=())


@pytest.mark.parametrize("profile_variant", ["fixed-v2", "unpadded-v1"])
def test_historical_settings_select_only_complete_matching_privacy_policy(profile_variant):
    signed_profile = profile(32)
    if profile_variant == "unpadded-v1":
        signed_profile.pop("delivery")

    legacy = attestation.bound_settings(signed_profile, TLS, "b" * 64, historical=True)
    signed = _identity(legacy)
    selected, generation = attestation._validate_identity(
        signed, CHALLENGE, RUNTIME, signed_profile, TLS, historical=True)
    assert selected == legacy
    assert generation == "b" * 64

    if profile_variant == "fixed-v2":
        current = attestation.bound_settings(signed_profile, TLS, "b" * 64)
        signed = _identity(current)
        selected, generation = attestation._validate_identity(
            signed, CHALLENGE, RUNTIME, signed_profile, TLS, historical=True)
        assert selected == current
        assert generation == "b" * 64


def test_historical_selection_requires_exact_identity_and_payload_settings():
    fixed_profile = profile(32)
    legacy_settings = attestation.bound_settings(
        fixed_profile, TLS, "b" * 64, historical=True)
    current_settings = attestation.bound_settings(fixed_profile, TLS, "b" * 64)

    assert attestation._select_historical_settings(
        _identity(legacy_settings), legacy_settings, fixed_profile, TLS) == legacy_settings
    assert attestation._select_historical_settings(
        _identity(current_settings), current_settings, fixed_profile, TLS) == current_settings

    with pytest.raises(ValueError, match="historical.*settings"):
        attestation._select_historical_settings(
            _identity(legacy_settings), current_settings, fixed_profile, TLS)


def test_historical_unpadded_profile_cannot_use_new_egress_policy():
    unpadded = profile(32)
    unpadded.pop("delivery")
    legacy = attestation.bound_settings(unpadded, TLS, "b" * 64, historical=True)
    new_policy_on_old_profile = deepcopy(legacy)
    new_policy_on_old_profile["privacy"]["serving_egress"] = (
        "isolated-controller-fixed-services-v1")

    with pytest.raises(ValueError, match="historical.*settings"):
        attestation._select_historical_settings(
            _identity(new_policy_on_old_profile), new_policy_on_old_profile, unpadded, TLS)
