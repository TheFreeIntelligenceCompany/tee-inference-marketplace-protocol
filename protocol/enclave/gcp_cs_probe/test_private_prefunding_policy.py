"""The next worker policy must be distinct from historic fixed-v2 approvals."""

from copy import deepcopy

import pytest

import private_attestation as attestation
from private_engine import profile


RUNTIME = "sha256:" + "d" * 64
TLS = b"synthetic DER certificate"
CHALLENGE = b"c" * 32
OLD_EGRESS_POLICY = "isolated-controller-fixed-services-v1"
NEW_EGRESS_POLICY = "isolated-controller-fixed-services-v2-before-order"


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


def _historic_v1_settings(approved_profile, generation="b" * 64):
    settings = attestation.bound_settings(
        approved_profile, TLS, generation, historical=True,
    )
    settings["privacy"]["serving_egress"] = OLD_EGRESS_POLICY
    return settings


def test_live_settings_use_only_the_new_before_order_egress_policy():
    settings = attestation.bound_settings(profile(128), TLS, "a" * 64)
    assert settings["privacy"]["serving_egress"] == NEW_EGRESS_POLICY


def test_fresh_identity_rejects_previous_v1_egress_policy_before_appraisal(monkeypatch):
    approved_profile = profile(128)
    old_settings = _historic_v1_settings(approved_profile)
    identity = _identity(old_settings)
    with pytest.raises(ValueError, match="settings"):
        attestation._validate_identity(
            identity, CHALLENGE, RUNTIME, approved_profile, TLS,
        )

    bundle = {"identity": identity, "gpu": {}, "google": {}}
    monkeypatch.setattr(attestation, "_require_private_evidence", lambda *_: pytest.fail(
        "legacy policy reached evidence validation"))
    monkeypatch.setattr(attestation, "_verified_claims", lambda *_a, **_k: pytest.fail(
        "legacy policy reached signed appraisal"))
    with pytest.raises(ValueError, match="settings"):
        attestation.appraise_private(
            bundle, CHALLENGE, RUNTIME, approved_profile, TLS, {},
            lambda *_: pytest.fail("legacy policy reached local GPU appraisal"),
        )


def test_historical_fixed_v2_accepts_exact_v1_and_current_v2_but_not_mixed_records():
    approved_profile = profile(128)
    old_v1 = _historic_v1_settings(approved_profile)
    current_v2 = attestation.bound_settings(approved_profile, TLS, "b" * 64)

    for settings in (old_v1, current_v2):
        identity = _identity(settings)
        selected, generation = attestation._validate_identity(
            identity, CHALLENGE, RUNTIME, approved_profile, TLS, historical=True,
        )
        assert selected == settings
        assert generation == "b" * 64
        assert attestation._select_historical_settings(
            identity, settings, approved_profile, TLS,
        ) == settings

    with pytest.raises(ValueError):
        attestation._select_historical_settings(
            _identity(old_v1), current_v2, approved_profile, TLS,
        )
    with pytest.raises(ValueError, match="historical.*settings"):
        attestation._select_historical_settings(
            _identity(current_v2), old_v1, approved_profile, TLS,
        )


@pytest.mark.parametrize("fixed_v2", [False, True])
def test_historical_no_egress_policy_remains_valid(fixed_v2):
    approved_profile = profile(32)
    if not fixed_v2:
        approved_profile.pop("delivery")
    historical = attestation.bound_settings(approved_profile, TLS, "c" * 64,
                                            historical=True)
    assert "serving_egress" not in historical["privacy"]
    identity = _identity(historical)
    selected, generation = attestation._validate_identity(
        identity, CHALLENGE, RUNTIME, approved_profile, TLS, historical=True,
    )
    assert selected == historical and generation == "c" * 64
    assert attestation._select_historical_settings(
        identity, historical, approved_profile, TLS,
    ) == historical


def test_historical_v1_egress_is_not_accepted_for_unpadded_v1_profile():
    unpadded = profile(32)
    unpadded.pop("delivery")
    old_v1 = _historic_v1_settings(unpadded)
    with pytest.raises(ValueError):
        attestation._validate_identity(
            _identity(old_v1), CHALLENGE, RUNTIME, unpadded, TLS, historical=True,
        )


@pytest.mark.parametrize("policy_change", ["missing", "old_v1", "hybrid", "unknown"])
def test_fresh_policy_rejects_missing_old_hybrid_or_unknown_egress(policy_change):
    approved_profile = profile(128)
    expected = attestation.bound_settings(approved_profile, TLS, "d" * 64)
    changed = deepcopy(expected)
    if policy_change == "missing":
        del changed["privacy"]["serving_egress"]
    elif policy_change == "old_v1":
        changed["privacy"]["serving_egress"] = OLD_EGRESS_POLICY
    elif policy_change == "hybrid":
        changed["privacy"]["serving_egress"] = NEW_EGRESS_POLICY
        changed["privacy"]["prompt_logging"] = True
    else:
        changed["privacy"]["serving_egress"] = "unreviewed-policy"

    with pytest.raises(ValueError, match="settings"):
        attestation._validate_identity(
            _identity(changed), CHALLENGE, RUNTIME, approved_profile, TLS,
        )
