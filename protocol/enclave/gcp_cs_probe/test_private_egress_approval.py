"""Buyer approval binds the fixed controller egress policy."""

from copy import deepcopy
from types import SimpleNamespace

import pytest
import verify
import private_client as client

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
    proof = _bundle(identity_settings)
    proof_ref = client.digest(b"proof", proof)
    execution = SimpleNamespace(
        settings=session_settings, _approval_peer=peer,
        _buyer_approval_context=client._BuyerApprovalContext(
            RUNTIME, 32, 1, client.encode(profile(32)), TLS, proof_ref, CHALLENGE),
        attestation_ref=proof_ref, runtime_id=bytes.fromhex("d" * 64),
        max_tokens=32, _paired=False,
    )
    auth = {
        "proof": proof,
        "tls": TLS.hex(),
        "checked_at": 0,
        "challenge": CHALLENGE.hex(),
        "google_public_keys": {"keys": []},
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


def _substitute_approved_profile(approved):
    execution, auth = approved
    changed_profile = profile(128, batch_size=1)
    changed_settings = attestation.bound_settings(
        changed_profile, bytes.fromhex(auth["tls"]), execution.settings["generation"])
    auth["proof"]["identity"]["settings"] = changed_settings
    execution.settings = changed_settings
    execution.max_tokens = 128
    execution.attestation_ref = client.digest(b"proof", auth["proof"])


@pytest.mark.parametrize("when", ["before-funding", "after-funding"])
def test_coordinated_profile_substitution_fails_before_funding_or_sealed_send(
        tmp_path, monkeypatch, when):
    peer, approved, chain, buyer, reader, payload = client_test_fixture(tmp_path, monkeypatch)
    execution, _auth = approved
    sent = []
    monkeypatch.setattr(client, "send", lambda *_args: sent.append(True))
    if when == "before-funding":
        _substitute_approved_profile(approved)
    else:
        original_open = chain.open

        def open_and_substitute(*args, **kwargs):
            channel = original_open(*args, **kwargs)
            _substitute_approved_profile(approved)
            return channel

        chain.open = open_and_substitute

    with pytest.raises(ValueError, match="buyer-local approval"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")

    assert chain.opens == (0 if when == "before-funding" else 1)
    assert sent == []


@pytest.mark.parametrize("archived_policy", ["current", "legacy"])
def test_archived_approval_without_buyer_local_policy_cannot_start_purchase(
        tmp_path, monkeypatch, archived_policy):
    peer, approved, chain, buyer, reader, payload = client_test_fixture(tmp_path, monkeypatch)
    execution, auth = approved
    assert "_buyer_approval_context" not in auth
    del execution._buyer_approval_context
    if archived_policy == "legacy":
        old_profile = profile(32)
        old_profile.pop("delivery")
        old_settings = attestation.bound_settings(
            old_profile, bytes.fromhex(auth["tls"]), execution.settings["generation"],
            historical=True)
        auth["proof"]["identity"]["settings"] = old_settings
        execution.settings = old_settings
        execution.attestation_ref = client.digest(b"proof", auth["proof"])
    sent = []
    monkeypatch.setattr(client, "send", lambda *_args: sent.append(True))

    with pytest.raises(ValueError, match="buyer-local approval"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")

    assert chain.opens == 0
    assert sent == []


def test_local_profile_pin_rejects_consistent_reissued_batch_profile(tmp_path, monkeypatch):
    peer, approved, _chain, _buyer, _reader, _payload = client_test_fixture(tmp_path, monkeypatch)
    execution, auth = approved
    context = execution._buyer_approval_context
    requested_profile = profile(32, batch_size=1)
    assert context.profile == client.encode(requested_profile)

    reissued_profile = profile(32, batch_size=2)
    reissued_settings = attestation.bound_settings(
        reissued_profile, bytes.fromhex(auth["tls"]), execution.settings["generation"])
    auth["proof"]["identity"]["settings"] = reissued_settings
    execution.settings = reissued_settings
    execution._paired = True
    new_reference = client.digest(b"proof", auth["proof"])
    execution.attestation_ref = new_reference
    # Test-only update isolates the profile pin check from the separate proof
    # reference check. No seller input can update this local pin.
    execution._buyer_approval_context = context._replace(proof_ref=new_reference)

    with pytest.raises(ValueError, match="buyer-local approval"):
        client._check_live_approval(peer, execution, auth, revoked=())


def client_test_fixture(tmp_path, monkeypatch):
    from test_private_client import _purchase_fixture

    return _purchase_fixture(tmp_path, monkeypatch)
