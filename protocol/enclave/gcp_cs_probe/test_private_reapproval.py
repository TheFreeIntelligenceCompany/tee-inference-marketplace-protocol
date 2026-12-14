"""Connection and key rotation controls. No accounts or chain calls."""
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

import private_reapproval as trial
from private_attestation import bound_settings
from private_engine import profile
from qwen_buyer import MODEL


def simulate(monkeypatch, *, reuse=False, accept_revoked=False, ignore_mismatch=False):
    peers = iter([object(), object()])
    monkeypatch.setattr(trial, "connect", lambda: nullcontext(next(peers)))
    samples = iter(["1", "2"])

    def prove(peer, runtime, cap):
        n = next(samples)
        identity = dict(box=n*64, meter="0x"+n*40, signer="0x"+("1" if reuse else n)*40,
                        model=MODEL, runtime=runtime, challenge=n*64,
                        settings=bound_settings(profile(cap), b"tls", n*64))
        return SimpleNamespace(peer=peer), {
            "proof": {"identity": identity, "gpu": {"tag": n}, "google": {"tag": n}},
            "tls": "746c73", "google_public_keys": {}}

    def check(peer, session, auth, revoked):
        if session.peer is not peer:
            raise ValueError("purchase must use the same TLS connection as approval")
        if revoked and not accept_revoked:
            raise ValueError("private attestation identity is revoked")

    def verify_proof(proof, *, challenge, expected_digest, **kw):
        if ignore_mismatch:
            return
        if challenge != trial.bound_challenge({"dummy": True}, {"tag": "2"}):
            raise trial.verify.VerificationError("nonce_mismatch")
        if expected_digest != "sha256:" + "ab"*32:
            raise trial.verify.VerificationError("image_digest_mismatch")

    monkeypatch.setattr(trial, "bound_challenge", lambda h, g: g["tag"])
    monkeypatch.setattr(trial.verify, "verify_proof", verify_proof)
    monkeypatch.setattr(trial, "_verified_claims", lambda bundle, keys: {})
    monkeypatch.setattr(trial, "_gpu_claim", lambda claims: {"vbios_version": "96.00.5e.00.01"})
    monkeypatch.setattr(trial, "prove", prove)
    monkeypatch.setattr(trial, "_check_live_approval", check)


def test_separate_warmups_reject_stale_approval(monkeypatch):
    simulate(monkeypatch)
    assert trial.exercise("sha256:" + "ab"*32) == [
        "new_generation", "new_keys", "old_connection_rejected",
        "revoked_generation_rejected", "lower_limit_rejected",
        "paired_profile_rejected", "revoked_runtime_rejected", "revoked_vbios_rejected",
        "cross_session_gpu_rejected", "different_image_rejected"]


def test_reused_key_is_a_failure(monkeypatch):
    simulate(monkeypatch, reuse=True)
    with pytest.raises(ValueError, match="reused"):
        trial.exercise("sha256:" + "ab"*32)


def test_control_must_observe_the_rejection(monkeypatch):
    simulate(monkeypatch, accept_revoked=True)
    with pytest.raises(ValueError, match="unexpected acceptance"):
        trial.exercise("sha256:" + "ab"*32)


def test_ignored_evidence_mismatch_cannot_be_reported_as_success(monkeypatch):
    simulate(monkeypatch, ignore_mismatch=True)
    with pytest.raises(ValueError, match="unexpected acceptance"):
        trial.exercise("sha256:" + "ab"*32)


def test_unsupported_sampling_requires_explicit_refusal(monkeypatch):
    monkeypatch.setattr(trial, "connect", lambda: nullcontext(object()))
    sent = []
    monkeypatch.setattr(trial, "send", lambda peer, req: sent.append(req))
    monkeypatch.setattr(trial, "receive", lambda peer: {"rejected": "unsupported_profile"})
    trial.unsupported_sampling("sha256:" + "ab"*32)
    assert set(sent[0]) == {"runtime", "challenge", "max_tokens", "temperature", "transport"}
    assert sent[0]["transport"] == "padded-v1"
    monkeypatch.setattr(trial, "receive", lambda peer: {"rejected": "launch"})
    with pytest.raises(ValueError):
        trial.unsupported_sampling("sha256:" + "ab"*32)
