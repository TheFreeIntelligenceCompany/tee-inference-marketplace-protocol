"""Connection and key rotation controls. No accounts or chain calls."""
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

import private_reapproval as trial
from private_attestation import bound_settings
from private_engine import profile
from qwen_buyer import MODEL


def simulate(monkeypatch, *, reuse=False, accept_revoked=False):
    peers = iter([object(), object()])
    monkeypatch.setattr(trial, "connect", lambda: nullcontext(next(peers)))
    samples = iter(["1", "2"])

    def prove(peer, runtime, cap):
        n = next(samples)
        identity = dict(box=n*64, meter="0x"+n*40, signer="0x"+("1" if reuse else n)*40,
                        model=MODEL, runtime=runtime, challenge=n*64,
                        settings=bound_settings(profile(cap), b"tls", n*64))
        return SimpleNamespace(peer=peer), {"proof": {"identity": identity}, "tls": "746c73"}

    def check(peer, session, auth, revoked):
        if session.peer is not peer:
            raise ValueError("purchase must use the same TLS connection as approval")
        if revoked and not accept_revoked:
            raise ValueError("private attestation identity is revoked")

    monkeypatch.setattr(trial, "prove", prove)
    monkeypatch.setattr(trial, "_check_live_approval", check)


def test_separate_warmups_reject_stale_approval(monkeypatch):
    simulate(monkeypatch)
    assert trial.exercise("sha256:" + "ab"*32) == [
        "new_generation", "new_keys", "old_connection_rejected",
        "revoked_generation_rejected", "lower_limit_rejected"]


def test_reused_key_is_a_failure(monkeypatch):
    simulate(monkeypatch, reuse=True)
    with pytest.raises(ValueError, match="reused"):
        trial.exercise("sha256:" + "ab"*32)


def test_control_must_observe_the_rejection(monkeypatch):
    simulate(monkeypatch, accept_revoked=True)
    with pytest.raises(ValueError, match="unexpected acceptance"):
        trial.exercise("sha256:" + "ab"*32)
