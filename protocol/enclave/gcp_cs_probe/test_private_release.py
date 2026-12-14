"""Buyer release pins are local inputs to live approvals, never supplied by the peer."""
from copy import deepcopy
import hashlib
import json

import pytest

import private_attestation
import private_client as client
from private_engine import profile
from test_private_client import Peer, _purchase_fixture


RUNTIME = "sha256:2b1178d89300197d97bc0826a46fe90dd2b14f7146ed80ca1723dc4b801faf4b"
PREVIOUS_RUNTIME = "sha256:cd5ef269852cec89fb7e487926ac0cf5c2ac0544001c71c408b735b7272f325a"
OTHER = "sha256:" + "42" * 32


@pytest.mark.parametrize("change", ["runtime", "previous", "missing", "model", "settings", "isolation", "privacy"])
def test_unapproved_release_refused_before_public_challenge(monkeypatch, change):
    peer = Peer()
    chosen = profile(128)
    runtime = RUNTIME
    if change == "runtime":
        runtime = OTHER
    elif change == "previous":
        runtime = PREVIOUS_RUNTIME
    elif change == "missing":
        runtime = None
    elif change == "model":
        monkeypatch.setattr(client, "MODEL", OTHER)
    elif change == "settings":
        chosen["runtime"]["enable_prefix_caching"] = True
        monkeypatch.setattr(client, "profile", lambda *_a, **_k: chosen)
    elif change == "isolation":
        monkeypatch.setitem(private_attestation.ISOLATION, "jobs_per_process", 2)
    elif change == "privacy":
        monkeypatch.setitem(private_attestation.PRIVACY, "prompt_logging", True)
    monkeypatch.setattr(client, "send", lambda *_: pytest.fail("sent an unapproved challenge"))
    with pytest.raises(ValueError, match="release"):
        client.prove(peer, runtime, 128)
    assert not peer.outs.getvalue()


@pytest.mark.parametrize("cap,batch", [(128, 1), (32, 1), (32, 2)])
def test_frozen_release_includes_only_matching_profile_pairs(cap, batch):
    import private_release
    approved = profile(cap, batch_size=batch)
    private_release.require_release(RUNTIME, client.MODEL, approved)
    altered = deepcopy(approved)
    altered["sampling"]["max_tokens"] = 64
    with pytest.raises(ValueError, match="release"):
        private_release.require_release(RUNTIME, client.MODEL, altered)


def test_missing_or_changed_plan_cannot_be_used(tmp_path, monkeypatch):
    import private_release
    original = private_release.PLAN_PATH.read_bytes()
    plan = tmp_path / "private-plan-44.json"
    monkeypatch.setattr(private_release, "PLAN_PATH", plan)
    with pytest.raises(ValueError, match="release"):
        private_release.release_plan()
    plan.write_bytes(original.replace(RUNTIME.encode(), OTHER.encode()))
    with pytest.raises(ValueError, match="release"):
        private_release.require_release(OTHER, client.MODEL, profile(128))


@pytest.mark.parametrize("when", ["authorization", "funding", "disclosure"])
def test_recheck_release_at_each_live_step(tmp_path, monkeypatch, when):
    import private_release
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    plan_path = tmp_path / "local-plan.json"
    plan_path.write_bytes(private_release.PLAN_PATH.read_bytes())
    monkeypatch.setattr(private_release, "PLAN_PATH", plan_path)
    def withdraw():
        plan_path.write_bytes(b"withdrawn")
    if when == "authorization":
        withdraw()
        monkeypatch.setattr(client, "authorize", lambda *_: pytest.fail("authorized after withdrawal"))
    elif when == "funding":
        archive = client.archive
        def store_then_withdraw(*args):
            archive(*args)
            withdraw()
        monkeypatch.setattr(client, "archive", store_then_withdraw)
    else:
        fund = chain.open
        def fund_then_withdraw(*args, **kwargs):
            channel = fund(*args, **kwargs)
            withdraw()
            return channel
        chain.open = fund_then_withdraw
    monkeypatch.setattr(client, "send", lambda *_: pytest.fail("sent after release withdrawal"))
    with pytest.raises(ValueError, match="release"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")
    assert chain.opens == int(when == "disclosure")
    assert not peer.outs.getvalue()
    assert (tmp_path / "approval.sealed").exists() == (when != "authorization")


def test_release_withdrawn_while_proof_is_in_flight(monkeypatch, tmp_path):
    import private_release
    peer = Peer({"synthetic": "proof"})
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {"keys": []})
    def withdraw(*_args, **_kwargs):
        monkeypatch.setattr(private_release, "PLAN_PATH", tmp_path / "missing")
        return object()
    monkeypatch.setattr(client, "appraise_private", withdraw)
    with pytest.raises(ValueError, match="release"):
        client.prove(peer, RUNTIME, 128)
    peer.outs.seek(0)
    assert client.receive(peer.outs)["runtime"] == RUNTIME
    assert not peer.outs.read()


def test_changed_session_model_cannot_reach_funding(tmp_path, monkeypatch):
    peer, approved, chain, buyer, reader, payload = _purchase_fixture(tmp_path, monkeypatch)
    approved[0].model_id = bytes.fromhex(OTHER.removeprefix("sha256:"))
    with pytest.raises(ValueError, match="model differs"):
        client.purchase(peer, approved, payload["chat"], chain, buyer, reader, tmp_path,
                        action="disconnect")
    assert not chain.opens
    assert not peer.outs.getvalue()
    assert not (tmp_path / "approval.sealed").exists()


def test_strict_pair_rebinds_machines_but_keeps_the_frozen_release(tmp_path, monkeypatch):
    """The replacement buyer pair reuses the frozen release, never trial-44 state."""
    import private_release
    import private_trial_gate as gate
    from test_private_trial_gate import _checkpoint

    first = "timp-priv-4afe-46-e9a4ca101efce97016fc87db28eb3773"
    followup = "timp-priv-4afe-47-fbc65a66b011a83f8258b9e81451ab63"
    frozen = json.loads(
        private_release.PLAN_PATH.with_name("private-plan-44.json").read_bytes())
    plan = private_release.release_plan()
    for field in ("expected_runtime", "model_manifest", "profiles",
                  "measured_source_sha256", "layer_sha256"):
        assert plan[field] == frozen[field]
    assert (plan["controls"]["h100"]["name"],
            plan["controls"]["purchase"]["name"]) == (first, followup)
    prior = frozen["controls"]["h100"]["name"]
    assert first != prior
    assert followup != frozen["controls"]["purchase"]["name"]

    def derived(prefix, name):
        return prefix + hashlib.sha256(name.encode("ascii")).hexdigest() + ".json"

    assert gate._checkpoint_name() == derived("unfunded-before-", first)
    assert gate._local_name() == derived("baseline-", first)
    assert gate._chain_result_name() == derived("unfunded-result-", first)
    assert gate._checkpoint_name() != derived("unfunded-before-", prior)
    assert gate._local_name() != derived("baseline-", prior)
    assert gate._chain_result_name() != derived("unfunded-result-", prior)

    now = 1_800_000_000
    monkeypatch.setattr(gate, "_now", lambda: now)
    monkeypatch.setattr(gate.private_unfunded_chain, "checkpoint",
                        lambda: _checkpoint(100, now - 1))
    stale = derived("unfunded-before-", prior)
    own = tmp_path / "buyer"
    own.mkdir(mode=0o700)
    previous = gate.encode({"schema": gate._CHECKPOINT_LOCAL_SCHEMA,
                            "instance_name": prior,
                            "checkpoint": _checkpoint(99, now - 2)})
    gate._write_private_exclusive(own, stale, previous)
    with pytest.raises(FileNotFoundError):
        gate._read_checkpoint(own)
    copied = tmp_path / "misnamed"
    copied.mkdir(mode=0o700)
    gate._write_private_exclusive(copied, gate._checkpoint_name(), previous)
    with pytest.raises(ValueError):
        gate._read_checkpoint(copied)
    assert gate.begin_unfunded_chain(own) == _checkpoint(100, now - 1)
    assert gate._read_checkpoint(own) == _checkpoint(100, now - 1)
    assert (own / stale).read_bytes() == previous
