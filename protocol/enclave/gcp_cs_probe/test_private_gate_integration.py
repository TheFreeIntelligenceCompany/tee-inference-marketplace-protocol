"""Cross-module buyer checks. All four peers and the trust responses are synthetic."""
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

import private_baseline
import private_client as client
import private_restart as restart
import private_trial as trial
import private_trial_gate as gate
from private_transport import receive, send
from qwen_link import digest, encode
from test_private_baseline import EXPECTED, REPLACEMENT
from test_private_boot_replacement import _Peer, _synthetic_observation, _trust_synthetic_claims
from test_private_trial_gate import _case, _digest, _RUNTIME, _START


def _boot_pair(monkeypatch):
    observations = [_synthetic_observation(i) for i in range(1, 5)]
    peers = []
    for i, item in enumerate(observations):
        # Derive all dependent values from the same actual certificate for the
        # first three handshakes. Never splice digests into finished summaries.
        item.expected_instance = EXPECTED if i < 3 else REPLACEMENT
        name, number = item.expected_instance.split(":")
        item.claims["submods"] = {
            "gce": {"instance_name": name, "instance_id": number},
            "nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT",
                           "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}]},
        }
        item.claims["swversion"] = ["261200"]
        if i < 3:
            item.der = observations[0].der
        peer = _Peer(item.der, reply=i != 1)
        if i == 1:
            send(peer.incoming, {"rejected": "unfunded_channel"})
            peer.incoming.seek(0)
        peers.append(peer)
        execution, auth = item.execution, item.auth
        auth["tls"] = item.der.hex()
        auth["rejected"] = list(gate._CONTROLS)
        auth["checked_at"] = _START + (900 if i < 3 else 1600)
        auth["google_public_keys"] = {"synthetic": i}
        identity = auth["proof"]["identity"]
        selected = client.profile(128, batch_size=1)
        settings = client.bound_settings(selected, item.der, identity["settings"]["generation"])
        identity["settings"] = execution.settings = settings
        execution.meter = identity["meter"]
        execution.attestation_ref = digest(b"proof", auth["proof"])
        execution._expected_instance = item.expected_instance
        execution._approval_peer = peer
        execution._buyer_approval_context = client._BuyerApprovalContext(
            _RUNTIME, 128, 1, encode(selected), item.der, execution.attestation_ref,
            bytes.fromhex(auth["challenge"]),
        )
    _trust_synthetic_claims(monkeypatch, observations)
    monkeypatch.setattr(client.verify, "verify_google_token",
                        lambda token, jwks: observations[jwks["synthetic"]].claims)

    def prove(peer, runtime, limit, *, controls, batch_size, expected_instance):
        assert (runtime, limit, controls, batch_size, expected_instance) == (
            _RUNTIME, 128, True, 1, EXPECTED)
        item = observations[peers.index(peer)]
        return item.execution, item.auth

    sockets = iter(peers[:3])
    for module in (client, restart):
        monkeypatch.setattr(module, "connect", lambda: nullcontext(next(sockets)))
        monkeypatch.setattr(module, "prove", prove)
    return observations, peers


def _operator_record(baseline, chain_result):
    case = _case()
    case["baseline"] = baseline
    case["buyer_sha256"] = _digest(encode(baseline))
    case["chain_result"] = chain_result
    for name in ("serial", "retained", "cleanup"):
        case[name]["baseline_sha256"] = case["buyer_sha256"]
        case[name]["instance"] = EXPECTED if name == "cleanup" else EXPECTED.split(":")[1]
    return gate.build_clearance(**case)


def test_buyer_anchors_live_baseline_and_rechecks_exact_peer_after_observer(monkeypatch, tmp_path):
    observations, peers = _boot_pair(monkeypatch)
    clock = SimpleNamespace(time=lambda: _START + 900)
    for module in (private_baseline, private_baseline.private_unfunded_probe, client, gate):
        monkeypatch.setattr(module, "time", clock)
    buyer = tmp_path / "buyer"
    buyer.mkdir(mode=0o700)
    sequence = []
    checkpoint = {
        "schema": "timp.private.unfunded.chain-checkpoint.v1",
        "chain_id": 84532,
        "block": 100,
        "block_hash": "0x" + f"{100:064x}",
        "timestamp": _START - 1,
    }
    monkeypatch.setattr(gate.private_unfunded_chain, "checkpoint",
                        lambda: sequence.append("checkpoint") or checkpoint)
    real_collect = private_baseline.collect_baseline
    monkeypatch.setattr(private_baseline, "collect_baseline",
                        lambda instance: sequence.append("baseline") or real_collect(instance))
    assert gate.begin_unfunded_chain(buyer) == checkpoint
    assert sequence == ["checkpoint"]
    baseline = gate.collect_for_buyer(buyer, EXPECTED)
    assert sequence == ["checkpoint", "baseline"]
    for index, peer in enumerate(peers[:3]):
        peer.outgoing.seek(0)
        frame = receive(peer.outgoing)
        if index == 1:
            assert frame["funding"] == baseline["refusal"]["result"]["channel"]
            assert "chat" not in frame and "voucher_sig" not in frame
        else:
            assert frame == {"probe": "finish"}
        assert not peer.outgoing.read()

    def verify_refusal(before, pinned_baseline):
        sequence.append("verify")
        assert before == checkpoint
        after = {**checkpoint, "block": 120,
                 "block_hash": "0x" + f"{120:064x}",
                 "timestamp": pinned_baseline["finished"] + 1}
        return {
            "schema": "timp.private.unfunded.chain-refusal.v1",
            "chain_id": 84532,
            "before": before,
            "after": after,
            "channel": pinned_baseline["refusal"]["result"]["channel"],
            "proof_digest": pinned_baseline["refusal"]["result"]["proof_digest"],
            "baseline_sha256": _digest(encode(pinned_baseline)),
        }

    monkeypatch.setattr(gate.private_unfunded_chain, "verify_refusal", verify_refusal)
    chain_result = gate.finish_unfunded_chain(buyer, EXPECTED)
    assert sequence == ["checkpoint", "baseline", "verify"]
    assert gate.load_chain_result(buyer, EXPECTED, baseline) == chain_result

    # The operator supplies the reports and cleanup counts after the run.
    clock.time = lambda: _START + 1600
    raw = _operator_record(baseline, chain_result)
    path = tmp_path / "operator.json"
    path.write_bytes(raw)
    args = SimpleNamespace(action="buy", case="one", typo=tmp_path / "typo",
                           keys=buyer, require_boot_fingerprints=True, wait_for_observer=True,
                           no_order_record=path, no_order_sha256=_digest(raw),
                           runtime=_RUNTIME, expected_instance=REPLACEMENT)
    primary = trial._primary_clearance(args, REPLACEMENT)
    purchase = observations[3]
    approved = purchase.execution, purchase.auth
    peer = peers[3]
    first = trial._replacement_digest(primary[-1], primary[0], peer, approved,
                                      REPLACEMENT, _RUNTIME, (), None)
    assert first == _digest(encode(restart.summarize_observation(peer, *approved, REPLACEMENT)))
    clock.time = lambda: _START + 1601
    assert trial._recheck_primary_clearance(primary, args, peer, approved, (), None) == first

    # A valid first check cannot survive expiry while the buyer waits for GO.
    clock.time = lambda: _START + 1810
    with pytest.raises(ValueError, match="no-order replacement rejected"):
        trial._recheck_primary_clearance(primary, args, peer, approved, (), None)
    assert not peer.outgoing.getvalue()
