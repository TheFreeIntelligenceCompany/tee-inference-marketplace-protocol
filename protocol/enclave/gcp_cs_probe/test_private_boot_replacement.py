"""Walletless restart summaries accept only fresh, closed proof observations."""

import hashlib
import io
import json
import os
import stat
from contextlib import nullcontext
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from coincurve import PrivateKey
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest

import private_restart as restart
from private_attestation import bound_settings
from private_boot_observation import _CONTROLS
from private_engine import profile
from private_release import release_plan
from private_transport import _boot_fingerprint_extension, receive, send
from qwen_buyer import MODEL
from qwen_link import digest
from timp.wire import address_from_privkey


_SUMMARY_FIELDS = {
    "schema", "runtime", "model", "profile_sha256", "policy_sha256",
    "instance_name_sha256", "instance_id_sha256", "challenge_sha256",
    "certificate_sha256", "spki_sha256", "observation_id_sha256",
    "generation_sha256", "box_sha256", "meter_sha256", "signer_sha256",
    "proof_sha256", "settings_sha256", "boot_fingerprints",
}
_FRESH_FIELDS = (
    "challenge_sha256", "certificate_sha256", "spki_sha256",
    "observation_id_sha256", "generation_sha256", "box_sha256",
    "meter_sha256", "signer_sha256", "proof_sha256", "settings_sha256",
)
_BOOT_FIELDS = ("P05", "P06", "P07")


class _Peer:
    def __init__(self, der, reply=True):
        self.der = der
        self.outgoing = io.BytesIO()
        self.incoming = io.BytesIO()
        if reply:
            send(self.incoming, {"probe": "closed"})
        self.incoming.seek(0)

    def getpeercert(self, binary_form=False):
        assert binary_form is True
        return self.der

    def sendall(self, raw):
        self.outgoing.write(raw)

    def read(self, size):
        return self.incoming.read(size)


def _synthetic_observation(sequence, instance_id=None):
    plan = release_plan()
    runtime = plan["expected_runtime"]
    selected = profile(128, batch_size=1)
    generation = f"{sequence:02x}" * 32
    boot = {name: hashlib.sha256(f"boot-{sequence}-{name}".encode()).hexdigest()
            for name in _BOOT_FIELDS}
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"synthetic-{sequence}.test")])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(sequence + 1)
                   .not_valid_before(now - timedelta(minutes=1))
                   .not_valid_after(now + timedelta(hours=1))
                   .add_extension(_boot_fingerprint_extension(boot), critical=False)
                   .sign(key, hashes.SHA256()))
    der = certificate.public_bytes(serialization.Encoding.DER)
    challenge = f"{sequence + 20:02x}" * 32
    settings = bound_settings(selected, der, generation)
    meter_key = PrivateKey(bytes([sequence + 1]) * 32)
    signer_key = PrivateKey(bytes([sequence + 11]) * 32)
    identity = {
        "challenge": challenge,
        "runtime": runtime,
        "model": MODEL,
        "settings": settings,
        "box": (bytes([sequence + 31]) * 32).hex(),
        "meter": address_from_privkey(meter_key),
        "signer": address_from_privkey(signer_key),
    }
    proof = {"identity": identity, "google": {"token": "synthetic-token"},
             "gpu": {"synthetic": sequence}}
    proof_ref = digest(b"proof", proof)
    execution = SimpleNamespace(
        runtime_id=bytes.fromhex(runtime.removeprefix("sha256:")),
        model_id=bytes.fromhex(MODEL.removeprefix("sha256:")),
        settings=settings,
        max_tokens=128,
        _paired=False,
        attestation_ref=proof_ref,
    )
    name_value = f"restart-worker-{sequence}"
    numeric_id = str(instance_id if instance_id is not None else 8000 + sequence)
    claims = {"submods": {"gce": {"instance_name": name_value, "instance_id": numeric_id}}}
    auth = {
        "proof": proof,
        "challenge": challenge,
        "tls": der.hex(),
        "checked_at": 1_800_000_000,
        "google_public_keys": {"synthetic": True},
        "rejected": list(_CONTROLS),
    }
    return SimpleNamespace(der=der, execution=execution, auth=auth, claims=claims,
                           expected_instance=f"{name_value}:{numeric_id}", boot=boot)


def _trust_synthetic_claims(monkeypatch, observations):
    by_proof = {id(item.auth["proof"]): item for item in observations}
    monkeypatch.setattr(restart, "_verified_claims",
                        lambda proof, _jwks: by_proof[id(proof)].claims)


def _install_synthetic_live(monkeypatch, observations, peers):
    calls = []
    live_checks = []
    connections = []
    sequence = iter(observations)
    _trust_synthetic_claims(monkeypatch, observations)

    def connect():
        peer = next(peers)
        connections.append(peer)
        return nullcontext(peer)

    def prove(peer, runtime, limit, **kwargs):
        observation = next(sequence)
        calls.append((runtime, limit, kwargs))
        assert peer.der == observation.der
        return observation.execution, observation.auth

    monkeypatch.setattr(restart, "connect", connect)
    monkeypatch.setattr(restart, "prove", prove)
    monkeypatch.setattr(restart, "_check_live_approval",
                        lambda peer, _execution, _auth, _revoked, **kwargs:
                        live_checks.append((peer, kwargs)))
    return calls, live_checks, connections


def test_record_uses_fresh_128x1_controls_and_emits_only_after_close(monkeypatch):
    observation = _synthetic_observation(1)
    peer = _Peer(observation.der)
    calls, live_checks, _connections = _install_synthetic_live(
        monkeypatch, [observation], iter([peer]))

    summary = restart.record_observation(observation.expected_instance)

    assert calls == [(release_plan()["expected_runtime"], 128, {
        "controls": True, "batch_size": 1, "expected_instance": observation.expected_instance,
    })]
    assert live_checks == [(peer, {"expected_instance": observation.expected_instance})]
    assert summary["schema"] == "timp-private-restart-v1"
    assert set(summary) == _SUMMARY_FIELDS
    assert summary["runtime"] == release_plan()["expected_runtime"]
    assert summary["model"] == MODEL
    assert all(len(summary[name]) == 64 for name in _FRESH_FIELDS)
    assert set(summary["boot_fingerprints"]) == set(_BOOT_FIELDS)
    assert all(len(value) == 64 for value in summary["boot_fingerprints"].values())
    sent = io.BytesIO(peer.outgoing.getvalue())
    assert receive(sent) == {"probe": "finish"}
    assert sent.read() == b""
    assert "token" not in json.dumps(summary)
    assert observation.auth["tls"] not in json.dumps(summary)


@pytest.mark.parametrize("controls", [None, ["H02"]])
def test_record_rejects_missing_or_incomplete_control_results(monkeypatch, controls):
    observation = _synthetic_observation(1)
    if controls is None:
        observation.auth.pop("rejected")
    else:
        observation.auth["rejected"] = controls
    peer = _Peer(observation.der)
    _install_synthetic_live(monkeypatch, [observation], iter([peer]))

    with pytest.raises(ValueError, match="restart proof or cleanup was not confirmed"):
        restart.record_observation_details(observation.expected_instance)


def test_compare_rejects_one_reused_field_at_a_time_and_role_exchange(monkeypatch):
    previous = _synthetic_observation(1)
    current = _synthetic_observation(2)
    _trust_synthetic_claims(monkeypatch, [previous, current])
    old = restart.summarize_observation(
        _Peer(previous.der), previous.execution, previous.auth,
        previous.expected_instance,
    )
    new = restart.summarize_observation(
        _Peer(current.der), current.execution, current.auth,
        current.expected_instance,
    )
    assert restart.compare_summaries(old, new)["status"] == "fresh_identity"

    for field in _FRESH_FIELDS:
        repeated = deepcopy(new)
        repeated[field] = old[field]
        with pytest.raises(ValueError):
            restart.compare_summaries(old, repeated)

    for field in ("runtime", "model", "profile_sha256", "policy_sha256"):
        changed = deepcopy(new)
        changed[field] = "sha256:" + "0" * 64 if field in ("runtime", "model") else "0" * 64
        with pytest.raises(ValueError):
            restart.compare_summaries(old, changed)

    for new_index, old_name in enumerate(_BOOT_FIELDS):
        changed = deepcopy(new)
        changed["boot_fingerprints"][_BOOT_FIELDS[(new_index + 1) % len(_BOOT_FIELDS)]] = (
            old["boot_fingerprints"][old_name])
        with pytest.raises(ValueError):
            restart.compare_summaries(old, changed)

    swapped = deepcopy(new)
    swapped["meter_sha256"], swapped["signer_sha256"] = (
        old["signer_sha256"], old["meter_sha256"])
    with pytest.raises(ValueError):
        restart.compare_summaries(old, swapped)


def test_previous_digest_malformed_summary_and_same_numeric_vm_fail_before_connect(
        monkeypatch, tmp_path):
    observation = _synthetic_observation(1)
    _trust_synthetic_claims(monkeypatch, [observation])
    summary = restart.summarize_observation(
        _Peer(observation.der), observation.execution, observation.auth,
        observation.expected_instance,
    )
    raw = restart.encode_summary(summary)
    path = tmp_path / "summary.json"
    path.write_bytes(raw)
    connects = []
    monkeypatch.setattr(restart, "connect", lambda: connects.append(True))

    with pytest.raises(ValueError):
        restart.compare_observation(path, "0" * 64, observation.expected_instance)
    with pytest.raises(ValueError):
        restart.compare_observation(path, hashlib.sha256(raw).hexdigest(), "renamed-worker:8001")
    path.write_bytes(b'{"schema":"timp-private-restart-v1","unknown":true}')
    with pytest.raises(ValueError):
        restart.compare_observation(path, hashlib.sha256(path.read_bytes()).hexdigest(),
                                    "replacement-worker:8002")
    assert connects == []


def test_comparison_uses_the_pinned_summary_then_runs_a_fresh_proof(monkeypatch, tmp_path):
    previous = _synthetic_observation(1)
    current = _synthetic_observation(2)
    _trust_synthetic_claims(monkeypatch, [previous, current])
    old = restart.summarize_observation(
        _Peer(previous.der), previous.execution, previous.auth,
        previous.expected_instance,
    )
    raw = restart.encode_summary(old)
    path = tmp_path / "buyer-pinned-summary.json"
    path.write_bytes(raw)
    peer = _Peer(current.der)
    calls, live_checks, connections = _install_synthetic_live(
        monkeypatch, [current], iter([peer]))

    result = restart.compare_observation(
        path, hashlib.sha256(raw).hexdigest(), current.expected_instance)

    assert result["status"] == "fresh_identity"
    assert result["previous_summary_sha256"] == hashlib.sha256(raw).hexdigest()
    assert len(result["current_summary_sha256"]) == 64
    assert calls == [(release_plan()["expected_runtime"], 128, {
        "controls": True, "batch_size": 1, "expected_instance": current.expected_instance,
    })]
    assert live_checks == [(peer, {"expected_instance": current.expected_instance})]
    assert connections == [peer]
    assert receive(io.BytesIO(peer.outgoing.getvalue())) == {"probe": "finish"}


def test_cli_record_compare_is_exact_exclusive_and_waits_for_cleanup(
        monkeypatch, tmp_path, capsys):
    observations = [_synthetic_observation(i) for i in (1, 2, 3)]
    _trust_synthetic_claims(monkeypatch, observations)
    peers = [_Peer(observations[0].der), _Peer(observations[1].der),
             _Peer(observations[2].der, reply=False)]
    calls, _live_checks, connections = _install_synthetic_live(
        monkeypatch, observations, iter(peers))
    output_path = tmp_path / "baseline.json"
    failed_path = tmp_path / "failed-cleanup.json"
    expected_summary = restart.summarize_observation(
        _Peer(observations[0].der), observations[0].execution,
        observations[0].auth, observations[0].expected_instance,
    )
    expected_bytes = restart.encode_summary(expected_summary)

    code = restart.main(["record", "--expected-instance", observations[0].expected_instance,
                         "--output", str(output_path)])
    record_out = json.loads(capsys.readouterr().out)
    assert code == 0
    assert record_out == {"status": "recorded", "summary_sha256": hashlib.sha256(
        expected_bytes).hexdigest()}
    assert output_path.read_bytes() == expected_bytes
    assert stat.S_IMODE(output_path.stat().st_mode) == 0o600
    special_path = tmp_path / "not-a-summary.fifo"
    os.mkfifo(special_path)
    with pytest.raises(ValueError):
        restart.compare_observation(special_path, record_out["summary_sha256"],
                                    observations[1].expected_instance)
    assert connections == [peers[0]]

    code = restart.main(["compare", "--previous", str(output_path),
                         "--previous-sha256", record_out["summary_sha256"],
                         "--expected-instance", observations[1].expected_instance])
    compare_out = json.loads(capsys.readouterr().out)
    assert code == 0 and compare_out["status"] == "fresh_identity"
    assert compare_out["previous_summary_sha256"] == record_out["summary_sha256"]
    assert len(calls) == len(connections) == 2

    original = output_path.read_bytes()
    code = restart.main(["record", "--expected-instance", observations[2].expected_instance,
                         "--output", str(output_path)])
    assert code == 1
    assert capsys.readouterr().out.strip() == '{"error":"restart_check_failed"}'
    assert output_path.read_bytes() == original
    assert len(calls) == len(connections) == 2

    code = restart.main(["record", "--expected-instance", observations[2].expected_instance,
                         "--output", str(failed_path)])
    assert code == 1
    assert capsys.readouterr().out.strip() == '{"error":"restart_check_failed"}'
    assert not failed_path.exists()
    assert len(calls) == len(connections) == 3


def test_missing_or_malformed_close_ack_and_cli_error_are_generic_and_publish_no_summary(
        monkeypatch, tmp_path, capsys):
    observations = [_synthetic_observation(1), _synthetic_observation(2)]
    missing = _Peer(observations[0].der, reply=False)
    malformed = _Peer(observations[1].der, reply=False)
    send(malformed.incoming, {"probe": "closed", "extra": True})
    malformed.incoming.seek(0)
    _calls, _live_checks, connections = _install_synthetic_live(
        monkeypatch, observations, iter([missing, malformed]))

    with pytest.raises(ValueError):
        restart.record_observation(observations[0].expected_instance)
    with pytest.raises(ValueError):
        restart.record_observation(observations[1].expected_instance)

    path = tmp_path / "malformed.json"
    path.write_text('{"secret":"do-not-echo"}', encoding="utf-8")
    code = restart.main(["compare", "--previous", str(path), "--previous-sha256",
                         "0" * 64, "--expected-instance", "worker:8002"])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out.strip() == '{"error":"restart_check_failed"}'
    assert len(connections) == 2
    assert "do-not-echo" not in captured.out + captured.err
    assert str(path) not in captured.out

    code = restart.main(["record", "--expected-instance", "worker:8002", "--previous", str(path)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out.strip() == '{"error":"restart_check_failed"}'
