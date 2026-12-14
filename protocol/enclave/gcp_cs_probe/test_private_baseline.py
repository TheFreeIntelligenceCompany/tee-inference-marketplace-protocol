"""Offline policy checks for the no-order same-boot baseline gate."""

from copy import deepcopy
import json
import time

import pytest

import private_baseline as baseline
import private_restart as restart
from private_release import release_plan
from private_boot_observation import _CONTROLS
from test_private_boot_replacement import (
    _Peer, _install_synthetic_live, _synthetic_observation, _trust_synthetic_claims,
)


_PLAN = release_plan()
EXPECTED = _PLAN["controls"]["h100"]["name"] + ":8001"
REPLACEMENT = _PLAN["controls"]["purchase"]["name"] + ":9001"


def _fixtures(monkeypatch):
    observations = [_synthetic_observation(i) for i in (1, 2, 3, 4)]
    for index, item in enumerate(observations):
        name, instance_id = (EXPECTED if index < 3 else REPLACEMENT).split(":", 1)
        item.expected_instance = f"{name}:{instance_id}"
        item.claims["submods"]["gce"]["instance_name"] = name
        item.claims["submods"]["gce"]["instance_id"] = instance_id
    _trust_synthetic_claims(monkeypatch, observations)
    summaries = [restart.summarize_observation(
        _Peer(item.der), item.execution, item.auth, item.expected_instance
    ) for item in observations]
    # The first three observations are separate proof sessions on one boot.
    stable = ("runtime", "model", "profile_sha256", "policy_sha256",
              "instance_name_sha256", "instance_id_sha256",
              "certificate_sha256", "spki_sha256", "boot_fingerprints")
    first, refusal, second = [deepcopy(summaries[i]) for i in range(3)]
    for name in stable:
        refusal[name] = deepcopy(first[name])
        second[name] = deepcopy(first[name])
    for name in baseline._SESSION_FIELDS:
        refusal[name] = summaries[1][name]
        second[name] = summaries[2][name]
    same_boot = dict(observations[0].boot)

    def report(summary, observation):
        return {
            "proof": "accepted",
            "controls": list(_CONTROLS),
            "ref": summary["proof_sha256"],
            "probe_close_roundtrip_ms": 17,
            "boot_fingerprints": dict(observation.boot),
        }

    refusal_result = {
        "status": "unfunded_channel_confirmed",
        "proof_digest": refusal["proof_sha256"],
        "boot_fingerprints": same_boot,
        "channel": "ab" * 32,
    }
    now = int(time.time())
    value = {
        "schema": "timp.private.baseline.v1",
        "instance": EXPECTED,
        "started": now,
        "finished": now,
        "first": {"identity": first, "proof": report(first, observations[0])},
        "refusal": {"identity": refusal, "result": refusal_result},
        "second": {"identity": second, "proof": report(second, observations[0])},
    }
    return value, summaries[3], observations


def test_validate_baseline_accepts_only_three_distinct_same_boot_observations(monkeypatch):
    value, _replacement, _observations = _fixtures(monkeypatch)

    result = baseline.validate_baseline(value)

    assert result == value
    assert set(result) == {"schema", "instance", "started", "finished",
                           "first", "refusal", "second"}


@pytest.mark.parametrize("mutate", [
    lambda value: value.update(extra="unexpected"),
    lambda value: value.update(started=True),
    lambda value: value.update(finished=value["started"] + 2101),
    lambda value: value["first"].update(extra="unexpected"),
    lambda value: value["first"]["proof"].update(ref="0" * 64),
    lambda value: value["second"]["proof"].update(controls=["H02"]),
    lambda value: value["first"]["proof"].update(probe_close_roundtrip_ms=True),
    lambda value: value["refusal"]["result"].update(extra="unexpected"),
    lambda value: value["refusal"]["result"].update(channel="00" * 32),
    lambda value: value["refusal"]["result"].update(proof_digest="f" * 64),
    lambda value: value["second"]["identity"].update(certificate_sha256="f" * 64),
    lambda value: value["refusal"]["identity"].update(spki_sha256="f" * 64),
    lambda value: value["second"]["identity"].update(boot_fingerprints={}),
    lambda value: value["refusal"]["identity"].update(meter_sha256=value["first"]["identity"]["signer_sha256"]),
    lambda value: value["second"]["identity"].update(proof_sha256=value["first"]["identity"]["proof_sha256"]),
])
def test_validate_baseline_refuses_malformed_or_reused_evidence(monkeypatch, mutate):
    value, _replacement, _observations = _fixtures(monkeypatch)
    mutate(value)

    with pytest.raises(ValueError):
        baseline.validate_baseline(value)


def test_verify_replacement_checks_expected_new_instance_against_all_baseline_sessions(
        monkeypatch):
    value, _replacement, observations = _fixtures(monkeypatch)
    _trust_synthetic_claims(monkeypatch, observations)
    summary = restart.summarize_observation(
        _Peer(observations[3].der), observations[3].execution,
        observations[3].auth, observations[3].expected_instance,
    )

    assert baseline.verify_replacement(value, summary, REPLACEMENT) is None

    reused = deepcopy(summary)
    reused["proof_sha256"] = value["refusal"]["identity"]["proof_sha256"]
    with pytest.raises(ValueError):
        baseline.verify_replacement(value, reused, REPLACEMENT)

    with pytest.raises(ValueError):
        baseline.verify_replacement(value, summary, EXPECTED)

    with pytest.raises(ValueError):
        baseline.verify_replacement(value, summary, "unapproved-worker:9001")


def test_collect_baseline_orders_three_closed_same_instance_sessions(monkeypatch):
    value, _replacement, _observations = _fixtures(monkeypatch)
    events = []
    proof_pairs = [
        (value["first"]["identity"], value["first"]["proof"]),
        (value["second"]["identity"], value["second"]["proof"]),
    ]

    def record(instance):
        events.append(("proof-close", instance))
        return proof_pairs.pop(0)

    def refusal(instance):
        events.append(("unfunded-close", instance))
        return value["refusal"]["result"], value["refusal"]["identity"]

    monkeypatch.setattr(baseline.private_restart, "record_observation_details", record)
    monkeypatch.setattr(baseline.private_unfunded_probe, "run_with_summary", refusal)
    clock = iter((value["started"], value["finished"]))
    monkeypatch.setattr(baseline.time, "time", lambda: next(clock))

    result = baseline.collect_baseline(EXPECTED)

    assert result == value
    assert events == [("proof-close", EXPECTED), ("unfunded-close", EXPECTED),
                      ("proof-close", EXPECTED)]


def test_collect_baseline_rejects_wrong_plan_name_before_opening_a_session(monkeypatch):
    calls = []
    monkeypatch.setattr(baseline.private_restart, "record_observation_details",
                        lambda *_: calls.append("proof"))
    monkeypatch.setattr(baseline.private_unfunded_probe, "run_with_summary",
                        lambda *_: calls.append("funding"))

    with pytest.raises(ValueError):
        baseline.collect_baseline("unapproved-worker:8001")

    assert calls == []


def test_restart_details_expose_only_closed_public_summary_and_proof_report(monkeypatch):
    observation = _synthetic_observation(1)
    name, instance_id = EXPECTED.split(":", 1)
    observation.expected_instance = EXPECTED
    observation.claims["submods"]["gce"].update(
        instance_name=name, instance_id=instance_id,
    )
    _trust_synthetic_claims(monkeypatch, [observation])
    peer = _Peer(observation.der)
    _install_synthetic_live(monkeypatch, [observation], iter([peer]))

    summary, report = restart.record_observation_details(EXPECTED)

    assert report["proof"] == "accepted"
    assert report["controls"] == list(_CONTROLS)
    assert report["ref"] == summary["proof_sha256"]
    assert 0 < report["probe_close_roundtrip_ms"] <= 128_000
    assert report["boot_fingerprints"] == observation.boot


def test_unfunded_summary_api_preserves_existing_cli_result(monkeypatch):
    import private_unfunded_probe as probe
    from test_private_unfunded_probe import FINGERPRINTS, _setup

    observed = _setup(monkeypatch, {"rejected": "unfunded_channel"})
    identity = {"proof_sha256": "a" * 64}
    monkeypatch.setattr(restart, "summarize_observation", lambda *_: identity)

    result, summary = probe.run_with_summary(EXPECTED)

    assert result["status"] == "unfunded_channel_confirmed"
    assert result["boot_fingerprints"] == FINGERPRINTS
    assert summary is identity
    assert len(observed["sent"]) == 1


def test_cli_prints_one_canonical_public_record_and_fails_generically(monkeypatch, capsys):
    value, _replacement, _observations = _fixtures(monkeypatch)
    monkeypatch.setattr(baseline, "collect_baseline", lambda instance: value)

    assert baseline.main(["--expected-instance", EXPECTED]) == 0
    assert capsys.readouterr().out == json.dumps(
        value, sort_keys=True, separators=(",", ":")) + "\n"

    monkeypatch.setattr(baseline, "collect_baseline",
                        lambda _instance: (_ for _ in ()).throw(ValueError("secret detail")))
    assert baseline.main(["--expected-instance", EXPECTED]) == 1
    output = capsys.readouterr().out
    assert output == '{"error":"baseline_failed"}\n'
    assert "secret detail" not in output
