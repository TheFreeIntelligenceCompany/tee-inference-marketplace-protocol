"""Wallet-free synthetic tests for first-boot funding rejection."""

from contextlib import contextmanager
import json
from types import SimpleNamespace

import pytest

import private_unfunded_probe as probe


EXPECTED_INSTANCE = "synthetic-h100:123456789"
RUNTIME = "sha256:" + "ab" * 32
METER = "0x1111111111111111111111111111111111111111"
FINGERPRINTS = {"P05": "05" * 32, "P06": "06" * 32, "P07": "07" * 32}
CONTROLS = ["H02", "H03", "H04", "H05", "H06", "H07", "H08", "H10", "H11"]


def _setup(monkeypatch, response):
    peer = object()
    execution = SimpleNamespace(attestation_ref=b"p" * 32, meter=METER, settings={})
    auth = {
        "proof": {"identity": {"settings": {"generation": "a" * 64}}},
        "rejected": list(CONTROLS),
    }
    observed = {"sent": [], "calls": [], "events": []}

    @contextmanager
    def connect():
        yield peer

    def prove(actual_peer, runtime, limit, **kwargs):
        observed["calls"].append((actual_peer, runtime, limit, kwargs))
        observed["events"].append("prove")
        return execution, auth

    monkeypatch.setattr(probe.client, "connect", connect)
    monkeypatch.setattr(probe.client, "prove", prove)
    monkeypatch.setattr(probe.private_release, "release_plan",
                        lambda: {"expected_runtime": RUNTIME})
    monkeypatch.setattr(probe, "_required_boot_fingerprints",
                        lambda actual_peer, actual_auth: dict(FINGERPRINTS))
    monkeypatch.setattr(probe.client, "_check_live_approval",
                        lambda *args, **kwargs: (observed["calls"].append(("approval", args, kwargs)),
                                                observed["events"].append("approval")))
    monkeypatch.setattr(probe, "send", lambda actual_peer, message: (
        observed["sent"].append(message), observed["events"].append("send")))
    monkeypatch.setattr(probe, "receive", lambda actual_peer, limit: (
        observed["events"].append("receive"), response)[1])
    monkeypatch.setattr(probe.time, "time", lambda: 1_800_000_000)
    return observed


def test_public_request_is_valid_and_deterministic(monkeypatch):
    execution = SimpleNamespace(attestation_ref=b"p" * 32, meter=METER, settings={})
    monkeypatch.setattr(probe.time, "time", lambda: 1_800_000_000)

    first = probe._public_request(execution, execution.attestation_ref)
    second = probe._public_request(execution, execution.attestation_ref)

    assert first == second
    assert set(first) == {"funding", "terms", "buyer"}
    assert first["funding"] != "0" * 64
    assert first["terms"]["provider"] == probe.SELLER
    assert first["terms"]["meter"] == METER
    assert first["terms"]["rates"] == list(probe.RATES)
    assert first["terms"]["reader"] != "00" * 32
    assert first["terms"]["deadline"] == 1_800_000_300
    assert first["buyer"] != "0x" + "00" * 20


def test_unfunded_probe_reports_only_after_exact_worker_rejection(monkeypatch, capsys):
    observed = _setup(monkeypatch, {"rejected": "unfunded_channel"})

    assert probe.main(["--expected-instance", EXPECTED_INSTANCE]) == 0

    output = json.loads(capsys.readouterr().out)
    assert set(output) == {"status", "proof_digest", "boot_fingerprints", "channel"}
    assert output["status"] == "unfunded_channel_confirmed"
    assert output["proof_digest"] == (b"p" * 32).hex()
    assert output["boot_fingerprints"] == FINGERPRINTS
    assert len(output["channel"]) == 64
    prove_call = observed["calls"][0]
    assert prove_call[1:] == (RUNTIME, 128, {
        "controls": True, "batch_size": 1, "expected_instance": EXPECTED_INSTANCE,
    })
    assert observed["events"] == ["prove", "approval", "send", "receive"]
    assert len(observed["sent"]) == 1
    assert set(observed["sent"][0]) == {"funding", "terms", "buyer"}
    assert observed["sent"][0]["funding"] == output["channel"]
    assert observed["sent"][0]["terms"]["meter"] == METER


@pytest.mark.parametrize("response", [
    {"rejected": "funding"},
    {"rejected": "unfunded_channel", "extra": True},
    {"accepted": True},
    {"funded": "00" * 65},
    None,
])
def test_other_worker_outcomes_never_count_as_unfunded_success(monkeypatch, capsys, response):
    observed = _setup(monkeypatch, response)

    assert probe.main(["--expected-instance", EXPECTED_INSTANCE]) == 1

    output = json.loads(capsys.readouterr().out)
    assert output == {"status": "failed"}
    assert len(observed["sent"]) == 1


def test_worker_timeout_never_counts_as_unfunded_success(monkeypatch, capsys):
    observed = _setup(monkeypatch, None)

    def timeout(*_args):
        raise TimeoutError

    monkeypatch.setattr(probe, "receive", timeout)

    assert probe.main(["--expected-instance", EXPECTED_INSTANCE]) == 1

    assert json.loads(capsys.readouterr().out) == {"status": "failed"}
    assert len(observed["sent"]) == 1


@pytest.mark.parametrize("argv", [[], ["--expected-instance", EXPECTED_INSTANCE, "extra"],
                                  ["--expected-instance", "bad"]])
def test_probe_requires_only_one_valid_instance_pin_before_connect(monkeypatch, capsys, argv):
    observed = _setup(monkeypatch, {"rejected": "unfunded_channel"})

    assert probe.main(argv) == 1

    assert json.loads(capsys.readouterr().out) == {"status": "failed"}
    assert observed["calls"] == []
    assert observed["sent"] == []


def test_missing_or_extra_negative_controls_stop_before_public_funding(monkeypatch, capsys):
    observed = _setup(monkeypatch, {"rejected": "unfunded_channel"})
    monkeypatch.setattr(probe.client, "prove", lambda *_a, **_k: (
        SimpleNamespace(attestation_ref=b"p" * 32, meter=METER, settings={}),
        {"rejected": CONTROLS[:-1]},
    ))

    assert probe.main(["--expected-instance", EXPECTED_INSTANCE]) == 1

    assert json.loads(capsys.readouterr().out) == {"status": "failed"}
    assert observed["sent"] == []


def test_invalid_fingerprint_set_stops_before_public_funding(monkeypatch, capsys):
    observed = _setup(monkeypatch, {"rejected": "unfunded_channel"})
    monkeypatch.setattr(probe, "_required_boot_fingerprints",
                        lambda *_: {"P05": "05" * 32, "P06": "06" * 32})

    assert probe.main(["--expected-instance", EXPECTED_INSTANCE]) == 1

    assert json.loads(capsys.readouterr().out) == {"status": "failed"}
    assert observed["sent"] == []
