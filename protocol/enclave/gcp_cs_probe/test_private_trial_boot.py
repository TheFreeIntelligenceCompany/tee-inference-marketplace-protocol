"""Buyer boot fingerprint gate tests using synthetic TLS fixtures only."""

from contextlib import contextmanager
import hashlib
import json
import sys
from types import SimpleNamespace

import pytest

import private_trial
import private_transport

PIN = "timp-test:12345"
CERT = b"synthetic certificate DER"
FINGERPRINTS = {"P05": "1" * 64, "P06": "2" * 64, "P07": "3" * 64}


class Peer:
    def __init__(self, certificate=CERT):
        self.certificate = certificate

    def getpeercert(self, *, binary_form=False):
        assert binary_form is True
        return self.certificate


def _approved(tls=None):
    return {
        "tls": (CERT if tls is None else tls).hex(),
        "proof": {"identity": {"settings": {"tls_sha256": hashlib.sha256(CERT).hexdigest()}}},
        "rejected": [],
    }


def _reader(monkeypatch, result=FINGERPRINTS, error=None, calls=None):
    def read(certificate):
        if calls is not None:
            calls.append(certificate)
        if error is not None:
            raise ValueError(error)
        return result

    monkeypatch.setattr(private_transport, "read_boot_fingerprints", read, raising=False)


def test_fingerprint_extraction_requires_exact_authenticated_peer_certificate(monkeypatch):
    calls = []
    _reader(monkeypatch, calls=calls)
    result = private_trial._required_boot_fingerprints(Peer(), _approved())
    assert result == FINGERPRINTS
    assert bool(calls == [CERT])


@pytest.mark.parametrize("mode", ["parse", "peer_tls", "attested_tls", "shape"])
def test_fingerprint_failure_is_fixed_and_contains_no_raw_certificate(mode, monkeypatch):
    secret = CERT.decode()
    calls = []
    if mode == "parse":
        _reader(monkeypatch, error=secret, calls=calls)
    elif mode == "shape":
        _reader(monkeypatch, result={"P05": secret, "P06": "2" * 64}, calls=calls)
    else:
        _reader(monkeypatch, calls=calls)
    peer = Peer(b"other certificate") if mode == "peer_tls" else Peer()
    approved = _approved()
    if mode == "attested_tls":
        approved["proof"]["identity"]["settings"]["tls_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="boot fingerprints rejected") as failure:
        private_trial._required_boot_fingerprints(peer, approved)
    assert bool(secret not in str(failure.value))
    assert bool(not calls if mode in ("peer_tls", "attested_tls") else calls == [CERT])


def test_prove_reports_digests_only_after_positive_close_when_requested(monkeypatch, capsys):
    events = []
    peer = Peer()
    execution = SimpleNamespace(attestation_ref=b"r" * 32)

    @contextmanager
    def connect():
        yield peer

    def prove(*_args, **_kwargs):
        events.append("prove")
        return execution, _approved()

    def send(_peer, message):
        events.append("close_request")
        assert message == {"probe": "finish"}

    def receive(_peer, _limit):
        events.append("closed")
        return {"probe": "closed"}

    def read(certificate):
        events.append("fingerprints")
        assert certificate == CERT
        return FINGERPRINTS

    original_report = private_trial.report

    def report(**body):
        events.append("report")
        original_report(**body)

    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", prove)
    monkeypatch.setattr(private_trial, "send", send)
    monkeypatch.setattr(private_trial, "receive", receive)
    monkeypatch.setattr(private_trial, "report", report)
    monkeypatch.setattr(private_transport, "read_boot_fingerprints", read, raising=False)
    monkeypatch.setattr(sys, "argv", [
        "trial", "prove", "--runtime", "runtime", "--expected-instance", PIN,
        "--require-boot-fingerprints",
    ])

    private_trial.main()

    output = capsys.readouterr().out
    row = json.loads(output)
    assert events == ["prove", "fingerprints", "close_request", "closed", "report"]
    assert row["boot_fingerprints"] == FINGERPRINTS
    assert row["proof"] == "accepted"
    assert bool(CERT.decode() not in output)


def test_prove_close_failure_prevents_fingerprint_success_report(monkeypatch, capsys):
    peer = Peer()
    events = []

    @contextmanager
    def connect():
        yield peer

    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", lambda *_a, **_k: (
        events.append("prove") or (object(), _approved())))
    monkeypatch.setattr(private_trial, "send", lambda *_a: events.append("close_request"))
    monkeypatch.setattr(private_trial, "receive", lambda *_a: (
        events.append("closed_timeout") or {"probe": "timeout"}))
    stages = []
    monkeypatch.setattr(private_trial, "report", lambda **body: stages.append(body.get("stage")))
    _reader(monkeypatch, calls=events)
    monkeypatch.setattr(sys, "argv", [
        "trial", "prove", "--runtime", "runtime", "--expected-instance", PIN,
        "--require-boot-fingerprints",
    ])

    with pytest.raises(ValueError, match="probe cleanup unconfirmed"):
        private_trial.main()
    assert events == ["prove", CERT, "close_request", "closed_timeout"]
    assert stages == ["timeout"]
    assert capsys.readouterr().out == ""


def test_prove_parse_failure_still_closes_and_never_reports_acceptance(monkeypatch, capsys):
    events = []
    peer = Peer()

    @contextmanager
    def connect():
        yield peer

    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", lambda *_a, **_k: (
        events.append("prove") or (SimpleNamespace(attestation_ref=b"r" * 32), _approved())))
    monkeypatch.setattr(private_trial, "send", lambda *_a: events.append("close_request"))
    monkeypatch.setattr(private_trial, "receive", lambda *_a: (
        events.append("closed") or {"probe": "closed"}))
    monkeypatch.setattr(private_trial, "report", lambda **_k: pytest.fail("proof reported"))
    _reader(monkeypatch, error=CERT.decode(), calls=events)
    monkeypatch.setattr(sys, "argv", [
        "trial", "prove", "--runtime", "runtime", "--expected-instance", PIN,
        "--require-boot-fingerprints",
    ])

    with pytest.raises(ValueError, match="boot fingerprints rejected") as failure:
        private_trial.main()
    assert events == ["prove", CERT, "close_request", "closed"]
    assert bool(CERT.decode() not in str(failure.value))
    assert capsys.readouterr().out == ""


def test_prove_omits_boot_fingerprints_when_not_requested(monkeypatch, capsys):
    peer = Peer()

    @contextmanager
    def connect():
        yield peer

    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", lambda *_a, **_k: (
        SimpleNamespace(attestation_ref=b"r" * 32), _approved()))
    monkeypatch.setattr(private_trial, "send", lambda *_a: None)
    monkeypatch.setattr(private_trial, "receive", lambda *_a: {"probe": "closed"})
    monkeypatch.setattr(private_transport, "read_boot_fingerprints",
                        lambda *_: pytest.fail("fingerprints read without opt-in"), raising=False)
    monkeypatch.setattr(sys, "argv", ["trial", "prove", "--runtime", "runtime"])

    private_trial.main()

    row = json.loads(capsys.readouterr().out)
    assert "boot_fingerprints" not in row
    assert row["proof"] == "accepted"


def test_prove_case_one_uses_128_token_single_sequence_profile_without_order_actions(
        monkeypatch, capsys):
    peer = Peer()
    proof_calls = []

    @contextmanager
    def connect():
        yield peer

    def prove(_peer, runtime, limit, **options):
        proof_calls.append((runtime, limit, options))
        return SimpleNamespace(attestation_ref=b"r" * 32), _approved()

    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", prove)

    def send(_peer, message):
        assert message == {"probe": "finish"}

    monkeypatch.setattr(private_trial, "send", send)
    monkeypatch.setattr(private_trial, "receive", lambda *_args: {"probe": "closed"})
    monkeypatch.setattr(private_trial, "accounts", lambda *_args: pytest.fail("wallet loaded"))
    monkeypatch.setattr(private_trial, "purchase", lambda *_args, **_kwargs: pytest.fail("order sent"))
    monkeypatch.setattr(private_trial, "_wait_for_observer", lambda: pytest.fail("observer gate used"))
    monkeypatch.setattr(sys, "argv", ["trial", "prove", "--runtime", "runtime", "--case", "one"])

    private_trial.main()

    row = json.loads(capsys.readouterr().out)
    assert proof_calls == [("runtime", 128, {"controls": True, "revoked": (), "batch_size": 1})]
    assert row["proof"] == "accepted"
    assert row["ref"] == (b"r" * 32).hex()


@pytest.mark.parametrize(("case", "expected_limit", "expected_batch"), [
    (None, 32, 1),
    ("single", 32, 1),
    ("paired", 32, 2),
])
def test_prove_default_and_existing_profiles_keep_limits_and_batch_sizes(
        case, expected_limit, expected_batch, monkeypatch, capsys):
    proof_calls = []

    @contextmanager
    def connect():
        yield Peer()

    def prove(_peer, _runtime, limit, **options):
        proof_calls.append((limit, options))
        return SimpleNamespace(attestation_ref=b"r" * 32), _approved()

    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", prove)
    monkeypatch.setattr(private_trial, "send", lambda *_args: None)
    monkeypatch.setattr(private_trial, "receive", lambda *_args: {"probe": "closed"})
    argv = ["trial", "prove", "--runtime", "runtime"]
    if case is not None:
        argv.extend(("--case", case))
    monkeypatch.setattr(sys, "argv", argv)

    private_trial.main()

    assert proof_calls == [(expected_limit, {
        "controls": True, "revoked": (), "batch_size": expected_batch,
    })]
    assert json.loads(capsys.readouterr().out)["proof"] == "accepted"


@pytest.mark.parametrize("argv", [
    ["trial", "prove", "--runtime", "runtime", "--case", "two"],
    ["trial", "prove", "--runtime", "runtime", "--case", "one", "--wait-for-observer"],
])
def test_prove_still_refuses_unsupported_cases_and_observer_wait(argv, monkeypatch):
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(private_trial, "connect", lambda: pytest.fail("connected"))
    with pytest.raises(SystemExit) as failure:
        private_trial.main()
    assert failure.value.code == 2


def test_buy_checks_fingerprints_before_accepting_observer_or_creating_order(
        tmp_path, monkeypatch, capsys):
    events = []
    peer = Peer()
    chain = SimpleNamespace(open_tx="0xsynthetic")
    root = tmp_path / "one"
    execution, auth = object(), _approved()

    @contextmanager
    def connect():
        yield peer

    def prove(*_args, **_kwargs):
        events.append("prove")
        assert not root.exists()
        return execution, auth

    def read(certificate):
        events.append("fingerprints")
        assert certificate == CERT and not root.exists()
        return FINGERPRINTS

    def report(**body):
        events.append("report")
        if body.get("proof") == "accepted":
            assert body["boot_fingerprints"] == FINGERPRINTS and not root.exists()

    def wait():
        events.append("observer_gate")
        assert not root.exists()
        return "2026-12-13T12:00:00Z"

    def purchase(*_args, **_kwargs):
        events.append("purchase")
        assert root.exists()
        return None

    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: chain)
    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", prove)
    monkeypatch.setattr(private_trial, "report", report)
    monkeypatch.setattr(private_trial, "_wait_for_observer", wait)
    monkeypatch.setattr(private_trial, "synthetic", lambda _case: {
        "messages": [{"role": "user", "content": "repeat " + "a" * 32}], "tools": [],
    })
    monkeypatch.setattr(private_trial, "PrivateFrameScanner", lambda _marker: SimpleNamespace(
        summary=lambda: {"frames_checked": 1, "marker_matches": 0}))
    monkeypatch.setattr(private_trial, "purchase", purchase)
    monkeypatch.setattr(private_transport, "read_boot_fingerprints", read, raising=False)
    args = SimpleNamespace(action="buy", case="one", keys=tmp_path, buyer="buyer",
                           runtime="runtime", revoked=(), outbox=None, expected_ueid=None,
                           expected_instance=PIN, require_boot_fingerprints=True,
                           wait_for_observer=True, cancel_after_first_delta=False,
                           typo=None, trial_id=None)

    private_trial.buyer_case(args)

    assert events == ["prove", "fingerprints", "report", "observer_gate", "report", "purchase", "report"]
    assert root.is_dir()
    assert "fingerprints" not in capsys.readouterr().out


def test_buy_fingerprint_failure_stops_before_report_directory_or_purchase(
        tmp_path, monkeypatch, capsys):
    peer = Peer()
    root = tmp_path / "one"

    @contextmanager
    def connect():
        yield peer

    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: object())
    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", lambda *_a, **_k: (object(), _approved()))
    monkeypatch.setattr(private_trial, "synthetic", lambda *_: pytest.fail("prompt created"))
    monkeypatch.setattr(private_trial, "purchase", lambda *_a, **_k: pytest.fail("request sent"))
    monkeypatch.setattr(private_trial, "report", lambda **_k: pytest.fail("proof reported"))
    _reader(monkeypatch, error=CERT.decode())
    args = SimpleNamespace(action="buy", case="one", keys=tmp_path, buyer="buyer",
                           runtime="runtime", revoked=(), outbox=None, expected_ueid=None,
                           expected_instance=PIN, require_boot_fingerprints=True,
                           wait_for_observer=True, cancel_after_first_delta=False,
                           typo=None, trial_id=None)

    with pytest.raises(ValueError, match="boot fingerprints rejected") as failure:
        private_trial.buyer_case(args)
    assert bool(CERT.decode() not in str(failure.value))
    assert not root.exists()
    assert capsys.readouterr().out == ""


def test_direct_buyer_case_requires_instance_before_loading_accounts(tmp_path, monkeypatch):
    monkeypatch.setattr(private_trial, "accounts", lambda *_: pytest.fail("accounts loaded"))
    args = SimpleNamespace(action="buy", case="one", keys=tmp_path, buyer="buyer",
                           runtime="runtime", revoked=(), outbox=None, expected_ueid=None,
                           expected_instance=None, require_boot_fingerprints=True,
                           wait_for_observer=False, cancel_after_first_delta=False,
                           typo=None, trial_id=None)
    with pytest.raises(ValueError, match="boot fingerprints require --expected-instance"):
        private_trial.buyer_case(args)


@pytest.mark.parametrize("argv", [
    ["trial", "prove", "--runtime", "runtime", "--require-boot-fingerprints"],
    ["trial", "buy", "--case", "one", "--runtime", "runtime", "--keys", "/unused",
     "--buyer", "buyer", "--require-boot-fingerprints"],
    ["trial", "recover", "--case", "one", "--expected-instance", PIN,
     "--require-boot-fingerprints"],
])
def test_boot_fingerprint_flag_requires_instance_and_supported_action(argv, monkeypatch):
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(private_trial, "connect", lambda: pytest.fail("connected"))
    with pytest.raises(SystemExit) as failure:
        private_trial.main()
    assert failure.value.code == 2
