"""Synthetic local-pipe tests for the opt-in observer synchronization gate."""

import json
import os
import re
import sys
import threading
from contextlib import contextmanager
from datetime import datetime
from types import SimpleNamespace

import pytest

import private_trial


class _PipeInput:
    def __init__(self, fd):
        self.fd = fd

    def fileno(self):
        return self.fd


def _pipe():
    read_fd, write_fd = os.pipe()
    return read_fd, write_fd


@pytest.mark.parametrize("chunks", [[b"GO\n"], [b"G", b"O\n"]])
def test_wait_gate_accepts_exact_signal_and_returns_utc_second(chunks):
    read_fd, write_fd = _pipe()
    try:
        for chunk in chunks:
            os.write(write_fd, chunk)
        os.close(write_fd)
        timestamp = private_trial._wait_for_observer(timeout=0.2, fd=read_fd)
        parsed = datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
        assert parsed.strftime("%Y-%m-%dT%H:%M:%SZ") == timestamp
    finally:
        os.close(read_fd)


@pytest.mark.parametrize("signal", [b"NO\n", b"GO\nextra", b"G"])
def test_wait_gate_rejects_malformed_signal_and_partial_eof(signal):
    read_fd, write_fd = _pipe()
    try:
        os.write(write_fd, signal)
        os.close(write_fd)
        with pytest.raises(ValueError, match="observer signal rejected"):
            private_trial._wait_for_observer(timeout=0.2, fd=read_fd)
    finally:
        os.close(read_fd)


def test_wait_gate_rejects_timeout_without_echoing_input(capsys):
    read_fd, write_fd = _pipe()
    try:
        with pytest.raises(ValueError, match="observer signal rejected"):
            private_trial._wait_for_observer(timeout=0.01, fd=read_fd)
        assert capsys.readouterr() == ("", "")
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_buy_proof_precedes_gate_and_gate_precedes_marker_and_purchase(tmp_path, monkeypatch, capsys):
    read_fd, write_fd = _pipe()
    peer = object()
    chain = SimpleNamespace(open_tx="0xsynthetic")
    events = []
    proved = threading.Event()

    @contextmanager
    def connect():
        yield peer

    def prove(*_args, **_kwargs):
        events.append("proof")
        proved.set()
        return object(), {"rejected": []}

    def make_chat(case):
        events.append("marker")
        return {"messages": [{"role": "user", "content": "test " + "a" * 32}], "tools": []}

    def purchase(*_args, **_kwargs):
        events.append("purchase")
        return None

    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: chain)
    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", prove)
    monkeypatch.setattr(private_trial, "synthetic", make_chat)
    monkeypatch.setattr(private_trial, "purchase", purchase)
    monkeypatch.setattr(private_trial, "PrivateFrameScanner",
                        lambda _marker: SimpleNamespace(summary=lambda: {
                            "frames_checked": 1, "marker_matches": 0,
                        }))
    monkeypatch.setattr(sys, "stdin", _PipeInput(read_fd))
    args = SimpleNamespace(action="buy", case="one", keys=tmp_path, buyer="buyer",
                           runtime="runtime", revoked=(), outbox=None,
                           wait_for_observer=True, typo=None)
    failures = []

    def run():
        try:
            private_trial.buyer_case(args)
        except BaseException as exc:  # surfaced to the test thread
            failures.append(exc)

    worker = threading.Thread(target=run)
    worker.start()
    try:
        assert proved.wait(1)
        worker.join(0.05)
        assert worker.is_alive()
        assert not (tmp_path / "one").exists()
        assert events == ["proof"]
        os.write(write_fd, b"GO\n")
        worker.join(2)
        assert not worker.is_alive()
        assert not failures
        assert events == ["proof", "marker", "purchase"]
        lines = capsys.readouterr().out.splitlines()
        assert json.loads(lines[0]) == {"controls": [], "proof": "accepted"}
        ready = json.loads(lines[1])
        assert ready["observer_ready"] is True
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", ready["private_start"])
        datetime.strptime(ready["private_start"], "%Y-%m-%dT%H:%M:%SZ")
    finally:
        if worker.is_alive():
            os.close(write_fd)
            worker.join(1)
        else:
            os.close(write_fd)
        os.close(read_fd)


def test_buy_timeout_stops_before_case_folder_marker_and_purchase(tmp_path, monkeypatch, capsys):
    read_fd, write_fd = _pipe()
    peer = object()
    events = []

    @contextmanager
    def connect():
        yield peer

    def prove(*_args, **_kwargs):
        events.append("proof")
        return object(), {"rejected": []}

    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: object())
    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", prove)
    wait_for_observer = private_trial._wait_for_observer
    monkeypatch.setattr(private_trial, "_wait_for_observer",
                        lambda: wait_for_observer(timeout=0.01))
    monkeypatch.setattr(private_trial, "synthetic", lambda *_: events.append("marker"))
    monkeypatch.setattr(private_trial, "purchase", lambda *_a, **_k: events.append("purchase"))
    monkeypatch.setattr(sys, "stdin", _PipeInput(read_fd))
    args = SimpleNamespace(action="buy", case="two", keys=tmp_path, buyer="buyer",
                           runtime="runtime", revoked=(), outbox=None,
                           wait_for_observer=True, typo=None)
    try:
        with pytest.raises(ValueError, match="observer signal rejected"):
            private_trial.buyer_case(args)
        assert events == ["proof"]
        assert not (tmp_path / "two").exists()
        output = capsys.readouterr().out
        assert "observer_ready" not in output and "private_start" not in output
    finally:
        os.close(read_fd)
        os.close(write_fd)


@pytest.mark.parametrize("action,case", [
    ("prove", "one"), ("recover", "tool"),
])
def test_wait_flag_rejects_unsupported_cli_action_or_case(monkeypatch, action, case):
    monkeypatch.setattr(sys, "argv", ["trial", action, "--case", case, "--wait-for-observer"])
    with pytest.raises(SystemExit) as failure:
        private_trial.main()
    assert failure.value.code == 2


@pytest.mark.parametrize("case", ["leave", "single", "paired"])
@pytest.mark.parametrize("pin_args", [
    [],
    ["--expected-instance", "timp-test:12345"],
    ["--require-boot-fingerprints"],
])
def test_wait_flag_requires_both_instance_and_boot_pins_for_additional_cases(
        monkeypatch, case, pin_args):
    monkeypatch.setattr(sys, "argv", ["trial", "buy", "--case", case,
                                      "--wait-for-observer", *pin_args])
    with pytest.raises(SystemExit) as failure:
        private_trial.main()
    assert failure.value.code == 2


@pytest.mark.parametrize("case", ["leave", "single", "paired"])
def test_wait_flag_allows_additional_cases_with_both_pins(tmp_path, monkeypatch, case):
    seen = []
    monkeypatch.setattr(private_trial, "buyer_case", lambda args: seen.append(
        (args.wait_for_observer, args.require_boot_fingerprints, args.expected_instance)))
    monkeypatch.setattr(sys, "argv", [
        "trial", "buy", "--case", case, "--wait-for-observer",
        "--expected-instance", "timp-test:12345", "--require-boot-fingerprints",
        "--runtime", "runtime", "--keys", str(tmp_path), "--buyer", "buyer",
    ])
    private_trial.main()
    assert seen == [(True, True, "timp-test:12345")]


@pytest.mark.parametrize("case,instance,require_boot", [
    ("leave", None, False),
    ("leave", "timp-test:12345", False),
    ("single", None, False),
    ("single", "timp-test:12345", False),
    ("paired", "timp-test:12345", False),
])
def test_direct_buyer_case_rejects_unpinned_observer_gate_before_keys(
        monkeypatch, tmp_path, case, instance, require_boot):
    monkeypatch.setattr(private_trial, "accounts", lambda *_: pytest.fail("keys read before pin check"))
    args = SimpleNamespace(action="buy", case=case, keys=tmp_path, buyer="buyer",
                           runtime="runtime", revoked=(), outbox=None, typo=None,
                           wait_for_observer=True, expected_instance=instance,
                           require_boot_fingerprints=require_boot)
    with pytest.raises(ValueError, match="observer-gated case requires instance and boot fingerprints"):
        private_trial.buyer_case(args)


@pytest.mark.parametrize("case", ["leave", "single", "paired"])
def test_controlled_observer_cases_wait_before_synthetic_work_or_purchase(
        tmp_path, monkeypatch, capsys, case):
    read_fd, write_fd = _pipe()
    peer = object()
    chain = SimpleNamespace(open_tx="0xsynthetic")
    events = []
    proved = threading.Event()
    markers = []

    @contextmanager
    def connect():
        yield peer

    def prove(*_args, **_kwargs):
        events.append("proof")
        proved.set()
        return object(), {"rejected": []}

    def boot_fingerprints(*_args, **_kwargs):
        events.append("boot-fingerprints")
        return {"P05": "0" * 64, "P06": "1" * 64, "P07": "2" * 64}

    original_synthetic = private_trial.synthetic

    def make_chat(selected_case):
        events.append("synthetic")
        chat = original_synthetic(selected_case)
        if selected_case == "leave":
            markers.append(chat["messages"][-1]["content"].split()[-1])
        else:
            assert chat == original_synthetic(selected_case)
            assert chat["messages"][-1]["content"] == "Reply with the first five prime numbers."
        return chat

    class RequestScanner:
        def __init__(self, marker):
            assert case == "leave"
            assert re.fullmatch(r"[0-9a-f]{32}", marker)
            markers.append(marker)
            events.append("scanner")

        def observe(self, frame):
            assert set(frame) == {"sealed"}
            events.append("sealed-request")

        def request_summary(self):
            events.append("request-summary")
            return {"sealed_frames": 1, "frames_checked": 1, "marker_matches": 0}

        def summary(self):
            pytest.fail("leave must not claim that it observed an answer")

    def purchase(*_args, **options):
        events.append("purchase")
        assert options["expected_instance"] == "timp-test:12345"
        if case == "leave":
            assert options["action"] == "disconnect"
            observer = options["frame_observer"]
            observer.observe({"sealed": "synthetic-ciphertext"})
        else:
            assert options["action"] == "complete"
            assert "frame_observer" not in options
        return None

    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: (events.append("chain") or chain))
    monkeypatch.setattr(private_trial, "connect", connect)
    monkeypatch.setattr(private_trial, "prove", prove)
    monkeypatch.setattr(private_trial, "_required_boot_fingerprints", boot_fingerprints)
    monkeypatch.setattr(private_trial, "synthetic", make_chat)
    monkeypatch.setattr(private_trial, "PrivateFrameScanner", RequestScanner)
    monkeypatch.setattr(private_trial, "purchase", purchase)
    monkeypatch.setattr(sys, "stdin", _PipeInput(read_fd))
    args = SimpleNamespace(action="buy", case=case, keys=tmp_path, buyer="buyer",
                           runtime="runtime", revoked=(), outbox=None, typo=None,
                           wait_for_observer=True, expected_instance="timp-test:12345",
                           require_boot_fingerprints=True, expected_ueid=None, trial_id=None,
                           cancel_after_first_delta=False)
    failures = []

    def run():
        try:
            private_trial.buyer_case(args)
        except BaseException as exc:
            failures.append(exc)

    worker = threading.Thread(target=run)
    worker.start()
    try:
        assert proved.wait(1)
        worker.join(0.05)
        assert worker.is_alive()
        assert not (tmp_path / case).exists()
        assert "synthetic" not in events and "purchase" not in events
        os.write(write_fd, b"GO\n")
        worker.join(2)
        assert not worker.is_alive()
        assert not failures
        if case == "leave":
            assert events == ["chain", "proof", "boot-fingerprints", "synthetic",
                              "scanner", "purchase", "sealed-request", "request-summary"]
            assert len(set(markers)) == 1
        else:
            assert events == ["chain", "proof", "boot-fingerprints", "synthetic", "purchase"]
        assert (tmp_path / case).is_dir()
        output = capsys.readouterr().out
        rows = [json.loads(line) for line in output.splitlines()]
        ready = next(row for row in rows if row.get("observer_ready"))
        assert ready["observer_ready"] is True
        if case == "leave":
            outcome = rows[-1]
            assert outcome["action"] == "disconnect"
            assert outcome["frame_observation"] == {
                "sealed_frames": 1, "frames_checked": 1, "marker_matches": 0,
            }
            assert "delta_frames" not in outcome["frame_observation"]
            assert "final_claims" not in outcome["frame_observation"]
            assert markers[0] not in output
        else:
            assert all("frame_observation" not in row for row in rows)
    finally:
        if worker.is_alive():
            os.close(write_fd)
            worker.join(1)
        else:
            os.close(write_fd)
        os.close(read_fd)


def test_wait_flag_is_available_for_supported_buy_case(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(private_trial, "buyer_case", lambda args: seen.append(args.wait_for_observer))
    monkeypatch.setattr(sys, "argv", ["trial", "buy", "--case", "tool", "--wait-for-observer",
                                      "--runtime", "runtime", "--keys", str(tmp_path),
                                      "--buyer", "buyer"])
    private_trial.main()
    assert seen == [True]


def test_typo_observation_binds_the_vm_and_scans_only_after_the_gate(
        tmp_path, monkeypatch, capsys):
    import private_typo
    from contextlib import nullcontext

    pin = "timp-test:12345"
    events = []
    chain = SimpleNamespace(open_tx="0xsynthetic")
    marker = "be" * 16

    def prove(_peer, _runtime, limit, **options):
        assert limit == 32 and options["expected_instance"] == pin
        events.append("proof")
        return object(), {"rejected": []}

    def exercise(_executable, place, **options):
        assert options == {"marker": marker}
        events.append("typo")
        place({"messages": [{"role": "user", "content": "repeat " + marker}], "tools": []})

    def scan(value):
        assert value == marker
        events.append("scan")
        return SimpleNamespace(summary=lambda: {"frames_checked": 3, "marker_matches": 0})

    def purchase(*_args, **options):
        assert options["expected_instance"] == pin
        assert options["frame_observer"] is not None
        events.append("purchase")

    monkeypatch.setattr(private_trial, "accounts", lambda *_: (object(), object()))
    monkeypatch.setattr(private_trial, "Chain", lambda *_: chain)
    monkeypatch.setattr(private_trial, "connect", lambda: nullcontext(object()))
    monkeypatch.setattr(private_trial, "prove", prove)
    monkeypatch.setattr(private_trial, "_wait_for_observer", lambda: (
        events.append("gate") or "2026-12-13T12:00:00Z"))
    monkeypatch.setattr(private_trial.secrets, "token_hex", lambda n: (
        events.append(("marker", n)) or marker))
    monkeypatch.setattr(private_typo, "exercise", exercise)
    monkeypatch.setattr(private_trial, "PrivateFrameScanner", scan)
    monkeypatch.setattr(private_trial, "purchase", purchase)
    monkeypatch.setattr(sys, "argv", [
        "trial", "buy", "--case", "typo", "--typo", "/synthetic/typo", "--wait-for-observer",
        "--runtime", "runtime", "--keys", str(tmp_path), "--buyer", "buyer",
        "--expected-instance", pin, "--trial-id", "38"])
    private_trial.main()
    assert events == ["proof", "gate", ("marker", 16), "typo", "scan", "purchase"]
    out = capsys.readouterr().out
    assert marker not in out
    rows = [json.loads(line) for line in out.splitlines()]
    assert rows[-2]["frame_observation"] == {"frames_checked": 3, "marker_matches": 0}
    assert rows[-1] == {"typo_output_matched": True}


def test_observed_typo_requires_an_instance_before_loading_credentials(monkeypatch, capsys):
    monkeypatch.setattr(private_trial, "accounts", lambda *_: pytest.fail("credentials loaded"))
    monkeypatch.setattr(sys, "argv", [
        "trial", "buy", "--case", "typo", "--typo", "/synthetic/typo", "--wait-for-observer",
        "--runtime", "runtime", "--keys", "/synthetic", "--buyer", "buyer"])
    with pytest.raises(SystemExit) as exc:
        private_trial.main()
    assert exc.value.code == 2
    assert "--expected-instance" in capsys.readouterr().err
