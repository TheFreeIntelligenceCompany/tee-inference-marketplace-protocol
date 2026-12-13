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
    ("prove", "one"), ("buy", "leave"), ("buy", "single"), ("recover", "tool"),
])
def test_wait_flag_rejects_unsupported_cli_action_or_case(monkeypatch, action, case):
    monkeypatch.setattr(sys, "argv", ["trial", action, "--case", case, "--wait-for-observer"])
    with pytest.raises(SystemExit) as failure:
        private_trial.main()
    assert failure.value.code == 2


def test_wait_flag_is_available_for_supported_buy_case(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(private_trial, "buyer_case", lambda args: seen.append(args.wait_for_observer))
    monkeypatch.setattr(sys, "argv", ["trial", "buy", "--case", "tool", "--wait-for-observer",
                                      "--runtime", "runtime", "--keys", str(tmp_path),
                                      "--buyer", "buyer"])
    private_trial.main()
    assert seen == [True]
