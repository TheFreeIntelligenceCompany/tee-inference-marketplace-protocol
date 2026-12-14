"""Synthetic-only tests for the non-serving boot diagnostic."""

from __future__ import annotations

import builtins
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest


_BOOT_OK = b"passed " + b" ".join(bytes([c]) * 64 for c in b"abc") + b"\n"


def _controller(monkeypatch, *, model_error=None, controls_error=None,
                helper_error=None, helper_stdout=_BOOT_OK):
    import private_worker as worker
    import diagnose_private_boot as diagnostic

    events = []
    def stage_model():
        events.append("model")
        if model_error:
            raise model_error
        return "/synthetic-model"

    def controls(path):
        events.append(("controls", path))
        if controls_error:
            raise controls_error
        return ["M02", "M03", "M04", "M05", "M06", "M07", "M10"]

    def helper(argv, **kwargs):
        events.append("helper")
        assert argv == [sys.executable, "-I", "-B", "-u", "/opt/timp/private_boot.py",
                        "/synthetic-model"]
        assert kwargs == {
            "close_fds": True,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "timeout": 540,
            "check": True,
        }
        if helper_error:
            raise helper_error
        return SimpleNamespace(stdout=helper_stdout)

    monkeypatch.setitem(sys.modules, "qwen_stage", SimpleNamespace(stage_model=stage_model))
    monkeypatch.setitem(sys.modules, "private_model_controls", SimpleNamespace(run=controls))
    monkeypatch.setattr(worker.os, "getresuid", lambda: (10001,) * 3, raising=False)
    import contextlib
    broker = SimpleNamespace(require_alive=lambda: None)
    monkeypatch.setitem(sys.modules, "private_broker", SimpleNamespace(
        launch=lambda: contextlib.nullcontext(broker)))
    monkeypatch.setitem(sys.modules, "private_serving_filter", SimpleNamespace(
        install_serving_policy=lambda _: None))
    monkeypatch.setattr(worker.subprocess, "run", helper)
    monkeypatch.setattr(diagnostic, "_swap_status_code", lambda: 90)
    return diagnostic, worker, events


def test_diagnostic_reuses_startup_checks_and_stops_before_tls_or_serving(monkeypatch):
    diagnostic, worker, events = _controller(monkeypatch)

    assert diagnostic._diagnose(worker) == 0
    assert events == ["model", ("controls", "/synthetic-model"), "helper"]


def test_unexpected_early_stop_is_not_reported_as_success():
    import diagnose_private_boot as diagnostic

    worker = SimpleNamespace(server_context=lambda: None,
                             start=lambda server: server.server_activate())
    assert diagnostic._diagnose(worker) == 99


@pytest.mark.parametrize(("phase", "expected", "stdout"), [
    ("model", 70, b""),
    ("artifacts", 71, b""),
    ("timeout", 72, b""),
    ("helper", 73, b""),
    ("unconfirmed", 73, b"wrong output"),
    ("swap", 90, b""),
    ("unknown", 99, b""),
])
def test_diagnostic_maps_only_fixed_startup_phases(monkeypatch, phase, expected, stdout):
    if phase == "model":
        diagnostic, worker, _ = _controller(monkeypatch, model_error=ValueError("private path"))
    elif phase == "artifacts":
        diagnostic, worker, _ = _controller(monkeypatch, controls_error=ValueError("private artifact"))
    elif phase == "timeout":
        diagnostic, worker, _ = _controller(
            monkeypatch, helper_error=subprocess.TimeoutExpired("private command", 540))
    elif phase == "helper":
        diagnostic, worker, _ = _controller(
            monkeypatch, helper_error=subprocess.CalledProcessError(1, "private command"))
    elif phase == "unconfirmed":
        diagnostic, worker, _ = _controller(monkeypatch, helper_stdout=stdout)
    elif phase == "swap":
        diagnostic, worker, _ = _controller(
            monkeypatch, helper_error=subprocess.CalledProcessError(81, "private command"))
    else:
        diagnostic, worker, _ = _controller(monkeypatch)
        monkeypatch.setattr(worker, "start", lambda _server: (_ for _ in ()).throw(RuntimeError("secret")))

    assert diagnostic._diagnose(worker) == expected


@pytest.mark.parametrize(("reader", "expected"), [
    (lambda: (_ for _ in ()).throw(FileNotFoundError()), 90),
    (lambda: (_ for _ in ()).throw(PermissionError()), 91),
    (lambda: "not the kernel header\n", 91),
    (lambda: "Filename Type Size Used Priority\n/dev/sda1 partition 12 0 -1\n", 92),
    (lambda: "Filename Type Size Used Priority\n", 99),
    (lambda: "Filename Type Size Used Priority\n/dev/sda1 partition invalid 0 -1\n", 91),
])
def test_swap_classifier_returns_only_fixed_codes(reader, expected):
    import diagnose_private_boot as diagnostic

    assert diagnostic._classify_swap_status(reader) == expected


@pytest.mark.parametrize(("contents", "expected"), [
    ("SwapTotal: 0 kB\nSwapFree: 0 kB\n", True),
    ("SwapTotal: 0 kB\nSwapFree: 1 kB\n", False),
    ("SwapTotal: 0 kB\n", False),
    ("SwapTotal: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n", False),
    ("SwapTotal: malformed kB\nSwapFree: 0 kB\n", False),
])
def test_zero_swap_counters_require_both_exact_kernel_values(contents, expected):
    import diagnose_private_boot as diagnostic

    assert diagnostic._classify_zero_swap_counters(contents) is expected


def test_output_code_is_a_single_hardcoded_ascii_line():
    import diagnose_private_boot as diagnostic

    read_fd, write_fd = os.pipe()
    try:
        diagnostic._emit(write_fd, 70)
        assert os.read(read_fd, 100) == b"TIMP_BOOT_DIAGNOSTIC_70\n"
        assert diagnostic._sentinel(65535) == b"TIMP_BOOT_DIAGNOSTIC_99\n"
        assert diagnostic._sentinel(93) == b"TIMP_BOOT_DIAGNOSTIC_93\n"
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_diagnostic_main_redirects_before_import_and_emits_only_sentinel(monkeypatch, capsys):
    import diagnose_private_boot as diagnostic

    read_fd, write_fd = os.pipe()
    events = []
    import_seen = []
    def redirect():
        events.append("redirect")
        return write_fd
    monkeypatch.setattr(diagnostic, "_redirect_standard_streams", redirect)
    import socket
    class NoListener:
        def __enter__(self):
            return self
        def bind(self, address):
            assert address == ("", 22)
            events.append("bound")
        def __exit__(self, *args):
            events.append("closed")

    monkeypatch.setattr(socket, "socket", lambda *_: NoListener())
    monkeypatch.setattr(diagnostic, "_diagnose", lambda _worker, fd: 70 if isinstance(fd, NoListener) else 99)
    monkeypatch.setattr(sys, "argv", ["diagnose_private_boot.py", "ignored", "arguments"])
    real_import = builtins.__import__

    def observe_import(name, *args, **kwargs):
        if name == "private_worker":
            import_seen.append(True)
            events.append("import")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", observe_import)
    diagnostic.main()
    output = os.read(read_fd, 100)
    os.close(read_fd)
    assert output == b"TIMP_BOOT_DIAGNOSTIC_70\n"
    assert import_seen == [True] and events == ["redirect", "import", "bound", "closed"]
    assert capsys.readouterr() == ("", "")


def test_saved_output_fd_is_noninheritable(monkeypatch):
    import diagnose_private_boot as diagnostic

    calls = []
    monkeypatch.setattr(diagnostic.os, "dup", lambda fd: calls.append(("dup", fd)) or 17)
    monkeypatch.setattr(diagnostic.os, "set_inheritable",
                        lambda fd, value: calls.append(("inherit", fd, value)))
    monkeypatch.setattr(diagnostic.os, "open", lambda *_args: 18)
    monkeypatch.setattr(diagnostic.os, "dup2", lambda source, target: calls.append(("dup2", source, target)))
    monkeypatch.setattr(diagnostic.os, "close", lambda fd: calls.append(("close", fd)))

    assert diagnostic._redirect_standard_streams() == 17
    assert ("inherit", 17, False) in calls
    assert {call[2] for call in calls if call[0] == "dup2"} == {0, 1, 2}
