"""Synthetic tests for the isolated three-run private boot rehearsal."""

from __future__ import annotations

import builtins
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest


def _diagnostic(monkeypatch, *, run_subprocess=None, stage_error=None,
                controls_error=None, uid=(10001, 10001, 10001), argv=(), euid=0):
    import diagnose_private_rehearsal as diagnostic

    events = []

    def stage_model():
        events.append("stage")
        if stage_error:
            raise stage_error
        return "/synthetic/model"

    def artifacts(path):
        events.append(("artifacts", path))
        if controls_error:
            raise controls_error
        return ["M02", "M03", "M04", "M05", "M06", "M07", "M10"]

    if run_subprocess is None:
        def run_subprocess(command, **kwargs):
            events.append(("helper", command, kwargs))
            return SimpleNamespace(returncode=0, stdout=b"passed\n")

    result = diagnostic._diagnose(
        stage_model,
        artifacts,
        run_subprocess,
        argv=list(argv),
        euid=euid,
        getresuid=lambda: uid,
        python_executable="/usr/bin/python3",
    )
    return diagnostic, result, events


def test_success_stages_once_and_runs_three_fresh_isolated_helpers(monkeypatch):
    diagnostic, result, events = _diagnostic(monkeypatch)

    assert result == (0, 3)
    assert events[0:2] == ["stage", ("artifacts", "/synthetic/model")]
    calls = [event for event in events if isinstance(event, tuple) and event[0] == "helper"]
    assert len(calls) == 3
    for _, command, kwargs in calls:
        assert command == ["/usr/bin/python3", "-I", "-B", "-u",
                           "/opt/timp/qwen_worker.py", "--synthetic-helper",
                           "/synthetic/model"]
        assert kwargs == {
            "close_fds": True,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "timeout": 540,
            "check": True,
        }


@pytest.mark.parametrize(("kwargs", "expected"), [
    ({"stage_error": RuntimeError("private model path")}, (70, 0)),
    ({"controls_error": RuntimeError("private artifact")}, (71, 0)),
    ({"uid": (10001, 10001, 10002)}, (71, 0)),
    ({"argv": ("unexpected",)}, (74, 0)),
    ({"euid": 10001}, (74, 0)),
])
def test_pre_rehearsal_failures_stop_before_helper(monkeypatch, kwargs, expected):
    _, result, events = _diagnostic(monkeypatch, **kwargs)
    assert result == expected
    assert all(not isinstance(event, tuple) or event[0] != "helper" for event in events)


@pytest.mark.parametrize(("failure", "expected"), [
    (subprocess.TimeoutExpired("private command", 540), (72, 0)),
    (subprocess.CalledProcessError(1, "private command"), (73, 0)),
    (subprocess.CalledProcessError(94, "private command"), (94, 0)),
    (subprocess.CalledProcessError(81, "private command"), (81, 0)),
])
def test_first_helper_failure_stops_rehearsals_without_leaking_details(
        monkeypatch, failure, expected):
    calls = []

    def run_subprocess(_command, **_kwargs):
        calls.append(True)
        raise failure

    _, result, _ = _diagnostic(monkeypatch, run_subprocess=run_subprocess)
    assert result == expected
    assert len(calls) == 1


def test_later_failure_reports_completed_count_and_stops(monkeypatch):
    calls = []

    def run_subprocess(_command, **_kwargs):
        calls.append(True)
        if len(calls) == 3:
            raise subprocess.CalledProcessError(97, "private command")
        return SimpleNamespace(returncode=0, stdout=b"passed\n")

    _, result, _ = _diagnostic(monkeypatch, run_subprocess=run_subprocess)
    assert result == (97, 2)
    assert len(calls) == 3


@pytest.mark.parametrize(("message", "expected"), [
    ("synthetic lifecycle output omitted its fresh marker", 94),
    ("synthetic lifecycle result lost its own markers", 95),
    ("synthetic lifecycle result exposed another marker", 96),
    ("synthetic buyer stream intervals did not overlap", 97),
    ("synthetic lifecycle receipt is invalid", 98),
    ("synthetic lifecycle output did not verify", 98),
])
def test_exact_startup_refusal_context_maps_to_fixed_phase(message, expected):
    import diagnose_private_rehearsal as diagnostic

    cause = RuntimeError(message)
    refusal = SimpleNamespace(code=88, __context__=cause)
    assert diagnostic._refusal_phase(refusal) == expected


def test_unrecognized_or_wrong_type_context_preserves_original_refusal_code():
    import diagnose_private_rehearsal as diagnostic

    cause = RuntimeError("secret or unrecognized reason")
    refusal = SimpleNamespace(code=88, __context__=cause)
    assert diagnostic._refusal_phase(refusal) == 88
    assert diagnostic._refusal_phase(SimpleNamespace(code=80, __context__=ValueError("no"))) == 80
    assert diagnostic._refusal_phase(SimpleNamespace(code=65535, __context__=cause)) == 99


def test_context_inspection_is_bounded_and_never_formats_unknown_exception():
    import diagnose_private_rehearsal as diagnostic

    first = RuntimeError("unknown")
    current = first
    for _ in range(20):
        next_error = RuntimeError("unrecognized")
        current.__context__ = next_error
        current = next_error
    refusal = SimpleNamespace(code=88, __context__=first)
    assert diagnostic._refusal_phase(refusal) == 88


def test_helper_check_returns_only_fixed_status_or_success_line(monkeypatch):
    import diagnose_private_rehearsal as diagnostic

    class StartupRefusal(RuntimeError):
        pass

    seen = []
    assert diagnostic._helper_result(lambda path: seen.append(path), "/synthetic/model",
                                     StartupRefusal) == 0
    assert seen == ["/synthetic/model"]

    failure = RuntimeError("synthetic lifecycle result lost its own markers")
    refusal = StartupRefusal("startup refused")
    refusal.code = 88
    refusal.__context__ = failure
    assert diagnostic._helper_result(lambda _path: (_ for _ in ()).throw(refusal),
                                      "/synthetic/model", StartupRefusal) == 95
    assert diagnostic._helper_result(lambda _path: (_ for _ in ()).throw(RuntimeError("secret")),
                                      "/synthetic/model", StartupRefusal) == 99


def test_sentinel_contains_only_fixed_status_and_completed_count():
    import diagnose_private_rehearsal as diagnostic

    assert diagnostic._sentinel(3, 0) == b"TIMP_REHEARSAL_3_00\n"
    assert diagnostic._sentinel(1, 94) == b"TIMP_REHEARSAL_1_94\n"
    assert diagnostic._sentinel(2, 0) == b"TIMP_REHEARSAL_2_99\n"
    assert diagnostic._sentinel(9, 123456) == b"TIMP_REHEARSAL_0_99\n"


def test_outer_main_redirects_before_import_and_emits_one_sentinel(monkeypatch, capsys):
    import diagnose_private_rehearsal as diagnostic

    read_fd, write_fd = os.pipe()
    events = []

    def redirect():
        events.append("redirect")
        return write_fd

    monkeypatch.setattr(diagnostic, "_redirect_standard_streams", redirect)
    monkeypatch.setattr(diagnostic, "_diagnose", lambda *_args, **_kwargs: (94, 1))
    monkeypatch.setattr(sys, "argv", ["diagnose_private_rehearsal.py"])
    monkeypatch.setattr(diagnostic.os, "geteuid", lambda: 0)
    monkeypatch.setitem(sys.modules, "qwen_stage", SimpleNamespace(stage_model=lambda: "/synthetic/model"))
    monkeypatch.setitem(sys.modules, "private_model_controls", SimpleNamespace(run=lambda _path: []))
    real_import = builtins.__import__

    def observe_import(name, *args, **kwargs):
        if name == "qwen_stage":
            events.append("import")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", observe_import)
    diagnostic.main()
    output = os.read(read_fd, 100)
    os.close(read_fd)
    assert output == b"TIMP_REHEARSAL_1_94\n"
    assert events[0] == "redirect" and "import" in events
    assert capsys.readouterr() == ("", "")


def test_helper_mode_emits_only_success_confirmation_to_captured_pipe(monkeypatch):
    import diagnose_private_rehearsal as diagnostic

    class StartupRefusal(RuntimeError):
        pass

    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(diagnostic, "_redirect_standard_streams", lambda: write_fd)
    monkeypatch.setattr(diagnostic.os, "geteuid", lambda: 10001)
    monkeypatch.setitem(sys.modules, "private_boot", SimpleNamespace(
        check=lambda _path: None, StartupRefusal=StartupRefusal,
    ))
    monkeypatch.setattr(sys, "argv", ["qwen_worker.py", "--synthetic-helper",
                                      "/synthetic/model"])

    with pytest.raises(SystemExit) as raised:
        diagnostic.main()
    output = os.read(read_fd, 100)
    os.close(read_fd)
    assert raised.value.code == 0
    assert output == b"passed\n"


def test_saved_outer_output_fd_is_noninheritable(monkeypatch):
    import diagnose_private_rehearsal as diagnostic

    calls = []
    monkeypatch.setattr(diagnostic.os, "dup", lambda fd: calls.append(("dup", fd)) or 17)
    monkeypatch.setattr(diagnostic.os, "set_inheritable",
                        lambda fd, value: calls.append(("inheritable", fd, value)))
    monkeypatch.setattr(diagnostic.os, "open", lambda *_args: 18)
    monkeypatch.setattr(diagnostic.os, "dup2",
                        lambda source, target: calls.append(("dup2", source, target)))
    monkeypatch.setattr(diagnostic.os, "close", lambda fd: calls.append(("close", fd)))
    assert diagnostic._redirect_standard_streams() == 17
    assert ("inheritable", 17, False) in calls
    assert {call[2] for call in calls if call[0] == "dup2"} == {0, 1, 2}
