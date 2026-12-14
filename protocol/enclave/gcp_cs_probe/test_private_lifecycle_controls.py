"""Synthetic protocol tests for the internal P05/P06/P07 boot controls."""

from __future__ import annotations

import contextlib
import hashlib
import re
from pathlib import Path
import subprocess
import sys

import pytest

import private_worker


_CHILD = r'''import os, sys
sys.path[:0] = sys.argv[4:8]
import re
import private_compute
import private_engine
import private_isolation

class SyntheticEngine:
    def __init__(self, path, *, batch_size=1):
        if batch_size != 1:
            raise RuntimeError("unexpected synthetic batch")

    def _warmup(self):
        pass

    def generate_chat(self, chat, cap, emit, cancelled, **kwargs):
        if cancelled():
            raise InterruptedError
        messages = chat["messages"]
        if (len(messages) not in {2, 4}
                or messages[0] != {
                    "role": "system",
                    "content": "Copy the user's entire message exactly as written. "
                               "Output the two codes verbatim, separated by one space. "
                               "Do not add anything.",
                }
                or messages[-1].get("role") != "user"
                or (len(messages) == 4 and messages[1:3] != [
                    {"role": "user", "content":
                     "54494d505f434f50595f4558414d504c455f505542 "
                     "54494d505f434f50595f4558414d504c455f4652455348"},
                    {"role": "assistant", "content":
                     "54494d505f434f50595f4558414d504c455f505542 "
                     "54494d505f434f50595f4558414d504c455f4652455348"},
                ])):
            raise RuntimeError("unexpected synthetic echo prompt")
        text = messages[-1]["content"]
        if re.fullmatch(r"[0-9a-f]{32} [0-9a-f]{32}", text) is None:
            raise RuntimeError("synthetic echo input is not exactly two codes")
        labels = text.split()
        content = " ".join(labels)
        emit(content)
        if labels[0] == "54494d505f5030355f53594e54483031":
            import threading
            threading.Event().wait()
        import time
        time.sleep(0.15)
        return {"content": content, "finish_reason": "stop",
                "usage": {"uncached": 1, "cached": 0, "visible": 2, "reasoning": 0}}

private_engine.PrivateEngine = SyntheticEngine
private_isolation.before_warmup = lambda: None
private_isolation.install = lambda: None
private_compute.check_restrictions = lambda: None

with os.fdopen(int(sys.argv[1]), "rb", buffering=0) as source, \
     os.fdopen(int(sys.argv[2]), "wb", buffering=0) as sink:
    private_compute.run_child(source, sink, "/synthetic-model")
'''


def _fixture_popen(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    if sys.platform != "linux":
        # Only this synthetic subprocess fixture runs outside Linux. The
        # production checkpoint must reject hosts without the kernel watcher.
        from test_private_lifecycle import _SyntheticMutationGuard
        monkeypatch.setattr(private_worker, "ScratchMutationGuard", _SyntheticMutationGuard)
        monkeypatch.setattr(private_worker, "TmpEntryMutationGuard", _SyntheticMutationGuard,
                            raising=False)
    real_popen = private_worker.subprocess.Popen
    project = Path(__file__).resolve().parents[3]
    script_dirs = (
        str(project / "protocol"),
        str(project / "protocol" / "timp"),
        str(project / "protocol" / "enclave"),
        str(project / "protocol" / "enclave" / "gcp_cs_probe"),
    )

    def popen(command, *args, **kwargs):
        command = list(command)
        replacement = command[:4] + ["-c", _CHILD, *command[-3:], *script_dirs]
        return real_popen(replacement, *args, **kwargs)

    monkeypatch.setattr(private_worker.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(private_worker.subprocess, "Popen", popen)
    guest_roots = (tmp_path / "guest-var-tmp", tmp_path / "guest-dev-shm")
    tmp_watch_root = tmp_path / "guest-tmp"
    for root in (*guest_roots, tmp_watch_root):
        root.mkdir()
    monkeypatch.setattr(private_worker, "GUEST_WATCH_ROOTS", guest_roots)
    monkeypatch.setattr(private_worker, "TMP_ENTRY_WATCH_ROOT", tmp_watch_root, raising=False)


def _assert_fixture_roots_empty(tmp_path: Path) -> None:
    guest_roots = set(private_worker.GUEST_WATCH_ROOTS)
    tmp_watch_root = private_worker.TMP_ENTRY_WATCH_ROOT
    assert set(tmp_path.iterdir()) == guest_roots | {tmp_watch_root}
    assert all(root.is_dir() and list(root.iterdir()) == []
               for root in guest_roots | {tmp_watch_root})


def _stage_import_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    repo = Path(__file__).resolve().parents[3]
    monkeypatch.syspath_prepend(str(repo / "protocol" / "timp"))


def test_run_requests_literal_echo_and_returns_only_controls(monkeypatch, tmp_path, capsys):
    _fixture_popen(monkeypatch, tmp_path)
    _stage_import_paths(monkeypatch)
    import private_lifecycle_controls as controls

    chats = []
    original_order = controls._private_order

    def capture_chat(execution, chat, buyer, reader):
        chats.append(chat)
        return original_order(execution, chat, buyer, reader)

    monkeypatch.setattr(controls, "_private_order", capture_chat)
    try:
        result = controls.run("/synthetic-model")
    except controls.StartupFailure:
        result = None

    expected_system = (
        "Copy the user's entire message exactly as written. "
        "Output the two codes verbatim, separated by one space. Do not add anything."
    )
    import diagnose_private_copy as copy_diagnostic

    assert chats and all(len(chat["messages"][-1]["content"].split()) == 2
        and all(re.fullmatch(r"[0-9a-f]{32}", word)
                for word in chat["messages"][-1]["content"].split())
        and chat == copy_diagnostic._chat(
            "D", *chat["messages"][-1]["content"].split()
        )
        and chat["messages"][0] == {"role": "system", "content": expected_system}
        for chat in chats
    ), "each lifecycle request must match diagnostic presentation D with its own fresh codes"

    expected_fingerprints = {
        chat["messages"][-1]["content"].split()[0]: hashlib.sha256(
            chat["messages"][-1]["content"].split()[1].encode("ascii")
        ).hexdigest()
        for chat in chats
    }
    assert result == {"P05": expected_fingerprints["54494d505f5030355f53594e54483031"],
                      "P06": expected_fingerprints["54494d505f5030365f53594e54483031"],
                      "P07": expected_fingerprints["54494d505f5030375f53594e54483031"]}
    assert capsys.readouterr() == ("", "")
    _assert_fixture_roots_empty(tmp_path)


def test_run_hides_raw_setup_errors(monkeypatch):
    import private_lifecycle_controls

    @contextlib.contextmanager
    def broken_child(_path, **_kwargs):
        raise ValueError("synthetic-private-marker-should-not-escape")
        yield  # pragma: no cover

    monkeypatch.setattr(private_worker, "child", broken_child)
    with pytest.raises(private_lifecycle_controls.StartupFailure) as exc:
        private_lifecycle_controls.run("/private/path/never-reported")
    assert "synthetic-private-marker" not in str(exc.value)
    assert "/private/path" not in str(exc.value)


@pytest.mark.parametrize(("stage", "code"), [("swap", 81), ("dumpability", 82),
                                                ("inherited_socket", 83),
                                                ("mapping", 84), ("unknown", 80)])
def test_child_startup_failure_has_only_fixed_exit_code(stage, code):
    import private_lifecycle_controls as controls

    with pytest.raises(controls.StartupFailure) as failure:
        controls._child_startup_failure(stage)
    assert failure.value.code == code
    assert str(failure.value) == "startup refused"


@pytest.mark.parametrize(("stage", "code"), [("swap", 81), ("dumpability", 82)])
def test_real_child_context_preserves_fixed_setup_refusal(monkeypatch, stage, code):
    import io
    from types import SimpleNamespace
    import private_lifecycle_controls as controls
    import private_worker as worker

    @contextlib.contextmanager
    def fake_process(*_args, **_kwargs):
        yield io.BytesIO(), io.BytesIO(), SimpleNamespace(returncode=1)

    monkeypatch.setattr(worker, "_process", fake_process)
    monkeypatch.setattr(controls.select, "select", lambda *_args: ([object()], [], []))
    monkeypatch.setattr("private_transport.receive", lambda *_args: {"failure": stage})
    monkeypatch.setattr(worker.os, "_exit", lambda value: (_ for _ in ()).throw(SystemExit(value)))
    code_out = []

    def on_failure(reason):
        return code_out[0] if code_out else controls._scratch_failure_code(reason)

    with pytest.raises(SystemExit) as exit_info:
        with worker.child("/synthetic-model", on_failure=on_failure) as (source, _sink, _checkpoint):
            controls._receive(source, 9999999999, 10, code_out)
    assert exit_info.value.code == code


@pytest.mark.parametrize(("reason", "code"), [("watch", 85), ("changed", 86),
                                                ("rescan", 86), ("cleanup", 87),
                                                ("reap", 80), ("private detail", 80)])
def test_scratch_failure_mapping_is_fixed_and_bounded(reason, code):
    import private_lifecycle_controls as controls

    assert controls._scratch_failure_code(reason) == code


def test_overlap_control_failure_has_fixed_code(monkeypatch):
    import private_lifecycle_controls as controls

    monkeypatch.setattr(controls, "_run_crash_control",
                        lambda *_: (b"fingerprint", {"identity": True}, []))
    monkeypatch.setattr(controls, "_run_restart_and_overlap",
                        lambda *_: (_ for _ in ()).throw(ValueError("private marker")))
    with pytest.raises(controls.StartupFailure) as failure:
        controls.run("/private/model/path")
    assert failure.value.code == 88
    assert str(failure.value) == "startup refused"


@pytest.mark.parametrize("mode", ["wrong_label", "malformed", "duplicate", "fixed_collision"])
def test_run_rejects_invalid_marker_identity_before_return(monkeypatch, mode):
    import private_lifecycle_controls as controls

    p05 = [controls._MARKERS["P05"], "a" * 32]
    later = [controls._MARKERS["P06"], controls._MARKERS["P07"], "b" * 32, "c" * 32]
    if mode == "wrong_label":
        p05[0] = controls._MARKERS["P06"]
    elif mode == "malformed":
        p05[1] = "not-a-random-marker"
    elif mode == "duplicate":
        later[-1] = p05[1]
    else:
        p05[1] = controls._MARKERS["P07"]
    monkeypatch.setattr(controls, "_run_crash_control",
                        lambda *_: (b"fingerprint", {"identity": True}, p05))
    monkeypatch.setattr(controls, "_run_restart_and_overlap", lambda *_: later)

    with pytest.raises(controls.StartupFailure):
        controls.run("/synthetic-model")


def test_run_hides_order_preparation_errors_after_checkpoint(monkeypatch, tmp_path):
    _fixture_popen(monkeypatch, tmp_path)
    _stage_import_paths(monkeypatch)
    import private_lifecycle_controls

    def fail_with_private_data(*_args, **_kwargs):
        raise ValueError("private synthetic marker and key must stay internal")

    monkeypatch.setattr(private_lifecycle_controls, "_private_order", fail_with_private_data)
    with pytest.raises(private_lifecycle_controls.StartupFailure) as exc:
        private_lifecycle_controls.run("/synthetic-model")
    assert "private synthetic marker" not in str(exc.value)
    assert "key" not in str(exc.value)
    _assert_fixture_roots_empty(tmp_path)


@pytest.mark.parametrize("mode", ["late_delta", "foreign_marker", "missing_marker"])
def test_reject_nonoverlapping_or_mixed_streams(monkeypatch, tmp_path, mode):
    import private_lifecycle_controls as controls

    p07 = controls._MARKERS["P07"]
    p05 = controls._MARKERS["P05"]
    if mode == "late_delta":
        inject = f'if text.startswith("{p07} "): __import__("time").sleep(0.65)'
    elif mode == "foreign_marker":
        inject = f'if text.startswith("{p07} "): content += " {p05}"'
    else:
        inject = f'if text.startswith("{p07} "): content = "OK"'
    monkeypatch.setattr(sys.modules[__name__], "_CHILD",
                        _CHILD.replace("        emit(content)", "        " + inject + "\n        emit(content)"))
    _fixture_popen(monkeypatch, tmp_path)
    _stage_import_paths(monkeypatch)
    with pytest.raises(controls.StartupFailure):
        controls.run("/synthetic-model")
    _assert_fixture_roots_empty(tmp_path)
