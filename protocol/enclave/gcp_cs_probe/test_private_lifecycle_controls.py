"""Synthetic protocol tests for the internal P05/P06/P07 boot controls."""

from __future__ import annotations

import contextlib
from pathlib import Path
import subprocess
import sys

import pytest

import private_worker


_CHILD = r'''import os, sys
sys.path[:0] = sys.argv[4:8]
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
        text = chat["messages"][-1]["content"]
        labels = [word for word in text.split() if len(word) == 32]
        if len(labels) != 2:
            return {"content": "OK", "finish_reason": "stop",
                    "usage": {"uncached": 1, "cached": 0, "visible": 1, "reasoning": 0}}
        content = " ".join(labels)
        emit(content)
        if "TIMP_P05" in text:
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


def _stage_import_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    repo = Path(__file__).resolve().parents[3]
    monkeypatch.syspath_prepend(str(repo / "protocol" / "timp"))


def test_run_returns_only_controls_after_synthetic_child_lifecycle(monkeypatch, tmp_path, capsys):
    _fixture_popen(monkeypatch, tmp_path)
    _stage_import_paths(monkeypatch)
    import private_lifecycle_controls

    assert private_lifecycle_controls.run("/synthetic-model") == ["P05", "P06", "P07"]
    assert capsys.readouterr() == ("", "")
    assert list(tmp_path.iterdir()) == []


def test_run_hides_raw_setup_errors(monkeypatch):
    import private_lifecycle_controls

    @contextlib.contextmanager
    def broken_child(_path):
        raise ValueError("synthetic-private-marker-should-not-escape")
        yield  # pragma: no cover

    monkeypatch.setattr(private_worker, "child", broken_child)
    with pytest.raises(RuntimeError, match="synthetic lifecycle controls failed") as exc:
        private_lifecycle_controls.run("/private/path/never-reported")
    assert "synthetic-private-marker" not in str(exc.value)
    assert "/private/path" not in str(exc.value)


def test_run_hides_order_preparation_errors_after_checkpoint(monkeypatch, tmp_path):
    _fixture_popen(monkeypatch, tmp_path)
    _stage_import_paths(monkeypatch)
    import private_lifecycle_controls

    def fail_with_private_data(*_args, **_kwargs):
        raise ValueError("private synthetic marker and key must stay internal")

    monkeypatch.setattr(private_lifecycle_controls, "_private_order", fail_with_private_data)
    with pytest.raises(RuntimeError, match="synthetic lifecycle controls failed") as exc:
        private_lifecycle_controls.run("/synthetic-model")
    assert "private synthetic marker" not in str(exc.value)
    assert "key" not in str(exc.value)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("mode", ["late_delta", "foreign_marker"])
def test_reject_nonoverlapping_or_mixed_streams(monkeypatch, tmp_path, mode):
    import private_lifecycle_controls as controls

    if mode == "late_delta":
        inject = 'if "TIMP_P07" in text: __import__("time").sleep(0.65)'
    else:
        inject = 'if "TIMP_P07" in text: content += " ' + controls._MARKERS["P05"] + '"'
    monkeypatch.setattr(sys.modules[__name__], "_CHILD",
                        _CHILD.replace("        emit(content)", "        " + inject + "\n        emit(content)"))
    _fixture_popen(monkeypatch, tmp_path)
    _stage_import_paths(monkeypatch)
    with pytest.raises(RuntimeError, match="synthetic lifecycle controls failed"):
        controls.run("/synthetic-model")
    assert list(tmp_path.iterdir()) == []
