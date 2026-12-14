"""Linux regression for staged temporary roots and overlapping jobs."""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
_original_paths = sys.path[:]
try:
    sys.path[:0] = [
        str(ROOT / "timp"),
        str(ROOT / "enclave"),
        str(ROOT / "enclave" / "gcp_cs_probe"),
    ]
    import private_worker
    import qwen_stage
finally:
    sys.path[:] = _original_paths


@pytest.fixture
def staged_tempdir(monkeypatch, tmp_path):
    """Exercise stage_model's real environment binding without root or a model."""
    parent = tmp_path / "tmp"
    parent.mkdir()
    private_root = parent / "staged-private-temp"
    monkeypatch.setattr(private_worker.tempfile, "tempdir", None)
    real_geteuid = os.geteuid
    real_environ = os.environ
    staged_environment = {}
    fake_euid = [0]

    monkeypatch.setattr(qwen_stage, "_tmp_parent", lambda: parent)
    monkeypatch.setattr(qwen_stage, "_load_candidate", lambda: {"synthetic": True})
    monkeypatch.setattr(
        qwen_stage, "_stage_candidate", lambda *_args, **_kwargs: "/synthetic-model"
    )
    monkeypatch.setattr(qwen_stage.os, "geteuid", lambda: fake_euid[0])
    monkeypatch.setattr(qwen_stage.os, "environ", staged_environment)

    def create_private_tempdir(_parent):
        private_root.mkdir(mode=0o700)
        for name in ("hf-home", "vllm", "triton", "inductor"):
            (private_root / name).mkdir(mode=0o700)
        return private_root

    def drop_privileges_fixture():
        fake_euid[0] = qwen_stage.INFERENCE_UID
        raise qwen_stage.StageError("synthetic fixture stops after staging")

    monkeypatch.setattr(qwen_stage, "_create_private_tmpdir", create_private_tempdir)
    monkeypatch.setattr(qwen_stage, "_drop_privileges", drop_privileges_fixture)
    with pytest.raises(qwen_stage.StageError):
        qwen_stage.stage_model()
    monkeypatch.setattr(qwen_stage.os, "environ", real_environ)

    # The fixture has crossed the exact point where production binds TMPDIR and
    # tempfile.tempdir. Restore mocked identity before exercising inotify guards.
    monkeypatch.setattr(qwen_stage.os, "geteuid", real_geteuid)
    monkeypatch.setattr(private_worker, "TMP_ENTRY_WATCH_ROOT", parent)
    guest_var = tmp_path / "guest-var-tmp"
    guest_shm = tmp_path / "guest-dev-shm"
    guest_var.mkdir()
    guest_shm.mkdir()
    monkeypatch.setattr(private_worker, "GUEST_WATCH_ROOTS", (guest_var, guest_shm))

    assert private_worker.tempfile.gettempdir() == str(private_root)
    assert staged_environment["TMPDIR"] == str(private_root)
    assert private_root.stat().st_mode & 0o777 == 0o700
    return parent, private_root


@pytest.fixture
def fake_child_process(monkeypatch):
    @contextlib.contextmanager
    def process(_path, _root):
        proc = SimpleNamespace(returncode=None)
        try:
            yield object(), object(), proc
        finally:
            proc.returncode = 0

    monkeypatch.setattr(private_worker, "_process", process)


@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="the production scratch guard uses Linux inotify")
def test_staged_tmpdir_keeps_overlapping_siblings_outside_global_entry_watch(
    monkeypatch, staged_tempdir, fake_child_process
):
    watched_parent, private_root = staged_tempdir
    failures = []

    def stop(status):
        raise SystemExit(status)

    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with private_worker.child(
        "first", on_failure=lambda reason: failures.append(reason) or 80
    ) as (_src1, _dst1, checkpoint1):
        first = checkpoint1()
        with private_worker.child(
            "second", on_failure=lambda reason: failures.append(reason) or 80
        ) as (_src2, _dst2, checkpoint2):
            second = checkpoint2()
            assert first is not second
            assert len(list(private_root.glob("compute-*"))) == 2

    assert failures == []
    assert list(private_root.glob("compute-*")) == []
    assert list(watched_parent.iterdir()) == [private_root]


@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="the production scratch guard uses Linux inotify")
@pytest.mark.parametrize("entry_name", ["synthetic-unrelated", "compute-unrelated"])
def test_staged_worker_still_rejects_transient_direct_tmp_entries(
    monkeypatch, staged_tempdir, fake_child_process, entry_name
):
    watched_parent, _private_root = staged_tempdir
    failures = []

    def stop(status):
        raise SystemExit(status)

    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with pytest.raises(SystemExit):
        with private_worker.child(
            "one", on_failure=lambda reason: failures.append(reason) or 80
        ) as (_src, _dst, checkpoint):
            checkpoint()
            transient = watched_parent / entry_name
            transient.mkdir()
            transient.rmdir()
    assert failures == ["changed"]
    assert list(watched_parent.iterdir()) == [staged_tempdir[1]]


@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="the production scratch guard uses Linux inotify")
def test_staged_worker_still_rejects_mutations_inside_a_compute_root(
    monkeypatch, staged_tempdir, fake_child_process
):
    watched_parent, private_root = staged_tempdir
    failures = []

    def stop(status):
        raise SystemExit(status)

    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with pytest.raises(SystemExit):
        with private_worker.child(
            "one", on_failure=lambda reason: failures.append(reason) or 80
        ) as (_src, _dst, checkpoint):
            checkpoint()
            compute_root = next(private_root.glob("compute-*"))
            (compute_root / "synthetic-marker").write_bytes(b"synthetic")
    assert failures == ["changed"]
    assert list(watched_parent.iterdir()) == [private_root]
