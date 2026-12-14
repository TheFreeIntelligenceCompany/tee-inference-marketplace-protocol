"""Synthetic tests for the private scratch snapshot digest."""

import os
from pathlib import Path
import shutil
import struct
import sys

import pytest

import private_scratch


def _tmp_entry_guard(root):
    guard_type = getattr(private_scratch, "TmpEntryMutationGuard", None)
    assert guard_type is not None, "direct temporary-root guard must be available"
    return guard_type(root)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_tmp_entry_guard_rejects_transient_direct_create_delete(tmp_path):
    root = tmp_path / "tmp-root"
    root.mkdir()
    guard = _tmp_entry_guard(root)
    guard.start()
    transient = root / "private-label"
    transient.write_bytes(b"synthetic")
    transient.unlink()

    with pytest.raises(ValueError, match="scratch mutation detected") as error:
        guard.check_clean()
    assert str(root) not in str(error.value)
    guard.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_tmp_entry_guard_rejects_missing_symlink_and_non_directory(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    regular = tmp_path / "regular"
    regular.write_bytes(b"synthetic")
    for root in (tmp_path / "missing", link, regular):
        guard = _tmp_entry_guard(root)
        with pytest.raises(ValueError, match="scratch mutation guard setup failed") as error:
            guard.start()
        assert str(root) not in str(error.value)
        assert guard.fd == -1
        assert guard.root_fd == -1


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_tmp_entry_guard_rejects_root_replacement(tmp_path):
    root = tmp_path / "tmp-root"
    root.mkdir()
    guard = _tmp_entry_guard(root)
    guard.start()
    moved = tmp_path / "moved-root"
    root.rename(moved)
    root.mkdir()
    with pytest.raises(ValueError, match="scratch mutation detected") as error:
        guard.check_clean()
    assert str(root) not in str(error.value)
    guard.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_tmp_entry_guard_allows_nested_subdirectory_writes(tmp_path):
    root = tmp_path / "tmp-root"
    nested = root / "private-home"
    nested.mkdir(parents=True)
    guard = _tmp_entry_guard(root)
    guard.start()

    (nested / "nested-artifact").write_bytes(b"synthetic")
    guard.check_clean()
    guard.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_tmp_entry_guard_rejects_overflow_and_cleans_up_partial_setup(tmp_path, monkeypatch):
    root = tmp_path / "tmp-root"
    root.mkdir()
    real_read = private_scratch.os.read
    guard = _tmp_entry_guard(root)
    guard.start()
    with monkeypatch.context() as overflow_patch:
        overflow_patch.setattr(
            private_scratch.os,
            "read",
            lambda *_args: struct.pack("=iIII", -1, 0x00004000, 0, 0),
        )
        with pytest.raises(ValueError, match="scratch mutation detected"):
            guard.check_clean()
    guard.close()

    partial = _tmp_entry_guard(root)

    class FailingInotify:
        def __init__(self):
            self.inotify_init1 = lambda *_args: -1
            self.inotify_add_watch = lambda *_args: -1

    monkeypatch.setattr(private_scratch.ctypes, "CDLL", lambda *_args, **_kwargs: FailingInotify())
    opened = []
    real_open = private_scratch.os.open

    def record_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if path == root:
            opened.append(fd)
        return fd

    monkeypatch.setattr(private_scratch.os, "open", record_open)
    with pytest.raises(ValueError, match="scratch mutation guard setup failed"):
        partial.start()
    assert partial.fd == -1
    assert partial.root_fd == -1
    assert len(opened) == 1
    with pytest.raises(OSError):
        os.fstat(opened[0])


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_mutation_guard_rejects_transient_nested_create_delete(tmp_path):
    root = tmp_path / "scratch"
    nested = root / "cache" / "records"
    nested.mkdir(parents=True)
    (nested / "stable").write_bytes(b"baseline")
    baseline = private_scratch.scratch_digest(root)

    guard = private_scratch.ScratchMutationGuard(root)
    guard.start()
    transient = nested / "temporary"
    transient.write_bytes(b"created and removed before final digest")
    transient.unlink()

    assert private_scratch.scratch_digest(root) == baseline
    with pytest.raises(ValueError, match="scratch mutation detected"):
        guard.check_clean()
    guard.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_mutation_guard_allows_reads_and_cleanup_after_close(tmp_path):
    root = tmp_path / "scratch"
    nested = root / "cache" / "records"
    nested.mkdir(parents=True)
    (nested / "payload").write_bytes(b"read only")

    guard = private_scratch.ScratchMutationGuard(root)
    guard.start()
    assert (nested / "payload").read_bytes() == b"read only"
    private_scratch.scratch_digest(root)
    guard.check_clean()
    guard.close()
    shutil.rmtree(root)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_mutation_guard_fails_closed_and_releases_fd_when_watch_setup_fails(tmp_path, monkeypatch):
    root = tmp_path / "scratch"
    root.mkdir()
    guard = private_scratch.ScratchMutationGuard(root)
    monkeypatch.setattr(guard, "_watch", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("synthetic")))

    with pytest.raises(ValueError, match="scratch mutation guard setup failed"):
        guard.start()

    assert guard.fd == -1


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
@pytest.mark.parametrize("mask", [0x00000100, 0x00004000, 0x00008000])
def test_mutation_guard_rejects_create_overflow_and_ignored_events(tmp_path, monkeypatch, mask):
    root = tmp_path / "scratch"
    root.mkdir()
    guard = private_scratch.ScratchMutationGuard(root)
    guard.start()
    event = struct.pack("=iIII", -1, mask, 0, 0)
    monkeypatch.setattr(private_scratch.os, "read", lambda *_args: event)

    with pytest.raises(ValueError, match="scratch mutation detected"):
        guard.check_clean()
    guard.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_mutation_guard_fails_closed_on_read_error(tmp_path, monkeypatch):
    root = tmp_path / "scratch"
    root.mkdir()
    guard = private_scratch.ScratchMutationGuard(root)
    guard.start()
    monkeypatch.setattr(private_scratch.os, "read", lambda *_args: (_ for _ in ()).throw(OSError("synthetic")))

    with pytest.raises(ValueError, match="scratch mutation guard read failed"):
        guard.check_clean()
    guard.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_mutation_guard_reports_close_failure(tmp_path, monkeypatch):
    root = tmp_path / "scratch"
    root.mkdir()
    guard = private_scratch.ScratchMutationGuard(root)
    guard.start()
    fd = guard.fd
    real_close = os.close
    monkeypatch.setattr(private_scratch.os, "close", lambda _fd: (_ for _ in ()).throw(OSError("synthetic")))

    with pytest.raises(ValueError, match="scratch guard cleanup failed"):
        guard.close()

    assert guard.fd == -1
    real_close(fd)


def test_mutation_guard_is_unavailable_on_non_linux(monkeypatch, tmp_path):
    monkeypatch.setattr(private_scratch.sys, "platform", "darwin")
    guard = private_scratch.ScratchMutationGuard(tmp_path)

    with pytest.raises(ValueError, match="scratch mutation guard is unavailable"):
        guard.start()

    assert guard.fd == -1


def test_digest_is_stable_and_covers_names_contents_modes_and_empty_dirs(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    for root, names in ((first, ("a", "b")), (second, ("b", "a"))):
        root.mkdir(mode=0o700)
        (root / "empty").mkdir()
        (root / "empty").chmod(0o710)
        (root / "nested").mkdir(mode=0o700)
        for name in names:
            path = root / "nested" / name
            path.write_bytes((name * 7).encode())
            path.chmod(0o640)

    original = private_scratch.scratch_digest(first)
    assert len(original) == 32
    assert private_scratch.scratch_digest(second) == original

    (first / "empty").rmdir()
    without_empty_dir = private_scratch.scratch_digest(first)
    assert without_empty_dir != original
    (first / "empty").mkdir()
    (first / "empty").chmod(0o711)
    changed_mode = private_scratch.scratch_digest(first)
    assert changed_mode != original
    (first / "empty").chmod(0o710)
    changed_file_mode = private_scratch.scratch_digest(first)
    assert changed_file_mode == original
    (first / "nested" / "a").write_bytes(b"changed content")
    assert private_scratch.scratch_digest(first) != original


def test_digest_rejects_symlinks_hardlinks_and_special_files(tmp_path):
    root = tmp_path / "scratch"
    root.mkdir()
    source = root / "source"
    source.write_bytes(b"synthetic")

    symlink = root / "link"
    symlink.symlink_to(source)
    with pytest.raises(ValueError, match="unsupported scratch entry"):
        private_scratch.scratch_digest(root)
    symlink.unlink()

    hardlink = root / "hardlink"
    os.link(source, hardlink)
    with pytest.raises(ValueError, match="unsupported scratch entry"):
        private_scratch.scratch_digest(root)
    hardlink.unlink()

    fifo = root / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="unsupported scratch entry"):
        private_scratch.scratch_digest(root)


def test_digest_fails_closed_on_truncated_read_without_leaking_paths(tmp_path, monkeypatch):
    root = tmp_path / "scratch"
    root.mkdir()
    (root / "payload").write_bytes(b"synthetic-private-data")
    real_read = os.read

    def truncate_read(_fd, _size):
        return b""

    monkeypatch.setattr(private_scratch.os, "read", truncate_read)
    with pytest.raises(ValueError, match="scratch tree changed during digest") as error:
        private_scratch.scratch_digest(root)
    assert str(root) not in str(error.value)
    monkeypatch.setattr(private_scratch.os, "read", real_read)
    assert private_scratch.scratch_digest(root) == private_scratch.scratch_digest(root)


def test_digest_detects_file_replaced_between_stat_and_open(tmp_path, monkeypatch):
    root = tmp_path / "scratch"
    root.mkdir()
    (root / "a-target").write_bytes(b"target")
    payload = root / "z-payload"
    payload.write_bytes(b"before")
    real_open = os.open

    def race_open(path, flags, mode=0o777, *, dir_fd=None):
        if path == "z-payload" and dir_fd is not None:
            os.unlink(path, dir_fd=dir_fd)
            os.symlink("a-target", path, dir_fd=dir_fd)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(private_scratch.os, "open", race_open)
    with pytest.raises(ValueError, match="scratch entry is unavailable") as error:
        private_scratch.scratch_digest(root)
    assert str(root) not in str(error.value)


@pytest.mark.parametrize("limit", ["MAX_DEPTH", "MAX_ENTRIES", "MAX_TOTAL_BYTES"])
def test_digest_rejects_configured_work_limits(tmp_path, monkeypatch, limit):
    root = tmp_path / "scratch"
    nested = root / "one"
    nested.mkdir(parents=True)
    (nested / "payload").write_bytes(b"1234")
    monkeypatch.setattr(private_scratch, limit, 0)
    with pytest.raises(ValueError, match="scratch tree exceeds configured limits"):
        private_scratch.scratch_digest(root)


def test_directory_enumeration_stops_at_entry_budget(tmp_path, monkeypatch):
    root = tmp_path / "scratch"
    root.mkdir()
    observed = []

    class FakeEntry:
        def __init__(self, name):
            self.name = name

    class FakeScanner:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def __iter__(self):
            for index in range(100_000):
                observed.append(index)
                yield FakeEntry(f"entry-{index}")

    monkeypatch.setattr(private_scratch, "MAX_ENTRIES", 2)
    monkeypatch.setattr(private_scratch.os, "scandir", lambda _fd: FakeScanner())
    with pytest.raises(ValueError, match="scratch tree exceeds configured limits"):
        private_scratch.scratch_digest(root)
    assert observed == [0, 1, 2]


def test_digest_rejects_missing_root(tmp_path):
    with pytest.raises(ValueError, match="scratch directory is unavailable"):
        private_scratch.scratch_digest(tmp_path / "missing")
