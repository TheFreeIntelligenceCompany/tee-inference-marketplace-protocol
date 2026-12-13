"""Read-only digest for one private order scratch tree."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
from typing import Any


MAX_DEPTH = 32
MAX_ENTRIES = 16_384
MAX_TOTAL_BYTES = 512 * 1024 * 1024
READ_BLOCK = 1024 * 1024


class _Budget:
    def __init__(self) -> None:
        self.entries = 0
        self.total_bytes = 0

    def add_entry(self) -> None:
        self.entries += 1
        if self.entries > MAX_ENTRIES:
            raise ValueError("scratch tree exceeds configured limits")

    def add_bytes(self, count: int) -> None:
        self.total_bytes += count
        if self.total_bytes > MAX_TOTAL_BYTES:
            raise ValueError("scratch tree exceeds configured limits")


def _signature(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        stat.S_IFMT(value.st_mode),
        stat.S_IMODE(value.st_mode),
        value.st_uid,
        value.st_gid,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _record(hasher: Any, kind: bytes, name: bytes, mode: int, size: int) -> None:
    hasher.update(kind)
    hasher.update(len(name).to_bytes(4, "big"))
    hasher.update(name)
    hasher.update(mode.to_bytes(4, "big"))
    hasher.update(size.to_bytes(8, "big"))


def _require_same_entry(parent_fd: int, name: str, expected: os.stat_result) -> None:
    try:
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        raise ValueError("scratch tree changed during digest") from None
    if _signature(current) != _signature(expected):
        raise ValueError("scratch tree changed during digest")


def _directory_names_limited(directory_fd: int, budget: _Budget) -> list[str]:
    remaining = MAX_ENTRIES - budget.entries
    names = []
    try:
        with os.scandir(directory_fd) as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names) > remaining:
                    raise ValueError("scratch tree exceeds configured limits")
    except ValueError:
        raise
    except (OSError, TypeError, NotImplementedError):
        raise ValueError("scratch entry is unavailable") from None
    try:
        return sorted(names, key=os.fsencode)
    except (TypeError, UnicodeError):
        raise ValueError("unsupported scratch entry") from None


def _walk(directory_fd: int, prefix: bytes, depth: int, hasher: Any, budget: _Budget) -> None:
    if depth > MAX_DEPTH:
        raise ValueError("scratch tree exceeds configured limits")
    try:
        before = os.fstat(directory_fd)
        if not stat.S_ISDIR(before.st_mode):
            raise ValueError("unsupported scratch entry")
    except ValueError:
        raise
    except (OSError, TypeError, NotImplementedError):
        raise ValueError("scratch entry is unavailable") from None
    ordered_names = _directory_names_limited(directory_fd, budget)

    for name in ordered_names:
        if not isinstance(name, str) or name in ("", ".", "..") or "/" in name or "\x00" in name:
            raise ValueError("unsupported scratch entry")
        name_bytes = os.fsencode(name)
        relative = name_bytes if not prefix else prefix + b"/" + name_bytes
        budget.add_entry()
        try:
            observed = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except OSError:
            raise ValueError("scratch entry is unavailable") from None

        mode = observed.st_mode
        if stat.S_ISDIR(mode):
            _record(hasher, b"D", relative, stat.S_IMODE(mode), 0)
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            try:
                child_fd = os.open(name, flags, dir_fd=directory_fd)
            except (OSError, TypeError, NotImplementedError):
                raise ValueError("scratch entry is unavailable") from None
            try:
                opened = os.fstat(child_fd)
                if _signature(opened) != _signature(observed):
                    raise ValueError("scratch tree changed during digest")
                _walk(child_fd, relative, depth + 1, hasher, budget)
                _require_same_entry(directory_fd, name, observed)
            finally:
                os.close(child_fd)
        elif stat.S_ISREG(mode):
            if observed.st_nlink != 1:
                raise ValueError("unsupported scratch entry")
            budget.add_bytes(observed.st_size)
            _record(hasher, b"F", relative, stat.S_IMODE(mode), observed.st_size)
            flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            if hasattr(os, "O_NONBLOCK"):
                flags |= os.O_NONBLOCK
            try:
                file_fd = os.open(name, flags, dir_fd=directory_fd)
            except (OSError, TypeError, NotImplementedError):
                raise ValueError("scratch entry is unavailable") from None
            try:
                opened = os.fstat(file_fd)
                if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                        or _signature(opened) != _signature(observed)):
                    raise ValueError("scratch tree changed during digest")
                read_count = 0
                while True:
                    try:
                        block = os.read(file_fd, READ_BLOCK)
                    except OSError:
                        raise ValueError("scratch entry is unavailable") from None
                    if not block:
                        break
                    read_count += len(block)
                    if read_count > observed.st_size:
                        raise ValueError("scratch tree changed during digest")
                    hasher.update(block)
                after = os.fstat(file_fd)
                if read_count != observed.st_size or _signature(after) != _signature(opened):
                    raise ValueError("scratch tree changed during digest")
                _require_same_entry(directory_fd, name, observed)
            finally:
                os.close(file_fd)
        else:
            raise ValueError("unsupported scratch entry")

    try:
        after = os.fstat(directory_fd)
    except OSError:
        raise ValueError("scratch tree changed during digest") from None
    if _signature(after) != _signature(before):
        raise ValueError("scratch tree changed during digest")


def scratch_digest(root: Path) -> bytes:
    """Return a stable SHA-256 digest of names, modes, empty dirs, and file bytes.

    Traversal uses directory-relative, no-follow opens and rejects links,
    hardlinked files, special entries, races, and work beyond fixed limits.
    Errors contain no path or file content.
    """
    try:
        path = Path(root)
    except (TypeError, ValueError, OSError):
        raise ValueError("scratch directory is unavailable") from None
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise ValueError("scratch directory is unavailable")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        root_fd = os.open(path, flags)
    except (OSError, TypeError, NotImplementedError):
        raise ValueError("scratch directory is unavailable") from None

    hasher = hashlib.sha256()
    budget = _Budget()
    hasher.update(b"TIMP-PRIVATE-SCRATCH-v1\0")
    try:
        root_status = os.fstat(root_fd)
        if not stat.S_ISDIR(root_status.st_mode):
            raise ValueError("scratch directory is unavailable")
        _record(hasher, b"D", b"", stat.S_IMODE(root_status.st_mode), 0)
        _walk(root_fd, b"", 0, hasher, budget)
        try:
            current_path = os.stat(path, follow_symlinks=False)
            current_fd = os.fstat(root_fd)
        except OSError:
            raise ValueError("scratch tree changed during digest") from None
        if _signature(current_path) != _signature(root_status) or _signature(current_fd) != _signature(root_status):
            raise ValueError("scratch tree changed during digest")
        return hasher.digest()
    except ValueError:
        raise
    except (OSError, TypeError, NotImplementedError, UnicodeError):
        raise ValueError("scratch tree changed during digest") from None
    finally:
        try:
            os.close(root_fd)
        except OSError:
            raise ValueError("scratch directory is unavailable") from None
