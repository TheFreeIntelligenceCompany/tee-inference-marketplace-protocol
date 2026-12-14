"""Read-only digest for one private order scratch tree."""

from __future__ import annotations

import ctypes
import hashlib
import os
from pathlib import Path
import stat
import sys
from typing import Any


MAX_DEPTH = 32
MAX_ENTRIES = 16_384
MAX_TOTAL_BYTES = 512 * 1024 * 1024
READ_BLOCK = 1024 * 1024

_IN_MODIFY = 0x00000002
_IN_ATTRIB = 0x00000004
_IN_CLOSE_WRITE = 0x00000008
_IN_MOVED_FROM = 0x00000040
_IN_MOVED_TO = 0x00000080
_IN_CREATE = 0x00000100
_IN_DELETE = 0x00000200
_IN_DELETE_SELF = 0x00000400
_IN_MOVE_SELF = 0x00000800
_IN_ONLYDIR = 0x01000000
_IN_DONT_FOLLOW = 0x02000000
_IN_MASK_CREATE = 0x10000000
_IN_MUTATIONS = (
    _IN_MODIFY | _IN_ATTRIB | _IN_CLOSE_WRITE | _IN_MOVED_FROM | _IN_MOVED_TO |
    _IN_CREATE | _IN_DELETE | _IN_DELETE_SELF | _IN_MOVE_SELF
)
_IN_EVENT_BUFFER = 64 * 1024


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


def _inotify_init() -> tuple[int, Any]:
    libc = ctypes.CDLL(None, use_errno=True)
    init = libc.inotify_init1
    add_watch = libc.inotify_add_watch
    init.argtypes = [ctypes.c_int]
    init.restype = ctypes.c_int
    add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    add_watch.restype = ctypes.c_int
    fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify initialization failed")
    return fd, add_watch


def _inotify_add_watch(fd: int, add_watch: Any, path: Path, flags: int) -> int:
    descriptor = add_watch(fd, os.fsencode(path), flags)
    if descriptor < 0:
        raise OSError(ctypes.get_errno(), "inotify watch setup failed")
    return descriptor


def _check_inotify_clean(fd: int) -> bool:
    try:
        data = os.read(fd, _IN_EVENT_BUFFER)
    except BlockingIOError:
        return True
    except OSError:
        raise ValueError("scratch mutation guard read failed") from None
    if data:
        raise ValueError("scratch mutation detected")
    raise ValueError("scratch mutation guard read failed")


class ScratchMutationGuard:
    """Fail-closed Linux inotify watches for one private scratch tree.

    Reads are not watched. Inotify does not report mmap/msync/munmap writes;
    the before/after digest remains necessary and cannot detect a transient
    mmap write that restores the original bytes before the final scan.
    """

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.fd = -1
        self.watch_descriptors: set[int] = set()
        self.failed = False

    def start(self) -> None:
        if not sys.platform.startswith("linux"):
            raise ValueError("scratch mutation guard is unavailable")
        if self.fd >= 0:
            raise ValueError("scratch mutation guard is already active")
        try:
            fd, add_watch = _inotify_init()
            self.fd = fd
            self._add_watch = add_watch
            root_status = os.stat(self.root, follow_symlinks=False)
            if not stat.S_ISDIR(root_status.st_mode):
                raise ValueError("unsupported scratch entry")
            self._watch(self.root, root_status, directory=True)
            budget = _Budget()
            self._watch_tree(self.root, depth=0, budget=budget)
            self.check_clean()
        except BaseException:
            try:
                self.close()
            except BaseException:
                raise ValueError("scratch guard cleanup failed") from None
            self.failed = True
            raise ValueError("scratch mutation guard setup failed") from None

    def _watch(self, path: Path, expected: os.stat_result, *, directory: bool) -> None:
        if self.fd < 0:
            raise ValueError("scratch mutation guard is unavailable")
        flags = _IN_MUTATIONS | _IN_DONT_FOLLOW | _IN_MASK_CREATE
        if directory:
            flags |= _IN_ONLYDIR
        descriptor = _inotify_add_watch(self.fd, self._add_watch, path, flags)
        if descriptor in self.watch_descriptors:
            raise ValueError("incomplete scratch watch set")
        self.watch_descriptors.add(descriptor)
        try:
            current = os.stat(path, follow_symlinks=False)
        except OSError:
            raise ValueError("scratch watch setup failed") from None
        if _signature(current) != _signature(expected):
            raise ValueError("scratch watch setup failed")

    def _watch_tree(self, directory: Path, *, depth: int, budget: _Budget) -> None:
        if depth > MAX_DEPTH:
            raise ValueError("scratch tree exceeds configured limits")
        try:
            directory_status = os.stat(directory, follow_symlinks=False)
            if not stat.S_ISDIR(directory_status.st_mode):
                raise ValueError("unsupported scratch entry")
            names = []
            with os.scandir(directory) as entries:
                for entry in entries:
                    names.append(entry.name)
                    if budget.entries + len(names) > MAX_ENTRIES:
                        raise ValueError("scratch tree exceeds configured limits")
            names.sort(key=os.fsencode)
        except ValueError:
            raise
        except (OSError, TypeError, NotImplementedError, UnicodeError):
            raise ValueError("scratch watch setup failed") from None

        for name in names:
            if not isinstance(name, str) or name in ("", ".", "..") or "/" in name or "\x00" in name:
                raise ValueError("unsupported scratch entry")
            budget.add_entry()
            path = directory / name
            try:
                observed = os.stat(path, follow_symlinks=False)
            except OSError:
                raise ValueError("scratch watch setup failed") from None
            if stat.S_ISDIR(observed.st_mode):
                self._watch(path, observed, directory=True)
                self._watch_tree(path, depth=depth + 1, budget=budget)
            elif stat.S_ISREG(observed.st_mode):
                if observed.st_nlink != 1:
                    raise ValueError("unsupported scratch entry")
                budget.add_bytes(observed.st_size)
                self._watch(path, observed, directory=False)
            else:
                raise ValueError("unsupported scratch entry")

    def check_clean(self) -> None:
        if self.failed or self.fd < 0:
            raise ValueError("scratch mutation guard is unavailable")
        try:
            _check_inotify_clean(self.fd)
        except BaseException:
            self.failed = True
            raise

    def close(self) -> None:
        if self.fd < 0:
            return
        fd, self.fd = self.fd, -1
        try:
            os.close(fd)
        except OSError:
            self.failed = True
            raise ValueError("scratch guard cleanup failed") from None


class TmpEntryMutationGuard:
    """Watch direct entries in one temporary root without traversing it."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.fd = -1
        self.root_fd = -1
        self.watch_descriptor = -1
        self.root_signature: tuple[int, ...] | None = None
        self.failed = False

    def start(self) -> None:
        if not sys.platform.startswith("linux"):
            raise ValueError("scratch mutation guard is unavailable")
        if self.fd >= 0 or self.root_fd >= 0:
            raise ValueError("scratch mutation guard is already active")
        try:
            if not self.root.is_absolute():
                raise ValueError("unsupported scratch root")
            root_status = os.stat(self.root, follow_symlinks=False)
            if not stat.S_ISDIR(root_status.st_mode):
                raise ValueError("unsupported scratch root")
            root_fd = os.open(
                self.root,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            )
            self.root_fd = root_fd
            opened = os.fstat(root_fd)
            if _signature(opened) != _signature(root_status):
                raise ValueError("scratch root changed during setup")

            fd, add_watch = _inotify_init()
            self.fd = fd
            self.watch_descriptor = _inotify_add_watch(
                fd, add_watch, self.root,
                _IN_MUTATIONS | _IN_ONLYDIR | _IN_DONT_FOLLOW | _IN_MASK_CREATE,
            )
            self.root_signature = _signature(opened)
            self._verify_root()
            self.check_clean()
        except BaseException:
            try:
                self.close()
            except BaseException:
                self.failed = True
                raise ValueError("scratch guard cleanup failed") from None
            self.failed = True
            raise ValueError("scratch mutation guard setup failed") from None

    def _verify_root(self) -> None:
        if self.root_fd < 0 or self.root_signature is None:
            raise ValueError("scratch mutation guard is unavailable")
        try:
            current_path = os.stat(self.root, follow_symlinks=False)
            current_fd = os.fstat(self.root_fd)
        except OSError:
            raise ValueError("scratch root changed") from None
        if (_signature(current_path) != self.root_signature
                or _signature(current_fd) != self.root_signature):
            raise ValueError("scratch root changed")

    def check_clean(self) -> None:
        if self.failed or self.fd < 0 or self.root_fd < 0:
            raise ValueError("scratch mutation guard is unavailable")
        try:
            self._verify_root()
        except BaseException:
            self.failed = True
            raise ValueError("scratch mutation detected") from None
        try:
            clean = _check_inotify_clean(self.fd)
        except BaseException:
            self.failed = True
            raise
        if clean:
            try:
                self._verify_root()
            except BaseException:
                self.failed = True
                raise ValueError("scratch mutation detected") from None

    def close(self) -> None:
        descriptors = (self.fd, self.root_fd)
        self.fd = -1
        self.root_fd = -1
        self.watch_descriptor = -1
        self.root_signature = None
        failed = False
        for descriptor in descriptors:
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    failed = True
        if failed:
            self.failed = True
            raise ValueError("scratch guard cleanup failed") from None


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
