"""Confine the broker after its two finite sets of sockets exist.

Seccomp cannot inspect an address behind a pointer. The measured fixed
operations verify the Unix endpoint, DNS selection, hostname and TLS.
The kernel denies new sockets, ancillary FD transfer and disk writes.
"""
import ctypes
import errno
import os
import socket
import stat

from private_isolation import (
    IsolationError, _DENIED_SYSCALLS, _ScmpArgCmp, _add_rule, _disable_dumpable,
    _dumpable_state, _fd_target, _install_filter, _require_amd64,
    _require_child_identity, _require_no_swap, _restrict_process,
)

_SCMP_CMP_NE = 1
_SERVICE_DENIALS = tuple(x for x in _DENIED_SYSCALLS if x not in {"connect", "recvfrom", "sendto"})


def _policy(lib, ctx):
    _restrict_process(lib, ctx, _SERVICE_DENIALS)
    # write()/send() on connected streams are allowed. No addressed datagrams.
    _add_rule(lib, ctx, "sendto", (_ScmpArgCmp(4, _SCMP_CMP_NE, 0, 0),))


def _inventory(sockets):
    if (type(sockets) is not tuple or len(sockets) != 64
            or any(type(handle) is not socket.socket for handle in sockets)):
        raise IsolationError("unexpected broker sockets")
    fds = tuple(handle.fileno() for handle in sockets)
    if (len(set(fds)) != 64
            or any(type(fd) is not int or fd < 3 for fd in fds)):
        raise IsolationError("unexpected broker socket count")
    if (not all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0, 1))
            or _fd_target(2) != "/dev/null"):
        raise IsolationError("unexpected broker pipes")
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        if fd > 2 and fd not in fds and _fd_target(fd):
            raise IsolationError("unexpected broker descriptor")
    inventory = []
    for handle, fd in zip(sockets, fds, strict=True):
        if (handle.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                or handle.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) != handle.family
                or handle.family not in (socket.AF_INET, socket.AF_UNIX)
                or handle.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
                or handle.getsockname() != (
                    ("0.0.0.0", 0) if handle.family == socket.AF_INET else "")):
            raise IsolationError("unexpected broker socket state")
        try:
            handle.getpeername()
        except OSError as exc:
            if exc.errno != errno.ENOTCONN:
                raise
        else:
            raise IsolationError("broker already connected")
        inventory.append((handle.family, os.fstat(fd).st_ino))
    if (sum(item[0] == socket.AF_INET for item in inventory) != 32
            or len({item[1] for item in inventory}) != 64):
        raise IsolationError("unexpected broker socket inventory")
    return inventory


def install_service_policy(sockets):
    """No helper readiness signal before the kernel and actual denials agree."""
    _require_amd64()
    _require_child_identity()
    _require_no_swap()
    _disable_dumpable()
    before = _inventory(sockets)
    _install_filter(_policy)
    if _inventory(sockets) != before or _dumpable_state() != 0:
        raise IsolationError("broker state changed")
    libc = ctypes.CDLL(None, use_errno=True)
    for name, args in (("socket", (socket.AF_INET, socket.SOCK_STREAM, 0)),
                       ("socket", (socket.AF_UNIX, socket.SOCK_STREAM, 0)),
                       ("socketpair", (socket.AF_UNIX, socket.SOCK_STREAM, 0, None)),
                       ("sendto", (-1, None, 0, 0, 1, 0)),
                       ("sendmsg", (-1, None, 0)),
                       ("execve", (None, None, None)),
                       ("openat", (-100, b"/dev/null", os.O_WRONLY))):
        ctypes.set_errno(0)
        if getattr(libc, name)(*args) != -1 or ctypes.get_errno() != errno.EPERM:
            raise IsolationError("incomplete broker policy")
    # The syscall has no portable libc wrapper. Require the same kernel
    # refusal even when a general container policy blocks it separately.
    from private_isolation import _load_libseccomp, _resolve_syscall
    number = _resolve_syscall(_load_libseccomp(), "io_uring_setup")
    ctypes.set_errno(0)
    if number < 0 or libc.syscall(number, 0, None) != -1 or ctypes.get_errno() != errno.EPERM:
        raise IsolationError("incomplete broker policy")
