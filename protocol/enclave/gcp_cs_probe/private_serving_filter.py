"""Measured kernel egress policy for the serving controller."""

from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path
import socket
import stat
import threading
from typing import Any

import private_isolation


SCMP_CMP_NE = 1
SCMP_CMP_GE = 5
SOCK_TYPE_MASK = 0xF
_ROUTE_ADDRESS_SIZE = 12  # sizeof(struct sockaddr_nl) on Linux
_INTERFACE_QUERY_SIZE = 20  # glibc getifaddrs: nlmsghdr + padded rtgenmsg


class ServingPolicyError(RuntimeError):
    """A fixed-message fail-closed serving-policy error."""


_attempt_lock = threading.Lock()
_attempted_pid: int | None = None


def _require_syscall(library: Any, name: str) -> int:
    number = library.seccomp_syscall_resolve_name(name.encode("ascii"))
    if number < 0:
        raise ServingPolicyError("pinned libseccomp cannot resolve a serving-policy syscall")
    return number


def _rule(library: Any, context: Any, name: str, comparisons=()) -> None:
    private_isolation._add_rule(library, context, name, tuple(comparisons),
                                private_isolation.SCMP_ACT_ERRNO | errno.EPERM)


def _equal(argument: int, value: int):
    return private_isolation._ScmpArgCmp(argument, private_isolation.SCMP_CMP_EQ, value, 0)


def _not_equal(argument: int, value: int):
    return private_isolation._ScmpArgCmp(argument, SCMP_CMP_NE, value, 0)


def _greater_equal(argument: int, value: int):
    return private_isolation._ScmpArgCmp(argument, SCMP_CMP_GE, value, 0)


def _masked_equal(argument: int, mask: int, value: int):
    return private_isolation._ScmpArgCmp(
        argument, private_isolation.SCMP_CMP_MASKED_EQ, mask, value,
    )


def _build_serving_filter(library: Any, context: Any) -> None:
    """Allow the TCP listeners, CUDA UVM listener and local interface lookup."""
    allowed_kinds = {
        socket.AF_INET: {socket.SOCK_STREAM},
        socket.AF_INET6: {socket.SOCK_STREAM},
        socket.AF_UNIX: {socket.SOCK_STREAM, socket.SOCK_SEQPACKET},
        socket.AF_NETLINK: {socket.SOCK_RAW},
    }
    highest = max(allowed_kinds)
    for family in range(highest + 1):
        if family not in allowed_kinds:
            _rule(library, context, "socket", (_equal(0, family),))
            continue
        for kind in range(SOCK_TYPE_MASK + 1):
            if kind not in allowed_kinds[family]:
                _rule(library, context, "socket", (
                    _equal(0, family), _masked_equal(1, SOCK_TYPE_MASK, kind),
                ))
        if family in (socket.AF_INET, socket.AF_INET6):
            for protocol in range(1, socket.IPPROTO_TCP):
                _rule(library, context, "socket", (_equal(0, family), _equal(2, protocol)))
            _rule(library, context, "socket", (
                _equal(0, family), _greater_equal(2, socket.IPPROTO_TCP + 1),
            ))
        else:
            # AF_UNIX default and NETLINK_ROUTE both have protocol 0.
            _rule(library, context, "socket", (_equal(0, family), _not_equal(2, 0)))
    _rule(library, context, "socket", (_greater_equal(0, highest + 1),))

    for name in (
        "connect", "socketpair", "sendmsg", "sendmmsg",
        "io_uring_setup", "io_uring_enter", "io_uring_register",
    ):
        _rule(library, context, name)
    # Keep send() on accepted streams. Gloo calls getifaddrs() even for
    # loopback. Allow only the scalar shape of its local Linux netlink query.
    # Seccomp cannot check the address or payload behind a pointer. This
    # exception is unavailable after the child installs its pre-key filter.
    _rule(library, context, "sendto", (_equal(4, 0), _not_equal(5, 0)))
    for index, value in ((2, _INTERFACE_QUERY_SIZE), (3, 0), (5, _ROUTE_ADDRESS_SIZE)):
        _rule(library, context, "sendto", (_not_equal(4, 0), _not_equal(index, value)))
    _rule(library, context, "sendto", (_masked_equal(3, 0x20000000, 0x20000000),))


def _listener_identity(listener: socket.socket) -> tuple[int, int, int]:
    try:
        fd = listener.fileno()
        info = os.fstat(fd)
    except (OSError, ValueError, AttributeError):
        raise ServingPolicyError("serving listener is unavailable") from None
    if fd < 0 or not stat.S_ISSOCK(info.st_mode):
        raise ServingPolicyError("serving listener is unavailable")
    return fd, info.st_dev, info.st_ino


def _validate_listener(listener: socket.socket) -> None:
    """Require the one bound, non-listening IPv4 TCP socket for the public server."""
    try:
        if (not isinstance(listener, socket.socket)
                or listener.family != socket.AF_INET
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                or getattr(listener, "proto", 0) not in (0, socket.IPPROTO_TCP)
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0):
            raise ServingPolicyError("serving listener is not the required bound TCP socket")
        address = listener.getsockname()
        if address != ("0.0.0.0", 22):
            raise ServingPolicyError("serving listener is not the required bound TCP socket")
    except (OSError, ValueError, AttributeError):
        raise ServingPolicyError("serving listener is not the required bound TCP socket") from None
    _listener_identity(listener)


def _audit_only_listener(listener: socket.socket) -> tuple[int, int, int]:
    expected = _listener_identity(listener)
    try:
        descriptors = tuple(int(name) for name in os.listdir("/proc/self/fd") if name.isdecimal())
        sockets = []
        for fd in descriptors:
            try:
                info = os.fstat(fd)
            except OSError as exc:
                if exc.errno == errno.EBADF:
                    continue
                raise
            if stat.S_ISSOCK(info.st_mode):
                sockets.append((fd, info.st_dev, info.st_ino))
    except OSError:
        raise ServingPolicyError("cannot audit serving descriptors") from None
    if sockets != [expected]:
        raise ServingPolicyError("serving process inherited an unexpected socket")
    return expected


def _expect_errno(library: Any, syscall: int, arguments: tuple[Any, ...],
                  *, message: str) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    result = libc.syscall(syscall, *arguments)
    if result != -1 or ctypes.get_errno() != errno.EPERM:
        raise ServingPolicyError(message)


def _self_check(library: Any) -> None:
    """Prove the loaded kernel filter rejects egress and disallowed sockets."""
    names = (
        "socket", "connect", "sendto", "sendmsg", "sendmmsg",
        "io_uring_setup", "io_uring_enter", "io_uring_register",
    )
    calls = {name: _require_syscall(library, name) for name in names}
    no_address = ctypes.c_void_p()
    addressed = ctypes.create_string_buffer(16)
    checks = (
        ("socket", calls["socket"], (socket.AF_INET, socket.SOCK_DGRAM, 0)),
        ("socket", calls["socket"], (socket.AF_INET6, socket.SOCK_DGRAM, 0)),
        ("socket", calls["socket"], (socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_USERSOCK)),
        ("socket", calls["socket"], (socket.AF_NETLINK, socket.SOCK_DGRAM, 0)),
        ("socket", calls["socket"], (socket.AF_UNIX, socket.SOCK_DGRAM, 0)),
        ("socket", calls["socket"], (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_UDP)),
        ("connect", calls["connect"], (-1, ctypes.cast(addressed, ctypes.c_void_p), 16)),
        ("sendto", calls["sendto"], (-1, no_address, 0, 0,
                                      ctypes.cast(addressed, ctypes.c_void_p), 16)),
        ("sendto", calls["sendto"], (-1, no_address, 20, 0,
                                      ctypes.cast(addressed, ctypes.c_void_p), 16)),
        ("sendto", calls["sendto"], (-1, no_address, 20, 1,
                                      ctypes.cast(addressed, ctypes.c_void_p), 12)),
        ("sendto", calls["sendto"], (-1, no_address, 21, 0,
                                      ctypes.cast(addressed, ctypes.c_void_p), 12)),
        ("sendmsg", calls["sendmsg"], (-1, no_address, 0)),
        ("sendmmsg", calls["sendmmsg"], (-1, no_address, 0, 0)),
        ("io_uring_setup", calls["io_uring_setup"], (1, no_address)),
        ("io_uring_enter", calls["io_uring_enter"], (-1, 0, 0, 0, no_address, 0)),
        ("io_uring_register", calls["io_uring_register"], (-1, 0, no_address, 0)),
    )
    for name, syscall, arguments in checks:
        _expect_errno(library, syscall, arguments,
                      message=f"kernel allowed a forbidden {name} operation")


def _install_filter() -> None:
    """Install the same pinned, synchronized libseccomp filter used by the child."""
    private_isolation._install_filter(_build_serving_filter)


def _require_no_capabilities() -> None:
    # Interface discovery needs local route queries. Require that the worker
    # has no effective, permitted or ambient capabilities, including NET_ADMIN.
    required = {"CapEff", "CapPrm", "CapAmb"}
    try:
        for row in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
            name, _, value = row.partition(":")
            if name in {"CapEff", "CapPrm", "CapAmb"}:
                if name not in required or value.strip() != "0000000000000000":
                    raise ServingPolicyError("serving capability check failed")
                required.remove(name)
    except (OSError, UnicodeError):
        raise ServingPolicyError("serving capability check failed") from None
    if required:
        raise ServingPolicyError("serving capability check failed")


def _require_dropped_ids() -> None:
    _require_no_capabilities()
    try:
        if os.getresuid() != (private_isolation.INFERENCE_UID,) * 3:
            raise ServingPolicyError("serving process identity is not permanently dropped")
        if os.getresgid() != (private_isolation.INFERENCE_GID,) * 3:
            raise ServingPolicyError("serving process identity is not permanently dropped")
    except (OSError, AttributeError):
        raise ServingPolicyError("cannot verify serving process identity") from None


def _install_policy(listener: socket.socket) -> None:
    global _attempted_pid
    private_isolation._require_amd64()
    with _attempt_lock:
        if _attempted_pid == os.getpid():
            raise ServingPolicyError("serving policy installation was already attempted")
        _attempted_pid = os.getpid()

    _validate_listener(listener)
    private_isolation._require_no_swap()
    private_isolation._require_child_identity()
    _require_dropped_ids()
    before = _audit_only_listener(listener)

    library = private_isolation._load_libseccomp()
    _install_filter()
    after = _audit_only_listener(listener)
    if after != before:
        raise ServingPolicyError("serving listener changed during policy installation")
    private_isolation._require_child_identity()
    _require_dropped_ids()
    _self_check(library)


def install_serving_policy(listener: socket.socket) -> None:
    """Install after staging and privilege drop, before listen or CUDA warmup."""
    _install_policy(listener)


__all__ = ["ServingPolicyError", "install_serving_policy"]
