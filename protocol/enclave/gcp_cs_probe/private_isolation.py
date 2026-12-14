"""Install irreversible syscall restrictions in the warmed inference child.

The caller must isolate the child process before secrets are loaded. This
policy blocks new sockets, process execution, asynchronous I/O bypasses, and
filesystem mutation syscalls. It leaves ordinary reads, writes to inherited
pipes, and GPU ``ioctl`` calls available. It is defense in depth; the measured
container and host network policy remain part of the trust boundary.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import mmap
import os
from pathlib import Path
import platform
import re
import resource
import socket
import stat
import sys
from typing import Any


LIBSECCOMP_PATH = "/opt/timp/libseccomp.so.2"
INFERENCE_UID = 10001
INFERENCE_GID = 10001
SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO = 0x00050000
SCMP_FLTATR_CTL_NNP = 3
SCMP_FLTATR_CTL_TSYNC = 4
SCMP_CMP_EQ = 4
SCMP_CMP_MASKED_EQ = 7
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39
PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4
CLONE_THREAD = 0x00010000
CLONE_PARENT = 0x00008000
PR_SET_CHILD_SUBREAPER = 36
PR_GET_CHILD_SUBREAPER = 37
WAIT_ALL_CHILDREN = 0x40000000  # Linux __WALL, including clone children

_DENIED_SYSCALLS = (
    # No socket creation, connection, or outbound datagram/message APIs.
    "socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
    "sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg", "recvmmsg", "setsockopt",
    # No child process, replacement image, or alternate asynchronous syscall path.
    "execve", "execveat", "fork", "vfork",
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    # No process inspection or kernel interfaces used for debugging/evasion.
    "ptrace", "process_vm_readv", "process_vm_writev", "process_madvise",
    "pidfd_getfd", "perf_event_open", "bpf", "userfaultfd",
    # No write-capable opens that cannot be classified from a path string safely.
    "creat", "openat2", "open_by_handle_at",
    # File, directory, mount, metadata, and anonymous-file mutation.
    "unlink", "unlinkat", "rename", "renameat", "renameat2",
    "mkdir", "mkdirat", "rmdir", "link", "linkat", "symlink", "symlinkat",
    "mknod", "mknodat", "truncate", "ftruncate", "fallocate",
    "chmod", "fchmod", "fchmodat", "fchmodat2",
    "chown", "fchown", "lchown", "fchownat",
    "utime", "utimes", "futimesat", "utimensat",
    "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr",
    "mount", "umount2", "pivot_root", "chroot", "open_tree", "move_mount",
    "fsopen", "fsconfig", "fsmount", "mount_setattr", "memfd_create",
)

_OPEN_FLAG_SYSCALLS = (("open", 1), ("openat", 2))
_WRITE_OPEN_FLAGS = tuple(
    flag for flag in (
        os.O_CREAT,
        os.O_TRUNC,
        os.O_APPEND,
        getattr(os, "O_TMPFILE", 0),
    ) if flag
)
_SOCKET_DEVICE_RE = re.compile(r"^/dev/nvidia(?:[0-9]+|ctl|-uvm(?:-tools)?)$")
_SWAP_HEADER = ("Filename", "Type", "Size", "Used", "Priority")


class IsolationError(RuntimeError):
    """A fixed-message fail-closed isolation error."""


class _ScmpArgCmp(ctypes.Structure):
    _fields_ = [
        ("arg", ctypes.c_uint),
        ("op", ctypes.c_int),
        ("datum_a", ctypes.c_uint64),
        ("datum_b", ctypes.c_uint64),
    ]


def _require_amd64() -> None:
    if os.name != "posix" or platform.system() != "Linux" or platform.machine() not in {"x86_64", "amd64"}:
        raise IsolationError("inference isolation requires Linux AMD64")


def _proc_status() -> dict[str, str]:
    try:
        values: dict[str, str] = {}
        for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
            if line.startswith(("NoNewPrivs:", "Seccomp:")):
                key, value = line.split(":", 1)
                values[key] = value.strip()
        return values
    except (OSError, UnicodeError):
        raise IsolationError("cannot inspect process security state") from None


def _require_child_identity() -> None:
    if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (
        INFERENCE_UID, INFERENCE_UID, INFERENCE_GID, INFERENCE_GID
    ):
        raise IsolationError("inference child identity is not permanently dropped")
    try:
        groups = set(os.getgroups())
        allowed_groups = {INFERENCE_GID}
        try:
            import grp
            allowed_groups.add(grp.getgrnam("video").gr_gid)
        except (ImportError, KeyError):
            pass
        if not groups <= allowed_groups:
            raise IsolationError("inference child retains unapproved supplementary groups")
        soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    except (OSError, ValueError):
        raise IsolationError("cannot verify inference child limits") from None
    if soft != 0 or hard != 0:
        raise IsolationError("inference child core dumps are not disabled")
    if _proc_status().get("NoNewPrivs") != "1":
        raise IsolationError("inference child no_new_privs is not set")


def _require_no_swap() -> None:
    """Require a readable, well-formed /proc/swaps table with no active rows."""
    try:
        lines = Path("/proc/swaps").read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError):
        raise IsolationError("cannot verify inference child swap status") from None
    if not lines or tuple(lines[0].split()) != _SWAP_HEADER or len(lines) != 1:
        raise IsolationError("inference child requires swap to be disabled")


def _dumpable_state() -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    value = libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)
    if value not in (0, 1):
        raise IsolationError("cannot verify inference child dumpability")
    return value


def _disable_dumpable() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise IsolationError("cannot disable inference child dumpability")
    if _dumpable_state() != 0:
        raise IsolationError("inference child remains dumpable")


def _fd_target(fd: int) -> str:
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except FileNotFoundError:
        return ""
    except OSError:
        raise IsolationError("cannot inspect inherited file descriptors") from None


SOCKET_FAILURES = frozenset({
    "socket_local_pair", "socket_local_named", "socket_local_unconnected",
    "socket_inet_listener", "socket_inet_unconnected", "socket_inet_connected",
    "socket_netlink", "socket_other",
})


_PHASES = ("entry", "torch", "cuda", "runtime", "rank", "engine", "warmup")
_first_seen: dict[tuple[int, int], str] = {}


def note_sockets(phase: str) -> None:
    """Keep only local inode identities for pre-key diagnostics in this child."""
    if phase not in _PHASES:
        raise ValueError("unknown setup phase")
    if sys.platform != "linux":
        return
    for name in os.listdir("/proc/self/fd"):
        try:
            info = os.fstat(int(name))
        except OSError as exc:
            if exc.errno == errno.EBADF:
                continue
            raise
        if stat.S_ISSOCK(info.st_mode):
            _first_seen.setdefault((info.st_dev, info.st_ino), phase)


SOCKET_FAILURES = SOCKET_FAILURES | frozenset(
    phase + "_" + kind for phase in _PHASES for kind in SOCKET_FAILURES
)


def socket_kind(fd: int) -> str:
    """Classify an already rejected handle. Never reveal an endpoint."""
    try:
        handle = socket.socket(fileno=fd)
        try:
            local = handle.family == socket.AF_UNIX
            if not local and handle.family not in (socket.AF_INET, socket.AF_INET6):
                return ("socket_netlink" if handle.family == getattr(socket, "AF_NETLINK", -1)
                        else "socket_other")
            if not local and handle.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
                return "socket_inet_listener"
            try:
                peer = handle.getpeername()
            except OSError as exc:
                if exc.errno != errno.ENOTCONN:
                    raise
                return "socket_local_unconnected" if local else "socket_inet_unconnected"
            if local:
                return "socket_local_named" if peer or handle.getsockname() else "socket_local_pair"
            return "socket_inet_connected"
        finally:
            handle.detach()
    except (ValueError, OSError):
        return "socket_other"


_early_pid = None


def _cuda_listener(fd: int, phase: str | None) -> bool:
    """Identify the one local UVM listener, never a connected peer."""
    if _early_pid != os.getpid() or phase != "cuda" or os.get_inheritable(fd):
        return False
    handle = socket.socket(fileno=fd)
    try:
        if (handle.family != socket.AF_UNIX or handle.type != socket.SOCK_SEQPACKET
                or handle.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
            return False
        ns = os.stat("/proc/self/ns/pid").st_ino
        expected = f"\0cuda-uvmfd-{ns}-{os.getpid()}".encode("ascii")
        if handle.getsockname() not in (expected, expected + b"\0"):
            return False
        try:
            handle.getpeername()
        except OSError as exc:
            return exc.errno == errno.ENOTCONN
        return False
    finally:
        handle.detach()


def _audit_inherited_fds() -> tuple[int, int, int] | None:
    """Reject network sockets and writable persistent descriptors before filtering."""
    if any(_fd_target(fd) != "/dev/null" for fd in (0, 1, 2)):
        raise IsolationError("inference child standard descriptors must use /dev/null")
    try:
        descriptors = sorted(int(name) for name in os.listdir("/proc/self/fd") if name.isdecimal())
    except OSError:
        raise IsolationError("cannot enumerate inherited file descriptors") from None
    listener = None
    for fd in descriptors:
        try:
            mode = os.fstat(fd).st_mode
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                continue
            raise IsolationError("cannot inspect inherited file descriptors") from None
        if stat.S_ISSOCK(mode):
            info = os.fstat(fd)
            phase = _first_seen.get((info.st_dev, info.st_ino))
            if listener is None and _cuda_listener(fd, phase):
                listener = (fd, info.st_dev, info.st_ino)
                continue
            kind = socket_kind(fd)
            raise IsolationError(phase + "_" + kind if phase else kind)
        target = _fd_target(fd)
        if target.startswith("/dev/net/"):
            raise IsolationError("inference child inherited a network tunnel descriptor")
        access = flags & os.O_ACCMODE
        if stat.S_ISREG(mode) and access != os.O_RDONLY and not target.startswith(("/memfd:", "memfd:")):
            raise IsolationError("inference child inherited a writable regular file")
        if stat.S_ISBLK(mode):
            raise IsolationError("inference child inherited a block device descriptor")
        if stat.S_ISCHR(mode) and access != os.O_RDONLY:
            if target != "/dev/null" and not _SOCKET_DEVICE_RE.fullmatch(target):
                raise IsolationError("inference child inherited a writable non-GPU device")

    return listener


MAPPING_FAILURES = frozenset({
    "mapping_anonymous_mismatch", "mapping_shm", "mapping_shm_deleted",
    "mapping_device", "mapping_cache", "mapping_file", "mapping_deleted",
})


def _mapping_denial(path: str) -> str:
    if path == "/dev/zero (deleted)":
        return "mapping_anonymous_mismatch"
    if path.startswith("/dev/shm/"):
        return "mapping_shm_deleted" if path.endswith(" (deleted)") else "mapping_shm"
    if path.startswith("/dev/"):
        return "mapping_device"
    if path.startswith("/tmp/"):
        return "mapping_cache"
    return "mapping_deleted" if path.endswith(" (deleted)") else "mapping_file"


def _anonymous_shmem_device() -> str:
    # Identify the kernel's internal shmem mount using a fresh anonymous
    # reference page. A writable filesystem path with a similar name is not
    # an anonymous mapping. Never rely on a fixed kernel device number.
    with mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_ANONYMOUS | mmap.MAP_SHARED) as page:
        address = ctypes.addressof(ctypes.c_char.from_buffer(page))
        for line in Path("/proc/self/maps").read_text(encoding="utf-8").splitlines():
            parts = line.split(maxsplit=5)
            low, high = (int(value, 16) for value in parts[0].split("-"))
            if low <= address < high:
                if (len(parts) == 6 and parts[5] == "/dev/zero (deleted)"
                        and parts[1] == "rw-s" and parts[3].startswith("00:")
                        and int(parts[4]) > 0):
                    return parts[3]
                break
    raise IsolationError("mapping_anonymous_mismatch")


def _audit_shared_file_mappings() -> None:
    """Reject already-open writable shared file mappings before TSYNC."""
    try:
        lines = Path("/proc/self/maps").read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        raise IsolationError("cannot inspect inherited memory mappings") from None
    anonymous_device = None
    for line in lines:
        fields = line.split(maxsplit=5)
        if len(fields) < 5 or "w" not in fields[1] or not fields[1].endswith("s"):
            continue
        pathname = fields[5] if len(fields) == 6 else ""
        if not pathname.startswith("/"):
            continue
        if pathname.startswith(("/dev/nvidia", "/memfd:")) or pathname == "/dev/null":
            continue
        if pathname == "/dev/zero (deleted)" and fields[1] == "rw-s" and int(fields[4]) > 0:
            if anonymous_device is None:
                anonymous_device = _anonymous_shmem_device()
            if fields[3] == anonymous_device:
                continue
        raise IsolationError(_mapping_denial(pathname))


def _load_libseccomp() -> Any:
    try:
        library = ctypes.CDLL(LIBSECCOMP_PATH, use_errno=True)
    except OSError:
        raise IsolationError("pinned libseccomp runtime is unavailable") from None
    library.seccomp_init.argtypes = [ctypes.c_uint32]
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_release.argtypes = [ctypes.c_void_p]
    library.seccomp_release.restype = None
    library.seccomp_attr_set.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint32]
    library.seccomp_attr_set.restype = ctypes.c_int
    library.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    library.seccomp_syscall_resolve_name.restype = ctypes.c_int
    library.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint,
        ctypes.POINTER(_ScmpArgCmp),
    ]
    library.seccomp_rule_add_array.restype = ctypes.c_int
    library.seccomp_load.argtypes = [ctypes.c_void_p]
    library.seccomp_load.restype = ctypes.c_int
    return library


def _resolve_syscall(library: Any, name: str) -> int:
    number = library.seccomp_syscall_resolve_name(name.encode("ascii"))
    if number < 0:
        # ARM64 has no fork/vfork syscalls; the constrained clone rule is the
        # process-creation barrier there. AMD64 resolves these aliases directly.
        if name in {"fork", "vfork"}:
            return -1
        raise IsolationError(f"pinned libseccomp cannot resolve required syscall {name}")
    return number


def _add_rule(library: Any, context: Any, name: str, comparisons: tuple[_ScmpArgCmp, ...] = (),
              action: int | None = None) -> None:
    syscall = _resolve_syscall(library, name)
    if syscall < 0:
        return
    comparison_array = (_ScmpArgCmp * len(comparisons))(*comparisons) if comparisons else None
    result = library.seccomp_rule_add_array(
        context,
        SCMP_ACT_ERRNO | errno.EPERM if action is None else action,
        syscall,
        len(comparisons),
        comparison_array,
    )
    if result < 0:
        raise IsolationError("pinned libseccomp rejected the isolation policy")


def _masked_eq(argument: int, mask: int, value: int) -> _ScmpArgCmp:
    return _ScmpArgCmp(argument, SCMP_CMP_MASKED_EQ, mask, value)


def _build_filter(library: Any, context: Any) -> None:
    _restrict_process(library, context, _DENIED_SYSCALLS)


def _restrict_process(library: Any, context: Any, denied: tuple[str, ...]) -> None:
    """Apply common filesystem and process controls plus a role's syscall denials."""
    for name in denied:
        _add_rule(library, context, name, action=SCMP_ACT_ERRNO | errno.EPERM)

    # open/openat remain available for Python imports and read-only model files.
    # Deny write access modes and every creation/truncation flag by argument.
    for name, flag_argument in _OPEN_FLAG_SYSCALLS:
        for access_mode in (os.O_WRONLY, os.O_RDWR):
            _add_rule(library, context, name, (_masked_eq(flag_argument, os.O_ACCMODE, access_mode),))
        for flag in _WRITE_OPEN_FLAGS:
            _add_rule(library, context, name, (_masked_eq(flag_argument, flag, flag),))

    # openat2 cannot be safely classified without dereferencing userspace memory.
    # clone3 gets ENOSYS so runtimes fall back to clone, which is constrained below.
    _add_rule(library, context, "clone", (_masked_eq(0, CLONE_THREAD, 0),))
    _add_rule(library, context, "clone3", action=SCMP_ACT_ERRNO | errno.ENOSYS)
    _add_rule(library, context, "prctl", (_masked_eq(0, 0xFFFFFFFF, PR_SET_DUMPABLE),))


def _deny_accept(library: Any, context: Any) -> None:
    for name in ("accept", "accept4", "io_uring_setup", "io_uring_enter", "io_uring_register"):
        _add_rule(library, context, name)
    _add_rule(library, context, "prctl", (_masked_eq(0, 0xFFFFFFFF, PR_SET_CHILD_SUBREAPER),))
    # vLLM inspects models in a short-lived subprocess. Disallow helpers
    # that would be parented outside the monitored process tree.
    _add_rule(library, context, "clone", (_masked_eq(0, CLONE_PARENT, CLONE_PARENT),))
    _add_rule(library, context, "clone3", action=SCMP_ACT_ERRNO | errno.ENOSYS)


def _require_no_helpers() -> None:
    state = ctypes.c_int()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(state), 0, 0, 0) or state.value != 1:
        raise IsolationError("cannot verify setup process supervision")
    try:
        os.waitpid(-1, os.WNOHANG | WAIT_ALL_CHILDREN)
    except ChildProcessError as exc:
        if exc.errno == errno.ECHILD:
            return
    # A zero result means a live helper. A pid means an unreaped helper.
    raise IsolationError("setup process remains after isolation")


def before_warmup() -> None:
    """Block accepting peers on all threads before CUDA creates its listener."""
    global _early_pid
    _require_amd64()
    _require_child_identity()
    if _early_pid is not None:
        raise IsolationError("initial isolation already attempted")
    _audit_inherited_fds()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise IsolationError("cannot supervise setup processes")
    _require_no_helpers()
    _install_filter(_deny_accept)
    # A bad descriptor normally gives EBADF. Require the earlier kernel denial.
    for name in ("accept", "accept4"):
        ctypes.set_errno(0)
        if getattr(libc, name)(-1, None, None, 0) != -1 or ctypes.get_errno() != errno.EPERM:
            raise IsolationError("kernel allowed accept before warmup")
    _early_pid = os.getpid()


def _install_filter(build=_build_filter) -> None:
    library = _load_libseccomp()
    context = library.seccomp_init(SCMP_ACT_ALLOW)
    if not context:
        raise IsolationError("pinned libseccomp could not create a filter")
    loaded = False
    try:
        if library.seccomp_attr_set(context, SCMP_FLTATR_CTL_TSYNC, 1) < 0:
            raise IsolationError("pinned libseccomp lacks thread synchronization")
        if library.seccomp_attr_set(context, SCMP_FLTATR_CTL_NNP, 0) < 0:
            raise IsolationError("pinned libseccomp cannot preserve no_new_privs")
        build(library, context)
        if library.seccomp_load(context) < 0:
            raise IsolationError("kernel rejected the synchronized isolation filter")
        loaded = True
    finally:
        library.seccomp_release(context)
    if not loaded or _proc_status().get("Seccomp") != "2":
        raise IsolationError("synchronized isolation filter is not active")
    try:
        task_ids = tuple(Path("/proc/self/task").iterdir())
        for task in task_ids:
            values = {}
            for line in (task / "status").read_text(encoding="ascii").splitlines():
                if line.startswith("Seccomp:"):
                    key, value = line.split(":", 1)
                    values[key] = value.strip()
            if values.get("Seccomp") != "2":
                raise IsolationError("isolation filter did not reach every inference thread")
    except (OSError, UnicodeError):
        raise IsolationError("cannot verify thread filter synchronization") from None


def install() -> None:
    """Install a process-wide, thread-synchronized isolation filter.

    Call after vLLM warmup and before loading any buyer or workload secrets.
    A failure is fatal: this function never falls back to partial isolation.
    """
    _require_amd64()
    _require_no_swap()
    _require_child_identity()
    _disable_dumpable()
    listener = _audit_inherited_fds()
    _audit_shared_file_mappings()
    _install_filter()
    if _dumpable_state() != 0:
        raise IsolationError("inference child became dumpable during confinement")
    if _early_pid is not None:
        _require_no_helpers()
    # A racing thread may have opened a descriptor immediately before TSYNC.
    # Re-audit after the filter is active; failure leaves the filter in place.
    if _audit_inherited_fds() != listener:
        raise IsolationError("CUDA listener changed during confinement")
    _audit_shared_file_mappings()


__all__ = ["IsolationError", "before_warmup", "install"]
