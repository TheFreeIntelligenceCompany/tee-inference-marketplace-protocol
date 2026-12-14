"""Run the real Linux boot lifecycle controls with an isolated CPU echo child.

The test exercises the production boot wrapper, worker pipes, child seccomp and
scratch guards. The model engine is synthetic; no GPU, model, wallet, network
service, or chain is used.
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import re
import resource
import signal
import socket
import subprocess
import sys
import tempfile

import pytest


_HERE = Path(__file__).resolve()
_EXAMPLE = (
    "54494d505f434f50595f4558414d504c455f505542 "
    "54494d505f434f50595f4558414d504c455f4652455348"
)

pytestmark = pytest.mark.skipif(
    os.environ.get("TIMP_TEST_LINUX_SESSION") != "1"
    or sys.platform != "linux"
    or platform.machine() not in ("x86_64", "aarch64")
    or os.getuid() != 10001
    or os.getgid() != 10001,
    reason="requires the restricted Linux UID/GID 10001 guest with loopback only",
)


def _fail(message: str = "synthetic Linux lifecycle check failed") -> None:
    pytest.fail(message, pytrace=False)


def _require(condition: bool, message: str = "synthetic Linux lifecycle check failed") -> None:
    if not condition:
        _fail(message)


def _directory_snapshot(
    root: Path, *, ignore_nested_times: tuple[str, ...] = (),
) -> dict[str, tuple[int, int, int, int, int, int, int]]:
    """Record entry names and metadata only; never read residual file contents."""
    try:
        snapshot = {}
        with os.scandir(root) as entries:
            for entry in entries:
                status = entry.stat(follow_symlinks=False)
                owned_parent = entry.name in ignore_nested_times
                snapshot[entry.name] = (
                    status.st_dev, status.st_ino, status.st_mode, status.st_uid,
                    0 if owned_parent else status.st_size,
                    0 if owned_parent else status.st_mtime_ns,
                    0 if owned_parent else status.st_ctime_ns,
                )
        return snapshot
    except OSError:
        _fail("synthetic scratch snapshot was unavailable")


def _assert_no_marker_names(
    roots: tuple[Path, ...], markers: tuple[str, ...], *, recursive_roots: tuple[Path, ...] = (),
) -> None:
    for root in roots:
        try:
            iterator = root.rglob("*") if root in recursive_roots else root.iterdir()
            names = [entry.name for entry in iterator]
        except OSError:
            _fail("synthetic residual path inspection failed")
        if any(marker in name for marker in markers for name in names):
            _fail("synthetic marker appeared in an inspected path")


def _run_child(source_fd: int, sink_fd: int, model_path: str) -> None:
    import private_compute
    import private_engine
    from private_lifecycle_controls import _ECHO_SYSTEM_INSTRUCTION, _MARKERS

    class SyntheticEchoEngine:
        def __init__(self, snapshot: str):
            if snapshot != model_path:
                raise RuntimeError("synthetic model path mismatch")

        def _warmup(self) -> None:
            private_compute.check_restrictions()

        def generate_chat(self, chat, cap, emit, cancelled, **_kwargs):
            messages = chat.get("messages")
            if (cap != 128 or not isinstance(messages, list) or len(messages) != 4
                    or messages[0] != {"role": "system", "content": _ECHO_SYSTEM_INSTRUCTION}
                    or messages[1] != {"role": "user", "content": _EXAMPLE}
                    or messages[2] != {"role": "assistant", "content": _EXAMPLE}
                    or messages[3].get("role") != "user"
                    or chat.get("tools") != []):
                raise RuntimeError("synthetic echo prompt mismatch")
            text = messages[3]["content"]
            labels = text.split()
            if (len(labels) != 2 or labels[0] not in _MARKERS.values()
                    or any(re.fullmatch(r"[0-9a-f]{32}", value) is None for value in labels)
                    or labels[0] == labels[1] or cancelled()):
                raise RuntimeError("synthetic echo input mismatch")

            # P05 must remain active after its first authenticated delta so the
            # production controller can kill and reap that exact child.
            if labels[0] == _MARKERS["P05"]:
                emit(text)
                import threading
                threading.Event().wait(10)
            else:
                # Keep both fresh jobs active long enough for their measured
                # generation intervals to overlap under restricted CPU load.
                import time
                time.sleep(0.5)
                emit(text)
                time.sleep(8)
            if cancelled():
                raise InterruptedError
            return {
                "content": text,
                "finish_reason": "stop",
                "usage": {"uncached": 1, "cached": 0, "visible": 2, "reasoning": 0},
            }

    private_engine.PrivateEngine = SyntheticEchoEngine
    with os.fdopen(source_fd, "rb", buffering=0) as source, \
            os.fdopen(sink_fd, "wb", buffering=0) as sink:
        for stream in (source, sink):
            os.set_inheritable(stream.fileno(), False)
        private_compute.run_child(source, sink, model_path)


def _child_entry() -> None:
    if (sys.platform != "linux" or platform.machine() not in ("x86_64", "aarch64")
            or os.getuid() != 10001 or os.getgid() != 10001
            or {name for _, name in socket.if_nameindex()} != {"lo"}
            or sys.flags.isolated != 1):
        os._exit(89)
    try:
        if resource.getrlimit(resource.RLIMIT_CORE) != (0, 0):
            os._exit(89)
        if platform.machine() == "aarch64":
            from test_private_isolation import _use_studio_arm64_test_backend
            _use_studio_arm64_test_backend()
        else:
            import private_isolation
            if private_isolation.LIBSECCOMP_PATH != "/opt/timp/libseccomp.so.2":
                os._exit(89)
        if len(sys.argv) != 5 or sys.argv[1] != "child":
            os._exit(89)
        signal.alarm(300)
        _run_child(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
    except BaseException:
        os._exit(89)
    os._exit(0)


def test_linux_boot_crash_restart_and_overlapping_jobs(monkeypatch, capsys):
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        _fail("Linux lifecycle test requires loopback only")

    # Match the measured child's core policy. Lowering this process's own hard
    # limit is restrictive and makes the setting inheritable by test children.
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError):
        _fail("core dumps could not be disabled for the lifecycle test")
    _require(resource.getrlimit(resource.RLIMIT_CORE) == (0, 0),
             "core dumps are not disabled")

    repo = _HERE.parents[3]
    for path in (
        repo / "protocol" / "timp",
        repo / "protocol",
        repo / "protocol" / "enclave",
        _HERE.parent,
    ):
        monkeypatch.syspath_prepend(str(path))
    import private_boot
    import private_lifecycle_controls as controls
    import private_worker as worker

    _require(worker.TMP_ENTRY_WATCH_ROOT == Path("/tmp")
             and worker.GUEST_WATCH_ROOTS == (Path("/var/tmp"), Path("/dev/shm")),
             "production scratch watch roots changed")

    # This parent is created before the worker starts its direct /tmp watch.
    # Each compute-* root is then nested here, outside that direct-entry watch.
    try:
        parent = Path(tempfile.mkdtemp(prefix="timp-lifecycle-parent-", dir="/tmp"))
    except OSError:
        _fail("synthetic lifecycle scratch parent is unavailable")
    parent_stat = parent.lstat()
    _require(parent_stat.st_uid == os.geteuid()
             and parent_stat.st_mode & 0o777 == 0o700
             and not parent.is_symlink(),
             "synthetic lifecycle scratch parent is unsafe")
    monkeypatch.setattr(worker.tempfile, "tempdir", str(parent))

    roots = (Path("/tmp"), Path("/var/tmp"), Path("/dev/shm"))
    before = {
        root: _directory_snapshot(
            root, ignore_nested_times=(parent.name,) if root == Path("/tmp") else ()
        )
        for root in roots
    }
    captured_markers: list[str] = []
    real_token_hex = controls.secrets.token_hex

    def record_random_marker(nbytes=None):
        value = real_token_hex(nbytes)
        if nbytes == 16:
            captured_markers.append(value)
        return value

    monkeypatch.setattr(controls.secrets, "token_hex", record_random_marker)
    run_calls: list[str] = []
    real_run = controls.run

    def observed_run(model_path):
        run_calls.append(model_path)
        return real_run(model_path)

    monkeypatch.setattr(controls, "run", observed_run)

    real_popen = worker.subprocess.Popen

    def launch_child(command, *args, **kwargs):
        command = list(command)
        if (len(command) != 8 or command[1:5] != [
                "-I", "-B", "-u", "/opt/timp/private_compute.py"
        ] or len(tuple(kwargs.get("pass_fds", ()))) != 2
                or kwargs.get("close_fds") is not True
                or kwargs.get("stdin") != subprocess.DEVNULL
                or kwargs.get("stdout") != subprocess.DEVNULL
                or kwargs.get("stderr") != subprocess.DEVNULL):
            raise RuntimeError("synthetic worker launch contract changed")
        replacement = [*command[:4], str(_HERE), "child", *command[5:]]
        return real_popen(replacement, *args, **kwargs)

    monkeypatch.setattr(worker.subprocess, "Popen", launch_child)

    try:
        # Positive scanner control: a planted marker in a synthetic frame must
        # be caught. The frame is never logged or sent to a child process.
        planted = controls._MARKERS["P05"]
        try:
            controls._ensure_no_marker_bytes({"synthetic": planted}, (planted,))
        except RuntimeError as exc:
            _require(str(exc) == "synthetic private marker appeared in a wire frame",
                     "marker scanner returned an unexpected refusal")
        else:
            _fail("marker scanner accepted a planted marker")

        try:
            fingerprints = private_boot.check("synthetic-model")
        except private_boot.StartupRefusal as exc:
            _require(str(exc) == "startup refused", "boot refusal was not sanitized")
            _fail("synthetic Linux boot lifecycle check returned a fixed refusal")

        public_markers = tuple(controls._MARKERS.values())
        all_markers = (*public_markers, *captured_markers)
        _require(run_calls == ["synthetic-model"], "boot check did not run lifecycle controls")
        _require(len(captured_markers) == 3
                 and len(set(captured_markers)) == 3
                 and all(re.fullmatch(r"[0-9a-f]{32}", marker)
                         for marker in captured_markers)
                 and not set(captured_markers).intersection(public_markers),
                 "synthetic job inputs were not independent")
        _require(set(fingerprints) == {"P05", "P06", "P07"}
                 and all(re.fullmatch(r"[0-9a-f]{64}", value)
                         for value in fingerprints.values())
                 and len(set(fingerprints.values())) == 3,
                 "boot check returned an invalid fingerprint record")
        after = {
            root: _directory_snapshot(
                root, ignore_nested_times=(parent.name,) if root == Path("/tmp") else ()
            )
            for root in roots
        }
        _require(before == after, "scratch root changed during Linux lifecycle check")
        _assert_no_marker_names(roots + (parent,), all_markers, recursive_roots=(parent,))
        _require(not list(parent.iterdir()), "synthetic job tree was not empty")

        captured = capsys.readouterr()
        output = captured.out + captured.err
        _require(len(output) <= 1024, "Linux lifecycle output exceeded its bound")
        _require(not any(marker in output for marker in all_markers),
                 "synthetic marker appeared in captured output")
        _require(output == "", "Linux lifecycle check emitted unexpected output")
    finally:
        # Remove only the empty parent created by this test. Leave any child
        # residue in place so a failure cannot hide a scratch-cleanup defect.
        try:
            if parent.exists() and parent.is_dir() and not list(parent.iterdir()):
                parent.rmdir()
        except OSError:
            pass


if __name__ == "__main__":
    sys.path[:0] = [
        str(_HERE.parent), str(_HERE.parents[1]), str(_HERE.parents[2]),
        str(_HERE.parents[2] / "timp"),
    ]
    _child_entry()
