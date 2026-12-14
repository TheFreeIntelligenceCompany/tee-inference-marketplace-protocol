"""Kernel smoke tests for the measured controller egress policy."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import private_isolation
import private_serving_filter


def _use_studio_arm64_test_backend():
    """Use native libseccomp in tests; the production policy remains AMD64-only."""
    private_isolation.LIBSECCOMP_PATH = "/usr/lib/aarch64-linux-gnu/libseccomp.so.2"
    private_isolation._require_amd64 = lambda: None


def _fork_report(action):
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        try:
            null_fd = os.open(os.devnull, os.O_RDWR)
            for standard_fd in (0, 1, 2):
                os.dup2(null_fd, standard_fd)
            if null_fd > 2:
                os.close(null_fd)
            result = action()
            payload = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
            os.write(write_fd, payload)
            os._exit(0)
        except BaseException as exc:
            payload = json.dumps({"error": type(exc).__name__, "reason": str(exc)}).encode()
            os.write(write_fd, payload)
            os._exit(1)
    os.close(write_fd)
    chunks = []
    while block := os.read(read_fd, 4096):
        chunks.append(block)
    os.close(read_fd)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), json.loads(b"".join(chunks))


@unittest.skipUnless(
    sys.platform == "linux" and platform.machine() == "aarch64" and os.geteuid() == 10001
    and Path("/usr/lib/aarch64-linux-gnu/libseccomp.so.2").is_file(),
    "requires the dedicated restricted Linux ARM64 test container",
)
class PrivateServingFilterTests(unittest.TestCase):
    def test_install_denies_network_egress_and_keeps_local_setup_usable(self):
        def run():
            _use_studio_arm64_test_backend()
            ready, release = threading.Event(), threading.Event()
            thread_result = []

            def existing_thread():
                ready.set()
                release.wait(10)
                try:
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                except PermissionError as exc:
                    thread_result.append(exc.errno == errno.EPERM)
                else:
                    thread_result.append(False)

            thread = threading.Thread(target=existing_thread)
            thread.start()
            if not ready.wait(10):
                raise RuntimeError("test thread did not start")
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("0.0.0.0", 0))
            expected_port = listener.getsockname()[1]

            def validate_ephemeral_listener(value):
                if (value.family != socket.AF_INET
                        or value.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                        or value.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0
                        or value.getsockname() != ("0.0.0.0", expected_port)):
                    raise private_serving_filter.ServingPolicyError(
                        "test listener is not a bound, non-listening TCP socket"
                    )

            try:
                with mock.patch.object(
                    private_serving_filter, "_validate_listener", validate_ephemeral_listener,
                ):
                    private_serving_filter.install_serving_policy(listener)
                release.set()
                thread.join(10)
                listener.listen()
                serving_listener_works = listener.getsockopt(
                    socket.SOL_SOCKET, socket.SO_ACCEPTCONN
                ) == 1

                local_listeners = []
                for family, address, protocol in (
                    (socket.AF_INET, ("127.0.0.1", 0), socket.IPPROTO_TCP),
                    (socket.AF_INET6, ("::1", 0), socket.IPPROTO_TCP),
                ):
                    with socket.socket(family, socket.SOCK_STREAM, protocol) as local:
                        local.bind(address)
                        local.listen()
                        local_listeners.append(local.getsockopt(
                            socket.SOL_SOCKET, socket.SO_ACCEPTCONN
                        ) == 1)
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as uvm:
                    uvm.bind(b"\0timp-serving-filter-test")
                    uvm.listen()
                    unix_listener_works = uvm.getsockopt(
                        socket.SOL_SOCKET, socket.SO_ACCEPTCONN
                    ) == 1

                denied = []
                for family, kind, protocol in (
                    (socket.AF_INET, socket.SOCK_DGRAM, 0),
                    (socket.AF_INET6, socket.SOCK_DGRAM, 0),
                    (socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_USERSOCK),
                    (socket.AF_NETLINK, socket.SOCK_DGRAM, socket.NETLINK_ROUTE),
                    (socket.AF_UNIX, socket.SOCK_DGRAM, 0),
                    (socket.AF_INET, socket.SOCK_RAW, 0),
                ):
                    try:
                        unexpected = socket.socket(family, kind, protocol)
                    except PermissionError as exc:
                        denied.append(exc.errno == errno.EPERM)
                    else:
                        unexpected.close()
                        denied.append(False)

                pipe_read, pipe_write = os.pipe()
                try:
                    os.write(pipe_write, b"broker")
                    pipe_works = os.read(pipe_read, 6) == b"broker"
                finally:
                    os.close(pipe_read)
                    os.close(pipe_write)

                child = subprocess.run(
                    [sys.executable, "-c", "import errno,socket;\n"
                     "try: socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                     "except PermissionError as e: raise SystemExit(0 if e.errno==errno.EPERM else 2)\n"
                     "raise SystemExit(3)"],
                    check=False, capture_output=True, text=True, timeout=10,
                )

                status = {}
                for task in Path("/proc/self/task").iterdir():
                    values = {}
                    for line in (task / "status").read_text(encoding="ascii").splitlines():
                        if line.startswith(("Seccomp:", "NoNewPrivs:")):
                            key, value = line.split(":", 1)
                            values[key] = value.strip()
                    status[task.name] = values

                return {
                    "serving_listener_works": serving_listener_works,
                    "local_tcp_listeners_work": local_listeners == [True, True],
                    "unix_uvm_listener_works": unix_listener_works,
                    "unapproved_sockets_denied": denied == [True] * 6,
                    "anonymous_pipe_works": pipe_works,
                    "exec_inherits_filter": child.returncode == 0,
                    "all_threads_filtered": bool(status) and all(
                        item.get("Seccomp") == "2" and item.get("NoNewPrivs") == "1"
                        for item in status.values()
                    ),
                    "existing_thread_filtered": not thread.is_alive() and thread_result == [True],
                }
            finally:
                listener.close()

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(result, {
            "serving_listener_works": True,
            "local_tcp_listeners_work": True,
            "unix_uvm_listener_works": True,
            "unapproved_sockets_denied": True,
            "anonymous_pipe_works": True,
            "exec_inherits_filter": True,
            "all_threads_filtered": True,
            "existing_thread_filtered": True,
        })

    def test_rejects_another_inherited_socket_before_filter_load(self):
        def run():
            _use_studio_arm64_test_backend()
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("0.0.0.0", 0))
            expected_port = listener.getsockname()[1]
            extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                def validate_ephemeral_listener(value):
                    if (value.family != socket.AF_INET
                            or value.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                            or value.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0
                            or value.getsockname() != ("0.0.0.0", expected_port)):
                        raise private_serving_filter.ServingPolicyError(
                            "test listener is not a bound, non-listening TCP socket"
                        )

                with mock.patch.object(
                    private_serving_filter, "_validate_listener", validate_ephemeral_listener,
                ), mock.patch.object(
                    private_isolation, "_load_libseccomp",
                    side_effect=AssertionError("filter load reached before descriptor audit"),
                ):
                    try:
                        private_serving_filter.install_serving_policy(listener)
                    except private_serving_filter.ServingPolicyError as exc:
                        return {"unexpected_socket_rejected": str(exc) ==
                                "serving process inherited an unexpected socket"}
                    return {"unexpected_socket_rejected": False}
            finally:
                extra.close()
                listener.close()

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(result, {"unexpected_socket_rejected": True})

    def test_connected_streams_remain_readable_and_writable(self):
        def run():
            _use_studio_arm64_test_backend()
            private_isolation._require_no_swap()
            private_isolation._require_child_identity()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                    client.connect(listener.getsockname())
                    accepted, _ = listener.accept()
                    with accepted:
                        private_serving_filter._install_filter()
                        client.sendall(b"tls-write")
                        read_ok = accepted.recv(9) == b"tls-write"
                        accepted.sendall(b"tls-read")
                        write_ok = client.recv(9) == b"tls-read"
                        return {"existing_stream_read_write": read_ok and write_ok}

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(result, {"existing_stream_read_write": True})


class ServingPrivilegeTests(unittest.TestCase):
    def test_refuse_missing_or_retained_linux_capabilities(self):
        clean = "CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n"
        with mock.patch.object(Path, "read_text", return_value=clean):
            private_serving_filter._require_no_capabilities()
        for status in ("", clean.replace("CapPrm", "Other"),
                       clean.replace("0000000000000000", "0000000000001000"),
                       clean + "CapEff:\t0000000000001000\n"):
            with mock.patch.object(Path, "read_text", return_value=status), self.assertRaises(
                    private_serving_filter.ServingPolicyError):
                private_serving_filter._require_no_capabilities()


if __name__ == "__main__":
    unittest.main()
