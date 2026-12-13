"""Kernel-level smoke tests for the measured inference child isolation."""

from __future__ import annotations

import errno
import ctypes
import json
import os
from pathlib import Path
import socket
import platform
import sys
import threading
import unittest
import uuid
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import private_isolation


def _use_studio_arm64_test_backend():
    """Use the native test image library; production remains AMD64-only."""
    private_isolation.LIBSECCOMP_PATH = "/usr/lib/aarch64-linux-gnu/libseccomp.so.2"
    private_isolation._require_amd64 = lambda: None
    # ARM64 omits a few x86-64 syscall aliases (for example creat/fork).
    # A negative result means the native kernel has no such entry point.
    private_isolation._resolve_syscall = lambda library, name: library.seccomp_syscall_resolve_name(name.encode("ascii"))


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


class DeviceNameTests(unittest.TestCase):
    def test_warmup_socket_diagnostics_are_fixed_categories(self):
        a, b = socket.socketpair()
        with a, b:
            self.assertEqual(private_isolation.socket_kind(a.fileno()), "socket_local_pair")
            self.assertEqual(a.send(b"x"), 1)
            self.assertEqual(b.recv(1), b"x")
    @unittest.skipUnless(sys.platform == "linux", "Linux SO_ACCEPTCONN semantics")
    def test_listener_and_unconnected_socket_are_both_denied(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            self.assertEqual(private_isolation.socket_kind(tcp.fileno()), "socket_inet_unconnected")
            tcp.bind(("127.0.0.1", 0))
            tcp.listen()
            self.assertEqual(private_isolation.socket_kind(tcp.fileno()), "socket_inet_listener")

    def test_only_pinned_nvidia_character_device_names(self):
        for name in ("nvidia0", "nvidiactl", "nvidia-uvm", "nvidia-uvm-tools"):
            self.assertIsNotNone(private_isolation._SOCKET_DEVICE_RE.fullmatch("/dev/" + name), name)
        for name in ("nvidiauvm", "nvidia-uvm0", "nvidia-uvm-tools2", "nvidia-caps/nvidia-cap1",
                     "nvidia0 (deleted)", "net/tun", "tty", "zero", "nvidia"):
            self.assertIsNone(private_isolation._SOCKET_DEVICE_RE.fullmatch("/dev/" + name), name)


@unittest.skipUnless(
    sys.platform == "linux" and platform.machine() == "aarch64" and os.geteuid() == 10001
    and Path("/usr/lib/aarch64-linux-gnu/libseccomp.so.2").is_file(),
    "requires the dedicated restricted Linux ARM64 test container",
)
class PrivateIsolationTests(unittest.TestCase):
    def test_swap_status_requires_valid_empty_proc_table(self):
        valid = "Filename Type Size Used Priority\n"
        with mock.patch.object(Path, "read_text", return_value=valid):
            private_isolation._require_no_swap()

        for invalid in (
            "",
            "wrong header\n",
            valid + "/dev/sda1 partition 1024 0 -2\n",
            valid + "malformed row\n",
        ):
            with self.subTest(invalid=invalid), mock.patch.object(
                Path, "read_text", return_value=invalid
            ), self.assertRaisesRegex(private_isolation.IsolationError, "swap"):
                private_isolation._require_no_swap()

        with mock.patch.object(Path, "read_text", side_effect=OSError("synthetic")):
            with self.assertRaisesRegex(private_isolation.IsolationError, "swap"):
                private_isolation._require_no_swap()

    def test_dumpability_readback_mismatch_fails_closed(self):
        class IncorrectPrctl:
            def prctl(self, option, *_args):
                return 1 if option == private_isolation.PR_GET_DUMPABLE else 0

        with mock.patch.object(private_isolation.ctypes, "CDLL", return_value=IncorrectPrctl()):
            with self.assertRaisesRegex(private_isolation.IsolationError, "dumpable"):
                private_isolation._disable_dumpable()

    def test_docker_seccomp_control_allows_socket_creation_without_connecting(self):
        def run():
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.close()
            return {"control_socket_created": True}

        status, result = _fork_report(run)
        self.assertEqual(status, 0)
        self.assertEqual(result, {"control_socket_created": True})

    def test_rejects_inherited_network_socket_before_installing_filter(self):
        def run():
            _use_studio_arm64_test_backend()
            inherited = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                private_isolation.install()
            except private_isolation.IsolationError:
                return {"rejected": True}
            finally:
                inherited.close()
            return {"rejected": False}

        status, result = _fork_report(run)
        self.assertEqual(status, 0)
        self.assertEqual(result, {"rejected": True})

    def test_listeners_cannot_accept_before_warmup_then_full_policy_applies(self):
        def run():
            _use_studio_arm64_test_backend()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
                pass
            private_isolation.before_warmup()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
                tcp.bind(("127.0.0.1", 0))
                tcp.listen()
                tcp.settimeout(0)
                with self.assertRaises(PermissionError):
                    tcp.accept()
            # Anonymous connected pairs are distinct from a local service
            # socket. Setup may use them but must release both ends.
            left, right = socket.socketpair()
            with left, right:
                with self.assertRaisesRegex(private_isolation.IsolationError, "socket_local_pair"):
                    private_isolation.install()
            private_isolation.install()
            with self.assertRaises(PermissionError):
                socket.socketpair()
            for family in (socket.AF_INET, socket.AF_UNIX):
                with self.assertRaises(PermissionError):
                    socket.socket(family, socket.SOCK_STREAM)
            return {"stacked": True}

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(result, {"stacked": True})

    def test_anonymous_shared_page_is_distinct_from_a_writable_file(self):
        def run():
            import mmap
            import tempfile
            _use_studio_arm64_test_backend()
            private_isolation.before_warmup()
            with mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_SHARED | mmap.MAP_ANONYMOUS) as page:
                with tempfile.TemporaryFile(dir="/tmp") as target:
                    target.truncate(mmap.PAGESIZE)
                    with mmap.mmap(target.fileno(), mmap.PAGESIZE, flags=mmap.MAP_SHARED):
                        with self.assertRaises(private_isolation.IsolationError):
                            private_isolation._audit_shared_file_mappings()
                private_isolation.install()
                page[:2] = b"ok"
                return {"anonymous": page[:2] == b"ok"}

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(result, {"anonymous": True})

    def test_temporary_helper_must_exit_before_admission(self):
        def run():
            _use_studio_arm64_test_backend()
            private_isolation.before_warmup()
            libc = ctypes.CDLL(None, use_errno=True)
            self.assertEqual(libc.prctl(private_isolation.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0), -1)
            self.assertEqual(ctypes.get_errno(), errno.EPERM)
            read_end, write_end = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(write_end)
                os.read(read_end, 1)
                os._exit(0)
            os.close(read_end)
            try:
                with self.assertRaisesRegex(private_isolation.IsolationError, "setup process"):
                    private_isolation.install()
            finally:
                os.close(write_end)
                os.waitpid(pid, 0)
            return {"blocked": True}

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(result, {"blocked": True})

    def test_unaccepted_cuda_listener_and_full_policy(self):
        def run():
            _use_studio_arm64_test_backend()
            private_isolation.before_warmup()
            name = ("\0cuda-uvmfd-%d-%d\0" %
                    (os.stat("/proc/self/ns/pid").st_ino, os.getpid())).encode()
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
                listener.bind(name)
                listener.listen()
                listener.settimeout(0)
                private_isolation.note_sockets("cuda")
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                    client.connect(name)
                    with self.assertRaises(PermissionError):
                        listener.accept()
                    with self.assertRaises(private_isolation.IsolationError):
                        private_isolation.install()
                with listener.dup():
                    with self.assertRaises(private_isolation.IsolationError):
                        private_isolation.install()
                private_isolation.install()
                with self.assertRaises(PermissionError):
                    listener.accept()
                with self.assertRaises(PermissionError):
                    listener.send(b"test")
                with self.assertRaises(PermissionError):
                    listener.recv(1)
                with self.assertRaises(PermissionError):
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            return {"locked": True}

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(result, {"locked": True})

    def test_rejects_other_unix_listeners_and_wrong_phase(self):
        def run():
            _use_studio_arm64_test_backend()
            private_isolation.before_warmup()
            name = ("\0cuda-uvmfd-%d-%d\0" %
                    (os.stat("/proc/self/ns/pid").st_ino, os.getpid())).encode()
            for kind, address, phase in (
                (socket.SOCK_SEQPACKET, name + b"x", "cuda"),
                (socket.SOCK_STREAM, name, "cuda"),
                (socket.SOCK_SEQPACKET, name, "runtime"),
            ):
                with socket.socket(socket.AF_UNIX, kind) as listener:
                    listener.bind(address)
                    listener.listen()
                    private_isolation.note_sockets(phase)
                    with self.assertRaises(private_isolation.IsolationError):
                        private_isolation.install()
            return {"refused": True}

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(result, {"refused": True})

    def test_real_crypto_works_after_confinement(self):
        def run():
            _use_studio_arm64_test_backend()
            from private_compute import admit, keys
            from private_transport import encrypt_delta, decrypt_delta
            from nacl.public import PrivateKey, SealedBox
            from timp.wire import address_from_privkey
            box, meter, signer = admit(private_isolation.install, keys)
            reader = PrivateKey.generate()
            frame = encrypt_delta(bytes(32), 0, "protected", bytes(reader.public_key), signer)
            plaintext = decrypt_delta(frame, bytes(32), 0, reader, address_from_privkey(signer))
            sealed = SealedBox(box.public_key).encrypt(b"test")
            return {"ok": plaintext == "protected" and SealedBox(box).decrypt(sealed) == b"test"}

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(result, {"ok": True})

    def test_tsync_blocks_network_exec_and_file_mutation_on_existing_threads(self):
        def run():
            _use_studio_arm64_test_backend()
            sentinel = threading.Event()
            ready = threading.Barrier(4)
            observations = []

            def worker():
                ready.wait()
                sentinel.wait(3)
                try:
                    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                except OSError as exc:
                    observations.append(exc.errno == errno.EPERM)
                else:
                    observations.append(False)

            threads = [threading.Thread(target=worker) for _ in range(3)]
            for thread in threads:
                thread.start()
            ready.wait()
            private_isolation.install()
            libc = ctypes.CDLL(None, use_errno=True)
            dumpable = libc.prctl(private_isolation.PR_GET_DUMPABLE, 0, 0, 0, 0)
            ctypes.set_errno(0)
            set_dumpable = libc.prctl(private_isolation.PR_SET_DUMPABLE, 1, 0, 0, 0)
            dumpable_reenable_blocked = set_dumpable == -1 and ctypes.get_errno() == errno.EPERM
            sentinel.set()

            network_blocked = True
            try:
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            except OSError as exc:
                network_blocked = exc.errno == errno.EPERM
            else:
                network_blocked = False

            library = private_isolation._load_libseccomp()
            libc = ctypes.CDLL(None, use_errno=True)
            libc.syscall.restype = ctypes.c_long
            sendto_number = library.seccomp_syscall_resolve_name(b"sendto")
            ctypes.set_errno(0)
            sendto_result = libc.syscall(sendto_number, -1, 0, 0, 0, 0, 0)
            udp_send_blocked = sendto_result == -1 and ctypes.get_errno() == errno.EPERM

            file_path = f"/tmp/timp-private-isolation-{uuid.uuid4().hex}"
            try:
                os.open(file_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except OSError as exc:
                file_write_blocked = exc.errno == errno.EPERM
            else:
                file_write_blocked = False
                os.unlink(file_path)
            try:
                os.unlink(file_path)
            except OSError as exc:
                file_mutation_blocked = exc.errno == errno.EPERM
            else:
                file_mutation_blocked = False

            with open(__file__, "rb") as source:
                readonly_import = bool(source.read(1))
            __import__("fractions")

            exec_blocked = True
            try:
                os.execve("/bin/true", ["true"], {})
            except OSError as exc:
                exec_blocked = exc.errno == errno.EPERM

            socketpair_blocked = True
            try:
                socket.socketpair()
            except OSError as exc:
                socketpair_blocked = exc.errno == errno.EPERM
            else:
                socketpair_blocked = False

            pipe_read, pipe_write = os.pipe()
            os.write(pipe_write, b"p")
            pipe_works = os.read(pipe_read, 1) == b"p"
            os.close(pipe_read)
            os.close(pipe_write)
            for thread in threads:
                thread.join(3)
            statuses = []
            for task in Path("/proc/self/task").iterdir():
                values = {}
                for line in (task / "status").read_text(encoding="ascii").splitlines():
                    if line.startswith(("Seccomp:", "NoNewPrivs:")):
                        key, value = line.split(":", 1)
                        values[key] = value.strip()
                statuses.append(values)
            return {
                "network_blocked": network_blocked,
                "udp_send_blocked": udp_send_blocked,
                "file_write_blocked": file_write_blocked,
                "file_mutation_blocked": file_mutation_blocked,
                "readonly_import": readonly_import,
                "exec_blocked": exec_blocked,
                "socketpair_blocked": socketpair_blocked,
                "pipe_works": pipe_works,
                "threads_blocked": observations == [True, True, True],
                "all_threads_filtered": bool(statuses) and all(
                    item.get("Seccomp") == "2" and item.get("NoNewPrivs") == "1" for item in statuses
                ),
                "dumpable_disabled": dumpable == 0 and dumpable_reenable_blocked,
            }

        status, result = _fork_report(run)
        self.assertEqual(status, 0, result)
        self.assertEqual(
            result,
            {
                "network_blocked": True,
                "udp_send_blocked": True,
                "file_write_blocked": True,
                "file_mutation_blocked": True,
                "readonly_import": True,
                "exec_blocked": True,
                "socketpair_blocked": True,
                "pipe_works": True,
                "threads_blocked": True,
                "all_threads_filtered": True,
                "dumpable_disabled": True,
            },
        )


if __name__ == "__main__":
    unittest.main()
