"""Exercise the helper's real kernel guard on the Studio's native Linux kernel."""
import os
from pathlib import Path
import platform
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

import pytest


pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or platform.machine() != "aarch64"
    or os.getuid() != 10001 or not Path("/usr/lib/aarch64-linux-gnu/libseccomp.so.2").is_file(),
    reason="dedicated restricted ARM64 test container only")


_CHILD = """
import ctypes, errno, os, socket, ssl, sys
from test_private_isolation import _use_studio_arm64_test_backend
_use_studio_arm64_test_backend()
import private_service_filter as guard
mode, address, port, pem = sys.argv[1:]
local = [socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) for _ in range(32)]
tcp = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(32)]
tls = ssl.create_default_context(cafile=pem)
sockets = tuple(local + tcp)
if mode == "extra":
    surplus = socket.socket()
elif mode == "missing":
    sockets = sockets[:-1]
elif mode == "wrong":
    tcp[-1].close()
    tcp[-1] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sockets = tuple(local + tcp)
elif mode == "connected":
    local[0].connect(address)
elif mode == "unfiltered":
    guard._install_filter = lambda _: None
try:
    guard.install_service_policy(sockets)
except Exception:
    if mode == "success":
        raise
    os.write(1, b"refused")
    sys.exit(0)
assert mode == "success"
for attempt in (socket.socket, socket.socketpair, lambda: os.open("/dev/null", os.O_WRONLY)):
    try:
        attempt()
    except PermissionError as e:
        assert e.errno == errno.EPERM
    else:
        raise AssertionError
local[0].connect(address)
local[0].sendall(b"nonce")
assert local[0].recv(2) == b"ok"
tcp[0].settimeout(3)
tcp[0].connect(("127.0.0.1", int(port)))
with tls.wrap_socket(tcp[0], server_hostname="timp.invalid") as protected:
    protected.sendall(b"state")
    assert protected.recv(2) == b"ok"
os.write(1, b"protected")
"""


def _server(socket_, ctx=None):
    with socket_.accept()[0] as conn:
        conn.settimeout(4)
        if ctx is None:
            assert conn.recv(5) == b"nonce"
            conn.sendall(b"ok")
        else:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                assert tls.recv(5) == b"state"
                tls.sendall(b"ok")


@pytest.mark.parametrize("mode", ["extra", "missing", "wrong", "connected", "unfiltered", "success"])
def test_broker_policy_and_approved_socket_lifecycle(mode):
    from private_transport import server_context
    with tempfile.TemporaryDirectory() as temp, socket.socket(socket.AF_UNIX) as unix, socket.socket() as tcp:
        address = str(Path(temp)/"launcher")
        unix.bind(address)
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        unix.listen()
        tls, cert = server_context()
        anchor = Path(temp)/"root.pem"
        anchor.write_text(ssl.DER_cert_to_PEM_cert(cert))
        threads = []
        if mode == "success":
            for args in [(unix,), (tcp, tls)]:
                thread = threading.Thread(target=_server, args=args, daemon=True)
                thread.start()
                threads.append(thread)
        proc = subprocess.run([sys.executable, "-B", "-c", _CHILD, mode, address,
                               str(tcp.getsockname()[1]), str(anchor)], input=b"",
                              stderr=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=12)
        assert proc.returncode == 0
        assert proc.stdout == (b"protected" if mode == "success" else b"refused")
        for t in threads:
            t.join(timeout=3)
            assert not t.is_alive()
