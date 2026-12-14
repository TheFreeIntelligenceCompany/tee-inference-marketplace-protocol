"""End-to-end local IPC, launcher HTTP and verified TLS with the real helper filter."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import socket
import ssl
import subprocess
import sys
import tempfile

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or platform.machine() != "aarch64"
    or os.getuid() != 10001 or not Path("/usr/lib/aarch64-linux-gnu/libseccomp.so.2").is_file(),
    reason="requires the restricted Studio ARM64 test container")


def _run_helper(address, port, anchor):
    from types import SimpleNamespace
    from test_private_isolation import _use_studio_arm64_test_backend
    _use_studio_arm64_test_backend()
    import private_broker
    import private_fixed_services as fixed
    import private_service_filter

    # Replace only the destinations in this disposable, networkless test.
    fixed.LAUNCHER_PATH = fixed.qwen_worker.LAUNCHER_PATH = address
    fixed.FUNDING_PORT = int(port)
    fixed.FUNDING_HOST = "timp.invalid"
    fixed.CA_BUNDLE = anchor

    class TestAddress(ipaddress.IPv4Address):
        is_global = True

    fixed.ipaddress = SimpleNamespace(ip_address=TestAddress)
    socket.getaddrinfo = lambda *_, **kw: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", int(port)))
    ]
    services = fixed.prepare_services()
    private_service_filter.install_service_policy(services.sockets)
    private_broker.serve(services, 0, 1)


def _reply(listener, payload, ctx=None):
    listener.settimeout(6)
    with listener.accept()[0] as accepted:
        accepted.settimeout(5)
        with (ctx.wrap_socket(accepted, server_side=True) if ctx else accepted) as stream:
            with stream.makefile("rb") as reader:
                request = reader.readline(128)
                headers = http.client.parse_headers(reader)
                size = int(headers["Content-Length"])
                assert 0 < size <= 512
                body = json.loads(reader.read(size))
            stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                           + b"Content-Length: " + str(len(payload)).encode() + b"\r\n\r\n" + payload)
            return request, headers["Host"], body


def test_confined_helper_completes_exact_launcher_and_rpc_calls():
    from eth_utils import keccak
    from nacl.signing import VerifyKey
    from private_broker import Broker
    from private_transport import server_context
    from qwen_receipt import CONTRACT

    with tempfile.TemporaryDirectory() as temp, socket.socket(socket.AF_UNIX) as unix, socket.socket() as tcp:
        address = str(Path(temp)/"launcher")
        unix.bind(address)
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        unix.listen()
        tls, cert = server_context()
        anchor = Path(temp)/"root.pem"
        anchor.write_text(ssl.DER_cert_to_PEM_cert(cert))
        state = b"\xab" * 416
        token = b"one.two.three"
        challenge, channel = b"c" * 32, b"f" * 32
        reply = json.dumps({"jsonrpc": "2.0", "id": 1, "result": "0x" + state.hex()}).encode()
        with ThreadPoolExecutor(max_workers=2) as servers:
            launcher = servers.submit(_reply, unix, token)
            rpc = servers.submit(_reply, tcp, reply, tls)
            with subprocess.Popen(
                [sys.executable, "-B", __file__, address, str(tcp.getsockname()[1]), str(anchor)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
            ) as proc:
                try:
                    broker = Broker(proc)
                    lease, proof = broker.google(challenge)
                    assert broker.funding(lease, channel) == state
                finally:
                    proc.stdin.close()
                    proc.wait(timeout=5)
            assert proc.returncode == 0
            public = bytes.fromhex(proof["public_key"])
            assert VerifyKey(public).verify(token, bytes.fromhex(proof["signature"])) == token
            assert proof["token"] == token.decode()
            nonce = hashlib.sha256(b"TIMP-CS-PROBE-V1\0" + challenge + public).hexdigest()
            assert launcher.result() == (b"POST /v1/token HTTP/1.1\r\n", "localhost", {
                "audience": "https://timp.invalid/gcp-cs-probe/v1", "token_type": "OIDC",
                "nonces": [nonce]})
            assert rpc.result() == (b"POST / HTTP/1.1\r\n", "timp.invalid", {
                "jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{
                    "to": CONTRACT, "data": "0x" + keccak(text="state(bytes32)")[:4].hex() + channel.hex(),
                }, "latest"]})


if __name__ == "__main__":
    _run_helper(*sys.argv[1:])
