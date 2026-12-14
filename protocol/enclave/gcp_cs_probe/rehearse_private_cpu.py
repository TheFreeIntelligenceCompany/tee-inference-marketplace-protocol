"""Synthetic, CPU-only rehearsal for the pinned Linux/AMD64 worker image.

Run via stdin in a disposable, user-10001 container with a read-only root.
The controller mode has no network. The services mode uses a synthetic
Unix socket and one read-only, zero-channel Base Sepolia call. It never
reads a wallet, stages weights, receives a user request or submits a job.
This test file is outside the allowlisted image. It cannot attest a VM.
"""
import hashlib
import os
from pathlib import Path
import platform
import signal
import socket
import subprocess
import sys
import tempfile

_STAGE = "input"


def _stage(name):
    global _STAGE
    _STAGE = name


# A fresh interpreter, environment and descriptors, as in private_worker.
_CHILD = """
from types import SimpleNamespace
import os, sys
sys.path[:0] = ["/opt/timp", "/opt/timp/libs"]
progress = int(sys.argv[1])
import private_isolation as isolation
isolation.before_warmup()
os.write(progress, b"a")
from private_engine import _offline_environment, _release_cpu_groups
_offline_environment()
import torch
import torch.distributed as dist
if torch.__version__.split("+")[0] != "2.6.0":
    raise ValueError
os.write(progress, b"b")
dist.init_process_group(backend="gloo", store=dist.HashStore(), world_size=1, rank=0)
state = SimpleNamespace()
for name in ("world", "tp", "pp", "dp"):
    group = SimpleNamespace(world_size=1, rank=0, cpu_group=dist.new_group([0], backend="gloo"))
    setattr(state, "get_" + name + "_group", lambda group=group: group)
os.write(progress, b"c")
_release_cpu_groups(dist, state)
dist.destroy_process_group()
if dist.is_initialized():
    raise ValueError
os.write(progress, b"d")
isolation.install()
for attempt in (lambda: __import__("socket").socket(), lambda: os.open("/dev/null", os.O_WRONLY)):
    try:
        attempt()
    except PermissionError:
        pass
    else:
        raise ValueError
os.write(progress, b"e")
"""


def _controller():
    _stage("imports")
    import private_worker as worker
    from private_serving_filter import install_serving_policy
    _stage("bind")
    with worker.Server(("", 22), worker.Handler, bind_and_activate=False) as server:
        server.server_bind()
        _stage("filter")
        install_serving_policy(server.socket)
        _stage("child")
        with tempfile.TemporaryDirectory() as root:
            rfd, wfd = os.pipe()
            try:
                child = subprocess.run(
                    [sys.executable, "-I", "-B", "-u", "-c", _CHILD, str(wfd)],
                    env=worker.child_env(Path(root)), cwd=root, pass_fds=(wfd,),
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, timeout=150,
                )
            finally:
                os.close(wfd)
            with os.fdopen(rfd, "rb", buffering=0) as progress:
                steps = progress.read(6)
            if steps != b"abcde" or child.returncode != 0:
                _stage({b"": "initial", b"a": "torch", b"ab": "gloo",
                        b"abc": "release", b"abcd": "lock"}.get(steps, "child"))
                raise ValueError
        _stage("tls")
        _, certificate = worker.server_context()
        if not certificate:
            raise ValueError
        server.server_activate()
        if not server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
            raise ValueError
        # No published port, no accept loop and no admission.


def _services():
    _stage("imports")
    import http.client
    import json
    from concurrent.futures import ThreadPoolExecutor
    from nacl.signing import VerifyKey
    from private_broker import launch
    from qwen_worker import LAUNCHER_PATH

    def respond(listener):
        with listener.accept()[0] as conn:
            conn.settimeout(10)
            with conn.makefile("rb") as stream:
                if stream.readline(128) != b"POST /v1/token HTTP/1.1\r\n":
                    raise ValueError
                headers = http.client.parse_headers(stream)
                size = int(headers["Content-Length"])
                if not 0 < size < 512 or headers["Host"] != "localhost":
                    raise ValueError
                body = json.loads(stream.read(size))
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\none.two.three")
            return body

    _stage("launcher")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, ThreadPoolExecutor(1) as pool:
        listener.settimeout(45)
        listener.bind(LAUNCHER_PATH)
        listener.listen(1)
        _stage("broker")
        with launch() as broker:
            pending = pool.submit(respond, listener)
            _stage("local")
            challenge = b"Q" * 32
            lease, proof = broker.google(challenge)
            key = bytes.fromhex(proof["public_key"])
            nonce = hashlib.sha256(b"TIMP-CS-PROBE-V1\0" + challenge + key).hexdigest()
            if (pending.result(timeout=10) != {"audience": "https://timp.invalid/gcp-cs-probe/v1",
                    "token_type": "OIDC", "nonces": [nonce]} or proof["token"] != "one.two.three"):
                raise ValueError
            VerifyKey(key).verify(b"one.two.three", bytes.fromhex(proof["signature"]))
            _stage("rpc")
            record = broker.funding(lease, bytes(32))
            if len(record) != 416:
                raise ValueError


def main():
    os.umask(0o077)
    signal.alarm(190)
    if (sys.platform != "linux" or platform.machine() != "x86_64" or os.geteuid() != 10001
            or sys.version_info[:2] != (3, 12) or len(sys.argv) != 2 or not sys.flags.isolated):
        raise ValueError
    sys.path[:0] = ["/opt/timp", "/opt/timp/libs"]
    _stage("library")
    import private_isolation
    private_isolation._require_amd64()
    private_isolation._require_child_identity()
    private_isolation._require_no_swap()
    library = Path(private_isolation.LIBSECCOMP_PATH)
    if hashlib.sha256(library.read_bytes()).hexdigest() != "b4d9140a7797ccf3ac14f5d9d579b64f157111662940cb8330c632b11a8cea8e":
        raise ValueError
    {"controller": _controller, "services": _services}[sys.argv[1]]()


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        print("refused_" + _STAGE, flush=True)
        raise SystemExit(1) from None
    print("passed", flush=True)
