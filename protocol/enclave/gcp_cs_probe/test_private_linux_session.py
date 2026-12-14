"""Exercise the order boundary on isolated Linux with only loopback.

This is a software test. TLS, seccomp, anonymous pipes, local signatures,
encryption, the receipt and the buyer code are real. The GPU, Google token,
model and public chain response are synthetic. No worker image is modified.
"""
from __future__ import annotations

import errno
import os
from pathlib import Path
import platform
import signal
import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest


_HERE = Path(__file__).resolve()
if __name__ == "__main__":
    # Both of these disposable processes are started with Python -I.
    sys.path[:0] = [str(_HERE.parent), str(_HERE.parents[1]),
                    str(_HERE.parents[2]), str(_HERE.parents[2] / "timp")]

_MODES = ("complete", "no-controller-filter", "no-child-filter", "other-proof")
pytestmark = pytest.mark.skipif(
    os.environ.get("TIMP_TEST_LINUX_SESSION") != "1" or sys.platform != "linux"
    or platform.machine() not in ("x86_64", "aarch64") or os.getuid() != 10001,
    reason="requires an isolated Studio Linux guest with loopback only",
)


def _blocked_connect(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as handle:
        try:
            handle.connect(("127.0.0.1", port))
        except PermissionError as exc:
            assert exc.errno == errno.EPERM
        else:
            raise AssertionError("unexpected connection")


def _compute(mode, port, source, sink, path):
    import private_compute as compute
    import private_engine
    import private_isolation

    steps = []
    real_keys, real_sign = compute.keys, compute.sign_funding_ack

    class SyntheticEngine:
        def __init__(self, snapshot):
            assert snapshot == path
            # Inherited server policy must already be active at first warmup.
            _blocked_connect(port)
            steps.append("inherited")

        def _warmup(self):
            compute.check_restrictions()
            steps.append("confined")

        def generate_chat(self, chat, cap, emit, cancelled):
            assert steps == ["inherited", "confined", "keys", "signed"]
            assert cap == 128 and not cancelled()
            compute.check_restrictions()
            text = chat["messages"][0]["content"][::-1]
            emit(text)
            return {"content": text, "finish_reason": "stop",
                    "usage": {"uncached": 1, "cached": 0, "visible": 8, "reasoning": 0}}

    def make_keys():
        assert steps == ["inherited", "confined"]
        compute.check_restrictions()
        steps.append("keys")
        return real_keys()

    def sign(public, proof_ref, signer):
        assert steps == ["inherited", "confined", "keys"]
        steps.append("signed")
        if mode == "other-proof":
            proof_ref = bytes([proof_ref[0] ^ 1]) + proof_ref[1:]
        return real_sign(public, proof_ref, signer)

    private_engine.PrivateEngine = SyntheticEngine
    compute.keys = make_keys
    compute.sign_funding_ack = sign
    if mode == "no-child-filter":
        # Denial control. The real admission check must refuse to create keys.
        private_isolation.install = lambda: None
    with os.fdopen(int(source), "rb", buffering=0) as src, \
            os.fdopen(int(sink), "wb", buffering=0) as dst:
        for stream in (src, dst):
            os.set_inheritable(stream.fileno(), False)
        compute.run_child(src, dst, path)


def _controller(mode, port):
    import private_boot
    import private_serving_filter
    import private_worker as worker
    import qwen_gpu

    # This *same* loopback endpoint must be reachable without the controller
    # filter. ECONNREFUSED, timeout or an isolated network is not a denial.
    with socket.create_connection(("127.0.0.1", port), timeout=4) as control:
        control.sendall(b"public")
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", 22))
    if mode == "no-controller-filter":
        # Only the install operation is absent. Keep the production kernel
        # checks intact and require refusal before TLS setup or listen().
        private_serving_filter._install_filter = lambda: None
        try:
            private_serving_filter.install_serving_policy(listener)
        except private_serving_filter.ServingPolicyError as exc:
            assert str(exc) == "kernel allowed a forbidden socket operation"
            assert not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            listener.close()
            print("refused", flush=True)
            return
        raise AssertionError("unrestricted controller admitted")
    private_serving_filter.install_serving_policy(listener)
    _blocked_connect(port)
    private_boot.check_unrestricted_process_is_rejected()
    context, der = worker.server_context()
    listener.listen(1)
    listener.settimeout(15)
    print("locked", flush=True)

    def launch(args, **kwargs):
        # Keep the actual worker pipes, scratch checks and process lifecycle.
        # Substitute only the test entrypoint that installs the CPU fixture.
        assert args[1:5] == ["-I", "-B", "-u", "/opt/timp/private_compute.py"]
        command = [*args[:4], str(_HERE), "child", mode, str(port), *args[5:]]
        return subprocess.Popen(command, **kwargs)

    worker.subprocess = SimpleNamespace(Popen=launch, DEVNULL=subprocess.DEVNULL,
                                        TimeoutExpired=subprocess.TimeoutExpired)
    qwen_gpu.collect = lambda nonce: {"nonce": nonce.hex()}
    events = []
    public = {}
    real_receive = worker.receive

    def receive(stream, *args):
        value = real_receive(stream, *args)
        if stream is peer:
            if "funding" in value:
                assert set(value) == {"funding", "terms", "buyer"}
                public.update(value)
                events.append("public")
            elif "sealed" in value:
                assert set(value) == {"sealed"}
                events.append("sealed")
        return value

    def google(challenge):
        events.append("challenge")
        return 1, {"token": "synthetic", "binding": challenge.hex()}

    def funding(lease, channel):
        assert lease == 1 and public["funding"] == channel.hex()
        events.append("state")
        return worker.abi(["(address,address,bytes32,uint64,uint32[4],uint8)",
                           "address", "uint128", "uint128", "bool"],
                          [worker.terms_from_dict(public["terms"]).as_tuple(),
                           public["buyer"], 10_000, 0, False])

    server = SimpleNamespace(
        model_path="synthetic", der=der, deliveries=worker.DeliveryQueue(),
        broker=SimpleNamespace(available=lambda: True, google=google, funding=funding),
    )
    worker.receive = receive
    with listener, listener.accept()[0] as raw:
        raw.settimeout(90)
        with context.wrap_socket(raw, server_side=True) as peer:
            worker.order(server, peer, real_receive(peer))
    assert events == ["challenge", "public", "state"] + (["sealed"] if mode == "complete" else [])
    assert len(server.deliveries.records) == int(mode == "complete")
    print("closed", flush=True)


def _buyer(peer, mode, monkeypatch, root):
    from coincurve import PrivateKey
    from nacl.public import PrivateKey as Reader
    import private_client as client
    import private_attestation as attest
    import private_release
    from private_receipt import Session
    import qwen_link

    sent = []
    actual_send = client.send

    def send(handle, frame):
        sent.append(set(frame))
        actual_send(handle, frame)

    claims = {"swversion": ["261200"], "submods": {
        "nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT",
                       "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}]},
    }}

    def synthetic(bundle, challenge, runtime, approved, tls, *_args, **_kwargs):
        identity = bundle["identity"]
        attest._validate_identity(identity, challenge, runtime, approved, tls)
        assert identity["model"] == client.MODEL
        assert bundle["gpu"]["nonce"] == qwen_link.gpu_nonce(identity).hex()
        assert bundle["google"]["binding"] == qwen_link.bound_challenge(identity, bundle["gpu"]).hex()
        return qwen_link.session(bundle, session_factory=Session)

    monkeypatch.setattr(client, "send", send)
    monkeypatch.setattr(client, "appraise_private", synthetic)
    monkeypatch.setattr(client.verify, "fetch_google_jwks", lambda: {"keys": []})
    monkeypatch.setattr(client.verify, "verify_google_token", lambda *_a, **_kw: claims)
    monkeypatch.setattr(client, "_verified_claims", lambda *_a, **_kw: claims)
    runtime = private_release.release_plan()["expected_runtime"]
    hello = {"challenge", "runtime", "max_tokens", "transport"}
    if mode == "no-child-filter":
        with pytest.raises(client.StartupError, match="check_restrictions"):
            client.prove(peer, runtime, 128)
        assert sent == [hello]
        return
    approved = client.prove(peer, runtime, 128)
    buyer, reader = PrivateKey(), Reader.generate()
    address = client.address_from_privkey(buyer)
    opened = []

    def open_channel(terms, salt, *, deposit):
        assert sent == [hello]
        opened.append(True)
        return client.channel_id(client.CHAIN_ID, client.CONTRACT, address, salt, terms, deposit)

    chain = SimpleNamespace(buyer=address, provider=client.SELLER, open=open_channel,
                            w3=SimpleNamespace(eth=SimpleNamespace(block_number=1)))
    prompt = os.urandom(20).hex()
    chat = {"messages": [{"content": prompt, "role": "user"}], "tools": []}
    expected = [hello, {"funding", "buyer", "terms"}]
    if mode == "other-proof":
        with pytest.raises(ValueError, match="invalid funding acknowledgment"):
            client.purchase(peer, approved, chat, chain, buyer, reader, root)
        assert sent == expected
    else:
        result, _ = client.purchase(peer, approved, chat, chain, buyer, reader, root)
        assert result["content"] == prompt[::-1]
        assert sent == expected + [{"sealed"}]
    assert opened == [True]


@pytest.mark.parametrize("mode", _MODES)
def test_kernel_policy_precedes_job_keys_and_disclosure(mode, tmp_path, monkeypatch):
    import private_transport

    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    with socket.socket() as control:
        control.bind(("127.0.0.1", 0))
        control.listen(1)
        control.settimeout(12)
        cmd = [sys.executable, "-I", "-B", "-u", str(_HERE),
               "controller", mode, str(control.getsockname()[1])]
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, close_fds=True) as process:
            status = process.stdout.readline()
            with control.accept()[0] as positive:
                positive.settimeout(1)
                assert positive.recv(16) == b"public"
            if mode == "no-controller-filter":
                assert status == b"refused\n"
                assert process.communicate(timeout=10)[0] == b""
                assert process.returncode == 0
                with pytest.raises(ConnectionRefusedError):
                    socket.create_connection(("127.0.0.1", 22), timeout=3)
                return
            assert status == b"locked\n"
            with socket.create_connection(("127.0.0.1", 22), timeout=90) as client:
                with private_transport.client_context().wrap_socket(client) as peer:
                    _buyer(peer, mode, monkeypatch, tmp_path)
            out, _ = process.communicate(timeout=20)
            if mode == "no-child-filter":
                assert (process.returncode, out) == (1, b"")
            else:
                assert (process.returncode, out) == (0, b"closed\n")
            control.setblocking(False)
            with pytest.raises(BlockingIOError):
                control.accept()


if __name__ == "__main__":
    assert sys.platform == "linux" and platform.machine() in ("aarch64", "x86_64")
    assert os.getuid() == 10001 and sys.flags.isolated and __debug__
    role, mode, port, *rest = sys.argv[1:]
    assert mode in _MODES
    if platform.machine() == "aarch64":
        from test_private_isolation import _use_studio_arm64_test_backend
        _use_studio_arm64_test_backend()
    signal.alarm(150)
    if role == "child":
        _compute(mode, int(port), *rest)
    else:
        assert role == "controller" and not rest
        assert {name for _, name in socket.if_nameindex()} == {"lo"}
        _controller(mode, int(port))
