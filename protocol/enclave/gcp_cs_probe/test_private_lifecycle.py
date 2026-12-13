"""Synthetic lifecycle checks for the one-use private inference child.

These tests exercise private_worker.child with real spawned processes and pipe
endpoints. A standard-library fixture stands in for the model engine; no
attestation, model, wallet, network, or settlement result is fabricated.
"""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys

import pytest

import private_engine
import private_worker


_FIXTURE = r'''
import json, os, resource, sys
from pathlib import Path

# Stand in for the launcher's limit in this fixture process only.
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
source_fd, sink_fd, mode = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]

def read_exact(size):
    data = bytearray()
    while len(data) < size:
        part = os.read(source_fd, size - len(data))
        if not part:
            raise EOFError
        data.extend(part)
    return bytes(data)

def receive():
    size = int.from_bytes(read_exact(4), "big")
    return json.loads(read_exact(size))

def send(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    packet = len(raw).to_bytes(4, "big") + raw
    while packet:
        count = os.write(sink_fd, packet)
        packet = packet[count:]

root = Path(os.environ["TMPDIR"]).resolve()
cache_names = ("HF_HOME", "XDG_CACHE_HOME", "VLLM_CACHE_ROOT", "TRITON_CACHE_DIR",
               "TORCHINDUCTOR_CACHE_DIR", "CUDA_CACHE_PATH")
private_cache = all(Path(os.environ[name]).is_relative_to(root) for name in cache_names)
core_disabled = resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
start = receive()
send({"stage": "warm", "private_cache": private_cache, "core_disabled": core_disabled})
if mode == "cancel":
    cancelled = receive() == {"cancel": True}
    send({"cancelled": cancelled, "claim_created": False})
elif mode in ("crash", "clean-crash"):
    if receive() != {"authorized": True}:
        os._exit(74)
    if mode == "clean-crash":
        os._exit(73)
    (root / "synthetic-private-canary").write_bytes(b"synthetic-private-canary")
    os._exit(73)
elif mode == "echo":
    request = receive()
    send({"request": request, "private_cache": private_cache})
else:
    os._exit(75)
'''


class _SyntheticMutationGuard:
    """Injection for process-fixture tests; Linux behavior is tested separately."""

    def __init__(self, _root: Path):
        self.closed = False

    def start(self):
        return None

    def check_clean(self):
        return None

    def close(self):
        self.closed = True


def _fixture_child(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    roots: list[Path] = []
    processes: list[subprocess.Popen[bytes]] = []
    stream_policy: list[bool] = []
    real_temporary_directory = private_worker.tempfile.TemporaryDirectory
    real_popen = private_worker.subprocess.Popen

    def track_temp_directory(*args, **kwargs):
        context = real_temporary_directory(*args, **kwargs)
        roots.append(Path(context.name))
        return context

    def fixture_popen(command, *args, **kwargs):
        command = list(command)
        if (len(command) < 8 or command[4] != "/opt/timp/private_compute.py"
                or len(tuple(kwargs.get("pass_fds", ()))) != 2):
            raise AssertionError("child command or anonymous pipe contract changed")
        stream_policy.append(
            kwargs.get("stdin") == subprocess.DEVNULL
            and kwargs.get("stdout") == subprocess.DEVNULL
            and kwargs.get("stderr") == subprocess.DEVNULL
        )
        fixture_command = command[:4] + ["-c", _FIXTURE, *command[5:]]
        process = real_popen(fixture_command, *args, **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(private_worker.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(private_worker.tempfile, "TemporaryDirectory", track_temp_directory)
    monkeypatch.setattr(private_worker.subprocess, "Popen", fixture_popen)
    if not sys.platform.startswith("linux"):
        monkeypatch.setattr(private_worker, "ScratchMutationGuard", _SyntheticMutationGuard)
    return roots, processes, stream_policy


def _start(src, dst):
    private_worker.send(dst, {"fixture": "engine-only", "kind": "synthetic"})
    warm = private_worker.receive(src)
    assert warm == {"stage": "warm", "private_cache": True, "core_disabled": True}


def _assert_clean(roots: list[Path], tmp_path: Path):
    assert roots
    assert all(not root.exists() for root in roots)
    assert list(tmp_path.iterdir()) == []


def test_p04_explicit_cancellation_releases_child_without_claim(monkeypatch, tmp_path):
    roots, processes, stream_policy = _fixture_child(monkeypatch, tmp_path)
    class PendingPeer(io.BytesIO):
        def pending(self):
            return True

    peer = PendingPeer()
    private_worker.send(peer, {"cancel": True})
    peer.seek(0)
    deliveries = private_worker.DeliveryQueue()

    with private_worker.child("cancel") as (src, dst, checkpoint):
        _start(src, dst)
        checkpoint()
        cancelled = private_worker.relay(peer, src, dst, "synthetic-meter", "synthetic-buyer")
        assert private_worker.receive(src) == {"cancelled": True, "claim_created": False}
        assert deliveries.next([], timeout=0) is None
        assert cancelled is None

    assert processes[0].returncode == 0
    assert stream_policy == [True]
    _assert_clean(roots, tmp_path)


def test_p05_crash_after_authorization_leaves_no_core_or_persistent_canary(monkeypatch, tmp_path):
    roots, processes, stream_policy = _fixture_child(monkeypatch, tmp_path)

    def stop(code):
        assert all(not root.exists() for root in roots)
        raise SystemExit(code)
    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with pytest.raises(SystemExit, match="1"):
        with private_worker.child("crash") as (src, dst, checkpoint):
            _start(src, dst)
            checkpoint()
            private_worker.send(dst, {"authorized": True})
            with pytest.raises(EOFError):
                private_worker.receive(src)

    assert processes[0].returncode == 73
    assert stream_policy == [True]
    _assert_clean(roots, tmp_path)
    assert not list(tmp_path.rglob("core*"))
    assert not list(tmp_path.rglob("synthetic-private-canary"))


def test_p05_clean_crash_reaps_before_reusing_controller(monkeypatch, tmp_path):
    roots, processes, _ = _fixture_child(monkeypatch, tmp_path)
    with private_worker.child("clean-crash") as (src, dst, checkpoint):
        _start(src, dst)
        checkpoint()
        private_worker.send(dst, {"authorized": True})
        with pytest.raises(EOFError):
            private_worker.receive(src)
    assert processes[0].returncode == 73
    _assert_clean(roots, tmp_path)


def test_child_closes_guard_when_final_digest_fails(monkeypatch, tmp_path):
    roots, processes, _ = _fixture_child(monkeypatch, tmp_path)
    guards = []

    class TrackingGuard(_SyntheticMutationGuard):
        def __init__(self, root):
            super().__init__(root)
            guards.append(self)

    monkeypatch.setattr(private_worker, "ScratchMutationGuard", TrackingGuard)
    digest_calls = 0

    def digest(_root):
        nonlocal digest_calls
        digest_calls += 1
        if digest_calls == 1:
            return b"baseline"
        raise ValueError("synthetic digest failure")

    def stop(status):
        assert all(guard.closed for guard in guards)
        raise SystemExit(status)

    monkeypatch.setattr(private_worker, "scratch_digest", digest)
    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with pytest.raises(SystemExit, match="1"):
        with private_worker.child("cancel") as (src, dst, checkpoint):
            _start(src, dst)
            checkpoint()
            private_worker.send(dst, {"cancel": True})

    assert digest_calls == 2
    assert guards and all(guard.closed for guard in guards)
    assert processes[0].returncode == 0
    _assert_clean(roots, tmp_path)


def test_p06_restart_uses_a_fresh_child_and_private_cache(monkeypatch, tmp_path):
    roots, processes, _ = _fixture_child(monkeypatch, tmp_path)
    observed = []
    for buyer, canary in (("buyer-one", "synthetic-canary-one"),
                          ("buyer-two", "synthetic-canary-two")):
        with private_worker.child("echo") as (src, dst, checkpoint):
            _start(src, dst)
            checkpoint()
            private_worker.send(dst, {"buyer": buyer, "prompt": canary})
            observed.append(private_worker.receive(src))
        assert processes[-1].returncode == 0
        assert not roots[-1].exists()

    assert len(roots) == 2 and roots[0] != roots[1]
    assert observed[0]["request"]["prompt"] == "synthetic-canary-one"
    assert observed[1]["request"]["prompt"] == "synthetic-canary-two"
    assert "synthetic-canary-one" not in repr(observed[1])
    assert "synthetic-canary-two" not in repr(observed[0])
    _assert_clean(roots, tmp_path)


def test_p07_p08_overlapping_children_keep_prompts_and_caches_separate(monkeypatch, tmp_path):
    roots, processes, stream_policy = _fixture_child(monkeypatch, tmp_path)
    assert private_engine.profile(32)["runtime"]["enable_prefix_caching"] is False
    assert private_engine.profile(32)["runtime"]["max_num_seqs"] == 1

    with contextlib.ExitStack() as children:
        channels = [children.enter_context(private_worker.child("echo")) for _ in range(2)]
        for src, dst, checkpoint in channels:
            _start(src, dst)
            checkpoint()
        assert len(processes) == 2 and all(process.poll() is None for process in processes)
        requests = [
            {"buyer": "buyer-alpha", "prompt": "shared synthetic prefix alpha-only-canary"},
            {"buyer": "buyer-beta", "prompt": "shared synthetic prefix beta-only-canary"},
        ]
        for (_, dst, _), request in zip(channels, requests, strict=True):
            private_worker.send(dst, request)
        replies = [private_worker.receive(src) for src, _, _ in channels]

    assert replies[0]["request"] == requests[0]
    assert replies[1]["request"] == requests[1]
    assert "beta-only-canary" not in repr(replies[0])
    assert "alpha-only-canary" not in repr(replies[1])
    assert len(roots) == 2 and roots[0] != roots[1]
    assert all(not root.exists() for root in roots)
    assert stream_policy == [True, True]
    _assert_clean(roots, tmp_path)


@pytest.mark.parametrize("outcome", ["slow", "stuck", "unreaped"])
def test_bounded_gpu_shutdown_never_reuses_an_unreaped_worker(monkeypatch, tmp_path, outcome):
    events = []

    class Process:
        returncode = None

        def wait(self, timeout):
            events.append(("wait", timeout))
            if outcome == "slow" and timeout >= 15:
                self.returncode = 0
            elif outcome == "stuck" and "kill" in events:
                self.returncode = -9
            else:
                raise subprocess.TimeoutExpired("synthetic", timeout)
            return self.returncode

        def kill(self):
            events.append("kill")

    def stop(status):
        raise SystemExit(status)

    proc = Process()
    monkeypatch.setattr(private_worker.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(private_worker.subprocess, "Popen", lambda *a, **kw: proc)
    monkeypatch.setattr(private_worker, "ScratchMutationGuard", _SyntheticMutationGuard)
    monkeypatch.setattr(private_worker.os, "_exit", stop)
    failures = []
    ctx = pytest.raises(SystemExit) if outcome == "unreaped" else contextlib.nullcontext()
    with ctx, private_worker.child("fixture", on_failure=failures.append) as (_, _, checkpoint):
        assert checkpoint() is proc

    if outcome == "slow":
        assert proc.returncode == 0 and "kill" not in events
    else:
        assert events.count("kill") == 1
        assert proc.returncode == (-9 if outcome == "stuck" else None)
    assert failures == (["timeout"] if outcome == "unreaped" else [])
    assert all(0 < event[1] <= 60 for event in events if event != "kill")
    assert not list(tmp_path.iterdir())
