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
    guest_roots = (tmp_path / "guest-var-tmp", tmp_path / "guest-dev-shm")
    tmp_watch_root = tmp_path / "guest-tmp"
    for root in (*guest_roots, tmp_watch_root):
        root.mkdir()
    monkeypatch.setattr(private_worker, "GUEST_WATCH_ROOTS", guest_roots, raising=False)
    monkeypatch.setattr(private_worker, "TMP_ENTRY_WATCH_ROOT", tmp_watch_root, raising=False)
    if not sys.platform.startswith("linux"):
        monkeypatch.setattr(private_worker, "ScratchMutationGuard", _SyntheticMutationGuard)
        monkeypatch.setattr(private_worker, "TmpEntryMutationGuard", _SyntheticMutationGuard,
                            raising=False)
    return roots, processes, stream_policy


def _start(src, dst):
    private_worker.send(dst, {"fixture": "engine-only", "kind": "synthetic"})
    warm = private_worker.receive(src)
    assert warm == {"stage": "warm", "private_cache": True, "core_disabled": True}


def _assert_clean(roots: list[Path], tmp_path: Path):
    assert roots
    assert all(not root.exists() for root in roots)
    guest_roots = set(private_worker.GUEST_WATCH_ROOTS)
    tmp_watch_root = private_worker.TMP_ENTRY_WATCH_ROOT
    assert set(tmp_path.iterdir()) == guest_roots | {tmp_watch_root}
    assert all(root.is_dir() and list(root.iterdir()) == []
               for root in guest_roots | {tmp_watch_root})


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify guard is Linux-only")
def test_private_child_tmp_entry_watch_rejects_transient_direct_entry(monkeypatch, tmp_path):
    roots, processes, _ = _fixture_child(monkeypatch, tmp_path)
    tmp_root = private_worker.TMP_ENTRY_WATCH_ROOT
    transient = tmp_root / "synthetic-private-label"
    failures = []

    def stop(status):
        raise SystemExit(status)

    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with pytest.raises(SystemExit, match="80"):
        with private_worker.child("echo", on_failure=lambda reason: failures.append(reason) or 80) as (
            src, dst, checkpoint
        ):
            _start(src, dst)
            checkpoint()
            transient.write_bytes(b"synthetic")
            transient.unlink()
            private_worker.send(dst, {"synthetic": True})
            private_worker.receive(src)

    assert failures == ["changed"]
    assert processes[0].returncode == 0
    assert all(not root.exists() for root in roots)
    assert not transient.exists()
    assert "synthetic-private-label" not in repr(failures)


def test_guest_watch_detects_same_size_external_scratch_change(monkeypatch, tmp_path):
    roots, processes, _ = _fixture_child(monkeypatch, tmp_path)
    guest_root = private_worker.GUEST_WATCH_ROOTS[0]
    artifact = guest_root / "synthetic-label-file"
    artifact.write_bytes(b"before")
    failures = []

    def stop(status):
        raise SystemExit(status)

    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with pytest.raises(SystemExit, match="80"):
        with private_worker.child("echo", on_failure=lambda reason: failures.append(reason) or 80) as (
            src, dst, checkpoint
        ):
            _start(src, dst)
            checkpoint()
            artifact.write_bytes(b"change")
            private_worker.send(dst, {"synthetic": True})
            private_worker.receive(src)

    assert failures == ["changed"]
    assert processes[0].returncode == 0
    assert artifact.read_bytes() == b"change"
    assert all(not root.exists() for root in roots)
    assert "synthetic-label-file" not in repr(failures)


def test_guest_watch_detects_transient_create_and_delete(monkeypatch, tmp_path):
    roots, processes, _ = _fixture_child(monkeypatch, tmp_path)
    guest_root = private_worker.GUEST_WATCH_ROOTS[1]
    artifact = guest_root / "synthetic-transient-label"
    failures = []
    transient_event = [False]

    class EventInjectionGuard(_SyntheticMutationGuard):
        def __init__(self, root):
            super().__init__(root)
            self.root = root

        def check_clean(self):
            if self.root == guest_root and transient_event[0]:
                raise ValueError("scratch mutation detected")

    def stop(status):
        raise SystemExit(status)

    if not sys.platform.startswith("linux"):
        monkeypatch.setattr(private_worker, "ScratchMutationGuard", EventInjectionGuard)
    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with pytest.raises(SystemExit, match="80"):
        with private_worker.child("echo", on_failure=lambda reason: failures.append(reason) or 80) as (
            src, dst, checkpoint
        ):
            _start(src, dst)
            checkpoint()
            artifact.write_bytes(b"synthetic")
            artifact.unlink()
            if not sys.platform.startswith("linux"):
                transient_event[0] = True
            private_worker.send(dst, {"synthetic": True})
            private_worker.receive(src)

    assert failures == ["changed"]
    assert processes[0].returncode == 0
    assert all(not root.exists() for root in roots)
    assert "guest-dev-shm" not in repr(failures)


def test_later_watch_setup_transient_event_invalidates_earlier_guard(monkeypatch, tmp_path):
    _roots, processes, _ = _fixture_child(monkeypatch, tmp_path)
    first_guest_root, second_guest_root = private_worker.GUEST_WATCH_ROOTS
    transient = first_guest_root / "synthetic-setup-transient"
    earlier_watch_changed = [False]

    class SetupRaceGuard(_SyntheticMutationGuard):
        def __init__(self, root):
            super().__init__(root)
            self.root = root

        def start(self):
            if self.root == second_guest_root:
                transient.write_bytes(b"marker")
                transient.unlink()
                earlier_watch_changed[0] = True

        def check_clean(self):
            if self.root == first_guest_root and earlier_watch_changed[0]:
                raise ValueError("synthetic watch event")

    failures = []

    def stop(status):
        raise SystemExit(status)

    monkeypatch.setattr(private_worker, "ScratchMutationGuard", SetupRaceGuard)
    monkeypatch.setattr(private_worker.os, "_exit", stop)
    setup_errors = []
    with pytest.raises(SystemExit, match="80"):
        with private_worker.child(
            "echo", on_failure=lambda reason: failures.append(reason) or 80
        ) as (src, dst, checkpoint):
            _start(src, dst)
            try:
                checkpoint()
            except ValueError as error:
                setup_errors.append(str(error))
            if not setup_errors:
                private_worker.send(dst, {"synthetic": True})
                private_worker.receive(src)

    assert setup_errors == ["scratch mutation guard setup failed"]
    assert processes[0].returncode == 1
    assert failures == ["watch"]
    assert not transient.exists()
    assert str(first_guest_root) not in repr(failures)


def test_later_guest_guard_failure_closes_earlier_guards(monkeypatch, tmp_path):
    _roots, _processes, _ = _fixture_child(monkeypatch, tmp_path)
    guards = []

    class FailingGuard(_SyntheticMutationGuard):
        def __init__(self, root):
            super().__init__(root)
            self.root = root
            guards.append(self)

        def start(self):
            if len(guards) == 3:
                raise ValueError("synthetic path must not escape")

    monkeypatch.setattr(private_worker, "ScratchMutationGuard", FailingGuard)
    failures = []

    def stop(status):
        raise SystemExit(status)

    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with pytest.raises(SystemExit, match="80"):
        with private_worker.child("echo", on_failure=lambda reason: failures.append(reason) or 80) as (
            src, dst, checkpoint
        ):
            _start(src, dst)
            with pytest.raises(ValueError) as error:
                checkpoint()
            assert "synthetic path" not in str(error.value)

    assert len(guards) == 3
    assert all(guard.closed for guard in guards)
    assert failures == ["watch"]


@pytest.mark.parametrize("guest_roots", [(), [Path("/tmp/unsupported")], (Path("relative"),)])
def test_unsupported_guest_watch_roots_fail_closed_without_path_output(
    monkeypatch, tmp_path, guest_roots
):
    _roots, _processes, _ = _fixture_child(monkeypatch, tmp_path)
    monkeypatch.setattr(private_worker, "GUEST_WATCH_ROOTS", guest_roots)
    failures = []

    def stop(status):
        raise SystemExit(status)

    monkeypatch.setattr(private_worker.os, "_exit", stop)
    with pytest.raises(SystemExit, match="80"):
        with private_worker.child("echo", on_failure=lambda reason: failures.append(reason) or 80) as (
            src, dst, checkpoint
        ):
            _start(src, dst)
            with pytest.raises(ValueError) as error:
                checkpoint()
            assert "unsupported" not in str(error.value)
            assert str(tmp_path) not in str(error.value)

    assert failures == ["watch"]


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
        if digest_calls <= 3:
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

    assert digest_calls == 4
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
    guest_roots = (tmp_path / "guest-var-tmp", tmp_path / "guest-dev-shm")
    tmp_watch_root = tmp_path / "guest-tmp"
    for root in (*guest_roots, tmp_watch_root):
        root.mkdir()
    monkeypatch.setattr(private_worker, "GUEST_WATCH_ROOTS", guest_roots, raising=False)
    monkeypatch.setattr(private_worker, "TMP_ENTRY_WATCH_ROOT", tmp_watch_root, raising=False)
    monkeypatch.setattr(private_worker, "TmpEntryMutationGuard", _SyntheticMutationGuard,
                        raising=False)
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
    assert set(tmp_path.iterdir()) == set(guest_roots) | {tmp_watch_root}
    assert all(list(root.iterdir()) == [] for root in (*guest_roots, tmp_watch_root))


def test_lifecycle_sends_sealed_order_only_after_signed_funding_ack(monkeypatch):
    from types import SimpleNamespace

    import private_attestation
    import private_lifecycle_controls
    import private_transport
    import qwen_link

    source, sink = object(), object()
    events = []
    model_id = "sha256:" + "a" * 64
    frames = iter((
        {"stage": "warm"},
        {"identity": {
            "model": model_id,
            "settings": {"profile": {"sampling": {"max_tokens": 128}}},
            "box": "box-key",
            "meter": "0x" + "1" * 40,
            "signer": "0x" + "2" * 40,
        }},
        {"funded": "f" * 130},
    ))
    sent = []
    identity = None
    execution = SimpleNamespace(
        attestation_ref=b"p" * 32,
        meter="0x" + "1" * 40,
    )
    terms = {"provider": "synthetic-provider"}
    buyer = "0x" + "3" * 40
    channel = b"x" * 32
    request = {"funding": channel.hex(), "terms": terms, "buyer": buyer}
    sealed = {"sealed": "synthetic-ciphertext"}

    class Process:
        pid = 101

        @staticmethod
        def poll():
            return None

    process = Process()

    @contextlib.contextmanager
    def child_factory(*_args, **_kwargs):
        yield source, sink, lambda: process

    def send(_sink, frame):
        sent.append(frame)
        events.append(("send", frame))

    def funding_request(_payload):
        events.append(("funding_request",))
        return request

    def validate_funding(candidate, meter):
        events.append(("validate_funding", candidate, meter))
        return dict(candidate)

    def verify_funding_ack(reply, candidate, proof_ref, expected_signer):
        assert reply == {"funded": "f" * 130}
        assert candidate == request
        assert proof_ref == execution.attestation_ref
        assert expected_signer == identity["signer"]
        events.append(("verify_funding_ack",))

    funding = SimpleNamespace(
        MAX_FUNDING_ACK_BYTES=256,
        MAX_FUNDING_REQUEST_BYTES=4096,
        funding_request=funding_request,
        validate_funding=validate_funding,
        verify_funding_ack=verify_funding_ack,
    )
    monkeypatch.setitem(sys.modules, "private_funding", funding)
    monkeypatch.setattr(private_lifecycle_controls, "_scratch_snapshot", lambda: {})
    monkeypatch.setattr(private_attestation, "_validate_identity",
                        lambda value, *_args: (value["settings"], "a" * 64))
    monkeypatch.setattr(private_engine, "profile", lambda _cap: {
        "runtime": {"enable_prefix_caching": False, "max_num_seqs": 1},
    })
    monkeypatch.setitem(sys.modules, "qwen_stage", SimpleNamespace(MODEL_ID=model_id))
    monkeypatch.setattr(qwen_link, "session", lambda *_args, **_kwargs: execution)
    monkeypatch.setattr(private_lifecycle_controls, "_private_order",
                        lambda *_args: (
                            {"synthetic": "private payload", "terms": terms, "buyer": buyer},
                            SimpleNamespace(channel=channel),
                        ))
    monkeypatch.setattr(private_transport, "send", send)
    monkeypatch.setattr(private_transport, "seal_private_order", lambda *_args: sealed)
    monkeypatch.setattr(private_lifecycle_controls.select, "select",
                        lambda ready, *_args: (ready, [], []))

    def next_frame(_source, *_args):
        nonlocal identity
        frame = next(frames)
        if "identity" in frame:
            identity = frame["identity"]
        events.append(("receive", frame))
        return frame

    monkeypatch.setattr(private_transport, "receive", next_frame)
    snapshots = iter(({}, {"compute-synthetic": b"scratch-fingerprint"}, {}))
    monkeypatch.setattr(private_lifecycle_controls, "_scratch_snapshot",
                        lambda: next(snapshots))

    with private_lifecycle_controls._prepared_job(
        child_factory, "/synthetic-model", "a" * 32, "b" * 32,
        private_lifecycle_controls.time.monotonic() + 60,
    ) as job:
        assert len(sent) == 3
        assert sent[0]["max_tokens"] == 128
        assert sent[1]["identity"] == identity
        assert sent[2] == request
        assert "verify_funding_ack" in [event[0] for event in events]
        assert sealed not in sent
        assert job.sealed == sealed
        private_transport.send(job.sink, job.sealed)
        assert sent[-1] == sealed

    labels = [event[0] for event in events]
    assert labels.index("funding_request") < labels.index("validate_funding")
    assert labels.index("validate_funding") < labels.index("send", labels.index("validate_funding"))
    assert labels.index("verify_funding_ack") < labels.index("send", labels.index("verify_funding_ack"))
    assert all(frame != {"authorized": True} for frame in sent)


def test_lifecycle_rejects_invalid_funding_ack_before_releasing_order(monkeypatch):
    from types import SimpleNamespace

    import private_lifecycle_controls
    import private_transport

    source, sink = object(), object()
    request = {"funding": "a" * 64, "terms": {}, "buyer": "buyer"}
    sent = []
    execution = SimpleNamespace(attestation_ref=b"p" * 32, meter="meter")

    def verify_funding_ack(*_args):
        raise ValueError("untrusted invalid detail")

    monkeypatch.setitem(sys.modules, "private_funding", SimpleNamespace(
        MAX_FUNDING_ACK_BYTES=256,
        MAX_FUNDING_REQUEST_BYTES=4096,
        funding_request=lambda _payload: request,
        validate_funding=lambda value, _meter: dict(value),
        verify_funding_ack=verify_funding_ack,
    ))
    monkeypatch.setattr(private_transport, "send", lambda _sink, frame: sent.append(frame))
    monkeypatch.setattr(private_transport, "receive", lambda _source, limit: (
        {"funded": "f" * 130} if limit == 256 else pytest.fail("ack size was not bounded")
    ))
    monkeypatch.setattr(private_lifecycle_controls.select, "select",
                        lambda ready, *_args: (ready, [], []))

    with pytest.raises(RuntimeError, match="synthetic lifecycle funding acknowledgment failed") as error:
        private_lifecycle_controls._request_public_funding(
            source, sink, {"synthetic": "public-only"}, execution,
            {"signer": "signer"}, private_lifecycle_controls.time.monotonic() + 60,
        )

    assert str(error.value) == "synthetic lifecycle funding acknowledgment failed"
    assert sent == [request]
    assert {"sealed": "synthetic-ciphertext"} not in sent


def test_lifecycle_preserves_fixed_child_refusal_during_funding_ack(monkeypatch):
    from types import SimpleNamespace

    import private_lifecycle_controls
    import private_transport

    source, sink = object(), object()
    request = {"funding": "a" * 64, "terms": {}, "buyer": "buyer"}
    sent = []
    monkeypatch.setitem(sys.modules, "private_funding", SimpleNamespace(
        MAX_FUNDING_ACK_BYTES=256,
        MAX_FUNDING_REQUEST_BYTES=4096,
        funding_request=lambda _payload: request,
        validate_funding=lambda value, _meter: dict(value),
        verify_funding_ack=lambda *_args: pytest.fail("startup refusal was verified"),
    ))
    monkeypatch.setattr(private_transport, "send", lambda _sink, frame: sent.append(frame))
    monkeypatch.setattr(private_transport, "receive", lambda _source, _limit: {
        "failure": "mapping_shm_deleted",
    })
    monkeypatch.setattr(private_lifecycle_controls.select, "select",
                        lambda ready, *_args: (ready, [], []))

    with pytest.raises(private_lifecycle_controls.StartupFailure) as failure:
        private_lifecycle_controls._request_public_funding(
            source, sink, {"synthetic": "public-only"},
            SimpleNamespace(attestation_ref=b"p" * 32, meter="meter"),
            {"signer": "signer"}, private_lifecycle_controls.time.monotonic() + 60,
        )

    assert failure.value.code == 84
    assert sent == [request]


def test_lifecycle_releases_overlapping_orders_only_after_both_acks(monkeypatch):
    from types import SimpleNamespace

    import private_lifecycle_controls
    import private_transport

    events = []
    jobs = []
    frames = {}

    @contextlib.contextmanager
    def prepared(*_args, **_kwargs):
        index = len(jobs)
        source, sink = object(), object()
        process = SimpleNamespace(pid=index + 10, returncode=None, poll=lambda: None)
        generation = chr(ord("a") + index) * 64
        identity = {
            "settings": {"generation": generation},
            "box": f"box-{index}",
            "meter": f"meter-{index}",
            "signer": f"signer-{index}",
        }
        job = SimpleNamespace(
            source=source, sink=sink, process=process, identity=identity,
            scratch_fingerprint=f"scratch-{index}".encode(),
            sealed={"sealed": f"synthetic-ciphertext-{index}"},
            public_marker=f"public-{index}", random_marker=f"random-{index}",
            first_delta=None, finished=None, result=None, parts=[], next_delta=0,
        )
        jobs.append(job)
        events.append(("ack_verified", index))
        frames[source] = iter((
            {"delta": "synthetic"},
            {"envelope": {}, "buyer": "buyer", "meter": "meter"},
        ))
        try:
            yield job
        finally:
            process.returncode = 0

    def send(_sink, frame):
        events.append(("send", frame))

    def receive(source):
        return next(frames[source])

    starts = {10: 10.0, 11: 11.0}
    finishes = {10: 14.0, 11: 13.0}

    def open_delta(job, _frame, _markers):
        if job.first_delta is None:
            job.first_delta = starts[job.process.pid]

    def finish_job(job, _frame):
        job.finished = finishes[job.process.pid]
        job.result = {"content": f"{job.public_marker} {job.random_marker}", "status": "complete"}

    monkeypatch.setattr(private_lifecycle_controls, "_prepared_locked", prepared)
    monkeypatch.setattr(private_lifecycle_controls, "_open_delta", open_delta)
    monkeypatch.setattr(private_lifecycle_controls, "_finish_job", finish_job)
    monkeypatch.setattr(private_lifecycle_controls, "_ensure_no_marker_bytes", lambda *_args: None)
    monkeypatch.setattr(private_lifecycle_controls.select, "select",
                        lambda ready, *_args: (list(ready), [], []))
    monkeypatch.setattr(private_transport, "send", send)
    monkeypatch.setattr(private_transport, "receive", receive)
    random_markers = iter(("c" * 32, "d" * 32))
    monkeypatch.setattr(private_lifecycle_controls.secrets, "token_hex",
                        lambda _size: next(random_markers))

    private_lifecycle_controls._run_restart_and_overlap(
        lambda: None, "/synthetic-model", private_lifecycle_controls.time.monotonic() + 60,
        ["prior-marker"], [(b"prior-scratch", {
            "settings": {"generation": "z" * 64}, "box": "prior-box",
            "meter": "prior-meter", "signer": "prior-signer",
        })],
    )

    ack_positions = [index for index, event in enumerate(events) if event[0] == "ack_verified"]
    order_positions = [index for index, event in enumerate(events) if event[0] == "send"]
    assert len(ack_positions) == 2 and len(order_positions) == 2
    assert max(ack_positions) < min(order_positions)
    assert [events[index][1] for index in order_positions] == [job.sealed for job in jobs]
    assert all(events[index][1] != {"authorized": True} for index in order_positions)
