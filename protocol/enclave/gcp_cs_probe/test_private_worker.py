"""Offline controls for the measured controller and the one-use child."""
import errno
import sys
import time

from eth_abi import encode as abi
from coincurve import PrivateKey
import pytest

from private_worker import (DeliveryQueue, check_funding, validate_hello, child_env)
from private_compute import admit, check_restrictions
from timp.wire import ChannelTerms, address_from_privkey, terms_to_dict

BUYER = address_from_privkey(PrivateKey())
TERMS = ChannelTerms(address_from_privkey(PrivateKey()), address_from_privkey(PrivateKey()),
                     bytes(range(32)), int(time.time())+300, (1, 0, 2, 0))


def test_refuse_key_setup_on_isolation_failure():
    events = []
    def fail():
        events.append("isolation")
        raise PermissionError
    with pytest.raises(PermissionError):
        admit(fail, lambda: events.append("key"))
    assert events == ["isolation"]


def test_only_exact_funding():
    def state(amt=10000, spent=0, closed=False, buyer=BUYER):
        return abi(["(address,address,bytes32,uint64,uint32[4],uint8)", "address",
                    "uint128", "uint128", "bool"], [TERMS.as_tuple(), buyer, amt, spent, closed])
    check_funding(state(), terms_to_dict(TERMS), BUYER)
    for raw in (state(9999), state(spent=1), state(closed=True), state(buyer=TERMS.meter),
                state()[:-1], state()+b"extra"):
        with pytest.raises(ValueError):
            check_funding(raw, terms_to_dict(TERMS), BUYER)


def test_hello_has_no_private_fields():
    hello = dict(challenge="ab"*32, runtime="sha256:"+"cd"*32, transport="padded-v1", max_tokens=32)
    validate_hello(hello)
    for bad in (dict(prompt="sent too early"), dict(max_tokens=1), dict(max_tokens=32.0),
                dict(runtime="default"), dict(challenge="")):
        with pytest.raises(ValueError):
            validate_hello({**hello, **bad})


@pytest.mark.parametrize("transport", [None, "legacy", "padded-v2", True])
def test_unapproved_transport_is_rejected_before_setup(monkeypatch, transport):
    import private_worker
    frames = []
    hello = dict(challenge="ab"*32, runtime="sha256:"+"cd"*32, max_tokens=32)
    if transport is not None:
        hello["transport"] = transport
    monkeypatch.setattr(private_worker, "send", lambda _, frame: frames.append(frame))
    private_worker.order(None, None, hello)
    assert frames == [{"rejected": "unsupported_profile"}]


def test_no_inherited_proxy_or_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "invalid")
    a, b = child_env(tmp_path/"a"), child_env(tmp_path/"b")
    assert "HTTP_PROXY" not in a
    for key in ("HOME", "TMPDIR", "HF_HOME", "VLLM_CACHE_ROOT", "TORCHINDUCTOR_CACHE_DIR"):
        assert a[key] != b[key] and str(tmp_path/"a") in a[key]
    assert a["VLLM_USE_V1"] == "0" and a["HF_HUB_OFFLINE"] == "1"


def test_public_queue_replay_until_expiry():
    queue = DeliveryQueue()
    record = {"envelope": {"valid_until": int(time.time())+30}, "buyer": BUYER, "meter": TERMS.meter}
    queue.put(record)
    assert queue.next([], timeout=0) == record == queue.next([], timeout=0)
    with pytest.raises(ValueError):
        queue.put(dict(record, chat={}))
    assert queue.next([], timeout=0, now=int(time.time())+31) is None


@pytest.mark.parametrize(("stage", "code"), [("model", 70), ("artifacts", 71),
                                                ("helper_timeout", 72),
                                                ("helper_failure", 73)])
def test_prelisten_failures_exit_with_fixed_codes_without_serving(monkeypatch, stage, code, capsys):
    import subprocess
    import private_worker as worker

    events = []
    server = type("Server", (), {
        "server_activate": lambda self: events.append("activate"),
        "serve_forever": lambda self: events.append("serve"),
    })()
    monkeypatch.setattr(worker.os, "getresuid", lambda: (10001,) * 3, raising=False)
    if stage == "model":
        monkeypatch.setitem(sys.modules, "qwen_stage", type("Stage", (), {
            "stage_model": staticmethod(lambda: (_ for _ in ()).throw(ValueError("private path"))),
        }))
    else:
        monkeypatch.setitem(sys.modules, "qwen_stage", type("Stage", (), {
            "stage_model": staticmethod(lambda: "/model"),
        }))
    if stage == "artifacts":
        monkeypatch.setitem(sys.modules, "private_model_controls", type("Controls", (), {
            "run": staticmethod(lambda _: (_ for _ in ()).throw(ValueError("private artifact"))),
        }))
    else:
        monkeypatch.setitem(sys.modules, "private_model_controls", type("Controls", (), {
            "run": staticmethod(lambda _: ["M02", "M03", "M04", "M05", "M06", "M07", "M10"]),
        }))
    if stage in ("helper_timeout", "helper_failure"):
        def rehearse(*_args, **_kwargs):
            if stage == "helper_timeout":
                raise subprocess.TimeoutExpired("helper", 540)
            raise subprocess.CalledProcessError(43, "helper")
        monkeypatch.setattr(worker.subprocess, "run", rehearse)
    monkeypatch.setattr(worker, "server_context", lambda: (events.append("tls"), b"der"))

    with pytest.raises(SystemExit) as exit_info:
        worker.start(server)
    assert exit_info.value.code == code
    assert events == []
    assert capsys.readouterr() == ("", "")


def test_require_effective_denial_before_key_creation(monkeypatch):
    def blocked(*args):
        raise PermissionError(errno.EPERM, "isolated")
    def other(*args):
        raise FileNotFoundError
    with pytest.raises(RuntimeError):
        check_restrictions()
    monkeypatch.setattr("private_compute.socket.socket", blocked)
    monkeypatch.setattr("private_compute.os.open", other)
    with pytest.raises(FileNotFoundError):
        check_restrictions()
    monkeypatch.setattr("private_compute.os.open", blocked)
    check_restrictions()


def test_cancellation_preempts_delivery():
    import io
    import private_worker as worker
    class Pending(io.BytesIO):
        def pending(self):
            return True
    peer, src, dst = Pending(), io.BytesIO(), io.BytesIO()
    worker.send(peer, {"cancel": True})
    peer.seek(0)
    queue = DeliveryQueue()
    assert worker.relay(peer, src, dst, TERMS.meter, BUYER) is None
    assert queue.next([], timeout=0) is None
    dst.seek(0)
    assert worker.receive(dst) == {"cancel": True}


@pytest.mark.parametrize("case", ["first", "second", "lost"])
def test_failed_setup_stops_controller_before_next_order(monkeypatch, case):
    import io
    import private_worker as worker
    frames = iter(([{"stage": "warm"}] if case == "second" else [])
                  + ([] if case == "lost" else [{"failure": "isolate"}]))
    monkeypatch.setattr(worker, "waiting", lambda *args: next(frames))
    def stop(status):
        raise SystemExit(status)

    monkeypatch.setattr(worker.os, "_exit", stop)
    peer = io.BytesIO()
    with pytest.raises(SystemExit, match="1"):
        worker.await_admission(peer, None)
    if case != "lost":
        peer.seek(0)
        assert worker.receive(peer) == {"failure": "isolate"}


def test_unsupported_sampling_rejected_before_worker_start(monkeypatch):
    import private_worker
    frames = []
    monkeypatch.setattr(private_worker, "send", lambda _, frame: frames.append(frame))
    hello = dict(challenge="ab"*32, runtime="sha256:"+"cd"*32, transport="padded-v1", max_tokens=32, temperature=0.7)
    private_worker.order(None, None, hello)
    assert frames == [{"rejected": "unsupported_profile"}]


def test_no_unsealed_stream_data_forwarded(monkeypatch):
    import io
    import private_worker as worker
    class Peer(io.BytesIO):
        def pending(self):
            return False

    peer, src, dst = Peer(), io.BytesIO(), io.BytesIO()
    queue = DeliveryQueue()
    worker.send(src, {"delta": "synthetic-private-canary"})
    src.seek(0)
    monkeypatch.setattr(worker.select, "select", lambda *_: ([src], [], []))
    with pytest.raises(ValueError):
        worker.relay(peer, src, dst, TERMS.meter, BUYER)
    assert not peer.getvalue() and queue.next([], timeout=0) is None


@pytest.mark.parametrize("outcome", ["normal", "disconnect", "cleanup", "nonzero", "cancel", "probe", "failed_probe"])
def test_order_defers_publication_until_after_cleanup(monkeypatch, outcome):
    import contextlib
    from types import SimpleNamespace
    import private_worker as worker
    import qwen_gpu
    import qwen_worker

    events = []
    proc = SimpleNamespace(returncode=None)
    src, dst, peer = object(), object(), SimpleNamespace(settimeout=lambda _: None)
    record = {"envelope": {"valid_until": int(time.time()) + 30}, "meter": TERMS.meter, "buyer": BUYER}
    server = SimpleNamespace(deliveries=DeliveryQueue(), model_path="unused", der=b"synthetic")

    @contextlib.contextmanager
    def process(_, **kwargs):
        def checkpoint():
            events.append("baseline")
            return proc
        yield src, dst, checkpoint
        assert server.deliveries.next([], timeout=0) is None
        events.append("cleanup")
        proc.returncode = 1 if outcome in ("nonzero", "failed_probe") else 0
        if outcome == "cleanup":
            kwargs["on_failure"]("changed")
            raise RuntimeError

    def deliver(stream, frame):
        if stream is peer:
            events.append(next(iter(frame)))
            if outcome == "disconnect" and "envelope" in frame:
                raise BrokenPipeError

    monkeypatch.setattr(worker, "child", process)
    monkeypatch.setattr(worker, "await_admission", lambda *_: {"meter": TERMS.meter})
    monkeypatch.setattr(worker, "gpu_nonce", lambda *_: b"")
    monkeypatch.setattr(worker, "bound_challenge", lambda *_: b"")
    monkeypatch.setattr(qwen_gpu, "collect", lambda *_: {})
    monkeypatch.setattr(qwen_worker, "google", lambda *_: {})
    monkeypatch.setattr(worker, "send", deliver)
    request = {"probe": "finish"} if outcome.endswith("probe") else {"sealed": ""}
    monkeypatch.setattr(worker, "receive", lambda *_: request)
    monkeypatch.setattr(worker, "validate_private_ciphertext", lambda *_: None)
    monkeypatch.setattr(worker, "waiting", lambda *_: {"buyer": BUYER})
    monkeypatch.setattr(worker, "confirm_funding", lambda *_: None)
    monkeypatch.setattr(worker, "relay", lambda *_: None if outcome == "cancel" else record)
    worker.order(server, peer, dict(challenge="ab"*32, runtime="sha256:"+"cd"*32,
                                    transport="padded-v1", max_tokens=32))
    paid = outcome in ("normal", "disconnect")
    expected = "envelope" if paid else ("cancelled" if outcome == "cancel" else "rejected")
    if outcome == "probe":
        expected = "probe"
    # Neither a paid job nor a failed private cleanup may publish probe details.
    assert events == ["baseline", "identity", "cleanup", expected]
    assert server.deliveries.next([], timeout=0) == (record if paid else None)
