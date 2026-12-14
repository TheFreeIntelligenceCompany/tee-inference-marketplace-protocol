"""Offline controls for the measured controller and the one-use child."""
import errno
import sys
import time

from eth_abi import encode as abi
from coincurve import PrivateKey
import pytest

from private_worker import (DeliveryQueue, check_funding, validate_hello, child_env)
from private_compute import admit, check_restrictions
from timp.execution_evidence import FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES
from timp.wire import (ChannelTerms, ClaimEnvelope, FinalReceipt, MeterCounts,
                       address_from_privkey, envelope_to_dict, terms_to_dict)

BUYER = address_from_privkey(PrivateKey())
TERMS = ChannelTerms(address_from_privkey(PrivateKey()), address_from_privkey(PrivateKey()),
                     bytes(range(32)), int(time.time())+300, (1, 0, 2, 0))


def public_record(*, buyer=BUYER, meter=TERMS.meter, encrypted_bytes=None):
    size = (FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES
            if encrypted_bytes is None else encrypted_bytes)
    envelope = ClaimEnvelope(
        channel=bytes.fromhex("11" * 32),
        ceiling=100,
        valid_until=int(time.time()) + 30,
        voucher_sig=bytes.fromhex("22" * 65),
        receipt=FinalReceipt(
            job=bytes.fromhex("33" * 32),
            counters=MeterCounts(uncached=1, cached=0, visible=1, reasoning=0),
            package_hash=bytes.fromhex("44" * 32),
            release_hash=bytes.fromhex("55" * 32),
        ),
        witness_sig=bytes.fromhex("66" * 65),
        encrypted=bytes.fromhex("77") * size,
        release_key=bytes.fromhex("88" * 32),
    )
    return {"buyer": buyer, "meter": meter, "envelope": envelope_to_dict(envelope)}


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
    monkeypatch.setenv("GLOO_SOCKET_IFNAME", "eth0")
    monkeypatch.setenv("VLLM_HOST_IP", "192.0.2.1")
    monkeypatch.setenv("NCCL_SOCKET_IFNAME", "eth0")
    monkeypatch.setenv("NCCL_IB_DISABLE", "0")
    a, b = child_env(tmp_path/"a"), child_env(tmp_path/"b")
    assert "HTTP_PROXY" not in a
    assert a["GLOO_SOCKET_IFNAME"] == "lo" and a["VLLM_HOST_IP"] == "127.0.0.1"
    assert a["NCCL_SOCKET_IFNAME"] == "=lo" and a["NCCL_IB_DISABLE"] == "1"
    for key in ("HOME", "TMPDIR", "HF_HOME", "VLLM_CACHE_ROOT", "TORCHINDUCTOR_CACHE_DIR"):
        assert a[key] != b[key] and str(tmp_path/"a") in a[key]
    assert a["VLLM_USE_V1"] == "0" and a["HF_HUB_OFFLINE"] == "1"


def test_public_queue_replay_until_expiry():
    queue = DeliveryQueue()
    record = public_record()
    queue.put(record)
    retained = queue.next([], timeout=0)
    assert retained == record == queue.next([], timeout=0)
    assert retained is not record and retained["envelope"] is not record["envelope"]
    record["envelope"]["receipt"]["counters"]["visible"] = 999
    assert queue.next([], timeout=0)["envelope"]["receipt"]["counters"]["visible"] == 1
    with pytest.raises(ValueError):
        queue.put(dict(record, chat={}))
    assert queue.next([], timeout=0, now=int(time.time())+31) is None


@pytest.mark.parametrize("mutate", [
    lambda r: r["envelope"].update(debug="synthetic-canary"),
    lambda r: r["envelope"]["receipt"].update(debug="synthetic-canary"),
    lambda r: r["envelope"].update(encrypted="0x" + "77" * (FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES - 1)),
    lambda r: r.update(buyer="not-an-address"),
    lambda r: r.update(meter=TERMS.meter.lower()),
])
def test_queue_rejects_noncanonical_claims(mutate):
    queue = DeliveryQueue()
    record = public_record()
    mutate(record)
    with pytest.raises(ValueError):
        queue.put(record)
    assert queue.records == {}


@pytest.mark.parametrize("frame", [
    {"failure": "private exception: synthetic-canary"},
    {"failure": "isolate", "details": "synthetic-canary"},
])
def test_admission_never_forwards_unapproved_failure(monkeypatch, frame):
    import io
    import private_worker as worker

    monkeypatch.setattr(worker, "waiting", lambda *_: frame)
    monkeypatch.setattr(worker.os, "_exit", lambda code: (_ for _ in ()).throw(SystemExit(code)))
    peer = io.BytesIO()
    with pytest.raises(SystemExit, match="1"):
        worker.await_admission(peer, None)
    assert peer.getvalue() == b""


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(buyer="not-an-address"),
    lambda r: r["terms"].update(extra="synthetic-canary"),
    lambda r: r["terms"].update(deadline=float(r["terms"]["deadline"])),
])
def test_invalid_funding_rejected_before_http(monkeypatch, mutate):
    import private_worker as worker

    request = {"funding": "ab" * 32, "terms": terms_to_dict(TERMS), "buyer": BUYER}
    mutate(request)
    connections = []

    def forbidden_connection(*args, **kwargs):
        connections.append((args, kwargs))
        raise AssertionError("HTTP was reached before input validation")

    from types import SimpleNamespace
    with pytest.raises(ValueError):
        worker.confirm_funding(request, SimpleNamespace(funding=forbidden_connection), 0)
    assert connections == []


@pytest.mark.parametrize("mutate", [
    lambda r: r["envelope"].update(debug="synthetic-canary"),
    lambda r: r["envelope"]["receipt"].update(debug="synthetic-canary"),
    lambda r: r["envelope"].update(encrypted="0x" + "77" * (FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES - 1)),
    lambda r: r.update(buyer="not-an-address"),
    lambda r: r.update(meter=BUYER),
])
def test_relay_rejects_noncanonical_claim_before_publication(monkeypatch, mutate):
    import io
    import private_worker as worker

    class Peer(io.BytesIO):
        def pending(self):
            return False

    peer, src, dst = Peer(), io.BytesIO(), io.BytesIO()
    frame = public_record()
    mutate(frame)
    worker.send(src, frame)
    src.seek(0)
    monkeypatch.setattr(worker.select, "select", lambda *_: ([src], [], []))
    real_send = worker.send
    published = []

    def observe(stream, value):
        if stream is peer:
            published.append(value)
        real_send(stream, value)

    monkeypatch.setattr(worker, "send", observe)
    with pytest.raises(ValueError):
        worker.relay(peer, src, dst, TERMS.meter, BUYER)
    assert published == []


def test_relay_returns_fresh_canonical_claim(monkeypatch):
    import io
    import private_worker as worker

    class Peer(io.BytesIO):
        def pending(self):
            return False

    frame = public_record()
    peer, src, dst = Peer(), io.BytesIO(), io.BytesIO()
    worker.send(src, frame)
    src.seek(0)
    monkeypatch.setattr(worker.select, "select", lambda *_: ([src], [], []))
    result = worker.relay(peer, src, dst, TERMS.meter, BUYER)
    assert result == frame
    assert result is not frame and result["envelope"] is not frame["envelope"]


def test_relay_checks_expected_buyer_and_meter(monkeypatch):
    import io
    import private_worker as worker

    class Peer(io.BytesIO):
        def pending(self):
            return False

    frame = public_record()
    alternate = address_from_privkey(PrivateKey())
    peer, src, dst = Peer(), io.BytesIO(), io.BytesIO()
    worker.send(src, frame)
    src.seek(0)
    monkeypatch.setattr(worker.select, "select", lambda *_: ([src], [], []))
    for meter, buyer in ((TERMS.meter, alternate), (alternate, BUYER)):
        src.seek(0)
        with pytest.raises(ValueError):
            worker.relay(peer, src, dst, meter, buyer)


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
    import contextlib
    from types import SimpleNamespace
    server.socket = object()
    broker = SimpleNamespace(require_alive=lambda: None)
    monkeypatch.setitem(sys.modules, "private_broker", SimpleNamespace(
        launch=lambda: contextlib.nullcontext(broker)))
    monkeypatch.setitem(sys.modules, "private_serving_filter", SimpleNamespace(
        install_serving_policy=lambda _: None))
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

    events = []
    proc = SimpleNamespace(returncode=None)
    src, dst, peer = object(), object(), SimpleNamespace(settimeout=lambda _: None)
    record = public_record()
    broker = SimpleNamespace(available=lambda: True, google=lambda _: (3, {}))
    server = SimpleNamespace(deliveries=DeliveryQueue(), model_path="unused", der=b"synthetic",
                             broker=broker)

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
    identity = {"meter": TERMS.meter, "signer": address_from_privkey(PrivateKey())}
    monkeypatch.setattr(worker, "await_admission", lambda *_: identity)
    monkeypatch.setattr(worker, "gpu_nonce", lambda *_: b"")
    monkeypatch.setattr(worker, "bound_challenge", lambda *_: b"")
    monkeypatch.setattr(qwen_gpu, "collect", lambda *_: {})
    monkeypatch.setattr(worker, "send", deliver)
    funding_request = {"funding": "11" * 32, "terms": terms_to_dict(TERMS), "buyer": BUYER}
    sealed_request = {"sealed": ""}
    requests = ([{"probe": "finish"}] if outcome.endswith("probe")
                else [funding_request, sealed_request])
    monkeypatch.setattr(worker, "receive", lambda *_: requests.pop(0))
    monkeypatch.setattr(worker, "validate_private_ciphertext", lambda *_: None)
    monkeypatch.setattr(worker, "waiting", lambda *_: {"funded": "a" * 130})
    monkeypatch.setattr(worker, "confirm_funding", lambda *_: None)
    monkeypatch.setattr(worker, "relay", lambda *_: None if outcome == "cancel" else record)
    monkeypatch.setattr(worker, "validate_funding", lambda request, _meter: dict(request))
    monkeypatch.setattr(worker, "verify_funding_ack", lambda *_: None)
    worker.order(server, peer, dict(challenge="ab"*32, runtime="sha256:"+"cd"*32,
                                    transport="padded-v1", max_tokens=32))
    paid = outcome in ("normal", "disconnect")
    expected = "envelope" if paid else ("cancelled" if outcome == "cancel" else "rejected")
    if outcome == "probe":
        expected = "probe"
    # Neither a paid job nor a failed private cleanup may publish probe details.
    if outcome.endswith("probe"):
        expected_events = ["baseline", "identity", "cleanup", expected]
    else:
        expected_events = ["baseline", "identity", "funded", "cleanup", expected]
    assert events == expected_events
    assert server.deliveries.next([], timeout=0) == (record if paid else None)
