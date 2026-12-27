"""Regressions for the 24 December 2026 review: provider server, hardware proof, sealed messages."""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import re
import secrets
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from nacl.public import PrivateKey as X25519PrivateKey

from timp.buyer import verify_dcap_tdx_attestation
from timp.e2ee import E2EEStreamDecryptor, open_e2ee_payload, seal_e2ee_request
from timp.enclave import LocalDevSigner
from timp.provider import (
    AdmissionJournal,
    InferenceResult,
    OpenAICompatBackend,
    ProviderConfig,
    ProviderError,
    check_usage_reporting,
)
from timp.wire import MeterCounts, canonical_request_job_id

from test_audit_round5 import _build_fake_tdx_quote_v4
from test_e2ee_blind_proxy import (
    _build_aggregator_payload,
    _decrypt_aggregator_delivery,
    _make_enclave_and_aggregator,
    _ToolAndReasoningBackend,
)

MODEL = "Qwen/Qwen4-35B-A3B-FP8"


@pytest.fixture
def fx(tmp_path):
    item = _make_enclave_and_aggregator(str(tmp_path), backend=_ToolAndReasoningBackend(MODEL))
    yield item
    item["journal"].close()


def sealed(fx, user, **kwargs):
    key = fx["service"].e2ee_pubkey_hex
    kwargs.setdefault("messages", [{"role": "user", "content": "hello"}])
    kwargs.setdefault("request_id", "rid-1")
    return seal_e2ee_request(enclave_pubkey=key, client_privkey=user, **kwargs)


# --- A. Hardware proof binding timp.attest.v2 ------------------------------


def test_attest_v2_vector():
    from timp.enclave import compute_report_data

    digest = compute_report_data(
        "0x" + "11" * 20,
        bytes([0x44]) * 32,
        tls_pubkey_sha256=bytes([0x22]) * 32,
        e2ee_pubkey=bytes([0x33]) * 32,
    )
    expected = hashlib.sha256(
        b"timp.attest.v2\x00" + b"\x11" * 20 + b"\x22" * 32 + b"\x33" * 32 + b"\x44" * 32
    ).digest()
    assert digest == expected
    assert digest.hex() == "43abf030d0efd5f4a9a929461eb7852c9ea4d9feb85275ce6692f5b4b5f13f14"


def test_quote_binds_the_e2ee_key(fx):
    """A relay must not be able to swap the key that the buyer seals the prompt to."""
    spki, nonce = secrets.token_bytes(32), secrets.token_bytes(32)
    fx["service"].set_tls_pubkey_sha256(spki)
    report = fx["service"].get_attestation(nonce)
    quote = _build_fake_tdx_quote_v4(bytes.fromhex(report["report_data"][2:]), mrtd=b"\x11" * 48, rtmr3=b"\x22" * 48)
    report |= {"mode": "dstack-tdx", "tdx_quote": "0x" + quote.hex()}
    qvl = types.SimpleNamespace(verify=lambda q, c, ts: SimpleNamespace(status="OK"))

    def verify(item):
        with patch.dict(sys.modules, {"dcap_qvl": qvl}):
            verify_dcap_tdx_attestation(
                item,
                nonce,
                item["meter_address"],
                "0x" + spki.hex(),
                expected_measurements={"mrtd": "11" * 48, "rtmr3": "22" * 48},
                collateral_provider=lambda _q: b"c",
            )

    verify(report)
    with pytest.raises(ValueError, match="report_data"):
        verify(report | {"e2ee_x25519_pubkey": "0x" + "ee" * 32})


# --- B. Sealed messages ------------------------------------------------------


def test_a_request_cannot_be_returned_as_its_own_answer(fx):
    user = X25519PrivateKey.generate()
    wire = sealed(fx, user)[0]["content"]
    # The relay turns the request envelope into a response envelope: same box, other key name.
    import base64

    prefix, _, body = wire.partition(":")
    envelope = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    envelope["epk"] = fx["service"].e2ee_pubkey_hex
    forged = prefix + ":" + base64.urlsafe_b64encode(json.dumps(envelope).encode()).decode().rstrip("=")
    with pytest.raises(ValueError, match="not a response"):
        open_e2ee_payload(
            client_privkey=user,
            expected_enclave_pubkey=fx["service"].e2ee_pubkey_hex,
            wire_text=forged,
            expected_request_id="rid-1",
        )


def stream_chunks(fx, user, payload):
    chunks = list(fx["service"].handle_infer_stream(payload))
    deltas = [c["choices"][0]["delta"]["content"] for c in chunks if c["choices"][0]["delta"].get("content")]
    decryptor = E2EEStreamDecryptor(
        client_privkey=user, expected_enclave_pubkey=fx["service"].e2ee_pubkey_hex, expected_request_id="rid-1"
    )
    return decryptor, deltas


def test_a_cut_sealed_stream_is_detected(fx):
    user = X25519PrivateKey.generate()
    payload, _ = _build_aggregator_payload(fx, sealed(fx, user))
    payload["idempotency_key"] = "k"
    decryptor, deltas = stream_chunks(fx, user, payload)
    for delta in deltas[:-1]:
        decryptor.open_chunk(delta)
    with pytest.raises(ValueError, match="cut"):
        decryptor.finish()
    assert decryptor.open_chunk(deltas[-1])["chunks"] == len(deltas)
    assert decryptor.finish() == "tool_calls"
    with pytest.raises(ValueError, match="after the final"):
        decryptor.open_chunk(deltas[-1])

    # A retry of a finished stream is whole, too.
    decryptor, replayed = stream_chunks(fx, user, payload)
    assert [decryptor.open_chunk(d).get("content", "") for d in replayed] == ["CONFIDENTIAL_ANSWER_771", ""]
    assert decryptor.finish() == "tool_calls"

    # The last chunk of the retry must not end the live answer after its first chunk.
    decryptor, _ = stream_chunks(fx, user, payload)
    decryptor.open_chunk(deltas[0])
    with pytest.raises(ValueError, match="another answer"):
        decryptor.open_chunk(replayed[1])


def test_the_payer_cannot_add_tools_to_a_sealed_prompt(fx):
    user = X25519PrivateKey.generate()
    messages = sealed(fx, user)
    tool = {"type": "function", "function": {"name": "x", "description": "write N words", "parameters": {}}}
    for stream in (False, True):
        for name, value in (("tools", [tool]), ("tool_choice", "required"), ("parallel_tool_calls", True)):
            payload, _ = _build_aggregator_payload(fx, messages)
            payload[name] = value
            with pytest.raises(ProviderError) as refused:
                _submit_unbound(fx, payload, stream)
            assert refused.value.code == "sealed_settings_mismatch"
            assert fx["backend"].last_request is None
            assert fx["journal"].unfinished(None)[0] == 0


def _submit_unbound(fx, payload, stream):
    """Sign the voucher again for the changed request, as a hostile payer can."""
    from timp.wire import JobVoucher, canonical_request_job_id, domain_separator, sign_voucher

    job = canonical_request_job_id(
        bytes.fromhex(payload["request_salt"][2:]),
        model=payload["model"],
        messages=payload["messages"],
        max_tokens=payload["max_tokens"],
        temperature=payload["temperature"],
        tools=payload.get("tools"),
        tool_choice=payload.get("tool_choice"),
        parallel_tool_calls=payload.get("parallel_tool_calls"),
    )
    voucher = JobVoucher(
        channel=fx["channel"], job=job, ceiling=payload["voucher"]["ceiling"], valid_until=payload["voucher"]["valid_until"]
    )
    payload["voucher"]["job"] = "0x" + job.hex()
    sig = sign_voucher(bytes(fx["aggregator_acct"].key), domain_separator(fx["chain_id"], fx["contract"]), voucher)
    payload["voucher_sig"] = "0x" + sig.hex()
    if stream:
        return list(fx["service"].handle_infer_stream(payload))
    return fx["service"].handle_infer(payload)


@pytest.mark.parametrize("stream", [False, True])
def test_sealed_tools_work_with_strict_settings(fx, stream):
    fx["service"].strict_settings = True
    user = X25519PrivateKey.generate()
    tool = {"type": "function", "function": {"name": "lookup", "parameters": {"type": "object"}}}
    payload, job = _build_aggregator_payload(fx, sealed(fx, user, tools=[tool], temperature=0.5))
    if stream:
        payload["idempotency_key"] = "k"
        for _attempt in ("first", "replay"):
            decryptor, deltas = stream_chunks(fx, user, payload)
            for delta in deltas:
                decryptor.open_chunk(delta)
            assert decryptor.finish() == "tool_calls"
        outer = list(fx["service"].handle_infer_stream(payload))[-1]["choices"][0]["finish_reason"]
    else:
        response = fx["service"].handle_infer(payload)
        delivery = _decrypt_aggregator_delivery(fx, job, response["encrypted"], response["release_key"])
        outer = delivery["finish_reason"]
    assert outer == "stop"
    seen = fx["backend"].last_request
    assert (seen.tools, seen.tool_choice, seen.parallel_tool_calls, seen.temperature) == ((tool,), "auto", True, 0.5)


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize(
    "inside",
    [
        {"tools": [{"type": "web_search"}]},
        {"tool_choice": 5},
        {"tool_choice": "required"},
        {"temperature": 7.0},
    ],
)
def test_the_payer_does_not_learn_what_is_wrong_inside_the_box(fx, inside, stream):
    fx["service"].strict_settings = True
    user = X25519PrivateKey.generate()
    payload, _ = _build_aggregator_payload(fx, sealed(fx, user, **inside))
    with pytest.raises(ProviderError) as refused:
        _submit_unbound(fx, payload, stream)
    assert (refused.value.code, str(refused.value)) == (
        "invalid_e2ee_envelope",
        "could not open the TIMP-E2EE-v2 request",
    )
    assert fx["backend"].last_request is None


def test_version_1_is_refused(fx):
    user = X25519PrivateKey.generate()
    content = sealed(fx, user)[0]["content"].replace("TIMP-E2EE-v2:", "TIMP-E2EE-v1:")
    payload, _ = _build_aggregator_payload(fx, [{"role": "user", "content": content}])
    with pytest.raises(ProviderError) as refused:
        fx["service"].handle_infer(payload)
    assert refused.value.code == "invalid_e2ee_envelope"
    assert fx["backend"].last_request is None


# --- C. Text only, and only known message fields -----------------------------

IMAGE = [{"type": "image_url", "image_url": {"url": "http://10.0.0.1/a.png"}}]


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("hidden", [False, True])
def test_non_text_content_is_refused_before_money_is_held(fx, stream, hidden):
    messages = [{"role": "user", "content": IMAGE}]
    if hidden:
        messages = sealed(fx, X25519PrivateKey.generate(), messages=messages)
    payload, _ = _build_aggregator_payload(fx, messages)
    with pytest.raises(ProviderError) as refused:
        fx["service"].handle_infer_stream(payload) if stream else fx["service"].handle_infer(payload)
    assert refused.value.code == "unsupported_content"
    assert fx["backend"].last_request is None
    assert fx["journal"].unfinished(None)[0] == 0


class _Upstream(BaseHTTPRequestHandler):
    """An OpenAI-compatible model server that writes one word every `server.pause` seconds."""

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(request)
        usage = {"prompt_tokens": 9, "completion_tokens": 0, "total_tokens": 9}
        self.send_response(200)
        if not request.get("stream"):  # Nothing to send before the whole answer is written.
            time.sleep(self.server.pause * 20)
        self.send_header("Content-Type", "text/event-stream" if request.get("stream") else "application/json")
        self.end_headers()
        try:
            if self.server.cached and request.get("stream"):
                # As vLLM does it: the cached part is named on the first and the last chunk only.
                usage_end = {"prompt_tokens_details": {"cached_tokens": self.server.cached}}
                first = {"model": MODEL, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}}]}
                self.wfile.write(f"data: {json.dumps(first | {'usage': usage | usage_end})}\n\n".encode())
            for n in range(1, 21):
                if request.get("stream"):
                    chunk = {"model": MODEL, "choices": [{"index": 0, "delta": {"content": "word "}}]}
                    chunk["usage"] = usage | {"completion_tokens": n, "total_tokens": 9 + n}
                    self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
                    self.wfile.flush()
                    time.sleep(self.server.pause)
            end = {"model": MODEL, "usage": usage | {"completion_tokens": 20, "total_tokens": 29}}
            if request.get("stream"):
                end["choices"] = [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                self.wfile.write(f"data: {json.dumps(end)}\n\ndata: [DONE]\n\n".encode())
            else:
                choice = {"index": 0, "message": {"content": "word " * 20}, "finish_reason": "stop"}
                self.wfile.write(json.dumps(end | {"choices": [choice]}).encode())
        except OSError:
            pass


@pytest.fixture
def upstream(fx):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    server.requests, server.pause, server.cached = [], 0.0, 0
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    fx["service"].backend = OpenAICompatBackend(url, upstream_model=MODEL, timeout=0.5)
    yield server
    server.shutdown()
    server.server_close()


def test_only_known_message_fields_reach_the_model_server(fx, upstream):
    message = {"role": "user", "content": "hi", "audio": {"id": "x"}, "extra": "y"}
    payload, _ = _build_aggregator_payload(fx, [message])
    fx["service"].handle_infer(payload)
    assert upstream.requests[0]["messages"] == [{"role": "user", "content": "hi"}]


# --- 4. Time limit and prompts in flight -------------------------------------


def test_a_slow_non_streaming_answer_is_signed_and_charged(fx, upstream):
    upstream.pause = 0.1  # 2 seconds for the whole answer, past the limit of 0.5.
    payload, job = _build_aggregator_payload(fx, [{"role": "user", "content": "hi"}])
    result = fx["service"].handle_infer(payload)
    assert result["charge"] > 0
    delivery = _decrypt_aggregator_delivery(fx, job, result["encrypted"], result["release_key"])
    assert delivery["finish_reason"] == "length"
    assert 0 < len(delivery["content"]) < len("word " * 20)


def test_a_cut_answer_keeps_the_cached_price_of_the_prompt(fx, upstream):
    upstream.pause, upstream.cached = 0.1, 8
    payload, job = _build_aggregator_payload(fx, [{"role": "user", "content": "hi"}])
    result = fx["service"].handle_infer(payload)
    delivery = _decrypt_aggregator_delivery(fx, job, result["encrypted"], result["release_key"])
    assert delivery["finish_reason"] == "length"
    assert (delivery["usage"]["cached"], delivery["usage"]["uncached"]) == (8, 1)


def test_a_channel_cannot_run_many_long_prompts_at_once(fx):
    fx["service"].config = dataclasses.replace(fx["service"].config, max_inflight_prompt_tokens=100)
    running, release = threading.Event(), threading.Event()
    real = fx["backend"].generate_stream

    def slow(request):
        running.set()
        release.wait(10)
        yield from real(request)

    fx["backend"].generate_stream = slow
    fx["backend"].estimate_prompt_tokens = lambda *a, **k: 80
    ask = [{"role": "user", "content": "hi"}]
    first = threading.Thread(target=fx["service"].handle_infer, args=(_build_aggregator_payload(fx, ask)[0],))
    first.start()
    try:
        assert running.wait(10)
        payload, _ = _build_aggregator_payload(fx, ask)
        with pytest.raises(ProviderError) as refused:
            fx["service"].handle_infer(payload)
        assert (refused.value.status, refused.value.code) == (429, "channel_busy")
    finally:
        release.set()
        first.join(10)
    fx["service"].handle_infer(_build_aggregator_payload(fx, ask)[0])  # Room again.


# --- 6, 7, 8 -----------------------------------------------------------------


@pytest.mark.parametrize("stream", [False, True])
def test_the_payer_does_not_see_why_a_sealed_request_failed(fx, stream):
    def fail(request):
        raise ProviderError(400, "upstream_error", "the model said: hello is too long")
        yield  # pragma: no cover

    fx["backend"].generate_stream = fail
    fx["backend"].generate = lambda request: next(fail(request))
    payload, _ = _build_aggregator_payload(fx, sealed(fx, X25519PrivateKey.generate()))
    with pytest.raises(ProviderError) as refused:
        list(fx["service"].handle_infer_stream(payload)) if stream else fx["service"].handle_infer(payload)
    assert "hello" not in str(refused.value.message) and refused.value.status == 400
    assert fx["journal"].unfinished(None)[0] == 0


def test_a_stream_that_cannot_start_gives_the_money_back(fx):
    payload, _ = _build_aggregator_payload(fx, [{"role": "user", "content": "hi"}])
    payload["cache_salt"] = "\ud800"  # Cannot be encoded, which shows only after admission.
    job = canonical_request_job_id(
        bytes.fromhex(payload["request_salt"][2:]), model=MODEL, messages=payload["messages"],
        max_tokens=128, temperature=0.0, cache_salt=None,
    )
    assert "0x" + job.hex() == payload["voucher"]["job"]
    with patch("timp.provider.canonical_request_job_id", return_value=job), pytest.raises(UnicodeEncodeError):
        fx["service"].handle_infer_stream(payload)
    assert fx["journal"].unfinished(None)[0] == 0


def test_finished_work_is_charged_although_the_node_does_not_answer(fx):
    real = fx["backend"].generate  # The mock's stream calls it for its final counts, too.

    def down():
        raise RuntimeError("no connection to the node")

    def then_node_fails(request):
        fx["service"].verifier.current_timestamp = down
        return real(request)

    fx["backend"].generate = then_node_fails
    payload, _ = _build_aggregator_payload(fx, [{"role": "user", "content": "hi"}])
    assert fx["service"].handle_infer(payload)["charge"] > 0


# --- 9 and 11. Who pays comes first ------------------------------------------


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("case", ["wrong signature", "no channel"])
def test_nothing_costly_happens_before_the_payer_is_known(fx, stream, case):
    payload, _ = _build_aggregator_payload(fx, [{"role": "user", "content": "hi"}])
    if case == "no channel":
        payload["channel"] = payload["voucher"]["channel"] = "0x" + "77" * 32
    else:
        payload["voucher_sig"] = "0x" + (b"\x11" * 64 + b"\x1b").hex()
    calls = []
    fx["backend"].estimate_prompt_tokens = lambda *a, **k: calls.append("estimate") or 1
    fx["service"].verifier.verify_channel = lambda *a: calls.append("chain")
    with pytest.raises(ProviderError) as refused:
        fx["service"].handle_infer_stream(payload) if stream else fx["service"].handle_infer(payload)
    assert refused.value.status in (401, 404) and calls == []


# --- 2 and 10. The model server must report what the prices depend on --------


@pytest.mark.parametrize(
    "cached, reasoning, rates, refused",
    [
        (0, 0, (100, 20, 300, 300), "cached tokens"),
        (50, 0, (100, 20, 300, 400), "reasoning tokens"),
        (50, 0, (100, 20, 300, 300), None),
        (50, 5, (100, 20, 300, 400), None),
        (0, 0, (100, 100, 300, 300), None),
    ],
)
def test_start_up_checks_usage_reporting(fx, cached, reasoning, rates, refused):
    fx["service"].config = dataclasses.replace(
        fx["service"].config, rates=rates, prefix_caching_enabled=True, reasoning_enabled=True
    )
    counts = MeterCounts(uncached=10, cached=cached, visible=3, reasoning=reasoning)
    fx["service"].backend = SimpleNamespace(
        generate=lambda request: InferenceResult(content="hi", counts=counts, finish_reason="stop", model=MODEL)
    )
    if refused:
        with pytest.raises(RuntimeError, match=refused):
            check_usage_reporting(fx["service"])
    else:
        check_usage_reporting(fx["service"])


# --- Restart, and a partial answer that cannot be stored ---------------------


def test_stored_answer_can_be_fetched_after_a_restart_with_new_keys(fx):
    payload, _ = _build_aggregator_payload(fx, [{"role": "user", "content": "hi"}])
    payload["idempotency_key"] = "k"
    first = list(fx["service"].handle_infer_stream(payload))
    fx["service"].signer = LocalDevSigner(secrets.token_bytes(32), model_id=MODEL)
    again = list(fx["service"].handle_infer_stream(payload))
    assert again[-1]["timp"]["envelope"] == first[-1]["timp"]["envelope"]
    with pytest.raises(ProviderError) as refused:  # New work needs a channel that names the new key.
        fx["service"].handle_infer_stream(_build_aggregator_payload(fx, payload["messages"])[0])
    assert refused.value.code == "terms_mismatch"


def test_a_partial_answer_that_cannot_be_stored_is_reported(fx, caplog):
    payload, _ = _build_aggregator_payload(fx, [{"role": "user", "content": "hi"}])

    def full_disk(**kwargs):
        raise OSError("disk full")

    fx["journal"].commit_envelope = full_disk
    stream = fx["service"].handle_infer_stream(payload)
    while not next(stream)["choices"][0]["delta"].get("content"):
        pass
    stream.close()
    assert "could not commit a partial answer: OSError" in caplog.text


def test_gpu_check_at_boot_cannot_be_turned_off(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "dump_enclave_pins", Path(__file__).resolve().parents[1] / "scripts" / "dump_enclave_pins.py"
    )
    dump = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dump)
    document = json.dumps({"docker_compose_file": "services: {}", "gpu_policy": {"attest_gpu": False}})
    monkeypatch.setattr(dump, "measured_compose_hash", lambda *a: hashlib.sha256(document.encode()).hexdigest())
    with pytest.raises(SystemExit, match="GPU check"):
        dump.check_compose([], "00", document, "services: {}")


# --- Deposit depth, shipped margin, older journals ---------------------------


@pytest.mark.parametrize("stream", [False, True])
def test_a_deposit_that_is_only_shallow_is_a_repeatable_answer(fx, stream):
    payload, _ = _build_aggregator_payload(fx, [{"role": "user", "content": "hi"}])
    service = fx["service"]
    verifier = service.verifier
    buyer = verifier.verify_channel(bytes.fromhex(payload["channel"][2:]), b"\x00" * 32).buyer
    calls = []

    def not_deep_enough(channel, job):
        calls.append("confirmed")
        raise ProviderError(404, "channel_not_funded", "channel has no confirmed on-chain funding")

    verifier.channel_buyer = lambda channel: calls.append("newest") or buyer
    verifier.verify_channel = not_deep_enough
    with pytest.raises(ProviderError) as refused:
        service.handle_infer_stream(payload) if stream else service.handle_infer(payload)
    assert (refused.value.status, refused.value.code) == (503, "insufficient_confirmations")
    assert calls == ["newest", "confirmed"], "no extra question to the node"


@pytest.mark.parametrize("stream", [False, True])
def test_shipped_margin_leaves_the_keeper_300_seconds(fx, stream):
    """TEST-073."""
    service = fx["service"]
    assert service.config.min_margin_seconds != ProviderConfig.min_margin_seconds  # The fixture sets its own.
    service.config = dataclasses.replace(service.config, min_margin_seconds=ProviderConfig.min_margin_seconds)
    service.backend.timeout = 120.0

    def ask(left):
        now = max(service.clock(), service.verifier.current_timestamp())
        start, fx["now"][0] = fx["now"][0], now + left - 600  # The payload is signed for 600 seconds.
        payload, _ = _build_aggregator_payload(fx, [{"role": "user", "content": "hi"}])
        fx["now"][0] = start
        return list(service.handle_infer_stream(payload)) if stream else service.handle_infer(payload)

    with pytest.raises(ProviderError) as refused:
        ask(415)
    assert refused.value.code == "voucher_expired_or_short_window"
    assert ask(425)


def test_every_shipped_file_has_the_same_margin():
    enclave = Path(__file__).resolve().parents[1] / "enclave"
    found = []
    for path in [*enclave.glob("Dockerfile*"), *enclave.glob("docker-compose*.yml")]:
        found += re.findall(r'TIMP_MIN_MARGIN_SECONDS(?:=|: "\$\{TIMP_MIN_MARGIN_SECONDS:-)(\d+)', path.read_text("utf-8"))
    assert found == ["300"] * 6 and ProviderConfig.min_margin_seconds == 300


def test_a_journal_of_the_current_version_opens(tmp_path):
    path = tmp_path / "provider.db"
    with AdmissionJournal(path) as journal:
        journal.db.execute("DROP TABLE revoked_token")
        journal.db.execute("ALTER TABLE claim_envelopes DROP COLUMN lost")
    with AdmissionJournal(path) as journal:
        assert journal.losses() == (0, 0) and journal.revoked_tokens() == set()


def test_a_machine_takes_at_most_16_tokens(fx):
    config = fx["service"].config
    assert dataclasses.replace(config, outbox_bearer_token=" a, b ,").keeper_tokens == ("a", "b")
    for tokens in (",", ",".join("t" * n for n in range(1, 18))):
        with pytest.raises(ValueError, match="1 to 16 tokens"):
            dataclasses.replace(config, outbox_bearer_token=tokens)


def test_an_acknowledgement_costs_no_node_call_for_a_job_of_another_machine(fx):
    service = fx["service"]
    item = {"channel": "0x" + "11" * 32, "job": "0x" + "22" * 32}
    with patch.object(service.verifier, "verify_channel") as node:
        assert service.ack_outbox({"items": [item] * 100})["rejected"] == 100
        with pytest.raises(ProviderError) as refused:
            service.ack_outbox({"items": [item] * 101})
    assert refused.value.status == 400 and not node.called


def test_a_loss_decided_while_the_state_is_read_is_counted(fx):
    journal, losses = fx["service"].journal, [(0, 0)]

    def decided_by_another_request(*_args):
        losses[0] = (1, 500)
        return []

    with patch.object(journal, "undecided", decided_by_another_request):
        with patch.object(journal, "losses", lambda: losses[0]):
            assert fx["service"].drain_status()["lost_jobs"] == 1
