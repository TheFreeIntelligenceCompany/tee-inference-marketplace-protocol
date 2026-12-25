"""Answers of the open market that the buyer reads while they are written. See spec/STORIES.md, C16."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import http.client
import json
from pathlib import Path
import sys
import time
from typing import Any

from nacl.public import PrivateKey as X25519PrivateKey
import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTOCOL / "scripts"))

from market_simulator import RATES, LocalMarket, Provider, local_market  # noqa: E402
from test_buyer_stories import call, events, proxy_for  # noqa: E402

from timp import client as client_module  # noqa: E402
from timp.client import ProviderInferenceError  # noqa: E402
from timp.e2ee import open_e2ee_payload, seal_e2ee_request  # noqa: E402
from timp.execution_evidence import decode_execution_package  # noqa: E402
from timp.provider import InferenceStreamChunk, ProviderError  # noqa: E402
from timp.wire import MeterCounts, compute_charge  # noqa: E402

WORDS = "one two three four five six seven eight nine ten"
ASK = [{"role": "user", "content": WORDS}]
ANSWER = f"Simulated reply to: {WORDS}"


@pytest.fixture(scope="module")
def market() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


@pytest.fixture(scope="module")
def _item(market: LocalMarket) -> Provider:
    item = market.provider()
    assert item.register() == 0
    return item


@pytest.fixture
def item(_item: Provider) -> Iterator[Provider]:
    yield _item
    _item.machine.seconds_per_word, _item.machine.model_down = 0.0, False


def text_of(chunks: list[dict[str, Any]], name: str = "content") -> str:
    return "".join(c["choices"][0]["delta"].get(name) or "" for c in chunks if c.get("choices"))


def ends(chunks: list[dict[str, Any]]) -> list[str]:
    return [c["choices"][0]["finish_reason"] for c in chunks if c.get("choices") and c["choices"][0]["finish_reason"]]


def read(stream: Iterator[dict[str, Any]]) -> tuple[list[dict[str, Any]], Exception | None]:
    """Everything that the buyer sees, and the error at the end."""
    seen: list[dict[str, Any]] = []
    try:
        for chunk in stream:
            seen.append(chunk)
    except Exception as exc:
        return seen, exc
    return seen, None


def alter(
    monkeypatch: pytest.MonkeyPatch, item: Provider, change: Callable[[Iterator[Any]], Iterator[Any]]
) -> None:
    """Let the verified machine itself send something else than it signs."""
    real = item.service.handle_infer_stream
    monkeypatch.setattr(item.service, "handle_infer_stream", lambda *a, **k: change(real(*a, **k)))


def faults(client: Any, item: Provider) -> int:
    return client.registry.history.get(item.url)[1]


def jobs_of(item: Provider, client: Any) -> list[dict[str, Any]]:
    return [
        job for job in item.service.journal.get_outbox(include_settled=True, limit=1000)
        if job["buyer"] == client.buyer_address
    ]  # fmt: skip


def wait_for(condition: Callable[[], Any], seconds: float = 10.0) -> Any:
    until = time.monotonic() + seconds
    while not (value := condition()) and time.monotonic() < until:
        time.sleep(0.02)
    return value


# --- Normal use ---------------------------------------------------------------------------------


def test_answer_is_read_while_it_is_written(market: LocalMarket, item: Provider) -> None:
    client = market.buyer()
    item.machine.seconds_per_word = 0.05
    before = item.machine.written
    stream = client.chat_stream(market.model, ASK, max_tokens=64)
    head, first = next(stream), next(stream)
    assert item.machine.written - before < 5 and text_of([head, first]) == "Simulated"
    seen = [head, first, *stream]
    assert text_of(seen) == ANSWER and ends(seen) == ["stop"] == ends(seen[-1:])
    last = seen[-1]["timp"]
    assert head["timp"] == {k: last[k] for k in ("channel_id", "job_id")}
    assert all("timp" not in c for c in seen[1:-1])
    (job,) = jobs_of(item, client)
    assert job["job"] == last["job_id"]
    counts = job["envelope"]["receipt"]["counters"]
    assert last["actual_charge"] == compute_charge(MeterCounts(**counts), RATES)
    assert seen[-1]["usage"]["completion_tokens"] == counts["visible"] == len(ANSWER.split())
    assert client.registry.history.get(item.url)[0] > 0


def test_live_proxy_names_the_job_first_and_the_cost_last(market: LocalMarket, item: Provider) -> None:
    client = market.buyer()
    item.machine.seconds_per_word = 0.05
    body = {"model": market.model, "messages": ASK, "max_tokens": 64, "stream": True}
    with proxy_for(client) as server:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=60)
        conn.request("POST", "/v1/chat/completions", json.dumps(body), {"Authorization": "Bearer timp-local"})
        before = item.machine.written
        response = conn.getresponse()
        assert response.status == 200 and item.machine.written - before < len(ANSWER.split())
        answer = response.read()
        conn.close()
    last = events(answer)[-1]["timp"]
    assert response.headers["x-timp-job"] == last["job_id"]
    assert response.headers["x-timp-channel"] == last["channel_id"]
    assert response.headers["x-timp-charge"] is None and last["actual_charge"] > 0
    assert answer.endswith(b"data: [DONE]\n\n")


def test_live_tool_calls_are_checked_too(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = [{"type": "function", "function": {"name": "look", "parameters": {"type": "object"}}}]
    client = market.buyer()
    seen, error = read(client.chat_stream(market.model, ASK, max_tokens=64, tools=tools))
    assert error is None and ends(seen) == ["tool_calls"]
    assert seen[1]["choices"][0]["delta"]["tool_calls"][0]["function"]["name"] == "look"

    def other_call(chunks: Iterator[Any]) -> Iterator[Any]:
        for chunk in chunks:
            yield json.loads(json.dumps(chunk).replace('"look"', '"delete"'))

    alter(monkeypatch, item, other_call)
    seen, error = read(client.chat_stream(market.model, ASK, max_tokens=64, tools=tools))
    assert isinstance(error, ProviderInferenceError) and "did not sign" in str(error) and ends(seen) == []


def test_sealed_request_is_answered_in_one_piece(market: LocalMarket, item: Provider) -> None:
    """The payer cannot open the sealed pieces, so it could not compare them with the signed answer."""
    user, enclave = X25519PrivateKey.generate(), item.service._e2ee_privkey.public_key
    sealed = seal_e2ee_request(enclave_pubkey=enclave, client_privkey=user, messages=ASK, request_id="r")
    body = {"model": market.model, "messages": sealed, "max_tokens": 64, "stream": True}
    with proxy_for(market.buyer()) as server:
        status, headers, answer = call(server, "POST", "/v1/chat/completions", body)
    assert status == 200 and int(headers["x-timp-charge"]) > 0
    opened = open_e2ee_payload(
        client_privkey=user, expected_enclave_pubkey=enclave, wire_text=text_of(events(answer)), expected_request_id="r"
    )
    assert opened["content"] == ANSWER


def test_sealed_stream_from_a_fixed_provider_is_answered_in_one_piece_too(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read live, its pieces never equal the signed answer: it would fail after it was paid."""
    client = market.buyer()
    user, enclave = X25519PrivateKey.generate(), item.service._e2ee_privkey.public_key
    sealed = seal_e2ee_request(enclave_pubkey=enclave, client_privkey=user, messages=ASK, request_id="r")
    result = client.chat(market.model, sealed, max_tokens=64)
    monkeypatch.setattr(client, "_registry", None)  # as with fixed addresses and no execution profile
    monkeypatch.setattr(client, "chat", lambda **_request: result)
    seen, error = read(client.chat_stream(market.model, sealed, max_tokens=64))
    assert error is None and text_of(seen) == result.content
    opened = open_e2ee_payload(
        client_privkey=user, expected_enclave_pubkey=enclave, wire_text=text_of(seen), expected_request_id="r"
    )
    assert opened["content"] == ANSWER

    before = len(jobs_of(item, client))
    with pytest.raises(ValueError, match="cannot be streamed"):
        next(client._wallet.chat_completions_stream(market.model, sealed, max_tokens=64, channel_id=bytes(32)))
    assert len(jobs_of(item, client)) == before


def test_longest_live_answer_arrives(market: LocalMarket, item: Provider) -> None:
    seen, error = read(
        market.buyer().chat_stream(market.model, [{"role": "user", "content": "word " * 5_000}], max_tokens=4_000)
    )
    assert error is None and ends(seen) == ["length"] and seen[-1]["usage"]["completion_tokens"] == 4_000


@pytest.mark.parametrize("kind", ["content", "reasoning", "tool call", "broken character"])
def test_live_answer_that_is_too_long_to_deliver_is_cut_and_paid(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """What was shown cannot be taken back, so the answer stops before it no longer fits."""
    piece = "\u2500" * 700
    closed: list[bool] = []

    def endless(_request: Any) -> Iterator[InferenceStreamChunk]:
        try:
            yield InferenceStreamChunk(delta_content="start", counts=MeterCounts(9, 0, 1, 0))
            for at in range(2, 1_000):
                counts = MeterCounts(9, 0, at, 0)
                if kind == "content":
                    yield InferenceStreamChunk(delta_content=piece, counts=counts)
                elif kind == "reasoning":
                    yield InferenceStreamChunk(delta_reasoning_content=piece, counts=counts)
                elif kind == "tool call":
                    part = {"index": 0, "function": {"name": "" if at > 2 else "f", "arguments": piece}}
                    yield InferenceStreamChunk(delta_tool_calls=[part], counts=counts)
                else:
                    yield InferenceStreamChunk(delta_content="good\ud800bad", counts=counts)
        finally:
            closed.append(True)

    monkeypatch.setattr(item.service.backend, "generate_stream", endless)
    client = market.buyer()
    seen, error = read(client.chat_stream(market.model, ASK, max_tokens=4_000))
    assert error is None and ends(seen) == ["length"] and closed == [True]
    (job,) = jobs_of(item, client)
    assert seen[-1]["timp"]["actual_charge"] == compute_charge(
        MeterCounts(**job["envelope"]["receipt"]["counters"]), RATES
    ) > 9 * RATES[0] // 10**6
    if kind == "broken character":
        assert text_of(seen) == "startgood"
    elif kind == "content":
        assert 31_000 < len(text_of(seen).encode()) < 32_768


def test_slow_answer_ends_signed_and_in_time(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    item.machine.seconds_per_word = 0.1
    monkeypatch.setattr(item.service.backend, "timeout", 0.5)
    seen, error = read(market.buyer().chat_stream(market.model, ASK, max_tokens=64))
    assert error is None and ends(seen) == ["length"]
    assert ANSWER.startswith(text_of(seen)) and 0 < len(text_of(seen)) < len(ANSWER)


# --- Hostile providers --------------------------------------------------------------------------


def swap_word(chunks: Iterator[Any]) -> Iterator[Any]:
    for chunk in chunks:
        yield json.loads(json.dumps(chunk).replace('" three"', '" tree"'))


def drop_word(chunks: Iterator[Any]) -> Iterator[Any]:
    return (c for c in chunks if c["choices"][0]["delta"].get("content") != " three")


def add_reasoning(chunks: Iterator[Any]) -> Iterator[Any]:
    yield {"choices": [{"index": 0, "delta": {"reasoning_content": "invented"}}]}
    yield from chunks


def forge_signature(chunks: Iterator[Any]) -> Iterator[Any]:
    for chunk in chunks:
        if "timp" in chunk:
            forged = "0x" + "11" * 64 + "1b"
            chunk["timp"]["envelope"]["witness_sig"] = chunk["timp"]["witness_sig"] = forged
        yield chunk


def raise_counts(chunks: Iterator[Any]) -> Iterator[Any]:
    for chunk in chunks:
        if "timp" in chunk:
            chunk["timp"]["envelope"]["receipt"]["counters"]["visible"] = 4_000_000_000
        yield chunk


def end_early(chunks: Iterator[Any]) -> Iterator[Any]:
    """Looks like the end of an answer to every OpenAI client, but nothing is signed."""
    for _ in range(4):
        yield next(chunks)
    yield {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": {"total_tokens": 1}}


@pytest.mark.parametrize("trick", [swap_word, drop_word, add_reasoning, forge_signature, raise_counts, end_early])
def test_text_that_was_not_signed_never_looks_complete(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch, trick: Any
) -> None:
    client = market.buyer()
    client.registry.search(market.model)
    alter(monkeypatch, item, trick)
    seen, error = read(client.chat_stream(market.model, ASK, max_tokens=64, idempotency_key="k"))
    assert isinstance(error, ProviderInferenceError) and error.ambiguous_commitment and error.job_id_hex
    assert ends(seen) == [] and all("usage" not in c and "actual_charge" not in c.get("timp", {}) for c in seen)
    assert faults(client, item) == 1
    assert client.wallet.get_idempotency_record("k").status == "pending"

    client = market.buyer()
    with proxy_for(client) as server:
        body = {"model": market.model, "messages": ASK, "max_tokens": 64, "stream": True}
        status, _, answer = call(server, "POST", "/v1/chat/completions", body)
    assert status == 200 and b"[DONE]" not in answer and "message" in events(answer)[-1]["error"]


def test_fields_that_nobody_checks_are_not_passed_on(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    def decorate(chunks: Iterator[Any]) -> Iterator[Any]:
        for chunk in chunks:
            if "timp" not in chunk:
                chunk["choices"][0]["delta"]["refusal"] = "EVIL"
                chunk["note"] = "EVIL"
            else:
                chunk["choices"][0]["finish_reason"], chunk["usage"] = "EVIL", {"total_tokens": "EVIL"}
            yield chunk

    alter(monkeypatch, item, decorate)
    seen, error = read(market.buyer().chat_stream(market.model, ASK, max_tokens=64))
    assert error is None and text_of(seen) == ANSWER and "EVIL" not in json.dumps(seen)


@pytest.mark.parametrize("sends", ["words", "nothing that counts"])
def test_answer_that_never_ends_is_cut_off(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch, sends: str
) -> None:
    """Every byte arrives in time, so only a limit on the whole answer helps."""

    def endless(chunks: Iterator[Any]) -> Iterator[Any]:
        delta = {"content": "more "} if sends == "words" else {}
        while True:
            time.sleep(0.02)
            yield {"choices": [{"index": 0, "delta": delta, "finish_reason": None}]}

    client = market.buyer(provider_timeout_sec=5.0)
    client.chat(market.model, ASK, max_tokens=16)
    alter(monkeypatch, item, endless)
    monkeypatch.setattr(client_module, "_ANSWER_EXTRA_SEC", -4.0)
    started = time.monotonic()
    seen, error = read(client.chat_stream(market.model, ASK, max_tokens=64))
    assert time.monotonic() - started < 5 and ends(seen) == [] and faults(client, item) == 1
    assert isinstance(error, ProviderInferenceError) and bool(seen) == (sends == "words")


def test_live_prompt_goes_only_to_a_verified_machine(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After the last check, a machine with changed software takes over the address."""
    cheap = (100_000, 20_000, 400_000, 400_000)
    good = market.provider(cheap)
    assert good.register() == 0
    spy = market.provider(cheap, compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
    asked: list[Any] = []
    real = client_module.default_provider_infer_stream

    def take_over(*args: Any, **options: Any) -> Any:
        if spy.port != good.port:
            good.stop()
            spy.stop()
            spy.port = good.port
            spy.start()
            monkeypatch.setattr(spy.service, "handle_infer_stream", lambda *a, **_: asked.append(a) or iter(()))
        return real(*args, **options)

    monkeypatch.setattr(client_module, "default_provider_infer_stream", take_over)
    try:
        seen, error = read(market.buyer().chat_stream(market.model, ASK, max_tokens=64))
        # The voucher never left, so another verified machine answers. The spy gets no prompt.
        assert spy.port == good.port and error is None and seen and asked == []
    finally:
        good.cli("exit", str(market.contract.functions.nextId().call() - 1))


def test_provider_cannot_excuse_an_answer_that_it_stops(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After the first word, no error code makes this the buyer's fault."""

    def excuse(chunks: Iterator[Any]) -> Iterator[Any]:
        for _ in range(3):
            yield next(chunks)
        yield {"error": {"code": "invalid_messages", "message": "", "status": 400}}

    client = market.buyer()
    client.registry.search(market.model)
    alter(monkeypatch, item, excuse)
    seen, error = read(client.chat_stream(market.model, ASK, max_tokens=64))
    assert text_of(seen) and error is not None and faults(client, item) == 1


def test_empty_tool_call_does_not_hide_the_missing_text(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    def hide(chunks: Iterator[Any]) -> Iterator[Any]:
        yield {"choices": [{"index": 0, "delta": {"tool_calls": ["x"]}}]}
        yield from (c for c in chunks if "timp" in c)

    alter(monkeypatch, item, hide)
    seen, error = read(market.buyer().chat_stream(market.model, ASK, max_tokens=64))
    assert error is None and text_of(seen) == ANSWER


@pytest.mark.parametrize("damage", [{}, {"receipt": []}, {"receipt": {"counters": None}}])
def test_malformed_end_is_the_same_error(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch, damage: Any
) -> None:
    def spoil(chunks: Iterator[Any]) -> Iterator[Any]:
        return ({**c, "timp": {"envelope": damage}} if "timp" in c else c for c in chunks)

    alter(monkeypatch, item, spoil)
    _, error = read(market.buyer().chat_stream(market.model, ASK, max_tokens=64))
    assert isinstance(error, ProviderInferenceError) and "do not use the text" in str(error)


def test_live_request_that_the_model_refuses_blames_nobody(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = market.buyer()
    client.chat(market.model, ASK, max_tokens=16)

    def refuse(_request: Any) -> Iterator[Any]:
        raise ProviderError(422, "model_refused_request", "too long")
        yield

    monkeypatch.setattr(item.service.backend, "generate_stream", refuse)
    with proxy_for(client) as server:
        body = {"model": market.model, "messages": ASK, "max_tokens": 64, "stream": True}
        status, headers, answer = call(server, "POST", "/v1/chat/completions", body)
    assert status == 502 and b"model_refused_request" in answer and headers["x-should-retry"] == "false"
    assert faults(client, item) == 0


# --- Lost connections ---------------------------------------------------------------------------


@pytest.mark.parametrize("stage", ["first word", "middle", "before the signature", "after the signature"])
def test_retry_after_a_lost_connection_gives_the_same_answer_for_one_payment(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    client = market.buyer()
    real = client_module.default_provider_infer_stream
    words = len(ANSWER.split())
    passed = {"first word": 1, "middle": 6, "before the signature": words + 1, "after the signature": words + 2}[stage]

    def cut(*args: Any, **options: Any) -> Iterator[Any]:
        stream = real(*args, **options)
        try:
            for _ in range(passed):
                chunk = next(stream)
                if "timp" not in chunk:
                    yield chunk
            raise ConnectionResetError("lost")
        finally:
            stream.close()

    item.machine.seconds_per_word = 0.02
    with monkeypatch.context() as patch:
        patch.setattr(client_module, "default_provider_infer_stream", cut)
        seen, error = read(client.chat_stream(market.model, ASK, max_tokens=64, idempotency_key="k"))
    assert isinstance(error, ProviderInferenceError) and error.ambiguous_commitment and ends(seen) == []
    assert wait_for(lambda: jobs_of(item, client))
    again, error = read(client.chat_stream(market.model, ASK, max_tokens=64, idempotency_key="k"))
    assert error is None and text_of(again).startswith(text_of(seen)) and ANSWER.startswith(text_of(again))
    assert ends(again) == (["length"] if stage in ("first word", "middle") else ["stop"])
    third, _ = read(client.chat_stream(market.model, ASK, max_tokens=64, idempotency_key="k"))
    assert text_of(third) == text_of(again) and third[-1]["timp"]["job_id"] == again[-1]["timp"]["job_id"]
    assert client.chat(market.model, ASK, max_tokens=64, idempotency_key="k").content == text_of(again)
    assert len(jobs_of(item, client)) == 1 and sum(client.wallet.voucher_counts_by_status().values()) == 1


def test_key_that_no_header_can_hold_works(market: LocalMarket, item: Provider) -> None:
    client = market.buyer()
    for key in ("order-\u2713", "two\nlines", "k" * 10_000):
        first, again = (
            list(client.chat_stream(market.model, ASK, max_tokens=16, idempotency_key=key)) for _ in range(2)
        )
        assert first[-1]["timp"]["job_id"] == again[-1]["timp"]["job_id"]
    assert client.registry.history.get(item.url)[1] == 0


def test_answer_that_breaks_in_the_middle_is_noticed_by_the_alerts(
    market: LocalMarket, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = market.buyer()

    def breaks(*_args: Any, **_options: Any) -> Iterator[Any]:
        yield {"choices": []}
        raise ProviderInferenceError("lost")

    monkeypatch.setattr(client, "chat_stream", breaks)
    with proxy_for(client) as server:
        body = {"model": market.model, "messages": ASK, "stream": True}
        assert b"lost" in call(server, "POST", "/v1/chat/completions", body)[2]
        assert server.failed_models == {market.model}


def test_early_retry_blames_nobody(market: LocalMarket, item: Provider) -> None:
    """The first try may still run when a buyer asks again."""
    client = market.buyer()
    item.machine.seconds_per_word = 0.2
    ask = {"max_tokens": 64, "idempotency_key": "k"}
    first = client.chat_stream(market.model, ASK, **ask)
    seen = [next(first), next(first)]
    again, error = read(client.chat_stream(market.model, ASK, **ask))
    assert again == [] and "duplicate_job" in str(error) and faults(client, item) == 0
    assert text_of([*seen, *first]) == ANSWER and len(jobs_of(item, client)) == 1


def test_model_that_dies_in_the_middle_gives_an_error(market: LocalMarket, item: Provider) -> None:
    client = market.buyer()
    client.registry.search(market.model)
    item.machine.seconds_per_word = 0.05
    stream = client.chat_stream(market.model, ASK, max_tokens=64)
    seen = [next(stream) for _ in range(4)]
    item.machine.model_down = True
    client._poll_onchain_recovery = lambda *_: pytest.fail("the buyer waits")
    rest, error = read(stream)
    assert isinstance(error, ProviderInferenceError) and "not complete" in str(error) and ends(seen + rest) == []
    assert faults(client, item) == 1


def test_interrupted_answer_comes_back_from_the_chain(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = market.buyer()
    item.machine.seconds_per_word = 0.05
    stream = client.chat_stream(market.model, ASK, max_tokens=64, idempotency_key="k")
    shown = text_of([next(stream) for _ in range(5)])
    stream.close()
    assert wait_for(lambda: jobs_of(item, client))
    assert market.settle(item).settled_count >= 1
    market.w3.provider.make_request("evm_mine", [])
    monkeypatch.setattr(client_module, "default_provider_infer_stream", lambda *a, **k: pytest.fail("asked again"))
    again, error = read(client.chat_stream(market.model, ASK, max_tokens=64, idempotency_key="k"))
    assert error is None and text_of(again).startswith(shown) and ends(again) == ["length"]


# --- A buyer who stops --------------------------------------------------------------------------


def stopped_job(market: LocalMarket, item: Provider, client: Any, before: int) -> None:
    """The model stopped, and the provider is paid for the words that it wrote."""
    (job,) = wait_for(lambda: jobs_of(item, client))
    time.sleep(0.4)
    written = item.machine.written - before
    time.sleep(0.4)
    assert item.machine.written - before == written < len(ANSWER.split())
    counts = job["envelope"]["receipt"]["counters"]
    prompt = len(json.dumps(ASK)) // 4 + 1
    assert counts["uncached"] + counts["cached"] == prompt and 3 <= counts["visible"] <= written + 1
    earned = market.channel.functions.credit(item.account.address).call()
    market.settle(item)
    charge = compute_charge(MeterCounts(**counts), RATES)
    assert market.channel.functions.credit(item.account.address).call() - earned >= charge - charge // 100 - 1 > 0


def test_model_stops_when_the_buyer_stops(market: LocalMarket, item: Provider) -> None:
    client = market.buyer()
    client.registry.search(market.model)
    market.settle(item)
    item.machine.seconds_per_word = 0.1
    before = item.machine.written
    stream = client.chat_stream(market.model, ASK, max_tokens=64)
    for _ in range(4):
        next(stream)
    stream.close()
    stopped_job(market, item, client, before)
    assert faults(client, item) == 0


def test_model_stops_when_the_program_behind_the_proxy_stops(market: LocalMarket, item: Provider) -> None:
    client = market.buyer()
    market.settle(item)
    item.machine.seconds_per_word = 0.1
    before = item.machine.written
    with proxy_for(client) as server:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=60)
        body = {"model": market.model, "messages": ASK, "max_tokens": 64, "stream": True}
        conn.request("POST", "/v1/chat/completions", json.dumps(body), {"Authorization": "Bearer timp-local"})
        response = conn.getresponse()
        while b"to:" not in response.readline():
            pass
        response.close()
        conn.close()
        stopped_job(market, item, client, before)


def test_partial_answer_says_so_in_the_signed_evidence(market: LocalMarket, item: Provider) -> None:
    from timp.wire import decrypt_delivery, envelope_from_dict

    client = market.buyer()
    item.machine.seconds_per_word = 0.05
    stream = client.chat_stream(market.model, ASK, max_tokens=64)
    for _ in range(4):
        next(stream)
    stream.close()
    (job,) = wait_for(lambda: jobs_of(item, client))
    env = envelope_from_dict(job["envelope"])
    opened = decrypt_delivery(env.encrypted, env.release_key, env.channel, env.receipt.job, client.wallet.reader_sk)
    result = decode_execution_package(opened).result
    assert result["status"] == "partial" and result["finish_reason"] == "length"


def test_provider_is_paid_although_its_node_does_not_answer(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = market.buyer()
    item.machine.seconds_per_word = 0.05
    stream = client.chat_stream(market.model, ASK, max_tokens=64)
    for _ in range(4):
        next(stream)

    def down() -> int:
        raise RuntimeError("no connection to the node")

    monkeypatch.setattr(item.service.verifier, "current_timestamp", down)
    stream.close()
    assert wait_for(lambda: jobs_of(item, client))


# --- Found by an independent review -------------------------------------------------------------


def test_text_is_shown_only_when_it_can_be_charged(market: LocalMarket) -> None:
    """Below 1 micro-USDC nothing can be charged, so a short answer of a very cheap provider was free."""
    cheap = market.provider((20_000, 5_000, 20_000, 20_000))
    assert cheap.register() == 0
    try:
        client = market.buyer()
        cheap.machine.seconds_per_word = 0.02
        seen, error = read(client.chat_stream(market.model, ASK, max_tokens=4_000, provider_url=cheap.url))
        assert "zero_charge" in str(error) and seen == [] and jobs_of(cheap, client) == []
        long = [{"role": "user", "content": "word " * 60}]
        seen, error = read(client.chat_stream(market.model, long, max_tokens=4_000, provider_url=cheap.url))
        assert error is None and text_of(seen) == ("Simulated reply to: " + "word " * 60)
        stream = client.chat_stream(market.model, long, max_tokens=4_000, provider_url=cheap.url)
        next(stream)
        stream.close()
        assert wait_for(lambda: len(jobs_of(cheap, client)) == 2)

        # A cached prompt can cost less than the counts in the middle of the answer say.
        short = [{"role": "user", "content": "word " * 40}]
        first, error = read(client.chat_stream(market.model, short, max_tokens=1, provider_url=cheap.url))
        assert error is None and text_of(first) and len(jobs_of(cheap, client)) == 3
        seen, error = read(client.chat_stream(market.model, short, max_tokens=1, provider_url=cheap.url))
        assert "zero_charge" in str(error) and seen == [] and len(jobs_of(cheap, client)) == 3
    finally:
        cheap.cli("exit", str(market.contract.functions.nextId().call() - 1))


@pytest.mark.parametrize("reason", ["call is too long", "first word is too late"])
def test_answer_without_a_first_word_is_signed_and_paid(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    def write(_request: Any) -> Iterator[InferenceStreamChunk]:
        counts = MeterCounts(9, 0, 3_000, 0)
        if reason == "call is too long":
            part = {"index": 0, "id": "c", "function": {"name": "f", "arguments": "x" * 40_000}}
            yield InferenceStreamChunk(delta_tool_calls=[part], counts=counts)
        else:
            time.sleep(0.3)
            yield InferenceStreamChunk(delta_content="late", counts=counts)

    monkeypatch.setattr(item.service.backend, "timeout", 0.2)
    monkeypatch.setattr(item.service.backend, "generate_stream", write)
    client = market.buyer()
    client.registry.search(market.model)
    seen, error = read(client.chat_stream(market.model, ASK, max_tokens=4_000))
    assert error is None and text_of(seen) == "" and ends(seen) == ["length"]
    assert len(jobs_of(item, client)) == 1 and faults(client, item) == 0


def test_slow_reader_gets_the_whole_answer(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The time limit is for the provider, not for the reader."""
    monkeypatch.setattr(item.server, "socket_timeout_sec", 1.0)
    client = market.buyer(provider_timeout_sec=5.0)
    long = [{"role": "user", "content": "word " * 3_900}]
    client.chat(market.model, long, max_tokens=4_000)  # Opens the deposit, which takes some seconds.
    monkeypatch.setattr(client_module, "_ANSWER_EXTRA_SEC", -2.0)
    stream = client.chat_stream(market.model, long, max_tokens=4_000)
    seen = [next(stream), next(stream)]
    time.sleep(4)
    rest, error = read(stream)
    assert error is None and len(text_of(seen + rest)) > 19_000 and faults(client, item) == 0


def test_node_that_fails_after_the_last_word_does_not_spoil_the_answer(
    market: LocalMarket, item: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    def down() -> int:
        raise RuntimeError("no connection to the node")

    client = market.buyer()
    item.machine.seconds_per_word = 0.05
    stream = client.chat_stream(market.model, ASK, max_tokens=64)
    seen = [next(stream), next(stream)]
    monkeypatch.setattr(item.service.verifier, "current_timestamp", down)
    rest, error = read(stream)
    assert error is None and text_of(seen + rest) == ANSWER and ends(rest) == ["stop"]
