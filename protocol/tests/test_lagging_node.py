"""Under load: a blockchain node that is behind or refuses, and a provider that cuts the connection."""

from __future__ import annotations

from collections.abc import Iterator
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
from types import SimpleNamespace
from typing import Any

from eth_account import Account
import pytest
from web3 import Web3

from timp import buyer, market, recovery
from timp.provider import ProviderError, Web3ChannelVerifier

ME = Account.create()


@pytest.fixture
def node() -> Iterator[Any]:
    """Refuses the first `lag` reads at a block, as mainnet.base.org did on 28 December 2026."""
    state = SimpleNamespace(lag=0, asked=[], url="")

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state.asked.append((call["method"], call["params"]))
            answer: dict[str, Any] = {"jsonrpc": "2.0", "id": call["id"]}
            if state.lag > 0:
                state.lag -= 1
                answer["error"] = {"code": -32001, "message": "block not found: 0x48cf416"}
            else:
                answer["result"] = "0x7"
            body = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.url = f"http://127.0.0.1:{server.server_port}"
    yield state
    server.shutdown()
    server.server_close()


def test_a_read_waits_for_a_node_that_is_behind(node: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recovery.time, "sleep", lambda _: None)
    w3 = Web3(recovery._NodeConnection(node.url))
    node.lag = 2
    assert w3.eth.get_balance(ME.address, 76_346_390) == 7
    assert len(node.asked) == 3


def test_a_block_that_never_comes_is_still_an_error(node: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recovery, "_LAG_SECONDS", 0.0)
    node.lag = 1
    with pytest.raises(Exception, match="block not found"):
        Web3(recovery._NodeConnection(node.url)).eth.get_balance(ME.address, 1)


def test_a_second_transaction_is_prepared_at_the_block_of_the_first(node: Any) -> None:
    """`register` right after `approve`: a node that is behind would see no approval and an old nonce."""
    w3 = Web3(recovery._NodeConnection(node.url))
    prepared: dict[str, Any] = {}

    class Call:
        def estimate_gas(self, _: Any, block_identifier: int) -> int:
            prepared["at"] = block_identifier
            return 50_000

        def build_transaction(self, options: dict[str, Any]) -> Any:
            prepared.update(options)
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        market._send(w3, ME.key.hex(), Call(), after={"blockNumber": 1234})
    assert prepared == {"at": 1234, "from": ME.address, "nonce": 7, "gas": 62_500}
    assert [a[1][1] for a in node.asked] == [hex(1234), "pending"]


@pytest.mark.parametrize("error", ["429 Client Error: Too Many Requests", "block not found: 0x48cf416"])
def test_provider_outlasts_a_node_that_refuses_for_seconds(error: str, monkeypatch: pytest.MonkeyPatch) -> None:
    waited: list[float] = []
    monkeypatch.setattr("timp.provider.time.sleep", waited.append)
    chain = Web3ChannelVerifier.__new__(Web3ChannelVerifier)
    chain.rpc_max_retries, chain.rpc_backoff_base_sec = 7, 0.25
    answers = iter([RuntimeError(error)] * 6 + [5])

    def read() -> int:
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    assert chain._rpc_call(read) == 5
    assert 5 < sum(waited) < 12


def test_provider_says_not_started_when_its_node_stays_away(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("timp.provider.time.sleep", lambda _: None)
    chain = Web3ChannelVerifier.__new__(Web3ChannelVerifier)
    chain.rpc_max_retries, chain.rpc_backoff_base_sec = 7, 0.25

    def read() -> int:
        raise RuntimeError("429 Client Error")

    with pytest.raises(ProviderError) as caught:
        chain._rpc_call(read)
    detail = json.dumps({"error": caught.value.code, "message": caught.value.message})
    assert buyer.is_busy(buyer.ProviderHTTPError(int(caught.value.status), detail)), "the buyer must send it again"


@pytest.mark.parametrize(("cuts", "sent"), [(2, 3), (9, 3)])
def test_buyer_sends_the_same_job_again_when_the_connection_is_cut(
    cuts: int, sent: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("timp.buyer.time.sleep", lambda _: None)
    jobs: list[str] = []

    @buyer._resend_while_busy
    def send(job: str, *, timeout: float) -> str:
        jobs.append(job)
        if len(jobs) <= cuts:
            raise RuntimeError("provider connection error") from http.client.RemoteDisconnected("no answer")
        return "answer"

    if cuts < sent:
        assert send("job-1") == "answer"
    else:
        with pytest.raises(RuntimeError, match="connection error"):
            send("job-1")
    assert jobs == ["job-1"] * sent


def test_buyer_does_not_repeat_other_errors() -> None:
    tries: list[int] = []

    @buyer._resend_while_busy
    def send(*, timeout: float) -> None:
        tries.append(1)
        raise RuntimeError("provider connection error") from ConnectionRefusedError("restarting")

    with pytest.raises(RuntimeError):
        send()
    assert len(tries) == 1


@pytest.mark.parametrize("code", ["channel_busy", "draining", "duplicate_job"])
def test_after_a_cut_connection_nothing_says_that_the_job_did_not_start(
    code: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Otherwise the client would buy the same answer again from another machine."""
    monkeypatch.setattr("timp.buyer.time.sleep", lambda _: None)
    errors: list[Exception] = [RuntimeError("provider connection error")]
    errors[0].__cause__ = ConnectionResetError("cut")

    @buyer._resend_while_busy
    def send(*, timeout: float) -> None:
        raise errors.pop(0) if errors else buyer.ProviderHTTPError(503, json.dumps({"error": code}))

    with pytest.raises(RuntimeError, match="connection error") as caught:
        send(timeout=0.5)
    assert not buyer.is_busy(caught.value) and isinstance(caught.value.__cause__, ConnectionResetError)


def test_provider_does_not_wait_minutes_or_name_its_node(monkeypatch: pytest.MonkeyPatch) -> None:
    import traceback

    now = [0.0]
    monkeypatch.setattr("timp.provider.time.monotonic", lambda: now[0])
    monkeypatch.setattr("timp.provider.time.sleep", lambda s: now.__setitem__(0, now[0] + s))
    chain = Web3ChannelVerifier.__new__(Web3ChannelVerifier)
    chain.rpc_max_retries, chain.rpc_backoff_base_sec = 7, 0.25

    def read() -> None:
        error = RuntimeError("429 Client Error for url: https://node.example/v2/SECRET")
        error.headers = {"Retry-After": "30"}  # type: ignore[attr-defined]
        raise error

    with pytest.raises(ProviderError) as caught:
        chain._rpc_call(read)
    assert now[0] <= 8.0
    assert "SECRET" not in "".join(traceback.format_exception(caught.value))


def test_provider_waits_until_the_model_server_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    import contextlib
    from urllib.error import HTTPError, URLError

    from timp import provider

    answers: list[Any] = [URLError("refused"), ConnectionResetError(), HTTPError("u", 503, "loading", None, None), None]  # type: ignore[arg-type]
    asked: list[str] = []

    def urlopen(url: str, timeout: float) -> Any:
        asked.append(url)
        if (answer := answers.pop(0)) is not None:
            raise answer
        return contextlib.nullcontext()

    monkeypatch.setattr(provider.urllib_request, "urlopen", urlopen)
    provider.wait_for_model("http://model:8000/", pause=0)
    assert asked == ["http://model:8000/health"] * 4
