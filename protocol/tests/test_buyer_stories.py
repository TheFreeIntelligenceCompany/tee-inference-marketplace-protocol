"""What a buyer does with `timp`: the proxy, limits, refunds and records. See spec/STORIES.md, Consumer."""

from __future__ import annotations

import calendar
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import csv
from dataclasses import replace
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import socket
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTOCOL / "scripts"))

from market_simulator import LocalMarket, Provider, local_market  # noqa: E402

from timp import client as client_module, devnet  # noqa: E402
from timp.buyer import BuyerWallet, ProviderHTTPError, _resend_while_busy  # noqa: E402
from timp.cli import AutoPilotProxyServer, _auto_reclaim, _plain_cell, build_parser, main as timp  # noqa: E402
from timp.client import DailyLimitError, InsufficientBudgetError, TimpClient, TimpConfig, format_usdc  # noqa: E402
from timp.market import MarketPolicy  # noqa: E402
from timp.mcp_server import MCPServer  # noqa: E402
from timp.sdk import OpenAI, _Completions  # noqa: E402

TOKEN = "timp-local"
PAGE = "https://chat.example"


@contextmanager
def proxy_for(client: Any, **options: Any) -> Iterator[AutoPilotProxyServer]:
    server = AutoPilotProxyServer(("127.0.0.1", 0), client, api_key=TOKEN, **options)
    server.start_background()
    try:
        yield server
    finally:
        server.stop()


def call(
    server: AutoPilotProxyServer, method: str, path: str, body: Any = None, **headers: str
) -> tuple[int, dict[str, str], bytes]:
    """Send one request. Header names are written with `_` for `-`."""
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=120)
    sent = {"Authorization": f"Bearer {TOKEN}"} | {k.replace("_", "-"): v for k, v in headers.items()}
    try:
        conn.request(method, path, None if body is None else json.dumps(body), sent)
        response = conn.getresponse()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    finally:
        conn.close()


# --- Web pages cannot spend the wallet ----------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://evil.example"},
        {"Origin": "null"},
        {"Origin": PAGE + ".evil.example"},
        {"Origin": PAGE + ":444"},
        {"Origin": "http://chat.example"},
        {"Host": "evil.example"},
        {"Host": "evil.example:8787"},
        {"Host": "localhost.evil.example"},
        {"Host": "127.0.0.1@evil.example"},
        {"Origin": PAGE, "Host": "evil.example"},
    ],
)
def test_foreign_web_pages_are_refused_on_every_route(headers: dict[str, str]) -> None:
    calls: list[str] = []
    client = SimpleNamespace(
        list_models=lambda: calls.append("models") or [],
        status=lambda: calls.append("status"),
        proof_snapshot=lambda: calls.append("proof") or {},
        chat=lambda **_: calls.append("chat"),
        chat_stream=lambda **_: calls.append("stream"),
    )
    body = {"model": "m", "input": "x", "messages": [{"role": "user", "content": "x"}]}
    with proxy_for(client, allow_origins=[PAGE]) as server:
        for method, path, sent in (
            ("GET", "/", None),
            ("GET", "/healthz", None),
            ("GET", "/v1/models", None),
            ("GET", "/timp/proof", None),
            ("GET", "/nothing", None),
            ("POST", "/v1/chat/completions", body),
            ("POST", "/v1/responses", body),
            ("OPTIONS", "/v1/chat/completions", None),
            ("PUT", "/v1/models", None),
        ):
            status, answer, _ = call(server, method, path, sent, **headers)
            assert status == 403, (method, path)
            if headers.get("Origin") != PAGE:
                assert not any(name.startswith("access-control") for name in answer)
    assert calls == []


def test_a_refusal_arrives_even_if_the_request_was_not_read() -> None:
    """Closing with unread data resets the connection, and the caller never sees the answer."""
    with proxy_for(SimpleNamespace()) as server, socket.create_connection(server.server_address[:2], 10) as sock:
        sock.sendall(b"POST /v1/responses HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 200000\r\n\r\n" + b"x" * 100_000)
        time.sleep(0.3)
        sock.sendall(b"x" * 100_000)
        time.sleep(0.3)
        answer = http.client.HTTPResponse(sock)
        answer.begin()
        assert answer.status == 403 and b"loopback Host" in answer.read()


def test_programs_and_allowed_pages_can_use_the_proxy() -> None:
    client = SimpleNamespace(list_models=lambda: [{"id": "m"}])
    with proxy_for(client, allow_origins=[PAGE + ":443/", "http://localhost:3000"]) as server:
        port = server.server_address[1]
        for host in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}", "localhost"):
            status, answer, body = call(server, "GET", "/v1/models", Host=host)
            assert status == 200 and json.loads(body)["data"][0]["id"] == "m"
            assert not any(name.startswith("access-control") for name in answer)
        for origin in (PAGE, "http://localhost:3000"):
            for method, path, expected in (("OPTIONS", "/v1/chat/completions", 204), ("GET", "/v1/models", 200)):
                status, answer, _ = call(server, method, path, Origin=origin)
                assert status == expected and answer["access-control-allow-origin"] == origin
                assert answer["vary"] == "Origin"
                assert "Idempotency-Key" in answer["access-control-allow-headers"]


@pytest.mark.parametrize("origin", ["*", "null", "https://*.example", "https://chat.example/page", "chat.example"])
def test_only_exact_origins_can_be_allowed(origin: str) -> None:
    with pytest.raises(ValueError, match="exact origin"):
        AutoPilotProxyServer(("127.0.0.1", 0), SimpleNamespace(), api_key=TOKEN, allow_origins=[origin])


def test_setup_scripts_allow_only_the_page_that_they_come_from() -> None:
    for name in ("demo/setup.sh", "skills/timp/scripts/setup.sh"):
        script = (PROTOCOL.parent / name).read_text("utf-8")
        assert "curl -fsSL https://thefreeintelligencecompany.github.io/" in script
        assert 'export TIMP_PROXY_ALLOW_ORIGIN="${TIMP_PROXY_ALLOW_ORIGIN-https://thefreeintelligencecompany.github.io}"' in script


# --- A market on this computer ------------------------------------------------------------------


ASK = [{"role": "user", "content": "hello"}]


@pytest.fixture(scope="module")
def market() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


@pytest.fixture(scope="module")
def honest(market: LocalMarket) -> Provider:
    item = market.provider()
    assert item.register() == 0
    return item


@pytest.fixture
def alone() -> Iterator[tuple[LocalMarket, Provider]]:
    """A market of its own, for tests that move its clock."""
    with local_market() as running:
        item = running.provider()
        assert item.register() == 0
        yield running, item


def expire_deposits(market: LocalMarket, client: Any) -> int:
    """Move the market's clock past the deadline of every deposit so far. Returns by how many seconds."""
    seconds = client.config.channel_deadline_sec + 100
    market.w3.provider.make_request("evm_increaseTime", [seconds])
    market.w3.provider.make_request("evm_mine", [])
    return seconds


def usdc(market: LocalMarket, client: Any) -> int:
    return market.usdc.functions.balanceOf(client.buyer_address).call()


def deposit(client: Any, item: Provider, capacity: int) -> Any:
    """Make sure that `client` has a deposit with `item` for this much more work."""
    entry = client.registry.check_url(item.market.model, item.url)
    return client.ensure_channel(item.market.model, capacity, provider_url=entry.url, entry=entry)


def arguments(market: LocalMarket, client: Any) -> list[str]:
    """The settings that make `timp` use the wallet of `client`."""
    key_file = market.dir / f"{client.buyer_address}.key"
    key_file.write_text(client.config.private_key)
    return [
        "--rpc-url", market.rpc_url, "--contract", market.channel.address, "--private-key-file", str(key_file),
        "--db", str(client.config.db_path), "--reader-key-file", str(client.config.reader_key_path),
        "--confirmations", "1", "--market", market.contract.address, "--market-policy", str(market.policy_file),
    ]  # fmt: skip


def test_models_of_the_policy_are_listed_before_the_first_search(
    market: LocalMarket, capsys: pytest.CaptureFixture[str]
) -> None:
    client = market.buyer()
    assert [m["id"] for m in client.list_models()] == [market.model]
    with proxy_for(client) as server:
        assert [m["id"] for m in json.loads(call(server, "GET", "/v1/models")[2])["data"]] == [market.model]
    assert timp([*arguments(market, client), "models"]) == 0 and market.model in capsys.readouterr().out


# --- Refunds ------------------------------------------------------------------------------------


def test_deposit_comes_back_after_losing_the_wallet_file(
    alone: tuple[LocalMarket, Provider], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    market, item = alone
    client = market.buyer()
    start = usdc(market, client)
    deposit(client, item, 5_000)
    assert usdc(market, client) == start - 50_000
    command = [*arguments(market, client), "reclaim"]
    client.close()
    for file in Path(client.config.db_path).parent.glob(Path(client.config.db_path).name + "*"):
        file.unlink()

    assert timp([*command, "--from-block", "0"]) == 0  # Not expired yet.
    assert usdc(market, client) == start - 50_000
    expire_deposits(market, client)
    capsys.readouterr()
    assert timp(command) == 0 and "--from-block" in capsys.readouterr().out
    assert usdc(market, client) == start - 50_000
    monkeypatch.setenv("TIMP_FROM_BLOCK", "0")
    assert timp(command) == 0 and "Closed Channels: 1" in capsys.readouterr().out
    assert usdc(market, client) == start


def test_reclaim_survives_a_refused_search_and_channels_closed_by_others(
    alone: tuple[LocalMarket, Provider], monkeypatch: pytest.MonkeyPatch
) -> None:
    market, item = alone
    client = market.buyer()
    start = usdc(market, client)
    first = deposit(client, item, 5_000)
    second = deposit(client, item, 60_000)
    expire_deposits(market, client)
    market.w3.eth.wait_for_transaction_receipt(
        market.channel.functions.close(first.channel_id).transact({"from": market.owner})
    )

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("block range too large")

    monkeypatch.setattr(client_module, "get_logs_chunked", refuse)
    result = client.reclaim(from_block=0)
    assert result.closed_channels == ["0x" + second.channel_id.hex()]
    assert result.errors == ["search for deposits from block 0: block range too large"]
    assert usdc(market, client) == start
    assert all(c.closed for c in client.wallet.list_channels(active_only=False))
    assert client.reclaim().errors == []


def test_proxy_takes_deposits_back_by_itself(alone: tuple[LocalMarket, Provider]) -> None:
    market, item = alone
    client = market.buyer()
    start = usdc(market, client)
    small = deposit(client, item, 500)
    deposit(client, item, 6_000)
    expire_deposits(market, client)
    client.close()

    @contextmanager
    def up(*options: str) -> Iterator[None]:
        command = [sys.executable, "-m", "timp", *arguments(market, client), "up", "--port", "0", *options]
        with subprocess.Popen(command, cwd=PROTOCOL, stdout=subprocess.PIPE, text=True) as process:
            try:
                assert process.stdout is not None and "ready" in process.stdout.readline()
                yield
            finally:
                process.send_signal(signal.SIGTERM)
                assert process.wait(15) == 0

    with up("--no-auto-reclaim"):
        time.sleep(3)
        assert usdc(market, client) == start - 65_000
    with up():
        give_up = time.monotonic() + 30
        while usdc(market, client) != start - 5_000 and time.monotonic() < give_up:
            time.sleep(0.2)
        assert usdc(market, client) == start - 5_000
        time.sleep(1)
        assert not market.channel.functions.state(small.channel_id).call()[4]  # Not worth its gas.
    assert timp([*arguments(market, client), "reclaim"]) == 0  # A person gets everything.
    assert usdc(market, client) == start


def test_automatic_reclaim_does_not_disturb_requests(alone: tuple[LocalMarket, Provider]) -> None:
    """It runs without a pause here, while one answer is being made and others need new deposits."""
    market, item = alone
    client = market.buyer()
    old = deposit(client, item, 5_000)
    ahead = expire_deposits(market, client)
    entered, release, real = threading.Event(), threading.Event(), item.service.handle_infer

    def slow(body: Any) -> Any:
        entered.set()
        assert release.wait(60)
        return real(body)

    # The market's clock is ahead now. The first deposit has expired, new ones must be valid.
    object.__setattr__(client.config, "channel_deadline_sec", 3 * ahead)
    object.__setattr__(client.config, "voucher_ttl_sec", 2 * ahead)
    client.wallet._db.execute("UPDATE channels SET deadline = ?", (int(time.time()) - 1,))
    before = deposit(client, item, 1_000)
    item.service.handle_infer = slow  # type: ignore[method-assign]
    stop = threading.Event()
    with ThreadPoolExecutor(3) as pool:
        try:
            answers = [pool.submit(client.chat, market.model, ASK, max_tokens=16)]
            assert entered.wait(60)
            reclaimer = pool.submit(_auto_reclaim, client, stop, 0.01)
            give_up = time.monotonic() + 30
            while not market.channel.functions.state(old.channel_id).call()[4] and time.monotonic() < give_up:
                time.sleep(0.1)
            release.set()
            for max_tokens in (16, 3_000):  # The second one does not fit into the first deposit.
                answers.append(pool.submit(client.chat, market.model, ASK, max_tokens=max_tokens))
            assert all("Simulated reply" in a.result(60).content for a in answers)
        finally:
            release.set()
            stop.set()
        reclaimer.result(60)
    assert market.channel.functions.state(old.channel_id).call()[4]
    assert not market.channel.functions.state(before.channel_id).call()[4]
    assert not client.wallet.get_channel(before.channel_id).closed


def test_stuck_transaction_is_not_repeated(
    alone: tuple[LocalMarket, Provider], caplog: pytest.LogCaptureFixture
) -> None:
    market, item = alone
    client = market.buyer()
    start = usdc(market, client)
    client.chat(market.model, ASK, max_tokens=16)  # Not settled, so each run tries to look it up.
    deposit(client, item, 5_000)
    expire_deposits(market, client)
    count = market.w3.eth.get_transaction_count
    sent = count(client.buyer_address)
    market.w3.provider.make_request("evm_setIntervalMining", [0])
    market.w3.provider.make_request("evm_setAutomine", [False])
    caplog.clear()
    object.__setattr__(client.config, "tx_timeout_sec", 1)
    assert client.reclaim(min_unused_micro_usdc=10_000).errors
    for _ in range(2):
        assert "still pending" in client.reclaim(min_unused_micro_usdc=10_000).errors[0]
    assert count(client.buyer_address, "pending") == sent + 1
    assert sum("Could not reconcile" in r.message for r in caplog.records) <= 1
    market.w3.provider.make_request("evm_setIntervalMining", [1])
    object.__setattr__(client.config, "tx_timeout_sec", 60)
    time.sleep(2)
    assert client.reclaim().errors == [] and usdc(market, client) == start


def test_expired_deposits_do_not_lock_the_buyer_out(alone: tuple[LocalMarket, Provider]) -> None:
    market, item = alone
    client = market.buyer(budget_micro_usdc=50_000)
    start = usdc(market, client)
    old = deposit(client, item, 5_000)
    assert old.deposit == 50_000  # The whole budget.
    ahead = expire_deposits(market, client)
    real = time.time
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(client_module.time, "time", lambda: real() + ahead)
        new = deposit(client, item, 5_000)
    assert new.channel_id != old.channel_id and usdc(market, client) == start - 50_000


def test_automatic_reclaim_reports_a_repeated_failure_once(capsys: pytest.CaptureFixture[str]) -> None:
    stop, runs = threading.Event(), []

    def reclaim(**_minimums: int) -> Any:
        runs.append(1)
        if len(runs) == 7:
            stop.set()
        if len(runs) == 4:
            return SimpleNamespace(errors=[])
        raise RuntimeError(f"no gas at block {len(runs)} for 0x{secrets.token_hex(4)}")

    _auto_reclaim(SimpleNamespace(reclaim=reclaim), stop, 0.001)  # type: ignore[arg-type]
    assert len(runs) == 7 and capsys.readouterr().err.count("no gas") == 2


# --- Limits -------------------------------------------------------------------------------------


KEY = "0x" + "11" * 32
ADDRESS = "0x" + "22" * 20
CHANNEL = b"\x01" * 32


def wallet_at(path: Path, daily: int | None) -> BuyerWallet:
    wallet = BuyerWallet(path, KEY, b"\x05" * 32)
    wallet.daily_micro_usdc = daily
    if not wallet.list_channels(active_only=False):
        wallet.register_channel(
            chain_id=31337, contract=ADDRESS, channel_id=CHANNEL, provider_url="https://p.example",
            provider_addr=ADDRESS, meter_addr="0x" + "33" * 20, rates=(1, 1, 1, 1), deposit=10**9,
            deadline=int(time.time()) + 3_600,
        )  # fmt: skip
    return wallet


def spend(wallet: BuyerWallet, amount: int, key: str | None = None) -> bytes:
    """Authorize a job with one of the two functions: with an idempotency key, or without."""
    job, until = secrets.token_bytes(32), int(time.time()) + 300
    if key is None:
        wallet.authorize_job(CHANNEL, amount, until, job_id=job)
        return job
    record, _created = wallet.authorize_or_resume_job(
        idempotency_key=key, request_fingerprint="f", channel_id=CHANNEL, ceiling=amount,
        valid_until=until, request_salt=bytes(32), job_id=job,
    )  # fmt: skip
    return record.job_id


SPENDER = """
import sys, time
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from test_buyer_stories import spend, wallet_at
from timp.client import DailyLimitError
wallet, done = wallet_at(Path(sys.argv[2]), 100_000), 0
print("ready", flush=True)
sys.stdin.readline()
for i in range(100):
    try:
        spend(wallet, 1_000, f"{sys.argv[3]}-{i}" if i % 2 else None)
        done += 1
    except DailyLimitError:
        pass
    time.sleep(0.002)  # Give the other process a turn.
print(done)
"""


def test_two_processes_cannot_exceed_the_daily_limit(tmp_path: Path) -> None:
    path = tmp_path / "wallet.db"
    wallet_at(path, None).close()
    workers = [
        subprocess.Popen(
            [sys.executable, "-c", SPENDER, str(PROTOCOL / "tests"), str(path), name],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd=PROTOCOL,
        )
        for name in "ab"
    ]  # fmt: skip
    assert all(w.stdout.readline() == "ready\n" for w in workers)  # type: ignore[union-attr]
    for worker in workers:
        worker.stdin.write("go\n")  # type: ignore[union-attr]
        worker.stdin.flush()  # type: ignore[union-attr]
    done = [int(w.communicate(timeout=60)[0]) for w in workers]
    assert sum(done) == 100 and min(done) > 0


@pytest.mark.parametrize("key", [None, "k"])
def test_daily_limit_sees_a_payment_that_another_process_is_recording(tmp_path: Path, key: str | None) -> None:
    wallet = wallet_at(tmp_path / "wallet.db", 10_000)
    other = sqlite3.connect(tmp_path / "wallet.db", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    other.execute(
        "INSERT INTO vouchers (channel_id, job_id, ceiling, valid_until, voucher_sig, status, created_at) "
        "VALUES (?, ?, '6000', 0, x'', 'pending', ?)",
        (CHANNEL, secrets.token_bytes(32), int(time.time())),
    )
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(spend, wallet, 6_000, key)
        time.sleep(0.5)
        assert not waiting.done()
        other.execute("COMMIT")
        with pytest.raises(DailyLimitError):
            waiting.result(30)
    other.close()


@pytest.mark.parametrize("key", [None, "k"])
def test_daily_limit_counts_the_last_24_hours(tmp_path: Path, key: str | None) -> None:
    wallet = wallet_at(tmp_path / "wallet.db", 10_000)

    def attempt(amount: int, name: str) -> bytes:
        return spend(wallet, amount, key and name)

    first = attempt(6_000, "a")
    with pytest.raises(DailyLimitError, match="enough frees up at 20"):
        attempt(5_000, "b")
    with pytest.raises(DailyLimitError, match="never fits"):
        attempt(10_001, "b")
    if key:
        assert attempt(6_000, "a") == first  # Resuming costs nothing.
    # Known charges count instead of the ceiling, and jobs that expired unpaid do not count.
    wallet.mark_settled(CHANNEL, first, 1_000)
    second = attempt(9_000, "c")
    with pytest.raises(DailyLimitError):
        attempt(1, "d")
    wallet.mark_expired(CHANNEL, second, now=int(time.time()) + 400)
    attempt(9_000, "e")
    with pytest.raises(DailyLimitError):
        attempt(1, "f")
    wallet._db.execute("UPDATE vouchers SET created_at = created_at - 86390")
    with pytest.raises(DailyLimitError):
        attempt(1, "g")
    wallet._db.execute("UPDATE vouchers SET created_at = created_at - 10")
    attempt(10_000, "h")


def test_refusal_asks_the_chain_only_about_jobs_that_can_have_expired(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = market.buyer(daily_micro_usdc=1_000)
    client.chat(market.model, ASK, max_tokens=16)
    looked: list[int] = []
    real = client.wallet.reconcile_expired
    monkeypatch.setattr(client.wallet, "reconcile_expired", lambda *a, **k: looked.append(1) or real(*a, **k))
    with pytest.raises(DailyLimitError):
        client._check_daily_limit(1_000)
    assert looked == []
    client.wallet._db.execute("UPDATE vouchers SET valid_until = 1")
    client._check_daily_limit(1_000)  # The job expired unpaid, so it does not count any more.
    assert looked == [1]


def test_refusal_by_the_daily_limit_costs_no_deposit(market: LocalMarket, honest: Provider) -> None:
    client = market.buyer(daily_micro_usdc=1_000)
    start = usdc(market, client)
    body = {"model": market.model, "messages": ASK, "max_tokens": 3_000}
    with proxy_for(client) as server:
        for path, extra in (
            ("/v1/chat/completions", {}),
            ("/v1/chat/completions", {"stream": True}),
            ("/v1/responses", {"input": "hello"}),
        ):
            status, _, answer = call(server, "POST", path, {**body, "max_output_tokens": 3_000, **extra})
            assert status == 402 and json.loads(answer)["error"]["type"] == "insufficient_budget"
            assert "daily limit" in json.loads(answer)["error"]["message"]
        assert usdc(market, client) == start
        assert call(server, "POST", "/v1/chat/completions", {**body, "max_tokens": 16})[0] == 200


def test_daily_limit_defaults_to_the_budget(market: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    from timp.cli import build_config_from_args, build_parser
    from timp.mcp_server import config_from_env

    args = arguments(market, market.buyer())
    assert market.buyer(budget_micro_usdc=70_000).wallet.daily_micro_usdc == 70_000

    def daily(*command: str) -> int | None:
        return build_config_from_args(build_parser().parse_args([*args, *command])).daily_micro_usdc

    assert daily("up") is None
    assert daily("up", "--daily-usd", "0.5") == daily("chat", "--model", "m", "--daily-usd", "0.5") == 500_000
    monkeypatch.setenv("TIMP_DAILY_USD", "2")
    assert daily("up") == 2_000_000
    environment = {
        "TIMP_RPC_URL": "http://127.0.0.1:1", "TIMP_CONTRACT_ADDRESS": ADDRESS, "TIMP_DAILY_USD": "3",
        "TIMP_PROVIDERS": "https://p.example", "TIMP_BUYER_PRIVATE_KEY": KEY,
    }  # fmt: skip
    assert config_from_env(environment).daily_micro_usdc == 3_000_000


def test_budget_counts_only_money_that_is_locked_now(alone: tuple[LocalMarket, Provider]) -> None:
    market, item = alone
    client = market.buyer(budget_micro_usdc=60_000, daily_micro_usdc=10**6)
    charge = client.chat(market.model, ASK, max_tokens=16).charge_micro_usdc
    assert market.settle(item).settled_count == 1
    live = deposit(client, item, 5_000)
    deposits = sum(c.deposit for c in client.wallet.list_channels(active_only=False))
    assert deposits > 50_000 and client._committed_budget() == deposits
    with pytest.raises(InsufficientBudgetError, match="timp reclaim"):
        deposit(client, item, 59_000)

    ahead = expire_deposits(market, client)
    real = time.time
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(client_module.time, "time", lambda: real() + ahead)
        # The first deposit is too small to matter. The second one is still in the contract.
        assert client._committed_budget() == live.deposit
        market.w3.eth.wait_for_transaction_receipt(
            market.channel.functions.close(live.channel_id).transact({"from": market.owner})
        )
        assert client._committed_budget() == 0  # Closed by somebody else.
    assert charge > 0 and client.wallet.get_channel(live.channel_id).closed


def test_two_programs_with_one_wallet_file_fund_one_at_a_time(market: LocalMarket, honest: Provider) -> None:
    first = market.buyer(budget_micro_usdc=50_000)
    second = client_module.TimpClient(first.config)  # Another program: it shares only the files.
    market.clients.append(second)
    start = usdc(market, first)
    with ThreadPoolExecutor(2) as pool:
        opened = list(pool.map(lambda c: deposit(c, honest, 5_000).channel_id, (first, second)))
    assert opened[0] == opened[1] and usdc(market, first) == start - 50_000


# --- The proxy ----------------------------------------------------------------------------------


def test_retry_with_the_same_key_is_not_paid_twice(market: LocalMarket, honest: Provider) -> None:
    client = market.buyer()
    body = {"model": market.model, "input": "hello", "max_output_tokens": 16}
    with proxy_for(client) as server:
        first, again, other = (
            call(server, "POST", "/v1/responses", body, Idempotency_Key=key) for key in ("one", "one", "two")
        )
        assert first[1]["x-timp-job"] == again[1]["x-timp-job"] != other[1]["x-timp-job"]
        assert json.loads(first[2])["output"] == json.loads(again[2])["output"]
        assert sum(client.wallet.voucher_counts_by_status().values()) == 2
        changed = call(server, "POST", "/v1/responses", {**body, "input": "bye"}, Idempotency_Key="one")
        assert changed[0] == 409
        body = {"model": market.model, "messages": ASK, "max_tokens": 16}
        for stream in (False, True):
            jobs = [
                call(server, "POST", "/v1/chat/completions", {**body, "stream": stream}, Idempotency_Key=f"chat {stream}")
                for _ in "ab"
            ]
            assert jobs[0][1]["x-timp-job"] == jobs[1][1]["x-timp-job"]
        assert sum(client.wallet.voucher_counts_by_status().values()) == 4


def events(answer: bytes) -> list[dict[str, Any]]:
    lines = answer.decode().split("\n")
    return [json.loads(line[6:]) for line in lines if line.startswith("data: {")]


def test_streamed_answer_names_its_cost(market: LocalMarket, honest: Provider) -> None:
    client = market.buyer()
    body = {"model": market.model, "messages": ASK, "max_tokens": 16, "stream": True}
    with proxy_for(client) as server:
        for replay in (False, True):
            status, headers, answer = call(server, "POST", "/v1/chat/completions", body, Idempotency_Key="k")
            details = events(answer)[-1]["timp"]
            assert status == 200 and answer.endswith(b"data: [DONE]\n\n")
            assert headers["x-timp-channel"] == details["channel_id"]
            assert headers["x-timp-job"] == details["job_id"]
            assert details["actual_charge"] > 0
            assert headers.get("x-timp-charge") == (str(details["actual_charge"]) if replay else None)


def test_replayed_stream_names_its_cost_without_the_market_too() -> None:
    final = {"choices": [], "timp": {"channel_id": "0xc", "job_id": "0xj", "actual_charge": 7}}
    records = {"done": SimpleNamespace(status="delivered"), "running": SimpleNamespace(status="pending")}
    client = SimpleNamespace(
        registry=None,
        wallet=SimpleNamespace(get_idempotency_record=records.get),
        chat_stream=lambda **_: iter([{"choices": []}, final]),
        discover_providers=lambda: [],
    )
    body = {"model": "m", "messages": ASK, "stream": True}
    with proxy_for(client) as server:
        for key, cost in (("done", "7"), ("running", None), ("new", None)):
            _, headers, answer = call(server, "POST", "/v1/chat/completions", body, Idempotency_Key=key)
            assert headers.get("x-timp-charge") == cost and len(events(answer)) == 2


def test_caller_can_name_the_provider(market: LocalMarket, honest: Provider) -> None:
    """Without the header, the cheapest provider would answer."""
    cheap = market.provider((200_000, 40_000, 800_000, 800_000))
    assert cheap.register() == 0
    client = market.buyer()
    try:
        chat = {"model": market.model, "messages": ASK, "max_tokens": 16}
        with proxy_for(client) as server:
            for path, body in (
                ("/v1/chat/completions", chat),
                ("/v1/chat/completions", {**chat, "stream": True}),
                ("/v1/responses", {"model": market.model, "input": "hello", "max_output_tokens": 16}),
            ):
                status, _, answer = call(server, "POST", path, body, x_timp_provider=honest.url)
                assert status == 200, answer
                unknown = call(server, "POST", path, body, x_timp_provider="https://127.0.0.1:1")
                assert unknown[0] == 400 and b"no market listing" in unknown[2]
        channels = client.wallet.list_channels(active_only=False)
        assert {c.provider_url for c in channels} == {honest.url}
    finally:
        cheap.stop()
        cheap.cli("exit", str(market.contract.functions.nextId().call() - 1))


def test_provider_cannot_be_named_outside_the_market() -> None:
    chat = {"model": "m", "messages": ASK}
    with proxy_for(SimpleNamespace(registry=None, chat=None, chat_stream=None)) as server:
        for path, body in (
            ("/v1/chat/completions", chat),
            ("/v1/chat/completions", {**chat, "stream": True}),
            ("/v1/responses", {"model": "m", "input": "hello"}),
        ):
            status, _, answer = call(server, "POST", path, body, x_timp_provider="https://p.example")
            assert status == 400 and b"x-timp-provider" in answer


def test_large_token_limits_work_and_a_cut_answer_says_so(market: LocalMarket, honest: Provider) -> None:
    client = market.buyer()
    long = "word " * 5_000  # The simulated model repeats this, so its answer does not fit.
    messages = [{"role": "user", "content": long}]
    chat = {"model": market.model, "messages": messages, "max_tokens": 32_000}
    ask = {"model": market.model, "input": long, "max_output_tokens": 32_000}
    with proxy_for(client) as server:
        status, _, answer = call(server, "POST", "/v1/chat/completions", chat)
        assert status == 200, answer
        done = json.loads(answer)
        assert done["choices"][0]["finish_reason"] == "length" and done["usage"]["completion_tokens"] == 4_000
        chunks = events(call(server, "POST", "/v1/chat/completions", {**chat, "stream": True})[2])
        assert chunks[-1]["choices"][0]["finish_reason"] == "length"
        done = json.loads(call(server, "POST", "/v1/responses", ask)[2])
        assert done["status"] == "incomplete" and done["incomplete_details"] == {"reason": "max_output_tokens"}
        last = events(call(server, "POST", "/v1/responses", {**ask, "stream": True})[2])[-1]
        assert last["type"] == "response.incomplete"
        short = json.loads(call(server, "POST", "/v1/responses", {**ask, "input": "hello"})[2])
        assert short["status"] == "completed" and short["incomplete_details"] is None


# --- Records ------------------------------------------------------------------------------------


def test_export_lists_every_job_and_its_settlement(
    alone: tuple[LocalMarket, Provider], capsys: pytest.CaptureFixture[str]
) -> None:
    market, item = alone
    client = market.buyer()
    paid = client.chat(market.model, ASK, max_tokens=16, idempotency_key='=HYPERLINK("x")')
    assert market.settle(item).settled_count == 1
    unpaid = client.chat(market.model, ASK, max_tokens=16)
    market.w3.provider.make_request("evm_mine", [])
    capsys.readouterr()

    def export(*options: str) -> tuple[list[dict[str, str]], str]:
        assert timp([*arguments(market, client), *options, "export"]) == 0
        out, err = capsys.readouterr()
        return list(csv.DictReader(out.splitlines())), err

    # Without a connection the rows are still there, with what the wallet knows.
    rows, warning = export("--rpc-url", "http://127.0.0.1:1")
    assert "warning" in warning and [r["status"] for r in rows] == ["delivered", "delivered"]
    (first, second), warning = export()
    assert warning == "" and list(first) == [
        "time", "job", "channel", "chain_id", "contract", "provider", "provider_url", "model", "ceiling",
        "charge", "status", "settled", "idempotency_key",
    ]  # fmt: skip
    assert abs(time.time() - calendar.timegm(time.strptime(first["time"], "%Y-%m-%dT%H:%M:%SZ"))) < 300
    assert first["job"] == paid.job_id_hex and first["channel"] == paid.channel_id_hex
    assert (first["chain_id"], first["contract"]) == (str(client.chain_id), market.channel.address)
    assert (first["provider"], first["provider_url"], first["model"]) == (
        item.account.address, item.url, market.model,
    )  # fmt: skip
    assert int(first["charge"]) == paid.charge_micro_usdc <= int(first["ceiling"])
    assert (first["status"], first["settled"]) == ("settled", "unconfirmed")
    assert first["idempotency_key"] == "'=HYPERLINK(\"x\")"
    assert (second["job"], second["status"], second["settled"]) == (unpaid.job_id_hex, "delivered", "no")
    market.w3.provider.make_request("anvil_mine", ["0x80"])  # Deep enough to be final.
    assert export()[0][0]["settled"] == "yes"


@pytest.mark.parametrize("start", "=+-@")
def test_exported_text_is_never_a_formula(start: str) -> None:
    assert _plain_cell(start + "1") == f"'{start}1" and _plain_cell(5) == 5 and _plain_cell("a=1") == "a=1"


# --- Errors hide the node's address -------------------------------------------------------------

DEAD = "http://127.0.0.1:1/v3/SECRET"


def test_a_dead_node_is_reported_without_its_address(
    market: LocalMarket, tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:  # TEST-017
    key_file = tmp_path / "key"
    key_file.write_text(KEY)
    node = ["--rpc-url", DEAD]
    settings = [*node, "--contract", ADDRESS, "--private-key-file", str(key_file), "--db", str(tmp_path / "w.db")]
    for command in (["status", *settings], ["market", "list", "m", *node, "--market", ADDRESS]):
        assert timp(command) == 1
        captured = capsys.readouterr()
        assert "SECRET" not in captured.out + captured.err and "node" in captured.err
    client = market.buyer()
    client._w3.provider.endpoint_uri = DEAD
    for name in ("timp_status", "timp_reclaim"):
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}}}
        assert "SECRET" not in json.dumps(MCPServer(client).handle_message(request))
    assert "SECRET" not in caplog.text


# --- All money is shown and comes back ----------------------------------------------------------


def on_another_contract(market: LocalMarket, client: Any) -> tuple[TimpClient, list[str]]:
    """The same wallet, configured for a second payment contract. Returns it and its command-line arguments."""
    other, _abi = devnet._deploy_contract(
        market.w3, market.owner, "MarketChannel", market.usdc.address, 100, market.w3.eth.accounts[9]
    )
    config = TimpConfig(
        rpc_url=market.rpc_url, contract_address=other.address, provider_urls=(), private_key=client.config.private_key,
        db_path=client.config.db_path, reader_key_path=client.config.reader_key_path, confirmations=1,
    )  # fmt: skip
    args = arguments(market, client)
    args[args.index("--contract") + 1] = other.address
    return TimpClient(config), args[: args.index("--market")]


def test_money_in_an_earlier_payment_contract_is_shown_and_reclaimed(
    alone: tuple[LocalMarket, Provider], capsys: pytest.CaptureFixture[str]
) -> None:  # TEST-030, TEST-031, TEST-067
    market, item = alone
    client = market.buyer()
    start = usdc(market, client)
    deposit(client, item, 50_000)
    locked = start - usdc(market, client)
    later, args = on_another_contract(market, client)
    with later:
        status = later.status()  # A live deposit elsewhere does not fill this wallet.
        assert status.active_channels == [] and status.total_remaining_micro_usdc == 0
        expire_deposits(market, client)
        found = [{"contract_address": market.channel.address, "unused_micro_usdc": locked, "credit_micro_usdc": 0}]
        assert later.status().other_contracts == found
        assert timp(["status", *args]) == 0
        out = capsys.readouterr().out
        assert market.channel.address in out and format_usdc(locked) in out and "reclaim --all-contracts" in out
        named = later.reclaim()
        assert named.other_contracts == found and named.closed_channels == [] and usdc(market, client) < start
        back = later.reclaim(all_contracts=True)
        assert back.errors == [] and len(back.closed_channels) == 1 and usdc(market, client) == start
        assert later.status().other_contracts == []


def test_status_shows_expired_deposits(alone: tuple[LocalMarket, Provider]) -> None:  # TEST-030
    market, item = alone
    client = market.buyer()
    deposit(client, item, 50_000)
    held = client.status().active_channels[0]["deposit_micro_usdc"]
    expire_deposits(market, client)
    client.wallet._db.execute("UPDATE channels SET deadline = ?", (int(time.time()) - 1,))
    status = client.status()
    assert status.expired_micro_usdc == held and status.total_remaining_micro_usdc == 0


# --- One answer, one payment --------------------------------------------------------------------


def test_a_lost_reply_is_fetched_with_the_printed_key(
    market: LocalMarket, honest: Provider, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:  # TEST-032, TEST-033
    client = market.buyer()
    args = ["chat", "hello", "--model", market.model, "--max-tokens", "16", *arguments(market, client)]
    real = honest.service.handle_infer

    def drop(body: Any) -> Any:
        real(body)
        raise OSError("the connection broke")

    recover = TimpClient._poll_onchain_recovery
    monkeypatch.setattr(TimpClient, "_poll_onchain_recovery", lambda *_: None)
    monkeypatch.setattr(honest.service, "handle_infer", drop)
    assert timp(args) == 1
    err = capsys.readouterr().err
    key = re.search(r"--idempotency-key (\S+) --max-tokens 16", err)[1]
    monkeypatch.setattr(honest.service, "handle_infer", real)
    market.settle(honest)  # The provider does not serve a job twice: the second run reads it from the chain.
    monkeypatch.setattr(TimpClient, "_poll_onchain_recovery", recover)
    assert timp([*args, "--idempotency-key", key]) == 0
    out, err = capsys.readouterr()
    assert "Simulated reply" in out and "cost" not in out
    assert re.search(r"cost [\d.]+ USDC, job 0x[0-9a-f]{64}", err)
    assert len(client.wallet.export_jobs()) == 1
    assert timp([*args, "--idempotency-key", key, "--quiet"]) == 0
    assert "cost" not in capsys.readouterr().err


def test_a_machine_can_be_tried_before_it_is_listed(
    market: LocalMarket, honest: Provider, capsys: pytest.CaptureFixture[str]
) -> None:  # TEST-018, as spec/LAUNCH.md and spec/MARKET.md tell a provider to do.
    item = market.provider()
    args = ["chat", "hello", "--model", market.model, "--max-tokens", "16", "--provider", item.url]
    args += arguments(market, market.buyer())
    assert timp(args) == 1
    capsys.readouterr()
    assert timp([*args, "--unlisted"]) == 0
    out, err = capsys.readouterr()
    assert "Simulated reply" in out and "this unlisted machine asks up to" in err
    assert market.settle(item).settled_count == 1


def test_nothing_authorized_gives_no_retry_hint(
    market: LocalMarket, capsys: pytest.CaptureFixture[str]
) -> None:  # TEST-032
    client = market.buyer()
    args = arguments(market, client)
    assert timp(["chat", "hello", "--model", "no-such-model", *args]) == 1
    assert "--idempotency-key" not in capsys.readouterr().err


def test_a_cut_answer_is_announced_even_when_quiet(capsys: pytest.CaptureFixture[str]) -> None:  # TEST-033
    result = SimpleNamespace(content="half", charge_micro_usdc=1_200, job_id_hex="0xab", finish_reason="length")
    client = SimpleNamespace(chat=lambda **_: result)
    args = build_parser().parse_args(["chat", "hi", "--model", "m", "--quiet"])
    assert args._handler(client, args) == 0
    out, err = capsys.readouterr()
    assert out == "half\n" and "cost" not in err and "raise --max-tokens (at most 4,000 tokens)" in err


# --- Unsupported settings and the default limit -------------------------------------------------


@pytest.mark.parametrize(
    ("path", "extra", "named"),
    [
        ("chat/completions", {"response_format": {"type": "json_object"}}, "response_format"),
        ("chat/completions", {"stop": ["\n"]}, "stop"),
        ("chat/completions", {"seed": 7, "temperature": 0.5}, "seed"),
        ("responses", {"previous_response_id": "resp_1"}, "previous_response_id"),
        ("responses", {"text": {"format": {"type": "json_schema"}}}, "text.format"),
        ("responses", {"tools": [{"type": "web_search"}]}, "tools"),
    ],
)
def test_an_unsupported_setting_is_refused_before_payment(path: str, extra: dict[str, Any], named: str) -> None:
    client = SimpleNamespace()  # Any call of the client would fail.  TEST-034
    body = {"model": "m", "messages": ASK, "input": "x"} | extra
    with proxy_for(client) as server:
        status, _headers, answer = call(server, "POST", f"/v1/{path}", body)
    error = json.loads(answer)["error"]
    assert status == 400 and error["code"] == "unsupported_parameter" and f"`{named}`" in error["message"]


@pytest.mark.parametrize(
    ("path", "extra"),
    [
        ("responses", {"input": [{"role": "user", "content": [{"type": "input_image", "image_url": "x"}]}]}),
        ("responses", {"input": [{"type": "item_reference", "id": "msg_1"}]}),
        ("responses", {"input": [{"type": "function_call_output", "call_id": "c", "output": [{"type": "input_image"}]}]}),
        ("responses", {"max_output_tokens": 0}),
        ("responses", {"temperature": "hot"}),
        ("responses", {"tools": [{"type": "function"}]}),
        ("responses", {"tools": "f"}),
        ("chat/completions", {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {}}]}]}),
        ("chat/completions", {"tools": [{"type": "function", "function": {}}]}),
        ("chat/completions", {"temperature": -1}),
    ],
)
def test_what_would_be_left_out_or_refused_later_is_refused_before_payment(path: str, extra: dict[str, Any]) -> None:
    body = {"model": "m", "messages": ASK, "input": "x"} | extra
    with proxy_for(SimpleNamespace()) as server:  # Any call of the client would fail.
        assert call(server, "POST", f"/v1/{path}", body)[0] == 400


def test_the_items_that_agents_send_back_are_passed_on() -> None:
    seen: list[Any] = []

    def chat(**options: Any) -> Any:
        seen.extend(options["messages"])
        raise ValueError("enough")

    items = [
        {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "rules"}]},
        {"role": "assistant", "content": [{"type": "output_text", "text": "earlier", "annotations": []}]},
        {"type": "reasoning", "summary": [], "content": None, "encrypted_content": "x"},
        {"type": "function_call", "call_id": "c", "name": "f", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "c", "output": "done"},
    ]
    with proxy_for(SimpleNamespace(chat=chat)) as server:
        call(server, "POST", "/v1/responses", {"model": "m", "input": items, "instructions": "be short"})
    assert [(m["role"], m["content"]) for m in seen] == [
        ("system", "be short"), ("system", "rules"), ("assistant", "earlier"), ("assistant", None), ("tool", "done"),
    ]  # fmt: skip


def test_neutral_settings_and_tool_choice_are_passed_on() -> None:  # TEST-034, TEST-035
    seen: list[dict[str, Any]] = []

    def chat(**options: Any) -> Any:
        seen.append(options)
        raise ValueError("enough")

    neutral = {
        "stop": None, "n": 1, "top_p": 1, "response_format": {"type": "text"}, "seed": 7, "presence_penalty": 0,
        "logit_bias": {}, "logprobs": False, "modalities": ["text"], "user": "u", "reasoning_effort": "high",
    }  # fmt: skip
    tools = [{"type": "function", "name": "f"}]
    with proxy_for(SimpleNamespace(chat=chat)) as server:
        call(server, "POST", "/v1/chat/completions", {"model": "m", "messages": ASK} | neutral)
        body = {"model": "m", "input": "x", "tools": tools, "tool_choice": {"type": "function", "name": "f"}}
        call(server, "POST", "/v1/responses", body | {"parallel_tool_calls": False, "background": False})
    assert [options["max_tokens"] for options in seen] == [1_024, 1_024]
    assert seen[1]["tool_choice"] == {"type": "function", "function": {"name": "f"}}
    assert seen[1]["parallel_tool_calls"] is False


def test_the_default_limit_is_1024_in_the_cli_the_sdk_and_mcp() -> None:  # TEST-035
    seen: list[int] = []

    def chat(*_: Any, **options: Any) -> Any:
        seen.append(options["max_tokens"])
        raise ValueError("enough")

    client = SimpleNamespace(chat=chat, config=SimpleNamespace(private_key=KEY))
    args = build_parser().parse_args(["chat", "hi", "--model", "m"])
    client.wallet = SimpleNamespace(get_idempotency_record=lambda _key: None)
    with pytest.raises(ValueError):
        args._handler(client, args)
    with pytest.raises(ValueError):
        _Completions(client).create("m", ASK)  # type: ignore[arg-type]
    request = {"name": "timp_chat", "arguments": {"model": "m", "messages": ASK}}
    MCPServer(client).handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": request})  # type: ignore[arg-type]
    assert seen == [1_024, 1_024, 1_024]


# --- The SDK and the settings -------------------------------------------------------------------


def test_the_sdk_reads_the_variables_of_the_command_line(monkeypatch: pytest.MonkeyPatch) -> None:  # TEST-036
    env = {
        "TIMP_RPC_URL": "http://127.0.0.1:1", "TIMP_CONTRACT_ADDRESS": ADDRESS, "TIMP_PROVIDERS": "https://p.example",
        "TIMP_BUYER_PRIVATE_KEY": KEY, "TIMP_BUDGET_USD": "2", "TIMP_DAILY_USD": "3",
        "TIMP_MAX_PRICE_PER_1M_USD": "4", "TIMP_EXPECTED_CHAIN_ID": "31337",
    }  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    seen: list[Any] = []
    monkeypatch.setattr("timp.sdk.TimpClient", lambda config: seen.append(config) or SimpleNamespace())
    OpenAI()
    OpenAI(budget_usd=5.0)
    limits = [(c.budget_micro_usdc, c.daily_micro_usdc, c.max_price_per_1m_micro_usdc, c.expected_chain_id) for c in seen]
    assert limits == [(2_000_000, 3_000_000, 4_000_000, 31337), (5_000_000, 3_000_000, 4_000_000, 31337)]
    assert not hasattr(OpenAI, "connect")


def test_the_sdk_passes_tools_to_the_provider(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:  # TEST-036
    client = market.buyer()
    sent: list[Any] = []
    real = honest.service.handle_infer
    monkeypatch.setattr(honest.service, "handle_infer", lambda body: sent.append(body) or real(body))
    sdk = OpenAI(client=client)
    tools = [{"type": "function", "function": {"name": "f", "parameters": {"type": "object", "properties": {}}}}]
    with pytest.raises(ValueError, match="response_format"):
        sdk.chat.completions.create(market.model, ASK, response_format={"type": "json_object"})
    assert client.wallet.export_jobs() == []
    sdk.chat.completions.create(
        market.model, ASK, max_tokens=16, tools=tools, tool_choice="auto", provider=honest.url
    )
    assert sent[0]["tools"] == tools and sent[0]["tool_choice"] == "auto"


def test_the_policy_gives_the_contract_and_the_market(
    market: LocalMarket, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:  # TEST-037
    for name in [n for n in os.environ if n.startswith("TIMP_")]:
        monkeypatch.delenv(name)
    assert timp(["status"]) == 1
    err = capsys.readouterr().err
    for name in ("--rpc-url", "TIMP_RPC_URL", "--private-key-file", "TIMP_BUYER_PRIVATE_KEY", "--contract",
                 "TIMP_CONTRACT_ADDRESS", "--market-policy", "TIMP_MARKET_POLICY"):  # fmt: skip
        assert name in err
    load = MarketPolicy.load

    def with_market(path: Any) -> MarketPolicy:
        policy = load(path)
        policy.market = market.contract.address
        return policy

    monkeypatch.setattr(MarketPolicy, "load", with_market)
    key_file = tmp_path / "key"
    key_file.write_text(market.wallet()[0].key.hex())
    settings = ["--rpc-url", market.rpc_url, "--private-key-file", str(key_file), "--market-policy",
                str(market.policy_file), "--db", str(tmp_path / "w.db")]  # fmt: skip
    assert timp(["status", *settings]) == 0
    assert timp(["status", *settings, "--contract", ADDRESS]) == 1
    err = capsys.readouterr().err
    assert ADDRESS.lower() in err.lower() and market.channel.address in err


def test_a_new_key_file_is_never_overwritten_or_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:  # TEST-038
    path = tmp_path / "keys" / "buyer.key"
    assert timp(["key", "new", str(path)]) == 0
    out, err = capsys.readouterr()
    secret = path.read_text().strip()
    assert secret[2:] not in out + err and path.stat().st_mode & 0o777 == 0o600
    assert "USDC" in err and "ETH" in err and "lose the money" in err
    assert timp(["key", "new", str(path)]) == 1 and path.read_text().strip() == secret
    assert timp(["key", "address", str(path)]) == 0
    printed = capsys.readouterr()
    assert printed.out.strip() == out.strip() and secret[2:] not in printed.out + printed.err
    path.write_text("not a key " + secret[2:])
    assert timp(["key", "address", str(path)]) == 1
    assert secret[2:] not in capsys.readouterr().err


# --- Waiting, reuse and the model ---------------------------------------------------------------


def test_a_new_deposit_is_waited_for_beyond_a_short_time_limit(caplog: pytest.LogCaptureFixture) -> None:
    tries: list[int] = []

    def send(*_: Any, timeout: float) -> str:
        tries.append(1)
        if len(tries) < 4:
            raise ProviderHTTPError(503, '{"error": "insufficient_confirmations"}')
        return "answer"

    assert _resend_while_busy(send)(timeout=0.01) == "answer"  # REQ-060
    assert caplog.text.count("Waiting for the deposit") == 1


def test_a_channel_is_reused_only_with_time_for_a_keeper_outage(
    market: LocalMarket, honest: Provider
) -> None:  # TEST-061
    client = market.buyer()
    channel = deposit(client, honest, 50_000)
    needed = 3_600 + int(client.config.provider_timeout_sec) + 60
    for left, reused in ((needed + 10, True), (needed - 10, False)):
        client.wallet._db.execute("UPDATE channels SET deadline = ?", (int(time.time()) + left,))
        found = client._find_usable_channel(market.model, 1, provider_url=channel.provider_url)
        assert (found is not None) is reused
    with pytest.raises(ValueError, match="channel_deadline_sec"):
        replace(client.config, registry=None, attestation_verifier=None, channel_deadline_sec=needed)


def test_outside_the_market_a_channel_is_used_until_450_seconds_are_left() -> None:  # REQ-073
    client = SimpleNamespace(config=SimpleNamespace(channel_deadline_sec=600, market_address=None))
    assert TimpClient._reuse_margin_sec(client) == client_module._MIN_CHANNEL_DEADLINE_MARGIN_SEC == 450  # type: ignore[arg-type]


def test_another_model_is_refused_before_any_money_moves(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:  # TEST-071
    client = market.buyer()
    entry = client.registry.check_url(market.model, honest.url)
    faults: list[Any] = []
    monkeypatch.setattr(client.registry, "provider_failed", lambda *args: faults.append(args))
    start = usdc(market, client)
    with pytest.raises(client_module.ModelMismatchError, match=f"{market.model}, not other-model"):
        client.ensure_channel("other-model", 1_000, provider_url=entry.url, entry=entry)
    quote = client._fetch_provider_quote(honest.url)
    monkeypatch.setattr(client, "_fetch_provider_quote", lambda *_, **__: replace(quote, model="other-model"))
    with pytest.raises(client_module.ModelMismatchError, match=f"other-model, not {market.model}"):
        client.ensure_channel(market.model, 1_000, provider_url=entry.url, entry=entry)
    with pytest.raises(ValueError, match="other-model"):  # The listing check for that model.
        client.chat("other-model", ASK, provider_url=honest.url)
    assert usdc(market, client) == start and client.wallet.export_jobs() == [] and faults == []


# --- The wallet file ----------------------------------------------------------------------------


def test_an_authorization_that_another_request_took_up_is_kept(tmp_path: Path) -> None:  # TEST-072
    first = wallet_at(tmp_path / "w.db", None)
    second = wallet_at(tmp_path / "w.db", None)
    job = spend(first, 100, "shared")
    assert second.take_up_job("shared") is not None
    first.release_unsent_job(job)
    assert first.get_idempotency_record("shared") is not None
    again = spend(first, 100, "twice")
    assert spend(second, 100, "twice") == again  # The other way to take it up.
    first.release_unsent_job(again)
    assert first.get_idempotency_record("twice") is not None
    alone_job = spend(first, 100, "alone")
    first.release_unsent_job(alone_job)
    assert first.get_idempotency_record("alone") is None


def test_a_wallet_file_of_the_earlier_version_opens_and_its_settled_jobs_are_final(tmp_path: Path) -> None:
    path = tmp_path / "w.db"
    wallet = wallet_at(path, None)
    job = spend(wallet, 100, "old")
    wallet.mark_settled(CHANNEL, job, 40)
    wallet.close()
    with sqlite3.connect(path) as db:  # The earlier schema had neither column.
        db.execute("ALTER TABLE vouchers DROP COLUMN settled_final")
        db.execute("ALTER TABLE idempotency_records DROP COLUMN taken_up")
    with wallet_at(path, None) as opened:
        assert not opened.has_unfinal_settlements(31337)
        assert opened.get_idempotency_record("old").job_id == job
        assert [row[10] for row in opened.export_jobs()] == ["settled"]
        spend(opened, 100, "new")


def fake_chain(paid: list[bool]) -> Any:
    """A node whose only answer about a job is `paid[0]`."""
    function = lambda *_: SimpleNamespace(call=lambda **_kw: paid[0])  # noqa: E731
    eth = SimpleNamespace(
        chain_id=31337,
        block_number=1_000,
        get_block=lambda _n: {"number": 1_000, "hash": bytes(32), "timestamp": int(time.time())},
    )
    w3 = SimpleNamespace(eth=eth)
    eth.contract = lambda **_: SimpleNamespace(w3=w3, functions=SimpleNamespace(paidJob=function))
    return w3


def test_export_says_yes_only_for_a_final_payment_with_a_verified_amount(tmp_path: Path) -> None:
    wallet = wallet_at(tmp_path / "w.db", 100)
    job = spend(wallet, 100)
    assert wallet.export_jobs()[0][11] == "no"
    wallet.mark_settled_pending_amount(CHANNEL, job)
    assert wallet.export_jobs()[0][11] == "unconfirmed"
    wallet.mark_settled(CHANNEL, job, 40)
    assert wallet.export_jobs()[0][11] == "unconfirmed"  # A reorganisation can still undo it.
    wallet.reconcile_expired(fake_chain([True]), confirmations=1)
    assert wallet.export_jobs()[0][11] == "yes"


def test_a_payment_that_disappears_is_not_shown_as_settled(tmp_path: Path) -> None:  # TEST-066
    wallet = wallet_at(tmp_path / "w.db", 100)
    job = spend(wallet, 100)
    wallet.mark_settled(CHANNEL, job, 40)
    wallet.reconcile_expired(fake_chain([False]), confirmations=1)
    assert wallet.export_jobs()[0][10] != "settled" and wallet.get_voucher(CHANNEL, job).status == "delivered"
    with pytest.raises(DailyLimitError):  # Still counted while the authorization lasts.
        wallet.check_daily_limit(31337, 61)
    wallet._db.execute("UPDATE vouchers SET valid_until = ?", (int(time.time()) - 1,))
    wallet.reconcile_expired(fake_chain([False]), confirmations=1)
    assert wallet.get_voucher(CHANNEL, job).status == "expired"
    wallet.check_daily_limit(31337, 100)


def test_a_deep_payment_is_not_looked_at_again(tmp_path: Path) -> None:  # TEST-066
    wallet = wallet_at(tmp_path / "w.db", None)
    job = spend(wallet, 100)
    wallet.mark_settled(CHANNEL, job, 40)
    assert wallet.has_unfinal_settlements(31337)
    wallet.reconcile_expired(fake_chain([True]), confirmations=1)
    assert not wallet.has_unfinal_settlements(31337) and wallet.get_voucher(CHANNEL, job).status == "settled"


def test_a_node_without_the_final_state_does_not_stop_the_other_jobs(tmp_path: Path) -> None:  # REQ-066
    wallet = wallet_at(tmp_path / "w.db", None)
    settled, lapsed = spend(wallet, 100), spend(wallet, 100)
    wallet.mark_settled(CHANNEL, settled, 40)
    wallet._db.execute("UPDATE vouchers SET valid_until = ? WHERE job_id = ?", (int(time.time()) - 1, lapsed))
    w3 = fake_chain([False])

    def paid_job(_channel: bytes, job: bytes) -> Any:
        def call(**_kw: Any) -> bool:
            if job == settled:  # Every older block of this node is gone.
                raise ValueError("missing trie node")
            return False

        return SimpleNamespace(call=call)

    w3.eth.contract = lambda **_: SimpleNamespace(w3=w3, functions=SimpleNamespace(paidJob=paid_job))
    wallet.reconcile_expired(w3, confirmations=1)
    assert wallet.get_voucher(CHANNEL, settled).status == "settled" and wallet.has_unfinal_settlements(31337)
    assert wallet.get_voucher(CHANNEL, lapsed).status == "expired"
