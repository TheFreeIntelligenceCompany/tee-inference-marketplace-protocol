"""What a buyer does with `timp`: the proxy, limits, refunds and records. See spec/STORIES.md, Consumer."""

from __future__ import annotations

import calendar
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import csv
import http.client
import json
from pathlib import Path
import secrets
import signal
import sqlite3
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

from timp import client as client_module  # noqa: E402
from timp.buyer import BuyerWallet  # noqa: E402
from timp.cli import AutoPilotProxyServer, _auto_reclaim, _plain_cell, main as timp  # noqa: E402
from timp.client import DailyLimitError, InsufficientBudgetError  # noqa: E402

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
    assert (first["status"], first["settled"]) == ("settled", "yes")
    assert first["idempotency_key"] == "'=HYPERLINK(\"x\")"
    assert (second["job"], second["status"], second["settled"]) == (unpaid.job_id_hex, "delivered", "no")


@pytest.mark.parametrize("start", "=+-@")
def test_exported_text_is_never_a_formula(start: str) -> None:
    assert _plain_cell(start + "1") == f"'{start}1" and _plain_cell(5) == 5 and _plain_cell("a=1") == "a=1"
