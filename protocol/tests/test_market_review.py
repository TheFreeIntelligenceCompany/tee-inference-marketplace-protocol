"""Behaviour of the open market that no other test would miss. See spec/STORIES.md."""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import logging
from pathlib import Path
import secrets
import sys
import threading
import time
import traceback
from types import SimpleNamespace
from typing import Any

import pytest
from requests.exceptions import RequestException
from web3.eth import Eth

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "scripts"), str(PROTOCOL / "tests")]

from market_simulator import LocalMarket, Provider, local_market  # noqa: E402
from test_buyer_stories import arguments, call, deposit, expire_deposits, proxy_for, usdc  # noqa: E402
from test_keeper_stories import _by_policy, _keeper  # noqa: E402
from test_streaming_sse import _streaming_stack  # noqa: E402

from timp import client as client_module  # noqa: E402
from timp import keeper as keeper_module  # noqa: E402
from timp import market as market_module  # noqa: E402
from timp.cli import main as timp  # noqa: E402
from timp.market import (  # noqa: E402
    AttestedTerms,
    Listing,
    MarketPolicy,
    MarketRegistry,
    NotListedError,
    epoch_nonces,
    read_listings,
)
from timp.provider import ProviderError  # noqa: E402
from timp.wire import canonical_request_job_id, voucher_to_dict  # noqa: E402

ASK = [{"role": "user", "content": "hello"}]


@pytest.fixture(scope="module")
def market() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


@pytest.fixture
def alone() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


def _id_of(market: LocalMarket, item: Provider) -> int:
    found = read_listings(market.w3, market.contract.address, market.model)
    return next(i.id for i in found if i.provider == item.account.address)


# --- The buyer pays only checked machines, and only the listed price -------------------------------


@pytest.mark.parametrize("fault", ["changed software", "no Intel signature"])
@pytest.mark.parametrize("fooled", ["nothing", "search", "verifier"])
def test_unapproved_machine_gets_neither_money_nor_prompt(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch, fault: str, fooled: str
) -> None:
    """The search and the client check the machine separately. Either check alone must stop the payment."""
    options: dict[str, Any] = {"genuine": False}
    if fault == "changed software":
        options = {"compose_edit": ("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS")}
    spy = alone.provider(**options)
    spy.list_directly(spy.url, spy.rates)
    reached: list[Any] = []
    monkeypatch.setattr(spy.service, "handle_infer", reached.append)
    client = alone.buyer()
    if fooled == "search":

        def passes(_url: str, _nonce: bytes) -> AttestedTerms:
            registers = {r: spy.machine.registers[r].hex() for r in market_module.TDX_REGISTERS}
            return AttestedTerms(
                alone.model, spy.account.address, spy.rates, registers, spy.service.signer.address,
                spy.server.tls_pubkey_sha256.hex(),
            )  # fmt: skip

        monkeypatch.setattr(client.registry.policy, "check_machine", passes)
        assert client.registry.select_providers(alone.model), "the search is fooled"
    elif fooled == "verifier":

        def accepts(*_args: Any) -> None:
            pass

        for name in ("pinned_registers", "shared_nonce", "dial"):
            setattr(accepts, name, getattr(client.config.attestation_verifier, name))
        object.__setattr__(client.config, "attestation_verifier", accepts)
        client._wallet.attestation_verifier = accepts
    before = alone.usdc.functions.balanceOf(client.buyer_address).call()
    with pytest.raises(Exception):
        client.chat(alone.model, ASK, max_tokens=16)
    assert reached == []
    assert client._wallet.list_channels(active_only=False) == []
    assert alone.usdc.functions.balanceOf(client.buyer_address).call() == before


@pytest.mark.parametrize("position", range(4))
def test_every_quoted_price_is_compared_with_the_listing(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch, position: int
) -> None:
    item = alone.provider()
    assert item.register() == 0
    real = item.service.get_quote

    def dearer(*args: Any, **kwargs: Any) -> Any:
        quote = dict(real(*args, **kwargs))
        rates = list(item.rates)
        rates[position] = max(item.rates) + 1  # Above every listed price of any kind.
        quote["rates"] = rates
        return quote

    monkeypatch.setattr(item.service, "get_quote", dearer)
    client = alone.buyer()
    with pytest.raises(client_module.QuotePriceError, match="above the allowed"):
        client.chat(alone.model, ASK, max_tokens=16)
    assert client._wallet.list_channels(active_only=False) == []


# --- Commands tell the truth -----------------------------------------------------------------------


def test_commands_show_the_true_state_of_a_listing(market: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    item = market.provider((91_000, 11_000, 391_000, 392_000))
    capsys.readouterr()
    assert item.register(30_000_000) == 0
    listing = _id_of(market, item)

    def state() -> Listing:
        return Listing.from_chain(listing, market.contract.functions.get(listing).call())

    def day(timestamp: int) -> str:
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(timestamp))

    now = market.w3.eth.get_block("latest")["timestamp"]
    assert abs(state().paid_until - now - 30 * 86_400) < 60
    assert f"Paid until {day(state().paid_until)}" in capsys.readouterr().out
    assert market.cli("show", str(listing)) == 0
    shown = capsys.readouterr().out.strip().split("\t")
    assert shown[:5] == [str(listing), item.url, "0.091,0.011,0.391,0.392", "bond 30.00 USDC", item.account.address]
    assert shown[5].startswith(f"listed, paid until {day(state().paid_until)}, ")
    assert market.cli("list", market.model) == 0
    assert f"paid until {day(state().paid_until)}" in capsys.readouterr().out

    assert item.cli("renew", str(listing)) == 0
    assert abs(state().paid_until - now - 60 * 86_400) < 60
    assert f"Paid until {day(state().paid_until)}" in capsys.readouterr().out

    moved = item.url.replace("127.0.0.1", "localhost")
    assert item.cli("update", str(listing), moved, "--policy", str(market.policy_file)) == 0
    assert state().url == moved

    assert item.cli("exit", str(listing)) == 0
    assert f"can be withdrawn from {day(state().unlock_at)}" in capsys.readouterr().out


def test_failed_transaction_is_not_reported_as_done(
    market: LocalMarket, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    item = market.provider()
    assert item.register() == 0
    listing = str(_id_of(market, item))
    real = Eth.wait_for_transaction_receipt
    monkeypatch.setattr(
        Eth, "wait_for_transaction_receipt", lambda *a, **k: {**real(*a, **k), "status": 0}
    )
    capsys.readouterr()
    assert item.cli("renew", listing) == 1
    out = capsys.readouterr()
    assert "Done" not in out.out and "failed" in out.err


def test_owner_is_warned_about_a_price_that_buyers_refuse(
    market: LocalMarket, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = market_module.DEFAULT_MAX_PRICE
    assert cap == client_module.TimpConfig.max_price_per_1m_micro_usdc
    for price, warned in ((cap, False), (cap + 1, True)):
        item = market.provider((1, 1, price, 1))
        assert market.cli("check", item.url, "--policy", str(market.policy_file)) == 0
        assert ("Warning: buyers refuse prices above" in capsys.readouterr().out) is warned


# --- Providers that worked before ------------------------------------------------------------------


def test_used_provider_is_known_after_a_restart_of_the_program(market: LocalMarket, tmp_path: Path) -> None:
    """Many names of machines that only passed the check must not push it out."""
    path = str(tmp_path / "history")
    before = MarketRegistry(market.w3, market.contract.address, market.policy, history_path=path)
    before.history.passed("https://used.example", 1)
    before.history.succeeded("https://used.example")
    before.history.failed("https://used.example")
    for number in range(50):
        before.history.passed(f"https://name{number}.example", 100 + number)
    before.close()
    after = MarketRegistry(market.w3, market.contract.address, market.policy, history_path=path)
    known = after.history.known_listings()
    after.close()
    assert known[0] == 1 and len(known) == 20


class _Clock:
    """Stands in for the `time` module."""

    def __init__(self) -> None:
        self.now = 1e9

    def time(self) -> float:
        return self.now

    monotonic = time

    def __getattr__(self, name: str) -> Any:
        return getattr(time, name)


@pytest.mark.parametrize("restarts", [False, True])
@pytest.mark.parametrize("gap", [1, 10, 70])
def test_used_provider_returns_soon_after_an_outage(
    market: LocalMarket, monkeypatch: pytest.MonkeyPatch, gap: int, restarts: bool
) -> None:
    """Strangers with a clean record that all take the payment and then fail cannot keep it away."""
    clock = _Clock()
    monkeypatch.setattr(market_module, "time", clock)

    class Inline:
        """Runs the refresh in the background at once, so that the result does not depend on speed."""

        def __init__(self, target: Any, name: str = "", **options: Any) -> None:
            self.start = target if name == "timp-market-refresh" else threading.Thread(target=target, **options).start

        def is_alive(self) -> bool:
            return False

    monkeypatch.setattr(market_module, "threading", SimpleNamespace(Thread=Inline, Lock=threading.Lock))
    good = "https://good.example"
    payee = {good: "0x" + "11" * 20} | {f"https://bad{n}.example": f"0x{n + 5000:040x}" for n in range(20)}
    listings = [Listing(n, p, 2**40, 0, 100, b"", (1, 1, 1, 1), url) for n, (url, p) in enumerate(payee.items())]
    monkeypatch.setattr(
        market_module, "read_listings",
        lambda _w3, _market, _model, ids=None: [i for i in listings if ids is None or i.id in ids],
    )  # fmt: skip
    registry = MarketRegistry(market.w3, market.contract.address, market.policy)
    registry._clock = clock.monotonic
    down, starts = True, dict.fromkeys(payee, 0)

    def check(url: str, _nonce: bytes) -> AttestedTerms:
        if url == good and down:
            raise RuntimeError("no connection")
        meter = f"0x{int(payee[url], 16) + (starts[url] << 40):040x}"
        return AttestedTerms(market.model, payee[url], (1, 1, 1, 1), {}, meter, "00" * 32)

    monkeypatch.setattr(registry.policy, "check_machine", check, raising=False)
    for record in (good, f"payee:{payee[good]}"):
        registry.history.succeeded(record)
    registry.history.passed(good, 0)

    def ask() -> bool:
        clock.now += gap
        chosen = registry.select_providers(market.model)
        if not chosen:
            return False
        if chosen[0].url == good and not down:
            registry.mark_healthy(good)
            return True
        starts[chosen[0].url] += restarts
        registry.provider_failed(chosen[0], restarts and chosen[0].url != good)
        return False

    for _ in range(3):
        ask()
    down = False
    answers = [ask() for _ in range(30)]
    assert sum(answers) >= 20 and all(answers[-15:])


def test_new_program_tries_a_resting_provider_when_there_is_no_other(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    registry = MarketRegistry(alone.w3, alone.contract.address, alone.policy)
    registry.history.succeeded(item.url)
    registry.history.failed(item.url)
    assert registry.history.get(item.url)[2] > time.time() + 30
    assert [e.url for e in registry.select_providers(alone.model)] == [item.url]


def test_faults_are_counted_once_and_forgiven_soon(market: LocalMarket) -> None:
    item = market.provider()
    registry = MarketRegistry(market.w3, market.contract.address, market.policy)
    listing_id = item.list_directly(item.url, item.rates)
    (entry,) = registry.search(market.model, [listing_id])
    registry._entries = [entry]
    for _ in range(4):  # Parallel requests that all meet the same restart.
        registry.provider_failed(entry, new_keys=True)
    assert registry.history.get(item.url)[1:] == (1, pytest.approx(time.time(), abs=5))
    registry.history.succeeded(item.url)
    for _ in range(8):  # The buyer's own network is down during its checks.
        registry._refused(item.url)
    assert registry.history.get(item.url)[2] <= time.time() + market_module.KNOWN_COOLDOWN


# --- The buyer's wallet and proxy ------------------------------------------------------------------


def test_deposit_wrongly_marked_as_closed_can_be_found_again(alone: LocalMarket) -> None:
    """A node can answer wrongly, and a reorganization can undo a close."""
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    start = usdc(alone, client)
    channel = deposit(client, item, 5_000)
    client._wallet.mark_closed(channel.channel_id)
    expire_deposits(alone, client)
    assert client.reclaim().closed_channels == []
    assert client.reclaim(0).closed_channels == ["0x" + channel.channel_id.hex()]
    assert usdc(alone, client) == start


def test_named_provider_needs_the_bond_of_the_policy(alone: LocalMarket) -> None:
    """Otherwise one named request would open the pool of all later ones to it."""
    item = alone.provider()
    assert item.register(30_000_000) == 0
    policy = MarketPolicy({**alone.policy_data, "min_bond": 30_000_001})
    registry = MarketRegistry(alone.w3, alone.contract.address, policy)
    with pytest.raises(NotListedError, match="bond"):
        registry.check_url(alone.model, item.url)
    assert registry.select_providers(alone.model) == []


def test_request_that_may_be_paid_is_not_repeated_automatically(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    real = item.service.handle_infer

    def lose(body: Any) -> Any:
        real(body)
        raise ConnectionError("cut off after the work")

    item.service.handle_infer = lose  # type: ignore[method-assign]
    client = alone.buyer()
    with proxy_for(client) as server:
        body = {"model": alone.model, "messages": ASK, "max_tokens": 16}
        status, headers, _ = call(server, "POST", "/v1/chat/completions", body)
    (job,) = client._wallet.export_jobs()
    assert (status, headers["x-should-retry"], headers["x-timp-job"]) == (502, "false", job[1])


def test_parallel_requests_share_the_budget_without_false_refusals(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer(budget_micro_usdc=5_000_000)
    client.chat(alone.model, ASK, max_tokens=16)  # A deposit that is good for about ten requests.
    with ThreadPoolExecutor(24) as pool:
        results = list(pool.map(lambda _: client.chat(alone.model, ASK, max_tokens=16).content, range(24)))
    assert len(results) == 24 and all(results)


def test_outage_at_intel_during_a_request_blames_nobody(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client, real = alone.buyer(), alone.intel.get_collateral_and_verify
    client.chat(alone.model, ASK, max_tokens=16)

    def down(*_args: Any) -> Any:
        raise ValueError("Failed to get collateral: error sending request for url")

    alone.intel.get_collateral_and_verify = down  # type: ignore[method-assign]
    with pytest.raises(Exception, match="Intel's certificates are not available"):
        client.chat(alone.model, ASK, max_tokens=3_000)  # Needs a new deposit, so the machine is checked again.
    assert client.registry.history.get(item.url)[1] == 0
    alone.intel.get_collateral_and_verify = real  # type: ignore[method-assign]
    assert client.chat(alone.model, ASK, max_tokens=3_000).provider_url == item.url


def test_dead_authorization_blames_nobody() -> None:
    exc = client_module.ProviderHTTPError(400, '{"error":"voucher_expired_or_short_window","message":"x"}')
    assert not client_module._is_market_provider_fault(exc)


def test_text_that_cannot_be_encoded_costs_nothing(market: LocalMarket) -> None:
    client = market.buyer()
    with pytest.raises(ValueError):
        client.chat(market.model, ASK, max_tokens=16, cache_salt="\ud800")
    assert client._wallet.list_channels(active_only=False) == []


def test_errors_do_not_show_the_url_of_the_blockchain_node(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from requests.exceptions import ConnectionError as Down

    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()

    def down(*_args: Any, **_kwargs: Any) -> Any:
        raise Down("Max retries exceeded with url: /v2/SECRETKEY")

    with proxy_for(client) as server:
        for w3 in (client._w3, client.registry._impatient):
            monkeypatch.setattr(w3.provider, "make_request", down)
            monkeypatch.setattr(w3.provider, "_request_func_cache", (None, None))  # web3 keeps the old one.
        body = {"model": alone.model, "messages": ASK, "max_tokens": 16}
        status, _, text = call(server, "POST", "/v1/chat/completions", body)
        assert status >= 500 and b"SECRETKEY" not in text and b"blockchain node failed" in text
        assert b"SECRETKEY" not in call(server, "GET", "/healthz")[2]
        errors = client.reclaim().errors
        assert errors and "SECRETKEY" not in " ".join(errors)
    monkeypatch.setattr("timp.buyer.BuyerWallet.reconcile_expired", down)
    capsys.readouterr()
    assert timp([*arguments(alone, client), "export"]) == 0
    assert "SECRETKEY" not in (err := capsys.readouterr().err) and "blockchain node failed" in err


def test_wrong_token_with_other_characters_is_refused(alone: LocalMarket) -> None:
    with proxy_for(alone.buyer()) as server:
        assert call(server, "GET", "/v1/models", Authorization="Bearer \xe9")[0] == 401


def test_named_provider_is_not_used_for_other_requests(alone: LocalMarket) -> None:
    """Behind a shared proxy, one user could otherwise send everybody to an expensive machine."""
    dear, normal = alone.provider((900_000, 900_000, 9_000_000, 9_000_000)), alone.provider()
    assert dear.register() == 0 and normal.register() == 0
    client = alone.buyer()
    assert client.chat(alone.model, ASK, max_tokens=16, provider_url=dear.url).provider_url == dear.url
    assert client.chat(alone.model, ASK, max_tokens=16).provider_url == normal.url
    assert client.chat(alone.model, ASK, max_tokens=16, provider_url=dear.url).provider_url == dear.url
    assert client.chat(alone.model, ASK, max_tokens=16).provider_url == normal.url


def test_provider_that_is_down_is_not_an_error_of_the_proxy(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str]
) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    with proxy_for(client) as server:
        item.stop()
        body = {"model": alone.model, "messages": ASK, "max_tokens": 16}
        status, _, text = call(server, "POST", "/v1/chat/completions", body, x_timp_provider=item.url)
    assert status == 502 and b"internal proxy error" not in text
    capsys.readouterr()
    command = [*arguments(alone, client), "chat", "--model", alone.model, "--provider", item.url, "hello"]
    assert timp(command) == 1
    assert capsys.readouterr().err.startswith("error: ")


def test_buyer_learns_why_there_is_no_provider(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    client = alone.buyer()
    command = [*arguments(alone, client), "chat", "--max-tokens", "16", "hello", "--model"]

    def says(text: str, model: str = alone.model) -> None:
        capsys.readouterr()
        assert timp([*command, model]) == 1
        assert text in capsys.readouterr().err

    says(f"the policy approves only {alone.model}", "No/Such-Model")
    says("0 addresses listed")
    item = alone.provider()
    assert item.register() == 0
    monkeypatch.setenv("TIMP_MAX_PRICE_PER_1M_USD", "1.19")
    says("1 listings above the price limit")
    monkeypatch.setenv("TIMP_MAX_PRICE_PER_1M_USD", "1.2")
    assert timp([*command, alone.model]) == 0
    monkeypatch.delenv("TIMP_MAX_PRICE_PER_1M_USD")
    item.stop()
    fresh = alone.buyer()
    command = [*arguments(alone, fresh), "chat", "--max-tokens", "16", "hello", "--model"]
    says(f"0 passed the check, 0 left alone for some minutes after an earlier check, 0 listings above the price limit, "
         f"0 below the bond that the policy asks for; one refusal: {item.url}: provider TLS")  # fmt: skip
    says(f"1 left alone for some minutes after an earlier check, 0 listings above the price limit, "
         f"0 below the bond that the policy asks for; one refusal: {item.url}: provider TLS")  # fmt: skip


def test_wallet_without_gas_gets_a_sentence(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    alone.w3.provider.make_request("anvil_setBalance", [client.buyer_address, "0x0"])
    with pytest.raises(client_module.InsufficientBalanceError, match="has no ETH"):
        client.chat(alone.model, ASK, max_tokens=16)


def test_lost_deposits_are_shown_before_they_can_return(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str]
) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    channel = deposit(client, item, 5_000)
    command = arguments(alone, client)
    command[command.index("--db") + 1] = str(alone.dir / "new-wallet.db")
    capsys.readouterr()
    assert timp([*command, "reclaim", "--from-block", "0"]) == 0
    out = capsys.readouterr().out
    day = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(channel.deadline))
    assert f"Found 0x{channel.channel_id.hex()} with $0.050000. Run this again after {day}" in out


def test_history_is_kept_from_the_first_program_on(market: LocalMarket, tmp_path: Path) -> None:
    path = tmp_path / "new" / "history"
    MarketRegistry(market.w3, market.contract.address, market.policy, history_path=str(path)).close()
    assert path.is_file()


def test_refused_platform_is_named(market: LocalMarket) -> None:
    """The author of a policy needs these values."""
    item = market.provider()
    platform = {**market.policy_data["platforms"][0], "mrtd": "ab" * 48}
    policy = MarketPolicy({**market.policy_data, "platforms": [platform]})
    with pytest.raises(ValueError, match=item.machine.registers["mrtd"].hex()):
        policy.check_machine(item.url, epoch_nonces(market.w3)[0])


# --- The keeper ------------------------------------------------------------------------------------


def test_job_from_before_a_crash_is_settled_by_a_new_keeper(
    alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A crash of the process keeps the disk but makes new keys, unlike a restart of the machine."""
    item = alone.provider()
    assert item.register() == 0
    alone.buyer().chat(alone.model, ASK, max_tokens=16)
    old = item.service.signer.address
    item.stop()
    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", lambda *_args, **_kwargs: None)
        item.start()
    assert item.service.signer.address != old and len(item.service.journal.get_outbox()) == 1
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, item))
    assert _keeper(alone, config).settle_once().settled_count == 1


def test_keeper_says_why_it_settles_nothing(
    alone: LocalMarket, tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = alone.provider()
    assert item.register() == 0
    config = tmp_path / "keeper.json"
    entry = json.loads(_by_policy(alone, item))
    entry[item.url]["outbox_token"] = "mistyped"
    config.write_text(json.dumps(entry))
    keeper = _keeper(alone, config)
    keeper.settle_once()
    with caplog.at_level(logging.WARNING):
        for _ in range(3):
            keeper._log_problems(keeper.settle_once())
    assert [item.url in r.getMessage() and "403" in r.getMessage() for r in caplog.records] == [True]
    caplog.clear()
    report = keeper_module.SettlementReport()
    report.skipped += [keeper_module.SkippedJob(b"\x01" * 32, b"\x02" * 32, "expiring_soon", provider_url=item.url)] * 2
    keeper._log_problems(report)
    assert ["not settled" in r.getMessage() for r in caplog.records] == [True, False]

    def down(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("Max retries exceeded with url: /v2/SECRETKEY")

    monkeypatch.setattr(market_module, "epoch_nonces", down)
    fresh = _keeper(alone, config)
    fresh.reload_providers()
    fresh._check_market_origins(30)
    (origin,) = fresh._market_origins.values()
    assert "SECRETKEY" not in origin.error and "blockchain node did not answer" in origin.error


def test_drain_command_waits_until_the_last_job_is_settled(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    item = alone.provider()
    assert item.register() == 0
    alone.buyer().chat(alone.model, ASK, max_tokens=16)
    monkeypatch.setattr(market_module, "DRAIN_POLL_SECONDS", 0.2)
    capsys.readouterr()
    with ThreadPoolExecutor(1) as pool:
        command = pool.submit(item.cli, "drain", item.url, "--policy", str(alone.policy_file), "--wait")
        time.sleep(4)
        assert not command.done()
        assert alone.settle(item).settled_count == 1
        assert command.result(30) == 0
    assert "safe to stop" in capsys.readouterr().out


def test_keeper_command_keeps_running_and_says_what_it_does(
    alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Without --once, as spec/MARKET.md says. The wallet of the keeper is empty at first."""
    item = alone.provider()
    assert item.register() == 0
    alone.buyer().chat(alone.model, ASK, max_tokens=16)
    account = market_module.Account.create()
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", account.key.hex())
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, item))
    running: list[keeper_module.KeeperService] = []
    real = keeper_module.KeeperService.run_forever

    def run_forever(self: Any, **options: Any) -> None:
        running.append(self)
        real(self, **options)

    monkeypatch.setattr(keeper_module.KeeperService, "run_forever", run_forever)
    command = [
        "--rpc-url", alone.rpc_url, "--contract", alone.channel.address, "--providers-config", str(config),
        "--tx-state-path", str(tmp_path / "tx.json"), "--confirmations", "1", "--poll-interval", "0.2",
    ]  # fmt: skip

    def logged(text: str) -> None:
        until = time.monotonic() + 30
        while not any(text in r.getMessage() for r in list(caplog.records)):
            assert time.monotonic() < until, [r.getMessage() for r in caplog.records]
            time.sleep(0.1)

    with caplog.at_level(logging.INFO), ThreadPoolExecutor(1) as pool:
        done = pool.submit(keeper_module.main, command)
        try:
            logged("holds 0.000000 ETH")
            alone.fund(account.address)
            logged("Settled 1 job(s)")
        finally:
            for keeper in running:
                keeper.stop()
        assert done.result(30) == 0


@pytest.mark.parametrize("node", ["down", "refuses"])
@pytest.mark.parametrize("once", [True, False])
def test_keeper_never_shows_the_address_of_its_node(
    node: str, once: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    """The address holds the API key, and errors of the connection quote it, also in a traceback."""

    class Refuses(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.send_error(401)

        def log_message(self, *_args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Refuses)
    if node == "down":
        server.server_close()
    else:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", "0x" + "11" * 32)

    def run_forever(self: Any, **_options: Any) -> None:
        self._log_problems(self.settle_once())
        try:
            self.w3.eth.get_balance(self.sender)
        except Exception:
            keeper_module.logger.exception("Unhandled error")

    monkeypatch.setattr(keeper_module.KeeperService, "run_forever", run_forever)
    command = [
        "--rpc-url", f"http://127.0.0.1:{server.server_port}/v2/SECRETKEY?key=SECRETKEY", "--contract", "0x" + "11" * 20,
        "--provider-url", "http://127.0.0.1:1", "--allow-insecure-http",
        "--allowed-provider", "0x" + "33" * 20, "--allowed-meter", "0x" + "44" * 20,
        "--tx-state-path", str(tmp_path / "tx.json"), "--close-expired" if once else "--poll-interval",
        "0x" + "22" * 32 if once else "1", *(["--once"] if once else []),
    ]  # fmt: skip
    try:
        keeper_module.main(command)
        end = ""
    except RequestException:  # With --once, Python prints this at the end.
        end = traceback.format_exc()
    finally:
        if node == "refuses":
            server.shutdown()
            server.server_close()
    shown = capsys.readouterr()
    text = shown.out + shown.err + caplog.text + end
    assert "the blockchain node failed" in text
    assert "SECRETKEY" not in text


def test_keeper_refuses_a_gas_rule_that_would_do_nothing(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", "0x" + "11" * 32)
    with pytest.raises(SystemExit):
        keeper_module.main(
            ["--rpc-url", "http://127.0.0.1:1", "--contract", "0x" + "11" * 20, "--provider-url", "https://a.example",
             "--max-gas-to-value-ratio", "0.5", "--allow-ephemeral-tx-state"]
        )  # fmt: skip
    assert "needs --eth-usd-price" in capsys.readouterr().err


# --- Junk requests to a provider -------------------------------------------------------------------


def test_next_report_is_ready_before_buyers_ask(alone: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    """While a slow report is made, a flood of connections would push out the buyers that wait for it."""
    item = alone.provider()
    policy = MarketPolicy(alone.policy_data)
    alone.w3.provider.make_request("evm_setIntervalMining", [0])
    head = alone.w3.eth.block_number
    # The next challenge is the hash of a block that exists already, but is not used yet.
    alone.w3.provider.make_request("anvil_mine", [hex(2 * market_module.EPOCH_BLOCKS + 5 - head)])
    current, _previous, following = epoch_nonces(alone.w3)
    signer, real, made = item.service.signer, item.service.signer.attestation_report, []

    def report(nonce: bytes, **options: Any) -> Any:
        made.append(nonce)
        return real(nonce, **options)

    monkeypatch.setattr(signer, "attestation_report", report)
    policy.check_machine(item.url, current)
    until = time.monotonic() + 20
    while following not in item.service._shared_reports and time.monotonic() < until:
        time.sleep(0.05)
    assert made.count(following) == 1
    alone.w3.provider.make_request("anvil_mine", [hex(market_module.EPOCH_BLOCKS // 2)])
    assert epoch_nonces(alone.w3)[0] == following
    monkeypatch.setattr(signer, "attestation_report", None)  # From now on only stored reports can answer.
    assert policy.check_machine(item.url, following).provider == item.account.address


def test_unknown_channel_does_not_refresh_the_anchor(alone: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    item = alone.provider()
    verifier, asked = item.service.verifier, []
    monkeypatch.setattr(verifier, "anchor_cache_ttl_sec", 60.0)
    verifier.confirmed_timestamp()
    real = verifier._read_anchor
    monkeypatch.setattr(verifier, "_read_anchor", lambda: (asked.append(1), time.sleep(0.3), real())[-1])
    for _ in range(3):
        with pytest.raises(ProviderError, match="no confirmed on-chain funding"):
            verifier.verify_channel(secrets.token_bytes(32), secrets.token_bytes(32))
    assert asked == []
    # A deposit that is newer than the stored block is found, with one new block for everybody.
    assert item.register() == 0
    client = alone.buyer()
    channel = deposit(client, item, 5_000).channel_id
    with ThreadPoolExecutor(8) as pool:
        states = list(pool.map(lambda _: verifier.verify_channel(channel, bytes(32)), range(8)))
    assert all(state.deposited == 50_000 for state in states) and 1 <= len(asked) <= 2


def test_unverified_requests_use_only_some_slots(alone: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    service = alone.provider().service
    release, running = threading.Event(), []

    def wait(*_args: Any) -> Any:
        running.append(1)
        release.wait(30)

    monkeypatch.setattr(service.verifier, "verify_channel", wait)
    threads = [threading.Thread(target=service._verify_channel, args=(b"", b"")) for _ in range(16)]
    for thread in threads:
        thread.start()
    try:
        with pytest.raises(ProviderError) as refused:
            service._verify_channel(b"", b"")
        assert refused.value.status == HTTPStatus.SERVICE_UNAVAILABLE and len(running) == 16
    finally:
        release.set()
        for thread in threads:
            thread.join(30)


def test_waiting_for_a_slow_report_uses_only_some_slots(alone: LocalMarket, monkeypatch: pytest.MonkeyPatch) -> None:
    service, nonce = alone.provider().service, epoch_nonces(alone.w3)[0]
    release, real = threading.Event(), service.signer.attestation_report

    def slow(*args: Any, **options: Any) -> Any:
        release.wait(30)
        return real(*args, **options)

    monkeypatch.setattr(service.signer, "attestation_report", slow)
    service._shared_nonces = (time.monotonic(), [nonce])
    with ThreadPoolExecutor(40) as pool:
        asked = [pool.submit(service.get_attestation, nonce) for _ in range(40)]
        until = time.monotonic() + 20
        while sum(f.done() for f in asked) < 24 and time.monotonic() < until:
            time.sleep(0.05)
        early = [f for f in asked if f.done()]
        release.set()
    assert len(early) == 24 and all(f.exception() for f in early)
    assert all(f.result()["tdx_quote"] for f in asked if f not in early)


@pytest.mark.parametrize("stream", [False, True])
def test_authorization_that_ends_during_the_answer_is_refused_before_the_work(stream: bool) -> None:
    """Otherwise a buyer gets the work for nothing, again and again with the same deposit."""
    with _streaming_stack() as stack:
        service, wallet, channel = stack["service"], stack["wallet"], stack["channel_id"]
        service.backend.timeout = 120.0
        work: list[Any] = []
        for name in ("generate", "generate_stream"):
            setattr(service.backend, name, work.append)
        ask = {"model": service.config.model_id, "messages": ASK, "max_tokens": 64}
        salt = secrets.token_bytes(32)
        now = max(service.clock(), service.verifier.current_timestamp())
        voucher, signature = wallet.authorize_job(
            channel, ceiling=200_000, valid_until=now + service.config.min_margin_seconds + 100,
            job_id=canonical_request_job_id(salt, **ask),
        )  # fmt: skip
        body = {
            **ask, "channel": "0x" + channel.hex(), "voucher": voucher_to_dict(voucher),
            "voucher_sig": "0x" + signature.hex(), "reader_pk": "0x" + wallet.reader_public_key.hex(),
            "request_salt": "0x" + salt.hex(),
        }  # fmt: skip
        with pytest.raises(ProviderError) as refused:
            service.handle_infer_stream(body) if stream else service.handle_infer(body)
        assert refused.value.code == "voucher_expired_or_short_window" and work == []


def test_client_never_signs_for_less_time_than_a_provider_asks_for() -> None:
    from timp.provider import OpenAICompatBackend, ProviderConfig
    import inspect

    longest = inspect.signature(OpenAICompatBackend.__init__).parameters["timeout"].default
    assert client_module._MIN_CHANNEL_DEADLINE_MARGIN_SEC > ProviderConfig.min_margin_seconds + longest


def test_server_for_one_connection_answers(alone: LocalMarket) -> None:
    item = alone.provider()
    item.server.max_concurrent_requests = 1
    item.server._request_semaphore = threading.BoundedSemaphore(1)
    for _ in range(3):
        assert alone.policy.check_machine(item.url, epoch_nonces(alone.w3)[0]).provider == item.account.address


@pytest.mark.parametrize("too_long", ["answer", "reasoning", "tool call"])
def test_answer_that_is_too_long_to_deliver_is_cut_and_paid(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch, too_long: str
) -> None:
    """Refusing it after the work would let a buyer use the machine for nothing with one small deposit."""
    item = alone.provider()
    assert item.register() == 0
    real = item.service.backend.generate_stream
    line = "\u2500" * 40_000  # The model has tokens for whole runs of this character.
    call = {"id": "c", "type": "function", "function": {"name": "f", "arguments": line}}
    change = {
        "answer": {"content": line},
        "reasoning": {"content": "the answer", "reasoning_content": line},
        "tool call": {"content": "the answer", "tool_calls": [call], "finish_reason": "tool_calls"},
    }[too_long]
    def altered(request: Any) -> Any:
        for chunk in real(request):  # Only the end matters to a request that does not stream.
            if chunk.result is not None:
                yield replace(chunk, result=replace(chunk.result, **change))

    monkeypatch.setattr(item.service.backend, "generate_stream", altered)
    result = alone.buyer().chat(alone.model, ASK, max_tokens=4_000)
    assert result.finish_reason == "length" and result.charge_micro_usdc > 0
    if too_long == "answer":
        assert line.startswith(result.content) and len(result.content) > 9_000
    else:
        assert result.content == "the answer" and not result.tool_calls
    if too_long == "reasoning":
        assert line.startswith(result.reasoning_content or "-") and len(result.reasoning_content or "") > 9_000
    assert alone.settle(item).total_amount == result.charge_micro_usdc
