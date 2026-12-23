"""Behaviour of the open market that no other test would miss. See spec/STORIES.md."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest
from web3.eth import Eth

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "scripts"), str(PROTOCOL / "tests")]

from market_simulator import LocalMarket, Provider, local_market  # noqa: E402

from timp import client as client_module  # noqa: E402
from timp import market as market_module  # noqa: E402
from timp.market import AttestedTerms, Listing, MarketPolicy, MarketRegistry, epoch_nonces, read_listings  # noqa: E402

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
    assert shown[:5] == [str(listing), item.url, "91000,11000,391000,392000", "bond 30000000", item.account.address]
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
