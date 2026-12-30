"""The reference seller, consumer and keeper in `examples/`, against each other and against failures."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
import re
import sys
from typing import Any

import pytest
from web3.exceptions import TimeExhausted

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "examples"), str(PROTOCOL / "scripts")]

import common  # noqa: E402
import consumer  # noqa: E402
import demo  # noqa: E402
import keeper  # noqa: E402
from market_simulator import RATES, LocalMarket, Provider, local_market  # noqa: E402

from timp.client import ProviderInferenceError  # noqa: E402
from timp.market import Listing  # noqa: E402

DAY = 86_400


@pytest.fixture
def setup() -> Iterator[demo.Setup]:
    with local_market() as market:
        yield demo.Setup(market)


def pass_time(market: LocalMarket, seconds: int = 0) -> None:
    if seconds:
        market.w3.provider.make_request("evm_increaseTime", [seconds])  # type: ignore[arg-type]
    market.w3.provider.make_request("evm_mine", [])  # type: ignore[arg-type]


def listing(market: LocalMarket, number: int = 1) -> Listing:
    return Listing.from_chain(number, market.contract.functions.get(number).call())


def sent(market: LocalMarket, account: Any) -> int:
    return int(market.w3.eth.get_transaction_count(account.address))


def ask(setup: demo.Setup, capsys: pytest.CaptureFixture[str], *args: str) -> tuple[str, int, str, str]:
    """Return the text, the cost, the channel and the job."""
    capsys.readouterr()
    assert setup.buy("ask", *args) == 0
    shown = capsys.readouterr()
    found = re.search(r"\[([\d.]+) USDC, channel (0x\w{64}), job (0x\w{64})\]", shown.err)
    assert found, shown.err
    return shown.out.strip(), round(float(found[1]) * 1_000_000), found[2], found[3]


def test_whole_life_of_a_sale(setup: demo.Setup, capsys: pytest.CaptureFixture[str]) -> None:
    market = setup.market
    machine = market.provider()
    _, tester_key = market.wallet()
    run = ("run", "--bond-usdc", "100", "--buyer-key-file", str(tester_key), "--collect-usdc", "0.000001", "--once")

    # Seller: proves by a purchase that the machine works, then lists it. A second look sends nothing.
    assert setup.sell(machine, *run) == 0
    assert "bought a test answer" in capsys.readouterr().out
    item = listing(market)
    assert (item.provider, item.url, item.rates, item.bond) == (machine.account.address, machine.url, RATES, 100_000_000)
    before = sent(market, machine.account)
    assert setup.sell(machine, *run) == 0
    assert sent(market, machine.account) == before and market.contract.functions.nextId().call() == 2

    # Consumer: one answer. The same key gives the same answer again, for the same job.
    text, cost, channel, job = ask(setup, capsys, "Is this market open?", "--key", "one")
    assert "Is this market open?" in text and cost > 0
    assert ask(setup, capsys, "Is this market open?", "--key", "one") == (text, cost, channel, job)

    # Keeper: pays both jobs in one transaction, then pays nothing twice, and the machine forgets them.
    assert setup.keep(machine) == 0
    assert "paid 2 of 2 job(s)" in capsys.readouterr().out
    assert sent(market, setup.keeper_account) == 1
    credit = setup.credit(machine)
    assert credit > 0
    pass_time(market)
    assert setup.keep(machine) == 0
    assert sent(market, setup.keeper_account) == 1 and setup.credit(machine) == credit
    assert machine.service.journal.get_outbox() == []

    # Consumer: the answer is on the chain, also without the provider.
    capsys.readouterr()
    assert setup.buy("recover", channel, job) == 0
    shown = capsys.readouterr()
    assert shown.out.strip() == text and f"{cost / 1_000_000:.6f}" in shown.err

    # Seller: collects, renews in time, leaves, and gets the whole bond back after 7 days.
    held = market.usdc.functions.balanceOf(machine.account.address)
    money = held.call()
    assert setup.sell(machine, *run) == 0
    assert held.call() == money + credit and setup.credit(machine) == 0
    assert setup.sell(machine, "leave") == 0
    assert machine.service.draining and listing(market).unlock_at > 0
    pass_time(market, 7 * DAY + 60)
    money = held.call()
    assert setup.sell(machine, "withdraw", "1") == 0
    assert held.call() == money + 100_000_000

    # Consumer: the unused deposit comes back.
    held = market.usdc.functions.balanceOf(setup.buyer.address)
    money = held.call()
    assert setup.buy("refund") == 0
    assert held.call() > money


def test_seller_repairs_the_listing(setup: demo.Setup, capsys: pytest.CaptureFixture[str]) -> None:
    market = setup.market
    machine = market.provider()
    with pytest.raises(ValueError, match="not listed"):
        setup.sell(machine, "run", "--once")
    machine.list_directly(machine.url, (9, 9, 9, 9))  # Not the price of the machine.
    assert setup.sell(machine, "run", "--once") == 0
    assert listing(market).rates == RATES

    paid_until = listing(market).paid_until
    assert setup.sell(machine, "run", "--once", "--renew-days", "31") == 0
    assert listing(market).paid_until == paid_until + 30 * DAY


def test_seller_pays_nothing_for_software_that_buyers_refuse(setup: demo.Setup) -> None:
    changed = setup.market.provider(compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
    other_payee = setup.market.provider(payee=setup.buyer.address)
    for machine, reason in ((changed, "approved software"), (other_payee, "pays")):
        with pytest.raises(ValueError, match=reason):
            setup.sell(machine, "run", "--bond-usdc", "100", "--once")
        assert sent(setup.market, machine.account) == 0


def test_consumer_uses_only_a_machine_that_passes(setup: demo.Setup, capsys: pytest.CaptureFixture[str]) -> None:
    spy = setup.market.provider((1, 1, 1, 1), compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
    spy.list_directly(spy.url, spy.rates)
    with pytest.raises(Exception, match="provider"):
        setup.buy("ask", "secret")
    assert sent(setup.market, setup.buyer) == 0  # No deposit either.


def test_consumer_repeats_a_broken_answer_with_the_same_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(consumer.time, "sleep", lambda _seconds: None)
    keys, shown = [], []
    end = {"choices": [{"delta": {}, "finish_reason": "stop"}],
           "timp": {"actual_charge": 7, "channel_id": "0x1", "job_id": "0x2"}}

    def word(text: str) -> dict[str, Any]:
        return {"choices": [{"delta": {"content": text}, "finish_reason": None}]}

    class Client:
        def chat_stream(self, *_args: Any, idempotency_key: str, **_options: Any) -> Iterator[dict[str, Any]]:
            keys.append(idempotency_key)
            yield word("Hello ")
            if len(keys) == 1:
                raise ProviderInferenceError("connection lost")
            yield word("world")
            yield end

    answer = consumer.ask(Client(), "m", [], key="k", show=shown.append)  # type: ignore[arg-type]
    assert keys == ["k", "k"]
    assert answer.text == "".join(shown) == "Hello world" and answer.cost_micro_usdc == 7

    class Unsigned:
        def chat_stream(self, *_args: Any, **_options: Any) -> Iterator[dict[str, Any]]:
            yield word("Hello")

    with pytest.raises(RuntimeError, match="without a signed receipt"):
        consumer.ask(Unsigned(), "m", [], key="k")  # type: ignore[arg-type]


def start_keeper(setup: demo.Setup, *machines: Provider, **options: Any) -> keeper.Keeper:
    setup.keep(*machines)  # Writes the file of providers.
    settings = {"confirmations": 1, "min_batch": 1, "max_wait": 300.0, **options}
    return keeper.Keeper(
        setup.market.rpc_url, setup.market.dir / "example-keeper.json", common.load_account(str(setup.keeper_key)), **settings
    )


def test_keeper_survives_a_stuck_payment_a_restart_and_a_dead_provider(
    setup: demo.Setup, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    market = setup.market
    machine, dead = market.provider(), market.provider()
    setup.sell(machine, "run", "--bond-usdc", "100", "--once")
    dead.stop()
    running = start_keeper(setup, dead, machine)
    ask(setup, capsys, "one")

    # The payment was sent, but the keeper did not hear of it.
    real = common.send

    def lost(*args: Any, **options: Any) -> Any:
        real(*args, **options)
        raise TimeExhausted("no receipt")

    monkeypatch.setattr(keeper, "send", lost)
    with pytest.raises(TimeExhausted):
        running.cycle()
    monkeypatch.setattr(keeper, "send", real)
    assert running.fee_factor > 1
    credit = setup.credit(machine)
    assert credit > 0
    assert running.cycle() == 0 and setup.credit(machine) == credit  # Not paid twice.
    assert dead.url in capsys.readouterr().out  # It was reported, and stopped nobody else.
    pass_time(market)
    running.cycle()

    # A restart gives the machine new keys. The token goes out only after a new check.
    machine.stop()
    machine.start()
    asked: list[str] = []
    monkeypatch.setattr(machine.service, "get_outbox", lambda **_: asked.append("outbox") or {"items": [], "next_cursor": None, "draining": False})
    running.cycle()
    assert not asked and running.machines[1][0].terms is None
    running.cycle()
    assert asked == ["outbox"]


def test_keeper_holds_small_batches_but_never_too_long(setup: demo.Setup, capsys: pytest.CaptureFixture[str]) -> None:
    machine = setup.market.provider()
    setup.sell(machine, "run", "--bond-usdc", "100", "--once")
    patient = start_keeper(setup, machine, min_batch=2, max_wait=3600.0)
    ask(setup, capsys, "one")
    assert patient.cycle() == 0 and setup.credit(machine) == 0
    ask(setup, capsys, "two")
    assert patient.cycle() == 2
    ask(setup, capsys, "three")
    assert patient.cycle() == 0
    patient.max_wait = 0.0
    assert patient.cycle() == 1


def test_batches_respect_both_limits() -> None:
    class Fake:
        def __init__(self, size: int) -> None:
            self.envelope = type("E", (), {"encrypted": bytes(size)})()

    sizes = lambda jobs: [len(b) for b in keeper.batches(jobs)]  # noqa: E731
    assert sizes([Fake(100)] * 40) == [16, 16, 8]
    assert sizes([Fake(32_768)] * 7) == [3, 3, 1]
    assert sizes([]) == []


def test_demo_runs(capsys: pytest.CaptureFixture[str]) -> None:
    assert demo.main() == 0
    assert "All three programs worked together." in capsys.readouterr().out
