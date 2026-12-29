"""The keeper as a service: many providers in one container, the status page, and alerts. See spec/STORIES.md."""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
import dataclasses
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError
from urllib.request import urlopen

from eth_account import Account
import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "scripts"), str(PROTOCOL / "tests")]

from market_simulator import OUTBOX_TOKEN, LocalMarket, local_market  # noqa: E402
from test_buyer_stories import call, proxy_for  # noqa: E402
from test_keeper_economics import _EconomicsHarness  # noqa: E402
from test_keeper_stories import ASK, _by_policy, _chat, _keeper, _outbox  # noqa: E402

from timp import alerts as alerts_module  # noqa: E402
from timp import cli  # noqa: E402
from timp import keeper as keeper_module  # noqa: E402
from timp import market as market_module  # noqa: E402
from timp.alerts import Alerts  # noqa: E402
from timp.keeper import KeeperConfig, KeeperWatch, SettlementReport  # noqa: E402

_spec = importlib.util.spec_from_file_location("timp_keeper_runner", PROTOCOL / "keeper/runner.py")
assert _spec is not None and _spec.loader is not None
runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runner)


@pytest.fixture
def alone() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


class Webhook:
    """The owner's side: it takes messages, refuses them, or does not answer."""

    def __init__(self) -> None:
        hook = self
        self.got: list[str] = []
        self.status, self.delay = 200, 0.0

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                assert list(body) == ["text"] and self.headers["Content-Type"] == "application/json"
                time.sleep(hook.delay)
                if hook.status == 200:
                    hook.got.append(body["text"])
                self.send_response(hook.status)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/services/WEBHOOKSECRET"

    def wait(self, count: int, seconds: float = 20.0) -> list[str]:
        until = time.monotonic() + seconds
        while len(self.got) < count and time.monotonic() < until:
            time.sleep(0.02)
        assert len(self.got) == count, self.got
        return self.got


@pytest.fixture
def hook(monkeypatch: pytest.MonkeyPatch) -> Iterator[Webhook]:
    monkeypatch.setattr(alerts_module, "CLEAR_SECONDS", 0.3)
    monkeypatch.setattr(alerts_module, "RETRY_SECONDS", 0.1)
    running = Webhook()
    yield running
    running.server.shutdown()
    running.server.server_close()


# --- Delivery ------------------------------------------------------------------------------------


def test_problem_is_told_once_an_hour_and_when_it_is_over(
    hook: Webhook, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    alerts = Alerts(hook.url, "keeper", tmp_path / "alerts.json")
    for _ in range(20):
        alerts.update({"gas": "no gas"})
        time.sleep(0.02)
    assert hook.wait(1) == ["keeper: no gas"]
    # It comes and goes. That is one problem and not many.
    for _ in range(5):
        alerts.update({})
        time.sleep(0.05)
        alerts.update({"gas": "no gas"})
    time.sleep(0.6)
    assert len(hook.got) == 1
    alerts.update({})
    assert hook.wait(2)[1] == "keeper: Over: no gas"
    alerts.update({"gas": "no gas"})
    time.sleep(0.5)
    assert len(hook.got) == 2, "it returned within the hour"
    monkeypatch.setattr(alerts_module, "REPEAT_SECONDS", 0.5)
    alerts.update({"gas": "still no gas"})
    assert hook.wait(3)[2] == "keeper: still no gas"
    time.sleep(0.6)
    alerts.update({"gas": "still no gas"})
    hook.wait(4)
    alerts.close()


@pytest.mark.parametrize("fault", ["refuses", "down"])
def test_alert_reaches_a_webhook_that_was_down(
    fault: str, hook: Webhook, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    port = hook.server.server_port
    if fault == "refuses":
        hook.status = 500
    else:
        hook.server.shutdown()
        hook.server.server_close()
    alerts = Alerts(hook.url, "keeper", tmp_path / "alerts.json")
    alerts.update({"expired": "a job was lost"})
    give_up = time.monotonic() + 20
    while "does not take messages" not in caplog.text and time.monotonic() < give_up:
        time.sleep(0.02)
    alerts.update({})  # The problem ends before anybody heard of it.
    time.sleep(0.5)
    assert hook.got == [] and "does not take messages" in caplog.text
    assert "WEBHOOKSECRET" not in caplog.text and str(port) not in caplog.text
    if fault == "refuses":
        hook.status = 200
    else:
        hook.server = ThreadingHTTPServer(("127.0.0.1", port), hook.server.RequestHandlerClass)
        threading.Thread(target=hook.server.serve_forever, daemon=True).start()
    assert hook.wait(1) == ["keeper: a job was lost"]
    alerts.update({})
    hook.wait(2)
    alerts.close()


def test_slow_webhook_delays_nobody_and_gets_no_copies(
    hook: Webhook, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(alerts_module, "POST_TIMEOUT_SECONDS", 0.4)
    hook.delay = 1.0
    alerts = Alerts(hook.url, "keeper", tmp_path / "alerts.json")
    started = time.monotonic()
    for _ in range(50):
        alerts.update({"gas": "no gas"})
    assert time.monotonic() - started < 0.3
    time.sleep(2.5)
    assert hook.got == ["keeper: no gas"]
    alerts.close()


def test_restart_neither_repeats_an_alert_nor_forgets_its_end(hook: Webhook, tmp_path: Path) -> None:
    state = tmp_path / "alerts.json"
    first = Alerts(hook.url, "keeper", state)
    first.update({"gas": "no gas"})
    hook.wait(1)
    first.close()
    second = Alerts(hook.url, "keeper", state)
    second.update({"gas": "no gas"})
    time.sleep(0.4)
    assert len(hook.got) == 1
    second.update({})
    assert hook.wait(2)[1] == "keeper: Over: no gas"
    second.close()
    state.write_text('{"gas": 1}')
    third = Alerts(hook.url, "keeper", state)
    third.update({"gas": "no gas"})
    hook.wait(3)
    third.close()


@pytest.mark.parametrize("url", ["ftp://a.example/WEBHOOKSECRET", "WEBHOOKSECRET", "https:///WEBHOOKSECRET", "http://[WEBHOOKSECRET"])
def test_bad_webhook_address_is_refused_without_showing_it(url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TIMP_ALERT_WEBHOOK_URL", url)
    with pytest.raises(ValueError, match="TIMP_ALERT_WEBHOOK_URL") as caught:
        Alerts.from_env("keeper", tmp_path / "alerts.json")
    assert "WEBHOOKSECRET" not in str(caught.value)
    monkeypatch.setenv("TIMP_ALERT_WEBHOOK_URL", " ")
    assert Alerts.from_env("keeper", tmp_path / "alerts.json") is None


# --- What a keeper notices -----------------------------------------------------------------------


class Watched:
    """A keeper with one provider, whose clock and wallet the test controls."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, **options: Any) -> None:
        self.chain = _EconomicsHarness(now=int(time.time()))
        self.balance = 10**18
        self.node_up = True

        def get_balance(_address: str) -> int:
            if not self.node_up:
                raise OSError("Max retries exceeded with url: /v2/SECRETKEY")
            return self.balance

        self.chain.w3.eth.get_balance = get_balance
        self.jobs: list[tuple[Any, int]] = []
        self.server = _outbox(self.jobs)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.keeper = self.chain.make_keeper(provider_urls=[self.url], allow_any_origin_identity=True, **options)
        self.watch = KeeperWatch(self.keeper)
        self.offset = 0
        clock = SimpleNamespace(**{name: getattr(time, name) for name in ("monotonic", "sleep", "strftime", "gmtime")})
        clock.time = lambda: time.time() + self.offset
        monkeypatch.setattr(keeper_module, "time", clock)

    def job(self, seconds: int) -> Any:
        self.jobs.append((self.chain.make_envelope(expires_in_sec=seconds), self.chain.now))
        return self.jobs[-1][0]

    def later(self, seconds: int) -> None:
        self.offset += seconds
        self.chain.now += seconds

    def cycle(self) -> dict[str, str]:
        """Run one cycle and return the problems, without the address of the provider."""
        self.keeper._transient_cooldown.clear()
        self.watch.after_cycle(self.keeper.settle_once())
        return {key.split()[0]: text for key, text in self.watch.problems.items()}


@pytest.fixture
def watched(monkeypatch: pytest.MonkeyPatch) -> Iterator[Watched]:
    item = Watched(monkeypatch)
    yield item
    item.server.shutdown()
    item.server.server_close()


def test_owner_hears_about_low_gas(watched: Watched) -> None:
    assert watched.cycle() == {}
    watched.balance = 999_999_999_999_999
    problems = watched.cycle()
    assert list(problems) == ["low_eth"]
    assert "0.001000 ETH" in problems["low_eth"] and watched.keeper.sender in problems["low_eth"]
    watched.node_up = False
    assert list(watched.cycle()) == ["low_eth"], "an unknown balance is not a good one"
    watched.node_up, watched.balance = True, 10**15
    assert watched.cycle() == {}


def test_owner_hears_about_a_fee_limit_that_stops_settlement(watched: Watched) -> None:
    watched.job(3_600)
    watched.keeper.max_fee_per_gas_wei = 10
    assert list(watched.cycle()) == ["fee_limit"]
    watched.keeper.max_fee_per_gas_wei = 10**12
    assert watched.cycle() == {}
    assert watched.chain.tx_hashes and watched.watch.providers[0]["state"] == "ok"


def test_owner_hears_about_jobs_that_are_close_to_their_end_or_lost(watched: Watched) -> None:
    lost, saved = watched.job(3_600), watched.job(3_700)
    watched.job(9_000)
    watched.keeper.max_fee_per_gas_wei = 10
    assert "deadline" not in watched.cycle()
    watched.later(2_701)
    assert watched.cycle()["deadline"].startswith("1 job(s) of provider " + watched.url)
    watched.later(200)
    assert watched.cycle()["deadline"].startswith("2 job(s)")
    # A provider stops showing jobs whose time is over. Another keeper settles one of them.
    watched.jobs[:] = watched.jobs[2:]
    watched.chain.paid_jobs.add((saved.channel, saved.receipt.job))
    assert watched.cycle()["deadline"].startswith("1 job(s)")
    watched.later(700)
    problems = watched.cycle()
    assert problems["expired"].startswith("1 job(s) of provider " + watched.url) and "deadline" not in problems
    facts = watched.watch.providers[0]
    assert (facts["jobs_near_deadline"], facts["jobs_expired_unpaid"]) == (0, 1)
    assert "expired" in watched.cycle() and watched.watch.providers[0]["jobs_expired_unpaid"] == 1, "counted once"
    watched.later(3_600)
    assert "expired" not in watched.cycle()
    assert (lost.channel, lost.receipt.job) not in watched.chain.paid_jobs


def test_job_that_the_keeper_refuses_is_noticed_too(watched: Watched) -> None:
    watched.keeper.allow_any_origin_identity = False
    watched.keeper.set_providers(
        keeper_module.ProvidersConfig([watched.url], {}, {}, {watched.url: [("0x" + "11" * 20, "0x" + "22" * 20)]}, {})
    )
    watched.job(600)
    assert list(watched.cycle()) == ["deadline"]
    watched.later(601)
    assert list(watched.cycle()) == ["expired"]


def test_unknown_payment_state_is_not_reported_as_lost(watched: Watched, monkeypatch: pytest.MonkeyPatch) -> None:
    job = watched.job(600)
    watched.keeper.max_fee_per_gas_wei = 10
    watched.cycle()
    watched.jobs.clear()
    watched.later(700)
    real = watched.chain.contract.functions.paidJob

    def down(*_args: Any) -> Any:
        raise OSError("node down")

    monkeypatch.setattr(watched.chain.contract.functions, "paidJob", staticmethod(down))
    assert "expired" not in watched.cycle()
    monkeypatch.setattr(watched.chain.contract.functions, "paidJob", staticmethod(real))
    watched.chain.paid_jobs.add((job.channel, job.receipt.job))
    assert "expired" not in watched.cycle()
    assert watched.watch._jobs[watched.keeper._origin_key(watched.url)] == {}


def test_job_held_by_the_rules_of_the_owner_is_no_problem(monkeypatch: pytest.MonkeyPatch) -> None:
    item = Watched(monkeypatch, config=KeeperConfig(min_batch_size=3))
    item.job(800)
    assert item.cycle() == {} and not item.chain.tx_hashes
    item.server.shutdown()
    item.server.server_close()


def test_owner_hears_about_a_provider_that_stays_away(watched: Watched) -> None:
    assert watched.cycle() == {}
    watched.server.shutdown()
    watched.server.server_close()
    assert watched.cycle() == {} and watched.watch.providers[0]["state"] == "unreachable"
    watched.later(301)
    problems = watched.cycle()
    assert list(problems) == ["down"] and f"cannot reach provider {watched.url}" in problems["down"]
    watched.keeper.set_providers(keeper_module.ProvidersConfig(["http://127.0.0.1:2"], {}, {}, {}, {}))
    assert watched.cycle() == {}, "it is no longer served"


def test_owner_hears_when_every_cycle_fails(watched: Watched) -> None:
    for seconds, expected in ((0, []), (301, ["failing"])):
        watched.later(seconds)
        watched.watch.after_cycle(None)
        assert list(watched.watch.problems) == expected
    watched.later(1)
    assert watched.cycle() == {}


def test_hostile_provider_cannot_fill_the_memory_or_hide_others(watched: Watched) -> None:
    a, b = "https://hostile.example:443", "https://honest.example:443"
    watched.keeper.set_providers(keeper_module.ProvidersConfig([a, b], {}, {}, {}, {}))
    now = watched.chain.now
    report = SettlementReport(chain_time=now)
    report.deadlines = {
        a: {(n.to_bytes(32, "big"), b"\x01" * 32): now + 1 + n for n in range(5_000)},
        b: {(b"\x02" * 32, b"\x02" * 32): now + 100},
    }
    asked: list[bytes] = []
    real = watched.chain.contract.functions.paidJob
    watched.chain.contract.functions.paidJob = lambda ch, job: (asked.append(ch), real(ch, job))[1]  # type: ignore[assignment]
    watched.watch.after_cycle(report)
    assert len(watched.watch._jobs[a]) == 256 and len(asked) == 33
    watched.later(200)
    for _ in range(10):
        watched.watch.after_cycle(SettlementReport(chain_time=watched.chain.now))
    assert "1 job(s)" in watched.watch.problems[f"expired {b}"]


def test_owner_hears_that_the_chain_has_stopped(watched: Watched, monkeypatch: pytest.MonkeyPatch) -> None:
    now = watched.chain.now
    newest = [now - 700]
    get_block = watched.chain.w3.eth.get_block
    monkeypatch.setattr(watched.chain.w3.eth, "get_block", lambda *a: {**get_block(*a), "timestamp": newest[0]})
    watched.watch.after_cycle(None)
    assert "chain_stopped" not in watched.watch.problems, "a local chain makes no block while idle"
    watched.keeper._chain_id = 8453
    watched.watch.after_cycle(None)
    assert "stopped, or this computer's clock is wrong" in watched.watch.problems["chain_stopped"]
    newest[0] = None  # The node does not answer this.
    watched.watch.after_cycle(None)
    assert watched.watch._is_unknown("chain_stopped")
    newest[0] = now
    watched.watch.after_cycle(None)
    assert "chain_stopped" not in watched.watch.problems and not watched.watch._is_unknown("chain_stopped")


class Listed:
    """A keeper with one market machine. The real thread and `_find_listing` read a fake market and blocklist."""

    def __init__(self, watched: Watched, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.watched, self.keeper, self.url = watched, watched.keeper, watched.url
        self.origin = self.keeper._origin_key(watched.url)
        self.rates = (1, 2, 3, 4)
        self.path = tmp_path / "policy.json"
        self.item = self.add(self.url)
        self.alerts_file = tmp_path / "alerts.json"
        self.hook_url = "http://127.0.0.1:9"  # Nothing listens: these tests look at the keys, not the messages.
        self.blocklist, self.blocked = "0x" + "33" * 20, {"0x" + "33" * 20: frozenset()}
        self.node_up = True
        self.listings: dict[str, list[Any]] = {"m": [], "other": []}
        policy = SimpleNamespace(approvals={b"a": "model, version 1"}, models=self.listings, gpus=[])
        monkeypatch.setattr(
            market_module.MarketPolicy, "load",
            classmethod(lambda *_: SimpleNamespace(blocklist=self.blocklist, **vars(policy))),
        )  # fmt: skip

        def read_blocked(_w3: Any, blocklist: str, _ids: Any, *_at: Any) -> frozenset[bytes]:
            assert self.node_up
            return self.blocked[blocklist]

        def read_listings(_w3: Any, _market: str, model: str, ids: Any = None, **_: Any) -> list[Any]:
            assert self.node_up
            return [x for x in self.listings[model] if ids is None or x.id in ids]

        monkeypatch.setattr(market_module, "read_blocked", read_blocked)
        monkeypatch.setattr(market_module, "read_listings", read_listings)
        monkeypatch.setattr(keeper_module, "LISTING_CHECK_INTERVAL_SEC", 0.0)
        monkeypatch.setenv("TIMP_MARKET_ADDRESS", "0x" + "22" * 20)
        self.start()

    def add(self, url: str) -> Any:
        item = keeper_module._MarketOrigin(url, self.path, "", "0x" + "11" * 20, stale=False)
        item.verified = SimpleNamespace(model="m", rates=self.rates, approvals=frozenset({b"a"}))
        self.keeper._market_origins[self.keeper._origin_key(url)] = item
        return item

    def start(self, alerts: Any = None) -> None:
        self.watch = KeeperWatch(self.keeper, alerts)

    def listing(self, number: int, days: int, rates: Any = None, model: str = "m", url: str = "") -> Any:
        found = SimpleNamespace(
            id=number, provider=self.item.payee, url=url or self.url, rates=rates or self.rates,
            paid_until=int(time.time()) + days * 86_400,
        )  # fmt: skip
        self.listings[model].append(found)
        return found

    def check(self) -> dict[str, str]:
        for _ in range(2):  # The first cycle starts to read, the second one sees the result.
            self.watch.after_cycle(None)
            assert self.watch._listings_thread is not None
            self.watch._listings_thread.join(20)
        return {key.split()[0]: text for key, text in self.watch.problems.items() if key.endswith(self.origin)}

    def over(self, kind: str) -> bool:
        """Whether an open alert of this kind would now be called over."""
        key = f"{kind} {self.origin}"
        return key not in self.watch.problems and not self.watch._is_unknown(key)


@pytest.fixture
def listed(watched: Watched, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Listed:
    return Listed(watched, tmp_path, monkeypatch)


def test_owner_hears_why_buyers_cannot_use_the_machine(listed: Listed) -> None:
    listed.node_up = False
    assert listed.check() == {}
    assert not listed.over("blocked") and not listed.over("listing"), "a node that fails says nothing"
    listed.node_up = True
    listed.blocked[listed.blocklist] = frozenset({b"a"})
    ours = listed.listing(7, 40, rates=(9, 9, 9, 9))
    problems = listed.check()
    assert "model, version 1" in problems["blocked"] and "still paid" in problems["blocked"]
    assert f"timp market update 7 {listed.url} --private-key-file KEY_FILE" in problems["price"]
    listed.node_up = False
    assert {"blocked", "price"} <= set(listed.check()), "a node that fails ends no alert"
    assert not listed.over("listing")
    listed.node_up = True
    ours.rates = listed.rates
    assert "price" not in listed.check() and listed.over("price")


def test_a_replaced_blocklist_ends_the_alert(listed: Listed) -> None:
    listed.blocked[listed.blocklist] = frozenset({b"a"})
    assert "blocked" in listed.check()
    listed.blocklist = "0x" + "44" * 20
    listed.blocked[listed.blocklist] = frozenset()
    assert "blocked" not in listed.check() and listed.over("blocked")


def test_blocklist_of_a_stopped_chain_is_not_read(listed: Listed, monkeypatch: pytest.MonkeyPatch) -> None:
    listed.keeper._chain_id = 8453
    get_block = listed.keeper.w3.eth.get_block
    monkeypatch.setattr(listed.keeper.w3.eth, "get_block", lambda *a: {**get_block(*a), "timestamp": 0})
    listed.check()
    assert not listed.over("blocked")


def test_a_slow_provider_does_not_make_another_look_unlisted(
    listed: Listed, monkeypatch: pytest.MonkeyPatch
) -> None:
    listed.listing(7, 40)
    listed.check()
    listed.add("https://slow.example")
    reading, go_on = threading.Event(), threading.Event()
    real = listed.watch._find_listing

    def find(item: Any, *known: Any) -> Any:
        if "slow" in item.url:
            reading.set()
            go_on.wait(20)
        return real(item, *known)

    listed.watch = KeeperWatch(listed.keeper)
    monkeypatch.setattr(listed.watch, "_find_listing", find)
    listed.watch._listed.add(listed.origin)
    listed.watch.after_cycle(None)
    assert reading.wait(20)  # The first provider is read, the second one is not.
    listed.watch.after_cycle(None)
    problems = list(listed.watch.problems)
    go_on.set()
    listed.watch._listings_thread.join(20)  # type: ignore[union-attr]
    assert f"unlisted {listed.origin}" not in problems


def test_a_listing_that_is_gone_replaces_the_alerts_about_it(listed: Listed) -> None:
    listed.listing(7, 2, rates=(9, 9, 9, 9))
    assert {"listing", "price"} <= set(listed.check())
    listed.listings["m"].clear()
    problems = listed.check()
    assert "timp market register" in problems["unlisted"] and "--bond USDC --private-key-file KEY_FILE" in problems["unlisted"]
    assert listed.over("listing") and listed.over("price")


def test_listing_is_chosen_as_buyers_choose_it(listed: Listed) -> None:
    listed.listing(1, 2)  # Buyers use this one, so its end matters.
    listed.listing(2, 90, rates=(9, 9, 9, 9))
    listed.listing(3, 90, model="other")
    problems = listed.check()
    assert "price" not in problems and "Listing 1 " in problems["listing"]
    assert listed.watch.providers[0]["listing_id"] == 1
    listed.listings["m"].pop(0)
    assert "price" in listed.check() and listed.watch.providers[0]["listing_id"] == 2
    listed.listings["m"].clear()
    assert "unlisted" in listed.check(), "a listing of another model is of no use to buyers"


def test_a_listing_that_disappears_while_the_keeper_is_down_is_reported(listed: Listed) -> None:
    listed.listing(7, 40)
    listed.start(first := Alerts(listed.hook_url, "keeper", listed.alerts_file))
    assert listed.check() == {}
    first.close()
    listed.listings["m"].clear()
    listed.start(second := Alerts(listed.hook_url, "keeper", listed.alerts_file))
    assert "unlisted" in listed.check()
    second.close()


def test_one_keeper_run_waits_for_the_checks_of_the_machines(
    watched: Watched, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A check with NVIDIA can take minutes. A scheduled keeper that stops waiting would start it again for ever."""
    (tmp_path / "policy.json").write_text("{}")
    config = tmp_path / "keeper.json"
    config.write_text(json.dumps({
        "https://127.0.0.1:9": {"outbox_token": "t", "payee": "0x" + "11" * 20, "market_policy": "policy.json"},
    }))  # fmt: skip

    def slow_check(_keeper: Any, item: Any) -> None:
        time.sleep(0.5)
        item.terms = SimpleNamespace(provider=item.payee, meter="0x" + "22" * 20, tls_spki="0x" + "33" * 32)

    policy = SimpleNamespace(gpus=[], require_tools=lambda: None)
    monkeypatch.setattr(market_module.MarketPolicy, "load", classmethod(lambda *_: policy))
    monkeypatch.setattr(keeper_module.KeeperService, "_check_market_origin", slow_check)
    monkeypatch.setattr(keeper_module, "MARKET_FIRST_CHECK_SEC", 0.05)
    monkeypatch.setattr(keeper_module, "KeeperService", lambda *_a, **_k: watched.keeper)
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", "11" * 32)
    keeper_module.main([
        "--once", "--providers-config", str(config), "--rpc-url", "http://127.0.0.1:9",
        "--contract", "0x" + "44" * 20, "--allow-ephemeral-tx-state",
    ])  # fmt: skip
    (item,) = watched.keeper._market_origins.values()
    assert not item.stale


@pytest.mark.parametrize("name", ["TIMP_ALERT_DEADLINE_SECONDS", "TIMP_ALERT_LISTING_DAYS", "TIMP_LOW_GAS_THRESHOLD_WEI"])
@pytest.mark.parametrize("value", ["soon", "-1", "nan", "inf"])
def test_bad_threshold_is_refused(name: str, value: str, watched: Watched, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        KeeperWatch(watched.keeper)


def test_owner_hears_that_a_listing_ends_soon(
    alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, copy = alone.provider(), alone.provider()
    copy.list_directly(item.url)  # The listing of somebody else for this address does not count.
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, item))
    keeper = _keeper(alone, config)
    monkeypatch.setenv("TIMP_MARKET_ADDRESS", alone.contract.address)
    monkeypatch.setenv("TIMP_ALERT_LISTING_DAYS", "31")
    monkeypatch.setattr(keeper_module, "LISTING_CHECK_INTERVAL_SEC", 0.0)
    watch = KeeperWatch(keeper)

    def listing_problems() -> list[str]:
        for _ in range(2):  # The first one starts to read, the second one sees the result.
            watch.after_cycle(keeper.settle_once())
            assert watch._listings_thread is not None
            watch._listings_thread.join(20)
        return [text for key, text in watch.problems.items() if key.startswith("listing ")]

    assert listing_problems() == []
    assert item.register() == 0
    (text,) = listing_problems()
    listing = watch.providers[0]["listing_id"]
    assert item.url in text and " ends on 20" in text and f"timp market renew {listing}" in text
    real = watch._find_listing
    monkeypatch.setattr(watch, "_find_listing", lambda *_args: 1 / 0)
    assert listing_problems() == [text], "a node that is down does not mean that the listing is paid"
    monkeypatch.setattr(watch, "_find_listing", real)
    assert item.cli("renew", str(listing)) == 0
    assert listing_problems() == [] and watch.providers[0]["listing_paid_until"] > time.time() + 40 * 86_400
    # A new listing for this machine replaces the old one, which nobody has to pay any more.
    watch.listing_days = 61
    assert len(listing_problems()) == 1
    newer = item.list_directly(item.url)
    assert item.cli("renew", str(newer)) == 0
    alone.w3.provider.make_request("evm_increaseTime", [86_400])
    alone.w3.provider.make_request("evm_mine", [])
    assert item.cli("renew", str(newer)) in (0, 1)
    listing_problems()
    assert watch.providers[0]["listing_id"] == newer


def test_busy_provider_cannot_stop_the_others(monkeypatch: pytest.MonkeyPatch) -> None:
    """The gas of one cycle is limited. Whoever uses it up must not do so at the cost of the same provider each time."""
    item = Watched(monkeypatch, max_gas_per_cycle=2_000_000, max_gas_per_provider_per_cycle=2_000_000)
    receipt = item.chain.w3.eth.wait_for_transaction_receipt
    item.chain.w3.eth.wait_for_transaction_receipt = lambda *a, **k: {**receipt(*a, **k), "gasUsed": 2_000_000}
    victims: list[tuple[Any, int]] = []
    server = _outbox(victims)
    victim = f"http://127.0.0.1:{server.server_port}"
    item.keeper.set_providers(keeper_module.ProvidersConfig([item.url, victim], {}, {}, {}, {}))
    for _ in range(5):
        item.job(3_600)
    env = item.chain.make_envelope(expires_in_sec=3_600)
    victims.append((env, item.chain.now))
    item.cycle()
    states = {p["url"]: p["state"] for p in item.watch.providers}
    assert states == {item.url: "ok", victim: "unknown"}, "nobody asked the second one"
    item.job(3_600)
    item.cycle()
    assert (env.channel, env.receipt.job) in item.chain.paid_jobs
    assert {p["state"] for p in item.watch.providers} == {"ok"}
    for running in (item.server, server):
        running.shutdown()
        running.server_close()


def test_restart_does_not_call_a_problem_over_that_still_exists(
    watched: Watched, hook: Webhook, tmp_path: Path
) -> None:
    watched.server.shutdown()
    watched.server.server_close()
    watched.cycle()
    watched.later(301)
    watched.balance = 0
    watched.watch.alerts = first = Alerts(hook.url, "keeper", tmp_path / "alerts.json")
    watched.cycle()
    hook.wait(2)
    first.close()
    # The new process has not seen the provider or its wallet yet.
    watched.watch = KeeperWatch(watched.keeper, second := Alerts(hook.url, "keeper", tmp_path / "alerts.json"))
    watched.node_up = False
    for _ in range(12):
        watched.cycle()
        time.sleep(0.05)
    assert len(hook.got) == 2, hook.got
    watched.node_up, watched.balance = True, 10**18
    until = time.monotonic() + 10
    while len(hook.got) < 3 and time.monotonic() < until:
        watched.cycle()
        time.sleep(0.05)
    assert len(hook.got) == 3 and "Over: The keeper wallet" in hook.got[2]
    second.close()


def test_token_that_cannot_be_sent_is_refused_without_showing_it(tmp_path: Path) -> None:
    text = json.dumps({"https://a.example": {"outbox_token": "TOKEN\nSECRET"}})
    with pytest.raises(ValueError, match="outbox_token") as caught:
        keeper_module._parse_providers_config(text, tmp_path / "keeper.json")
    assert "SECRET" not in str(caught.value)


# --- The container -------------------------------------------------------------------------------


def _run(monkeypatch: pytest.MonkeyPatch, market: LocalMarket, state: Path, arguments: list[str], scenario: Any, **env: str) -> int:
    """Run the program of the container in this thread, because it handles signals, and `scenario` in another one."""
    account = Account.create()
    market.fund(account.address)
    market.w3.provider.make_request("anvil_mine", [hex(100)])  # The keeper waits for finalized blocks.
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    settings = {
        "TIMP_RPC_URL": market.rpc_url, "TIMP_CONTRACT_ADDRESS": market.channel.address,
        "TIMP_KEEPER_PRIVATE_KEY": account.key.hex(), "TIMP_EXPECTED_CHAIN_ID": str(market.w3.eth.chain_id),
        "TIMP_KEEPER_STATE_DIR": str(state), "TIMP_POLL_INTERVAL_SECONDS": "1", "TIMP_MIN_BATCH_SIZE": "1", "PORT": str(port),
    }  # fmt: skip
    for name, value in {**settings, **env}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(keeper_module, "MARKET_CHECK_INTERVAL_SEC", 0.0)

    def ask(path: str) -> dict[str, Any]:
        try:
            with urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as answer:
                return json.loads(answer.read())
        except HTTPError as exc:
            return json.loads(exc.read())

    def until(done: Any) -> dict[str, Any]:
        end = time.monotonic() + 60
        status: dict[str, Any] = {}
        while time.monotonic() < end:
            try:
                status = ask("/api/status")
                if done(status):
                    assert ask("/healthz")["providers"] == ask("/api/status")["providers"]
                    return status
            except OSError:
                pass
            time.sleep(0.2)
        raise AssertionError(status)

    def work() -> None:
        try:
            scenario(until)
        finally:
            os.kill(os.getpid(), signal.SIGTERM)

    before = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGTERM, lambda *_args: None)  # In case the program ends first.
    try:
        with ThreadPoolExecutor(1) as pool:
            running = pool.submit(work)
            code = runner.main(arguments)
            running.result(90)
    finally:
        signal.signal(signal.SIGTERM, before[0])
        signal.signal(signal.SIGINT, before[1])
    return code


def test_container_serves_many_providers_and_follows_a_restart(
    alone: LocalMarket, hook: Webhook, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    first, second, third = alone.provider(), alone.provider(), alone.provider()
    for item in (first, second):
        assert item.register() == 0
    client = alone.buyer()
    for item in (first, second):
        _chat(client, alone, provider_url=item.url)
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, first, second))

    def scenario(until: Any) -> None:
        def states(status: dict[str, Any]) -> dict[str, str]:
            return {item["url"]: item["state"] for item in status["providers"]}

        until(lambda s: s["metrics"]["jobs_settled"] == 2 and states(s) == {first.url: "ok", second.url: "ok"})
        second.stop()
        until(lambda s: states(s)[second.url] == "unreachable" and states(s)[first.url] == "ok")
        (text,) = [t for t in hook.wait(1)]
        assert second.url in text and first.url not in text
        second.start()
        _chat(client, alone, provider_url=second.url)
        until(lambda s: s["metrics"]["jobs_settled"] == 3 and states(s)[second.url] == "ok")
        assert hook.wait(2)[1].startswith("TIMP keeper: Over: ")
        config.write_text(_by_policy(alone, first, third))
        until(lambda s: states(s) == {first.url: "ok", third.url: "ok"} and s["provider_urls"] == [first.url, third.url])

    monkeypatch.setenv("TIMP_ALERT_PROVIDER_DOWN_SECONDS", "0")
    monkeypatch.setenv("TIMP_ALERT_WEBHOOK_URL", hook.url)
    # The first look at a new provider can come before its check has ended, which is not what this test is about.
    assert _run(monkeypatch, alone, tmp_path / "state", ["--providers-config", str(config)], scenario) == 0
    shown = capfd.readouterr()
    for secret in ("WEBHOOKSECRET", OUTBOX_TOKEN, alone.rpc_url, os.environ["TIMP_KEEPER_PRIVATE_KEY"]):
        assert secret not in shown.out + shown.err + "".join(hook.got) + (tmp_path / "state/alerts.json").read_text()
    for item in (first, second):
        assert alone.channel.functions.credit(item.account.address).call() > 0


def test_container_with_one_fixed_provider_needs_no_change(
    alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = alone.provider()
    assert item.register() == 0
    _chat(alone.buyer(), alone)

    def scenario(until: Any) -> None:
        status = until(lambda s: s["metrics"]["jobs_settled"] == 1)
        assert status["provider_urls"] == [item.url] and status["status"] == "ok"
        assert [p["url"] for p in status["providers"]] == [item.url]

    fixed = {
        "TIMP_PROVIDER_URL": item.url + "/", "TIMP_OUTBOX_TOKEN": OUTBOX_TOKEN,
        "TIMP_PROVIDER_TLS_SPKI": item.server.tls_pubkey_sha256.hex(),
        "TIMP_ALLOWED_PROVIDER_ADDRESS": item.account.address, "TIMP_ALLOWED_METER_ADDRESS": item.service.signer.address,
    }  # fmt: skip
    assert _run(monkeypatch, alone, tmp_path / "state", [], scenario, **fixed) == 0


def test_container_refuses_two_ways_to_name_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name, value in {
        "TIMP_RPC_URL": "http://127.0.0.1:1", "TIMP_CONTRACT_ADDRESS": "0x" + "11" * 20, "TIMP_EXPECTED_CHAIN_ID": "1",
        "TIMP_KEEPER_PRIVATE_KEY": "0x" + "11" * 32, "TIMP_KEEPER_STATE_DIR": str(tmp_path),
        "TIMP_PROVIDERS_CONFIG": str(tmp_path / "keeper.json"), "TIMP_OUTBOX_TOKEN": "TOKENSECRET",
    }.items():  # fmt: skip
        monkeypatch.setenv(name, value)
    assert runner.main() == 2
    shown = capsys.readouterr().err
    assert "remove TIMP_OUTBOX_TOKEN" in shown and "TOKENSECRET" not in shown
    monkeypatch.delenv("TIMP_OUTBOX_TOKEN")
    assert runner.main() == 2
    assert "cannot use the providers file" in capsys.readouterr().err


def test_broken_token_of_a_fixed_provider_is_refused_unseen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name, value in {
        "TIMP_RPC_URL": "http://127.0.0.1:1", "TIMP_CONTRACT_ADDRESS": "0x" + "11" * 20, "TIMP_KEEPER_STATE_DIR": str(tmp_path),
        "TIMP_KEEPER_PRIVATE_KEY": "0x" + "11" * 32, "TIMP_ALLOW_UNSAFE_DEFAULTS": "1",
        "TIMP_PROVIDER_URL": "https://a.example", "TIMP_OUTBOX_TOKEN": "TOKEN\nSECRET",
    }.items():  # fmt: skip
        monkeypatch.setenv(name, value)
    assert runner.main() == 2
    shown = capsys.readouterr().err
    assert "TIMP_OUTBOX_TOKEN must be one line" in shown and "SECRET" not in shown


def test_keeper_that_cannot_start_says_so(
    hook: Webhook, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "keeper.json"
    entry = {"outbox_token": "TOKENSECRET", "allowed_identities": [["0x" + "11" * 20, "0x" + "22" * 20]]}
    config.write_text(json.dumps({"https://a.example": entry}))
    for name, value in {
        "TIMP_RPC_URL": "http://127.0.0.1:1/v2/SECRETKEY", "TIMP_CONTRACT_ADDRESS": "0x" + "11" * 20,
        "TIMP_EXPECTED_CHAIN_ID": "1", "TIMP_KEEPER_PRIVATE_KEY": "0x" + "11" * 32,
        "TIMP_KEEPER_STATE_DIR": str(tmp_path), "TIMP_ALERT_WEBHOOK_URL": hook.url,
    }.items():  # fmt: skip
        monkeypatch.setenv(name, value)
    for _ in range(3):  # Docker starts it again and again.
        assert runner.main(["--providers-config", str(config)]) == 2
    assert len(hook.got) == 1 and "blockchain node does not answer" in hook.got[0]
    shown = capfd.readouterr()
    assert not any(s in shown.out + shown.err + hook.got[0] for s in ("SECRETKEY", "TOKENSECRET", "WEBHOOKSECRET", "11" * 32))


def test_container_with_a_bad_providers_file_says_so(
    hook: Webhook, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in {
        "TIMP_RPC_URL": "http://127.0.0.1:1", "TIMP_CONTRACT_ADDRESS": "0x" + "11" * 20, "TIMP_EXPECTED_CHAIN_ID": "1",
        "TIMP_KEEPER_PRIVATE_KEY": "0x" + "11" * 32, "TIMP_KEEPER_STATE_DIR": str(tmp_path),
        "TIMP_ALERT_WEBHOOK_URL": hook.url,
    }.items():  # fmt: skip
        monkeypatch.setenv(name, value)
    assert runner.main(["--providers-config", str(tmp_path / "missing.json")]) == 2
    assert hook.got == ["TIMP keeper: The keeper cannot start. Its log says why."]


def test_image_contains_no_file_with_secrets() -> None:
    """The settings of the owner are in the same directory as the program."""
    copied = [line for line in (PROTOCOL / "keeper/Dockerfile").read_text("utf-8").splitlines() if line.startswith("COPY keeper")]
    assert copied == [
        "COPY keeper/requirements-keeper.txt /app/requirements-keeper.txt", "COPY keeper/runner.py /app/keeper/runner.py",
    ]  # fmt: skip
    ignored = (PROTOCOL / ".dockerignore").read_text("utf-8").split()
    assert {"keeper/config", "keeper/keeper.env"} <= set(ignored)


def test_one_bad_provider_does_not_make_the_container_unhealthy() -> None:
    urls = ["https://a.example", "https://b.example"]
    telemetry = runner._KeeperTelemetry(
        chain_id=1, contract_address="0x", keeper_address="0x", provider_urls=urls, registry_url=None
    )
    for _ in range(5):
        telemetry.record_cycle(SettlementReport(provider_errors={urls[0]: "refused"}))
    assert telemetry.snapshot()["metrics"]["consecutive_errors"] == 0 and telemetry.snapshot()["status"] == "degraded"
    for _ in range(3):
        telemetry.record_cycle(SettlementReport(provider_errors=dict.fromkeys(urls, "refused")))
    assert telemetry.snapshot()["metrics"]["consecutive_errors"] == 3


def test_error_of_a_node_shows_no_key_on_the_status_page(monkeypatch: pytest.MonkeyPatch) -> None:
    telemetry = runner._KeeperTelemetry(
        chain_id=1, contract_address="0x", keeper_address="0x", provider_urls=["https://a.example"], registry_url=None
    )
    node = runner.Web3(runner._NodeConnection("http://127.0.0.1:1/v2/SECRETKEY"))
    with pytest.raises(Exception) as caught:
        node.eth.get_block("latest")
    telemetry.record_cycle(SettlementReport(provider_errors={"https://a.example": "HTTP Error 500: send ETH to 0xabc"}))
    assert "send ETH" not in json.dumps(telemetry.snapshot()), "a provider can choose this text"
    telemetry.record_error(caught.value)
    assert "the blockchain node failed" in json.dumps(telemetry.snapshot())
    assert "SECRETKEY" not in json.dumps(telemetry.snapshot())


def test_keeper_command_sends_alerts_too(
    alone: LocalMarket, hook: Webhook, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = alone.provider()
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, item))
    account = Account.create()
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", account.key.hex())
    monkeypatch.setenv("TIMP_ALERT_WEBHOOK_URL", hook.url)
    running: list[Any] = []
    real = keeper_module.KeeperService.run_forever
    monkeypatch.setattr(
        keeper_module.KeeperService, "run_forever", lambda self, **options: (running.append(self), real(self, **options))[1]
    )
    command = ["--rpc-url", alone.rpc_url, "--contract", alone.channel.address, "--providers-config", str(config),
               "--tx-state-path", str(tmp_path / "tx.json"), "--poll-interval", "0.2"]  # fmt: skip
    with ThreadPoolExecutor(1) as pool:
        done = pool.submit(keeper_module.main, command)
        try:
            assert f"{account.address} holds only 0.000000 ETH" in hook.wait(1)[0]
            alone.fund(account.address)
            assert "Over: " in hook.wait(2)[1]
        finally:
            for keeper in running:
                keeper.stop()
        assert done.result(30) == 0


# --- `timp up` -----------------------------------------------------------------------------------


def test_owner_of_a_proxy_hears_about_money_and_missing_providers(
    alone: LocalMarket, hook: Webhook, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    body = {"model": alone.model, "messages": ASK, "max_tokens": 16}
    limits = {"low_usdc": 1.0, "low_eth_wei": 1e15, "down_seconds": 0.0, "interval": 0.1}
    real, money = client.status, {"usdc_balance_micro": 10**9, "eth_balance_wei": 10**18}
    monkeypatch.setattr(client, "status", lambda: dataclasses.replace(real(), **money))
    alerts, stop = Alerts(hook.url, "timp up", tmp_path / "alerts.json"), threading.Event()
    with proxy_for(client) as proxy, ThreadPoolExecutor(1) as pool:
        watching = pool.submit(cli._watch_wallet, client, alerts, proxy.failed_models, stop, **limits)
        try:
            assert call(proxy, "POST", "/v1/chat/completions", body)[0] == 200
            assert call(proxy, "POST", "/v1/chat/completions", {**body, "model": "PROMPTSECRET"})[0] == 404
            time.sleep(0.5)
            assert hook.got == []
            item.stop()
            assert call(proxy, "POST", "/v1/chat/completions", body)[0] in (404, 502)
            assert hook.wait(1, 60)[0] == f"timp up: No provider was found for model {alone.model}."
            item.start()
            assert hook.wait(2, 90)[1].startswith("timp up: Over: No provider")
            money["eth_balance_wei"] = 1
            assert "ETH for gas" in hook.wait(3)[2] and client.buyer_address in hook.got[2]
            money.update(usdc_balance_micro=0, eth_balance_wei=10**18)
            monkeypatch.setattr(client, "status", lambda: dataclasses.replace(real(), **money, total_remaining_micro_usdc=10**6))
            hook.wait(4)
            assert "Over" in hook.got[3], "money in open deposits counts"
            monkeypatch.setattr(client, "status", lambda: dataclasses.replace(real(), **money, total_remaining_micro_usdc=10**4))
            assert "only 0.01 USDC" in hook.wait(5)[4]
        finally:
            stop.set()
        watching.result(60)
    alerts.close()
    assert "SECRET" not in "".join(hook.got)


def test_restarted_proxy_does_not_call_a_problem_over_that_still_exists(hook: Webhook, tmp_path: Path) -> None:
    state, healthy = tmp_path / "alerts.json", threading.Event()
    state.write_text(json.dumps({k: [k, time.time(), True] for k in ("low_usdc", "no_provider ")}))

    def status() -> Any:
        if not healthy.is_set():
            raise OSError("node down")
        return SimpleNamespace(buyer_address="0x", usdc_balance_micro=10**9, total_remaining_micro_usdc=0, eth_balance_wei=10**18)

    client = SimpleNamespace(
        status=status, registry=None, config=SimpleNamespace(provider_urls=("https://a.example",)),
        discover_providers=lambda force_refresh: ["quote"] if healthy.is_set() else [],
    )  # fmt: skip
    alerts, stop, failed = Alerts(hook.url, "timp up", state), threading.Event(), set[str]()
    with ThreadPoolExecutor(1) as pool:
        watching = pool.submit(
            cli._watch_wallet, client, alerts, failed, stop, low_usdc=1, low_eth_wei=1, down_seconds=60, interval=0.05
        )
        try:
            time.sleep(1)
            assert hook.got == []
            healthy.set()
            assert sorted(hook.wait(2)) == ["timp up: Over: low_usdc", "timp up: Over: no_provider "]
        finally:
            stop.set()
        watching.result(10)
    alerts.close()


def test_proxy_owner_hears_about_a_node_that_is_down(hook: Webhook, tmp_path: Path) -> None:
    def status() -> Any:
        raise OSError("Max retries exceeded with url: /v2/SECRETKEY")

    client, stop = SimpleNamespace(status=status, registry=None), threading.Event()
    alerts = Alerts(hook.url, "timp up", tmp_path / "alerts.json")
    with ThreadPoolExecutor(1) as pool:
        watching = pool.submit(
            cli._watch_wallet, client, alerts, set(), stop, low_usdc=1, low_eth_wei=1, down_seconds=0.2, interval=0.05
        )
        try:
            assert "blockchain node does not answer" in hook.wait(1)[0]
        finally:
            stop.set()
        watching.result(10)
    alerts.close()
    assert "SECRET" not in "".join(hook.got)
