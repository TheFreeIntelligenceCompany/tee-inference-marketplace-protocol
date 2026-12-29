"""Story O8: approval of broken provider software ends without a new client."""

from __future__ import annotations

from collections.abc import Iterator
import json
import math
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest
from web3.exceptions import Web3Exception

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "scripts"), str(PROTOCOL / "tests")]

from market_simulator import LocalMarket, Provider, local_market  # noqa: E402
from test_keeper_stories import _by_policy, _keeper  # noqa: E402

from timp import market as market_module  # noqa: E402
from timp.client import TimpClient  # noqa: E402
from timp.market import MAX_BLOCKLIST_AGE, MarketPolicy, MarketRegistry, epoch_nonces  # noqa: E402
from timp.wire import MAX_BLOCK_AGE  # noqa: E402

ASK = [{"role": "user", "content": "hello"}]
NEW = ("services:", "# version 2\nservices:")


@pytest.fixture
def alone() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


def approve_two_versions(market: LocalMarket) -> None:
    old = market.policy_data["models"][market.model]
    new = {**old, "compose": old["compose"].replace(*NEW)}
    market.policy_data["models"] = {market.model: [new, old]}
    market.policy = MarketPolicy(market.policy_data)
    market.policy_file.write_text(json.dumps(market.policy_data), "utf-8")


def software_of(market: LocalMarket, item: Provider) -> bytes:
    terms = market.policy.check_machine(item.url, epoch_nonces(market.w3)[0])
    (found,) = [i for i in terms.approvals if market.policy.approvals[i].startswith(market.model)]
    return found


def block(market: LocalMarket, *ids: bytes) -> None:
    sent = market.blocklist.functions.blockSoftware(list(ids)).transact({"from": market.owner})
    assert market.w3.eth.wait_for_transaction_receipt(sent)["status"] == 1


def a_minute_later(client: TimpClient) -> None:
    client.registry._blocklist_next = 0.0


def prompts_to(item: Provider, monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    reached: list[Any] = []
    real = item.service.handle_infer
    monkeypatch.setattr(item.service, "handle_infer", lambda *a, **k: (reached.append(a), real(*a, **k))[1])
    return reached


def money(market: LocalMarket, client: TimpClient) -> int:
    return int(market.usdc.functions.balanceOf(client.buyer_address).call())


def test_running_client_leaves_blocked_software_and_uses_the_other_version(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch
) -> None:
    approve_two_versions(alone)
    broken = alone.provider((200_000, 40_000, 800_000, 800_000))
    good = alone.provider(compose_edit=NEW)
    assert broken.register() == 0 and good.register() == 0
    client = alone.buyer()
    assert client.chat(alone.model, ASK, max_tokens=16).provider_url == broken.url
    block(alone, software_of(alone, broken))
    a_minute_later(client)
    reached = prompts_to(broken, monkeypatch)
    # The channel with the blocked machine is open, funded and cheaper.
    assert client.chat(alone.model, ASK, max_tokens=16).provider_url == good.url
    before = money(alone, client)
    with pytest.raises(ValueError, match="has blocked what this machine runs"):
        client.chat(alone.model, ASK, max_tokens=16, provider_url=broken.url)
    assert reached == [] and money(alone, client) == before


@pytest.mark.parametrize("part", ["software", "platform"])
def test_new_client_pays_nothing_to_blocked_software(alone: LocalMarket, part: str) -> None:
    item = alone.provider()
    assert item.register() == 0
    software = software_of(alone, item)
    (platform,) = [i for i in alone.policy.approvals if i != software]
    block(alone, software if part == "software" else platform)
    client = alone.buyer()
    before = money(alone, client)
    with pytest.raises(Exception, match="has blocked what this machine runs"):
        client.chat(alone.model, ASK, max_tokens=16)
    assert money(alone, client) == before
    assert client.registry.history.get(item.url)[1] == 0, "blocked software is not a failure of the machine"


@pytest.mark.parametrize("moment", ["before the deposit", "after the deposit"])
def test_software_blocked_during_a_request_moves_it_to_another_provider(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch, moment: str
) -> None:
    approve_two_versions(alone)
    broken = alone.provider((200_000, 40_000, 800_000, 800_000))
    good = alone.provider(compose_edit=NEW)
    assert broken.register() == 0 and good.register() == 0
    software, client, reached = software_of(alone, broken), alone.buyer(), prompts_to(broken, monkeypatch)
    late: list[int] = []

    def block_once() -> None:
        if not late:
            late.append(1)
            block(alone, software)
            a_minute_later(client)

    if moment == "before the deposit":
        real_limit = client._check_daily_limit  # The last step before the deposit.
        monkeypatch.setattr(client, "_check_daily_limit", lambda amount: (block_once(), real_limit(amount))[1])
    else:
        real = client.ensure_channel
        monkeypatch.setattr(client, "ensure_channel", lambda *a, **k: (real(*a, **k), block_once())[0])
    assert client.chat(alone.model, ASK, max_tokens=16).provider_url == good.url
    paid = [c.provider_url for c in client._wallet.list_channels(active_only=False)]
    assert late and reached == [] and paid.count(broken.url) == (moment == "after the deposit")
    for name in (broken.url, f"payee:{broken.account.address}"):
        assert client.registry.history.get(name)[1] == 0, "the provider is not at fault"


def test_channel_is_not_opened_directly_with_blocked_software(alone: LocalMarket) -> None:
    item, client = alone.provider(), alone.buyer()
    assert item.register() == 0
    assert client.registry.select_providers(alone.model)
    block(alone, software_of(alone, item))
    a_minute_later(client)
    with pytest.raises(ValueError, match="has blocked what this machine runs"):
        client.ensure_channel(alone.model, 1_000, provider_url=item.url)
    assert client._wallet.list_channels(active_only=False) == []


def test_hanging_node_delays_a_request_only_briefly(alone: LocalMarket) -> None:
    provider = alone.buyer().registry._impatient.provider
    assert provider.get_request_kwargs()["timeout"] == 5.0 and provider.exception_retry_configuration is None


@pytest.mark.parametrize("blocked", [False, True])
def test_retry_by_a_new_program_checks_the_machine_again(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch, blocked: bool
) -> None:
    """The wallet file names the machine of an unfinished request, but not the software that it runs."""
    item = alone.provider()
    assert item.register() == 0
    software, first = software_of(alone, item), alone.buyer()
    with monkeypatch.context() as patch:
        patch.setattr("timp.client.default_provider_infer", lambda *a, **k: (_ for _ in ()).throw(OSError("lost")))
        with pytest.raises(Exception, match="lost"):
            first.chat(alone.model, ASK, max_tokens=16, idempotency_key="same")
    first.close()
    if blocked:
        block(alone, software)
    reached = prompts_to(item, monkeypatch)
    second = TimpClient(first.config)
    alone.clients.append(second)
    if blocked:
        with pytest.raises(Exception, match="has blocked what this machine runs"):
            second.chat(alone.model, ASK, max_tokens=16, idempotency_key="same")
    else:
        assert second.chat(alone.model, ASK, max_tokens=16, idempotency_key="same").provider_url == item.url
    assert len(reached) == (0 if blocked else 1)


def test_unreadable_blocklist_stops_requests_only_after_some_minutes(
    alone: LocalMarket, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    client.chat(alone.model, ASK, max_tokens=16)
    registry, asked = client.registry, []

    def down(*_args: Any) -> None:
        asked.append(1)
        raise OSError("https://node.example/v2/SECRET")

    with monkeypatch.context() as patch:
        patch.setattr("timp.market.read_blocked", down)
        a_minute_later(client)
        for _ in range(2):
            client.chat(alone.model, ASK, max_tokens=16)
        assert len(asked) == 1, "a failing node is asked once a minute"
        registry._blocklist_read -= MAX_BLOCKLIST_AGE + 1
        reached = prompts_to(item, monkeypatch)
        with pytest.raises(Exception, match="cannot read the software blocklist") as caught:
            client.chat(alone.model, ASK, max_tokens=16)
    assert reached == [] and "SECRET" not in caplog.text + str(caught.value)
    assert registry.history.get(item.url)[1] == 0, "the provider is not at fault"
    assert client.chat(alone.model, ASK, max_tokens=16).provider_url == item.url, "works again with the node"


def test_policy_with_a_wrong_blocklist_address_pays_nothing(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    alone.policy_file.write_text(json.dumps({**alone.policy_data, "blocklist": "0x" + "11" * 20}), "utf-8")
    client = alone.buyer()
    before = money(alone, client)
    with pytest.raises(Exception, match="cannot read the software blocklist"):
        client.chat(alone.model, ASK, max_tokens=16)
    assert money(alone, client) == before


def test_provider_with_blocked_software_is_told_and_still_paid(
    alone: LocalMarket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    item, client = alone.provider(), alone.buyer()
    assert item.register() == 0
    charge = client.chat(alone.model, ASK, max_tokens=16).charge_micro_usdc
    policy = ("--policy", str(alone.policy_file))
    software = "0x" + software_of(alone, item).hex()
    capsys.readouterr()

    assert alone.cli("software", *policy) == 0
    assert f"{software}\tapproved\t{alone.model}, version 1" in capsys.readouterr().out
    assert alone.cli("software", *policy, "--block", "0x" + "00" * 32) == 1
    assert "approves nothing with the ID" in capsys.readouterr().err
    assert alone.cli("software", *policy, "--block", software) == 0
    lines = dict(line.split(": ", 1) for line in capsys.readouterr().out.splitlines() if ": " in line)
    alone.w3.eth.wait_for_transaction_receipt(
        alone.w3.eth.send_transaction({"from": alone.owner, "to": lines["To"], "data": lines["Data"]})
    )
    assert alone.cli("software", *policy) == 0
    assert f"{software}\tBLOCKED" in capsys.readouterr().out

    assert alone.cli("check", item.url, *policy) == 1
    assert "buyers no longer use this machine" in capsys.readouterr().err
    config = tmp_path / "keeper.json"
    config.write_text(_by_policy(alone, item))
    keeper, settled = _keeper(alone, config), 0
    for _ in range(40):
        settled += keeper.settle_once().total_amount
        if settled:
            break
    assert settled == charge
    alone.w3.provider.make_request("evm_mine", [])  # The payment is confirmed, and the next cycle tells the machine.
    keeper.settle_once()
    assert item.cli("drain", item.url, "--wait", *policy) == 0


def test_mainnet_policy_needs_a_blocklist(alone: LocalMarket) -> None:
    gpu = {"hwmodel": "a", "driver_version": "b", "vbios_version": "c"}
    data = {**alone.policy_data, "chain_id": 8453, "allow_private_hosts": False, "gpus": [gpu]}
    MarketPolicy(data)
    del data["blocklist"]
    with pytest.raises(ValueError, match="must name a blocklist"):
        MarketPolicy(data)


@pytest.mark.parametrize("chain_id, stops", [(8453, True), (84532, True), (31337, False)])
def test_a_stopped_chain_does_not_look_healthy(chain_id: int, stops: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without Anvil: the node answers, but its newest block is old."""
    newest = [time.time()]
    registry = object.__new__(MarketRegistry)
    registry.policy = SimpleNamespace(chain_id=chain_id, blocklist="0x" + "11" * 20, approvals={b"a": "model, version 1"})
    registry._impatient = SimpleNamespace(eth=SimpleNamespace(get_block=lambda _: {"number": 1, "timestamp": newest[0]}))
    registry._blocklist_lock = threading.Lock()
    registry._blocklist_read = registry._blocklist_next = -math.inf
    registry._blocked = frozenset()
    monkeypatch.setattr(market_module, "read_blocked", lambda *_: frozenset({b"a"}))
    assert registry.read_blocklist() == {b"a"}
    newest[0] -= MAX_BLOCK_AGE + 60
    registry._blocklist_read = registry._blocklist_next = -math.inf
    registry._blocked = frozenset()
    if stops:
        with pytest.raises(Web3Exception, match="stopped, or this computer's clock is wrong.*nothing was sent"):
            registry.read_blocklist()
        assert registry._blocked == {b"a"}, "what was seen as blocked still counts"
        # Within some minutes of the last good read, the old answer still serves.
        registry._blocklist_read = before = time.time() - 120
        assert registry.read_blocklist() == {b"a"}
        assert registry._blocklist_read == before, "a stale read does not renew the time of the last good one"
    else:
        assert registry.read_blocklist() == {b"a"}


def test_blocklist_is_read_at_the_block_whose_age_is_checked() -> None:
    """Behind a load balancer, the list can come from a stopped node and the time from a healthy one."""

    def are_blocked(_ids: list[bytes]) -> SimpleNamespace:
        def call(block_identifier: object = None) -> list[bool]:
            if block_identifier is None:
                return [False]  # The stopped node answers for its own newest block.
            raise ValueError("header not found")  # It does not know the block of the healthy one.

        return SimpleNamespace(call=call)

    contract = SimpleNamespace(functions=SimpleNamespace(areBlocked=are_blocked))
    registry = object.__new__(MarketRegistry)
    registry.policy = SimpleNamespace(chain_id=8453, blocklist="0x" + "11" * 20, approvals={b"a": "model, version 1"})
    registry._impatient = SimpleNamespace(
        eth=SimpleNamespace(get_block=lambda _: {"number": 100, "timestamp": time.time()}, contract=lambda **_: contract)
    )
    registry._blocklist_lock = threading.Lock()
    registry._blocklist_read = registry._blocklist_next = -math.inf
    registry._blocked = frozenset()
    with pytest.raises(Web3Exception, match="nothing was sent"):
        registry.read_blocklist()


@pytest.mark.parametrize("lost, code", [(0, 0), (2, 1)])
def test_earnings_exits_with_1_after_a_loss(
    lost: int, code: int, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state = {"running_requests": 0, "unsettled_jobs": 0, "unsettled_micro_usdc": 0, "lost_jobs": lost,
             "lost_micro_usdc": lost}  # fmt: skip
    monkeypatch.setattr(market_module, "_ask_machine", lambda *_a, **_k: state)
    monkeypatch.setattr(market_module, "_owner_signature", lambda *_: "0x")
    terms = SimpleNamespace(meter="m", tls_spki="s", provider="p")
    channels = SimpleNamespace(functions=SimpleNamespace(credit=lambda _: SimpleNamespace(call=lambda: 0)))
    assert market_module._earnings(None, None, "url", terms, "key", channels) == code  # type: ignore[arg-type]
    assert ("lost since the machine started" in capsys.readouterr().out) == bool(lost)
