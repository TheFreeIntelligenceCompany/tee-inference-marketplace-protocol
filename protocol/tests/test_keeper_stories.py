"""Provider and keeper stories of spec/STORIES.md: outages, planned stops, restarts and new versions."""

from __future__ import annotations

from collections.abc import Iterator
import os
from pathlib import Path
import sys
import time
from typing import Any
from unittest import mock

import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "scripts"), str(PROTOCOL / "tests")]

from market_simulator import LocalMarket, local_market  # noqa: E402
from test_keeper_economics import _EconomicsHarness  # noqa: E402

from timp import client as client_module  # noqa: E402
from timp import keeper as keeper_module  # noqa: E402
from timp import provider as provider_module  # noqa: E402
from timp.keeper import KeeperConfig  # noqa: E402
from timp.provider import AdmissionJournal  # noqa: E402
from timp.wire import ChannelTerms  # noqa: E402

ASK = [{"role": "user", "content": "hello"}]


@pytest.fixture
def alone() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


def _chat(client: Any, market: LocalMarket, **options: Any) -> Any:
    return client.chat(market.model, ASK, max_tokens=16, **options)


def _advance(market: LocalMarket, seconds: int) -> None:
    market.w3.provider.make_request("evm_increaseTime", [seconds])
    market.w3.provider.make_request("evm_mine", [])


# --- A short outage loses nothing ----------------------------------------------------------------


def test_keeper_outage_of_an_hour_loses_nothing(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    charge = _chat(alone.buyer(), alone).charge_micro_usdc
    _advance(alone, 3_600)
    report = alone.settle(item)
    assert (report.settled_count, report.total_amount) == (1, charge)


def test_old_channel_is_replaced_at_half_of_its_life(alone: LocalMarket) -> None:
    item = alone.provider()
    assert item.register() == 0
    client = alone.buyer()
    first = _chat(client, alone).channel_id_hex
    assert _chat(client, alone).channel_id_hex == first
    with mock.patch.object(client_module.time, "time", return_value=time.time() + 3_700):
        assert client._find_usable_channel(alone.model, 1) is None
        # The first deposit can use up the budget. Then the older channel still gives an answer.
        budget = client.config.budget_micro_usdc
        object.__setattr__(client.config, "budget_micro_usdc", client._committed_budget() + 1)
        assert "0x" + client.ensure_channel(alone.model, 2, provider_url=item.url).channel_id.hex() == first
        object.__setattr__(client.config, "budget_micro_usdc", budget)
        assert "0x" + client.ensure_channel(alone.model, 2, provider_url=item.url).channel_id.hex() != first


def test_crash_does_not_block_a_deposit_until_the_authorization_ends(tmp_path: Path) -> None:
    path, channel, job = tmp_path / "jobs.db", b"\x01" * 32, b"\x02" * 32
    buyer = "0x" + "11" * 20
    terms = ChannelTerms(buyer, buyer, b"\x09" * 32, 2**40, (1, 1, 1, 1))
    crashed = AdmissionJournal(path)
    crashed.reserve(channel=channel, job=job, buyer=buyer, terms=terms, confirmed_deposit=100,
                    confirmed_spent=0, ceiling=100, valid_until=2**40)  # fmt: skip
    crashed.close()
    env = {"TIMP_JOURNAL_PATH": str(path), "TIMP_PROVIDER_ADDRESS": buyer}
    with mock.patch.dict(os.environ, env):
        journal = provider_module._build_service_from_env().journal
    summary = journal.channel_summary(channel)
    assert summary is not None and summary["reserved_ceiling"] == 0
    journal.close()


@pytest.mark.parametrize("rule", [{"min_batch_size": 3}, {"max_gas_cost_wei": 1}, {"min_batch_value_micro_usdc": 10**9}])
def test_hold_rules_end_long_before_the_deadline(rule: dict[str, int]) -> None:
    harness = _EconomicsHarness()
    keeper = harness.make_keeper(config=KeeperConfig(**rule))
    job, clock = harness.make_envelope(charge_micro_usdc=100, expires_in_sec=7_200), [0.0]
    with mock.patch.object(keeper, "_monotonic_now", side_effect=lambda: clock[0]):
        assert keeper.settle_once(envelopes=[job]).deferred_count == 1
        clock[0] = keeper_module.DEFAULT_HOLD_SECONDS - 1
        assert keeper.settle_once(envelopes=[job]).deferred_count == 1
        clock[0] = keeper_module.DEFAULT_HOLD_SECONDS
        assert keeper.settle_once(envelopes=[job]).settled_count == 1
