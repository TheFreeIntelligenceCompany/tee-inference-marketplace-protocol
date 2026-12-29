"""A provider that does not confirm cannot slow down the keeper for the others."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from test_keeper_books import _Chain
from timp.keeper import KeeperService

A = "http://a.example"


class _Answer(io.BytesIO):
    status = 200


def _serve(keeper: KeeperService, asked: list[int], confirm: bool) -> None:
    def open_http(request: Any, **_kwargs: Any) -> _Answer:
        items = json.loads(request.data)["items"]
        asked.append(len(items))
        results = [{**item, "status": "settled"} for item in items] if confirm else []
        return _Answer(json.dumps({"results": results}).encode())

    keeper._open_http = open_http  # type: ignore[method-assign]


def test_acknowledgements_go_in_small_requests_and_are_tried_once(tmp_path: Path) -> None:
    chain = _Chain()
    keeper = chain.keeper(tmp_path, confirmations=30)
    asked: list[int] = []
    _serve(keeper, asked, confirm=False)
    jobs = [(bytes([n]) * 32, b"j" * 32) for n in range(120)]
    assert keeper.ack_outbox_items(A, jobs) == [] and asked == [50, 50, 20]

    asked.clear()
    job = chain.make_envelope()
    assert keeper.settle_envelopes([job], provider_url=A).settled_count == 1
    chain.block_num += 31
    keeper.reconcile_pending()
    keeper.reconcile_pending()
    assert asked == [1] and not keeper._pending_acks

    # The provider still lists the job, so it hears of it again, now at the keeper's depth.
    _serve(keeper, asked, confirm=True)
    report = keeper.settle_envelopes([job], provider_url=A)
    assert report.acknowledged == [(job.channel, job.receipt.job)] and asked == [1, 1]
    assert chain.sends == 1


def test_a_silent_provider_costs_one_request_in_a_cycle(tmp_path: Path) -> None:
    keeper = _Chain().keeper(tmp_path)
    asked: list[int] = []

    def silent(request: Any, **_kwargs: Any) -> Any:
        asked.append(1)
        raise TimeoutError

    keeper._open_http = silent  # type: ignore[method-assign]
    jobs = [(bytes([n]) * 32, b"j" * 32) for n in range(120)]
    assert keeper.ack_outbox_items(A, jobs) == keeper.ack_outbox_items(A, jobs) == [] and asked == [1]
