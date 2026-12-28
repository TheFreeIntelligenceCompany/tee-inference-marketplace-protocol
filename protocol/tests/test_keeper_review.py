"""What one provider, one bad node answer or one stuck transaction must not do to the keeper."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import errno
from http.server import ThreadingHTTPServer
from pathlib import Path
import socket
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any
from unittest import mock
from urllib.error import HTTPError
from urllib.request import urlopen

import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "scripts"), str(PROTOCOL / "tests")]

from market_simulator import LocalMarket, local_market  # noqa: E402
from test_keeper_economics import _EconomicsHarness  # noqa: E402
from test_keeper_service import _run, runner  # noqa: E402

from timp import gpu_verification  # noqa: E402
from timp import keeper as keeper_module  # noqa: E402
from timp.keeper import KeeperConfig, KeeperService, KeeperWatch, PendingTxIntent  # noqa: E402

URL = "http://127.0.0.1:9"


@pytest.fixture
def alone() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


class _Clock:
    """The monotonic clock of one keeper."""

    def __init__(self, keeper: Any) -> None:
        self.now = 1_000.0
        keeper._monotonic_now = lambda: self.now


def test_name_with_many_silent_addresses_costs_one_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    tried: list[Any] = []

    def silent(sock: socket.socket, address: Any) -> None:
        tried.append(address)
        time.sleep(sock.gettimeout() or 0.0)
        raise TimeoutError("timed out")

    answers = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"192.0.2.{i}", 443)) for i in range(1, 9)]
    lookup = socket.getaddrinfo

    def many(host: str, *args: Any, **kwargs: Any) -> Any:
        return answers if host == "provider.example" else lookup(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", many)
    monkeypatch.setattr(socket.socket, "connect", silent)
    keeper = _EconomicsHarness().make_keeper(max_poll_time_per_origin=0.5)
    for url in ("https://provider.example", "http://provider.example"):
        tried.clear()
        started = time.monotonic()
        with pytest.raises(OSError):
            keeper.poll_outbox(url)
        assert time.monotonic() - started < 1.5
        assert len(tried) <= 3


def test_contract_wallet_channel_costs_no_gas() -> None:
    h = _EconomicsHarness()
    job = h.make_envelope()
    terms, *rest = h.channels[job.channel]
    h.channels[job.channel] = ((*terms[:5], 1), *rest)  # AUTH_EIP1271
    report = h.make_keeper().settle_once(envelopes=[job])
    assert h.tx_hashes == []
    assert [item.reason for item in report.skipped] == ["local_invalid:unsupported_auth_mode"]


def test_reverted_job_is_tried_again_only_after_a_growing_wait() -> None:
    h = _EconomicsHarness()
    keeper = h.make_keeper()
    clock, job, sent = _Clock(keeper), h.make_envelope(), []

    def reverts(_fn: Any, _gas: int) -> dict[str, Any]:
        sent.append(clock.now)
        return {"transactionHash": b"\x01" * 32, "gasUsed": 100_000, "status": 0}

    keeper._broadcast_tx = reverts  # type: ignore[method-assign]
    for elapsed in (0, 1, 30, 61, 200, 362, 1_800, 1_863, 9_000, 12_601):
        clock.now = 1_000.0 + elapsed
        keeper.settle_once(envelopes=[job])
    # One minute, then five, then 25, then an hour: never dropped for good.
    assert [t - 1_000.0 for t in sent] == [0, 61, 362, 1_863, 9_000, 12_601]


def test_revert_of_a_job_that_another_keeper_paid_is_not_counted() -> None:
    h = _EconomicsHarness()
    keeper = h.make_keeper()
    job = h.make_envelope()

    def front_run(_fn: Any, _gas: int) -> dict[str, Any]:
        h.paid_jobs.add((job.channel, job.receipt.job))
        return {"transactionHash": b"\x01" * 32, "gasUsed": 100_000, "status": 0}

    keeper._broadcast_tx = front_run  # type: ignore[method-assign]
    keeper.settle_once(envelopes=[job])
    assert keeper.settle_once(envelopes=[job]).already_paid == [(job.channel, job.receipt.job)]


def test_refused_fee_query_does_not_raise_the_price() -> None:
    answers: list[Any] = [{"error": {"message": "rate limit exceeded"}}]

    class Node:
        def make_request(self, _method: str, _params: Any) -> Any:
            return answers[0]

    class Eth:
        @property
        def max_priority_fee(self) -> int:
            return 1_000_000_000  # What web3 makes up when the node refuses.

        def get_block(self, _ident: Any) -> dict[str, int]:
            return {"baseFeePerGas": 4_000_000}

    keeper = _EconomicsHarness().make_keeper()
    keeper.w3 = SimpleNamespace(eth=Eth(), provider=Node())  # type: ignore[assignment]
    assert keeper._build_fee_params()["maxPriorityFeePerGas"] == 10_000_000
    answers[0] = {"result": hex(2_000_000)}
    assert keeper._build_fee_params()["maxPriorityFeePerGas"] == 2_000_000
    answers[0] = {"error": {}}
    assert keeper._build_fee_params()["maxPriorityFeePerGas"] == 2_000_000, "the last good tip"
    # A node cannot push the tip over the limit, and a high tip does not stop settlement.
    answers[0] = {"result": hex(80 * 10**9)}
    assert keeper._build_fee_params()["maxPriorityFeePerGas"] == keeper.max_priority_fee_per_gas_wei == 500_000_000


def test_nonce_gap_is_filled_after_the_stuck_time(alone: LocalMarket, tmp_path: Path) -> None:
    item = alone.provider()
    assert item.register() == 0
    alone.buyer().chat(alone.model, [{"role": "user", "content": "hi"}], max_tokens=16)
    jobs = [keeper_module.envelope_from_dict(entry["envelope"]) for entry in item.service.journal.get_outbox()]
    account, _ = alone.wallet()
    keeper = keeper_module.KeeperService(
        alone.w3, alone.channel, private_key=account.key, confirmations=0,
        allow_any_origin_identity=True, tx_state_path=tmp_path / "tx.json", stuck_tx_replace_sec=300.0,
    )  # fmt: skip
    clock = _Clock(keeper)
    # As after a reorganization: the saved transaction is one number ahead of the chain.
    keeper._set_inflight_tx(
        PendingTxIntent(
            chain_id=alone.w3.eth.chain_id, sender=account.address,
            nonce=alone.w3.eth.get_transaction_count(account.address) + 1, calldata_hash="0x" + "00" * 32,
            tx_hashes=["0x" + "11" * 32], max_fee=10**9, max_priority_fee=10**6, broadcast_confirmed=True,
        )  # fmt: skip
    )
    assert keeper.settle_once(envelopes=jobs).settled_count == 0, "a lagging node is not yet a gap"
    clock.now += 299
    assert keeper.settle_once(envelopes=jobs).settled_count == 0
    clock.now += 2
    assert keeper.settle_once(envelopes=jobs).settled_count == 1
    assert not (tmp_path / "tx.json").exists()


@pytest.mark.parametrize("broken", ["contract state", "block"])
def test_unreadable_final_state_does_not_stop_settlement(broken: str) -> None:
    h = _EconomicsHarness()
    keeper, job = h.make_keeper(), h.make_envelope()
    if broken == "block":
        keeper._anchor_block = mock.Mock(side_effect=ValueError("missing trie node"))  # type: ignore[method-assign]
    else:
        read = h.contract.functions.paidJob

        def paid_job(*key: Any) -> Any:
            def call(block_identifier: Any = None) -> bool:
                if block_identifier is not None:
                    raise ValueError("missing trie node")
                return read(*key).call()

            return SimpleNamespace(call=call)

        h.contract.functions.paidJob = paid_job
    report = keeper.settle_once(envelopes=[job])
    assert len(h.tx_hashes) == 1 and report.settled_count == 1
    assert report.acknowledged == [], "not final, as far as the keeper knows"


def test_node_error_for_one_job_leaves_the_others() -> None:
    h = _EconomicsHarness()
    keeper = h.make_keeper()
    bad, good = h.make_envelope(), h.make_envelope()
    state = h.contract.functions.state

    def flaky(channel: bytes) -> Any:
        if channel == bad.channel:
            raise ValueError("internal error")
        return state(channel)

    h.contract.functions.state = flaky
    report = keeper.settle_once(envelopes=[bad, good])
    assert [(job.channel, job.job) for job in report.delivered] == [(good.channel, good.receipt.job)]
    assert report.node_errors == 1 and [item.reason for item in report.skipped] == ["node_error"]


def test_failure_of_one_provider_leaves_the_others() -> None:
    h = _EconomicsHarness()
    other = "http://127.0.0.1:10"
    jobs = {URL: h.make_envelope(), other: h.make_envelope()}
    keeper = h.make_keeper(provider_urls=list(jobs), allow_any_origin_identity=True)

    def page(url: str, **_options: Any) -> tuple[list[Any], bool, int, int]:
        return [jobs[url]], False, 1, 1

    real = keeper._verify_envelope_static_rules

    def rules(env: Any, channel: Any) -> str | None:
        if env is jobs[URL]:
            raise KeyError("unforeseen")
        return real(env, channel)

    keeper._poll_outbox_page = page  # type: ignore[method-assign]
    keeper._verify_envelope_static_rules = rules  # type: ignore[method-assign]
    with mock.patch.object(keeper, "ack_outbox_items", return_value=[]):
        report = keeper.settle_once()
    assert [job.provider_url for job in report.delivered] == [other]
    assert report.errors


def test_hung_cycle_is_reported_once(monkeypatch: pytest.MonkeyPatch) -> None:
    told: list[Any] = []
    alerts = SimpleNamespace(update=lambda problems, unknown=(): told.append(dict(problems)), open=list, kept=frozenset)
    watch = KeeperWatch(_EconomicsHarness().make_keeper(), alerts)  # type: ignore[arg-type]
    watch.check_stall()
    assert told == []
    later = time.monotonic() + keeper_module.CYCLE_STALL_SEC + 1
    monkeypatch.setattr(keeper_module.time, "monotonic", lambda: later)
    watch.check_stall()
    watch.check_stall()
    assert [list(problems) for problems in told] == [["failing"]]


def test_healthz_fails_when_no_cycle_ends() -> None:
    telemetry = runner._KeeperTelemetry(
        chain_id=1, contract_address="0x", keeper_address="0x", provider_urls=[URL], registry_url=None
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), runner._make_handler(telemetry))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def status() -> int:
        try:
            with urlopen(f"http://127.0.0.1:{server.server_port}/healthz", timeout=5) as answer:
                return answer.status
        except HTTPError as exc:
            return exc.code

    try:
        assert status() == 200
        telemetry.started_at -= 901
        assert status() == 503, "the first cycle never ended"
        telemetry.record_error(ValueError())
        assert status() == 200
        telemetry.last_cycle_at -= 901
        assert status() == 503
    finally:
        server.shutdown()
        server.server_close()


def test_word_draining_lifts_the_gas_rules_for_a_limited_time() -> None:
    h = _EconomicsHarness()
    keeper = h.make_keeper(config=KeeperConfig(min_batch_size=8))
    clock = _Clock(keeper)
    keeper._draining_origins.add(keeper._origin_key(URL))

    def reason() -> str | None:
        return keeper._evaluate_batch_economics(
            [(h.make_envelope(), URL)], channel_cache={}, batch_now=h.now, use_single_claim=True
        )

    assert reason() is None
    clock.now += 1_799
    assert reason() is None
    clock.now += 2
    assert reason() == "min_batch_size"
    clock.now += 6 * 3_600
    assert reason() is None


def _drain_case() -> tuple[KeeperService, _Clock, Callable[[], str | None]]:
    h = _EconomicsHarness()
    keeper = h.make_keeper(config=KeeperConfig(min_batch_size=8))
    clock = _Clock(keeper)

    def reason() -> str | None:
        return keeper._evaluate_batch_economics(
            [(h.make_envelope(), URL)], channel_cache={}, batch_now=h.now, use_single_claim=True
        )

    return keeper, clock, reason


def test_second_drain_of_a_provider_gets_the_rest_of_its_allowance() -> None:
    keeper, clock, reason = _drain_case()
    origin = keeper._origin_key(URL)
    keeper._saw_draining(origin, True)
    assert reason() is None
    clock.now += 300
    keeper._saw_draining(origin, False)  # It restarted.
    clock.now += 3_600
    keeper._saw_draining(origin, True)
    assert reason() is None
    clock.now += 1_499
    assert reason() is None
    clock.now += 2
    assert reason() == "min_batch_size"


def test_toggling_the_word_draining_gives_no_more_than_half_an_hour() -> None:
    keeper, clock, reason = _drain_case()
    origin, lifted = keeper._origin_key(URL), 0
    for _ in range(100):
        keeper._saw_draining(origin, True)
        lifted += reason() is None
        clock.now += 60
        keeper._saw_draining(origin, False)
        clock.now += 60
    assert lifted == 30


def test_a_failure_while_settling_is_logged_once_without_its_text(caplog: pytest.LogCaptureFixture) -> None:
    h = _EconomicsHarness()
    keeper = h.make_keeper()

    def full_disk(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(errno.ENOSPC, "https://node.example/secret-api-key")

    keeper._submit_batch = full_disk  # type: ignore[method-assign]
    for _ in range(3):
        assert keeper.settle_once(envelopes=[h.make_envelope()]).node_errors == 1
    errors = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert len(errors) == 1 and "OSError ENOSPC in _settle_pass, line " in errors[0]
    assert "secret" not in caplog.text


def test_daily_gas_limit_of_a_provider_survives_a_restart(tmp_path: Path) -> None:
    h = _EconomicsHarness()
    options: dict[str, Any] = {"max_gas_per_provider_per_day": 200_000, "tx_state_path": tmp_path / "tx.json"}

    def settle() -> list[str]:
        keeper = h.make_keeper(**options)
        keeper._broadcast_tx = lambda _fn, _gas: {  # type: ignore[method-assign]
            "transactionHash": b"\x01" * 32, "gasUsed": 150_000, "status": 1, "blockNumber": 1, "blockHash": b"",
        }  # fmt: skip
        return [item.reason for item in keeper.settle_once(envelopes=[h.make_envelope()]).skipped]

    assert settle() == []
    assert settle() == ["provider_gas_budget_exceeded"]
    with mock.patch.object(keeper_module.time, "time", return_value=time.time() + 86_400):
        assert settle() == []


def test_nvidia_verifier_gets_no_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def run(_command: Any, **options: Any) -> Any:
        seen.update(options["env"] if options.get("env") is not None else dict(gpu_verification.os.environ))
        return SimpleNamespace(returncode=1, stdout="")

    for name in ("TIMP_KEEPER_PRIVATE_KEY", "TIMP_RPC_URL", "TIMP_ALERT_WEBHOOK_URL"):
        monkeypatch.setenv(name, "secret")
    monkeypatch.setattr(gpu_verification.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="rejected"):
        gpu_verification._appraise_with_nvattest([], b"\x00" * 32, "true")
    assert "PATH" in seen and "secret" not in seen.values()


def test_container_reads_its_key_from_a_file_and_takes_confirmations(
    alone: LocalMarket, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    built: list[keeper_module.KeeperService] = []

    def keep(**options: Any) -> keeper_module.KeeperService:
        built.append(keeper_module.KeeperService(**options))
        return built[-1]

    monkeypatch.setattr(runner, "KeeperService", keep)
    account, key_file = alone.wallet()
    for confirmations, expected in (("", 15), ("3", 3), ("finalized", None)):
        code = _run(
            monkeypatch, alone, tmp_path / "state", [],
            lambda until: until(lambda status: status["metrics"]["cycles_total"] > 0),
            TIMP_KEEPER_PRIVATE_KEY="", TIMP_KEEPER_PRIVATE_KEY_FILE=str(key_file), TIMP_CONFIRMATIONS=confirmations,
            TIMP_PROVIDER_URL=URL, TIMP_OUTBOX_TOKEN="token", TIMP_ALLOW_UNSAFE_DEFAULTS="1",
        )  # fmt: skip
        assert code == 0 and built[-1].sender == account.address and built[-1].confirmations == expected
