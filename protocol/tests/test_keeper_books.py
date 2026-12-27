"""The keeper's settings, ledger, gas count and limits. Runs on the in-memory chain: no node and no process."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import time
import sys
from typing import Any
from unittest import mock

from eth_utils import keccak
import pytest
from web3.exceptions import TimeExhausted, TransactionNotFound

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "tests"), str(PROTOCOL / "keeper")]

import runner  # noqa: E402
from test_keeper_economics import _EconomicsHarness  # noqa: E402

from coincurve import PrivateKey as SigningKey  # noqa: E402
from eth_account import Account  # noqa: E402

from timp import keeper as keeper_module  # noqa: E402
from timp.keeper import KeeperService, KeeperWatch, ProvidersConfig, SettlementReport  # noqa: E402
from timp.wire import address_from_privkey  # noqa: E402

A, B = "http://127.0.0.1:9", "http://127.0.0.1:10"
KEY = b"\x07" * 32
PRICE = 3


class _Crash(BaseException):
    """The process ends here."""


class _Chain(_EconomicsHarness):
    """The harness with signed transactions, receipts, nonces and a `paidJob` that knows blocks."""

    def __init__(self) -> None:
        super().__init__()
        self.keeper_sender = address_from_privkey(SigningKey(KEY))
        self.receipts: dict[bytes, dict[str, Any]] = {}
        self.paid_at: dict[tuple[bytes, bytes], int] = {}
        self.nonce, self.gas, self.sends = 0, 100_001, 0
        self.fail: str | None = None  # "before" or "after" the node takes the next transaction; or "slow".
        built: list[Any] = []
        chain, eth, functions = self, self.w3.eth, self.contract.functions
        claim, settle_many = functions.claim, functions.settleMany

        def signable(fn: Any, data: bytes) -> Any:
            fn._encode_transaction_data = lambda: "0x" + data.hex()

            def build(params: dict[str, Any]) -> dict[str, Any]:
                built.append(fn)
                return {**params, "to": "0x" + "44" * 20, "value": 0, "data": "0x" + data.hex()}

            fn.build_transaction = build
            return fn

        functions.claim = lambda *args: signable(claim(*args), args[0] + args[4][0])
        functions.settleMany = lambda entries: signable(
            settle_many(entries), b"".join(e[0] + e[4][0] for e in entries)
        )

        def paid_job(ch: bytes, job: bytes) -> Any:
            class Call:
                @staticmethod
                def call(block_identifier: Any = None) -> bool:
                    block = chain.block_num if block_identifier is None else block_identifier
                    return chain.paid_at.get((ch, job), 10**9) <= block

            return Call()

        functions.paidJob = paid_job

        def send(raw: bytes) -> bytes:
            if chain.fail == "before":
                chain.fail = None
                raise _Crash
            tx = keccak(raw)
            mock_hash = built[-1].transact()
            logs = chain.delivered_by_tx[tx] = chain.delivered_by_tx.pop(mock_hash)
            for log in logs:
                chain.paid_at[log["args"]["channel"], log["args"]["job"]] = chain.block_num
            chain.sends += 1
            chain.nonce += 1
            chain.receipts[tx] = {
                "transactionHash": tx, "gasUsed": chain.gas, "effectiveGasPrice": PRICE, "l1Fee": "0x5",
                "status": 1, "blockNumber": chain.block_num, "blockHash": chain.block_hash, "logs": [],
            }  # fmt: skip
            if chain.fail == "after":
                chain.fail = None
                raise _Crash
            return tx

        def receipt(tx: bytes) -> dict[str, Any]:
            if tx not in chain.receipts or chain.fail == "slow":
                raise TransactionNotFound("not found")
            return chain.receipts[tx]

        def wait(tx: bytes, timeout: float = 0) -> dict[str, Any]:
            if chain.fail == "slow":
                raise TimeExhausted
            return chain.receipts[tx]

        head = eth.get_block
        eth.get_block = lambda ident="latest": {**head(), **({"number": ident} if isinstance(ident, int) else {})}
        eth.account = Account
        eth.send_raw_transaction = send
        eth.get_transaction_receipt = receipt
        eth.wait_for_transaction_receipt = wait
        eth.get_transaction_count = lambda _sender, _block="latest": chain.nonce
        eth.get_transaction = receipt

    def keeper(self, state: Path, **options: Any) -> KeeperService:
        options = {"confirmations": 0, "allow_any_origin_identity": True, "max_fee_bumps": 0, **options}
        return KeeperService(
            self.w3, self.contract, private_key=KEY, tx_state_path=state / "tx.json",
            unconfirmed_intent_grace_sec=0, **options,
        )  # type: ignore[arg-type]  # fmt: skip


def _lines(state: Path) -> list[dict[str, Any]]:
    path = state / "tx.json.ledger.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def _gas(state: Path) -> int:
    return sum(json.loads((state / "tx.json.gas.json").read_text())["used"].values())


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(KeeperService, "ack_outbox_items", lambda self, url, items: [(i[0], i[1]) for i in items])


# --- TEST-022, TEST-063: the ledger and the gas count --------------------------------------------


def test_ledger_adds_up(tmp_path: Path) -> None:
    chain = _Chain()
    keeper = chain.keeper(tmp_path)
    jobs = [chain.make_envelope(charge_micro_usdc=n) for n in (100, 200, 300, 400)]
    for url, batch in ((A, jobs[:2]), (B, jobs[2:3]), (A, jobs[3:])):
        keeper.settle_envelopes(batch, provider_url=url.replace("//", "//user:secret@") + "/?token=x")
    lines = _lines(tmp_path)
    assert chain.sends == 3 and sorted(x["amount_micro_usdc"] for x in lines) == [100, 200, 300, 400]
    assert sum(x["gas_cost_wei"] for x in lines) == 3 * (chain.gas * PRICE + 5)
    assert lines[0]["gas_cost_wei"] - lines[1]["gas_cost_wei"] == (chain.gas * PRICE + 5) % 2
    assert {x["provider"] for x in lines} == {A + "/", B + "/"}
    assert all(x["payee"] == chain.provider_addr and x["time"] == chain.now for x in lines)
    assert (tmp_path / "tx.json.ledger.jsonl").stat().st_mode & 0o777 == 0o600
    assert not (tmp_path / "tx.json").exists()


@pytest.mark.parametrize("point", ["before send", "after send", "gas count", "ledger", "state", "half a line"])
def test_crash_leaves_each_job_and_its_gas_once(point: str, tmp_path: Path) -> None:
    chain = _Chain()
    jobs = [chain.make_envelope() for _ in range(2)]
    append = KeeperService._append_ledger

    def after_append(path: Path, rows: Any) -> None:
        append(path, rows)
        if point == "half a line":
            path.write_bytes(path.read_bytes()[:-20])
        raise _Crash

    crash: Any = mock.patch.object(KeeperService, "_close_book", side_effect=_Crash)
    if point in ("before send", "after send"):
        chain.fail = point.split()[0]
        crash = mock.patch.object(chain, "block_num", chain.block_num)
    elif point == "gas count":
        crash = mock.patch.object(keeper_module._DailyGas, "add", side_effect=_Crash)
    elif point == "ledger":
        crash = mock.patch.object(KeeperService, "_append_ledger", side_effect=_Crash)
    elif point in ("state", "half a line"):
        crash = mock.patch.object(KeeperService, "_append_ledger", staticmethod(after_append))
    with crash, pytest.raises(_Crash):
        chain.keeper(tmp_path).settle_envelopes(jobs, provider_url=A)

    restarted = chain.keeper(tmp_path)
    restarted.settle_envelopes(jobs, provider_url=A)
    restarted.settle_envelopes(jobs, provider_url=A)
    assert chain.sends == 1
    assert sorted(x["job"] for x in _lines(tmp_path)) == sorted("0x" + j.receipt.job.hex() for j in jobs)
    assert sum(x["gas_cost_wei"] for x in _lines(tmp_path)) == chain.gas * PRICE + 5
    assert _gas(tmp_path) == chain.gas
    assert not (tmp_path / "tx.json").exists()


def test_late_receipt_is_counted_without_a_new_send(tmp_path: Path) -> None:
    chain = _Chain()
    keeper, job = chain.keeper(tmp_path), chain.make_envelope()
    chain.fail = "slow"
    keeper.settle_envelopes([job], provider_url=A)
    assert _lines(tmp_path) == []
    chain.fail = None
    keeper.settle_once()  # No provider at all: the saved transaction is still looked for.
    keeper.settle_once()
    assert chain.sends == 1 and len(_lines(tmp_path)) == 1 and _gas(tmp_path) == chain.gas


def test_reverted_transaction_costs_a_line_without_a_job(tmp_path: Path) -> None:
    chain = _Chain()
    keeper, job = chain.keeper(tmp_path), chain.make_envelope()
    chain.fail = "slow"
    keeper.settle_envelopes([job], provider_url=A)
    for receipt in chain.receipts.values():
        receipt["status"] = 0
    chain.fail = None
    keeper.settle_once()
    assert [(x["job"], x["provider"], x["gas_cost_wei"]) for x in _lines(tmp_path)] == [
        (None, A, chain.gas * PRICE + 5)
    ]


def test_state_file_of_the_earlier_format_loads(tmp_path: Path) -> None:
    chain = _Chain()
    old = {
        "chain_id": 31337, "sender": chain.keeper_sender, "nonce": 0, "calldata_hash": "0x" + "00" * 32,
        "tx_hashes": ["0x" + "11" * 32], "max_fee": 1, "max_priority_fee": 1, "bump_count": 0,
    }  # fmt: skip
    (tmp_path / "tx.json").write_text(json.dumps(old))
    assert chain.keeper(tmp_path)._inflight_tx.nonce == 0  # type: ignore[union-attr]


def test_no_ledger_for_an_ephemeral_state(tmp_path: Path) -> None:
    chain = _Chain()
    chain.keeper(tmp_path, ledger=False).settle_envelopes([chain.make_envelope()], provider_url=A)
    assert chain.sends == 1 and not (tmp_path / "tx.json.ledger.jsonl").exists()


# --- TEST-062, TEST-074 --------------------------------------------------------------------------


def test_machine_hears_of_a_payment_only_at_the_keepers_depth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    chain = _Chain()
    told: list[int] = []
    monkeypatch.setattr(
        KeeperService, "ack_outbox_items",
        lambda self, url, items: told.append(len(_lines(tmp_path))) or [(i[0], i[1]) for i in items],
    )  # fmt: skip
    keeper, job = chain.keeper(tmp_path, confirmations=30), chain.make_envelope()
    assert keeper.settle_envelopes([job], provider_url=A).settled_count == 1
    for _ in range(2):  # Also a restarted keeper, as with --once.
        chain.block_num += 14
        keeper = chain.keeper(tmp_path, confirmations=30)
        assert keeper.settle_envelopes([job], provider_url=A).acknowledged == []
    assert told == [] and _lines(tmp_path) == [] and _gas(tmp_path) == chain.gas
    chain.block_num += 2
    report = chain.keeper(tmp_path, confirmations=30).settle_envelopes([job], provider_url=A)
    assert report.acknowledged and told == [1], "the line is written before the machine is told"


def test_unreadable_old_state_leaves_the_skipped_job_for_later(tmp_path: Path) -> None:
    chain = _Chain()
    keeper, paid, skipped = chain.keeper(tmp_path), *(
        chain.make_envelope() for _ in range(2)
    )
    read = chain.contract.functions.paidJob

    def pruned(*key: Any) -> Any:
        def call(block_identifier: Any = None) -> bool:
            if block_identifier is not None:
                raise ValueError("missing trie node")
            return read(*key).call()

        return mock.Mock(call=call)

    chain.contract.functions.paidJob = pruned
    delivered = {"args": {"channel": paid.channel, "job": paid.receipt.job, "amount": 1, "packageHash": b""}}
    left = {"args": {"channel": skipped.channel, "job": skipped.receipt.job, "index": 1, "reason": b""}}
    chain.contract.events.Delivered = lambda: mock.Mock(process_receipt=lambda *_a, **_k: [delivered])
    chain.contract.events.Skipped = lambda: mock.Mock(process_receipt=lambda *_a, **_k: [left])
    report = SettlementReport()
    with mock.patch.object(keeper, "_try_direct_claim") as again:
        keeper._parse_receipt_logs(
            {"blockNumber": 1, "blockHash": b""}, b"\x01" * 32, {}, {(skipped.channel, skipped.receipt.job): skipped},
            report, {},
        )  # fmt: skip
    assert report.settled_count == 1 and again.call_args.args[0] is skipped


# --- TEST-064, TEST-024, TEST-025 ----------------------------------------------------------------


def test_daily_limit_settles_the_job_that_ends_first(tmp_path: Path) -> None:
    chain = _Chain()
    keeper = chain.keeper(tmp_path, max_gas_per_provider_per_day=250_000)
    later, sooner = chain.make_envelope(expires_in_sec=3_000), chain.make_envelope(expires_in_sec=2_000)
    report = keeper.settle_envelopes([later, sooner], provider_url=A)
    assert [(j.channel, j.job) for j in report.delivered] == [(sooner.channel, sooner.receipt.job)]
    assert [s.reason for s in report.skipped] == ["provider_gas_budget_exceeded"]


def test_job_below_the_minimum_is_never_sent(tmp_path: Path) -> None:
    chain = _Chain()
    keeper = chain.keeper(tmp_path)
    keeper.set_providers(ProvidersConfig([A], {}, {}, {}, {}, {A: (500, None)}))
    watch = KeeperWatch(keeper)
    small = chain.make_envelope(charge_micro_usdc=499, expires_in_sec=200)
    large = chain.make_envelope(charge_micro_usdc=500, expires_in_sec=200)
    report = keeper.settle_envelopes([small, large], provider_url=A)
    assert [j.job for j in report.delivered] == [large.receipt.job]
    assert report.refused == [(small.channel, small.receipt.job)] and keeper.refused_total == 1
    assert watch._watch_jobs(report, {A: A}, chain.now) == {}
    watch._observe(report)
    assert watch.providers[0]["jobs_refused"] == 1 and f"deadline {A}" not in watch.problems


def test_own_daily_limit_works_without_the_global_one(tmp_path: Path) -> None:
    chain = _Chain()
    keeper = chain.keeper(tmp_path)
    keeper.set_providers(ProvidersConfig([A], {}, {}, {}, {}, {A: (0, 1)}))
    report = keeper.settle_envelopes([chain.make_envelope()], provider_url=A)
    assert [s.reason for s in report.skipped] == ["provider_gas_budget_exceeded"] and chain.sends == 0


@pytest.mark.parametrize("once", [True, False])
def test_single_run_does_not_wait_for_a_larger_batch(
    once: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    chain = _Chain()
    job = chain.make_envelope()

    def build(_w3: Any, _contract: Any, **options: Any) -> KeeperService:
        keeper = chain.keeper(tmp_path, config=options["config"])
        keeper.settle_once = lambda: keeper.settle_envelopes([job], provider_url=A)  # type: ignore[method-assign]
        keeper.run_forever = lambda **_: keeper.settle_once()  # type: ignore[method-assign]
        return keeper

    monkeypatch.setattr(keeper_module, "KeeperService", build)
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", "0x" + KEY.hex())
    command = [
        "--rpc-url", "http://127.0.0.1:1", "--contract", "0x" + "44" * 20, "--provider-url", A,
        "--allowed-provider", chain.provider_addr, "--allowed-meter", chain.meter_addr,
        "--tx-state-path", str(tmp_path / "tx.json"), "--min-batch-size", "8",
    ]  # fmt: skip
    assert keeper_module.main(command + (["--once"] if once else [])) == 0
    assert chain.sends == int(once)


# --- TEST-020, TEST-021 --------------------------------------------------------------------------

_PAIR = [["0x" + "11" * 20, "0x" + "22" * 20]]


@pytest.mark.parametrize(
    "entry, words",
    [
        ({"outbox_tokn": "t", "allowed_identities": _PAIR}, ("'outbox_tokn'", "'outbox_token'")),
        ({"outbox_token": "t"}, ("payee", "allowed_identities")),
        ({"outbox_token": "t", "allowed_identities": []}, ("allowed_identities",)),
        ({"allowed_identities": _PAIR}, ("outbox_token",)),
        ({"outbox_token": "t", "allowed_identities": _PAIR, "min_job_micro_usdc": "5"}, ("min_job_micro_usdc",)),
        ({"outbox_token": "t", "allowed_identities": _PAIR, "max_gas_per_day": 0}, ("max_gas_per_day",)),
    ],
)
def test_typing_errors_stop_the_start(
    entry: dict[str, Any], words: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    config = tmp_path / "keeper.json"
    config.write_text(json.dumps({"https://a.example": entry}))
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", "0x" + KEY.hex())
    with pytest.raises(SystemExit) as stop:
        keeper_module.main(
            ["--rpc-url", "http://127.0.0.1:1", "--contract", "0x" + "44" * 20, "--providers-config", str(config),
             "--allow-ephemeral-tx-state"]
        )  # fmt: skip
    shown = capsys.readouterr().err
    assert stop.value.code == 2 and all(word in shown for word in (*words, "https://a.example"))


@pytest.mark.parametrize("name", ["TIMP_POLL_INTERVAL_SECONDS", "PORT"])
def test_bad_number_of_the_container_gives_a_sentence(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TIMP_KEEPER_STATE_DIR", str(tmp_path))
    monkeypatch.setenv(name, "fifteen")
    assert runner.main() == 2
    shown = capsys.readouterr().err
    assert f"{name} must be a" in shown and "Traceback" not in shown


def test_provider_url_needs_its_identity(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("TIMP_KEEPER_PRIVATE_KEY", "0x" + KEY.hex())
    with pytest.raises(SystemExit):
        keeper_module.main(
            ["--rpc-url", "http://127.0.0.1:1", "--contract", "0x" + "44" * 20, "--provider-url", A,
             "--allow-ephemeral-tx-state"]
        )  # fmt: skip
    assert "--allowed-provider and --allowed-meter" in capsys.readouterr().err


def test_the_last_provider_can_be_removed_and_added_again(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    chain = _Chain()
    config = tmp_path / "keeper.json"
    entry = {A: {"outbox_token": "t", "allowed_identities": [[chain.provider_addr, chain.meter_addr]]}}
    config.write_text(json.dumps(entry))
    keeper = chain.keeper(tmp_path, providers_config_path=config)
    keeper.settle_once()
    assert keeper.provider_urls == [A]
    config.write_text("{}")
    with caplog.at_level("INFO"):
        for _ in range(3):
            assert keeper.settle_once().provider_errors == {}
    assert keeper.provider_urls == [] and caplog.text.count("serves nobody") == 1
    config.write_text(json.dumps(entry))
    keeper.settle_once()
    assert keeper.provider_urls == [A]


# --- TEST-023, TEST-068 --------------------------------------------------------------------------


def test_statement_for_a_period(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def line(day: int, job: str | None, amount: int = 1_500_000, provider: str = "=cmd") -> str:
        row = {"time": day * 86_400 + 60, "provider": provider, "payee": "0xP", "channel": "0x1", "job": job,
               "amount_micro_usdc": amount, "tx": "0x2", "gas_cost_wei": 10**15 + (job == "b")}  # fmt: skip
        return json.dumps(row)

    ledger = tmp_path / "ledger.jsonl"  # Days 20000 to 20002 are 2024-10-04 to 2024-10-06.
    rows = [line(20_000, "a"), line(20_001, "b"), line(20_001, None, 0), line(20_002, "c")]
    ledger.write_text("\n".join(rows) + '\n{"time": 17')
    command = ["--statement", str(ledger), "--since", "2024-10-05", "--until", "2024-10-05"]
    assert keeper_module.main(command) == 0
    shown = capsys.readouterr()
    assert list(csv.reader(io.StringIO(shown.out)))[1:] == [
        ["'=cmd", "0xP", "1", "1.50", "0.002000000000000001", "2024-10-05 00:01 UTC", "2024-10-05 00:01 UTC"]
    ]
    assert "line 5" in shown.err


def test_gas_per_job_with_one_job_in_each_transaction() -> None:
    telemetry = runner._KeeperTelemetry(
        chain_id=1, contract_address="0x", keeper_address="0x", provider_urls=[], registry_url=None
    )
    report = SettlementReport(tx_hashes=[b"\x01" * 32, b"\x02" * 32])
    report.delivered = [mock.Mock(tx_hash=tx, amount=1) for tx in report.tx_hashes]
    web3 = mock.Mock()
    web3.eth.get_transaction_receipt.return_value = {"blockNumber": 1, "gasUsed": 100_000}
    telemetry.record_cycle(report, web3=web3)
    assert telemetry.snapshot()["metrics"]["avg_gas_per_job"] == 100_000


def test_a_ledger_that_cannot_be_written_stops_the_pass_and_alerts(tmp_path: Path) -> None:
    chain = _Chain()
    keeper = chain.keeper(tmp_path, confirmations=30)
    keeper.settle_envelopes([chain.make_envelope()], provider_url=A)
    with mock.patch.object(keeper, "_close_book", wraps=keeper._close_book) as calls:
        keeper.settle_envelopes([chain.make_envelope()], provider_url=A)
    assert calls.call_count == 2  # The full pass once, then only the book of the new transaction.

    # The gas file forgets old transactions; the book remembers that it is counted.
    gas_file = tmp_path / "tx.json.gas.json"
    gas_file.write_text(json.dumps({**json.loads(gas_file.read_text()), "counted": []}))
    chain.block_num += 31
    watch = KeeperWatch(keeper)
    with mock.patch.object(KeeperService, "_append_ledger", side_effect=OSError("disk full")) as append:
        assert keeper.reconcile_pending() == []
    assert append.call_count == 1 and _gas(tmp_path) == 2 * chain.gas
    watch.after_cycle(SettlementReport())
    assert "ledger" in watch.problems and len(keeper._pending_acks) == 2

    assert len(keeper.reconcile_pending()) == 2 and len(_lines(tmp_path)) == 2
    watch.after_cycle(SettlementReport())
    assert "ledger" not in watch.problems


def test_an_unreadable_state_holds_the_acknowledgements_and_alerts(tmp_path: Path) -> None:
    chain = _Chain()
    keeper = chain.keeper(tmp_path, confirmations=30)
    keeper.settle_envelopes([chain.make_envelope()], provider_url=A)
    chain.block_num += 31
    saved = (tmp_path / "tx.json").read_text()
    (tmp_path / "tx.json").write_text("{")
    watch = KeeperWatch(keeper)
    assert keeper.reconcile_pending() == [] and _lines(tmp_path) == []
    watch.after_cycle(SettlementReport())
    assert "ledger" in watch.problems
    (tmp_path / "tx.json").write_text(saved)  # The next cycle repairs it.
    assert len(keeper.reconcile_pending()) == 1 and len(_lines(tmp_path)) == 1


def test_a_paid_job_keeps_the_record_of_a_transaction_without_a_receipt_for_a_while(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chain = _Chain()
    keeper, job = chain.keeper(tmp_path), chain.make_envelope()
    chain.fail = "slow"  # The node lags: the transaction is mined, but it shows no receipt.
    keeper.settle_envelopes([job], provider_url=A)
    keeper.reconcile_pending()
    assert keeper._books and _lines(tmp_path) == []
    later = time.time() + keeper_module._UNMINED_BOOK_SEC + 1
    with monkeypatch.context() as patch:
        patch.setattr(keeper_module.time, "time", lambda: later)
        keeper.reconcile_pending()
    assert not keeper._books  # Another keeper paid it, for all that this one can see.


def test_no_ledger_line_from_a_receipt_of_a_replaced_block(tmp_path: Path) -> None:
    chain = _Chain()
    keeper = chain.keeper(tmp_path, confirmations=30)
    keeper.settle_envelopes([chain.make_envelope()], provider_url=A)
    receipt = next(iter(chain.receipts.values()))
    chain.block_num += 31
    canonical, receipt["blockHash"] = receipt["blockHash"], b"\x07" * 32
    keeper.reconcile_pending()
    assert keeper._books and _lines(tmp_path) == []
    receipt["blockHash"] = canonical
    keeper.reconcile_pending()
    assert not keeper._books and len(_lines(tmp_path)) == 1


def test_a_job_paid_again_in_another_transaction_replaces_its_line(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    rows = [{"channel": "0x1", "job": job, "tx": "0xa", "provider": A} for job in ("0x2", "0x3")]
    KeeperService._append_ledger(path, rows)
    KeeperService._append_ledger(path, [{**rows[0], "tx": "0xb"}])
    assert [(x["job"], x["tx"]) for x in map(json.loads, path.read_text().splitlines())] == [("0x3", "0xa"), ("0x2", "0xb")]
    assert path.stat().st_mode & 0o777 == 0o600 and list(tmp_path.iterdir()) == [path]


def test_without_a_final_block_no_payment_is_final(tmp_path: Path) -> None:
    chain = _Chain()
    keeper, job = chain.keeper(tmp_path), chain.make_envelope()
    chain.contract.functions.paidJob = lambda *_: mock.Mock(call=lambda **_kw: True)
    assert not keeper._paid_at_anchor(job, -1) and keeper._paid_at_anchor(job, 1)


def test_a_provider_without_gas_for_today_costs_no_simulation(tmp_path: Path) -> None:
    chain = _Chain()
    keeper = chain.keeper(tmp_path)
    keeper.set_providers(ProvidersConfig([A], {}, {}, {}, {}, {A: (0, 1)}))
    keeper._daily_gas.add({keeper_module._CycleGasBudget.provider_key(A): 1})
    with mock.patch.object(keeper, "_simulate_and_estimate") as simulate:
        report = keeper.settle_envelopes([chain.make_envelope(), chain.make_envelope()], provider_url=A)
    assert [s.reason for s in report.skipped] == ["provider_gas_budget_exceeded"] * 2 and not simulate.called


def test_two_keepers_on_one_state_share_the_daily_limit(tmp_path: Path) -> None:
    chain = _Chain()
    first, second = (chain.keeper(tmp_path, max_gas_per_provider_per_day=250_000) for _ in range(2))
    assert second.settle_envelopes([chain.make_envelope()], provider_url=A).settled_count == 1
    report = first.settle_envelopes([chain.make_envelope()], provider_url=A)
    assert [s.reason for s in report.skipped] == ["provider_gas_budget_exceeded"] and chain.sends == 1


def test_one_provider_cannot_have_two_entries(tmp_path: Path) -> None:
    entry = json.dumps({"outbox_token": "t" * 32, "allowed_identities": [["0x" + "11" * 20, "0x" + "22" * 20]]})
    for urls, message in (
        (("https://host.example", "https://host.example:443"), "same provider"),
        (("https://host.example", "https://host.example"), "twice"),
    ):
        text = "{" + ",".join(f"{json.dumps(url)}: {entry}" for url in urls) + "}"
        with pytest.raises(ValueError, match=message):
            keeper_module._parse_providers_config(text, tmp_path / "providers.json")
