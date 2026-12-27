"""The indexer, against the real contracts on a local chain. See spec/INDEXER.md."""

from __future__ import annotations

from collections.abc import Iterator
import json
from pathlib import Path
import sys
import time
from types import SimpleNamespace
from typing import Any

from eth_abi import encode
from eth_utils import keccak
import pytest
from web3 import Web3

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTOCOL / "scripts"))

from market_simulator import BOND, RATES, local_market  # noqa: E402

from timp import alerts, devnet, indexer  # noqa: E402

FEE = BOND // 100  # One 30-day listing fee.
CHEAPER = (200_000, 40_000, 800_000, 800_000)
EVIL = "https://x.example/</script><script>alert(1)</script>"


@pytest.fixture(scope="module")
def story() -> Iterator[SimpleNamespace]:
    """Register, update, buy an answer, settle it, list hostile addresses, exit and withdraw."""
    with local_market() as market:
        fns = market.contract.functions
        good = market.provider()
        assert good.register() == 0
        client = market.buyer()
        charge = client.chat(market.model, [{"role": "user", "content": "hi"}], max_tokens=16).charge_micro_usdc
        assert market.settle(good).settled_count == 1
        market.send(good.account, market.usdc.functions.approve(market.contract.address, 2 * BOND))
        market.send(good.account, fns["raise"](1, 2 * BOND, FEE))
        daily = market.wallet()[0].address
        for key in (market.owner, daily):
            market.send(good.account, fns.setDailyKey(key))
        market.send(good.account, fns.update(1, list(CHEAPER), good.url.encode()))
        leaver = market.provider()
        leaver.list_directly(EVIL)  # 2
        leaver.list_directly(b"\xff\xfe\x00")  # 3
        market.send(leaver.account, fns.exit(3))
        market.w3.provider.make_request("evm_increaseTime", [7 * 86_400])
        market.w3.provider.make_request("evm_mine", [])
        market.send(leaver.account, fns.withdraw(3, leaver.account.address))
        market.send(leaver.account, fns.sweepFees())
        market.send(leaver.account, fns.exit(2))
        # A block only for each transaction, so that the head holds still.
        market.w3.provider.make_request("evm_setIntervalMining", [0])
        market.w3.provider.make_request("evm_setAutomine", [True])
        yield SimpleNamespace(market=market, good=good, leaver=leaver, buyer=client, charge=charge, daily=daily)


def args_for(story: SimpleNamespace, directory: Path, name: str = "market") -> list[str]:
    market = story.market
    return [
        "--rpc-url", market.rpc_url, "--market", market.contract.address, "--contract", market.channel.address,
        "--db", str(directory / f"{name}.db"), "--out", str(directory / f"{name}.json"),
        "--confirmations", "0", "--model", market.model, "--once",
    ]  # fmt: skip


def run(story: SimpleNamespace, directory: Path, name: str = "market") -> dict[str, Any]:
    started = int(time.time())
    assert indexer.main(args_for(story, directory, name)) == 0
    out = json.loads((directory / f"{name}.json").read_text("utf-8"))
    assert started <= out.pop("updated_at") <= time.time()
    return out


def test_the_document_has_exact_numbers(story: SimpleNamespace, tmp_path: Path) -> None:
    out = run(story, tmp_path)
    w3, model = story.market.w3, story.market.model
    assert (out["schema"], out["chain_id"], out["block"]) == (1, w3.eth.chain_id, w3.eth.block_number)
    good, evil, gone = out["listings"]
    paid_until = story.market.contract.functions.get(1).call()[1]
    assert good == {
        "id": 1,
        "provider": story.good.account.address,
        "daily_key": story.daily,
        "model": model,
        "url": story.good.url,
        "rates": list(CHEAPER),
        "bond": 2 * BOND,
        "state": "active",
        "listed_at": paid_until - 30 * 86_400,
        "paid_until": paid_until,
        "provider_jobs": 1,
        "provider_gross": story.charge,
        "provider_fees": 0,  # 1% of this small charge rounds down to nothing.
    }
    assert (out["market"], out["contract"]) == (story.market.contract.address, story.market.channel.address)
    assert out["terms"] == {"min_bond": 25_000_000, "listing_fee_bps": 100, "answer_fee_bps": 100}
    assert (evil["state"], evil["url"], gone["state"], gone["url"]) == ("leaving", None, "gone", None)
    assert evil["daily_key"] is None
    assert evil["provider_jobs"] == evil["provider_gross"] == 0
    assert "script" not in (tmp_path / "market.json").read_text("utf-8")
    assert out["models"] == [{"model": model, "providers": 1, "min_rates": list(CHEAPER)}]
    creator = out["creator"]
    assert (creator["listing_fees"], creator["answer_fees"], creator["unswept"]) == (4 * FEE, 0, 0)
    assert creator["daily"] == [
        {
            "date": time.strftime("%Y-%m-%d", time.gmtime(good["listed_at"])),
            "listing_fees": creator["daily"][0]["listing_fees"],
            "answer_fees": 0,
            "gross": story.charge,
            "jobs": 1,
            "new_buyers": 1,
            "listings": creator["daily"][0]["listings"],
            "unique_buyers": 1,
            "active_providers": 1,
        },
        *creator["daily"][1:],  # The clock jumped a week, or the test ran over midnight.
    ]
    assert sum(d["listings"] for d in creator["daily"]) == 3
    assert sum(d["listing_fees"] for d in creator["daily"]) == 4 * FEE
    assert creator["unwithdrawn"] == story.market.channel.functions.credit(story.market.channel.functions.feeRecipient().call()).call()
    assert run(story, tmp_path) == out


def test_continuing_equals_indexing_from_scratch(story: SimpleNamespace, tmp_path: Path) -> None:
    market = story.market
    market.send(story.good.account, market.usdc.functions.approve(market.contract.address, 2 * FEE))
    before = run(story, tmp_path)  # The next event is in the very next block.
    market.send(story.good.account, market.contract.functions.renew(1))
    market.send(story.good.account, market.contract.functions.update(1, list(RATES), story.good.url.encode()))
    market.send(story.good.account, market.contract.functions.setDailyKey("0x" + "00" * 20))
    after = run(story, tmp_path)
    assert (before["listings"][0]["daily_key"], after["listings"][0]["daily_key"]) == (story.daily, None)
    assert after["creator"]["listing_fees"] == before["creator"]["listing_fees"] + 2 * FEE
    assert after["creator"]["unswept"] == 2 * FEE
    assert after["listings"][0]["rates"] == list(RATES)
    assert after == run(story, tmp_path, "scratch")


def test_a_failing_range_keeps_earlier_progress(
    story: SimpleNamespace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    market = story.market
    w3 = market.w3
    read = w3.eth.get_logs
    broken_from = w3.eth.block_number // 2

    def flaky(query: Any) -> Any:
        if query["toBlock"] >= broken_from:
            raise ConnectionError("down")
        return read(query)

    db = indexer.open_db(tmp_path / "flaky.db")
    both = (market.contract.address, market.channel.address)
    monkeypatch.setattr(w3.eth, "get_logs", flaky)
    with pytest.raises(ConnectionError):
        indexer.index_once(w3, db, *both, confirmations=0, step=5)
    cursor = indexer.snapshot(db)["block"]
    assert cursor is not None and broken_from - 5 <= cursor < broken_from
    monkeypatch.setattr(w3.eth, "get_logs", read)
    indexer.index_once(w3, db, *both, confirmations=0, step=5)
    assert indexer.snapshot(db, [market.model]) == run(story, tmp_path)
    db.close()


def test_another_market_or_chain_is_refused(story: SimpleNamespace, tmp_path: Path) -> None:
    run(story, tmp_path)
    args = args_for(story, tmp_path)
    args[args.index("--market") + 1] = story.market.usdc.address
    with pytest.raises(SystemExit, match="another chain, market or contract"):
        indexer.main(args)
    db = indexer.open_db(tmp_path / "market.db")
    with db:
        db.execute("UPDATE meta SET v = 1 WHERE k = 'chain_id'")
    db.close()
    with pytest.raises(SystemExit, match="another chain, market or contract"):
        indexer.main(args_for(story, tmp_path))


def test_an_rpc_failure_exits_without_printing_the_url(
    story: SimpleNamespace, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = args_for(story, tmp_path)
    args[args.index("--rpc-url") + 1] = "http://127.0.0.1:1/v2/secret-key"
    assert indexer.main(args) == 1
    printed = capsys.readouterr()
    assert "indexing failed" in printed.err and "secret-key" not in printed.out + printed.err
    assert not (tmp_path / "market.json").exists()


def test_an_answer_fee_is_counted_once(tmp_path: Path) -> None:
    db = indexer.open_db(tmp_path / "fee.db")
    channel, job = b"\x01" * 32, b"\x02" * 32
    events = [
        ("Listed", {"id": 1, "provider": "0xP", "model": job, "bond": 100}),
        ("Updated", {"id": 1, "rates": [1, 1, 1, 1], "url": b"https://p.example"}),
        ("Funded", {"channel": channel, "buyer": "0xB", "provider": "0xP", "deposited": 900}),
        ("Delivered", {"channel": channel, "job": job, "packageHash": job, "amount": 500}),
        ("Fee", {"channel": channel, "job": job, "amount": 5}),
    ]
    for _ in range(2):
        for index, (name, args) in enumerate(events):
            indexer.apply(db, name, args, "0xt", index, 1, 86_400)
    out = indexer.snapshot(db)
    creator, listing = out["creator"], out["listings"][0]
    assert (listing["provider_jobs"], listing["provider_gross"], listing["provider_fees"]) == (1, 500, 5)
    assert creator["answer_fees"] == 5
    assert (creator["daily"][0]["gross"], creator["daily"][0]["jobs"], creator["daily"][0]["answer_fees"]) == (500, 1, 5)
    db.close()


def test_terms_of_a_payment_contract_without_a_fee(story: SimpleNamespace, tmp_path: Path) -> None:
    """A contract without `feeBps` takes no share. An address without a contract is an error, not a share of 0."""
    market = story.market
    plain, _ = devnet._deploy_contract(market.w3, market.owner, "DeliveryChannel", market.usdc.address)
    args = args_for(story, tmp_path)
    args[args.index("--contract") + 1] = plain.address
    assert indexer.main(args) == 0
    out = json.loads((tmp_path / "market.json").read_text("utf-8"))
    assert out["terms"] == {"min_bond": 25_000_000, "listing_fee_bps": 100, "answer_fee_bps": 0}
    assert out["creator"]["unwithdrawn"] is None  # It has no fee recipient to ask about.
    args = args_for(story, tmp_path, "empty")
    args[args.index("--contract") + 1] = "0x" + "11" * 20
    assert indexer.main(args) == 1
    assert not (tmp_path / "empty.json").exists()
    args[args.index("--contract") + 1] = market.contract.address
    with pytest.raises(SystemExit, match="does not belong to this market"):
        indexer.main(args)


def test_a_reorganisation_below_the_cursor_stops_the_indexer(story: SimpleNamespace, tmp_path: Path) -> None:
    rpc = story.market.w3.provider.make_request
    snapshot = rpc("evm_snapshot", [])["result"]
    rpc("evm_mine", [])
    run(story, tmp_path)
    rpc("evm_revert", [snapshot])
    rpc("evm_increaseTime", [600])
    rpc("evm_mine", [])  # The same height, another block.
    rpc("evm_mine", [])
    with pytest.raises(SystemExit, match="changed after it was indexed"):
        run(story, tmp_path)


def test_a_database_from_before_the_terms_gets_them(story: SimpleNamespace, tmp_path: Path) -> None:
    before = run(story, tmp_path)
    db = indexer.open_db(tmp_path / "market.db")
    with db:
        db.execute("DELETE FROM meta WHERE k IN ('min_bond', 'listing_fee_bps', 'answer_fee_bps')")
    db.close()
    assert run(story, tmp_path) == before


# --- Settings, alerts and reorganisations, with a node that is made up ----------------------------

MARKET, CONTRACT = Web3.to_checksum_address("0x" + "11" * 20), Web3.to_checksum_address("0x" + "22" * 20)
NODE = "http://127.0.0.1:1/v2/secret-key"  # Nothing listens there.


def _record(directory: Path, **change: Any) -> str:
    path = directory / "record.json"
    blocks = {"provider_market_block": 7, "market_channel_block": 5, "software_blocklist_block": 9}
    checked = {"chain_id": 31337, "provider_market_confirmed": True, "market_channel_confirmed": True}
    record = {"provider_market": MARKET, "market_channel": CONTRACT, **blocks, **checked, **change}
    path.write_text(json.dumps(record))
    return str(path)


def _settings(directory: Path, *more: str) -> list[str]:
    return ["--rpc-url", NODE, "--db", str(directory / "m.db"), "--out", str(directory / "m.json"), *more]


@pytest.fixture
def clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("TIMP_MARKET_ADDRESS", "TIMP_CONTRACT_ADDRESS", "TIMP_ALERT_WEBHOOK_URL"):
        monkeypatch.delenv(name, raising=False)


def test_bad_settings_are_refused_before_the_loop(  # TEST-004
    clean: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    record = ["--deployment", _record(tmp_path)]
    for more, message in (
        (["--market", "0x12", "--contract", CONTRACT], "--market is not an address"),
        (["--market", MARKET, "--contract", "0x" + "Ab" * 20], "--contract is not an address"),
        ([*record, "--market", CONTRACT], "but the record has"),
        ([*record, "--start-block", "6"], "but the record has 5"),
        (["--deployment", str(tmp_path / "none.json")], "cannot read"),
    ):
        with pytest.raises(SystemExit) as stopped:
            indexer.main(_settings(tmp_path, "--once", *more))
        assert stopped.value.code == 2 and message in capsys.readouterr().err
    monkeypatch.setenv("TIMP_CONTRACT_ADDRESS", MARKET)
    with pytest.raises(SystemExit):
        indexer.main(_settings(tmp_path, "--once", *record))
    assert "TIMP_CONTRACT_ADDRESS is" in capsys.readouterr().err


def test_the_record_sets_the_first_block(clean: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # TEST-004
    seen: list[Any] = []
    monkeypatch.setattr(indexer, "index_once", lambda w3, db, *both, **kw: seen.append((*both, kw["start_block"])))
    assert indexer.main(_settings(tmp_path, "--once", "--deployment", _record(tmp_path))) == 0
    assert seen == [(MARKET, CONTRACT, 5)]


def test_long_failures_alert_once_and_so_does_recovery(  # TEST-004
    clean: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    posts: list[str] = []
    monkeypatch.setenv("TIMP_ALERT_WEBHOOK_URL", "http://127.0.0.1:1/hook")
    monkeypatch.setattr(alerts, "CLEAR_SECONDS", 0.0)
    monkeypatch.setattr(alerts.Alerts, "_post", lambda self, text: posts.append(text) is None)
    monkeypatch.setattr(alerts.Alerts, "_run", lambda self: None)
    update = alerts.Alerts.update

    def update_and_send(self: Any, *args: Any, **kwargs: Any) -> None:
        update(self, *args, **kwargs)
        self._deliver()  # At once, so that the test does not depend on the thread.

    monkeypatch.setattr(alerts.Alerts, "update", update_and_send)
    rounds = [True, True, True, True, False, False]  # Whether each round fails.
    counts: list[int] = []

    def index_once(*_args: Any, **_kwargs: Any) -> None:
        if rounds[len(counts)]:
            raise ConnectionError(f"cannot reach {NODE}")

    def sleep(_seconds: float) -> None:
        counts.append(len(posts))
        if len(counts) == len(rounds):
            raise KeyboardInterrupt

    monkeypatch.setattr(indexer, "index_once", index_once)
    monkeypatch.setattr(indexer.time, "sleep", sleep)
    with pytest.raises(KeyboardInterrupt):
        indexer.main(_settings(tmp_path, "--market", MARKET, "--contract", CONTRACT))
    assert counts == [0, 0, 1, 1, 2, 2]
    assert "keeps failing (ConnectionError)" in posts[0] and posts[1].startswith("TIMP indexer: Over: ")
    assert not any("secret-key" in text for text in posts)


def test_the_chain_changes_between_two_reads(  # TEST-065
    clean: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    posts: list[str] = []
    monkeypatch.setenv("TIMP_ALERT_WEBHOOK_URL", "http://127.0.0.1:1/hook")
    monkeypatch.setattr(alerts.Alerts, "_post", lambda self, text: posts.append(text) is None)
    fork = ["first"]
    channel, job = b"\x01" * 32, b"\x02" * 32
    payment = {
        "address": CONTRACT,
        "topics": [keccak(text="Delivered(bytes32,bytes32,bytes32,uint128)"), channel, job],
        "data": encode(["bytes32", "uint128"], [job, 500]),
        "blockNumber": 2, "logIndex": 0, "transactionIndex": 0,
        "transactionHash": job, "blockHash": channel,
    }  # fmt: skip

    def get_logs(_query: Any) -> list[dict[str, Any]]:
        fork[0] = "second"  # The payment is on the first chain only, which the node drops now.
        return [payment]

    w3 = Web3(Web3.HTTPProvider(NODE))
    monkeypatch.setattr(type(w3.eth), "chain_id", property(lambda _eth: 1))
    monkeypatch.setattr(type(w3.eth), "block_number", property(lambda _eth: 3))
    monkeypatch.setattr(w3.eth, "get_block", lambda n: {"hash": keccak(text=f"{fork[0]} {n}"), "timestamp": 86_400})
    monkeypatch.setattr(w3.eth, "get_logs", get_logs)
    monkeypatch.setattr(indexer, "Web3", type("Node", (), {
        "HTTPProvider": lambda *_a, **_k: None, "__new__": lambda _cls, _p: w3,
        "to_hex": staticmethod(Web3.to_hex), "is_address": staticmethod(Web3.is_address), "is_checksum_address": staticmethod(Web3.is_checksum_address),
    }))  # fmt: skip
    db = indexer.open_db(tmp_path / "m.db")
    with db:  # The terms are known already, so that no contract has to answer.
        db.execute("INSERT INTO meta VALUES('answer_fee_bps', 0)")
    with pytest.raises(SystemExit, match="reorganised while it was read"):
        indexer.main(_settings(tmp_path, "--market", MARKET, "--contract", CONTRACT, "--confirmations", "0", "--once"))
    assert db.execute("SELECT COUNT(*) FROM job").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM meta WHERE k = 'block'").fetchone()[0] == 0
    db.close()
    assert len(posts) == 1 and "the indexer stopped" in posts[0] and "secret-key" not in posts[0]


def test_a_record_of_another_chain_or_unconfirmed_contracts_is_refused(
    clean: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    unconfirmed = _record(tmp_path, market_channel_confirmed=False)
    with pytest.raises(SystemExit):
        indexer.main(_settings(tmp_path, "--once", "--deployment", unconfirmed))
    assert "no confirmed market_channel" in capsys.readouterr().err
    node = SimpleNamespace(eth=SimpleNamespace(chain_id=1))
    with pytest.raises(SystemExit, match="the record is for chain 31337"):
        indexer.index_once(node, indexer.open_db(str(tmp_path / "m.db")), MARKET, CONTRACT, chain_id=31337)
