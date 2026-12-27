"""What `timp market` says about money and health."""

from __future__ import annotations

from collections.abc import Iterator
import json
from pathlib import Path
import sys
from typing import Any

import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PROTOCOL / "scripts"), str(PROTOCOL / "tests")]

from market_simulator import LocalMarket, Provider, local_market  # noqa: E402
from test_market_blocklist import ASK, NEW, approve_two_versions, block, software_of  # noqa: E402

from timp import cli, devnet  # noqa: E402
from timp import market as market_module  # noqa: E402
from timp.market import Listing, MarketPolicy, MarketRegistry  # noqa: E402


@pytest.fixture
def alone() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


def run(capsys: pytest.CaptureFixture[str], call: Any, *args: str, **kwargs: Any) -> tuple[int, str, str]:
    capsys.readouterr()
    code = call(*args, **kwargs)
    shown = capsys.readouterr()
    return code, shown.out, shown.err


def later(market: LocalMarket, days: int) -> None:
    market.w3.provider.make_request("evm_increaseTime", [days * 86_400])
    market.w3.provider.make_request("evm_mine", [])


def last_id(market: LocalMarket) -> str:
    return str(market.contract.functions.nextId().call() - 1)


def listing(market: LocalMarket, listing_id: str) -> Listing:
    return Listing.from_chain(int(listing_id), market.contract.functions.get(int(listing_id)).call())


@pytest.mark.parametrize("bond", ["1.0000001", "0", "-1", "nan", "1e3", "100000000"])
def test_bond_that_is_not_an_amount_of_usdc_is_refused(bond: str, capsys: pytest.CaptureFixture[str]) -> None:
    """TEST-010. Refused before any node or key is used."""
    args = ["market", "register", "https://host", "--bond", bond, "--private-key-file", "none"]
    code, _, err = run(capsys, cli.main, args)  # type: ignore[arg-type]
    assert code == 1 and "--bond" in err
    if bond == "100000000":
        assert "100000000.00 USDC" in err and "100.00 USDC" in err


def test_bond_is_in_usdc_and_the_cost_is_shown_first(alone: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    """TEST-010."""
    item = alone.provider()
    sent = lambda: alone.w3.eth.get_transaction_count(item.account.address)  # noqa: E731
    register = ("register", item.url, "--bond", "25", "--policy", str(alone.policy_file))

    code, out, _ = run(capsys, item.cli, *register, "--dry-run")
    assert code == 0 and sent() == 0
    assert "25.00 USDC bond and 0.25 USDC fee for 30 days, 25.25 USDC in total" in out
    assert "comes back" in out and "nothing was sent" in out

    code, out, _ = run(capsys, item.cli, *register)
    assert code == 0 and out.index("25.25 USDC in total") < out.index("Done on chain")
    number = last_id(alone)
    assert listing(alone, number).bond == 25_000_000

    before = sent()
    for args, text in (
        (("renew", number), "To pay now: 0.25 USDC fee"),
        (("raise", number, "--bond", "50.5"), "25.50 USDC added bond"),
    ):
        code, out, _ = run(capsys, item.cli, *args, "--dry-run")
        assert code == 0 and text in out and "comes back" in out and sent() == before
    code, out, _ = run(capsys, alone.cli, "list", alone.model)
    assert code == 0 and out.startswith("ID\t") and "0.30,0.06,1.20,1.20\tbond 25.00 USDC" in out
    code, out, _ = run(capsys, alone.cli, "show", number)
    assert "the next 30 days cost 0.25 USDC" in out


def test_mine_finds_listings_that_left(alone: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    """TEST-011."""
    item, stranger = alone.provider(), alone.provider()
    assert item.register() == 0
    exited = last_id(alone)
    item.list_directly("https://forgotten.example")
    pruned = last_id(alone)
    mine = ("mine", "--owner", item.account.address)

    assert item.cli("exit", exited) == 0
    later(alone, 45)
    assert stranger.cli("prune", pruned) == 0
    code, out, _ = run(capsys, alone.cli, *mine)
    lines = {line.split("\t")[0]: line for line in out.splitlines()}
    assert code == 0 and set(lines) == {exited, pruned}
    for number, line in lines.items():
        assert market_module._day(listing(alone, number).unlock_at) in line
        assert f"timp market withdraw {number}" in line

    later(alone, 8)
    assert item.cli("withdraw", exited) == 0 and item.cli("withdraw", pruned) == 0
    code, out, _ = run(capsys, alone.cli, *mine)
    assert code == 0 and "has no listing" in out


def test_check_all_gives_one_line_for_each_machine(alone: LocalMarket, capsys: pytest.CaptureFixture[str]) -> None:
    """TEST-014."""
    approve_two_versions(alone)
    good = alone.provider(compose_edit=NEW)
    blocked = alone.provider()
    changed = alone.provider(compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
    numbers = {}
    for item in (good, blocked, changed):
        item.list_directly(item.url)
        numbers[item] = last_id(alone)
    block(alone, software_of(alone, blocked))

    def check() -> tuple[int, dict[str, list[str]], str]:
        args = ("check", "--all", alone.model, "--policy", str(alone.policy_file))
        code, out, _ = run(capsys, alone.cli, *args)
        *lines, summary = out.splitlines()
        return code, {line.split("\t")[0]: line.split("\t")[1:] for line in lines}, summary

    code, lines, summary = check()
    assert code == 0 and "1 ok, 1 failed, 1 blocked" in summary
    assert lines[numbers[good]] == [good.url, good.account.address, "ok"]
    assert lines[numbers[blocked]][2].startswith(f"blocked: {alone.model}")
    assert lines[numbers[changed]][2].startswith("failed: ")

    assert good.cli("exit", numbers[good]) == 0
    code, lines, summary = check()
    assert code == 1 and len(lines) == 2 and "0 ok" in summary

    for extra in (("check",), ("check", good.url, "--all", alone.model)):
        code, _, err = run(capsys, alone.cli, *extra, "--policy", str(alone.policy_file))
        assert code == 1 and "either a URL or --all" in err


def test_software_of_an_earlier_policy_file_can_be_blocked(
    alone: LocalMarket, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """TEST-015."""
    old = tmp_path / "old.json"
    old.write_text(alone.policy_file.read_text("utf-8"), "utf-8")
    old_ids = set(MarketPolicy.load(old).approvals)
    data = json.loads(old.read_text("utf-8"))
    version = data["models"][alone.model]
    data["models"][alone.model] = {**version, "compose": version["compose"].replace(*NEW)}
    new = tmp_path / "new.json"
    new.write_text(json.dumps(data), "utf-8")
    (gone,) = old_ids - set(MarketPolicy.load(new).approvals)
    item = "0x" + gone.hex()

    def software(*args: str) -> tuple[int, str, str]:
        return run(capsys, cli.main, ["market", "software", "--rpc-url", alone.rpc_url, *args])  # type: ignore[arg-type]

    code, _, err = software("--policy", str(new), "--block", item)
    assert code == 1 and "older policy file" in err
    code, out, _ = software("--policy", str(new), "--policy", str(old))
    assert code == 0 and item in out
    code, out, _ = software("--policy", str(new), "--policy", str(old), "--block", item)
    assert code == 0 and f"To: {alone.blocklist.address}" in out

    other = tmp_path / "other.json"
    other.write_text(json.dumps({**data, "blocklist": alone.contract.address}), "utf-8")
    code, _, err = software("--policy", str(new), "--policy", str(other))
    assert code == 1 and "different chains or blocklists" in err


def test_fees_are_shown_with_the_transactions_that_move_them(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str]
) -> None:
    """TEST-016."""
    item = alone.provider((50_000_000,) * 4)  # So dear that the creator's 1% of one answer is not zero.
    assert item.register() == 0
    charge = alone.buyer().chat(alone.model, ASK, max_tokens=64).charge_micro_usdc
    assert alone.settle(item).settled_count == 1
    creator = alone.w3.eth.accounts[9]
    listing_fee, share = 1_000_000, charge // 100
    assert share > 0

    code, out, _ = run(capsys, alone.cli, "fees", "--contract", alone.channel.address)
    assert code == 0 and market_module._usdc(listing_fee) in out and market_module._usdc(share) in out
    fields = [line.split(": ", 1) for line in out.splitlines() if line.startswith(("To: ", "Data: "))]
    (to_market, sweep), (to_channel, withdraw) = [(fields[i][1], fields[i + 1][1]) for i in (0, 2)]
    balance = alone.usdc.functions.balanceOf(creator).call
    before = balance()
    for sender, to, data in ((alone.owner, to_market, sweep), (creator, to_channel, withdraw)):
        sent = alone.w3.eth.send_transaction({"from": sender, "to": to, "data": data})
        assert alone.w3.eth.wait_for_transaction_receipt(sent)["status"] == 1
    assert balance() - before == listing_fee + share

    other, _ = devnet._deploy_contract(
        alone.w3, alone.owner, "MarketChannel", alone.usdc.address, 100, alone.w3.eth.accounts[7]
    )
    code, _, err = run(capsys, alone.cli, "fees", "--contract", other.address)
    assert code == 1 and creator in err and alone.w3.eth.accounts[7] in err


def test_dead_node_is_named_without_its_address(capsys: pytest.CaptureFixture[str]) -> None:
    """TEST-017, the `timp market` part."""
    args = ["market", "list", "some/model", "--rpc-url", "http://127.0.0.1:1/v3/SECRET", "--market", "0x" + "11" * 20]
    code, out, err = run(capsys, cli.main, args)  # type: ignore[arg-type]
    assert code == 1 and "blockchain node failed" in err and "SECRET" not in out + err


def test_policy_supplies_the_contracts_and_all_missing_settings_are_named(
    alone: LocalMarket, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """TEST-037, the `timp market` part."""
    code, _, err = run(capsys, cli.main, ["market", "collect", "--private-key-file", "none"])  # type: ignore[arg-type]
    assert code == 1
    for flag, variable in (("rpc-url", "RPC_URL"), ("market", "MARKET_ADDRESS"), ("contract", "CONTRACT_ADDRESS")):
        assert f"--{flag} or TIMP_{variable}" in err

    policy = tmp_path / "full.json"
    policy.write_text(json.dumps({**alone.policy_data, "market": alone.contract.address.lower()}), "utf-8")
    monkeypatch.setenv("TIMP_RPC_URL", alone.rpc_url)
    monkeypatch.setenv("TIMP_MARKET_POLICY", str(policy))
    code, out, _ = run(capsys, cli.main, ["market", "fees"])  # type: ignore[arg-type]
    assert code == 0 and "Listing fees" in out
    for flag in ("market", "contract"):
        code, _, err = run(capsys, cli.main, ["market", "fees", f"--{flag}", alone.usdc.address])  # type: ignore[arg-type]
        named = alone.contract.address if flag == "market" else alone.channel.address
        assert code == 1 and alone.usdc.address in err and named in err
    monkeypatch.setenv("TIMP_EXPECTED_CHAIN_ID", "1")
    code, _, err = run(capsys, cli.main, ["market", "fees"])  # type: ignore[arg-type]
    assert code == 1 and f"is 1, but the policy names {alone.w3.eth.chain_id}" in err
    with pytest.raises(ValueError):
        MarketPolicy({**alone.policy_data, "market": "0x12"})


def test_collect_prints_what_was_moved(
    alone: LocalMarket, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """TEST-069."""
    item, client = alone.provider(), alone.buyer()
    assert item.register() == 0

    def earn() -> int:
        charge = client.chat(alone.model, ASK, max_tokens=16).charge_micro_usdc
        assert alone.settle(item).settled_count == 1
        return charge

    first, more = earn(), []
    real = market_module._send

    def settle_first(*args: Any) -> Any:
        more.append(earn())  # More arrives after `collect` has read the amount.
        return real(*args)

    monkeypatch.setattr(market_module, "_send", settle_first)
    code, out, _ = run(capsys, item.cli, "collect", "--contract", alone.channel.address)
    credit = alone.channel.functions.credit(item.account.address).call()
    total = first + more[0]
    assert code == 0 and credit == 0
    # The creator keeps 1% of each job, rounded down.
    assert f"moved {market_module._usdc(total - first // 100 - more[0] // 100)} to" in out


def test_machine_without_a_listing_can_be_checked_and_is_not_remembered(alone: LocalMarket) -> None:
    """REQ-018, the registry's part."""
    item: Provider = alone.provider()

    def registry(**options: Any) -> MarketRegistry:
        return MarketRegistry(alone.w3, alone.contract.address, alone.policy, **options)

    found = registry()
    entry = found.check_url(alone.model, item.url, unlisted=True)
    assert entry.url == item.url and entry.price_per_1m_output_micro_usdc == item.rates[2]
    found.mark_healthy(entry.url)
    found.mark_unhealthy(entry.url)
    assert not found.entries and found.history.get(entry.url) == (0.0, 0, 0.0)

    with pytest.raises(ValueError, match="above your limit"):
        registry(max_price=item.rates[2] - 1).check_url(alone.model, item.url, unlisted=True)
    changed = alone.provider(compose_edit=("TIMP_STRICT_SETTINGS", "TIMP_LOG_PROMPTS"))
    with pytest.raises(ValueError, match="approved software"):
        found.check_url(alone.model, changed.url, unlisted=True)
