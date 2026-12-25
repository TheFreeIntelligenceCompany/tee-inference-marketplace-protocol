"""`timp withdraw` against a local chain, and through the `timp-demo` launcher."""

from __future__ import annotations

from collections.abc import Iterator
import json
import os
from pathlib import Path
import sys
from typing import Any

from eth_account import Account
import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTOCOL / "scripts"))

from market_simulator import local_market  # noqa: E402

from test_installers import SETUP, Box, _run  # noqa: E402
from timp import cli  # noqa: E402
from timp.buyer import BuyerWallet  # noqa: E402
from timp.client import TimpClient, TimpClientError, TimpConfig  # noqa: E402

TO = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
USDC = 1_000_000


@pytest.fixture(scope="module")
def market() -> Iterator[Any]:
    with local_market() as item:
        yield item


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("TIMP_"):
            monkeypatch.delenv(name)


def args(market: Any, key_file: Path, *extra: str, chain: int | None = None) -> list[str]:
    return [
        "withdraw", *extra, "--rpc-url", market.rpc_url, "--contract", market.channel.address,
        "--private-key-file", str(key_file), "--db", str(key_file) + ".db",
        "--reader-key-file", str(key_file) + ".reader",
        "--expected-chain-id", str(market.w3.eth.chain_id if chain is None else chain),
    ]  # fmt: skip


def balance(market: Any, address: str) -> int:
    return market.usdc.functions.balanceOf(address).call()


def nonce(market: Any, address: str) -> int:
    return market.w3.eth.get_transaction_count(address, "pending")


def test_dry_run_sends_nothing_and_withdraw_sends_all(market: Any, capsys: pytest.CaptureFixture[str]) -> None:
    account, key_file = market.wallet()
    before = balance(market, TO)
    assert cli.main(args(market, key_file, TO, "--dry-run")) == 0
    assert "Dry run" in capsys.readouterr().out and nonce(market, account.address) == 0
    assert cli.main(args(market, key_file, TO, "--amount", "2.5")) == 0
    assert balance(market, TO) == before + 2_500_000
    held = balance(market, account.address)
    assert cli.main(args(market, key_file, TO.lower())) == 0
    out = capsys.readouterr()
    assert balance(market, account.address) == 0 and balance(market, TO) == before + 2_500_000 + held
    assert "Transaction: 0x" in out.out
    assert account.key.hex() not in out.out + out.err


def test_wrong_chain_bad_address_and_bad_amount_send_nothing(market: Any, capsys: pytest.CaptureFixture[str]) -> None:
    account, key_file = market.wallet()
    usdc, channel = market.usdc.address, market.channel.address
    wrong_checksum = TO.replace("C5", "c5", 1)
    assert cli.main(args(market, key_file, TO, chain=8453)) == 1
    assert "chain_id_mismatch" in capsys.readouterr().err
    for bad in ("0x1234", "0x" + "0" * 40, usdc, channel, account.address, wrong_checksum):
        assert cli.main(args(market, key_file, bad)) == 1, bad
    for amount in ("0", "-1", "0.0000001", "nan", "99999999"):
        assert cli.main(args(market, key_file, TO, "--amount", amount)) == 1, amount
    assert nonce(market, account.address) == 0


def test_without_eth_for_gas_it_says_so(market: Any, capsys: pytest.CaptureFixture[str]) -> None:
    account = Account.create()
    market.w3.eth.wait_for_transaction_receipt(
        market.usdc.functions.mint(account.address, USDC).transact({"from": market.owner})
    )
    key_file = market.dir / "nogas.key"
    key_file.write_text(account.key.hex())
    assert cli.main(args(market, key_file, TO)) == 1
    assert "not enough ETH for gas" in capsys.readouterr().err
    assert balance(market, account.address) == USDC


def test_a_pending_transfer_is_never_sent_twice(market: Any, capsys: pytest.CaptureFixture[str]) -> None:
    account, key_file = market.wallet()
    config = TimpConfig(
        rpc_url=market.rpc_url, contract_address=market.channel.address, private_key=account.key.hex(), provider_urls=(),
        db_path=str(key_file) + ".db", reader_key_path=str(key_file) + ".reader", tx_timeout_sec=2,
    )  # fmt: skip
    rpc = market.w3.provider.make_request
    rpc("evm_setIntervalMining", [0])
    rpc("evm_setAutomine", [False])
    try:
        with TimpClient(config) as client, pytest.raises(TimpClientError, match="0x[0-9a-f]{64} is still pending"):
            client.send_usdc(TO, USDC)
        assert cli.main(args(market, key_file, TO)) == 1
        assert "still pending" in capsys.readouterr().err
        assert nonce(market, account.address) == 1
    finally:
        rpc("evm_setIntervalMining", [1])


def test_the_hash_is_shown_when_the_node_fails_after_sending(
    market: Any, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def down(*_: Any, **__: Any) -> Any:
        raise ConnectionError("node down")

    _, key_file = market.wallet()
    with monkeypatch.context() as patch:
        patch.setattr(TimpClient, "locked_funds", down)
        assert cli.main(args(market, key_file, TO, "--amount", "1")) == 0
        assert "Transaction: 0x" in capsys.readouterr().out
    real = BuyerWallet._send_and_wait_tx

    def fails_afterwards(*a: Any, **k: Any) -> Any:
        real(*a, **k)
        down()

    monkeypatch.setattr(BuyerWallet, "_send_and_wait_tx", fails_afterwards)
    assert cli.main(args(market, key_file, TO, "--amount", "1")) == 1
    assert "may have been sent" in capsys.readouterr().err


def test_money_in_an_open_deposit_is_pointed_out(market: Any, capsys: pytest.CaptureFixture[str]) -> None:
    good = market.provider()
    assert good.register() == 0
    client = market.buyer()
    client.chat(market.model, [{"role": "user", "content": "hi"}], max_tokens=16)
    key_file = market.dir / "buyer.key"
    key_file.write_text(client.config.private_key)
    base = args(market, key_file, TO, "--dry-run")
    base[base.index("--db") + 1] = str(client.config.db_path)
    base[base.index("--reader-key-file") + 1] = str(client.config.reader_key_path)
    assert cli.main(base) == 0
    assert "in open deposits" in (err := capsys.readouterr().err) and "reclaim" in err


def test_the_launcher_shows_the_wallet_and_withdraws(market: Any, tmp_path: Path) -> None:
    box = Box(tmp_path)
    env = box.env(".timp-demo", TIMP_PROTOCOL_SHA256=box.sha)
    assert _run(["bash", str(SETUP)], env).returncode == 0
    launcher = str(box.home / ".local/bin/timp-demo")
    env |= {
        "TIMP_RPC_URL": market.rpc_url,
        "TIMP_CONTRACT_ADDRESS": market.channel.address,
        "TIMP_EXPECTED_CHAIN_ID": str(market.w3.eth.chain_id),
        "TIMP_EXPECTED_MEASUREMENTS": json.dumps({r: ["a" * 96] for r in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")}),
        "PYTHONPATH": str(PROTOCOL),
    }
    address = _run([launcher, "wallet-address"], env).stdout.strip()
    market.fund(address, 3 * USDC)
    shown = _run([launcher, "wallet"], env)
    assert shown.returncode == 0, shown.stderr
    for part in (address, "Network:", market.usdc.address, "3.000000", "for gas"):
        assert part in shown.stdout, part
    assert "Proxy:            not running" in _run([launcher, "status"], env).stdout
    before = balance(market, TO)
    sent = _run([launcher, "withdraw", TO], env)
    assert sent.returncode == 0, sent.stderr
    assert balance(market, TO) == before + 3 * USDC
