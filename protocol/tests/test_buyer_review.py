"""A buyer against a node that lies, a provider that restarts, and settings that changed."""

from __future__ import annotations

from collections.abc import Iterator
import json
import os
from pathlib import Path
import socket
import stat
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from eth_account import Account
import pytest

PROTOCOL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTOCOL / "scripts"))

from market_simulator import LocalMarket, Provider, local_market  # noqa: E402

from timp import buyer as buyer_module  # noqa: E402
from timp.buyer import BuyerWallet, default_provider_infer_stream, make_dcap_tdx_attestation_verifier  # noqa: E402
from timp import provider as provider_module  # noqa: E402
from timp.cli import AutoPilotProxyServer, _cmd_status  # noqa: E402
from timp.client import ProviderBusyError, TimpClient, TimpConfig, default_wallet_reader_key  # noqa: E402
from timp.registry import ProviderEntry, ProviderRegistry  # noqa: E402

ASK = [{"role": "user", "content": "hello"}]
CHAIN, CONTRACT, CHANNEL = 31337, "0x" + "42" * 20, b"\x07" * 32


# --- A node that lies ----------------------------------------------------------------------------


def wallet_with_voucher(path: Path) -> tuple[BuyerWallet, bytes]:
    wallet = BuyerWallet(path, "0x" + "11" * 32, reader_private_key=b"\x02" * 32)
    wallet.daily_micro_usdc = 100_000
    wallet.register_channel(
        chain_id=CHAIN, contract=CONTRACT, channel_id=CHANNEL, provider_url="https://a.example",
        provider_addr="0x" + "aa" * 20, meter_addr="0x" + "bb" * 20, rates=(1, 1, 1, 1),
        deposit=100_000, deadline=int(time.time()) + 7200,
    )  # fmt: skip
    voucher, _ = wallet.authorize_job(CHANNEL, 66, int(time.time()) + 600)
    return wallet, voucher.job


def lying_node(paid: bool, ahead: int = 0) -> Any:
    call = lambda value: SimpleNamespace(call=lambda **_: value)  # noqa: E731
    contract = SimpleNamespace(
        functions=SimpleNamespace(paidJob=lambda *_: call(paid)), events=SimpleNamespace(Delivered=None)
    )

    def missing(_hash: Any) -> Any:
        raise ValueError("no such transaction")

    eth = SimpleNamespace(
        chain_id=CHAIN,
        block_number=10,
        get_block=lambda _n: {"number": 10, "hash": b"\x01" * 32, "timestamp": int(time.time()) + ahead},
        contract=lambda **_: contract,
        get_transaction=missing,
    )
    return SimpleNamespace(eth=eth)


def test_a_node_clock_alone_does_not_expire_a_voucher(tmp_path: Path) -> None:
    wallet, job = wallet_with_voucher(tmp_path / "w.db")
    result = wallet.reconcile_expired(lying_node(paid=False, ahead=100_000), confirmations=0)
    assert result["expired"] == 0 and wallet.get_voucher(CHANNEL, job).status == "pending"


@pytest.mark.parametrize("amount", [0, 10**12, 40])
def test_a_settled_amount_without_the_meter_signature_is_not_taken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, amount: int
) -> None:
    wallet, job = wallet_with_voucher(tmp_path / "w.db")
    log = {"args": {"amount": amount}, "transactionHash": b"\x05" * 32}
    monkeypatch.setattr(buyer_module, "get_logs_chunked", lambda *_a, **_k: [log])
    wallet.reconcile_expired(lying_node(paid=True), confirmations=0)
    row = wallet.get_voucher(CHANNEL, job)
    assert (row.status, row.actual_charge, row.amount_verified) == ("settled_pending_amount", None, False)


@pytest.mark.parametrize("confirmations", [0, None])
def test_a_job_that_cannot_be_read_does_not_stop_the_others(tmp_path: Path, confirmations: int | None) -> None:
    wallet, unread = wallet_with_voucher(tmp_path / "w.db")
    other = wallet.authorize_job(CHANNEL, 66, int(time.time()) + 600)[0].job
    wallet._db.execute("UPDATE vouchers SET valid_until = ?", (int(time.time()) - 1,))
    node = lying_node(paid=False)

    def paid(_channel: bytes, job: bytes) -> Any:
        def call(**_: Any) -> bool:
            if job == unread:
                raise ValueError("missing trie node")
            return False

        return SimpleNamespace(call=call)

    node.eth.contract().functions.paidJob = paid

    def block(number: Any) -> Any:
        if number == "finalized":
            raise ValueError("unknown block")
        return {"number": number, "hash": b"\x01" * 32, "timestamp": int(time.time())}

    node.eth.get_block = block
    assert wallet.reconcile_expired(node, confirmations=confirmations)["expired"] == 1
    assert wallet.get_voucher(CHANNEL, unread).status == "pending"
    assert wallet.get_voucher(CHANNEL, other).status == "expired"


@pytest.mark.parametrize("amount", [0, 67])
def test_mark_settled_stays_within_the_signed_ceiling(tmp_path: Path, amount: int) -> None:
    wallet, job = wallet_with_voucher(tmp_path / "w.db")
    with pytest.raises(ValueError):
        wallet.mark_settled(CHANNEL, job, amount)
    assert wallet.get_voucher(CHANNEL, job).status == "pending"


# --- Deposits in other payment contracts ---------------------------------------------------------

OTHER = "0x" + "43" * 20


def stub_client(channels: list[Any], intents: list[Any], **wallet: Any) -> TimpClient:
    """A client with only what status and reclaim read. `CONTRACT` is the configured payment contract."""
    client = TimpClient.__new__(TimpClient)
    client.config = SimpleNamespace(contract_address=CONTRACT, tx_timeout_sec=1)
    client.chain_id = CHAIN
    client._funding_lock = threading.Lock()
    client._wallet = SimpleNamespace(
        buyer_address="0x" + "cc" * 20,
        list_channels=lambda active_only=True, **_: [] if active_only else list(channels),
        list_open_intents=lambda: list(intents),
        channel_capacity=lambda _id: 700,
        outstanding_ceiling=lambda _id: 0,
        voucher_counts_by_status=dict,
        has_unfinal_settlements=lambda _chain: False,
        **wallet,
    )
    return client


def stub_chain(client: TimpClient, functions: Any) -> None:
    contract = SimpleNamespace(functions=functions, events=SimpleNamespace(Funded=None))
    client._contract = contract
    client._w3 = SimpleNamespace(
        eth=SimpleNamespace(
            get_balance=lambda _a: 0,
            get_block=lambda _n: {"timestamp": int(time.time())},
            block_number=10,
            contract=lambda **_: contract,
        )
    )
    client._get_usdc_balance = lambda: 0


def answer(value: Any) -> Any:
    def call(**_: Any) -> Any:
        if isinstance(value, Exception):
            raise value
        return value

    return lambda *_: SimpleNamespace(call=call)


def deposit_in(contract: str, deadline: int = 0, channel_id: bytes = CHANNEL) -> Any:
    return SimpleNamespace(
        chain_id=CHAIN, contract=contract, channel_id=channel_id, closed=False,
        deadline=deadline or int(time.time()) - 1, deposit=900,
    )  # fmt: skip


@pytest.mark.parametrize("how", ["status", "reclaim"])
def test_a_deposit_that_was_sent_to_an_earlier_contract_and_not_recorded_is_found(how: str) -> None:
    intent = SimpleNamespace(
        chain_id=CHAIN, contract=OTHER, status="open_sent", open_tx_hash="0x1", open_tx_hashes=("0x1",),
        open_nonce=0, deposit=900,
    )  # fmt: skip
    channels: list[Any] = []

    def resume(*_args: Any, **_kwargs: Any) -> None:
        intent.status = "confirmed"
        channels.append(deposit_in(OTHER))

    client = stub_client(channels, [intent])
    client._wallet.resume_open_intents = resume
    state = (None, None, 900, 0, False)
    stub_chain(client, SimpleNamespace(state=answer(state), credit=answer(0)))
    assert client._other_contracts() == [OTHER]  # Only the sent deposit names it.
    if how == "status":
        assert client.status().other_contracts[0]["unused_micro_usdc"] == 900
    else:
        client._wallet.mark_closed = lambda _id: None
        stub_chain(client, SimpleNamespace(state=answer(state[:4] + (True,)), credit=answer(0)))
        client.reclaim(all_contracts=True)
        assert intent.status == "confirmed"


def test_reclaim_from_a_block_searches_every_selected_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    client = stub_client([deposit_in(OTHER, deadline=int(time.time()) + 600)], [], mark_closed=lambda _id: None)
    stub_chain(client, SimpleNamespace(credit=answer(0)))
    client._settle_earlier_opens = lambda **_: None
    contracts = {address: SimpleNamespace(
        events=SimpleNamespace(Funded=address),
        functions=SimpleNamespace(state=answer((None, None, 900, 0, True)), credit=answer(0)),
    ) for address in (CONTRACT, OTHER)}  # fmt: skip
    client._contract = contracts[CONTRACT]
    client._w3.eth.contract = lambda address, **_: contracts[address]
    searched: list[str] = []

    def logs(event: str, *_args: Any, **_kwargs: Any) -> list[Any]:
        searched.append(event)
        return []

    monkeypatch.setattr("timp.client.get_logs_chunked", logs)
    assert client.reclaim(1, all_contracts=True).errors == [] and searched == [CONTRACT, OTHER]


def test_amounts_that_cannot_be_read_are_not_shown_as_exact(capsys: pytest.CaptureFixture[str]) -> None:
    client = stub_client([deposit_in(CONTRACT), deposit_in(OTHER, channel_id=b"\x08" * 32)], [])
    client._get_token_address = lambda: CONTRACT
    dead = answer(ValueError("node is down"))
    stub_chain(client, SimpleNamespace(state=dead, credit=answer(0)))
    client._w3.eth.contract = lambda **_: SimpleNamespace(functions=SimpleNamespace(state=dead, credit=dead))
    status = client.status()
    assert status.expired_is_upper_bound
    assert status.other_contracts == [
        {"contract_address": OTHER, "unused_micro_usdc": 700, "credit_micro_usdc": None, "unused_is_upper_bound": True}
    ]
    client.status = lambda: status
    assert _cmd_status(client, SimpleNamespace(json=False)) == 0
    out = capsys.readouterr().out
    assert "Expired Deposits: up to " in out and f"{OTHER}: up to " in out and "unknown credit" in out


def test_an_open_market_voucher_must_outlast_a_keeper_outage(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(TimpConfig, "_take_from_policy", lambda _: None)
    settings: dict[str, Any] = {
        "rpc_url": "http://127.0.0.1:1", "contract_address": CONTRACT, "provider_urls": (), "private_key": "0x" + "11" * 32,
        "market_address": OTHER, "market_policy": "policy.json",
    }  # fmt: skip
    TimpConfig(**settings)  # The default passes.
    with pytest.raises(ValueError, match="voucher_ttl_sec must be more than 3780"):
        TimpConfig(**settings, voucher_ttl_sec=3780)


def test_the_default_wallet_has_one_reader_key_for_timp_and_the_sdk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wallet = tmp_path / "wallet.db"
    shared, beside = tmp_path / "reader.key", tmp_path / "wallet.reader.key"
    monkeypatch.setattr("timp.client._DEFAULT_DB_PATH", wallet)
    assert default_wallet_reader_key(wallet) == shared
    assert default_wallet_reader_key(tmp_path / "other.db") is None
    beside.write_text("01" * 32)  # Made by an earlier SDK. It goes on opening.
    assert default_wallet_reader_key(wallet) == beside
    shared.write_text("02" * 32)
    assert default_wallet_reader_key(wallet) == shared  # No wallet file yet.
    with BuyerWallet(wallet, "0x" + "11" * 32, reader_private_key=b"\x01" * 32) as opened:
        opened.register_channel(
            chain_id=CHAIN, contract=CONTRACT, channel_id=CHANNEL, provider_url="https://a.example",
            provider_addr="0x" + "aa" * 20, meter_addr="0x" + "bb" * 20, rates=(1, 1, 1, 1),
            deposit=100_000, deadline=int(time.time()) + 7200,
        )  # fmt: skip
    assert default_wallet_reader_key(wallet) == beside  # The open deposit names it.


# --- The open market on a local chain ------------------------------------------------------------


@pytest.fixture(scope="module")
def market() -> Iterator[LocalMarket]:
    with local_market() as running:
        yield running


@pytest.fixture(scope="module")
def honest(market: LocalMarket) -> Provider:
    item = market.provider()
    assert item.register() == 0
    return item


def nonce(market: LocalMarket, address: str) -> int:
    return int(market.w3.eth.get_transaction_count(address))


def test_no_transaction_is_signed_above_the_gas_limits(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = market.buyer()
    with monkeypatch.context() as patch:
        patch.setattr(type(client.w3.eth), "max_priority_fee", property(lambda _: 2_000 * 10**9))
        with pytest.raises(Exception, match="gwei per gas, above the limit"):
            client.chat(market.model, ASK, max_tokens=16)
    assert nonce(market, client.buyer_address) == 0
    monkeypatch.setenv("TIMP_MAX_TX_FEE_ETH", "0.000000001")
    with pytest.raises(Exception, match="ETH in gas, above the limit"):
        market.buyer().chat(market.model, ASK, max_tokens=16)
    # The provider's own commands.
    operator, key_file = market.wallet()
    assert market.cli("daily-key", operator.address, "--private-key-file", str(key_file)) != 0
    assert nonce(market, operator.address) == 0


def test_the_amount_of_an_honest_settlement_is_verified_from_the_transaction(
    market: LocalMarket, honest: Provider
) -> None:
    client = market.buyer()
    answer = client.chat(market.model, ASK, max_tokens=16)
    market.settle(honest)
    client.wallet.reconcile_expired(client.w3, confirmations=0)
    row = client.wallet.get_voucher(answer.channel_id_hex, answer.job_id_hex)
    assert (row.status, row.actual_charge, row.amount_verified) == ("settled", answer.charge_micro_usdc, True)


def test_a_recovered_delivery_needs_the_meter_signature(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = market.buyer()
    answer = client.chat(market.model, ASK, max_tokens=16)
    channel = client.wallet.get_channel(answer.channel_id_hex)
    job = bytes.fromhex(answer.job_id_hex[2:])
    forged = SimpleNamespace(amount=10**12, tx_hash=b"\x05" * 32, package_hash=b"\x06" * 32, plaintext=b"invented")
    paid = SimpleNamespace(call=lambda **_: True)
    reader = SimpleNamespace(
        anchor_block=lambda: {"number": 1},
        contract=SimpleNamespace(functions=SimpleNamespace(paidJob=lambda *_: paid)),
        recover=lambda *_a, **_k: forged,
    )
    monkeypatch.setattr(client, "_get_recovery_reader", lambda: reader)
    assert client._try_recover_once(channel, job) is None


def deposit(client: TimpClient, item: Provider) -> Any:
    entry = client.registry.check_url(item.market.model, item.url)
    return client.ensure_channel(item.market.model, 1_000, provider_url=entry.url, entry=entry)


def test_a_deposit_given_up_on_the_nodes_word_still_counts(market: LocalMarket, honest: Provider) -> None:
    client = market.buyer()
    deposit(client, honest)
    locked = client._committed_budget()
    db = client.wallet._db
    db.execute("DELETE FROM channels")
    db.execute("UPDATE channel_open_intents SET status = 'abandoned'")
    assert client._committed_budget() == locked
    # A confirmed open with the same nonce replaced it, so only one of them can exist.
    db.execute("CREATE TEMP TABLE replaced AS SELECT * FROM channel_open_intents")
    db.execute("UPDATE replaced SET intent_id = 'replacement', status = 'confirmed', expected_channel_id = randomblob(32)")
    db.execute("INSERT INTO channel_open_intents SELECT * FROM replaced")
    assert client._committed_budget() == 0


def test_a_node_clock_alone_does_not_abandon_a_deposit(
    market: LocalMarket, honest: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = market.buyer()
    deposit(client, honest)
    wallet = client.wallet
    wallet._db.execute("UPDATE channel_open_intents SET status = 'open_sent', open_nonce = 1000000")
    monkeypatch.setattr(wallet, "_check_onchain_channel_at_anchor", lambda *_a, **_k: "empty")
    monkeypatch.setattr(wallet, "_find_candidate_receipt", lambda *_a: (None, None))
    real = client.w3.eth.get_block
    monkeypatch.setattr(
        client.w3.eth, "get_block", lambda n: {**real(n), "timestamp": int(time.time()) + 100_000}
    )
    assert wallet.resume_open_intents(client.w3, track_only=True)["abandoned"] == 0


def test_wallet_folder_and_market_history_are_private(market: LocalMarket, tmp_path: Path) -> None:
    before = os.umask(0o022)
    try:
        folder = tmp_path / "new"
        client = TimpClient(
            TimpConfig(
                rpc_url=market.rpc_url, contract_address=market.channel.address, provider_urls=(),
                private_key=Account.create().key.hex(), db_path=folder / "wallet.db",
                market_address=market.contract.address, market_policy=market.policy_file,
            )  # fmt: skip
        )
        client.close()
    finally:
        os.umask(before)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE((folder / "wallet.db.market").stat().st_mode) == 0o600


# --- Fixed providers on a local chain ------------------------------------------------------------


def verifier(item: Provider, **changed: str) -> Any:
    pins = {r: item.machine.registers[r].hex() for r in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")}
    return make_dcap_tdx_attestation_verifier(expected_measurements=pins | changed)


def fixed(market: LocalMarket, *providers: Provider, key: str | None = None, **options: Any) -> TimpClient:
    if key is None:
        account = Account.create()
        market.fund(account.address)
        key = account.key.hex()
    name = Account.from_key(key).address
    settings: dict[str, Any] = {
        "attestation_verifier": verifier(providers[0]), "auto_recover_timeout_sec": 0.5,
        "provider_urls": tuple(p.url for p in providers), **options,
    }  # fmt: skip
    client = TimpClient(
        TimpConfig(
            rpc_url=market.rpc_url, contract_address=market.channel.address,
            private_key=key,
            db_path=market.dir / f"{name}.fixed.db", reader_key_path=market.dir / f"{name}.fixed.reader",
            confirmations=1, **settings,
        )  # fmt: skip
    )
    market.clients.append(client)
    return client


@pytest.fixture
def pair() -> Iterator[tuple[LocalMarket, Provider, Provider]]:
    with local_market() as running:
        yield running, running.provider(), running.provider()


def asked(item: Provider) -> list[Any]:
    """Count the prompts that reach `item`'s model server."""
    seen: list[Any] = []
    real = item.service.backend.generate_stream
    item.service.backend.generate_stream = lambda request: seen.append(request) or real(request)  # type: ignore[method-assign]
    return seen


@pytest.mark.parametrize("cache_sec", [0.0, 30.0])
def test_a_restarted_fixed_provider_is_verified_again_and_gets_a_new_deposit(
    pair: tuple[LocalMarket, Provider, Provider], cache_sec: float
) -> None:
    market, item, _ = pair
    client = fixed(market, item, quote_cache_ttl_sec=cache_sec)
    first = client.chat(market.model, ASK, max_tokens=16)
    item.stop()
    item.start()  # New meter and TLS keys.
    if cache_sec:  # The kept quote is old: this one request may fail, before the prompt leaves.
        try:
            client.chat(market.model, ASK, max_tokens=16)
        except Exception:
            pass
    second = client.chat(market.model, ASK, max_tokens=16)
    assert second.channel_id_hex != first.channel_id_hex
    # A second wallet start with the old pins on disk works too.
    again = fixed(market, item, key=client.config.private_key)
    assert again.chat(market.model, ASK, max_tokens=16).content


@pytest.mark.parametrize("live", [False, True])
@pytest.mark.parametrize("pinned", [False, True])
def test_a_restarted_provider_that_only_the_registry_names_gets_a_new_deposit(
    pair: tuple[LocalMarket, Provider, Provider], pinned: bool, live: bool
) -> None:
    market, item, _ = pair
    registers = {r: item.machine.registers[r].hex() for r in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")}
    entry = ProviderEntry(
        provider_id="one", url=item.url, models=[market.model], chain_id=market.w3.eth.chain_id,
        contract_address=market.channel.address,
        **{f"expected_{r}": v for r, v in registers.items() if pinned},
    )  # fmt: skip
    client = fixed(market, item, provider_urls=(), registry=ProviderRegistry.from_entries([entry]))

    def ask() -> str:
        if not live:
            return client.chat(market.model, ASK, max_tokens=16).content
        return "".join(c["choices"][0]["delta"].get("content") or "" for c in client.chat_stream(market.model, ASK, max_tokens=16))

    def pending() -> int:
        return client.wallet.voucher_counts_by_status().get("pending", 0)

    assert ask()
    item.stop()
    item.start()  # New meter and TLS keys, while the client still has the old quote and pin.
    assert ask()
    assert ask()
    assert len(client.wallet.list_channels()) == 2 and pending() == 0


def test_a_changed_policy_or_an_old_verification_is_checked_again(
    pair: tuple[LocalMarket, Provider, Provider]
) -> None:
    market, item, _ = pair
    client = fixed(market, item)
    client.chat(market.model, ASK, max_tokens=16)
    pin = client.proof_snapshot()["pinned_providers"][0]
    assert (pin["trust_level"], pin["policy_current"]) == ("verified_dcap_v4", True) and pin["verified_at"]

    checked = market.intel.calls
    client.chat(market.model, ASK, max_tokens=16)
    assert market.intel.calls == checked  # Fresh: not verified again.
    for when in (int(time.time()) - 90_000, int(time.time()) + 90_000):
        client.wallet._db.execute("UPDATE provider_tls_pins SET verified_at = ?", (when,))
        stale = client.proof_snapshot()["pinned_providers"][0]
        assert stale["trust_level"] != "verified_dcap_v4" and not stale["policy_current"]
        checked = market.intel.calls
        client.chat(market.model, ASK, max_tokens=16)
        assert market.intel.calls > checked

    strict = fixed(market, item, key=client.config.private_key, attestation_verifier=verifier(item, mrtd="00" * 48))
    pin = strict.proof_snapshot()["pinned_providers"][0]
    assert pin["trust_level"] != "verified_dcap_v4" and not pin["policy_current"]
    seen = asked(item)
    with pytest.raises(Exception, match="expected_measurements"):
        strict.chat(market.model, ASK, max_tokens=16)
    assert not seen


def test_a_deposit_of_a_removed_provider_gets_no_prompt(pair: tuple[LocalMarket, Provider, Provider]) -> None:
    market, old, new = pair
    client = fixed(market, old, attestation_verifier=None, allow_unverified_dev_attestation=True)
    client.chat(market.model, ASK, max_tokens=16)
    seen = asked(old)
    moved = fixed(
        market, new, key=client.config.private_key, attestation_verifier=None, allow_unverified_dev_attestation=True
    )
    assert moved.chat(market.model, ASK, max_tokens=16).provider_url == new.url
    assert not seen
    # A deposit recorded for another chain is never used either.
    moved.wallet._db.execute("UPDATE channels SET chain_id = 84532")
    assert moved._find_usable_channel(market.model, 1) is None


def test_a_lowered_price_cap_applies_to_a_deposit_with_a_named_provider(
    pair: tuple[LocalMarket, Provider, Provider]
) -> None:
    market, item, _ = pair
    client = fixed(market, item)
    client.chat(market.model, ASK, max_tokens=16)
    capped = fixed(market, item, key=client.config.private_key, max_price_per_1m_micro_usdc=500_000)
    seen = asked(item)
    with pytest.raises(Exception, match="above the allowed"):
        capped.chat(market.model, ASK, max_tokens=16, provider_url=item.url)
    assert not seen


def test_a_key_whose_voucher_expired_unpaid_is_never_authorized_again(
    pair: tuple[LocalMarket, Provider, Provider], monkeypatch: pytest.MonkeyPatch
) -> None:
    market, item, _ = pair
    client = fixed(market, item, voucher_ttl_sec=900, budget_micro_usdc=3_000_000)
    real_generate = item.service.backend.generate_stream

    def broken(_request: Any) -> Any:
        raise RuntimeError("model crashed")

    item.service.backend.generate_stream = broken  # type: ignore[method-assign]
    with pytest.raises(Exception):
        client.chat(market.model, ASK, max_tokens=16, idempotency_key="job-1")
    item.service.backend.generate_stream = real_generate  # type: ignore[method-assign]
    old = client.wallet.get_idempotency_record("job-1")
    assert old is not None

    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 1_000)
    # Only the local clock is past the voucher: the old one stays.
    with pytest.raises(Exception):
        client.chat(market.model, ASK, max_tokens=16, idempotency_key="job-1")
    assert client.wallet.get_idempotency_record("job-1").job_id == old.job_id

    market.w3.provider.make_request("evm_increaseTime", [1_000])
    market.w3.provider.make_request("anvil_mine", ["0x80"])  # Past finality.
    seen = asked(item)
    # Only the node says that the job was not paid, so the key gets no second voucher.
    with pytest.raises(Exception, match="expired unpaid according to the blockchain node"):
        client.chat(market.model, ASK, max_tokens=16, idempotency_key="job-1")
    with pytest.raises(Exception, match="expired unpaid according to the blockchain node"):
        list(client.chat_stream(market.model, ASK, max_tokens=16, idempotency_key="job-1"))
    assert not seen and client.wallet.get_idempotency_record("job-1").job_id == old.job_id
    assert client.chat(market.model, ASK, max_tokens=16, idempotency_key="job-2").content


# --- A provider that cannot start the job yet ---------------------------------------------------


def busy(item: Provider, times: int) -> list[bytes]:
    """Make the provider answer `channel_busy` this often. Returns the job of every request."""
    jobs: list[bytes] = []
    real = item.service._reserve

    def reserve(*, prompt_tokens: int, **claim: Any) -> None:
        jobs.append(claim["job"])
        if len(jobs) <= times:
            raise provider_module.ProviderError(429, "channel_busy", "too many prompt tokens running")
        real(prompt_tokens=prompt_tokens, **claim)

    item.service._reserve = reserve  # type: ignore[method-assign]
    return jobs


@pytest.mark.parametrize("live", [False, True])
def test_a_busy_channel_gets_the_same_voucher_again(
    pair: tuple[LocalMarket, Provider, Provider], live: bool
) -> None:
    market, item, _ = pair
    client = fixed(market, item)
    jobs = busy(item, 2)
    if live:
        assert list(client.chat_stream(market.model, ASK, max_tokens=16))
    else:
        assert client.chat(market.model, ASK, max_tokens=16).content
    assert len(jobs) == 3 and len(set(jobs)) == 1


def test_a_channel_that_stays_busy_answers_429_and_keeps_the_job(
    pair: tuple[LocalMarket, Provider, Provider]
) -> None:
    market, item, _ = pair
    client = fixed(market, item, provider_timeout_sec=1.0)
    jobs = busy(item, 10**6)
    server = AutoPilotProxyServer(("127.0.0.1", 0), client, api_key="token")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    body = json.dumps({"model": market.model, "messages": ASK, "max_tokens": 16}).encode()
    headers = {"Authorization": "Bearer token", "Idempotency-Key": "k", "Content-Type": "application/json"}
    try:
        for _ in range(2):
            with pytest.raises(HTTPError) as refused:
                urlopen(Request(f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions", body, headers), timeout=60)
            assert (refused.value.code, refused.value.headers["x-should-retry"]) == (429, "true")
    finally:
        server.shutdown()
        server.server_close()
    with pytest.raises(ProviderBusyError):
        client.chat(market.model, ASK, max_tokens=16, idempotency_key="k")
    assert len(set(jobs)) == 1 and client.wallet.voucher_counts_by_status() == {"pending": 1}


def test_a_voucher_that_a_busy_machine_got_is_not_taken_for_unsent() -> None:
    """A pin mismatch means "never sent" to the callers, who then forget the voucher."""
    answers: list[Exception] = [
        buyer_module.ProviderHTTPError(429, json.dumps({"error": "channel_busy"})),
        buyer_module.TLSPinMismatchError("restarted"),
        buyer_module.TLSPinMismatchError("restarted"),
    ]

    def send(**_: Any) -> None:
        raise answers.pop(0)

    resend = buyer_module._resend_while_busy(send)
    with pytest.raises(buyer_module.ProviderHTTPError, match="channel_busy"):
        resend(timeout=5.0)
    with pytest.raises(buyer_module.TLSPinMismatchError):
        resend(timeout=5.0)


# --- The older proxy, `python -m timp.buyer proxy` -----------------------------------------------


def test_the_older_proxy_uses_only_configured_deposits(tmp_path: Path) -> None:
    wallet = BuyerWallet(tmp_path / "w.db", "0x" + "11" * 32, reader_private_key=b"\x02" * 32)
    wallet.daily_micro_usdc = 10**9
    # Each deposit that must not be used is larger than the configured one.
    deposits = [
        ("http://removed.example", CHAIN, CONTRACT, 900_000),
        ("http://kept.example", 84532, CONTRACT, 800_000),
        ("http://kept.example", CHAIN, "0x" + "43" * 20, 700_000),
        ("http://kept.example", CHAIN, CONTRACT, 100_000),
    ]
    for number, (url, chain, contract, deposit) in enumerate(deposits):
        wallet.register_channel(
            chain_id=chain, contract=contract, channel_id=bytes([number + 1]) * 32, provider_url=url,
            provider_addr="0x" + "aa" * 20, meter_addr="0x" + "bb" * 20, rates=(1, 1, 1, 1),
            deposit=deposit, deadline=int(time.time()) + 7200, model="m",
        )  # fmt: skip
    sent: list[tuple[str, str]] = []

    def provider(url: str, payload: dict[str, Any], **_: Any) -> Any:
        sent.append((url, payload["channel"]))
        raise RuntimeError("stop here")

    server = buyer_module.BuyerProxyServer(
        ("127.0.0.1", 0), wallet, "token", provider_caller=provider, allow_insecure_http=True,
        allow_unverified_dev_attestation=True,
    )  # fmt: skip
    server.chain_id, server.contract, server.provider_urls = CHAIN, CONTRACT, ("http://kept.example",)
    server.start_background()

    def ask(key: str) -> None:
        headers = {"Authorization": "Bearer token", "Idempotency-Key": key, "Content-Type": "application/json"}
        body = json.dumps({"model": "m", "messages": ASK, "max_tokens": 16}).encode()
        try:
            urlopen(Request(f"{server.base_url}/v1/chat/completions", body, headers), timeout=30).close()
        except HTTPError:
            pass

    try:
        ask("a")
        assert sent == [("http://kept.example", "0x" + "04" * 32)]
        server.provider_urls = ("http://other.example",)  # A retry of a job of a removed provider.
        ask("a")
        assert len(sent) == 1
    finally:
        server.shutdown()
        server.server_close()


# --- A slow provider -----------------------------------------------------------------------------


def test_a_fixed_provider_that_trickles_is_cut_off() -> None:
    listener = socket.create_server(("127.0.0.1", 0))

    def trickle() -> None:
        conn, _ = listener.accept()
        with conn:
            conn.recv(65_536)
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
                for _ in range(100):
                    conn.sendall(b":")
                    time.sleep(0.1)
            except OSError:
                pass

    threading.Thread(target=trickle, daemon=True).start()
    url = f"http://127.0.0.1:{listener.getsockname()[1]}"
    started = time.monotonic()
    try:
        list(default_provider_infer_stream(url, {}, timeout=1.0, allow_insecure_http=True))
    except (OSError, RuntimeError):
        pass
    finally:
        listener.close()
    assert time.monotonic() - started < 5


@pytest.mark.parametrize("stream", [False, True])
def test_the_older_proxy_answers_429_while_the_channel_is_busy(
    pair: tuple[LocalMarket, Provider, Provider], stream: bool
) -> None:
    market, item, _ = pair
    client = fixed(market, item)
    client.chat(market.model, ASK, max_tokens=16)  # Funds the channel and pins the provider.
    server = buyer_module.BuyerProxyServer(
        ("127.0.0.1", 0), client.wallet, "token", provider_timeout=1.0, allow_insecure_http=True,
        attestation_verifier=client.config.attestation_verifier,
    )  # fmt: skip
    server.chain_id, server.contract = client.chain_id, client.config.contract_address
    server.provider_urls = (item.url,)
    server.start_background()
    item.service.execution_profile = None  # The older proxy does not commit to a profile.
    jobs = busy(item, 10**6)
    headers = {"Authorization": "Bearer token", "Idempotency-Key": "k", "Content-Type": "application/json"}
    body = json.dumps({"model": market.model, "messages": ASK, "max_tokens": 16, "stream": stream}).encode()
    try:
        with pytest.raises(HTTPError) as refused:
            urlopen(Request(f"{server.base_url}/v1/chat/completions", body, headers), timeout=60)
        assert (refused.value.code, refused.value.headers["x-should-retry"]) == (429, "true")
    finally:
        server.shutdown()
        server.server_close()
    assert len(jobs) > 1 and len(set(jobs)) == 1


def test_the_wallet_never_chooses_the_channel_of_a_stream(tmp_path: Path) -> None:
    wallet = BuyerWallet(tmp_path / "w.db", "0x" + "11" * 32, reader_private_key=b"\x02" * 32)
    with pytest.raises(TypeError, match="channel_id"):
        wallet.chat_completions_stream("m", ASK)
