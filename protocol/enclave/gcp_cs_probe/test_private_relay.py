"""Durable encrypted-claim handoff and keeper restart regressions."""

from __future__ import annotations

import json
from pathlib import Path
import stat
import shutil
import socket
import subprocess
import time
from types import SimpleNamespace as NS

import pytest
from coincurve import PrivateKey
from eth_utils import keccak, to_checksum_address
from web3 import Web3
from web3.exceptions import TimeExhausted, TransactionNotFound

import private_relay
from private_events import read_logs
from private_relay import RelayError, run_keeper, status, store
from qwen_chain import CHAIN_ID
from timp.keeper import KeeperService
from timp.wire import (
    AUTH_EOA_ONLY,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    domain_separator,
    envelope_to_dict,
    sign_receipt,
    sign_voucher,
)


BUYER_KEY = PrivateKey(b"b" * 32)
METER_KEY = PrivateKey(b"m" * 32)
KEEPER_KEY = PrivateKey(b"k" * 32)
BUYER = address_from_privkey(BUYER_KEY)
METER = address_from_privkey(METER_KEY)
KEEPER = address_from_privkey(KEEPER_KEY)
SELLER = "0x2E58DB06a32EAF5Bb9969cF118d6E88Aefdf5AC1"
CHANNEL = b"c" * 32
JOB = b"j" * 32
DEPOSIT = 10_000
RATES = (1_000_000, 0, 2_000_000, 0)
CONTRACT = "0xA54538446Add7a6cCbb62087eA9a433eA712806e"


def claim(*, buyer_key: PrivateKey = BUYER_KEY, meter_key: PrivateKey = METER_KEY,
          encrypted: bytes = b"e" * 64, validity_sec: int = 840,
          channel: bytes = CHANNEL, job: bytes = JOB) -> ClaimEnvelope:
    separator = domain_separator(84532, CONTRACT)
    release = b"r" * 32
    voucher = JobVoucher(channel, job, DEPOSIT, int(time.time()) + validity_sec)
    receipt = FinalReceipt(job, MeterCounts(1, 0, 1, 0), keccak(encrypted), keccak(release))
    return ClaimEnvelope(
        channel, DEPOSIT, voucher.valid_until,
        sign_voucher(buyer_key, separator, voucher), receipt,
        sign_receipt(meter_key, separator, channel, receipt), encrypted, release,
    )


def test_store_persists_only_public_identities_and_encrypted_claim(tmp_path: Path):
    path = tmp_path / "outbox.json"
    env = claim()

    assert store(path, env, buyer=BUYER, meter=METER) is True

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    record = json.loads(path.read_text())
    assert set(record) == {"version", "orders"}
    order = record["orders"][0]
    assert order["channel"] == "0x" + CHANNEL.hex()
    assert order["job"] == "0x" + JOB.hex()
    assert order["buyer"] == BUYER and order["meter"] == METER
    assert order["envelope"] == envelope_to_dict(env)
    assert "prompt" not in path.read_text() and "completion" not in path.read_text()
    assert status(path, channel=CHANNEL, job=JOB) == {
        "channel": "0x" + CHANNEL.hex(), "job": "0x" + JOB.hex(),
        "buyer": BUYER, "meter": METER, "state": "pending",
        "tx": None, "block": None, "amount": None,
    }


def test_duplicate_store_is_idempotent_but_conflicting_claim_is_rejected(tmp_path: Path):
    path = tmp_path / "outbox.json"
    env = claim()
    assert store(path, env, buyer=BUYER, meter=METER) is True
    before = path.read_bytes()

    assert store(path, env, buyer=BUYER, meter=METER) is False
    assert path.read_bytes() == before

    different = claim(encrypted=b"x" * 64)
    with pytest.raises(RelayError, match="duplicate_order_conflict"):
        store(path, different, buyer=BUYER, meter=METER)
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "envelope,buyer,meter,reason",
    [
        (claim(buyer_key=PrivateKey(b"x" * 32)), BUYER, METER, "buyer_voucher_invalid"),
        (claim(meter_key=PrivateKey(b"x" * 32)), BUYER, METER, "meter_receipt_invalid"),
        (claim(), "0x0000000000000000000000000000000000000000", METER, "invalid_buyer"),
        (claim(), BUYER, "0x0000000000000000000000000000000000000000", "invalid_meter"),
    ],
)
def test_store_rejects_invalid_identity_or_signature_without_creating_file(
    tmp_path: Path, envelope: ClaimEnvelope, buyer: str, meter: str, reason: str
):
    path = tmp_path / "outbox.json"
    with pytest.raises(RelayError, match=reason):
        store(path, envelope, buyer=buyer, meter=meter)
    assert not path.exists()


def test_store_rejects_unencrypted_or_over_ceiling_claim(tmp_path: Path):
    path = tmp_path / "outbox.json"
    env = claim()
    with pytest.raises(RelayError):
        store(path, ClaimEnvelope(
            env.channel, DEPOSIT + 1, env.valid_until, env.voucher_sig,
            env.receipt, env.witness_sig, env.encrypted, env.release_key,
        ), buyer=BUYER, meter=METER)
    assert not path.exists()


def test_store_rejects_claim_validity_beyond_demo_window(tmp_path: Path):
    with pytest.raises(RelayError, match="claim_validity_exceeds_demo_limit"):
        store(tmp_path / "outbox.json", claim(validity_sec=901), buyer=BUYER, meter=METER)


def test_store_rejects_symlink_and_unsafe_directory(tmp_path: Path):
    env = claim()
    real = tmp_path / "real.json"
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(RelayError):
        store(link, env, buyer=BUYER, meter=METER)
    assert not real.exists()

    unsafe = tmp_path / "unsafe"
    unsafe.mkdir(mode=0o755)
    unsafe.chmod(0o755)
    with pytest.raises(RelayError, match="unsafe_outbox_directory"):
        store(unsafe / "outbox.json", env, buyer=BUYER, meter=METER)


class _FakeContract:
    address = CONTRACT

    def decode_function_input(self, tx_input):
        envelope = self.envelope
        return type("Function", (), {"fn_name": "claim"})(), {
            "channel": CHANNEL, "ceiling": DEPOSIT, "validUntil": envelope.valid_until,
            "voucher": envelope.voucher_sig, "witness": envelope.witness_sig,
            "encrypted": envelope.encrypted, "release": envelope.release_key,
            "receipt": {"job": JOB, "counters": (1, 0, 1, 0),
                        "packageHash": envelope.receipt.package_hash,
                        "releaseHash": envelope.receipt.release_hash},
        }

    class functions:
        @staticmethod
        def token():
            return type("Call", (), {"call": lambda self: private_relay.TEST_USDC_ADDRESS})()

        @staticmethod
        def domainSeparator():
            return type("Call", (), {"call": lambda self: domain_separator(84532, CONTRACT)})()

        @staticmethod
        def state(channel):
            terms = (SELLER, METER, b"x" * 32, int(time.time()) + 3600, RATES, AUTH_EOA_ONLY)
            return type("Call", (), {"call": lambda self, **kwargs: (terms, BUYER, DEPOSIT, 0, False)})()

        @staticmethod
        def paidJob(channel, job):
            return type("Call", (), {"call": lambda self, **kwargs: True})()

    class events:
        class Delivered:
            @staticmethod
            def get_logs(**kwargs):
                return [{"address": CONTRACT, "args": {
                    "channel": CHANNEL, "job": JOB, "packageHash": keccak(b"e" * 64), "amount": 3,
                }, "transactionHash": b"t" * 32, "blockHash": b"h" * 32, "blockNumber": 100}]

            @staticmethod
            def process_receipt(_receipt, errors):
                assert errors.name == "Discard"
                env = _FakeContract.current.envelope
                return [NS(address=CONTRACT, transactionHash=_receipt["transactionHash"],
                           blockHash=_receipt["blockHash"], blockNumber=_receipt["blockNumber"], logIndex=0, args=NS(
                               channel=env.channel, job=env.receipt.job,
                               packageHash=env.receipt.package_hash, amount=3))]

        class RecoveryData:
            @staticmethod
            def get_logs(**kwargs):
                return [{"address": CONTRACT, "args": {
                    "channel": CHANNEL, "job": JOB, "encrypted": b"e" * 64, "release": b"r" * 32,
                }, "transactionHash": b"t" * 32, "blockHash": b"h" * 32, "blockNumber": 100}]

            @staticmethod
            def process_receipt(_receipt, errors):
                assert errors.name == "Discard"
                env = _FakeContract.current.envelope
                return [NS(address=CONTRACT, transactionHash=_receipt["transactionHash"],
                           blockHash=_receipt["blockHash"], blockNumber=_receipt["blockNumber"], logIndex=1, args=NS(
                               channel=env.channel, job=env.receipt.job,
                               encrypted=env.encrypted, release=env.release_key))]

        class Skipped:
            @staticmethod
            def process_receipt(_receipt, errors):
                assert errors.name == "Discard"
                return []

    current = None

    def __init__(self, envelope: ClaimEnvelope | None = None):
        self.envelope = envelope or claim()
        _FakeContract.current = self

class _OrderSelectionContract:
    address = CONTRACT

    def __init__(self, paid_jobs=()):
        self.paid_jobs = set(paid_jobs)

        class Functions:
            def paidJob(inner_self, channel, job):
                key = (bytes(channel), bytes(job))
                return type("Call", (), {"call": lambda self: key in self_owner.paid_jobs})()

        self_owner = self
        self.functions = Functions()


@pytest.mark.parametrize("expired_is_mined", [False, True])
def test_keeper_skips_expired_pending_order_but_reconciles_mined_expired_order(
    tmp_path: Path, monkeypatch, expired_is_mined: bool
):
    path = tmp_path / "outbox.json"
    expired = claim(channel=b"x" * 32, job=b"a" * 32, validity_sec=-1)
    payable = claim(channel=b"y" * 32, job=b"b" * 32, validity_sec=600)
    store(path, expired, buyer=BUYER, meter=METER)
    store(path, payable, buyer=BUYER, meter=METER)
    paid_jobs = {(expired.channel, expired.receipt.job)} if expired_is_mined else set()
    contract = _OrderSelectionContract(paid_jobs)
    monkeypatch.setattr(private_relay, "_connect", lambda **kwargs: (_FakeWeb3(), contract))
    monkeypatch.setattr(private_relay, "_validate_live_channel", lambda _c, _o, _e, **kw: True)
    monkeypatch.setattr(private_relay, "_legacy_paid_job_floor", lambda *_args: 100)

    def canonical(_w3, _contract, order, _env, *, from_block=None, search_floor=None):
        selected_job = bytes.fromhex(order["job"][2:])
        expected = expired if expired_is_mined else payable
        if selected_job != expected.receipt.job:
            return None
        return {"tx": "0x" + (b"t" * 32).hex(), "block": 100,
                "block_hash": "0x" + (b"h" * 32).hex(), "amount": 3,
                "l2_fee_wei": 21_000_000_000_000, "l1_fee_wei": 77}

    monkeypatch.setattr(private_relay, "_canonical_delivery", canonical)
    result = run_keeper(
        path, keeper_key=KEEPER_KEY, expected_keeper=KEEPER,
        service_factory=_Service,
    )

    expected = expired if expired_is_mined else payable
    assert result["channel"] == "0x" + expected.channel.hex()
    assert result["job"] == "0x" + expected.receipt.job.hex()
    if not expired_is_mined:
        assert status(path, channel=expired.channel, job=expired.receipt.job)["state"] == "pending"

class _FakeWeb3:
    class eth:
        chain_id = CHAIN_ID
        block_number = 100

        @staticmethod
        def get_code(address):
            return b"contract"

        @staticmethod
        def get_block(identifier):
            return {"number": 100, "hash": b"h" * 32}

        @staticmethod
        def get_transaction_receipt(tx_hash):
            return {"status": 1, "transactionHash": b"t" * 32,
                    "blockNumber": 100, "blockHash": b"h" * 32,
                    "contractAddress": CONTRACT,
                    "gasUsed": 21_000, "effectiveGasPrice": 1_000_000_000,
                    "l1Fee": 77}

        @staticmethod
        def get_transaction(tx_hash):
            return {"to": CONTRACT, "input": b"encoded", "hash": b"t" * 32,
                    "blockHash": b"h" * 32, "blockNumber": 100}


class _Service:
    def __init__(self, w3, contract, **kwargs):
        assert kwargs["private_key"] == KEEPER_KEY.secret
        assert kwargs["expected_chain_id"] == CHAIN_ID
        self.kwargs = kwargs
        self.w3 = _FakeWeb3()
        self.contract = _FakeContract()
        self.sender = KEEPER

    def settle_envelopes(self, envelopes, **kwargs):
        assert len(envelopes) == 1
        assert kwargs == {"filter_expired": False, "use_single_claim": True}
        return type("Report", (), {
            "delivered": [type("Delivered", (), {
                "channel": CHANNEL, "job": JOB, "amount": 3,
                "tx_hash": b"t" * 32,
            })()],
            "already_paid": [], "skipped": [], "errors": [],
        })()


def test_canonical_delivery_rejects_nonclaim_nonbatch_transaction():
    contract = _FakeContract()
    contract.decode_function_input = lambda _tx_input: (
        type("Function", (), {"fn_name": "transfer"})(), {}
    )
    order = {"channel": "0x" + CHANNEL.hex(), "job": "0x" + JOB.hex(),
             "reconciliation_floor": 100}
    with pytest.raises(RelayError, match="settlement_transaction_function_unapproved"):
        private_relay._canonical_delivery(_FakeWeb3(), contract, order, claim())


def test_canonical_delivery_accepts_only_exact_accepted_settle_many_entry(monkeypatch):
    env = claim()
    contract = _FakeContract(env)
    entry = {
        "channel": env.channel, "ceiling": env.ceiling, "validUntil": env.valid_until,
        "voucher": env.voucher_sig, "witness": env.witness_sig,
        "encrypted": env.encrypted, "release": env.release_key,
        "receipt": {"job": env.receipt.job, "counters": env.receipt.counters.as_tuple(),
                    "packageHash": env.receipt.package_hash, "releaseHash": env.receipt.release_hash},
    }
    contract.decode_function_input = lambda _tx_input: (
        type("Function", (), {"fn_name": "settleMany"})(), {"entries": [entry]}
    )
    monkeypatch.setattr(private_relay, "_deployment_block", lambda _w3: 99)
    monkeypatch.setattr(_FakeWeb3.eth, "block_number", 100)
    class Paid:
        def call(self, **kwargs):
            return True
    monkeypatch.setattr(contract.functions, "paidJob", lambda *_args: Paid())
    order = {"channel": "0x" + env.channel.hex(), "job": "0x" + env.receipt.job.hex(),
             "reconciliation_floor": 100}
    result = private_relay._canonical_delivery(_FakeWeb3(), contract, order, env)
    assert result["tx"] == "0x" + (b"t" * 32).hex()

    altered = dict(entry, voucher=b"x" * 65)
    contract.decode_function_input = lambda _tx_input: (
        type("Function", (), {"fn_name": "settleMany"})(), {"entries": [altered]}
    )
    with pytest.raises(RelayError, match="settlement_transaction_input_mismatch"):
        private_relay._canonical_delivery(_FakeWeb3(), contract, order, env)


def test_keeper_reconciles_paid_order_and_exposes_public_settlement_status(tmp_path: Path, monkeypatch):
    path = tmp_path / "outbox.json"
    env = claim()
    contract = _FakeContract(env)
    monkeypatch.setattr(private_relay, "_deployment_block", lambda _w3: 99)
    class PaidCall:
        def call(self, *, block_identifier=None):
            return block_identifier is None or block_identifier >= 100
    monkeypatch.setattr(contract.functions, "paidJob", lambda *_args: PaidCall())
    monkeypatch.setattr(private_relay, "_connect", lambda **kwargs: (_FakeWeb3(), contract))
    store(path, env, buyer=BUYER, meter=METER)

    result = run_keeper(
        path, key_path=tmp_path / "keeper-private" / "key",
        keeper_key=KEEPER_KEY, expected_keeper=KEEPER,
        service_factory=_Service,
    )

    assert result == {"channel": "0x" + CHANNEL.hex(), "job": "0x" + JOB.hex(),
                      "buyer": BUYER, "meter": METER, "state": "settled",
                      "tx": "0x" + (b"t" * 32).hex(), "block": 100, "amount": 3,
                      "l2_fee_wei": 21_000_000_000_000, "l1_fee_wei": 77}
    assert status(path, channel=CHANNEL, job=JOB) == result


def test_status_rejects_saved_settlement_missing_from_canonical_chain(tmp_path: Path, monkeypatch):
    path = tmp_path / "outbox.json"
    env = claim()
    store(path, env, buyer=BUYER, meter=METER)
    private_relay._persist_settlement(
        path, CHANNEL, JOB,
        {"tx": "0x" + (b"t" * 32).hex(), "block": 100,
         "block_hash": "0x" + (b"h" * 32).hex(), "amount": 3},
    )
    monkeypatch.setattr(private_relay, "_connect", lambda: (_FakeWeb3(), _FakeContract(env)))
    monkeypatch.setattr(_FakeContract.events.Delivered, "get_logs", lambda _self, **kwargs: [])
    monkeypatch.setattr(_FakeContract.events.RecoveryData, "get_logs", lambda _self, **kwargs: [])

    with pytest.raises(RelayError, match="settlement_not_canonical"):
        status(path, channel=CHANNEL, job=JOB)


def test_keeper_wrong_address_never_constructs_service_or_sends(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(private_relay, "_connect", lambda **kwargs: (_FakeWeb3(), _FakeContract()))
    path = tmp_path / "outbox.json"
    store(path, claim(), buyer=BUYER, meter=METER)
    called = []

    def factory(**kwargs):
        called.append(kwargs)
        return _Service(**kwargs)

    with pytest.raises(RelayError, match="keeper_key_mismatch"):
        run_keeper(path, keeper_key=KEEPER_KEY, expected_keeper=BUYER, service_factory=factory)
    assert called == []
    assert status(path, channel=CHANNEL, job=JOB)["state"] == "pending"


def test_keeper_malformed_and_duplicate_public_identifiers_fail_closed(tmp_path: Path):
    path = tmp_path / "outbox.json"
    path.write_text("not-json")
    path.chmod(0o600)
    with pytest.raises(RelayError, match="outbox_unreadable"):
        status(path, channel=CHANNEL, job=JOB)

    path.write_text(json.dumps({"version": 1, "orders": []}))
    path.chmod(0o600)
    with pytest.raises(RelayError, match="order_not_found"):
        status(path, channel=CHANNEL, job=JOB)


def test_status_rejects_private_canary_in_unknown_envelope_field_before_rpc(tmp_path: Path, monkeypatch):
    path = tmp_path / "outbox.json"
    store(path, claim(), buyer=BUYER, meter=METER)
    data = json.loads(path.read_text())
    canary = "PRIVATE_CANARY_prompt_never_echo"
    data["orders"][0]["envelope"]["private_prompt"] = canary
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    poisoned_bytes = path.read_bytes()
    rpc_calls = []
    monkeypatch.setattr(private_relay, "_connect", lambda **_kwargs: rpc_calls.append(True))

    with pytest.raises(RelayError) as error:
        status(path, channel=CHANNEL, job=JOB)

    assert canary not in str(error.value)
    assert rpc_calls == []
    with pytest.raises(RelayError):
        store(path, claim(), buyer=BUYER, meter=METER)
    assert path.read_bytes() == poisoned_bytes


@pytest.mark.parametrize("value", [True, 1.0, "1"])
def test_reject_status_with_coerced_signed_counter(tmp_path, value):
    path = tmp_path / "outbox.json"
    store(path, claim(), buyer=BUYER, meter=METER)
    data = json.loads(path.read_text())
    data["orders"][0]["envelope"]["receipt"]["counters"]["visible"] = value
    path.write_text(json.dumps(data))
    with pytest.raises(RelayError, match="outbox_malformed"):
        status(path, channel=CHANNEL, job=JOB)


def test_status_rejects_freeform_state_before_projection(tmp_path: Path):
    path = tmp_path / "outbox.json"
    store(path, claim(), buyer=BUYER, meter=METER)
    data = json.loads(path.read_text())
    canary = "PRIVATE_CANARY_state"
    data["orders"][0]["state"] = canary
    path.write_text(json.dumps(data))
    path.chmod(0o600)

    with pytest.raises(RelayError) as error:
        status(path, channel=CHANNEL, job=JOB)

    assert canary not in str(error.value)


def test_outbox_accepts_valid_legacy_pending_order_without_reconciliation_floor(tmp_path: Path):
    path = tmp_path / "outbox.json"
    store(path, claim(), buyer=BUYER, meter=METER)
    data = json.loads(path.read_text())
    data["orders"][0].pop("reconciliation_floor")
    path.write_text(json.dumps(data))
    path.chmod(0o600)

    assert status(path, channel=CHANNEL, job=JOB)["state"] == "pending"


def test_cli_has_independent_keeper_and_status_modes():
    parser = private_relay._parser()
    keeper = parser.parse_args(["keeper", "--outbox", "outbox.json", "--expected-keeper", KEEPER])
    assert keeper.mode == "keeper"
    status_args = parser.parse_args(["status", "--outbox", "outbox.json", "--channel", "0x" + CHANNEL.hex(), "--job", "0x" + JOB.hex()])
    assert status_args.mode == "status"


def test_anvil_claim_survives_keeper_restart_after_lost_local_status(tmp_path: Path, monkeypatch):
    """A mined claim is recovered from canonical events after the keeper loses its result."""
    anvil = shutil.which("anvil")
    root = Path(__file__).resolve().parents[2]
    mock_path = root / "contracts" / "out" / "MockUSDC.sol" / "MockUSDC.json"
    delivery_path = root / "contracts" / "out" / "DeliveryChannel.sol" / "DeliveryChannel.json"
    if not anvil or not mock_path.exists() or not delivery_path.exists():
        pytest.skip("local Anvil and Foundry artifacts are required")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen(
        [anvil, "--host", "127.0.0.1", "--port", str(port), "--chain-id", str(CHAIN_ID),
         "--block-base-fee-per-gas", "1",
         "--mnemonic", "test test test test test test test test test test test junk", "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    try:
        w3 = Web3(Web3.HTTPProvider(f"http://127.0.0.1:{port}", request_kwargs={"timeout": 5}))
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("local Anvil exited before RPC became ready")
            if w3.is_connected():
                break
            time.sleep(0.05)
        assert int(w3.eth.chain_id) == CHAIN_ID

        buyer_key = PrivateKey(bytes.fromhex("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"))
        keeper_key = PrivateKey(bytes.fromhex("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"))
        meter_key = PrivateKey(b"m" * 32)
        buyer = address_from_privkey(buyer_key)
        deployer = w3.eth.accounts[0]

        def deploy(artifact_path: Path, *args):
            artifact = json.loads(artifact_path.read_text())
            factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
            tx_hash = factory.constructor(*args).transact({"from": deployer, "gas": 6_000_000})
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
            assert receipt.status == 1
            return w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])

        token = deploy(mock_path)
        contract_full = deploy(delivery_path, token.address)
        contract = w3.eth.contract(address=contract_full.address, abi=private_relay.DELIVERY_CHANNEL_ABI)
        token.functions.mint(buyer, DEPOSIT).transact({"from": deployer})
        token.functions.approve(contract.address, DEPOSIT).transact({"from": buyer})
        now = int(w3.eth.get_block("latest")["timestamp"])
        deadline = now + 900
        salt = b"s" * 32
        terms = (SELLER, METER, b"r" * 32, deadline, RATES, AUTH_EOA_ONLY)
        channel = bytes(contract.functions.channelFor(buyer, salt, terms, DEPOSIT).call())
        contract.functions.open(salt, terms, DEPOSIT).transact({"from": buyer})
        job = b"j" * 32
        valid_until = deadline - 60
        encrypted = b"ciphertext only".ljust(64, b"x")
        release = b"r" * 32
        separator = domain_separator(CHAIN_ID, contract.address)
        voucher = JobVoucher(channel, job, DEPOSIT, valid_until)
        receipt = FinalReceipt(job, MeterCounts(1, 0, 1, 0), keccak(encrypted), keccak(release))
        env = ClaimEnvelope(channel, DEPOSIT, valid_until, sign_voucher(buyer_key, separator, voucher), receipt,
                            sign_receipt(meter_key, separator, channel, receipt), encrypted, release)

        monkeypatch.setattr(private_relay, "DELIVERY_CHANNEL_ADDRESS", to_checksum_address(contract.address))
        monkeypatch.setattr(private_relay, "TEST_USDC_ADDRESS", to_checksum_address(token.address))
        monkeypatch.setattr(private_relay, "_connect", lambda: (w3, contract))
        outbox = tmp_path / "outbox.json"
        store(outbox, env, buyer=buyer, meter=METER)
        seller_credit_before = int(contract.functions.credit(SELLER).call())

        # Anvil mines immediately, but simulate an RPC timeout for receipt polling
        # and one transiently hidden receipt. KeeperService must keep its WAL intent.
        wait_for_receipt = w3.eth.wait_for_transaction_receipt
        get_receipt = w3.eth.get_transaction_receipt
        rpc_state = {"hide_receipt": False}

        def timeout_after_mine(tx_hash, *args, **kwargs):
            wait_for_receipt(tx_hash, *args, **kwargs)
            rpc_state["hide_receipt"] = True
            raise TimeExhausted()

        def hide_once(tx_hash):
            if rpc_state["hide_receipt"]:
                rpc_state["hide_receipt"] = False
                raise TransactionNotFound(tx_hash)
            return get_receipt(tx_hash)

        w3.eth.wait_for_transaction_receipt = timeout_after_mine
        w3.eth.get_transaction_receipt = hide_once
        canonical = private_relay._canonical_delivery

        def timeout_canonical_scan(*args, **kwargs):
            raise RelayError("simulated_keeper_termination_after_send")

        monkeypatch.setattr(private_relay, "_canonical_delivery", timeout_canonical_scan)

        reports = []

        def anvil_service_factory(service_w3, service_contract, **kwargs):
            # Local Anvil has no cost and reports a 1 gwei priority floor; production
            # runs retain the 0.0002 test-ETH total transaction fee ceiling.
            kwargs["max_fee_per_gas_wei"] = 2_000_000_000
            kwargs["max_priority_fee_per_gas_wei"] = 1_000_000_000
            service = KeeperService(service_w3, service_contract, **kwargs)
            settle = service.settle_envelopes

            def capture_report(*args, **call_kwargs):
                report = settle(*args, **call_kwargs)
                reports.append({"skipped": [item.reason for item in report.skipped],
                                "errors": report.errors, "delivered": report.delivered})
                return report

            service.settle_envelopes = capture_report
            return service

        with pytest.raises(RelayError, match="simulated_keeper_termination_after_send"):
            run_keeper(outbox, keeper_key=keeper_key, expected_keeper=address_from_privkey(keeper_key),
                       service_factory=anvil_service_factory)
        assert reports, repr(reports)
        assert reports and reports[0]["skipped"], repr(reports)
        assert status(outbox, channel=channel, job=job)["state"] == "pending"
        paid_credit = int(contract.functions.credit(SELLER).call())
        assert paid_credit - seller_credit_before == 3
        assert contract.functions.paidJob(channel, job).call()
        wal_path = outbox.with_name(outbox.name + ".keeper-state.json")
        assert wal_path.exists()

        # New process, no buyer or meter signing key: recover exactly one canonical
        # payment and publish its public coordinates without submitting another claim.
        del buyer_key, meter_key
        w3.eth.wait_for_transaction_receipt = wait_for_receipt
        w3.eth.get_transaction_receipt = get_receipt
        monkeypatch.setattr(private_relay, "_canonical_delivery", canonical)
        result = run_keeper(outbox, keeper_key=keeper_key, expected_keeper=address_from_privkey(keeper_key))
        assert result == {
            "channel": "0x" + channel.hex(), "job": "0x" + job.hex(),
            "buyer": buyer, "meter": METER, "state": "settled",
            "tx": result["tx"], "block": result["block"], "amount": 3,
            "l2_fee_wei": result["l2_fee_wei"], "l1_fee_wei": result["l1_fee_wei"],
        }
        assert int(contract.functions.credit(SELLER).call()) == paid_credit
        assert not wal_path.exists()
        assert status(outbox, channel=channel, job=job) == result
        repeated = run_keeper(outbox, keeper_key=keeper_key,
                              expected_keeper=address_from_privkey(keeper_key))
        assert repeated == result
        assert int(contract.functions.credit(SELLER).call()) == paid_credit
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_cli_only_uses_keeper_accepted_by_trial_buyer(monkeypatch, tmp_path):
    from qwen_keeper import KEEPER as expected
    called = []
    def run(outbox, **kwargs):
        called.append(kwargs["expected_keeper"])
        return {}
    monkeypatch.setattr(private_relay, "run_keeper", run)
    args = ["keeper", "--outbox", str(tmp_path / "orders.json"), "--expected-keeper"]
    assert private_relay.main([*args, BUYER]) == 2
    assert not called
    assert private_relay.main([*args, expected]) == 0
    assert called == [expected]


def test_reconciliation_limits_each_log_query_and_preserves_both_edges(monkeypatch):
    scanned = []
    def page(**kw):
        low, high = kw["from_block"], kw["to_block"]
        if high - low + 1 > 180:
            raise RuntimeError("RPC rejected range")
        scanned.append((low, high))
        return []
    monkeypatch.setattr(_FakeWeb3.eth, "block_number", 2000)
    event = type("Event", (), {"get_logs": staticmethod(page)})()
    assert read_logs(event, 1000, 2000, {}) == []
    assert sorted(i for a, b in scanned for i in range(a, b+1)) == list(range(1000, 2001))


def test_paid_restart_searches_from_durable_floor_after_more_than_1000_blocks(monkeypatch):
    env = claim()
    contract = _FakeContract(env)
    scanned = []
    paid_queries = []
    monkeypatch.setattr(_FakeWeb3.eth, "block_number", 2_500)
    monkeypatch.setattr(_FakeWeb3.eth, "get_transaction_receipt", staticmethod(
        lambda _tx: {"status": 1, "transactionHash": b"t" * 32,
                     "blockNumber": 1_200, "blockHash": b"h" * 32,
                     "gasUsed": 21_000, "effectiveGasPrice": 1_000_000_000,
                     "l1Fee": 77}))
    monkeypatch.setattr(_FakeWeb3.eth, "get_transaction", staticmethod(
        lambda _tx: {"to": CONTRACT, "input": b"encoded", "hash": b"t" * 32,
                     "blockHash": b"h" * 32, "blockNumber": 1_200}))

    def delivered(**kwargs):
        low, high = kwargs["from_block"], kwargs["to_block"]
        scanned.append((low, high))
        if low <= 1_200 <= high:
            return [{"address": CONTRACT, "args": {
                "channel": CHANNEL, "job": JOB, "packageHash": env.receipt.package_hash,
                "amount": 3,
            }, "transactionHash": b"t" * 32, "blockHash": b"h" * 32, "blockNumber": 1_200}]
        return []

    def recovery(**kwargs):
        low, high = kwargs["from_block"], kwargs["to_block"]
        if low <= 1_200 <= high:
            return [{"address": CONTRACT, "args": {
                "channel": CHANNEL, "job": JOB, "encrypted": env.encrypted,
                "release": env.release_key,
            }, "transactionHash": b"t" * 32, "blockHash": b"h" * 32, "blockNumber": 1_200}]
        return []

    monkeypatch.setattr(_FakeContract.events.Delivered, "get_logs", staticmethod(delivered))
    monkeypatch.setattr(_FakeContract.events.RecoveryData, "get_logs", staticmethod(recovery))
    class PaidCall:
        def call(self, *, block_identifier):
            paid_queries.append(block_identifier)
            return block_identifier >= 1_200
    monkeypatch.setattr(contract.functions, "paidJob", lambda *_args: PaidCall())
    order = {"channel": "0x" + CHANNEL.hex(), "job": "0x" + JOB.hex(),
             "reconciliation_floor": 100}

    result = private_relay._canonical_delivery(_FakeWeb3(), contract, order, env)

    assert result["block"] == 1_200
    assert scanned == [(1_200, 1_200)]
    assert paid_queries[0] == 100 and paid_queries[1] == 2_500
    assert len(paid_queries) <= 14


def test_paginated_history_still_rejects_mismatched_recovery_event(monkeypatch):
    env = claim()
    contract = _FakeContract(env)
    monkeypatch.setattr(_FakeWeb3.eth, "block_number", 2_500)

    def delivered(**kwargs):
        if kwargs["from_block"] <= 1_200 <= kwargs["to_block"]:
            return [{"address": CONTRACT, "args": {
                "channel": CHANNEL, "job": JOB, "packageHash": env.receipt.package_hash,
                "amount": 3,
            }, "transactionHash": b"t" * 32, "blockHash": b"h" * 32, "blockNumber": 1_200}]
        return []

    def recovery(**kwargs):
        if kwargs["from_block"] <= 1_200 <= kwargs["to_block"]:
            return [{"address": CONTRACT, "args": {
                "channel": CHANNEL, "job": b"x" * 32, "encrypted": env.encrypted,
                "release": env.release_key,
            }, "transactionHash": b"t" * 32, "blockHash": b"h" * 32, "blockNumber": 1_200}]
        return []

    monkeypatch.setattr(_FakeContract.events.Delivered, "get_logs", staticmethod(delivered))
    monkeypatch.setattr(_FakeContract.events.RecoveryData, "get_logs", staticmethod(recovery))
    class PaidCall:
        def call(self, *, block_identifier):
            return block_identifier >= 1_200
    monkeypatch.setattr(contract.functions, "paidJob", lambda *_args: PaidCall())
    order = {"channel": "0x" + CHANNEL.hex(), "job": "0x" + JOB.hex(),
             "reconciliation_floor": 100}
    with pytest.raises(RelayError, match="settlement_event_mismatch"):
        private_relay._canonical_delivery(_FakeWeb3(), contract, order, env)


def test_legacy_paid_history_fails_closed_without_historical_state(monkeypatch):
    monkeypatch.setattr(private_relay, "_deployment_block", lambda _w3: 50, raising=False)
    monkeypatch.setattr(_FakeWeb3.eth, "block_number", 500)
    contract = _FakeContract()
    class Unavailable:
        def call(self, **kwargs):
            raise RuntimeError("historical state unavailable")
    contract.functions.paidJob = lambda *_args: Unavailable()
    with pytest.raises(RelayError, match="historical_paid_job_unavailable_use_archive_rpc"):
        private_relay._legacy_paid_job_floor(
            _FakeWeb3(), contract,
            {"channel": "0x" + CHANNEL.hex(), "job": "0x" + JOB.hex(), "buyer": BUYER}, claim())


def test_legacy_history_binary_searches_paid_job_from_pinned_deployment(monkeypatch):
    monkeypatch.setattr(private_relay, "_deployment_block", lambda _w3: 50)
    monkeypatch.setattr(_FakeWeb3.eth, "block_number", 500)
    contract = _FakeContract()
    queried = []
    class PaidState:
        def call(self, *, block_identifier):
            queried.append(block_identifier)
            return block_identifier >= 100
    contract.functions.paidJob = lambda *_args: PaidState()
    assert private_relay._legacy_paid_job_floor(
        _FakeWeb3(), contract,
        {"channel": "0x" + CHANNEL.hex(), "job": "0x" + JOB.hex(), "buyer": BUYER},
        claim()) == 100
    assert queried[0] == 50 and queried[1] == 500
    assert len(queried) <= 12


def test_legacy_outbox_without_floor_is_accepted_and_marked_unknown(tmp_path: Path):
    path = tmp_path / "outbox.json"
    store(path, claim(), buyer=BUYER, meter=METER)
    data = json.loads(path.read_text())
    data["orders"][0].pop("reconciliation_floor")
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    loaded = private_relay._read_db(path)
    assert loaded["orders"][0]["reconciliation_floor"] is None


def test_keeper_persists_first_observed_floor_before_submitting_claim(tmp_path: Path, monkeypatch):
    path = tmp_path / "outbox.json"
    store(path, claim(), buyer=BUYER, meter=METER)
    contract = _FakeContract()
    class PaidCall:
        def call(self, *, block_identifier=None):
            return True
    monkeypatch.setattr(contract.functions, "paidJob", lambda *_args: PaidCall())
    monkeypatch.setattr(private_relay, "_connect", lambda **kwargs: (_FakeWeb3(), contract))
    observations = []
    monkeypatch.setattr(
        private_relay, "_validate_live_channel",
        lambda _contract, _order, _env, *, block_identifier: observations.append(block_identifier) or False,
    )
    monkeypatch.setattr(private_relay, "_canonical_delivery", lambda *args, **kwargs: {
        "tx": "0x" + (b"t" * 32).hex(), "block": 100,
        "block_hash": "0x" + (b"h" * 32).hex(), "amount": 3,
        "l2_fee_wei": 1, "l1_fee_wei": 1,
    })

    class CheckingService(_Service):
        def settle_envelopes(self, *args, **kwargs):
            saved = private_relay._read_db(path)["orders"][0]["reconciliation_floor"]
            assert saved == _FakeWeb3.eth.block_number
            return super().settle_envelopes(*args, **kwargs)

    run_keeper(path, keeper_key=KEEPER_KEY, expected_keeper=KEEPER,
               service_factory=CheckingService)
    assert observations == [_FakeWeb3.eth.block_number]
