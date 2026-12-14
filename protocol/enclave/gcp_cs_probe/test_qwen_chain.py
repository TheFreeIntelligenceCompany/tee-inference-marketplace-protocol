"""Focused guards for the Base Sepolia Qwen settlement adapter."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import socket
import subprocess
import time
from types import SimpleNamespace as NS

import pytest
from coincurve import PrivateKey
from eth_utils import keccak
from nacl.public import PrivateKey as ReaderKey
from web3 import Web3
from web3.logs import DISCARD

from qwen_chain import (
    CHAIN_ID,
    DEPOSIT,
    MAX_TX_FEE_WEI,
    MAX_TX_GAS,
    RPC_URL,
    RATES,
    Chain,
    _deployment,
    _read_field,
    _accepted_claim_entries,
)
import private_relay
from timp.recovery import DELIVERY_CHANNEL_ABI, ERC20_ABI, RecoveryError
from timp.wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    domain_separator,
    encrypt_delivery,
    sign_receipt,
    sign_voucher,
)


def test_adapter_is_pinned_to_base_sepolia_and_circle_test_usdc():
    contract, token = _deployment()
    manifest = json.loads(
        (Path(__file__).resolve().parents[2] / "deployments" / "base-sepolia.json").read_text()
    )
    assert CHAIN_ID == 84532
    assert RPC_URL == "https://sepolia.base.org"
    assert manifest["chain_id"] == CHAIN_ID
    assert contract == manifest["delivery_channel"]
    assert token == manifest["token"]
    assert token == "0x036CbD53842c5426634e7929541eC2318f3dCF7e"


def test_demo_payment_and_transaction_caps_are_small_and_fixed():
    assert DEPOSIT == 1000  # 0.001 USDC
    assert RATES == (1_000_000, 0, 2_000_000, 0)
    assert MAX_TX_GAS == 1_000_000
    assert MAX_TX_FEE_WEI == 200_000_000_000_000


def test_claim_receipt_tuple_fields_accept_named_web3_mapping():
    raw = {
        "job": b"j" * 32,
        "counters": (4, 0, 3, 0),
        "packageHash": b"p" * 32,
        "releaseHash": b"r" * 32,
    }
    assert _read_field(raw, "job", 0) == b"j" * 32
    assert _read_field(raw, "counters", 1) == (4, 0, 3, 0)
    assert _read_field(raw, "packageHash", 2) == b"p" * 32
    assert _read_field(raw, "releaseHash", 3) == b"r" * 32


def test_claim_receipt_tuple_fields_accept_positional_web3_tuple():
    raw = (b"j" * 32, (4, 0, 3, 0), b"p" * 32, b"r" * 32)
    assert _read_field(raw, "job", 0) == b"j" * 32
    assert _read_field(raw, "counters", 1) == (4, 0, 3, 0)
    assert _read_field(raw, "packageHash", 2) == b"p" * 32
    assert _read_field(raw, "releaseHash", 3) == b"r" * 32


def test_constructor_rejects_raw_or_missing_keys_before_network_access():
    with pytest.raises(TypeError, match="in-memory coincurve"):
        Chain(b"secret", "0x0000000000000000000000000000000000000001")


@pytest.mark.parametrize("salt", [b"", b"\x00" * 32, b"short"])
def test_open_rejects_invalid_salt_before_network_write(salt):
    chain = Chain.__new__(Chain)
    with pytest.raises(ValueError, match="channel_salt"):
        chain.open(None, salt)


def test_local_anvil_open_claim_and_recover_positive_path():
    """Exercise channel funding, direct keeper claim, and event-based recovery locally."""
    anvil = shutil.which("anvil")
    root = Path(__file__).resolve().parents[2]
    mock_path = root / "contracts" / "out" / "MockUSDC.sol" / "MockUSDC.json"
    delivery_path = root / "contracts" / "out" / "DeliveryChannel.sol" / "DeliveryChannel.json"
    if not anvil or not mock_path.exists() or not delivery_path.exists():
        pytest.skip("local Anvil and Foundry contract artifacts are required")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    rpc_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [anvil, "--host", "127.0.0.1", "--port", str(port), "--chain-id", str(CHAIN_ID),
         "--block-base-fee-per-gas", "1",
         "--mnemonic", "test test test test test test test test test test test junk", "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 5}))
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("local Anvil exited before RPC became ready")
            if w3.is_connected():
                break
            time.sleep(0.05)
        assert int(w3.eth.chain_id) == CHAIN_ID

        buyer_key = PrivateKey(bytes.fromhex("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"))
        seller_key = PrivateKey(bytes.fromhex("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"))
        meter_key = PrivateKey()
        buyer = address_from_privkey(buyer_key)
        seller = address_from_privkey(seller_key)
        deployer = buyer

        def deploy(path: Path, *args):
            artifact = json.loads(path.read_text())
            factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
            tx_hash = factory.constructor(*args).transact({"from": deployer, "gas": 6_000_000})
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
            assert receipt.status == 1
            return w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])

        token_full = deploy(mock_path)
        contract = deploy(delivery_path, token_full.address)
        token_full.functions.mint(buyer, DEPOSIT).transact({"from": deployer})

        chain = Chain.__new__(Chain)
        chain.key = buyer_key
        chain.buyer = buyer
        chain.provider = seller
        chain.contract_address = Web3.to_checksum_address(contract.address)
        chain.token_address = Web3.to_checksum_address(token_full.address)
        chain.w3 = w3
        chain.contract = w3.eth.contract(address=contract.address, abi=DELIVERY_CHANNEL_ABI)
        chain.token = w3.eth.contract(address=token_full.address, abi=ERC20_ABI)
        chain.separator = domain_separator(CHAIN_ID, chain.contract_address)
        chain.open_tx = chain.amount = chain.block = None

        reader = ReaderKey.generate()
        meter = address_from_privkey(meter_key)
        now = int(w3.eth.get_block("latest")["timestamp"])
        deadline = now + 1800
        terms = ChannelTerms(
            provider=seller, meter=meter, reader=bytes(reader.public_key), deadline=deadline,
            rates=RATES, auth_mode=AUTH_EOA_ONLY,
        )
        channel_id = chain.open(terms, b"c" * 32)
        assert chain.open_tx and len(channel_id) == 32

        job = b"j" * 32
        valid_until = deadline - 1
        voucher = JobVoucher(channel_id, job, DEPOSIT, valid_until)
        voucher_sig = sign_voucher(buyer_key, chain.separator, voucher)
        encrypted, release_key = encrypt_delivery(channel_id, job, reader.public_key, b"hello from H100 demo")
        receipt = FinalReceipt(
            job=job,
            counters=MeterCounts(1, 0, 1, 0),
            package_hash=keccak(encrypted),
            release_hash=keccak(release_key),
        )
        envelope = ClaimEnvelope(
            channel=channel_id, ceiling=DEPOSIT, valid_until=valid_until,
            voucher_sig=voucher_sig, receipt=receipt,
            witness_sig=sign_receipt(meter_key, chain.separator, channel_id, receipt),
            encrypted=encrypted, release_key=release_key,
        )
        tx_hash = chain.settle(envelope)
        assert chain.amount == 3
        assert chain.block is not None
        recovered = chain.recover(tx_hash, channel_id, job)
        assert recovered == envelope
        assert contract.functions.paidJob(channel_id, job).call()
        assert contract.functions.credit(seller).call() == 3
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_local_anvil_recovers_one_accepted_entry_from_mixed_settle_many(monkeypatch):
    """Recover the accepted row when the batch also skips its duplicate and accepts another job."""
    anvil = shutil.which("anvil")
    root = Path(__file__).resolve().parents[2]
    mock_path = root / "contracts" / "out" / "MockUSDC.sol" / "MockUSDC.json"
    delivery_path = root / "contracts" / "out" / "DeliveryChannel.sol" / "DeliveryChannel.json"
    if not anvil or not mock_path.exists() or not delivery_path.exists():
        pytest.skip("local Anvil and Foundry contract artifacts are required")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    rpc_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [anvil, "--host", "127.0.0.1", "--port", str(port), "--chain-id", str(CHAIN_ID),
         "--block-base-fee-per-gas", "1",
         "--mnemonic", "test test test test test test test test test test test junk", "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    try:
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 5}))
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("local Anvil exited before RPC became ready")
            if w3.is_connected():
                break
            time.sleep(0.05)
        buyer_key = PrivateKey(bytes.fromhex("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"))
        seller_key = PrivateKey(bytes.fromhex("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"))
        meter_key = PrivateKey()
        buyer, seller = address_from_privkey(buyer_key), address_from_privkey(seller_key)

        def deploy(path: Path, *args):
            artifact = json.loads(path.read_text())
            factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
            receipt = w3.eth.wait_for_transaction_receipt(
                factory.constructor(*args).transact({"from": buyer, "gas": 6_000_000}))
            assert receipt.status == 1
            return w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])

        token = deploy(mock_path)
        contract = deploy(delivery_path, token.address)
        channel_deposit = 10_000
        token.functions.mint(buyer, channel_deposit).transact({"from": buyer})
        reader = ReaderKey.generate()
        meter = address_from_privkey(meter_key)
        now = int(w3.eth.get_block("latest")["timestamp"])
        terms = ChannelTerms(provider=seller, meter=meter, reader=bytes(reader.public_key),
                             deadline=now + 1800, rates=RATES, auth_mode=AUTH_EOA_ONLY)
        salt = b"b" * 32
        channel = contract.functions.channelFor(buyer, salt, terms.as_tuple(), channel_deposit).call()
        token.functions.approve(contract.address, channel_deposit).transact({"from": buyer})
        contract.functions.open(salt, terms.as_tuple(), channel_deposit).transact({"from": buyer})

        def envelope(job: bytes, content: bytes):
            valid_until = terms.deadline - 1
            voucher = JobVoucher(channel, job, DEPOSIT, valid_until)
            signature = sign_voucher(buyer_key, domain_separator(CHAIN_ID, contract.address), voucher)
            encrypted, release = encrypt_delivery(channel, job, reader.public_key, content)
            receipt = FinalReceipt(job, MeterCounts(1, 0, 1, 0), keccak(encrypted), keccak(release))
            return ClaimEnvelope(channel, DEPOSIT, valid_until, signature, receipt,
                                 sign_receipt(meter_key, domain_separator(CHAIN_ID, contract.address), channel, receipt),
                                 encrypted, release)

        target = envelope(b"t" * 32, b"target result")
        other = envelope(b"o" * 32, b"other result")
        def row(item):
            return (item.channel, item.ceiling, item.valid_until, item.voucher_sig,
                    item.receipt.as_tuple(), item.witness_sig, item.encrypted, item.release_key)

        changed_target = list(row(target))
        changed_target[6] = b"z" * len(target.encrypted)
        entries = [row(target), row(other), tuple(changed_target)]
        tx_hash = contract.functions.settleMany(entries).transact({"from": seller, "gas": 2_000_000})
        mined = w3.eth.wait_for_transaction_receipt(tx_hash)
        assert mined.status == 1
        delivered_logs = contract.events.Delivered().process_receipt(mined, errors=DISCARD)
        recovery_logs = contract.events.RecoveryData().process_receipt(mined, errors=DISCARD)
        skipped_logs = contract.events.Skipped().process_receipt(mined, errors=DISCARD)
        assert len(delivered_logs) == len(recovery_logs) == 2
        assert [(int(item.args.index), bytes(item.args.channel), bytes(item.args.job))
                for item in skipped_logs] == [(2, channel, target.receipt.job)]

        chain = Chain.__new__(Chain)
        chain.buyer, chain.provider = buyer, seller
        chain.contract_address = Web3.to_checksum_address(contract.address)
        chain.w3 = w3
        chain.contract = w3.eth.contract(address=contract.address, abi=DELIVERY_CHANNEL_ABI)
        chain.separator = domain_separator(CHAIN_ID, chain.contract_address)
        recovered = chain.recover(Web3.to_hex(tx_hash), channel, target.receipt.job)
        assert recovered == target
        assert contract.functions.paidJob(channel, target.receipt.job).call()
        assert contract.functions.paidJob(channel, other.receipt.job).call()
        assert int(contract.functions.credit(seller).call()) == 6
        monkeypatch.setattr(private_relay, "DELIVERY_CHANNEL_ADDRESS", Web3.to_checksum_address(contract.address))
        order = {"channel": "0x" + channel.hex(), "job": "0x" + target.receipt.job.hex()}
        canonical = private_relay._canonical_delivery(
            w3, chain.contract, order, target, from_block=int(mined.blockNumber))
        assert canonical["tx"] == Web3.to_hex(tx_hash)
        assert canonical["amount"] == 3
        altered = envelope(target.receipt.job, b"different result")
        with pytest.raises(private_relay.RelayError, match="settlement_event_mismatch"):
            private_relay._canonical_delivery(
                w3, chain.contract, order, altered, from_block=int(mined.blockNumber))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_batch_event_indices_select_accepted_duplicate_and_reject_wrong_skip_event():
    receipt_data = {"job": b"j" * 32, "counters": (1, 0, 1, 0), "packageHash": b"p" * 32,
                    "releaseHash": b"r" * 32}
    target = {"channel": b"c" * 32, "ceiling": DEPOSIT, "validUntil": 1000,
              "voucher": b"v" * 65, "receipt": receipt_data, "witness": b"w" * 65,
              "encrypted": b"e" * 64, "release": b"r" * 32}
    duplicate = dict(target, encrypted=b"z" * len(target["encrypted"]))
    row = dict(target)
    args = {"entries": [row, duplicate]}
    common = dict(address="0x0000000000000000000000000000000000000001",
                  transactionHash=b"t" * 32, blockHash=b"h" * 32, blockNumber=10)
    delivered = NS(**common, logIndex=0, args=NS(channel=target["channel"], job=receipt_data["job"],
                   packageHash=receipt_data["packageHash"], amount=3))
    recovered = NS(**common, logIndex=1, args=NS(channel=target["channel"], job=receipt_data["job"],
                   encrypted=target["encrypted"], release=target["release"]))
    skipped = NS(**common, logIndex=2, args=NS(index=1, channel=target["channel"],
                  job=receipt_data["job"], reason=b"already paid"))

    class Events:
        def Delivered(self):
            return NS(process_receipt=lambda *_a, **_k: [delivered])

        def RecoveryData(self):
            return NS(process_receipt=lambda *_a, **_k: [recovered])

        def Skipped(self):
            return NS(process_receipt=lambda *_a, **_k: [skipped])

    contract = NS(address=common["address"], events=Events())
    accepted = _accepted_claim_entries(contract, {"transactionHash": b"t" * 32, "blockHash": b"h" * 32,
                                "blockNumber": 10}, "settleMany", args)
    assert list(accepted) == [0]

    bad_skip = NS(**common, logIndex=2, args=NS(index=1, channel=target["channel"],
                    job=b"x" * 32, reason=b"already paid"))
    contract.events.Skipped = lambda: NS(process_receipt=lambda *_a, **_k: [bad_skip])
    with pytest.raises(RecoveryError, match="settlement_skip_input_mismatch"):
        _accepted_claim_entries(contract, {"transactionHash": b"t" * 32, "blockHash": b"h" * 32,
                                    "blockNumber": 10}, "settleMany", args)
