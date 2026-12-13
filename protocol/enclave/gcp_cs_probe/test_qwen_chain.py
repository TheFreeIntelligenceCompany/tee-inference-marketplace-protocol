"""Focused guards for the Base Sepolia Qwen settlement adapter."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import socket
import subprocess
import time

import pytest
from coincurve import PrivateKey
from eth_utils import keccak
from nacl.public import PrivateKey as ReaderKey
from web3 import Web3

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
)
from timp.recovery import DELIVERY_CHANNEL_ABI, ERC20_ABI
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
