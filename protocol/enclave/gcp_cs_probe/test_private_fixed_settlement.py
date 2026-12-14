"""End-to-end synthetic fixed-v2 receipt, handoff, keeper, and recovery test."""

import json
from pathlib import Path
import shutil
import socket
import subprocess
import time

import pytest
from coincurve import PrivateKey
from eth_utils import keccak, to_checksum_address
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as ReaderKey
from web3 import Web3

import private_receipt
import private_relay
from private_handoff import export_claim, import_claim
from private_receipt import DEPOSIT, RATES, SELLER, Session
from private_relay import run_keeper, status, store
from qwen_chain import CHAIN_ID, MAX_TX_FEE_WEI, MAX_TX_GAS
from test_private_fixed_delivery import FIXED_BYTES, _fixed_settings
from test_private_receipt import ATTESTATION_REF, MODEL_ID, RUNTIME_ID, _result
from timp.keeper import KeeperService
from timp.wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    JobVoucher,
    address_from_privkey,
    channel_id,
    compute_charge,
    domain_separator,
    sign_voucher,
    terms_to_dict,
    voucher_to_dict,
)


def _session_payload(contract, buyer_key, meter_key, signer_key, reader_key):
    settings = _fixed_settings()
    buyer = address_from_privkey(buyer_key)
    meter = address_from_privkey(meter_key)
    signer = address_from_privkey(signer_key)
    deadline = int(time.time()) + 900
    channel_salt = keccak(b"fixed-v2 synthetic local Anvil channel")
    terms = ChannelTerms(
        provider=SELLER,
        meter=meter,
        reader=bytes(reader_key.public_key),
        deadline=deadline,
        rates=RATES,
        auth_mode=AUTH_EOA_ONLY,
    )
    chat = {
        "messages": [
            {"role": "system", "content": "Keep this synthetic test private."},
            {"role": "user", "content": "Return the synthetic test result."},
        ],
        "tools": [{"type": "function", "function": {
            "name": "lookup", "parameters": {"type": "object"},
        }}],
    }
    session = Session(MODEL_ID, RUNTIME_ID, settings, ATTESTATION_REF, meter, signer)
    salt = keccak(b"fixed-v2 synthetic local Anvil job")
    channel = channel_id(CHAIN_ID, contract.address, buyer, channel_salt, terms, DEPOSIT)
    job = session.job(chat, salt)
    voucher = JobVoucher(channel, job, DEPOSIT, deadline - 60)
    voucher_sig = sign_voucher(
        buyer_key, domain_separator(CHAIN_ID, contract.address), voucher,
    )
    payload = {
        "chat": chat,
        "salt": salt.hex(),
        "terms": terms_to_dict(terms),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": voucher_sig.hex(),
        "settings": settings,
        "buyer": buyer,
        "channel_salt": channel_salt.hex(),
        "deposit": DEPOSIT,
    }
    return session, payload, terms, channel_salt


def test_fixed_v2_claim_handoff_keeper_settlement_gas_and_buyer_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    anvil = shutil.which("anvil")
    protocol_root = Path(__file__).resolve().parents[2]
    token_artifact = protocol_root / "contracts" / "out" / "MockUSDC.sol" / "MockUSDC.json"
    channel_artifact = protocol_root / "contracts" / "out" / "DeliveryChannel.sol" / "DeliveryChannel.json"
    if not anvil or not token_artifact.exists() or not channel_artifact.exists():
        pytest.skip("local Anvil and Foundry artifacts are required")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen(
        [anvil, "--host", "127.0.0.1", "--port", str(port), "--chain-id", str(CHAIN_ID),
         "--block-base-fee-per-gas", "1", "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        w3 = Web3(Web3.HTTPProvider(f"http://127.0.0.1:{port}", request_kwargs={"timeout": 5}))
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("local Anvil exited before RPC became ready")
            if w3.is_connected():
                break
            time.sleep(0.05)
        assert w3.is_connected()
        assert int(w3.eth.chain_id) == CHAIN_ID

        buyer_key = PrivateKey()
        keeper_key = PrivateKey()
        meter_key = PrivateKey()
        signer_key = PrivateKey()
        reader_key = ReaderKey.generate()
        deployer = w3.eth.accounts[0]
        buyer_account = w3.eth.account.from_key(buyer_key.secret)
        for address in (buyer_account.address, address_from_privkey(keeper_key)):
            funded = w3.provider.make_request("anvil_setBalance", [address, hex(10**19)])
            assert "error" not in funded

        def send_signed(function, account, gas: int):
            tx = function.build_transaction({
                "from": account.address,
                "nonce": w3.eth.get_transaction_count(account.address),
                "chainId": CHAIN_ID,
                "gas": gas,
                "gasPrice": int(w3.eth.gas_price),
            })
            signed = w3.eth.account.sign_transaction(tx, account.key)
            tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
            assert receipt.status == 1
            return receipt

        def deploy(path: Path, *constructor_args):
            artifact = json.loads(path.read_text(encoding="utf-8"))
            factory = w3.eth.contract(
                abi=artifact["abi"], bytecode=artifact["bytecode"]["object"],
            )
            tx_hash = factory.constructor(*constructor_args).transact(
                {"from": deployer, "gas": 6_000_000},
            )
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
            assert receipt.status == 1
            return w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])

        token = deploy(token_artifact)
        contract_full = deploy(channel_artifact, token.address)
        contract = w3.eth.contract(
            address=contract_full.address, abi=private_relay.DELIVERY_CHANNEL_ABI,
        )
        monkeypatch.setattr(private_receipt, "CONTRACT", to_checksum_address(contract.address))
        monkeypatch.setattr(private_relay, "DELIVERY_CHANNEL_ADDRESS", to_checksum_address(contract.address))
        monkeypatch.setattr(private_relay, "TEST_USDC_ADDRESS", to_checksum_address(token.address))
        monkeypatch.setattr(private_relay, "_connect", lambda: (w3, contract))

        session, payload, terms, channel_salt = _session_payload(
            contract, buyer_key, meter_key, signer_key, reader_key,
        )
        channel = bytes(contract.functions.channelFor(
            payload["buyer"], channel_salt,
            (terms.provider, terms.meter, terms.reader, terms.deadline, terms.rates, terms.auth_mode),
            DEPOSIT,
        ).call())
        assert channel == bytes.fromhex(payload["voucher"]["channel"][2:])
        token.functions.mint(payload["buyer"], DEPOSIT).transact({"from": deployer})
        send_signed(token.functions.approve(contract.address, DEPOSIT), buyer_account, 100_000)
        send_signed(
            contract.functions.open(
                channel_salt,
                (terms.provider, terms.meter, terms.reader, terms.deadline, terms.rates, terms.auth_mode),
                DEPOSIT,
            ),
            buyer_account,
            500_000,
        )

        envelope = session.execute(payload, meter_key, signer_key, _result)
        charge = session.check(payload, envelope)
        assert len(envelope.encrypted) == FIXED_BYTES == 16_384
        assert charge == compute_charge(envelope.receipt.counters, RATES)

        collector_outbox = tmp_path / "collector" / "outbox.json"
        keeper_outbox = tmp_path / "keeper" / "outbox.json"
        assert store(
            collector_outbox, envelope, buyer=payload["buyer"], meter=session.meter,
        ) is True
        handoff = export_claim(collector_outbox, envelope.channel, envelope.receipt.job)
        assert import_claim(keeper_outbox, handoff) is True
        assert status(collector_outbox, channel=envelope.channel, job=envelope.receipt.job)["state"] == "pending"
        assert status(keeper_outbox, channel=envelope.channel, job=envelope.receipt.job)["state"] == "pending"
        assert len(bytes.fromhex(json.loads(handoff)["envelope"]["encrypted"][2:])) == FIXED_BYTES

        gas_estimates: list[int] = []
        estimate_gas = w3.eth.estimate_gas

        def capture_estimate(transaction, *args, **kwargs):
            estimate = int(estimate_gas(transaction, *args, **kwargs))
            gas_estimates.append(estimate)
            return estimate

        monkeypatch.setattr(w3.eth, "estimate_gas", capture_estimate)
        service_settings = []

        def anvil_service_factory(service_w3, service_contract, **kwargs):
            service_settings.append(dict(kwargs))
            request_blocking = service_w3.manager.request_blocking

            def bounded_local_priority_quote(method, *args, **kwargs):
                if method == "eth_maxPriorityFeePerGas":
                    return hex(10_000_000)
                return request_blocking(method, *args, **kwargs)

            # Anvil reports a 1 gwei floor, above this demo's 20M wei cap. Keep
            # KeeperService's production fee caps unchanged and give only this
            # loopback fixture a fee quote that fits within them.
            monkeypatch.setattr(
                service_w3.manager, "request_blocking", bounded_local_priority_quote,
            )
            return KeeperService(service_w3, service_contract, **kwargs)

        result = run_keeper(
            keeper_outbox, keeper_key=keeper_key,
            expected_keeper=address_from_privkey(keeper_key),
            service_factory=anvil_service_factory,
        )
        assert len(service_settings) == 1
        configured = service_settings[0]
        assert configured["gas_limit"] == MAX_TX_GAS
        assert configured["max_gas_per_cycle"] == MAX_TX_GAS
        assert configured["max_fee_per_gas_wei"] == MAX_TX_FEE_WEI // MAX_TX_GAS
        assert configured["max_priority_fee_per_gas_wei"] == min(
            20_000_000, MAX_TX_FEE_WEI // MAX_TX_GAS,
        )
        assert gas_estimates and 0 < min(gas_estimates) <= max(gas_estimates) <= MAX_TX_GAS
        assert max(gas_estimates) > FIXED_BYTES * 4

        tx = w3.eth.get_transaction(result["tx"])
        receipt = w3.eth.get_transaction_receipt(result["tx"])
        assert int(receipt["gasUsed"]) <= max(gas_estimates)
        assert int(receipt["gasUsed"]) <= MAX_TX_GAS
        assert result["l2_fee_wei"] == int(receipt["gasUsed"]) * int(receipt["effectiveGasPrice"])
        assert int(receipt["effectiveGasPrice"]) <= configured["max_fee_per_gas_wei"]
        print(
            "fixed-v2 local Anvil: "
            f"gas_estimate={max(gas_estimates)} gas_used={int(receipt['gasUsed'])} "
            f"effective_gas_price_wei={int(receipt['effectiveGasPrice'])} "
            f"transaction_fee_wei={result['l2_fee_wei']} charge_micro_usdc={charge}"
        )
        assert tx["to"] == contract.address
        assert result["amount"] == charge
        assert int(contract.functions.credit(SELLER).call()) == charge
        assert contract.functions.paidJob(envelope.channel, envelope.receipt.job).call()
        assert status(keeper_outbox, channel=envelope.channel, job=envelope.receipt.job)["state"] == "settled"
        assert status(collector_outbox, channel=envelope.channel, job=envelope.receipt.job)["state"] == "pending"

        settled_copy = keeper_outbox.read_bytes()
        assert import_claim(keeper_outbox, handoff) is False
        assert keeper_outbox.read_bytes() == settled_copy
        repeated = run_keeper(
            keeper_outbox, keeper_key=keeper_key,
            expected_keeper=address_from_privkey(keeper_key),
            service_factory=anvil_service_factory,
        )
        assert repeated == result
        assert int(contract.functions.credit(SELLER).call()) == charge

        recovered = session.recover(payload, envelope, reader_key)
        assert recovered["content"] == _result(None)["content"]
        assert recovered["tool_calls"] == _result(None)["tool_calls"]
        with pytest.raises(CryptoError):
            session.recover(payload, envelope, ReaderKey.generate())
    finally:
        proc.terminate()
        proc.wait(timeout=5)
