"""Small, hard-pinned Base Sepolia settlement path for the Qwen H100 demo.

This module only operates on Base Sepolia and Circle test USDC. It never reads
wallet material from disk. The caller supplies an isolated testnet key.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
import json
from typing import Any

from coincurve import PrivateKey
from eth_utils import keccak, to_checksum_address
from web3 import Web3
from web3.logs import DISCARD

from timp.recovery import DELIVERY_CHANNEL_ABI, ERC20_ABI, RecoveryError
from timp.wire import (
    AUTH_EOA_ONLY,
    MAX_PACKAGE,
    MIN_PACKAGE,
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    compute_charge,
    domain_separator,
    verify_receipt,
    verify_voucher,
)

CHAIN_ID = 84532
RPC_URL = "https://sepolia.base.org"
DEPOSIT = 1000  # 0.001 USDC, Circle testnet token has six decimals
MAX_TX_GAS = 1_000_000
MAX_TX_FEE_WEI = 200_000_000_000_000  # 0.0002 test ETH per transaction
RATES = (1_000_000, 0, 2_000_000, 0)
DELIVERY_CHANNEL_ADDRESS = "0xA54538446Add7a6cCbb62087eA9a433eA712806e"
TEST_USDC_ADDRESS = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
_DEPLOYMENT_PATH = Path(__file__).resolve().parents[2] / "deployments" / "base-sepolia.json"


def _deployment() -> tuple[str, str]:
    config = json.loads(_DEPLOYMENT_PATH.read_text(encoding="utf-8"))
    if config.get("chain_id") != CHAIN_ID:
        raise RuntimeError("unexpected_deployment_chain")
    contract = to_checksum_address(config["delivery_channel"])
    token = to_checksum_address(config["token"])
    if contract != DELIVERY_CHANNEL_ADDRESS or token != TEST_USDC_ADDRESS:
        raise RuntimeError("deployment_address_mismatch")
    return contract, token


def _read_field(value: Any, name: str, index: int) -> Any:
    """Read a decoded ABI tuple from Web3's mapping or positional representation."""
    if isinstance(value, Mapping):
        return value[name]
    if isinstance(value, (tuple, list)):
        return value[index]
    raise RecoveryError("malformed_claim_tuple")


class DeliveryReader:
    """Verify the deployment and recover direct claims without any signing key."""

    def __init__(self, buyer: str, provider: str):
        self.buyer = to_checksum_address(buyer)
        self.provider = to_checksum_address(provider)
        self.contract_address, self.token_address = _deployment()
        self.w3 = Web3(Web3.HTTPProvider(RPC_URL, request_kwargs={"timeout": 20}))
        if int(self.w3.eth.chain_id) != CHAIN_ID:
            raise RuntimeError("rpc_chain_id_mismatch")
        if not self.w3.is_connected():
            raise RuntimeError("rpc_unavailable")
        if not bytes(self.w3.eth.get_code(self.contract_address)):
            raise RuntimeError("delivery_contract_missing")
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=DELIVERY_CHANNEL_ABI)
        self.token = self.w3.eth.contract(address=self.token_address, abi=ERC20_ABI)
        if to_checksum_address(self.contract.functions.token().call()) != self.token_address:
            raise RuntimeError("contract_token_mismatch")
        self.separator = domain_separator(CHAIN_ID, self.contract_address)
        if bytes(self.contract.functions.domainSeparator().call()) != self.separator:
            raise RuntimeError("contract_domain_mismatch")
        self.amount: int | None = None
        self.block: int | None = None

    def recover(self, tx_hash: str, channel: bytes, job: bytes) -> ClaimEnvelope:
        """Rebuild the claim from one successful canonical on-chain transaction."""
        if len(channel) != 32 or len(job) != 32 or not tx_hash.startswith("0x"):
            raise ValueError("invalid_recovery_reference")
        tx = self.w3.eth.get_transaction(tx_hash)
        mined = self.w3.eth.get_transaction_receipt(tx_hash)
        if int(mined.status) != 1 or to_checksum_address(tx.to) != self.contract_address:
            raise RecoveryError("transaction_not_a_successful_contract_claim")
        if (bytes(tx.hash) != bytes.fromhex(tx_hash[2:])
                or bytes(mined.transactionHash) != bytes(tx.hash)
                or bytes(tx.blockHash) != bytes(mined.blockHash)):
            raise RecoveryError("transaction_reference_mismatch")
        if int(mined.blockNumber) != int(tx.blockNumber):
            raise RecoveryError("transaction_block_mismatch")
        block = self.w3.eth.get_block(mined.blockNumber)
        if bytes(block.hash) != bytes(mined.blockHash):
            raise RecoveryError("transaction_not_canonical")
        fn, args = self.contract.decode_function_input(tx.input)
        if fn.fn_name != "claim":
            raise RecoveryError("transaction_was_not_direct_claim")
        claimed_channel = bytes(args["channel"])
        claimed_receipt = args["receipt"]
        claimed_job = bytes(_read_field(claimed_receipt, "job", 0))
        if claimed_channel != channel or claimed_job != job:
            raise RecoveryError("claim_reference_mismatch")
        delivered = self.contract.events.Delivered().process_receipt(mined, errors=DISCARD)
        recovered = self.contract.events.RecoveryData().process_receipt(mined, errors=DISCARD)
        delivered = [
            x for x in delivered
            if to_checksum_address(x.address) == self.contract_address
            and bytes(x.args.channel) == channel and bytes(x.args.job) == job
        ]
        recovered = [
            x for x in recovered
            if to_checksum_address(x.address) == self.contract_address
            and bytes(x.args.channel) == channel and bytes(x.args.job) == job
        ]
        if len(delivered) != 1 or len(recovered) != 1:
            raise RecoveryError("missing_or_ambiguous_delivery_events")
        event = delivered[0]
        recovery = recovered[0]
        if any(bytes(item.transactionHash) != bytes(mined.transactionHash)
               or bytes(item.blockHash) != bytes(mined.blockHash)
               or int(item.blockNumber) != int(mined.blockNumber)
               for item in (event, recovery)):
            raise RecoveryError("delivery_event_transaction_mismatch")
        encrypted = bytes(args["encrypted"])
        release = bytes(args["release"])
        if (bytes(recovery.args.encrypted) != encrypted or bytes(recovery.args.release) != release
                or bytes(event.args.packageHash) != keccak(encrypted)
                or int(event.args.amount) <= 0):
            raise RecoveryError("claim_input_event_mismatch")
        counters = _read_field(claimed_receipt, "counters", 1)
        envelope = ClaimEnvelope(
            channel=claimed_channel,
            ceiling=int(args["ceiling"]),
            valid_until=int(args["validUntil"]),
            voucher_sig=bytes(args["voucher"]),
            receipt=FinalReceipt(
                job=claimed_job,
                counters=MeterCounts(*[int(v) for v in counters]),
                package_hash=bytes(_read_field(claimed_receipt, "packageHash", 2)),
                release_hash=bytes(_read_field(claimed_receipt, "releaseHash", 3)),
            ),
            witness_sig=bytes(args["witness"]), encrypted=encrypted, release_key=release,
        )
        self.amount = int(event.args.amount)
        self.block = int(mined.blockNumber)
        return envelope


class Chain(DeliveryReader):
    """Testnet-only channel funder, keeper, and independent delivery recoverer."""

    def __init__(self, buyer_key: PrivateKey, provider: str):
        if not isinstance(buyer_key, PrivateKey):
            raise TypeError("buyer_key must be an in-memory coincurve.PrivateKey")
        self.key = buyer_key
        super().__init__(address_from_privkey(buyer_key), provider)
        self.open_tx: str | None = None

    def _send(self, function: Any) -> tuple[str, Any]:
        nonce = self.w3.eth.get_transaction_count(self.buyer, "pending")
        base_fee = int(self.w3.eth.get_block("pending").get("baseFeePerGas", 0))
        estimate = int(function.estimate_gas({"from": self.buyer}))
        if estimate <= 0 or estimate > MAX_TX_GAS:
            raise RuntimeError("transaction_gas_limit_exceeded")
        gas = min(MAX_TX_GAS, max(estimate + estimate // 5, estimate))
        max_fee_limit = MAX_TX_FEE_WEI // gas
        if max_fee_limit <= base_fee:
            raise RuntimeError("transaction_fee_budget_exceeded")
        priority = min(int(self.w3.eth.max_priority_fee), 1_000_000_000, max_fee_limit - base_fee)
        max_fee = min(base_fee * 2 + priority, max_fee_limit)
        if max_fee < base_fee + priority or max_fee <= 0:
            raise RuntimeError("transaction_fee_budget_exceeded")
        tx = function.build_transaction({
            "from": self.buyer,
            "nonce": nonce,
            "chainId": CHAIN_ID,
            "gas": gas,
            "maxFeePerGas": max_fee,
            "maxPriorityFeePerGas": priority,
            "value": 0,
        })
        signed = self.w3.eth.account.sign_transaction(tx, self.key.secret)
        tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
        if int(receipt.status) != 1:
            raise RuntimeError("transaction_failed")
        if int(receipt.gasUsed) * int(receipt.effectiveGasPrice) > MAX_TX_FEE_WEI:
            raise RuntimeError("transaction_fee_budget_exceeded")
        return Web3.to_hex(tx_hash), receipt

    def open(self, terms: ChannelTerms, channel_salt: bytes, *, deposit: int = DEPOSIT) -> bytes:
        """Open a fixed-size legacy or private qualification testnet channel."""
        if type(deposit) is not int or deposit not in (DEPOSIT, 10_000):
            raise ValueError("unsupported test deposit")
        if len(channel_salt) != 32 or not any(channel_salt):
            raise ValueError("channel_salt must be nonzero bytes32")
        if terms.provider != self.provider or terms.rates != RATES or terms.auth_mode != AUTH_EOA_ONLY:
            raise ValueError("unsupported_demo_terms")
        now = int(self.w3.eth.get_block("latest")["timestamp"])
        if not now < terms.deadline <= now + 3600:
            raise ValueError("channel_deadline_must_be_within_one_hour")
        if int(self.w3.eth.get_balance(self.buyer)) <= 0:
            raise RuntimeError("buyer_has_no_test_eth")
        if int(self.token.functions.balanceOf(self.buyer).call()) < deposit:
            raise RuntimeError("buyer_has_insufficient_test_usdc")
        allowance = int(self.token.functions.allowance(self.buyer, self.contract_address).call())
        if allowance != 0:
            raise RuntimeError("buyer_token_allowance_must_be_zero")
        # First transaction grants only the exact demo deposit.
        _, approve_receipt = self._send(self.token.functions.approve(self.contract_address, deposit))
        if int(self.token.functions.allowance(self.buyer, self.contract_address).call()) != deposit:
            raise RuntimeError("exact_token_approval_failed")
        terms_tuple = terms.as_tuple()
        channel = bytes(self.contract.functions.channelFor(self.buyer, channel_salt, terms_tuple, deposit).call())
        if len(channel) != 32 or channel == b"\x00" * 32:
            raise RuntimeError("invalid_channel_id")
        _, opened = self._send(self.contract.functions.open(channel_salt, terms_tuple, deposit))
        funded = self.contract.events.Funded().process_receipt(opened, errors=DISCARD)
        if len(funded) != 1 or bytes(funded[0].args.channel) != channel:
            raise RuntimeError("funded_event_mismatch")
        state = self.contract.functions.state(channel).call()
        if to_checksum_address(state[1]) != self.buyer or int(state[2]) != deposit or bool(state[4]):
            raise RuntimeError("opened_channel_state_mismatch")
        self.open_tx = Web3.to_hex(opened.transactionHash)
        return channel

    def settle(self, envelope: ClaimEnvelope) -> str:
        """Use the demo buyer as the keeper to submit one verified paid claim."""
        channel = bytes(envelope.channel)
        receipt = envelope.receipt
        state = self.contract.functions.state(channel).call()
        terms_raw, buyer, deposited, spent, closed = state
        if not buyer or closed or int(self.w3.eth.get_block("latest")["timestamp"]) >= envelope.valid_until:
            raise RuntimeError("inactive_or_expired_channel")
        terms = ChannelTerms(
            provider=terms_raw[0], meter=terms_raw[1], reader=bytes(terms_raw[2]),
            deadline=int(terms_raw[3]), rates=tuple(terms_raw[4]), auth_mode=int(terms_raw[5]),
        )
        if terms.provider != self.provider or terms.rates != RATES or terms.auth_mode != AUTH_EOA_ONLY:
            raise RuntimeError("unsupported_demo_channel_terms")
        if envelope.valid_until > terms.deadline:
            raise RuntimeError("claim_expiry_exceeds_channel_deadline")
        if int(deposited) != DEPOSIT or bytes(receipt.job) == b"\x00" * 32:
            raise RuntimeError("invalid_demo_channel")
        if int(self.contract.functions.paidJob(channel, receipt.job).call()):
            raise RuntimeError("job_already_paid")
        if not verify_voucher(
            self.separator,
            JobVoucher(channel, receipt.job, envelope.ceiling, envelope.valid_until),
            envelope.voucher_sig,
            to_checksum_address(buyer),
        ):
            raise RuntimeError("buyer_voucher_invalid")
        if not verify_receipt(self.separator, channel, receipt, envelope.witness_sig, terms.meter):
            raise RuntimeError("meter_receipt_invalid")
        if not MIN_PACKAGE <= len(envelope.encrypted) <= MAX_PACKAGE:
            raise RuntimeError("invalid_delivery_size")
        if keccak(envelope.encrypted) != receipt.package_hash or keccak(envelope.release_key) != receipt.release_hash:
            raise RuntimeError("delivery_commitment_mismatch")
        if envelope.ceiling != DEPOSIT or envelope.ceiling > int(deposited) - int(spent):
            raise RuntimeError("invalid_demo_spend_ceiling")
        amount = compute_charge(receipt.counters, terms.rates)
        if amount <= 0 or amount > envelope.ceiling:
            raise RuntimeError("invalid_claim_amount")
        credit_before = int(self.contract.functions.credit(terms.provider).call())
        fn = self.contract.functions.claim(
            channel, envelope.ceiling, envelope.valid_until, envelope.voucher_sig,
            receipt.as_tuple(), envelope.witness_sig, envelope.encrypted, envelope.release_key,
        )
        tx_hash, mined = self._send(fn)
        delivered = self.contract.events.Delivered().process_receipt(mined, errors=DISCARD)
        recovered = self.contract.events.RecoveryData().process_receipt(mined, errors=DISCARD)
        if (len(delivered) != 1 or len(recovered) != 1
                or bytes(delivered[0].args.channel) != channel
                or bytes(delivered[0].args.job) != receipt.job
                or bytes(delivered[0].args.packageHash) != receipt.package_hash
                or bytes(recovered[0].args.channel) != channel
                or bytes(recovered[0].args.job) != receipt.job
                or bytes(recovered[0].args.encrypted) != envelope.encrypted
                or bytes(recovered[0].args.release) != envelope.release_key
                or int(delivered[0].args.amount) != amount):
            raise RuntimeError("settlement_event_mismatch")
        if not self.contract.functions.paidJob(channel, receipt.job).call():
            raise RuntimeError("job_not_marked_paid")
        credit_after = int(self.contract.functions.credit(terms.provider).call())
        if credit_after - credit_before != amount:
            raise RuntimeError("seller_credit_mismatch")
        self.amount = amount
        self.block = int(mined.blockNumber)
        return tx_hash
