"""Unit tests for Keeper batch-economics & profitability guardrails."""

from __future__ import annotations

import importlib.util
import json
import secrets
from http.server import ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen

from coincurve import PrivateKey as SigningKey
from eth_account import Account
from eth_utils import keccak
from web3.exceptions import TransactionNotFound

from timp.keeper import (
    KeeperConfig,
    KeeperCycleReport,
    KeeperService,
    PendingTxConflictError,
    PendingTxIntent,
    SettlementReport,
    _MAX_FIRST_SEEN_CACHE,
    _build_arg_parser,
    _settlement_report_to_dict,
)
from timp.wire import (
    AUTH_EOA_ONLY,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    compute_charge,
    domain_separator,
    sign_receipt,
    sign_voucher,
)

CHAIN_ID = 31337
CONTRACT_ADDR = "0x" + "44" * 20
# 1_000_000 micro-USDC per 1M tokens => 1 micro-USDC per uncached token.
RATES = (1_000_000, 500_000, 2_000_000, 2_000_000)


class _EconomicsHarness:
    """In-memory stub Web3 + DeliveryChannel contract for deterministic keeper tests."""

    def __init__(
        self,
        *,
        now: int = 1_700_000_000,
        base_fee_wei: int = 1_000_000_000,  # 1 gwei
        priority_fee_wei: int = 100_000_000,  # 0.1 gwei
        claim_gas: int = 150_000,
        batch_gas_per_item: int = 120_000,
    ) -> None:
        self.buyer_sk = SigningKey()
        self.buyer_addr = address_from_privkey(self.buyer_sk)
        self.provider_addr = address_from_privkey(SigningKey())
        self.meter_sk = SigningKey()
        self.meter_addr = address_from_privkey(self.meter_sk)
        self.keeper_sender = address_from_privkey(SigningKey())
        self.sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)

        self.now = now
        self.base_fee_wei = base_fee_wei
        self.priority_fee_wei = priority_fee_wei
        self.claim_gas = claim_gas
        self.batch_gas_per_item = batch_gas_per_item
        self.block_num = 200
        self.block_hash = b"\xaa" * 32

        self.channels: dict[bytes, tuple[tuple[Any, ...], str, int, int, bool]] = {}
        self.paid_jobs: set[tuple[bytes, bytes]] = set()
        self.delivered_by_tx: dict[bytes, list[dict[str, Any]]] = {}
        self.tx_hashes: list[bytes] = []

        harness = self

        class _Eth:
            @property
            def chain_id(self) -> int:
                return CHAIN_ID

            @property
            def block_number(self) -> int:
                return harness.block_num

            @property
            def max_priority_fee(self) -> int:
                return harness.priority_fee_wei

            @property
            def gas_price(self) -> int:
                return harness.base_fee_wei + harness.priority_fee_wei

            def get_block(self, _ident: Any = "latest") -> dict[str, Any]:
                return {
                    "number": harness.block_num,
                    "hash": harness.block_hash,
                    "timestamp": harness.now,
                    "baseFeePerGas": harness.base_fee_wei,
                }

            def wait_for_transaction_receipt(
                self, tx_hash: bytes, timeout: float = 120.0
            ) -> dict[str, Any]:
                return {
                    "transactionHash": tx_hash,
                    "gasUsed": harness.claim_gas,
                    "status": 1,
                    "blockNumber": harness.block_num,
                    "blockHash": harness.block_hash,
                    "logs": [],
                }

        class _Contract:
            address = CONTRACT_ADDR

            class events:
                @staticmethod
                def Delivered() -> Any:
                    class _Ev:
                        @staticmethod
                        def process_receipt(receipt: Any, errors: Any = None) -> list[dict[str, Any]]:
                            return list(harness.delivered_by_tx.get(bytes(receipt["transactionHash"]), []))

                    return _Ev()

                @staticmethod
                def Skipped() -> Any:
                    class _Ev:
                        @staticmethod
                        def process_receipt(receipt: Any, errors: Any = None) -> list[dict[str, Any]]:
                            return []

                    return _Ev()

            class functions:
                @staticmethod
                def domainSeparator() -> Any:
                    class _Fn:
                        @staticmethod
                        def call() -> bytes:
                            return harness.sep

                    return _Fn()

                @staticmethod
                def state(ch: bytes) -> Any:
                    class _Fn:
                        @staticmethod
                        def call() -> tuple[Any, ...]:
                            return harness.channels[ch]

                    return _Fn()

                @staticmethod
                def paidJob(ch: bytes, job: bytes) -> Any:
                    class _Fn:
                        @staticmethod
                        def call(block_identifier: Any = None) -> bool:
                            return (ch, job) in harness.paid_jobs

                    return _Fn()

                @staticmethod
                def claim(*args: Any) -> Any:
                    ch = args[0]
                    receipt_tuple = args[4]
                    job = receipt_tuple[0]
                    counters = receipt_tuple[1]
                    pkg_hash = receipt_tuple[2]

                    class _Fn:
                        @staticmethod
                        def estimate_gas(_tx: Any = None) -> int:
                            return harness.claim_gas

                        @staticmethod
                        def call(_tx: Any = None) -> Any:
                            return None

                        @staticmethod
                        def transact(_tx: Any = None) -> bytes:
                            txh = secrets.token_bytes(32)
                            harness.tx_hashes.append(txh)
                            harness.paid_jobs.add((ch, job))
                            terms = harness.channels[ch][0]
                            amt = compute_charge(counters, terms[4])
                            harness.delivered_by_tx[txh] = [
                                {
                                    "args": {
                                        "channel": ch,
                                        "job": job,
                                        "amount": amt,
                                        "packageHash": pkg_hash,
                                    }
                                }
                            ]
                            return txh

                    return _Fn()

                @staticmethod
                def settleMany(entries: list[tuple[Any, ...]]) -> Any:
                    class _Fn:
                        @staticmethod
                        def estimate_gas(_tx: Any = None) -> int:
                            return 50_000 + harness.batch_gas_per_item * len(entries)

                        @staticmethod
                        def call(_tx: Any = None) -> int:
                            return len(entries)

                        @staticmethod
                        def transact(_tx: Any = None) -> bytes:
                            txh = secrets.token_bytes(32)
                            harness.tx_hashes.append(txh)
                            logs: list[dict[str, Any]] = []
                            for entry in entries:
                                ch = entry[0]
                                receipt_tuple = entry[4]
                                job = receipt_tuple[0]
                                counters = receipt_tuple[1]
                                pkg_hash = receipt_tuple[2]
                                harness.paid_jobs.add((ch, job))
                                terms = harness.channels[ch][0]
                                amt = compute_charge(counters, terms[4])
                                logs.append(
                                    {
                                        "args": {
                                            "channel": ch,
                                            "job": job,
                                            "amount": amt,
                                            "packageHash": pkg_hash,
                                        }
                                    }
                                )
                            harness.delivered_by_tx[txh] = logs
                            return txh

                    return _Fn()

        node = SimpleNamespace(make_request=lambda *_: {"result": hex(harness.priority_fee_wei)})
        self.w3 = SimpleNamespace(eth=_Eth(), provider=node)
        self.contract = _Contract()

    def make_envelope(
        self,
        *,
        charge_micro_usdc: int = 100,
        expires_in_sec: int = 3600,
        channel: bytes | None = None,
        encrypted_size: int = 128,
    ) -> ClaimEnvelope:
        """Create a cryptographically valid ClaimEnvelope whose actual_charge == charge_micro_usdc."""
        ch_id = channel if channel is not None else secrets.token_bytes(32)
        valid_until = self.now + expires_in_sec
        ch_deadline = max(valid_until + 3600, self.now + 7200)
        if ch_id not in self.channels:
            terms_tuple = (
                self.provider_addr,
                self.meter_addr,
                b"\x11" * 32,
                ch_deadline,
                RATES,
                AUTH_EOA_ONLY,
            )
            self.channels[ch_id] = (
                terms_tuple,
                self.buyer_addr,
                100_000_000_000,
                0,
                False,
            )

        jb = secrets.token_bytes(32)
        release_key = secrets.token_bytes(32)
        enc = b"\x42" * encrypted_size
        ceiling = max(charge_micro_usdc, 1)
        voucher = JobVoucher(channel=ch_id, job=jb, ceiling=ceiling, valid_until=valid_until)
        vsig = sign_voucher(self.buyer_sk, self.sep, voucher)
        receipt = FinalReceipt(
            job=jb,
            counters=MeterCounts(uncached=charge_micro_usdc, cached=0, visible=0, reasoning=0),
            package_hash=keccak(enc),
            release_hash=keccak(release_key),
        )
        msig = sign_receipt(self.meter_sk, self.sep, ch_id, receipt)
        return ClaimEnvelope(
            channel=ch_id,
            ceiling=ceiling,
            valid_until=valid_until,
            voucher_sig=vsig,
            receipt=receipt,
            witness_sig=msig,
            encrypted=enc,
            release_key=release_key,
        )

    def make_keeper(self, *, config: KeeperConfig | None = None, **kwargs: Any) -> KeeperService:
        return KeeperService(
            self.w3,  # type: ignore[arg-type]
            self.contract,  # type: ignore[arg-type]
            sender=self.keeper_sender,
            confirmations=0,
            config=config,
            **kwargs,
        )


class TestKeeperEconomics(unittest.TestCase):
    """Tests for batch-economics & profitability guardrails in KeeperService."""

    def test_default_config_submits_immediately_backward_compat(self) -> None:
        h = _EconomicsHarness()
        keeper = h.make_keeper()
        env = h.make_envelope(charge_micro_usdc=10, expires_in_sec=3600)

        report = keeper.settle_once(envelopes=[env])
        self.assertIsInstance(report, SettlementReport)
        self.assertIsInstance(report, KeeperCycleReport)
        self.assertEqual(report.settled_count, 1)
        self.assertEqual(report.deferred_count, 0)
        self.assertEqual(report.deferred_reasons, {})
        self.assertEqual(len(report.tx_hashes), 1)
        self.assertEqual(len(h.tx_hashes), 1)

    def test_min_batch_size_holds_until_threshold_met(self) -> None:
        h = _EconomicsHarness()
        cfg = KeeperConfig(min_batch_size=3, max_batch_wait_seconds=0.0)
        keeper = h.make_keeper(config=cfg)

        env1 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
        env2 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
        env3 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)

        # 2 ready claims < min_batch_size (3) => deferred
        r1 = keeper.settle_once(envelopes=[env1, env2])
        self.assertEqual(r1.settled_count, 0)
        self.assertEqual(r1.deferred_count, 2)
        self.assertEqual(r1.deferred_reasons, {"min_batch_size": 2})
        self.assertEqual(len(h.tx_hashes), 0)
        self.assertEqual(len(keeper._claim_first_seen), 2)

        # 3 ready claims >= min_batch_size (3) => submitted in one batch
        r2 = keeper.settle_once(envelopes=[env1, env2, env3])
        self.assertEqual(r2.settled_count, 3)
        self.assertEqual(r2.deferred_count, 0)
        self.assertEqual(r2.deferred_reasons, {})
        self.assertEqual(len(h.tx_hashes), 1)
        # first_seen entries cleaned up after settlement
        self.assertEqual(len(keeper._claim_first_seen), 0)

    def test_max_batch_wait_seconds_flushes_partial_batch_after_expiry(self) -> None:
        h = _EconomicsHarness()
        cfg = KeeperConfig(min_batch_size=4, max_batch_wait_seconds=10.0)
        keeper = h.make_keeper(config=cfg)

        env1 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
        env2 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)

        fake_clock = [1000.0]
        with patch.object(keeper, "_monotonic_now", side_effect=lambda: fake_clock[0]):
            # t=1000.0: first seen -> waited 0s < 10s -> held
            r1 = keeper.settle_once(envelopes=[env1, env2])
            self.assertEqual(r1.settled_count, 0)
            self.assertEqual(r1.deferred_count, 2)
            self.assertEqual(r1.deferred_reasons, {"min_batch_size": 2})

            # t=1005.0: waited 5s < 10s -> still held
            fake_clock[0] = 1005.0
            r2 = keeper.settle_once(envelopes=[env1, env2])
            self.assertEqual(r2.settled_count, 0)
            self.assertEqual(r2.deferred_count, 2)
            self.assertEqual(r2.deferred_reasons, {"min_batch_size": 2})

            # t=1010.0: waited 10s >= 10s -> flushes partial batch immediately
            fake_clock[0] = 1010.0
            r3 = keeper.settle_once(envelopes=[env1, env2])
            self.assertEqual(r3.settled_count, 2)
            self.assertEqual(r3.deferred_count, 0)
            self.assertEqual(r3.deferred_reasons, {})
            self.assertEqual(len(h.tx_hashes), 1)
            self.assertEqual(len(keeper._claim_first_seen), 0)

    def test_deadline_urgency_bypasses_min_batch_size_and_profitability_holds(self) -> None:
        # Very high gas cost & strict profitability caps that would defer any non-urgent batch
        h = _EconomicsHarness(
            base_fee_wei=50_000_000_000,  # 50 gwei
            priority_fee_wei=2_000_000_000,  # 2 gwei
            claim_gas=200_000,
        )
        cfg = KeeperConfig(
            min_batch_size=5,
            max_batch_wait_seconds=600.0,
            deadline_urgency_seconds=300.0,
            max_gas_cost_wei=1_000,  # tiny cap (1000 wei)
            min_batch_value_micro_usdc=10_000_000,  # $10 min
            eth_usd_price=3000.0,
            max_gas_to_value_ratio=0.0001,  # 0.01% max gas/value ratio
        )
        keeper = h.make_keeper(config=cfg, max_fee_per_gas_wei=200_000_000_000)

        # Non-urgent claim (expires in 600s > 300s) is deferred
        non_urgent = h.make_envelope(charge_micro_usdc=50, expires_in_sec=600)
        r1 = keeper.settle_once(envelopes=[non_urgent])
        self.assertEqual(r1.settled_count, 0)
        self.assertEqual(r1.deferred_count, 1)
        self.assertEqual(len(h.tx_hashes), 0)

        # Urgent claim (expires in 200s <= 300s) bypasses ALL holds and submits immediately
        urgent = h.make_envelope(charge_micro_usdc=50, expires_in_sec=200)
        r2 = keeper.settle_once(envelopes=[urgent])
        self.assertEqual(r2.settled_count, 1)
        self.assertEqual(r2.deferred_count, 0)
        self.assertEqual(r2.deferred_reasons, {})
        self.assertEqual(len(h.tx_hashes), 1)

        # Mixed batch (one non-urgent + one urgent): ANY urgent claim triggers immediate submit
        non_urgent_2 = h.make_envelope(charge_micro_usdc=50, expires_in_sec=900)
        urgent_2 = h.make_envelope(charge_micro_usdc=50, expires_in_sec=250)
        r3 = keeper.settle_once(envelopes=[non_urgent_2, urgent_2])
        self.assertEqual(r3.settled_count, 2)
        self.assertEqual(r3.deferred_count, 0)
        self.assertEqual(len(h.tx_hashes), 2)

    def test_min_batch_value_defers_small_value_until_threshold_or_wait(self) -> None:
        h = _EconomicsHarness()
        cfg = KeeperConfig(
            min_batch_size=1,
            min_batch_value_micro_usdc=500,
            max_batch_wait_seconds=15.0,
        )
        keeper = h.make_keeper(config=cfg)

        small1 = h.make_envelope(charge_micro_usdc=200, expires_in_sec=3600)
        small2 = h.make_envelope(charge_micro_usdc=350, expires_in_sec=3600)

        fake_clock = [500.0]
        with patch.object(keeper, "_monotonic_now", side_effect=lambda: fake_clock[0]):
            # 200 < 500 micro-USDC => deferred
            r1 = keeper.settle_once(envelopes=[small1])
            self.assertEqual(r1.settled_count, 0)
            self.assertEqual(r1.deferred_count, 1)
            self.assertEqual(r1.deferred_reasons, {"min_batch_value": 1})

            # Combined 200 + 350 = 550 >= 500 micro-USDC => submitted
            r2 = keeper.settle_once(envelopes=[small1, small2])
            self.assertEqual(r2.settled_count, 2)
            self.assertEqual(r2.deferred_count, 0)

            # Another small claim flushes once max_batch_wait_seconds expires
            small3 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
            r3 = keeper.settle_once(envelopes=[small3])
            self.assertEqual(r3.settled_count, 0)
            self.assertEqual(r3.deferred_reasons, {"min_batch_value": 1})

            fake_clock[0] = 516.0
            r4 = keeper.settle_once(envelopes=[small3])
            self.assertEqual(r4.settled_count, 1)
            self.assertEqual(r4.deferred_count, 0)

    def test_max_gas_cost_wei_defers_expensive_non_urgent_batch(self) -> None:
        # gas = 150_000, gas_price = 20 gwei + 1 gwei = 21 gwei => est cost = 3.15e15 wei
        h = _EconomicsHarness(
            base_fee_wei=20_000_000_000,
            priority_fee_wei=1_000_000_000,
            claim_gas=150_000,
        )
        cfg = KeeperConfig(max_gas_cost_wei=1_000_000_000_000_000)  # 0.001 ETH = 1e15 wei
        keeper = h.make_keeper(config=cfg)

        env = h.make_envelope(charge_micro_usdc=500_000, expires_in_sec=3600)
        r1 = keeper.settle_once(envelopes=[env])
        self.assertEqual(r1.settled_count, 0)
        self.assertEqual(r1.deferred_count, 1)
        self.assertEqual(r1.deferred_reasons, {"max_gas_cost_wei": 1})
        self.assertEqual(len(h.tx_hashes), 0)

        # Gas drops to 5 gwei + 1 gwei = 6 gwei => est cost = 9e14 wei <= 1e15 wei => submits
        h.base_fee_wei = 5_000_000_000
        r2 = keeper.settle_once(envelopes=[env])
        self.assertEqual(r2.settled_count, 1)
        self.assertEqual(r2.deferred_count, 0)
        self.assertEqual(len(h.tx_hashes), 1)

    def test_max_gas_to_value_ratio_defers_unprofitable_batch(self) -> None:
        # gas = 200_000, gas_price = 10 gwei => 0.002 ETH; at $3000/ETH => $6.00 gas cost
        h = _EconomicsHarness(
            base_fee_wei=9_000_000_000,
            priority_fee_wei=1_000_000_000,
            claim_gas=200_000,
        )
        cfg = KeeperConfig(
            eth_usd_price=3000.0,
            max_gas_to_value_ratio=0.10,  # gas must be <= 10% of batch USD value
        )
        keeper = h.make_keeper(config=cfg)

        # Batch value = $10.00 (10_000_000 micro-USDC): $6 / $10 = 0.60 > 0.10 => deferred
        tiny = h.make_envelope(charge_micro_usdc=10_000_000, expires_in_sec=3600)
        r1 = keeper.settle_once(envelopes=[tiny])
        self.assertEqual(r1.settled_count, 0)
        self.assertEqual(r1.deferred_count, 1)
        self.assertEqual(r1.deferred_reasons, {"max_gas_to_value_ratio": 1})

        # Batch value = $100.00 (100_000_000 micro-USDC): $6 / $100 = 0.06 <= 0.10 => submitted
        valuable = h.make_envelope(charge_micro_usdc=100_000_000, expires_in_sec=3600)
        r2 = keeper.settle_once(envelopes=[valuable])
        self.assertEqual(r2.settled_count, 1)
        self.assertEqual(r2.deferred_count, 0)
        self.assertEqual(len(h.tx_hashes), 1)

    def test_config_validation_report_serialization_and_cli_flags(self) -> None:
        with self.assertRaises(ValueError):
            KeeperConfig(min_batch_size=0)
        with self.assertRaises(ValueError):
            KeeperConfig(max_batch_wait_seconds=-1.0)
        with self.assertRaises(ValueError):
            KeeperConfig(deadline_urgency_seconds=-5.0)
        with self.assertRaises(ValueError):
            KeeperConfig(max_gas_cost_wei=0)
        with self.assertRaises(ValueError):
            KeeperConfig(min_batch_value_micro_usdc=-1)
        with self.assertRaises(ValueError):
            KeeperConfig(eth_usd_price=0.0)
        with self.assertRaises(ValueError):
            KeeperConfig(max_gas_to_value_ratio=-0.5)

        h = _EconomicsHarness()
        with self.assertRaises(ValueError):
            h.make_keeper(max_batch=4, min_batch_size=5)

        # Report serialization includes deferred_count and deferred_reasons
        report = KeeperCycleReport(deferred_count=3, deferred_reasons={"min_batch_size": 3})
        summary = _settlement_report_to_dict(report)
        self.assertEqual(summary["deferred_count"], 3)
        self.assertEqual(summary["deferred_reasons"], {"min_batch_size": 3})

        # CLI argument parser exposes all batch-economics flags
        parser = _build_arg_parser()
        parsed = parser.parse_args(
            [
                "--min-batch-size",
                "4",
                "--max-batch-wait-seconds",
                "30.5",
                "--deadline-urgency-seconds",
                "180",
                "--max-gas-cost-wei",
                "5000000000000000",
                "--min-batch-value-micro-usdc",
                "250000",
                "--eth-usd-price",
                "3200.5",
                "--max-gas-to-value-ratio",
                "0.05",
            ]
        )
        self.assertEqual(parsed.min_batch_size, 4)
        self.assertAlmostEqual(parsed.max_batch_wait_seconds, 30.5)
        self.assertAlmostEqual(parsed.deadline_urgency_seconds, 180.0)
        self.assertEqual(parsed.max_gas_cost_wei, 5_000_000_000_000_000)
        self.assertEqual(parsed.min_batch_value_micro_usdc, 250_000)
        self.assertAlmostEqual(parsed.eth_usd_price, 3200.5)
        self.assertAlmostEqual(parsed.max_gas_to_value_ratio, 0.05)

    def test_first_seen_cache_is_bounded(self) -> None:
        h = _EconomicsHarness()
        keeper = h.make_keeper()
        for i in range(_MAX_FIRST_SEEN_CACHE + 25):
            key = (i.to_bytes(32, "big"), (i + 1).to_bytes(32, "big"))
            keeper._record_claim_first_seen(key, float(i))
        self.assertLessEqual(len(keeper._claim_first_seen), _MAX_FIRST_SEEN_CACHE)

    def test_failed_send_raw_transaction_clears_unsent_intent_and_next_cycle_settles(self) -> None:
        """Fable H3: Failed broadcast before node acceptance must clear WAL so next cycle does not wedge."""
        h = _EconomicsHarness()
        privkey_bytes = secrets.token_bytes(32)
        keeper_addr = address_from_privkey(SigningKey(privkey_bytes))
        h.keeper_sender = keeper_addr

        state: dict[str, Any] = {
            "nonce": 0,
            "fail_next": True,
            "known_txs": {},
            "receipts": {},
            "last_claim": None,
        }

        h.w3.eth.account = Account
        h.w3.eth.get_transaction_count = lambda _addr, _block="latest": state["nonce"]

        def _get_tx(tx_hash: bytes) -> dict[str, Any]:
            tx = state["known_txs"].get(bytes(tx_hash))
            if tx is None:
                raise TransactionNotFound(f"tx {bytes(tx_hash).hex()} not found")
            return tx

        def _get_receipt(tx_hash: bytes) -> dict[str, Any]:
            rcpt = state["receipts"].get(bytes(tx_hash))
            if rcpt is None:
                raise TransactionNotFound(f"receipt {bytes(tx_hash).hex()} not found")
            return rcpt

        def _send_raw(raw_tx: bytes) -> bytes:
            tx_hash = keccak(raw_tx)
            if state["fail_next"]:
                state["fail_next"] = False
                raise ValueError("insufficient funds for gas * price + value")
            ch, job, counters, pkg_hash = state["last_claim"]
            state["nonce"] += 1
            state["known_txs"][tx_hash] = {"hash": tx_hash, "nonce": state["nonce"] - 1}
            h.tx_hashes.append(tx_hash)
            h.paid_jobs.add((ch, job))
            terms = h.channels[ch][0]
            amt = compute_charge(counters, terms[4])
            h.delivered_by_tx[tx_hash] = [
                {
                    "args": {
                        "channel": ch,
                        "job": job,
                        "amount": amt,
                        "packageHash": pkg_hash,
                    }
                }
            ]
            state["receipts"][tx_hash] = {
                "transactionHash": tx_hash,
                "gasUsed": h.claim_gas,
                "status": 1,
                "blockNumber": h.block_num,
                "blockHash": h.block_hash,
                "logs": [],
            }
            return tx_hash

        h.w3.eth.get_transaction = _get_tx
        h.w3.eth.get_transaction_receipt = _get_receipt
        h.w3.eth.send_raw_transaction = _send_raw

        orig_claim = h.contract.functions.claim

        def _claim_with_build(*args: Any) -> Any:
            fn = orig_claim(*args)
            ch = args[0]
            receipt_tuple = args[4]
            job = receipt_tuple[0]
            counters = receipt_tuple[1]
            pkg_hash = receipt_tuple[2]
            calldata = ch + job
            fn._encode_transaction_data = lambda: "0x" + calldata.hex()

            def _build_tx(params: dict[str, Any]) -> dict[str, Any]:
                state["last_claim"] = (ch, job, counters, pkg_hash)
                tx = dict(params)
                tx["to"] = CONTRACT_ADDR
                tx["value"] = 0
                tx["data"] = "0x" + calldata.hex()
                return tx

            fn.build_transaction = _build_tx
            return fn

        h.contract.functions.claim = _claim_with_build

        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "tx_state.json"
            keeper = KeeperService(
                h.w3,  # type: ignore[arg-type]
                h.contract,  # type: ignore[arg-type]
                private_key=privkey_bytes,
                confirmations=0,
                tx_state_path=tx_state_path,
            )

            env1 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
            env2 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)

            # Cycle 1: send_raw_transaction fails before node acceptance -> WAL must be cleared.
            r1 = keeper.settle_once(envelopes=[env1])
            self.assertEqual(r1.settled_count, 0)
            self.assertIsNone(keeper._inflight_tx)
            self.assertFalse(tx_state_path.exists())

            # Cycle 2: different envelope (different calldata_hash) must settle cleanly, not wedge!
            r2 = keeper.settle_once(envelopes=[env2])
            self.assertEqual(r2.settled_count, 1)
            self.assertEqual(r2.errors, [])
            self.assertEqual(len(h.tx_hashes), 1)
            self.assertIsNone(keeper._inflight_tx)
            self.assertFalse(tx_state_path.exists())

    def test_deadline_urgency_must_exceed_deadline_margin_when_guards_enabled(self) -> None:
        """Astra #14: deadline_urgency_seconds must exceed deadline_margin_sec when deferral guards are active."""
        h = _EconomicsHarness()

        for bad_cfg in (
            KeeperConfig(min_batch_size=2, deadline_urgency_seconds=30.0),
            KeeperConfig(min_batch_size=2, deadline_urgency_seconds=10.0),
            KeeperConfig(min_batch_value_micro_usdc=100, deadline_urgency_seconds=30.0),
            KeeperConfig(max_gas_cost_wei=1_000_000_000, deadline_urgency_seconds=30.0),
            KeeperConfig(
                eth_usd_price=3000.0,
                max_gas_to_value_ratio=0.1,
                deadline_urgency_seconds=30.0,
            ),
        ):
            with self.assertRaises(ValueError):
                h.make_keeper(deadline_margin_sec=30, config=bad_cfg)

        # Valid when strictly greater than deadline_margin_sec.
        ok = h.make_keeper(
            deadline_margin_sec=30,
            config=KeeperConfig(min_batch_size=2, deadline_urgency_seconds=31.0),
        )
        self.assertEqual(ok.deadline_urgency_seconds, 31.0)

        # When no deferral/profitability guards are enabled, deadline_urgency_seconds=0 is permitted.
        no_guards = h.make_keeper(
            deadline_margin_sec=30,
            config=KeeperConfig(deadline_urgency_seconds=0.0),
        )
        self.assertEqual(no_guards.deadline_urgency_seconds, 0.0)

    def test_max_batch_bytes_splits_large_package_batches(self) -> None:
        """Fable M5: Batch accumulation splits when encrypted packages exceed max_batch_bytes."""
        h = _EconomicsHarness()
        # Default max_batch_bytes is 110_000; five 30 KB packages (within 32 KB MAX_PACKAGE)
        # must split into batch 1 = 3 claims (90 KB) and batch 2 = 2 claims (60 KB).
        keeper = h.make_keeper(max_batch=8, gas_limit=20_000_000)
        self.assertEqual(keeper.max_batch_bytes, 110_000)

        envs = [
            h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600, encrypted_size=30_000)
            for _ in range(5)
        ]

        report = keeper.settle_once(envelopes=envs)
        self.assertEqual(report.settled_count, 5)
        self.assertEqual(len(h.tx_hashes), 2)
        self.assertEqual(len(h.delivered_by_tx[h.tx_hashes[0]]), 3)
        self.assertEqual(len(h.delivered_by_tx[h.tx_hashes[1]]), 2)

        # A single claim larger than max_batch_bytes is still allowed as a 1-claim batch.
        small_cap_keeper = h.make_keeper(
            max_batch=8,
            gas_limit=20_000_000,
            config=KeeperConfig(max_batch_bytes=20_000),
        )
        oversized = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600, encrypted_size=30_000)
        r_over = small_cap_keeper.settle_once(envelopes=[oversized])
        self.assertEqual(r_over.settled_count, 1)

    def test_l1_data_fee_allowance_included_in_gas_cost_estimate(self) -> None:
        """Astra #15: Large encrypted packages increase estimated batch gas cost via L1 calldata allowance."""
        h = _EconomicsHarness(
            base_fee_wei=1_000_000_000,
            priority_fee_wei=0,
            claim_gas=150_000,
        )
        small = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600, encrypted_size=128)
        large = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600, encrypted_size=30_000)

        keeper_default = h.make_keeper()
        cost_small = keeper_default._estimate_batch_gas_cost_wei(
            [(small, None)], use_single_claim=True
        )
        cost_large = keeper_default._estimate_batch_gas_cost_wei(
            [(large, None)], use_single_claim=True
        )
        expected_delta = (30_000 - 128) * 16 * 1_000_000_000
        self.assertEqual(cost_large - cost_small, expected_delta)

        # Explicit l1_data_fee_per_byte_wei overrides the default 16 gas/byte heuristic.
        keeper_custom = h.make_keeper(config=KeeperConfig(l1_data_fee_per_byte_wei=500_000))
        cost_custom_small = keeper_custom._estimate_batch_gas_cost_wei(
            [(small, None)], use_single_claim=True
        )
        cost_custom_large = keeper_custom._estimate_batch_gas_cost_wei(
            [(large, None)], use_single_claim=True
        )
        self.assertEqual(cost_custom_large - cost_custom_small, (30_000 - 128) * 500_000)

    def _make_raw_tx_harness(
        self,
    ) -> tuple[_EconomicsHarness, bytes, dict[str, Any]]:
        """Build an _EconomicsHarness wired for signed raw-tx WAL tests."""
        h = _EconomicsHarness()
        privkey_bytes = secrets.token_bytes(32)
        keeper_addr = address_from_privkey(SigningKey(privkey_bytes))
        h.keeper_sender = keeper_addr

        state: dict[str, Any] = {
            "confirmed_nonce": 0,
            "pending_nonce": 0,
            "pending_nonce_calls": 0,
            "fail_pending_nonce_after": None,
            "fail_get_tx": False,
            "send_exc": None,
            "send_calls": 0,
            "last_tx_max_fee": None,
            "known_txs": {},
            "receipts": {},
            "last_claim": None,
            "last_batch": None,
        }

        h.w3.eth.account = Account

        def _get_tx_count(_addr: str, block: str = "latest") -> int:
            if block == "pending":
                state["pending_nonce_calls"] += 1
                threshold = state["fail_pending_nonce_after"]
                if threshold is not None and state["pending_nonce_calls"] > threshold:
                    raise RuntimeError("rpc pending nonce lookup failed")
                return int(state["pending_nonce"])
            return int(state["confirmed_nonce"])

        def _get_tx(tx_hash: bytes) -> dict[str, Any]:
            if state["fail_get_tx"]:
                raise RuntimeError("rpc get_transaction failed")
            tx = state["known_txs"].get(bytes(tx_hash))
            if tx is None:
                raise TransactionNotFound(f"tx {bytes(tx_hash).hex()} not found")
            return tx

        def _get_receipt(tx_hash: bytes) -> dict[str, Any]:
            rcpt = state["receipts"].get(bytes(tx_hash))
            if rcpt is None:
                raise TransactionNotFound(f"receipt {bytes(tx_hash).hex()} not found")
            return rcpt

        def _send_raw(raw_tx: bytes) -> bytes:
            state["send_calls"] += 1
            tx_hash = keccak(raw_tx)
            exc = state["send_exc"]
            if exc is not None:
                state["send_exc"] = None
                raise exc
            batch_items = state["last_batch"]
            if batch_items is None:
                batch_items = [state["last_claim"]]
            used_nonce = int(state["confirmed_nonce"])
            state["confirmed_nonce"] = used_nonce + 1
            state["pending_nonce"] = used_nonce + 1
            state["known_txs"][tx_hash] = {"hash": tx_hash, "nonce": used_nonce}
            h.tx_hashes.append(tx_hash)
            logs: list[dict[str, Any]] = []
            for ch, job, counters, pkg_hash in batch_items:
                h.paid_jobs.add((ch, job))
                terms = h.channels[ch][0]
                amt = compute_charge(counters, terms[4])
                logs.append(
                    {
                        "args": {
                            "channel": ch,
                            "job": job,
                            "amount": amt,
                            "packageHash": pkg_hash,
                        }
                    }
                )
            h.delivered_by_tx[tx_hash] = logs
            state["receipts"][tx_hash] = {
                "transactionHash": tx_hash,
                "gasUsed": h.claim_gas,
                "status": 1,
                "blockNumber": h.block_num,
                "blockHash": h.block_hash,
                "logs": [],
            }
            return tx_hash

        h.w3.eth.get_transaction_count = _get_tx_count
        h.w3.eth.get_transaction = _get_tx
        h.w3.eth.get_transaction_receipt = _get_receipt
        h.w3.eth.send_raw_transaction = _send_raw

        orig_claim = h.contract.functions.claim

        def _claim_with_build(*args: Any) -> Any:
            fn = orig_claim(*args)
            ch = args[0]
            receipt_tuple = args[4]
            job = receipt_tuple[0]
            counters = receipt_tuple[1]
            pkg_hash = receipt_tuple[2]
            calldata = ch + job
            fn._encode_transaction_data = lambda: "0x" + calldata.hex()

            def _build_tx(params: dict[str, Any]) -> dict[str, Any]:
                state["last_claim"] = (ch, job, counters, pkg_hash)
                state["last_batch"] = None
                state["last_tx_max_fee"] = int(
                    params.get("maxFeePerGas", params.get("gasPrice", 0))
                )
                tx = dict(params)
                tx["to"] = CONTRACT_ADDR
                tx["value"] = 0
                tx["data"] = "0x" + calldata.hex()
                return tx

            fn.build_transaction = _build_tx
            return fn

        orig_settle_many = h.contract.functions.settleMany

        def _settle_many_with_build(entries: list[tuple[Any, ...]]) -> Any:
            fn = orig_settle_many(entries)
            items = [
                (e[0], e[4][0], e[4][1], e[4][2])
                for e in entries
            ]
            calldata = b"".join(ch + job for ch, job, _, _ in items)
            fn._encode_transaction_data = lambda: "0x" + calldata.hex()

            def _build_tx(params: dict[str, Any]) -> dict[str, Any]:
                state["last_claim"] = None
                state["last_batch"] = items
                state["last_tx_max_fee"] = int(
                    params.get("maxFeePerGas", params.get("gasPrice", 0))
                )
                tx = dict(params)
                tx["to"] = CONTRACT_ADDR
                tx["value"] = 0
                tx["data"] = "0x" + calldata.hex()
                return tx

            fn.build_transaction = _build_tx
            return fn

        h.contract.functions.claim = _claim_with_build
        h.contract.functions.settleMany = _settle_many_with_build
        return h, privkey_bytes, state

    def test_ambiguous_send_timeout_and_failed_nonce_lookup_retain_intent(self) -> None:
        """Round 2 New Bug #2: Never clear PendingTxIntent on timeout, already-known, or failed nonce lookup."""
        # Case 1: Ambiguous broadcast timeout must retain WAL even if tx is absent and pending nonce == intent.nonce.
        h1, pk1, state1 = self._make_raw_tx_harness()
        state1["send_exc"] = TimeoutError("RPC read timed out")
        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "tx_state.json"
            keeper = KeeperService(
                h1.w3,  # type: ignore[arg-type]
                h1.contract,  # type: ignore[arg-type]
                private_key=pk1,
                confirmations=0,
                tx_state_path=tx_state_path,
            )
            env = h1.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
            r1 = keeper.settle_once(envelopes=[env])
            self.assertEqual(r1.settled_count, 0)
            self.assertIsNotNone(keeper._inflight_tx)
            assert keeper._inflight_tx is not None
            self.assertFalse(keeper._inflight_tx.broadcast_confirmed)
            self.assertTrue(tx_state_path.exists())

        # Case 2: Definite pre-acceptance rejection, but pending nonce lookup fails -> must retain WAL.
        h2, pk2, state2 = self._make_raw_tx_harness()
        state2["send_exc"] = ValueError("insufficient funds for gas * price + value")
        # 1st pending-nonce call succeeds (pre-sign); 2nd call (in exception handler) raises.
        state2["fail_pending_nonce_after"] = 1
        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "tx_state.json"
            keeper = KeeperService(
                h2.w3,  # type: ignore[arg-type]
                h2.contract,  # type: ignore[arg-type]
                private_key=pk2,
                confirmations=0,
                tx_state_path=tx_state_path,
            )
            env = h2.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
            r2 = keeper.settle_once(envelopes=[env])
            self.assertEqual(r2.settled_count, 0)
            self.assertIsNotNone(keeper._inflight_tx)
            assert keeper._inflight_tx is not None
            self.assertFalse(keeper._inflight_tx.broadcast_confirmed)
            self.assertTrue(tx_state_path.exists())

        # Case 3: "already known" means tx IS in mempool -> must retain WAL.
        h3, pk3, state3 = self._make_raw_tx_harness()
        state3["send_exc"] = ValueError("already known")
        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "tx_state.json"
            keeper = KeeperService(
                h3.w3,  # type: ignore[arg-type]
                h3.contract,  # type: ignore[arg-type]
                private_key=pk3,
                confirmations=0,
                tx_state_path=tx_state_path,
            )
            env = h3.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
            r3 = keeper.settle_once(envelopes=[env])
            self.assertEqual(r3.settled_count, 0)
            self.assertIsNotNone(keeper._inflight_tx)
            self.assertTrue(tx_state_path.exists())

    def test_retained_unsent_intent_recovers_on_next_cycle_and_settles_different_batch(self) -> None:
        """Round 2 H3: Retained unsent intent clears on next cycle when node confirms absence, allowing new batch."""
        h, pk, state = self._make_raw_tx_harness()
        # Cycle 1: broadcast fails AND immediate get_transaction lookup fails -> WAL retained with broadcast_confirmed=False.
        state["send_exc"] = ValueError("insufficient funds for gas * price + value")
        state["fail_get_tx"] = True

        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "tx_state.json"
            keeper = KeeperService(
                h.w3,  # type: ignore[arg-type]
                h.contract,  # type: ignore[arg-type]
                private_key=pk,
                confirmations=0,
                tx_state_path=tx_state_path,
                unconfirmed_intent_grace_sec=0.0,
            )

            env1 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
            env2 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)

            r1 = keeper.settle_once(envelopes=[env1])
            self.assertEqual(r1.settled_count, 0)
            self.assertIsNotNone(keeper._inflight_tx)
            assert keeper._inflight_tx is not None
            self.assertFalse(keeper._inflight_tx.broadcast_confirmed)
            self.assertTrue(tx_state_path.exists())

            # Cycle 2: RPC lookup recovers (tx is None, pending_nonce == confirmed_nonce == intent.nonce).
            # Different batch (env2) must clear stale unsent intent cleanly without PendingTxConflictError!
            state["fail_get_tx"] = False
            r2 = keeper.settle_once(envelopes=[env2])
            self.assertEqual(r2.settled_count, 1)
            self.assertEqual(r2.errors, [])
            self.assertEqual(len(h.tx_hashes), 1)
            self.assertIsNone(keeper._inflight_tx)
            self.assertFalse(tx_state_path.exists())

            # Legacy WAL file without `broadcast_confirmed` must default to True (fail-safe)
            # and still raise PendingTxConflictError for an unrelated batch.
            legacy_payload = {
                "chain_id": CHAIN_ID,
                "sender": h.keeper_sender,
                "nonce": state["confirmed_nonce"],
                "calldata_hash": "0x" + "ab" * 32,
                "tx_hashes": ["0x" + "cd" * 32],
                "max_fee": 2_000_000_000,
                "max_priority_fee": 100_000_000,
                "bump_count": 0,
            }
            reloaded = PendingTxIntent.from_dict(legacy_payload)
            self.assertTrue(reloaded.broadcast_confirmed)
            tx_state_path.write_text(json.dumps(legacy_payload), encoding="utf-8")

            env3 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
            fn3 = h.contract.functions.claim(
                env3.channel,
                env3.ceiling,
                env3.valid_until,
                env3.voucher_sig,
                (
                    env3.receipt.job,
                    (
                        env3.receipt.counters.uncached,
                        env3.receipt.counters.cached,
                        env3.receipt.counters.visible,
                        env3.receipt.counters.reasoning,
                    ),
                    env3.receipt.package_hash,
                    env3.receipt.release_hash,
                ),
                env3.witness_sig,
                env3.encrypted,
                env3.release_key,
            )
            with self.assertRaises(PendingTxConflictError):
                keeper._broadcast_tx(fn3, gas=h.claim_gas)

    def test_runner_healthz_counts_provider_errors_toward_503(self) -> None:
        """Runner /healthz must count report.provider_errors toward degraded/503 status."""
        runner_path = Path(__file__).resolve().parents[1] / "keeper" / "runner.py"
        spec = importlib.util.spec_from_file_location("timp_keeper_runner_test", runner_path)
        assert spec is not None and spec.loader is not None
        runner_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner_mod)

        telemetry = runner_mod._KeeperTelemetry(
            chain_id=CHAIN_ID,
            contract_address=CONTRACT_ADDR,
            keeper_address="0x" + "11" * 20,
            provider_urls=["https://provider.example"],
            registry_url=None,
        )

        server = ThreadingHTTPServer(("127.0.0.1", 0), runner_mod._make_handler(telemetry))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def _get_healthz() -> tuple[int, dict[str, Any]]:
                try:
                    with urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except HTTPError as err:
                    return err.code, json.loads(err.read().decode("utf-8"))

            err_report = SettlementReport(
                provider_errors={"https://provider.example/outbox": "connection refused"}
            )

            # 1st and 2nd provider errors -> degraded (HTTP 200)
            telemetry.record_cycle(err_report)
            code1, body1 = _get_healthz()
            self.assertEqual(code1, 200)
            self.assertEqual(body1["status"], "degraded")
            self.assertEqual(body1["consecutive_errors"], 1)
            snap1 = telemetry.snapshot()
            self.assertIn("[REDACTED_URL]", str(snap1["metrics"]["last_error"]))

            telemetry.record_cycle(err_report)
            code2, body2 = _get_healthz()
            self.assertEqual(code2, 200)
            self.assertEqual(body2["status"], "degraded")
            self.assertEqual(body2["consecutive_errors"], 2)

            # 3rd consecutive provider error -> unhealthy (HTTP 503)
            telemetry.record_cycle(err_report)
            code3, body3 = _get_healthz()
            self.assertEqual(code3, 503)
            self.assertEqual(body3["status"], "unhealthy")
            self.assertEqual(body3["consecutive_errors"], 3)

            # Clean cycle resets consecutive_errors and returns HTTP 200 ok
            telemetry.record_cycle(SettlementReport())
            code4, body4 = _get_healthz()
            self.assertEqual(code4, 200)
            self.assertEqual(body4["status"], "ok")
            self.assertEqual(body4["consecutive_errors"], 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_send_timeout_does_not_split_batch_or_clear_intent_same_cycle(self) -> None:
        """Round 3 New #2: Send TimeoutError must NOT split batch or clear unconfirmed intent in same cycle."""
        h, pk, state = self._make_raw_tx_harness()
        state["send_exc"] = TimeoutError("RPC read timed out")
        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "tx_state.json"
            keeper = KeeperService(
                h.w3,  # type: ignore[arg-type]
                h.contract,  # type: ignore[arg-type]
                private_key=pk,
                confirmations=0,
                tx_state_path=tx_state_path,
                unconfirmed_intent_grace_sec=15.0,
            )
            env1 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
            env2 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)

            r1 = keeper.settle_once(envelopes=[env1, env2])
            self.assertEqual(r1.settled_count, 0)
            # Must NOT split [env1, env2] into singletons or re-broadcast in the same cycle.
            self.assertEqual(state["send_calls"], 1)
            self.assertEqual(len(r1.errors), 1)
            self.assertIn("timed out", r1.errors[0].lower())
            self.assertEqual(len(r1.skipped), 2)
            self.assertTrue(all(s.reason == "tx_timeout_pending" for s in r1.skipped))
            self.assertIsNotNone(keeper._inflight_tx)
            assert keeper._inflight_tx is not None
            self.assertFalse(keeper._inflight_tx.broadcast_confirmed)
            self.assertTrue(tx_state_path.exists())

            # Within the grace period, even a different batch must NOT clear the unconfirmed intent.
            env3 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)
            fn3 = h.contract.functions.claim(*env3.as_claim_args())
            with self.assertRaises(PendingTxConflictError):
                keeper._broadcast_tx(fn3, gas=h.claim_gas)
            self.assertIsNotNone(keeper._inflight_tx)
            self.assertTrue(tx_state_path.exists())

    def test_same_batch_retry_clears_unconfirmed_intent_after_grace_without_fee_bump_or_pause(
        self,
    ) -> None:
        """Round 3 H3: Same-batch retry after unconfirmed broadcast clears via absence check once grace passes."""
        h, pk, state = self._make_raw_tx_harness()
        state["send_exc"] = TimeoutError("RPC read timed out")
        with tempfile.TemporaryDirectory() as td:
            tx_state_path = Path(td) / "tx_state.json"
            # max_fee_bumps=0 ensures any entry into the fee-bump branch raises KeeperTxPausedError.
            keeper = KeeperService(
                h.w3,  # type: ignore[arg-type]
                h.contract,  # type: ignore[arg-type]
                private_key=pk,
                confirmations=0,
                max_fee_bumps=0,
                tx_state_path=tx_state_path,
                unconfirmed_intent_grace_sec=15.0,
            )
            env1 = h.make_envelope(charge_micro_usdc=100, expires_in_sec=3600)

            # Cycle 1: send times out -> intent retained with broadcast_confirmed=False, bump_count=0.
            r1 = keeper.settle_once(envelopes=[env1])
            self.assertEqual(r1.settled_count, 0)
            self.assertEqual(state["send_calls"], 1)
            self.assertIsNotNone(keeper._inflight_tx)
            assert keeper._inflight_tx is not None
            self.assertFalse(keeper._inflight_tx.broadcast_confirmed)
            self.assertEqual(keeper._inflight_tx.bump_count, 0)
            first_max_fee = keeper._inflight_tx.max_fee
            self.assertTrue(tx_state_path.exists())

            # Before grace period elapses, same-batch retry must NOT clear via absence check
            # (with max_fee_bumps=0 it pauses instead of racing an in-flight RPC broadcast).
            r_early = keeper.settle_once(envelopes=[env1])
            self.assertEqual(r_early.settled_count, 0)
            self.assertEqual(state["send_calls"], 1)
            self.assertIsNotNone(keeper._inflight_tx)
            self.assertTrue(tx_state_path.exists())

            # Age intent past grace period and persist updated WAL.
            keeper._inflight_tx.created_at -= 20.0
            keeper._set_inflight_tx(keeper._inflight_tx)

            # Cycle 2: Same-batch retry after grace period clears dead intent cleanly via absence
            # check without consuming a fee bump or pausing!
            r2 = keeper.settle_once(envelopes=[env1])
            self.assertEqual(r2.settled_count, 1)
            self.assertEqual(r2.errors, [])
            self.assertEqual(state["send_calls"], 2)
            self.assertEqual(state["last_tx_max_fee"], first_max_fee)
            self.assertIsNone(keeper._inflight_tx)
            self.assertFalse(tx_state_path.exists())


if __name__ == "__main__":
    unittest.main()
