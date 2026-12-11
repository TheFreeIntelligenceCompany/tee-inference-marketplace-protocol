"""Unit tests for Keeper batch-economics & profitability guardrails."""

from __future__ import annotations

import secrets
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak

from timp.keeper import (
    KeeperConfig,
    KeeperCycleReport,
    KeeperService,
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

        self.w3 = SimpleNamespace(eth=_Eth())
        self.contract = _Contract()

    def make_envelope(
        self,
        *,
        charge_micro_usdc: int = 100,
        expires_in_sec: int = 3600,
        channel: bytes | None = None,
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
        enc = b"\x42" * 128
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


if __name__ == "__main__":
    unittest.main()
