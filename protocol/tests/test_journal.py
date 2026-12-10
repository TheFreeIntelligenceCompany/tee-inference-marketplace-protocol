"""Tests for `AdmissionJournal` capacity enforcement, concurrency, duplicates, and persistence."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import secrets
import tempfile
import threading
import unittest

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from timp.provider import AdmissionJournal, ProviderError
from timp.wire import (
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    domain_separator,
    encrypt_delivery,
    envelope_from_dict,
    sign_receipt,
    sign_voucher,
)


def _make_fixture() -> dict[str, object]:
    buyer_sk = SigningKey()
    provider_sk = SigningKey()
    meter_sk = SigningKey()
    reader_sk = X25519PrivateKey.generate()
    terms = ChannelTerms(
        provider=address_from_privkey(provider_sk),
        meter=address_from_privkey(meter_sk),
        reader=bytes(reader_sk.public_key),
        deadline=2_000_000_000,
        rates=(3_000_000, 1_000_000, 2_000_000, 4_000_000),
    )
    sep = domain_separator(31337, "0x3333333333333333333333333333333333333333")
    return {
        "buyer_sk": buyer_sk,
        "buyer": address_from_privkey(buyer_sk),
        "meter_sk": meter_sk,
        "reader_sk": reader_sk,
        "terms": terms,
        "sep": sep,
        "channel": secrets.token_bytes(32),
    }


def _make_envelope(
    fx: dict[str, object],
    job: bytes,
    ceiling: int,
    valid_until: int,
    plaintext: bytes = b'{"content":"ok"}',
) -> ClaimEnvelope:
    channel = fx["channel"]
    reader_sk = fx["reader_sk"]
    buyer_sk = fx["buyer_sk"]
    meter_sk = fx["meter_sk"]
    sep = fx["sep"]
    assert isinstance(channel, bytes)
    assert isinstance(reader_sk, X25519PrivateKey)
    assert isinstance(buyer_sk, SigningKey)
    assert isinstance(meter_sk, SigningKey)
    assert isinstance(sep, bytes)

    encrypted, release_key = encrypt_delivery(channel, job, reader_sk.public_key, plaintext)
    receipt = FinalReceipt(
        job=job,
        counters=MeterCounts(uncached=2, cached=0, visible=4, reasoning=1),
        package_hash=keccak(encrypted),
        release_hash=keccak(release_key),
    )
    voucher = JobVoucher(channel=channel, job=job, ceiling=ceiling, valid_until=valid_until)
    return ClaimEnvelope(
        channel=channel,
        ceiling=ceiling,
        valid_until=valid_until,
        voucher_sig=sign_voucher(buyer_sk, sep, voucher),
        receipt=receipt,
        witness_sig=sign_receipt(meter_sk, sep, channel, receipt),
        encrypted=encrypted,
        release_key=release_key,
    )


class TestAdmissionJournal(unittest.TestCase):
    def test_capacity_enforcement_and_release(self) -> None:
        fx = _make_fixture()
        channel = fx["channel"]
        buyer = fx["buyer"]
        terms = fx["terms"]
        assert isinstance(channel, bytes)
        assert isinstance(buyer, str)
        assert isinstance(terms, ChannelTerms)

        with tempfile.TemporaryDirectory() as td, AdmissionJournal(Path(td) / "journal.db") as j:
            job1, job2, job3, job4 = (secrets.token_bytes(32) for _ in range(4))

            # Deposit 1000, confirmed_spent 200 -> available 800
            j.reserve(
                channel=channel,
                job=job1,
                buyer=buyer,
                terms=terms,
                confirmed_deposit=1000,
                confirmed_spent=200,
                ceiling=500,
                valid_until=terms.deadline,
                now=1000,
            )
            j.reserve(
                channel=channel,
                job=job2,
                buyer=buyer,
                terms=terms,
                confirmed_deposit=1000,
                confirmed_spent=200,
                ceiling=300,
                valid_until=terms.deadline,
                now=1001,
            )

            # Exactly 800 reserved; any additional ceiling must be rejected.
            with self.assertRaises(ProviderError) as ctx:
                j.reserve(
                    channel=channel,
                    job=job3,
                    buyer=buyer,
                    terms=terms,
                    confirmed_deposit=1000,
                    confirmed_spent=200,
                    ceiling=1,
                    valid_until=terms.deadline,
                    now=1002,
                )
            self.assertEqual(ctx.exception.code, "capacity_exceeded")

            # Releasing job2 frees 300 capacity so job3 (ceiling=300) fits.
            j.release_reservation(channel, job2, now=1003)
            j.reserve(
                channel=channel,
                job=job3,
                buyer=buyer,
                terms=terms,
                confirmed_deposit=1000,
                confirmed_spent=200,
                ceiling=300,
                valid_until=terms.deadline,
                now=1004,
            )

            summary = j.channel_summary(channel)
            self.assertIsNotNone(summary)
            assert summary is not None
            self.assertEqual(summary["reserved_ceiling"], 800)
            self.assertEqual(summary["active_jobs"], 2)

            # Requesting ceiling > available directly fails with insufficient_channel_balance.
            with self.assertRaises(ProviderError) as ctx2:
                j.reserve(
                    channel=channel,
                    job=job4,
                    buyer=buyer,
                    terms=terms,
                    confirmed_deposit=1000,
                    confirmed_spent=200,
                    ceiling=801,
                    valid_until=terms.deadline,
                    now=1005,
                )
            self.assertEqual(ctx2.exception.code, "insufficient_channel_balance")

    def test_duplicate_job_rejection(self) -> None:
        fx = _make_fixture()
        channel = fx["channel"]
        buyer = fx["buyer"]
        terms = fx["terms"]
        assert isinstance(channel, bytes)
        assert isinstance(buyer, str)
        assert isinstance(terms, ChannelTerms)

        with tempfile.TemporaryDirectory() as td, AdmissionJournal(Path(td) / "journal.db") as j:
            job = secrets.token_bytes(32)
            j.reserve(
                channel=channel,
                job=job,
                buyer=buyer,
                terms=terms,
                confirmed_deposit=10_000,
                confirmed_spent=0,
                ceiling=100,
                valid_until=terms.deadline,
                now=1000,
            )
            with self.assertRaises(ProviderError) as ctx:
                j.reserve(
                    channel=channel,
                    job=job,
                    buyer=buyer,
                    terms=terms,
                    confirmed_deposit=10_000,
                    confirmed_spent=0,
                    ceiling=100,
                    valid_until=terms.deadline,
                    now=1001,
                )
            self.assertEqual(ctx.exception.code, "duplicate_job")

            # Still rejected after commit and settlement ack.
            env = _make_envelope(fx, job, 100, terms.deadline)
            j.commit_envelope(envelope=env, buyer=buyer, actual_charge=20, now=1002)
            self.assertTrue(j.ack_settled(channel, job, tx_hash="0x" + "ab" * 32, now=1003))
            with self.assertRaises(ProviderError) as ctx2:
                j.reserve(
                    channel=channel,
                    job=job,
                    buyer=buyer,
                    terms=terms,
                    confirmed_deposit=10_000,
                    confirmed_spent=20,
                    ceiling=100,
                    valid_until=terms.deadline,
                    now=1004,
                )
            self.assertEqual(ctx2.exception.code, "duplicate_job")

    def test_concurrent_reservation_races_shared_and_separate_connections(self) -> None:
        fx = _make_fixture()
        channel = fx["channel"]
        buyer = fx["buyer"]
        terms = fx["terms"]
        assert isinstance(channel, bytes)
        assert isinstance(buyer, str)
        assert isinstance(terms, ChannelTerms)

        # Case 1: 16 threads sharing one AdmissionJournal racing for 5 slots (deposit=500, ceiling=100)
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "shared.db"
            with AdmissionJournal(db_path) as journal:
                barrier = threading.Barrier(16)

                def _worker(_idx: int) -> str:
                    barrier.wait()
                    try:
                        journal.reserve(
                            channel=channel,
                            job=secrets.token_bytes(32),
                            buyer=buyer,
                            terms=terms,
                            confirmed_deposit=500,
                            confirmed_spent=0,
                            ceiling=100,
                            valid_until=terms.deadline,
                            now=2000,
                        )
                        return "ok"
                    except ProviderError as exc:
                        return exc.code

                with ThreadPoolExecutor(max_workers=16) as pool:
                    results = list(pool.map(_worker, range(16)))

                self.assertEqual(results.count("ok"), 5)
                self.assertEqual(results.count("capacity_exceeded"), 11)
                summary = journal.channel_summary(channel)
                assert summary is not None
                self.assertEqual(summary["reserved_ceiling"], 500)
                self.assertEqual(summary["active_jobs"], 5)

        # Case 2: 12 separate AdmissionJournal connections to the same SQLite WAL file racing for 4 slots
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "multi_conn.db"
            # Initialize schema once before concurrent workers connect
            with AdmissionJournal(db_path):
                pass
            barrier = threading.Barrier(12)

            def _multi_conn_worker(_idx: int) -> str:
                with AdmissionJournal(db_path) as local_journal:
                    barrier.wait()
                    try:
                        local_journal.reserve(
                            channel=channel,
                            job=secrets.token_bytes(32),
                            buyer=buyer,
                            terms=terms,
                            confirmed_deposit=400,
                            confirmed_spent=0,
                            ceiling=100,
                            valid_until=terms.deadline,
                            now=2000,
                        )
                        return "ok"
                    except ProviderError as exc:
                        return exc.code

            with ThreadPoolExecutor(max_workers=12) as pool:
                results = list(pool.map(_multi_conn_worker, range(12)))

            self.assertEqual(results.count("ok"), 4)
            self.assertEqual(results.count("capacity_exceeded"), 8)
            with AdmissionJournal(db_path) as verify_journal:
                summary = verify_journal.channel_summary(channel)
                assert summary is not None
                self.assertEqual(summary["reserved_ceiling"], 400)
                self.assertEqual(summary["active_jobs"], 4)

    def test_restart_persistence(self) -> None:
        fx = _make_fixture()
        channel = fx["channel"]
        buyer = fx["buyer"]
        terms = fx["terms"]
        assert isinstance(channel, bytes)
        assert isinstance(buyer, str)
        assert isinstance(terms, ChannelTerms)

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "persist.db"
            job_committed = secrets.token_bytes(32)
            job_reserved = secrets.token_bytes(32)
            env = _make_envelope(fx, job_committed, 300, terms.deadline, b'{"content":"persisted"}')

            with AdmissionJournal(db_path) as j1:
                j1.reserve(
                    channel=channel,
                    job=job_committed,
                    buyer=buyer,
                    terms=terms,
                    confirmed_deposit=600,
                    confirmed_spent=0,
                    ceiling=300,
                    valid_until=terms.deadline,
                    now=3000,
                )
                j1.commit_envelope(envelope=env, buyer=buyer, actual_charge=18, now=3001)
                j1.reserve(
                    channel=channel,
                    job=job_reserved,
                    buyer=buyer,
                    terms=terms,
                    confirmed_deposit=600,
                    confirmed_spent=0,
                    ceiling=250,
                    valid_until=terms.deadline,
                    now=3002,
                )

            # Simulate process restart by reopening from disk.
            with AdmissionJournal(db_path) as j2:
                summary = j2.channel_summary(channel)
                assert summary is not None
                self.assertEqual(summary["reserved_ceiling"], 550)
                self.assertEqual(summary["active_jobs"], 2)

                # Only 50 capacity left -> reserving 51 must fail.
                with self.assertRaises(ProviderError) as ctx:
                    j2.reserve(
                        channel=channel,
                        job=secrets.token_bytes(32),
                        buyer=buyer,
                        terms=terms,
                        confirmed_deposit=600,
                        confirmed_spent=0,
                        ceiling=51,
                        valid_until=terms.deadline,
                        now=3003,
                    )
                self.assertEqual(ctx.exception.code, "capacity_exceeded")

                # Outbox still contains the exact committed ClaimEnvelope.
                outbox = j2.get_outbox()
                self.assertEqual(len(outbox), 1)
                self.assertEqual(envelope_from_dict(outbox[0]["envelope"]), env)

                # Acknowledge settlement with complete verified provenance triple (L-2)
                # and verify persistence across another restart.
                tx_hex = "0x" + "cd" * 32
                blk_hash = "0x" + "ef" * 32
                self.assertTrue(
                    j2.ack_settled(
                        channel,
                        job_committed,
                        tx_hash=tx_hex,
                        block_number=100,
                        block_hash=blk_hash,
                        now=3004,
                    )
                )

            with AdmissionJournal(db_path) as j3:
                self.assertEqual(j3.get_outbox(include_settled=False), [])
                settled_items = j3.get_outbox(include_settled=True)
                self.assertEqual(len(settled_items), 1)
                self.assertTrue(settled_items[0]["settled"])
                self.assertEqual(settled_items[0]["tx_hash"], tx_hex)


if __name__ == "__main__":
    unittest.main()
