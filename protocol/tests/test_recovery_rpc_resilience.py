"""Unit tests for RPC-resilient `get_logs_chunked`, `RecoveryReader`, and `opened_block` tracking.

Covers:
- HTTP 413 / 414 halving down to a working chunk size (including QuickNode-style <=10 block limit)
- HTTP 429 / 503 bounded backoff + retry (including `Retry-After` capping and retry exhaustion)
- Provider error message matching ("payload too large", "too many results", "block range",
  "query returned more than", "limit exceeded", "rate limit", "429")
- Non-retryable error immediate propagation and 1-block floor termination (no infinite loops)
- `RecoveryReader` `from_block` / `to_block` bounds handling
- SQLite migration adding `opened_block` to legacy `channels` tables and persisting/preserving
  `opened_block` on `register_channel`, `open_channel`, reloads, and updates
- Defaulting recovery / reconciliation `from_block` to `channel.opened_block` when available
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time
from types import SimpleNamespace
from typing import Any
import unittest
from unittest import mock

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey
import requests

from timp.buyer import (
    MAX_SSE_LINE_BYTES,
    BuyerWallet,
    ChannelRecord,
    default_provider_infer_stream,
)
from timp.recovery import (
    RecoveryError,
    RecoveryReader,
    _is_log_range_or_size_error,
    _is_rate_limit_error,
    get_logs_chunked,
)
from timp.wire import address_from_privkey, domain_separator, encrypt_delivery

CHAIN_ID = 84532
CONTRACT_ADDR = "0x1111111111111111111111111111111111111111"
TOKEN_ADDR = "0x2222222222222222222222222222222222222222"
PROVIDER_ADDR = "0x3333333333333333333333333333333333333333"
METER_ADDR = "0x4444444444444444444444444444444444444444"


def _make_http_error(
    status_code: int,
    reason: str = "",
    *,
    headers: dict[str, str] | None = None,
    body: str = "",
) -> requests.HTTPError:
    resp = requests.Response()
    resp.status_code = status_code
    resp.reason = reason
    if headers:
        resp.headers.update(headers)
    resp._content = body.encode("utf-8")
    return requests.HTTPError(f"{status_code} {reason}".strip(), response=resp)


class _FakeRpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.rpc_response = {"error": {"code": code, "message": message}}


class GetLogsChunkedResilienceTests(unittest.TestCase):
    def test_http_413_halves_from_100_to_working_chunk_size(self) -> None:
        all_logs = [{"blockNumber": b, "id": f"log-{b}"} for b in (0, 5, 19, 44, 73, 99)]
        seen_ranges: list[tuple[int, int]] = []

        class _QuickNodeFreeEvent:
            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[dict[str, Any]]:
                seen_ranges.append((from_block, to_block))
                if (to_block - from_block + 1) > 10:
                    raise _make_http_error(413, "Payload Too Large")
                return [
                    log
                    for log in all_logs
                    if from_block <= log["blockNumber"] <= to_block
                ]

        recovered = get_logs_chunked(
            _QuickNodeFreeEvent(),
            from_block=0,
            to_block=99,
            chunk_size=100,
        )
        self.assertEqual(recovered, all_logs)
        # First failing attempts halve: 100 -> 50 -> 25 -> 12 -> 6 (<= 10, succeeds).
        self.assertEqual(
            seen_ranges[:5],
            [(0, 99), (0, 49), (0, 24), (0, 11), (0, 5)],
        )

    def test_http_413_clamps_halving_to_actual_span_when_chunk_exceeds_range(self) -> None:
        seen_ranges: list[tuple[int, int]] = []

        class _RangeLimitedEvent:
            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[dict[str, Any]]:
                seen_ranges.append((from_block, to_block))
                if (to_block - from_block + 1) > 10:
                    raise _make_http_error(413, "Payload Too Large")
                return []

        get_logs_chunked(
            _RangeLimitedEvent(),
            from_block=500,
            to_block=599,
            chunk_size=2_000,
        )
        # Must NOT waste calls repeating (500, 599) for 2000->1000->500->250->125!
        self.assertEqual(
            seen_ranges[:5],
            [(500, 599), (500, 549), (500, 524), (500, 511), (500, 505)],
        )

    def test_http_414_and_provider_error_messages_halve_chunk_size(self) -> None:
        messages = [
            _make_http_error(414, "URI Too Long"),
            RuntimeError("provider error: payload too large"),
            RuntimeError("too many results for eth_getLogs"),
            _FakeRpcError(-32005, "query returned more than 10000 results"),
            RuntimeError("eth_getLogs block range limit exceeded"),
            RuntimeError("request limit exceeded"),
        ]
        for err in messages:
            with self.subTest(error=str(err)):
                seen_ranges: list[tuple[int, int]] = []

                class _FlakyEvent:
                    def get_logs(
                        self,
                        *,
                        from_block: int,
                        to_block: int,
                        argument_filters: dict[str, Any] | None = None,
                    ) -> list[dict[str, Any]]:
                        seen_ranges.append((from_block, to_block))
                        if (to_block - from_block + 1) > 4:
                            raise err
                        return [{"blockNumber": from_block}]

                logs = get_logs_chunked(_FlakyEvent(), from_block=0, to_block=7, chunk_size=8)
                self.assertEqual(seen_ranges, [(0, 7), (0, 3), (4, 7)])
                self.assertEqual(logs, [{"blockNumber": 0}, {"blockNumber": 4}])

    def test_http_429_and_503_bounded_backoff_and_retry(self) -> None:
        for err in (
            _make_http_error(429, "Too Many Requests", headers={"Retry-After": "0.5"}),
            _make_http_error(503, "Service Unavailable"),
            RuntimeError("rate limit exceeded (429)"),
        ):
            with self.subTest(error=str(err)):
                attempts = {"n": 0}
                sleeps: list[float] = []

                class _ThrottledEvent:
                    def get_logs(
                        self,
                        *,
                        from_block: int,
                        to_block: int,
                        argument_filters: dict[str, Any] | None = None,
                    ) -> list[dict[str, Any]]:
                        attempts["n"] += 1
                        if attempts["n"] <= 2:
                            raise err
                        return [{"blockNumber": 10, "ok": True}]

                with mock.patch("timp.recovery.time.sleep", side_effect=sleeps.append):
                    logs = get_logs_chunked(
                        _ThrottledEvent(),
                        from_block=0,
                        to_block=20,
                        chunk_size=50,
                        max_429_retries=4,
                        retry_backoff_base=0.1,
                        max_429_delay=2.0,
                    )
                self.assertEqual(logs, [{"blockNumber": 10, "ok": True}])
                self.assertEqual(attempts["n"], 3)
                self.assertEqual(len(sleeps), 2)
                for delay in sleeps:
                    self.assertGreaterEqual(delay, 0.0)
                    self.assertLessEqual(delay, 2.0)

    def test_429_exhaustion_raises_without_infinite_loop(self) -> None:
        attempts = {"n": 0}

        class _Always429Event:
            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[dict[str, Any]]:
                attempts["n"] += 1
                raise _make_http_error(429, "Too Many Requests", headers={"Retry-After": "999"})

        sleeps: list[float] = []
        with mock.patch("timp.recovery.time.sleep", side_effect=sleeps.append):
            with self.assertRaises(requests.HTTPError):
                get_logs_chunked(
                    _Always429Event(),
                    from_block=0,
                    to_block=10,
                    chunk_size=10,
                    max_429_retries=3,
                    max_429_delay=1.5,
                )
        # 1 initial attempt + 3 retries = 4 total attempts.
        self.assertEqual(attempts["n"], 4)
        self.assertEqual(len(sleeps), 3)
        # Retry-After: 999 must be capped at max_429_delay.
        for delay in sleeps:
            self.assertLessEqual(delay, 1.5)

    def test_non_retryable_error_propagates_immediately(self) -> None:
        for err in (
            ValueError("invalid topic filter"),
            _make_http_error(401, "Unauthorized"),
            _make_http_error(500, "Internal Server Error"),
        ):
            with self.subTest(error=str(err)):
                attempts = {"n": 0}

                class _BrokenEvent:
                    def get_logs(
                        self,
                        *,
                        from_block: int,
                        to_block: int,
                        argument_filters: dict[str, Any] | None = None,
                    ) -> list[dict[str, Any]]:
                        attempts["n"] += 1
                        raise err

                with self.assertRaises(type(err)):
                    get_logs_chunked(_BrokenEvent(), from_block=0, to_block=100, chunk_size=50)
                self.assertEqual(attempts["n"], 1)

    def test_one_block_floor_terminates_without_infinite_loop(self) -> None:
        seen_ranges: list[tuple[int, int]] = []

        class _Always413Event:
            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[dict[str, Any]]:
                seen_ranges.append((from_block, to_block))
                raise _make_http_error(413, "Payload Too Large")

        # Starting at chunk_size=1 fails immediately on 1st attempt.
        with self.assertRaises(requests.HTTPError):
            get_logs_chunked(_Always413Event(), from_block=10, to_block=20, chunk_size=1)
        self.assertEqual(seen_ranges, [(10, 10)])

        # Starting at chunk_size=4 halves 4 -> 2 -> 1 and then raises on 1-block failure.
        seen_ranges.clear()
        with self.assertRaises(requests.HTTPError):
            get_logs_chunked(_Always413Event(), from_block=10, to_block=20, chunk_size=4)
        self.assertEqual(seen_ranges, [(10, 13), (10, 11), (10, 10)])

    def test_http_413_with_14290_in_body_halves_without_rate_limit_retry(self) -> None:
        err_413 = _make_http_error(
            413,
            "Payload Too Large",
            body="block range 14290..15030 exceeds max results",
        )
        self.assertFalse(_is_rate_limit_error(err_413))
        self.assertTrue(_is_log_range_or_size_error(err_413))

        # Block numbers containing 429 or 503 as substrings must not trigger rate-limit retries.
        self.assertFalse(_is_rate_limit_error(RuntimeError("failed at block 14290 and 15030")))
        self.assertTrue(_is_rate_limit_error(RuntimeError("HTTP 429 from upstream")))
        self.assertTrue(_is_rate_limit_error(RuntimeError("upstream returned 503")))

        seen_ranges: list[tuple[int, int]] = []
        sleeps: list[float] = []

        class _Range413Event:
            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[dict[str, Any]]:
                seen_ranges.append((from_block, to_block))
                if (to_block - from_block + 1) > 4:
                    raise err_413
                return [{"blockNumber": from_block}]

        with mock.patch("timp.recovery.time.sleep", side_effect=sleeps.append):
            logs = get_logs_chunked(
                _Range413Event(),
                from_block=14290,
                to_block=14297,
                chunk_size=8,
            )
        self.assertEqual(sleeps, [])
        self.assertEqual(seen_ranges, [(14290, 14297), (14290, 14293), (14294, 14297)])
        self.assertEqual(logs, [{"blockNumber": 14290}, {"blockNumber": 14294}])


class RecoveryReaderBoundsTests(unittest.TestCase):
    def test_recovery_reader_respects_from_block_and_to_block_bounds(self) -> None:
        buyer_sk = X25519PrivateKey.generate()
        channel = b"\xaa" * 32
        job = b"\xbb" * 32
        plaintext = b'{"choices":[{"message":{"content":"recovered"}}]}'
        encrypted, release = encrypt_delivery(channel, job, bytes(buyer_sk.public_key), plaintext)
        pkg_hash = keccak(encrypted)
        tx_hash = b"\xcc" * 32
        block_hash = b"\xdd" * 32
        anchor_hash = b"\xee" * 32
        seen_delivered_ranges: list[tuple[int, int]] = []

        delivered_log = SimpleNamespace(
            transactionHash=tx_hash,
            blockHash=block_hash,
            blockNumber=125,
            args=SimpleNamespace(channel=channel, job=job, packageHash=pkg_hash, amount=420),
        )
        recovery_log = SimpleNamespace(
            transactionHash=tx_hash,
            blockHash=block_hash,
            blockNumber=125,
            args=SimpleNamespace(channel=channel, job=job, encrypted=encrypted, release=release),
        )

        class _Event:
            def __init__(self, logs: list[Any], record_ranges: bool = False) -> None:
                self._logs = logs
                self._record = record_ranges

            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[Any]:
                if self._record:
                    seen_delivered_ranges.append((from_block, to_block))
                if (to_block - from_block + 1) > 10:
                    raise _make_http_error(413, "Payload Too Large")
                return [
                    item
                    for item in self._logs
                    if from_block <= item.blockNumber <= to_block
                ]

        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        fake_contract = SimpleNamespace(
            functions=SimpleNamespace(
                domainSeparator=lambda: SimpleNamespace(call=lambda: sep),
            ),
            events=SimpleNamespace(
                Delivered=_Event([delivered_log], record_ranges=True),
                RecoveryData=_Event([recovery_log]),
            ),
        )

        def _get_block(ident: Any) -> Any:
            if ident in ("finalized", 150):
                return SimpleNamespace(number=150, hash=anchor_hash)
            if ident == 125:
                return SimpleNamespace(number=125, hash=block_hash)
            raise AssertionError(f"unexpected get_block({ident!r})")

        fake_w3 = SimpleNamespace(
            eth=SimpleNamespace(
                chain_id=CHAIN_ID,
                contract=lambda address, abi: fake_contract,
                get_block=_get_block,
                get_transaction_receipt=lambda h: SimpleNamespace(
                    status=1, blockNumber=125, blockHash=block_hash
                ),
            )
        )

        reader = RecoveryReader(
            fake_w3,  # type: ignore[arg-type]
            CONTRACT_ADDR,
            expected_chain_id=CHAIN_ID,
            chunk_size=50,
        )

        # Bounded window [120, 135] succeeds even under 10-block HTTP 413 limit.
        recovered = reader.recover(channel, job, buyer_sk, from_block=120, to_block=135)
        self.assertEqual(recovered.plaintext, plaintext)
        self.assertEqual(recovered.amount, 420)
        self.assertEqual(recovered.block_number, 125)
        self.assertTrue(all(lo >= 120 and hi <= 135 for lo, hi in seen_delivered_ranges))

        # Inverted window (from_block > to_block) makes zero log queries and returns empty / raises RecoveryError.
        seen_delivered_ranges.clear()
        self.assertEqual(
            reader.recover_channel(channel, buyer_sk, from_block=140, to_block=130),
            [],
        )
        self.assertEqual(seen_delivered_ranges, [])
        with self.assertRaises(RecoveryError):
            reader.recover(channel, job, buyer_sk, from_block=140, to_block=130)

        # Negative bounds are rejected cleanly.
        with self.assertRaises(ValueError):
            reader.recover(channel, job, buyer_sk, from_block=-1)


class OpenedBlockMigrationAndRecoveryTests(unittest.TestCase):
    def _create_legacy_db_without_opened_block(
        self,
        db_path: Path,
        *,
        channel_id: bytes,
        reader_pk: bytes,
    ) -> None:
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                """
                CREATE TABLE channels (
                    channel_id      BLOB PRIMARY KEY,
                    chain_id        INTEGER NOT NULL,
                    contract        TEXT NOT NULL,
                    provider_url    TEXT NOT NULL,
                    provider_addr   TEXT NOT NULL,
                    meter_addr      TEXT NOT NULL,
                    reader_pk       BLOB NOT NULL,
                    rate_uncached   INTEGER NOT NULL,
                    rate_cached     INTEGER NOT NULL,
                    rate_visible    INTEGER NOT NULL,
                    rate_reason     INTEGER NOT NULL,
                    deposit         TEXT NOT NULL,
                    deadline        INTEGER NOT NULL,
                    model           TEXT NOT NULL DEFAULT '',
                    salt            BLOB NOT NULL,
                    closed          INTEGER NOT NULL DEFAULT 0,
                    auth_mode       INTEGER NOT NULL DEFAULT 0,
                    tls_spki_sha256 BLOB
                )
                """
            )
            conn.execute(
                """
                INSERT INTO channels (
                    channel_id, chain_id, contract, provider_url, provider_addr,
                    meter_addr, reader_pk, rate_uncached, rate_cached, rate_visible,
                    rate_reason, deposit, deadline, model, salt, closed, auth_mode,
                    tls_spki_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, NULL)
                """,
                (
                    channel_id,
                    CHAIN_ID,
                    CONTRACT_ADDR,
                    "https://provider.example",
                    PROVIDER_ADDR,
                    METER_ADDR,
                    reader_pk,
                    100,
                    50,
                    200,
                    200,
                    "1000000",
                    int(time.time()) + 3600,
                    "test-model",
                    b"\x00" * 32,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def test_legacy_db_migration_adds_opened_block_and_persists_new_channels(self) -> None:
        evm_sk = SigningKey(b"\x11" * 32)
        reader_sk = X25519PrivateKey.generate()
        legacy_ch_id = b"\x01" * 32
        new_ch_id = b"\x02" * 32

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy_buyer.db"
            self._create_legacy_db_without_opened_block(
                db_path,
                channel_id=legacy_ch_id,
                reader_pk=bytes(reader_sk.public_key),
            )

            # Opening BuyerWallet migrates legacy DB safely and preserves existing rows.
            with BuyerWallet(db_path, evm_sk, reader_sk) as wallet:
                cols = {
                    row[1]
                    for row in wallet._db.execute("PRAGMA table_info(channels)").fetchall()
                }
                self.assertIn("opened_block", cols)

                legacy_ch = wallet.get_channel(legacy_ch_id)
                self.assertIsNone(legacy_ch.opened_block)

                created = wallet.register_channel(
                    chain_id=CHAIN_ID,
                    contract=CONTRACT_ADDR,
                    channel_id=new_ch_id,
                    provider_url="https://provider.example",
                    provider_addr=PROVIDER_ADDR,
                    meter_addr=METER_ADDR,
                    rates=(100, 50, 200, 200),
                    deposit=500_000,
                    deadline=int(time.time()) + 3600,
                    model="test-model",
                    opened_block=12_345_678,
                )
                self.assertEqual(created.opened_block, 12_345_678)

                # Verify ChannelRecord default is None.
                default_rec = ChannelRecord(
                    chain_id=CHAIN_ID,
                    contract=CONTRACT_ADDR,
                    channel_id=b"\x03" * 32,
                    provider_url="https://provider.example",
                    provider_addr=PROVIDER_ADDR,
                    meter_addr=METER_ADDR,
                    reader_pk=bytes(reader_sk.public_key),
                    rates=(100, 50, 200, 200),
                    deposit=100,
                    deadline=int(time.time()) + 3600,
                )
                self.assertIsNone(default_rec.opened_block)

            # Reloading from disk preserves opened_block for both channels.
            with BuyerWallet(db_path, evm_sk, reader_sk) as wallet2:
                self.assertIsNone(wallet2.get_channel(legacy_ch_id).opened_block)
                self.assertEqual(wallet2.get_channel(new_ch_id).opened_block, 12_345_678)

    def test_open_channel_records_receipt_block_number_and_reconcile_defaults_to_it(self) -> None:
        evm_sk = SigningKey(b"\x22" * 32)
        buyer_addr = address_from_privkey(evm_sk)
        reader_sk = X25519PrivateKey.generate()
        opened_block_num = 24_500_123
        anchor_block_num = 24_500_200
        anchor_hash = b"\xab" * 32
        seen_log_ranges: list[tuple[int, int]] = []

        class _FakeTxFn:
            def __init__(self, name: str) -> None:
                self._name = name

            def call(self, *args: Any, **kwargs: Any) -> Any:
                return 0

            def build_transaction(self, params: dict[str, Any]) -> dict[str, Any]:
                return dict(params)

        class _DeliveredEvent:
            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[dict[str, Any]]:
                seen_log_ranges.append((from_block, to_block))
                return [{"blockNumber": opened_block_num + 5, "args": {"amount": 777}}]

        state_store: dict[str, Any] = {"terms": None, "deposit": 0}

        class _ChannelContract:
            def __init__(self) -> None:
                self.events = SimpleNamespace(Delivered=_DeliveredEvent())
                self.functions = SimpleNamespace(
                    token=lambda: SimpleNamespace(call=lambda **kw: TOKEN_ADDR),
                    state=lambda ch_id: SimpleNamespace(
                        call=lambda **kw: (
                            state_store["terms"],
                            buyer_addr,
                            state_store["deposit"],
                            0,
                            False,
                        )
                    ),
                    open=lambda salt, terms, deposit: (
                        state_store.update({"terms": terms, "deposit": deposit})
                        or _FakeTxFn("open")
                    ),
                    paidJob=lambda ch_id, job_id: SimpleNamespace(call=lambda **kw: True),
                )

        class _TokenContract:
            def __init__(self) -> None:
                self.functions = SimpleNamespace(
                    allowance=lambda owner, spender: SimpleNamespace(call=lambda **kw: 10**18),
                    approve=lambda spender, amount: _FakeTxFn("approve"),
                )

        channel_contract = _ChannelContract()
        token_contract = _TokenContract()

        def _contract_factory(*, address: str, abi: Any) -> Any:
            if address.lower() == TOKEN_ADDR.lower():
                return token_contract
            return channel_contract

        fake_w3 = SimpleNamespace(
            eth=SimpleNamespace(
                chain_id=CHAIN_ID,
                block_number=anchor_block_num,
                contract=_contract_factory,
                get_transaction_count=lambda addr, tag="pending": 0,
                get_block=lambda ident: {
                    "number": anchor_block_num,
                    "hash": anchor_hash,
                    "timestamp": int(time.time()),
                },
            )
        )

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "open_block.db"
            with BuyerWallet(
                db_path,
                evm_sk,
                reader_sk,
                allow_insecure_http=True,
                allow_unverified_dev_attestation=True,
            ) as wallet:
                fake_receipt = SimpleNamespace(status=1, blockNumber=opened_block_num)
                with mock.patch.object(
                    wallet,
                    "_send_and_wait_tx",
                    return_value=(fake_receipt, "0x" + "aa" * 32),
                ):
                    ch_id = wallet.open_channel(
                        fake_w3,  # type: ignore[arg-type]
                        contract_address=CONTRACT_ADDR,
                        provider_url="http://127.0.0.1:9999",
                        provider_addr=PROVIDER_ADDR,
                        meter_addr=METER_ADDR,
                        rates=(100, 50, 200, 200),
                        deposit=1_000_000,
                        deadline=int(time.time()) + 3600,
                        model="test-model",
                        confirmations=0,
                    )

                ch = wallet.get_channel(ch_id)
                self.assertEqual(ch.opened_block, opened_block_num)

                # Authorize a voucher so reconcile_expired scans Delivered logs for this channel.
                wallet.authorize_job(
                    ch_id,
                    job_id=b"\x99" * 32,
                    ceiling=1_000,
                    valid_until=int(time.time()) + 600,
                )

                # Without explicit from_block, reconcile_expired defaults to channel.opened_block.
                res = wallet.reconcile_expired(fake_w3, expected_chain_id=CHAIN_ID, confirmations=0)  # type: ignore[arg-type]
                # The log carries no meter signature, so its amount is not taken.
                self.assertEqual(res["settled"], 0)
                self.assertEqual(wallet.get_voucher(ch_id, b"\x99" * 32).status, "settled_pending_amount")
                self.assertEqual(seen_log_ranges, [(opened_block_num, anchor_block_num)])

            # Reloading from disk preserves opened_block.
            with BuyerWallet(db_path, evm_sk, reader_sk, allow_insecure_http=True) as wallet2:
                self.assertEqual(wallet2.get_channel(ch_id).opened_block, opened_block_num)


class BuyerAuditRegressionTests(unittest.TestCase):
    def test_dev_attestation_pin_persists_as_dev_unverified_and_is_rejected_in_strict_mode(self) -> None:
        evm_sk = SigningKey(b"\x33" * 32)
        reader_sk = X25519PrivateKey.generate()
        spki = b"\x55" * 32
        fake_report = {
            "mode": "tdx-hardware",
            "meter_address": METER_ADDR,
            "tdx_quote": "0x" + "11" * 64,
        }

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "nested_wallet_dir" / "buyer.db"
            with BuyerWallet(
                db_path,
                evm_sk,
                reader_sk,
                allow_unverified_dev_attestation=True,
            ) as dev_wallet:
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(db_path.parent.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)

                with mock.patch(
                    "timp.buyer.verify_provider_tls_attestation",
                    return_value=(spki, fake_report),
                ):
                    enrolled_spki, _ = dev_wallet.enroll_provider_tls_pin(
                        "https://provider.example",
                        expected_meter_addr=METER_ADDR,
                        attestation_verifier=lambda *_args: None,
                        allow_unverified_dev_attestation=True,
                    )
                self.assertEqual(enrolled_spki, spki)
                self.assertEqual(
                    dev_wallet.get_pin_appraisal_mode("https://provider.example", METER_ADDR),
                    "dev_unverified",
                )
                self.assertIsNone(
                    dev_wallet.get_pinned_spki(
                        "https://provider.example",
                        METER_ADDR,
                        require_verified=True,
                    )
                )

            # A subsequent strict wallet must refuse to reuse the dev_unverified pin.
            with BuyerWallet(
                db_path,
                evm_sk,
                reader_sk,
                allow_unverified_dev_attestation=False,
            ) as strict_wallet:
                self.assertEqual(
                    strict_wallet.get_pin_appraisal_mode("https://provider.example", METER_ADDR),
                    "dev_unverified",
                )
                self.assertIsNone(
                    strict_wallet.get_pinned_spki(
                        "https://provider.example",
                        METER_ADDR,
                        require_verified=True,
                    )
                )

    def test_sse_stream_reads_lines_above_64k_up_to_256k(self) -> None:
        self.assertEqual(MAX_SSE_LINE_BYTES, 262_144)
        # Simulate a legal max-size 32,768-byte ciphertext hex-encoded (~65,538 chars + JSON framing).
        hex_ciphertext = "0x" + ("ab" * 32_768)
        chunk_obj = {
            "id": "chatcmpl-large",
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            "timp": {"envelope": {"encrypted": hex_ciphertext}},
        }
        sse_line = f"data: {json.dumps(chunk_obj, separators=(',', ':'))}\n\n".encode("utf-8")
        self.assertGreater(len(sse_line), 65_536)
        self.assertLess(len(sse_line), MAX_SSE_LINE_BYTES)
        stream_buf = io.BytesIO(sse_line + b"data: [DONE]\n\n")

        class _FakeResp:
            def close(self) -> None:
                pass

            status = 200

            def readline(self, limit: int = -1) -> bytes:
                return stream_buf.readline(limit)

        class _FakeHTTPConn:
            def __init__(self, host: str, port: int, timeout: float = 120.0) -> None:
                self.closed = False

            def request(self, method: str, path: str, body: bytes = b"", headers: Any = None) -> None:
                pass

            def getresponse(self) -> _FakeResp:
                return _FakeResp()

            def close(self) -> None:
                self.closed = True

        with mock.patch("timp.buyer.http.client.HTTPConnection", _FakeHTTPConn):
            chunks = list(
                default_provider_infer_stream(
                    "http://127.0.0.1:9999",
                    {"model": "test", "messages": [{"role": "user", "content": "hi"}]},
                    allow_insecure_http=True,
                )
            )
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0]["timp"]["envelope"]["encrypted"], hex_ciphertext)


if __name__ == "__main__":
    unittest.main()
