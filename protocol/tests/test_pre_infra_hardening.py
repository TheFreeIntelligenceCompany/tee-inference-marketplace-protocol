"""Pre-infrastructure hardening regression tests (P0/P1/P2 blockers).

Covers:
- P0 #1: Adaptive chunked `eth_getLogs` (`get_logs_chunked` & `RecoveryReader`) halving on
  `-32005` block-range errors and recovering all logs cleanly.
- P0 #2: `OpenAICompatBackend.parse_usage` with default `strict=False` accepting vLLM
  responses that omit `prompt_tokens_details` and `completion_tokens_details`.
- P0 #3: Default `TIMP_RATES` (`300000,60000,1200000,1200000`) producing a positive
  micro-USDC charge on a normal 25-prompt + 256-max_tokens request.
- P0 #5: `KeeperService._submit_batch` never bisecting or allocating a higher nonce on
  `TimeExhausted`, instead issuing a same-nonce EIP-1559 fee-bumped replacement.
- P1 #7: `BuyerWallet.open_channel` releasing `self._lock` while waiting for tx receipt so
  a concurrent `authorize_job` completes immediately without deadlocking.
- P1 #8: `KeeperService._anchor_block` raising on `"finalized"` RPC failure instead of
  silently downgrading to `"latest"`.
- P1 #9: `DstackTdxSigner` invoking `nvattest` with `--format json` BEFORE
  `collect-evidence`, handling HTTP 400/422 UDS fallback, and thread-safe `_ensure_key`.
- P1 #10: `OpenAICompatBackend` accepting `content: null` + `reasoning_content` and `+1`
  stop-token slack without 502ing.
- P2 #13: `BuyerProxyServer` reusing cached `Web3` instances across reconciliation ticks;
  `KeeperService.close_expired_channels` isolating a failing channel and still closing
  subsequent expired channels.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any
import unittest
from unittest import mock

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak, to_checksum_address
from nacl.public import PrivateKey as X25519PrivateKey
from web3 import Web3
from web3.exceptions import TimeExhausted

from timp.buyer import (
    BuyerProxyServer,
    BuyerWallet,
    _completion_to_sse_chunks,
    _normalize_completion_payload,
)
from timp.enclave import DstackTdxSigner
from timp.keeper import (
    KeeperService,
    KeeperTxPausedError,
    PendingTxConflictError,
    PendingTxIntent,
    SettlementReport,
)
from timp.provider import (
    InferenceRequest,
    OpenAICompatBackend,
    ProviderError,
    _build_service_from_env,
    _parse_confirmations_env,
)
from timp.recovery import RecoveryReader, get_logs_chunked
from web3.exceptions import TransactionNotFound
from timp.wire import (
    ClaimEnvelope,
    FinalReceipt,
    MeterCounts,
    address_from_privkey,
    compute_charge,
    domain_separator,
    encrypt_delivery,
)

CHAIN_ID = 84532
CONTRACT_ADDR = to_checksum_address("0x1111111111111111111111111111111111111111")
TOKEN_ADDR = to_checksum_address("0x2222222222222222222222222222222222222222")
PROVIDER_ADDR = to_checksum_address("0x3333333333333333333333333333333333333333")
METER_ADDR = to_checksum_address("0x4444444444444444444444444444444444444444")
KEEPER_PRIVKEY = bytes.fromhex("22" * 32)
KEEPER_ADDR = address_from_privkey(SigningKey(KEEPER_PRIVKEY))
BUYER_PRIVKEY = bytes.fromhex("33" * 32)
MODEL_ID = "Qwen/Qwen2.5-7B-Instruct"


class _FakeRpcRangeError(Exception):
    """Simulates a JSON-RPC -32005 block-range / limit error."""

    def __init__(self, message: str = "query exceeds maximum block range") -> None:
        super().__init__({"code": -32005, "message": message})
        self.rpc_response = {"error": {"code": -32005, "message": message}}


def _make_dummy_envelope(channel_byte: int = 1, job_byte: int = 1) -> ClaimEnvelope:
    ch = bytes([channel_byte]) * 32
    jb = bytes([job_byte]) * 32
    encrypted = b"\xaa" * 220
    release = b"\xbb" * 32
    receipt = FinalReceipt(
        job=jb,
        counters=MeterCounts(uncached=25, cached=0, visible=40, reasoning=0),
        package_hash=keccak(encrypted),
        release_hash=keccak(release),
    )
    return ClaimEnvelope(
        channel=ch,
        ceiling=1000,
        valid_until=int(time.time()) + 3600,
        voucher_sig=b"\x01" * 65,
        receipt=receipt,
        witness_sig=b"\x02" * 65,
        encrypted=encrypted,
        release_key=release,
    )


class PreInfraHardeningTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # P0 #1: Adaptive chunked eth_getLogs on -32005 block-range error
    # ------------------------------------------------------------------
    def test_p0_1_get_logs_chunked_halves_on_32005_and_recovers_all_logs(self) -> None:
        all_logs = [{"blockNumber": b, "id": f"log-{b}"} for b in (5, 42, 99, 150, 210, 249)]
        seen_ranges: list[tuple[int, int]] = []

        class _FakeEvent:
            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[dict[str, Any]]:
                seen_ranges.append((from_block, to_block))
                if (to_block - from_block + 1) > 40:
                    raise _FakeRpcRangeError("block range exceeded (max 40 blocks)")
                return [
                    log
                    for log in all_logs
                    if from_block <= log["blockNumber"] <= to_block
                ]

        recovered = get_logs_chunked(
            _FakeEvent(),
            from_block=0,
            to_block=250,
            argument_filters={"channel": b"\x01" * 32},
            chunk_size=200,
        )
        self.assertEqual(recovered, all_logs)
        # Confirm chunk size started at 200 (0..199), halved to 100, 50, then 25 (<=40).
        self.assertIn((0, 199), seen_ranges)
        self.assertIn((0, 99), seen_ranges)
        self.assertIn((0, 49), seen_ranges)
        self.assertIn((0, 24), seen_ranges)

    def test_p0_1_recovery_reader_uses_adaptive_chunking(self) -> None:
        buyer_sk = X25519PrivateKey.generate()
        channel = b"\x11" * 32
        job = b"\x22" * 32
        plaintext = b'{"content":"ok"}'
        encrypted, release = encrypt_delivery(
            channel, job, bytes(buyer_sk.public_key), plaintext
        )
        pkg_hash = keccak(encrypted)
        rel_hash = keccak(release)
        tx_hash = b"\xab" * 32
        block_hash = b"\xcd" * 32
        anchor_hash = b"\xef" * 32

        delivered_log = SimpleNamespace(
            transactionHash=tx_hash,
            blockHash=block_hash,
            blockNumber=120,
            args=SimpleNamespace(channel=channel, job=job, packageHash=pkg_hash, amount=314),
        )
        recovery_log = SimpleNamespace(
            transactionHash=tx_hash,
            blockHash=block_hash,
            blockNumber=120,
            args=SimpleNamespace(channel=channel, job=job, encrypted=encrypted, release=release),
        )

        class _RangeLimitedEvent:
            def __init__(self, logs: list[Any]) -> None:
                self._logs = logs
                self.calls: list[tuple[int, int]] = []

            def __call__(self) -> "_RangeLimitedEvent":
                return self

            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[Any]:
                self.calls.append((from_block, to_block))
                if (to_block - from_block + 1) > 50:
                    raise _FakeRpcRangeError("eth_getLogs max block range is 50")
                return [
                    item
                    for item in self._logs
                    if from_block <= item.blockNumber <= to_block
                ]

        deliv_event = _RangeLimitedEvent([delivered_log])
        rec_event = _RangeLimitedEvent([recovery_log])
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)

        fake_contract = SimpleNamespace(
            functions=SimpleNamespace(
                domainSeparator=lambda: SimpleNamespace(call=lambda: sep),
            ),
            events=SimpleNamespace(
                Delivered=deliv_event,
                RecoveryData=rec_event,
            ),
        )

        def _get_block(ident: Any) -> Any:
            if ident == "finalized" or ident == 200:
                return SimpleNamespace(number=200, hash=anchor_hash)
            if ident == 120:
                return SimpleNamespace(number=120, hash=block_hash)
            raise ValueError(f"unexpected block {ident}")

        fake_w3 = SimpleNamespace(
            eth=SimpleNamespace(
                chain_id=CHAIN_ID,
                contract=lambda address, abi: fake_contract,
                get_block=_get_block,
                get_transaction_receipt=lambda h: SimpleNamespace(
                    status=1, blockHash=block_hash, blockNumber=120
                ),
            )
        )

        reader = RecoveryReader(
            fake_w3,
            CONTRACT_ADDR,
            expected_chain_id=CHAIN_ID,
            confirmations=None,
            chunk_size=200,
        )
        recovered = reader.recover(
            channel,
            job,
            buyer_sk,
            from_block=0,
            expected_release_hash=rel_hash,
        )
        self.assertEqual(recovered.plaintext, plaintext)
        self.assertEqual(recovered.amount, 314)
        self.assertGreater(len(deliv_event.calls), 2)
        self.assertGreater(len(rec_event.calls), 2)

    # ------------------------------------------------------------------
    # P0 #2: OpenAICompatBackend.parse_usage default strict=False
    # ------------------------------------------------------------------
    def test_p0_2_parse_usage_defaults_to_non_strict_for_vllm(self) -> None:
        backend = OpenAICompatBackend("http://127.0.0.1:8000", upstream_model=MODEL_ID)
        self.assertFalse(backend.strict_usage)
        self.assertFalse(backend.send_cache_salt)

        vllm_usage = {
            "prompt_tokens": 25,
            "completion_tokens": 40,
            "total_tokens": 65,
        }
        counts = OpenAICompatBackend.parse_usage(vllm_usage, max_tokens=256)
        self.assertEqual(counts, MeterCounts(uncached=25, cached=0, visible=40, reasoning=0))

        # Explicit strict=True still requires detail objects.
        with self.assertRaises(ValueError):
            OpenAICompatBackend.parse_usage(vllm_usage, max_tokens=256, strict=True)

    # ------------------------------------------------------------------
    # P0 #3: Default TIMP_RATES produces positive micro-USDC charge
    # ------------------------------------------------------------------
    def test_p0_3_default_timp_rates_produce_positive_charge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = {
                "TIMP_PROVIDER_ADDRESS": PROVIDER_ADDR,
                "TIMP_CONTRACT_ADDRESS": CONTRACT_ADDR,
                "TIMP_CHAIN_ID": str(CHAIN_ID),
                "TIMP_JOURNAL_PATH": str(Path(td) / "journal.db"),
                "TIMP_SIGNER_MODE": "dev",
                "TIMP_BACKEND": "dev",
            }
            with mock.patch.dict(os.environ, env, clear=True):
                service = _build_service_from_env()
                try:
                    self.assertEqual(service.config.rates, (300_000, 60_000, 1_200_000, 1_200_000))
                finally:
                    service.journal.close()

        counts = MeterCounts(uncached=25, cached=0, visible=256, reasoning=0)
        charge = compute_charge(counts, (300_000, 60_000, 1_200_000, 1_200_000))
        self.assertGreater(charge, 0)
        # (25 * 300_000 + 256 * 1_200_000) // 1_000_000 = 314 micro-USDC
        self.assertEqual(charge, 314)

    # ------------------------------------------------------------------
    # P0 #5: KeeperService._submit_batch never bisects on TimeExhausted;
    #        uses same-nonce EIP-1559 fee-bumped replacement
    # ------------------------------------------------------------------
    def test_p0_5_submit_batch_same_nonce_fee_bump_and_no_bisect_on_timeout(self) -> None:
        sent_tx_params: list[dict[str, Any]] = []
        settle_many_batch_sizes: list[int] = []

        class _FakeFn:
            def __init__(self, n_entries: int) -> None:
                self._n_entries = n_entries

            def call(self, tx_params: dict[str, Any]) -> int:
                return self._n_entries

            def estimate_gas(self, tx_params: dict[str, Any]) -> int:
                return 250_000

            def build_transaction(self, params: dict[str, Any]) -> dict[str, Any]:
                sent_tx_params.append(dict(params))
                return dict(params)

        def _settle_many(entries: list[Any]) -> _FakeFn:
            settle_many_batch_sizes.append(len(entries))
            return _FakeFn(len(entries))

        nonce_counter = {"pending": 7, "latest": 7}
        tx_seq = {"n": 0}
        wait_calls = {"n": 0}

        def _send_raw(raw_tx: bytes) -> bytes:
            tx_seq["n"] += 1
            return tx_seq["n"].to_bytes(32, "big")

        def _wait_receipt(tx_hash: bytes, timeout: float = 120.0) -> Any:
            wait_calls["n"] += 1
            # Time out on first attempt, mine on the first fee-bumped replacement.
            if wait_calls["n"] == 1:
                raise TimeExhausted("timed out waiting for tx")
            return {
                "status": 1,
                "transactionHash": tx_hash,
                "blockNumber": 100,
                "blockHash": b"\x99" * 32,
                "gasUsed": 220_000,
            }

        fake_contract = SimpleNamespace(
            address=CONTRACT_ADDR,
            functions=SimpleNamespace(
                settleMany=_settle_many,
                domainSeparator=lambda: SimpleNamespace(
                    call=lambda: domain_separator(CHAIN_ID, CONTRACT_ADDR)
                ),
            ),
            events=SimpleNamespace(
                Delivered=lambda: SimpleNamespace(process_receipt=lambda r, errors=None: []),
                Skipped=lambda: SimpleNamespace(process_receipt=lambda r, errors=None: []),
            ),
        )

        fake_w3 = SimpleNamespace(
            provider=SimpleNamespace(make_request=lambda *_: {"result": hex(1_000_000_000)}),
            eth=SimpleNamespace(
                chain_id=CHAIN_ID,
                max_priority_fee=1_000_000_000,
                get_block=lambda ident: {
                    "baseFeePerGas": 10_000_000_000,
                    "timestamp": int(time.time()),
                    "number": 100,
                    "hash": b"\x99" * 32,
                },
                get_transaction_count=lambda addr, tag="pending": nonce_counter[tag],
                get_transaction_receipt=lambda h: None,
                send_raw_transaction=_send_raw,
                wait_for_transaction_receipt=_wait_receipt,
                account=SimpleNamespace(
                    sign_transaction=lambda built, pk: SimpleNamespace(raw_transaction=b"\x01\x02")
                ),
                contract=lambda address, abi: fake_contract,
            )
        )

        keeper = KeeperService(
            fake_w3,
            fake_contract,
            sender=KEEPER_ADDR,
            max_fee_per_gas_wei=50_000_000_000,
            max_priority_fee_per_gas_wei=5_000_000_000,
            private_key=KEEPER_PRIVKEY,
            max_fee_bumps=2,
            tx_receipt_timeout_sec=0.1,
        )
        batch = [(_make_dummy_envelope(1, 1), None), (_make_dummy_envelope(1, 2), None)]
        report = SettlementReport()
        to_ack: dict[str, list[Any]] = {}

        keeper._submit_batch(batch, report, to_ack, use_single_claim=False)

        # No bisection: settleMany was called exactly once with batch size 2.
        self.assertEqual(settle_many_batch_sizes, [2])
        # Two broadcasts happened on the EXACT SAME nonce (7), second with >= +25% EIP-1559 fees.
        self.assertEqual(len(sent_tx_params), 2)
        self.assertEqual(sent_tx_params[0]["nonce"], 7)
        self.assertEqual(sent_tx_params[1]["nonce"], 7)
        self.assertGreaterEqual(
            sent_tx_params[1]["maxFeePerGas"],
            int(sent_tx_params[0]["maxFeePerGas"] * 1.25),
        )
        self.assertGreaterEqual(
            sent_tx_params[1]["maxPriorityFeePerGas"],
            int(sent_tx_params[0]["maxPriorityFeePerGas"] * 1.25),
        )
        self.assertIsNone(keeper._inflight_tx)

        # Now test when ALL fee bumps time out: must NOT bisect and must keep _inflight_tx.
        sent_tx_params.clear()
        settle_many_batch_sizes.clear()
        fake_w3.eth.wait_for_transaction_receipt = mock.Mock(
            side_effect=TimeExhausted("still pending")
        )
        report2 = SettlementReport()
        keeper._submit_batch(batch, report2, {}, use_single_claim=False)

        # Still NO bisection (only 1 settleMany call of size 2), all 3 attempts used nonce 7.
        self.assertEqual(settle_many_batch_sizes, [2])
        self.assertEqual(len(sent_tx_params), 3)  # initial + 2 bumps
        self.assertEqual([p["nonce"] for p in sent_tx_params], [7, 7, 7])
        self.assertEqual(len(report2.skipped), 2)
        self.assertTrue(all(s.reason == "tx_timeout_pending" for s in report2.skipped))
        self.assertIsNotNone(keeper._inflight_tx)
        assert keeper._inflight_tx is not None
        self.assertEqual(keeper._inflight_tx[0], 7)

    # ------------------------------------------------------------------
    # P1 #7: BuyerWallet.open_channel releases self._lock during tx wait
    # ------------------------------------------------------------------
    def test_p1_7_open_channel_releases_lock_during_receipt_wait(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wallet = BuyerWallet(
                Path(td) / "buyer.db",
                evm_private_key=BUYER_PRIVKEY,
                reader_private_key=X25519PrivateKey.generate(),
                allow_insecure_http=True,
            )
            try:
                now = int(time.time())
                existing_ch = b"\x55" * 32
                wallet.register_channel(
                    channel_id=existing_ch,
                    chain_id=CHAIN_ID,
                    contract=CONTRACT_ADDR,
                    provider_url="http://127.0.0.1:9999",
                    provider_addr=PROVIDER_ADDR,
                    meter_addr=METER_ADDR,
                    rates=(300_000, 60_000, 1_200_000, 1_200_000),
                    deposit=10_000_000,
                    deadline=now + 3600,
                    model=MODEL_ID,
                )

                in_wait = threading.Event()
                allow_finish = threading.Event()
                new_rates = (300_000, 60_000, 1_200_000, 1_200_000)
                new_deposit = 5_000_000
                new_deadline = now + 7200

                class _FakeCall:
                    def __init__(self, result: Any) -> None:
                        self._result = result

                    def call(self, *args: Any, **kwargs: Any) -> Any:
                        return self._result

                    def build_transaction(self, params: dict[str, Any]) -> dict[str, Any]:
                        return dict(params)

                def _make_contract(address: str, abi: Any) -> Any:
                    if to_checksum_address(address) == TOKEN_ADDR:
                        return SimpleNamespace(
                            functions=SimpleNamespace(
                                # Already approved so open_channel goes straight to open()
                                allowance=lambda owner, spender: _FakeCall(new_deposit),
                                approve=lambda spender, amt: _FakeCall(True),
                            )
                        )
                    return SimpleNamespace(
                        functions=SimpleNamespace(
                            token=lambda: _FakeCall(TOKEN_ADDR),
                            open=lambda salt, terms, dep: _FakeCall(b"\x00" * 32),
                            state=lambda ch: _FakeCall(
                                (
                                    (
                                        PROVIDER_ADDR,
                                        METER_ADDR,
                                        wallet.reader_public_key,
                                        new_deadline,
                                        list(new_rates),
                                        0,
                                    ),
                                    wallet.buyer_address,
                                    new_deposit,
                                    0,
                                    False,
                                )
                            ),
                        )
                    )

                def _wait_receipt(tx_hash: Any, timeout: int = 120) -> Any:
                    in_wait.set()
                    ok = allow_finish.wait(timeout=5.0)
                    assert ok, "test timed out waiting to release receipt"
                    return SimpleNamespace(
                        status=1,
                        blockNumber=42,
                        __getitem__=lambda self, k: 42 if k == "blockNumber" else 1,
                    )

                class _FakeReceipt(dict):
                    @property
                    def status(self) -> int:
                        return self["status"]

                def _wait_receipt_dict(tx_hash: Any, timeout: int = 120) -> Any:
                    in_wait.set()
                    ok = allow_finish.wait(timeout=5.0)
                    assert ok, "test timed out waiting to release receipt"
                    return _FakeReceipt(status=1, blockNumber=42)

                fake_w3 = SimpleNamespace(
                    eth=SimpleNamespace(
                        chain_id=CHAIN_ID,
                        block_number=42,
                        max_priority_fee=1_000_000_000,
                        get_block=lambda ident: {
                            "baseFeePerGas": 1_000_000_000,
                            "number": 42,
                            "hash": b"\xaa" * 32,
                        },
                        get_transaction_count=lambda addr, tag="pending": 0,
                        send_raw_transaction=lambda raw: b"\x77" * 32,
                        wait_for_transaction_receipt=_wait_receipt_dict,
                        account=SimpleNamespace(
                            sign_transaction=lambda tx, private_key: SimpleNamespace(
                                raw_transaction=b"\x01",
                                hash=b"\x77" * 32,
                            )
                        ),
                        contract=_make_contract,
                    )
                )

                result_holder: dict[str, Any] = {}

                def _run_open() -> None:
                    try:
                        result_holder["channel_id"] = wallet.open_channel(
                            fake_w3,
                            CONTRACT_ADDR,
                            "http://127.0.0.1:9999",
                            PROVIDER_ADDR,
                            METER_ADDR,
                            new_rates,
                            new_deposit,
                            new_deadline,
                            model=MODEL_ID,
                            salt=b"\x99" * 32,
                            confirmations=0,
                            tx_timeout=10,
                        )
                    except BaseException as exc:
                        result_holder["error"] = exc

                t = threading.Thread(target=_run_open, daemon=True)
                t.start()
                self.assertTrue(in_wait.wait(timeout=5.0), "open_channel did not reach receipt wait")

                # While open_channel is blocked in wait_for_transaction_receipt,
                # authorize_job on an existing channel MUST complete immediately.
                t0 = time.monotonic()
                voucher, sig = wallet.authorize_job(existing_ch, ceiling=500, valid_until=now + 600)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.0)
                self.assertEqual(voucher.channel, existing_ch)
                self.assertEqual(len(sig), 65)

                allow_finish.set()
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())
                self.assertNotIn("error", result_holder)
                self.assertIn("channel_id", result_holder)
                self.assertIsNotNone(wallet.get_channel(result_holder["channel_id"]))
            finally:
                wallet.close()

    # ------------------------------------------------------------------
    # P1 #8: KeeperService._anchor_block raises on "finalized" failure
    # ------------------------------------------------------------------
    def test_p1_8_keeper_anchor_block_never_downgrades_finalized_to_latest(self) -> None:
        seen_tags: list[Any] = []

        def _get_block(ident: Any) -> Any:
            seen_tags.append(ident)
            if ident == "finalized":
                raise RuntimeError("finalized tag unavailable")
            return {"number": 999, "hash": b"\xaa" * 32}

        fake_w3 = SimpleNamespace(
            eth=SimpleNamespace(
                chain_id=CHAIN_ID,
                get_block=_get_block,
                contract=lambda address, abi: SimpleNamespace(address=CONTRACT_ADDR),
            )
        )
        keeper = KeeperService(
            fake_w3,
            SimpleNamespace(address=CONTRACT_ADDR),
            sender=KEEPER_ADDR,
            confirmations=None,
        )
        with mock.patch("timp.keeper.time.sleep", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "finalized tag unavailable"):
                keeper._anchor_block()

        self.assertEqual(seen_tags, ["finalized", "finalized", "finalized"])
        self.assertNotIn("latest", seen_tags)

    # ------------------------------------------------------------------
    # P1 #9: DstackTdxSigner nvattest argv order, 400/422 fallback,
    #        and thread-safe _ensure_key
    # ------------------------------------------------------------------
    def test_p1_9_dstack_nvattest_flag_order_uds_fallback_and_thread_safety(self) -> None:
        # 1. Verify nvattest receives `--format json` BEFORE `collect-evidence`.
        signer_cli = DstackTdxSigner(
            socket_path="/nonexistent/dstack.sock",
            model_id=MODEL_ID,
            enable_gpu_attestation=True,
        )
        captured_cmds: list[list[str]] = []

        def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured_cmds.append(list(cmd))
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=json.dumps({"evidences": [{"arch": "HOPPER"}]}),
                stderr="",
            )

        with (
            mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
            mock.patch("timp.enclave.subprocess.run", side_effect=_fake_run),
        ):
            gpu = signer_cli._collect_gpu_evidence("ab" * 32)

        self.assertIsNotNone(gpu)
        assert gpu is not None
        self.assertTrue(gpu["collected"])
        self.assertEqual(len(captured_cmds), 1)
        argv = captured_cmds[0]
        self.assertLess(argv.index("--format"), argv.index("collect-evidence"))
        self.assertEqual(argv[argv.index("--format") + 1], "json")

        # 2. Verify 400/422 fallback across dstack UDS endpoints & thread-safe _ensure_key.
        request_log: list[str] = []
        req_lock = threading.Lock()
        key_derive_hits = {"count": 0}

        class _FallbackDstackHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                with req_lock:
                    request_log.append(self.path)

                if self.path in ("/GetKey", "/GetQuote"):
                    body = b'{"error":"bad request"}'
                    self.send_response(400)
                elif self.path in ("/prpc/Dstack.GetKey", "/prpc/Dstack.GetQuote"):
                    body = b'{"error":"unprocessable entity"}'
                    self.send_response(422)
                elif self.path == "/prpc/Tappd.DeriveKey":
                    # Small delay to expose any concurrency race in _ensure_key.
                    time.sleep(0.03)
                    with req_lock:
                        key_derive_hits["count"] += 1
                    body = json.dumps({"key": "0x" + ("44" * 32)}).encode("utf-8")
                    self.send_response(200)
                elif self.path == "/prpc/Tappd.TdxQuote":
                    body = json.dumps({"quote": "0x" + ("55" * 64), "event_log": "[]"}).encode("utf-8")
                    self.send_response(200)
                else:
                    body = b"not found"
                    self.send_response(404)

                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _ThreadedUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        with tempfile.TemporaryDirectory() as td:
            sock_path = str(Path(td) / "dstack.sock")
            srv = _ThreadedUnixHTTPServer(sock_path, _FallbackDstackHandler)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                signer = DstackTdxSigner(
                    socket_path=sock_path,
                    model_id=MODEL_ID,
                    enable_gpu_attestation=False,
                    timeout=5.0,
                )
                barrier = threading.Barrier(8)
                derived_addrs: list[str] = []
                addr_lock = threading.Lock()

                def _worker() -> None:
                    barrier.wait()
                    addr = signer.address
                    with addr_lock:
                        derived_addrs.append(addr)

                threads = [threading.Thread(target=_worker) for _ in range(8)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=5.0)

                self.assertEqual(len(derived_addrs), 8)
                self.assertEqual(len(set(derived_addrs)), 1)
                # Double-checked lock guarantees only ONE key derivation RPC round-trip.
                self.assertEqual(key_derive_hits["count"], 1)

                report = signer.attestation_report(b"0123456789abcdef")
                self.assertTrue(report["tdx_quote_collected"])
                self.assertEqual(report["tdx_quote_bytes"], 64)
                # Confirm 400 and 422 endpoints were tried before falling back to Tappd.*.
                self.assertIn("/GetKey", request_log)
                self.assertIn("/prpc/Dstack.GetKey", request_log)
                self.assertIn("/prpc/Tappd.DeriveKey", request_log)
                self.assertIn("/GetQuote", request_log)
                self.assertIn("/prpc/Dstack.GetQuote", request_log)
                self.assertIn("/prpc/Tappd.TdxQuote", request_log)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5.0)

    # ------------------------------------------------------------------
    # P1 #10: OpenAICompatBackend accepts content: null + reasoning_content
    #         and +1 (up to +2) stop-token slack without 502ing
    # ------------------------------------------------------------------
    def test_p1_10_openai_backend_accepts_null_content_reasoning_and_stop_token_slack(self) -> None:
        response_plan: dict[str, Any] = {}

        class _ReasoningHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                body = json.dumps(response_plan["payload"]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), _ReasoningHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            host, port = srv.server_address
            backend = OpenAICompatBackend(f"http://{host}:{port}", upstream_model=MODEL_ID)
            req = InferenceRequest(
                model=MODEL_ID,
                messages=[{"role": "user", "content": "Think step by step"}],
                max_tokens=16,
            )

            # content: null + reasoning_content + completion_tokens == max_tokens + 1 (17)
            response_plan["payload"] = {
                "model": MODEL_ID,
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "reasoning_content": "First compute 2+2=4",
                        },
                        "finish_reason": "length",
                    }
                ],
                "usage": {
                    "prompt_tokens": 12,
                    "completion_tokens": 17,
                    "total_tokens": 29,
                },
            }
            res = backend.generate(req)
            self.assertEqual(res.content, "")
            self.assertEqual(res.reasoning_content, "First compute 2+2=4")
            self.assertEqual(res.counts.uncached, 12)
            self.assertEqual(res.counts.visible, 17)

            # completion_tokens == max_tokens + 3 (19) must still fail with 502 upstream_invalid_usage.
            response_plan["payload"]["usage"] = {
                "prompt_tokens": 12,
                "completion_tokens": 19,
                "total_tokens": 31,
            }
            with self.assertRaises(ProviderError) as ctx:
                backend.generate(req)
            self.assertEqual(ctx.exception.status, 502)
            self.assertEqual(ctx.exception.code, "upstream_invalid_usage")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5.0)

    # ------------------------------------------------------------------
    # P2 #13: BuyerProxyServer caches Web3 instances;
    #         KeeperService.close_expired_channels isolates failing channels
    # ------------------------------------------------------------------
    def test_p2_13_buyer_proxy_reuses_cached_web3_instances(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wallet = BuyerWallet(
                Path(td) / "buyer.db",
                evm_private_key=BUYER_PRIVKEY,
                reader_private_key=X25519PrivateKey.generate(),
                allow_insecure_http=True,
            )
            srv = BuyerProxyServer(
                ("127.0.0.1", 0),
                wallet,
                "test-api-key",
                rpc_by_chain={CHAIN_ID: "http://127.0.0.1:8545"},
                reconcile_interval=0.0,
            )
            try:
                tick1 = srv._get_reconcile_rpcs()
                tick2 = srv._get_reconcile_rpcs()
                direct = srv._get_rpc_for_chain(CHAIN_ID)

                self.assertEqual(len(tick1), 1)
                self.assertEqual(len(tick2), 1)
                self.assertIsInstance(tick1[0][1], Web3)
                self.assertIs(tick1[0][1], tick2[0][1])
                self.assertIs(tick1[0][1], direct)
            finally:
                srv.server_close()
                wallet.close()

    def test_p2_13_close_expired_channels_isolates_failures(self) -> None:
        ch_fail_state = b"\x01" * 32
        ch_fail_tx = b"\x02" * 32
        ch_ok = b"\x03" * 32
        now = int(time.time())
        expired_deadline = now - 60
        ok_tx_hash = b"\xfe" * 32

        def _state_fn(ch: bytes) -> Any:
            if ch == ch_fail_state:
                return SimpleNamespace(call=mock.Mock(side_effect=RuntimeError("rpc error on ch1")))
            return SimpleNamespace(
                call=lambda: (
                    (PROVIDER_ADDR, METER_ADDR, b"\xaa" * 32, expired_deadline, [1, 1, 1, 1], 0),
                    "0x5555555555555555555555555555555555555555",
                    1000,
                    200,
                    False,
                )
            )

        def _close_fn(ch: bytes) -> Any:
            return SimpleNamespace(_ch=ch)

        fake_contract = SimpleNamespace(
            address=CONTRACT_ADDR,
            functions=SimpleNamespace(
                state=_state_fn,
                close=_close_fn,
            ),
            events=SimpleNamespace(
                Closed=lambda: SimpleNamespace(
                    process_receipt=lambda receipt, errors=None: [
                        {"args": {"channel": ch_ok, "returned": 800}}
                    ]
                )
            ),
        )

        fake_w3 = SimpleNamespace(
            eth=SimpleNamespace(
                chain_id=CHAIN_ID,
                get_block=lambda ident: {"timestamp": now},
                contract=lambda address, abi: fake_contract,
            )
        )

        keeper = KeeperService(fake_w3, fake_contract, sender=KEEPER_ADDR)

        def _fake_send_tx(fn: Any, *, strict_gas_estimate: bool = True) -> dict[str, Any]:
            if fn._ch == ch_fail_tx:
                raise RuntimeError("tx reverted on ch2")
            return {
                "status": 1,
                "transactionHash": ok_tx_hash,
                "gasUsed": 55_000,
            }

        keeper._send_tx = _fake_send_tx  # type: ignore[method-assign]

        closed = keeper.close_expired_channels([ch_fail_state, ch_fail_tx, ch_ok])
        self.assertEqual(len(closed), 1)
        self.assertEqual(closed[0].channel, ch_ok)
        self.assertEqual(closed[0].returned, 800)
        self.assertEqual(closed[0].tx_hash, ok_tx_hash)
        self.assertIn("0x" + ch_fail_state.hex(), keeper._last_close_errors)
        self.assertIn("0x" + ch_fail_tx.hex(), keeper._last_close_errors)
        self.assertNotIn("0x" + ch_ok.hex(), keeper._last_close_errors)

    # ------------------------------------------------------------------
    # Daybreak Blue Audit HIGH 1: Different calldata deferred while pending
    # ------------------------------------------------------------------
    def test_audit_high_1_keeper_defers_different_calldata_while_nonce_pending(self) -> None:
        sent_tx_params: list[dict[str, Any]] = []
        tx_seq = {"n": 0}

        class _FakeFn:
            def __init__(self, data: bytes) -> None:
                self.address = CONTRACT_ADDR
                self.data = data

            def call(self, tx_params: dict[str, Any]) -> int:
                return 1

            def estimate_gas(self, tx_params: dict[str, Any]) -> int:
                return 200_000

            def build_transaction(self, params: dict[str, Any]) -> dict[str, Any]:
                sent_tx_params.append(dict(params))
                return dict(params)

        def _send_raw(raw_tx: bytes) -> bytes:
            tx_seq["n"] += 1
            return tx_seq["n"].to_bytes(32, "big")

        fake_contract = SimpleNamespace(address=CONTRACT_ADDR)
        fake_w3 = SimpleNamespace(
            provider=SimpleNamespace(make_request=lambda *_: {"result": hex(1_000_000_000)}),
            eth=SimpleNamespace(
                chain_id=CHAIN_ID,
                max_priority_fee=1_000_000_000,
                get_block=lambda ident: {
                    "baseFeePerGas": 10_000_000_000,
                    "timestamp": int(time.time()),
                    "number": 100,
                    "hash": b"\x99" * 32,
                },
                get_transaction_count=lambda addr, tag="pending": 7,
                get_transaction_receipt=lambda h: None,
                send_raw_transaction=_send_raw,
                wait_for_transaction_receipt=mock.Mock(
                    side_effect=TimeExhausted("timed out waiting for tx")
                ),
                account=SimpleNamespace(
                    sign_transaction=lambda built, pk: SimpleNamespace(raw_transaction=b"\x01\x02")
                ),
            )
        )

        keeper = KeeperService(
            fake_w3,
            fake_contract,
            sender=KEEPER_ADDR,
            max_fee_per_gas_wei=50_000_000_000,
            max_priority_fee_per_gas_wei=5_000_000_000,
            private_key=KEEPER_PRIVKEY,
            max_fee_bumps=0,
            tx_receipt_timeout_sec=0.05,
        )

        fn_a = _FakeFn(b"\xaa\xaa\xaa\xaa\x01")
        fn_b = _FakeFn(b"\xbb\xbb\xbb\xbb\x02")

        with self.assertRaises(TimeExhausted):
            keeper._send_tx(fn_a)

        self.assertEqual(len(sent_tx_params), 1)
        self.assertEqual(sent_tx_params[0]["nonce"], 7)
        self.assertIsInstance(keeper._inflight_tx, PendingTxIntent)
        assert keeper._inflight_tx is not None
        first_calldata_hash = keeper._inflight_tx.calldata_hash

        # Second call with different calldata MUST be deferred and NEVER replace nonce 7.
        with self.assertRaises(PendingTxConflictError):
            keeper._send_tx(fn_b)

        self.assertEqual(len(sent_tx_params), 1)
        self.assertIsNotNone(keeper._inflight_tx)
        assert keeper._inflight_tx is not None
        self.assertEqual(keeper._inflight_tx.nonce, 7)
        self.assertEqual(keeper._inflight_tx.calldata_hash, first_calldata_hash)

    # ------------------------------------------------------------------
    # Daybreak Blue Audit HIGH 2: Lifetime max_fee_bumps & absolute gas cap
    # ------------------------------------------------------------------
    def test_audit_high_2_keeper_pauses_on_lifetime_bump_limit_and_fee_cap(self) -> None:
        class _FakeFn:
            def __init__(self, data: bytes) -> None:
                self.address = CONTRACT_ADDR
                self.data = data

            def call(self, tx_params: dict[str, Any]) -> int:
                return 1

            def estimate_gas(self, tx_params: dict[str, Any]) -> int:
                return 200_000

            def build_transaction(self, params: dict[str, Any]) -> dict[str, Any]:
                return dict(params)

        def _make_fake_w3(sent_params: list[dict[str, Any]]) -> Any:
            tx_seq = {"n": 0}

            def _sign(built: dict[str, Any], pk: Any) -> Any:
                sent_params.append(dict(built))
                return SimpleNamespace(raw_transaction=b"\x01\x02")

            def _send_raw(raw_tx: bytes) -> bytes:
                tx_seq["n"] += 1
                return tx_seq["n"].to_bytes(32, "big")

            return SimpleNamespace(
                eth=SimpleNamespace(
                    chain_id=CHAIN_ID,
                    max_priority_fee=1_000_000_000,
                    get_block=lambda ident: {
                        "baseFeePerGas": 10_000_000_000,
                        "timestamp": int(time.time()),
                        "number": 100,
                        "hash": b"\x99" * 32,
                    },
                    get_transaction_count=lambda addr, tag="pending": 7,
                    get_transaction_receipt=lambda h: None,
                    send_raw_transaction=_send_raw,
                    wait_for_transaction_receipt=mock.Mock(
                        side_effect=TimeExhausted("timed out")
                    ),
                    account=SimpleNamespace(sign_transaction=_sign),
                )
            )

        # Case A: Lifetime max_fee_bumps enforced across cycles.
        sent_a: list[dict[str, Any]] = []
        keeper_a = KeeperService(
            _make_fake_w3(sent_a),
            SimpleNamespace(address=CONTRACT_ADDR),
            sender=KEEPER_ADDR,
            private_key=KEEPER_PRIVKEY,
            max_fee_bumps=2,
            max_fee_per_gas_wei=500_000_000_000,
            max_priority_fee_per_gas_wei=50_000_000_000,
            tx_receipt_timeout_sec=0.05,
        )
        fn = _FakeFn(b"\x12\x34\x56\x78")

        with self.assertRaises(TimeExhausted):
            keeper_a._send_tx(fn)
        self.assertEqual(len(sent_a), 3)  # initial + 2 bumps
        assert keeper_a._inflight_tx is not None
        self.assertEqual(keeper_a._inflight_tx.bump_count, 2)

        # Next cycle with same calldata must pause immediately without broadcasting.
        with self.assertRaises(KeeperTxPausedError):
            keeper_a._send_tx(fn)
        self.assertEqual(len(sent_a), 3)

        # Case B: Absolute max_fee_per_gas_wei cap stops bumping before exceeding ceiling.
        # baseFee=10 gwei, prio=1 gwei -> initial maxFee=21 gwei (<= 25 gwei cap).
        # First +25% bump would be 26.25 gwei > 25 gwei cap -> KeeperTxPausedError.
        sent_b: list[dict[str, Any]] = []
        keeper_b = KeeperService(
            _make_fake_w3(sent_b),
            SimpleNamespace(address=CONTRACT_ADDR),
            sender=KEEPER_ADDR,
            private_key=KEEPER_PRIVKEY,
            max_fee_bumps=5,
            max_fee_per_gas_wei=25_000_000_000,
            max_priority_fee_per_gas_wei=5_000_000_000,
            tx_receipt_timeout_sec=0.05,
        )
        with self.assertRaises(KeeperTxPausedError):
            keeper_b._send_tx(fn)
        self.assertEqual(len(sent_b), 1)
        self.assertLessEqual(sent_b[0]["maxFeePerGas"], 25_000_000_000)

    # ------------------------------------------------------------------
    # Daybreak Blue Audit MEDIUM 1 & 2: Buyer approval recovery, candidate
    # hashes, live allowance check, and _tx_lock reread
    # ------------------------------------------------------------------
    def test_audit_medium_1_2_buyer_approval_recovery_and_tx_lock_reread(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wallet = BuyerWallet(
                Path(td) / "buyer.db",
                evm_private_key=BUYER_PRIVKEY,
                reader_private_key=X25519PrivateKey.generate(),
                allow_insecure_http=True,
            )
            try:
                now = int(time.time())
                deposit = 5_000_000
                deadline = now + 7200
                rates = (300_000, 60_000, 1_200_000, 1_200_000)
                salt = b"\x88" * 32
                terms_dict = {
                    "provider": PROVIDER_ADDR,
                    "meter": METER_ADDR,
                    "reader": "0x" + wallet.reader_public_key.hex(),
                    "deadline": deadline,
                    "rates": list(rates),
                    "auth_mode": 0,
                }
                from timp.buyer import compute_channel_id
                from timp.wire import ChannelTerms

                terms = ChannelTerms(
                    provider=PROVIDER_ADDR,
                    meter=METER_ADDR,
                    reader=wallet.reader_public_key,
                    deadline=deadline,
                    rates=rates,
                    auth_mode=0,
                )
                expected_ch = compute_channel_id(
                    CHAIN_ID, CONTRACT_ADDR, wallet.buyer_address, salt, terms, deposit
                )

                # Seed intent in 'approve_sent' with approval_phase='zero_reset' and
                # multiple candidate hashes preserved via _update_open_intent.
                intent_id = "open-medium1-test"
                with wallet._lock:
                    wallet._db.execute(
                        """
                        INSERT INTO channel_open_intents (
                            intent_id, chain_id, contract, token_address, provider_url, model,
                            buyer, salt, terms_json, deposit, expected_channel_id,
                            approve_nonce, approve_tx_hash, approval_phase, approve_tx_hashes,
                            open_nonce, open_tx_hash, open_tx_hashes,
                            tls_spki_sha256, confirmations, opened_block, status, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'none', '[]', NULL, NULL, '[]', NULL, 0, NULL, 'pending', ?, ?)
                        """,
                        (
                            intent_id,
                            CHAIN_ID,
                            CONTRACT_ADDR,
                            TOKEN_ADDR,
                            "http://127.0.0.1:9999",
                            MODEL_ID,
                            wallet.buyer_address,
                            salt,
                            json.dumps(terms_dict, sort_keys=True, separators=(",", ":")),
                            str(deposit),
                            expected_ch,
                            now,
                            now,
                        ),
                    )
                    wallet._db.commit()

                h_zero_1 = "0x" + ("11" * 32)
                h_zero_2 = "0x" + ("22" * 32)
                wallet._update_open_intent(
                    intent_id,
                    status="approve_sent",
                    approval_phase="zero_reset",
                    approve_nonce=3,
                    approve_tx_hash=h_zero_1,
                )
                wallet._update_open_intent(
                    intent_id,
                    status="approve_sent",
                    approval_phase="zero_reset",
                    approve_nonce=3,
                    approve_tx_hash=h_zero_2,
                )
                stored = wallet._get_open_intent(intent_id)
                self.assertEqual(stored.approve_tx_hashes, (h_zero_1, h_zero_2))
                self.assertEqual(stored.approval_phase, "zero_reset")

                # Simulate: earlier candidate hash h_zero_1 (approve(0)) mined (status=1),
                # live allowance is now 0 (< deposit), channel not yet funded.
                # resume_open_intents MUST NOT treat approve(0) as sufficient; it must
                # submit positive approve(CONTRACT_ADDR, deposit) and then open(...).
                approve_amounts: list[int] = []
                open_calls: list[int] = []
                state_holder = {"allowance": 0, "funded": False, "tx_seq": 10}

                class _FakeReceipt(dict):
                    @property
                    def status(self) -> int:
                        return self["status"]

                class _FakeCall:
                    def __init__(self, fn_name: str, args: tuple[Any, ...], result: Any = None) -> None:
                        self._fn_name = fn_name
                        self._args = args
                        self._result = result

                    def call(self, *args: Any, **kwargs: Any) -> Any:
                        return self._result() if callable(self._result) else self._result

                    def build_transaction(self, params: dict[str, Any]) -> dict[str, Any]:
                        return {**params, "_fn": self._fn_name, "_args": self._args}

                def _make_contract(address: str, abi: Any) -> Any:
                    if to_checksum_address(address) == TOKEN_ADDR:
                        return SimpleNamespace(
                            functions=SimpleNamespace(
                                allowance=lambda owner, spender: _FakeCall(
                                    "allowance", (owner, spender), lambda: state_holder["allowance"]
                                ),
                                approve=lambda spender, amt: _FakeCall("approve", (spender, amt), True),
                            )
                        )
                    return SimpleNamespace(
                        functions=SimpleNamespace(
                            open=lambda s, t, d: _FakeCall("open", (s, t, d), expected_ch),
                            state=lambda ch: _FakeCall(
                                "state",
                                (ch,),
                                lambda: (
                                    (
                                        PROVIDER_ADDR,
                                        METER_ADDR,
                                        wallet.reader_public_key,
                                        deadline,
                                        list(rates),
                                        0,
                                    ),
                                    wallet.buyer_address if state_holder["funded"] else "0x" + "00" * 20,
                                    deposit if state_holder["funded"] else 0,
                                    0,
                                    False,
                                ),
                            ),
                        )
                    )

                def _sign_tx(tx: dict[str, Any], private_key: Any) -> Any:
                    state_holder["tx_seq"] += 1
                    tx_h = state_holder["tx_seq"].to_bytes(32, "big")
                    return SimpleNamespace(
                        raw_transaction=json.dumps({"fn": tx["_fn"], "args": [str(a) for a in tx["_args"]]}).encode(),
                        hash=tx_h,
                    )

                def _send_raw(raw: bytes) -> bytes:
                    decoded = json.loads(raw.decode())
                    if decoded["fn"] == "approve":
                        amt = int(decoded["args"][1])
                        approve_amounts.append(amt)
                        state_holder["allowance"] = amt
                    elif decoded["fn"] == "open":
                        open_calls.append(int(decoded["args"][2]))
                        state_holder["funded"] = True
                    return state_holder["tx_seq"].to_bytes(32, "big")

                def _get_receipt(tx_h: Any) -> Any:
                    if str(tx_h) == h_zero_1:
                        return _FakeReceipt(status=1, blockNumber=50)
                    raise TransactionNotFound(f"not found: {tx_h}")

                fake_w3 = SimpleNamespace(
                    eth=SimpleNamespace(
                        chain_id=CHAIN_ID,
                        block_number=60,
                        max_priority_fee=1_000_000_000,
                        get_block=lambda ident: {
                            "baseFeePerGas": 1_000_000_000,
                            "number": 60,
                            "hash": b"\xaa" * 32,
                            "timestamp": now,
                        },
                        get_transaction_count=lambda addr, tag="pending": 4,
                        get_transaction_receipt=_get_receipt,
                        send_raw_transaction=_send_raw,
                        wait_for_transaction_receipt=lambda h, timeout=120: _FakeReceipt(
                            status=1, blockNumber=60
                        ),
                        account=SimpleNamespace(sign_transaction=_sign_tx),
                        contract=_make_contract,
                    )
                )

                summary = wallet.resume_open_intents(fake_w3, confirmations=0, tx_timeout=5)
                self.assertEqual(summary["confirmed"], 1)
                self.assertEqual(approve_amounts, [deposit])
                self.assertEqual(open_calls, [deposit])
                self.assertIsNotNone(wallet.get_channel(expected_ch))

                # MEDIUM 2: resume_open_intents rereads intent after acquiring _tx_lock.
                salt2 = b"\x77" * 32
                expected_ch2 = compute_channel_id(
                    CHAIN_ID, CONTRACT_ADDR, wallet.buyer_address, salt2, terms, deposit
                )
                intent_id2 = "open-medium2-lock-reread"
                with wallet._lock:
                    wallet._db.execute(
                        """
                        INSERT INTO channel_open_intents (
                            intent_id, chain_id, contract, token_address, provider_url, model,
                            buyer, salt, terms_json, deposit, expected_channel_id,
                            approve_nonce, approve_tx_hash, approval_phase, approve_tx_hashes,
                            open_nonce, open_tx_hash, open_tx_hashes,
                            tls_spki_sha256, confirmations, opened_block, status, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'none', '[]', NULL, NULL, '[]', NULL, 0, NULL, 'pending', ?, ?)
                        """,
                        (
                            intent_id2,
                            CHAIN_ID,
                            CONTRACT_ADDR,
                            TOKEN_ADDR,
                            "http://127.0.0.1:9999",
                            MODEL_ID,
                            wallet.buyer_address,
                            salt2,
                            json.dumps(terms_dict, sort_keys=True, separators=(",", ":")),
                            str(deposit),
                            expected_ch2,
                            now,
                            now,
                        ),
                    )
                    wallet._db.commit()

                # Hold _tx_lock while resume_open_intents starts, then mark intent confirmed
                # before releasing _tx_lock.
                send_spy = mock.Mock(side_effect=AssertionError("must not send tx for already-confirmed intent"))
                fake_w3_reread = SimpleNamespace(
                    eth=SimpleNamespace(
                        chain_id=CHAIN_ID,
                        block_number=60,
                        send_raw_transaction=send_spy,
                    )
                )
                res_holder: dict[str, Any] = {}

                def _run_resume() -> None:
                    res_holder["summary"] = wallet.resume_open_intents(
                        fake_w3_reread, confirmations=0, tx_timeout=5
                    )

                with wallet._tx_lock:
                    t = threading.Thread(target=_run_resume, daemon=True)
                    t.start()
                    # Give the thread time to select intent_ids and block on _tx_lock.
                    time.sleep(0.05)
                    wallet._update_open_intent(intent_id2, status="confirmed")

                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())
                self.assertEqual(
                    res_holder["summary"],
                    {
                        "confirmed": 0,
                        "pending": 0,
                        "failed": 0,
                        "abandoned": 0,
                        "needs_rebroadcast": 0,
                    },
                )
                send_spy.assert_not_called()
            finally:
                wallet.close()

    # ------------------------------------------------------------------
    # Daybreak Blue Audit MEDIUM 3: Buyer proxy preserves reasoning_content
    # in both JSON completion and SSE streaming chunks
    # ------------------------------------------------------------------
    def test_audit_medium_3_buyer_proxy_preserves_reasoning_content_json_and_sse(self) -> None:
        job_id = b"\xab" * 32
        reasoning_text = "Step 1: 2 + 2 = 4. Step 2: done."
        raw_plaintext = json.dumps(
            {
                "model": MODEL_ID,
                "content": None,
                "reasoning_content": reasoning_text,
                "finish_reason": "length",
                "usage": {"uncached": 10, "cached": 0, "visible": 0, "reasoning": 16},
            }
        ).encode("utf-8")

        completion = _normalize_completion_payload(raw_plaintext, model=MODEL_ID, job_id=job_id)
        self.assertEqual(completion["object"], "chat.completion")
        msg = completion["choices"][0]["message"]
        self.assertEqual(msg["role"], "assistant")
        self.assertEqual(msg["content"], "")
        self.assertEqual(msg["reasoning_content"], reasoning_text)
        self.assertEqual(completion["choices"][0]["finish_reason"], "length")

        # SSE streaming chunks must emit a delta containing reasoning_content before final chunk.
        frames = _completion_to_sse_chunks(completion)
        self.assertEqual(frames[-1], b"data: [DONE]\n\n")
        parsed_chunks = [
            json.loads(frame.decode("utf-8").removeprefix("data: ").strip())
            for frame in frames[:-1]
        ]
        reasoning_deltas = [
            c["choices"][0]["delta"].get("reasoning_content")
            for c in parsed_chunks
            if "reasoning_content" in c["choices"][0]["delta"]
        ]
        self.assertEqual(reasoning_deltas, [reasoning_text])

    # ------------------------------------------------------------------
    # Daybreak Blue Audit MEDIUM 4, 5, 6: Provider differentiated-rate
    # usage guard, fail-fast GPU attestation, and TIMP_CONFIRMATIONS=finalized
    # ------------------------------------------------------------------
    def test_audit_medium_4_5_6_provider_usage_guard_gpu_attestation_and_confirmations(self) -> None:
        # MEDIUM 4: differentiated uncached/cached rates + TIMP_PREFIX_CACHING_ENABLED=1
        with tempfile.TemporaryDirectory() as td:
            env = {
                "TIMP_PROVIDER_ADDRESS": PROVIDER_ADDR,
                "TIMP_CONTRACT_ADDRESS": CONTRACT_ADDR,
                "TIMP_CHAIN_ID": str(CHAIN_ID),
                "TIMP_JOURNAL_PATH": str(Path(td) / "journal.db"),
                "TIMP_SIGNER_MODE": "dev",
                "TIMP_BACKEND": "openai",
                "TIMP_UPSTREAM_URL": "http://127.0.0.1:8000",
                "TIMP_RATES": "300000,60000,1200000,1200000",
                "TIMP_STRICT_USAGE": "0",
                "TIMP_PREFIX_CACHING_ENABLED": "1",
                "TIMP_SEND_CACHE_SALT": "1",
            }
            with mock.patch.dict(os.environ, env, clear=True):
                service = _build_service_from_env()
                try:
                    assert isinstance(service.backend, OpenAICompatBackend)
                    self.assertTrue(service.backend.require_cached_tokens)
                    self.assertFalse(service.backend.require_reasoning_tokens)
                finally:
                    service.journal.close()

            # Explicit TIMP_REQUIRE_CACHED_TOKENS=0 opt-out for vLLM (which omits
            # prompt_tokens_details on 0-cached-token misses via exclude_none=True).
            with mock.patch.dict(
                os.environ, {**env, "TIMP_REQUIRE_CACHED_TOKENS": "0"}, clear=True
            ):
                service_vllm = _build_service_from_env()
                try:
                    assert isinstance(service_vllm.backend, OpenAICompatBackend)
                    self.assertFalse(service_vllm.require_cached_tokens)
                    self.assertFalse(service_vllm.backend.require_cached_tokens)
                finally:
                    service_vllm.journal.close()

        with self.assertRaisesRegex(ValueError, "cached_tokens is required"):
            OpenAICompatBackend.parse_usage(
                {"prompt_tokens": 25, "completion_tokens": 10},
                max_tokens=64,
                strict=False,
                require_cached_tokens=True,
            )

        ok_counts = OpenAICompatBackend.parse_usage(
            {
                "prompt_tokens": 25,
                "completion_tokens": 10,
                "prompt_tokens_details": {"cached_tokens": 5},
            },
            max_tokens=64,
            strict=False,
            require_cached_tokens=True,
        )
        self.assertEqual(ok_counts, MeterCounts(uncached=20, cached=5, visible=10, reasoning=0))

        # vLLM emits `"prompt_tokens_details": null` (and `"completion_tokens_details": null`)
        # when cached/reasoning tokens are 0 on cold misses.
        vllm_cold_counts = OpenAICompatBackend.parse_usage(
            {
                "prompt_tokens": 25,
                "completion_tokens": 10,
                "prompt_tokens_details": None,
                "completion_tokens_details": None,
            },
            max_tokens=64,
            strict=False,
            require_cached_tokens=True,
            require_reasoning_tokens=True,
        )
        self.assertEqual(vllm_cold_counts, MeterCounts(uncached=25, cached=0, visible=10, reasoning=0))

        # MEDIUM 5: TIMP_ENABLE_GPU_ATTESTATION=1 without nvattest fails startup fast.
        with tempfile.TemporaryDirectory() as td:
            env_gpu = {
                "TIMP_PROVIDER_ADDRESS": PROVIDER_ADDR,
                "TIMP_CONTRACT_ADDRESS": CONTRACT_ADDR,
                "TIMP_CHAIN_ID": str(CHAIN_ID),
                "TIMP_JOURNAL_PATH": str(Path(td) / "journal.db"),
                "TIMP_SIGNER_MODE": "dstack",
                "TIMP_ENABLE_GPU_ATTESTATION": "1",
                "TIMP_BACKEND": "dev",
            }
            with (
                mock.patch.dict(os.environ, env_gpu, clear=True),
                mock.patch("timp.provider.shutil.which", return_value=None),
            ):
                with self.assertRaisesRegex(RuntimeError, "nvattest"):
                    _build_service_from_env()

        # MEDIUM 6: TIMP_CONFIRMATIONS=finalized parses to None (finalized anchor).
        self.assertIsNone(_parse_confirmations_env("finalized"))
        self.assertIsNone(_parse_confirmations_env("FINALIZED"))
        self.assertEqual(_parse_confirmations_env("15"), 15)
        with tempfile.TemporaryDirectory() as td:
            env_fin = {
                "TIMP_PROVIDER_ADDRESS": PROVIDER_ADDR,
                "TIMP_CONTRACT_ADDRESS": CONTRACT_ADDR,
                "TIMP_CHAIN_ID": str(CHAIN_ID),
                "TIMP_JOURNAL_PATH": str(Path(td) / "journal.db"),
                "TIMP_SIGNER_MODE": "dev",
                "TIMP_BACKEND": "dev",
                "TIMP_RPC_URL": "http://127.0.0.1:8545",
                "TIMP_CONFIRMATIONS": "finalized",
            }
            with (
                mock.patch.dict(os.environ, env_fin, clear=True),
                mock.patch("timp.provider.Web3ChannelVerifier") as mock_verifier_cls,
            ):
                mock_verifier_cls.return_value = SimpleNamespace(
                    confirmations=None,
                    verify_domain=lambda *a, **kw: None,
                )
                service = _build_service_from_env()
                try:
                    mock_verifier_cls.assert_called_once()
                    _, call_kwargs = mock_verifier_cls.call_args
                    self.assertIsNone(call_kwargs["confirmations"])
                finally:
                    service.journal.close()

    # ------------------------------------------------------------------
    # Daybreak Blue Audit LOW 1 & 3: get_logs_chunked does NOT shrink on
    # pure 429s; keeper raises on head < confirmations instead of genesis
    # ------------------------------------------------------------------
    def test_audit_low_1_3_get_logs_429_no_shrink_and_keeper_head_below_confirmations(self) -> None:
        # LOW 1: Pure HTTP 429 must back off without shrinking chunk_size.
        class _Fake429Error(Exception):
            def __init__(self) -> None:
                super().__init__("429 Too Many Requests")
                self.response = SimpleNamespace(status_code=429, headers={"Retry-After": "0"})

        seen_ranges: list[tuple[int, int]] = []
        attempts = {"n": 0}

        class _RateLimitedEvent:
            def get_logs(
                self,
                *,
                from_block: int,
                to_block: int,
                argument_filters: dict[str, Any] | None = None,
            ) -> list[dict[str, Any]]:
                seen_ranges.append((from_block, to_block))
                attempts["n"] += 1
                if attempts["n"] <= 2:
                    raise _Fake429Error()
                return [{"blockNumber": 10, "id": "ok"}]

        with mock.patch("timp.recovery.time.sleep", return_value=None):
            logs = get_logs_chunked(
                _RateLimitedEvent(),
                from_block=0,
                to_block=199,
                chunk_size=200,
            )
        self.assertEqual(logs, [{"blockNumber": 10, "id": "ok"}])
        # All 3 calls requested the exact same (0, 199) chunk without shrinking!
        self.assertEqual(seen_ranges, [(0, 199), (0, 199), (0, 199)])

        # LOW 3: KeeperService._anchor_block raises when head < confirmations (never genesis).
        get_block_calls: list[Any] = []
        fake_w3 = SimpleNamespace(
            eth=SimpleNamespace(
                chain_id=CHAIN_ID,
                block_number=5,
                get_block=lambda ident: (get_block_calls.append(ident), {"number": ident})[1],
                contract=lambda address, abi: SimpleNamespace(address=CONTRACT_ADDR),
            )
        )
        keeper = KeeperService(
            fake_w3,
            SimpleNamespace(address=CONTRACT_ADDR),
            sender=KEEPER_ADDR,
            confirmations=15,
        )
        with self.assertRaisesRegex(RuntimeError, "chain_depth_below_confirmations"):
            keeper._anchor_block()
        self.assertEqual(get_block_calls, [])


if __name__ == "__main__":
    unittest.main()
