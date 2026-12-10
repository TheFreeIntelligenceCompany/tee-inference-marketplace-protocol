"""Regression tests for all HIGH, MEDIUM, and LOW security audit findings."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import secrets
import tempfile
import threading
import time
from typing import Any
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from timp.buyer import (
    MAX_ERROR_RESPONSE_BYTES,
    MAX_INFER_RESPONSE_BYTES,
    BuyerWallet,
    default_provider_infer,
)
from timp.enclave import LocalDevSigner
from timp.keeper import (
    DEFAULT_GAS_LIMIT,
    DETERMINISTIC_REVERT_SELECTORS,
    KeeperService,
    _estimate_entry_gas,
)
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    DeterministicDevBackend,
    InferenceBackend,
    InferenceRequest,
    InferenceResult,
    ProviderConfig,
    ProviderError,
    ProviderServer,
    ProviderService,
    StaticChannelVerifier,
)
from timp.recovery import DELIVERY_CHANNEL_ABI
from timp.wire import (
    MAX_PACKAGE,
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    canonical_request_job_id,
    domain_separator,
    encrypt_delivery,
    envelope_to_dict,
    sign_receipt,
    sign_voucher,
    voucher_to_dict,
)

MODEL_ID = "timp-sec-test-v1"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)
CONTRACT_ADDR = "0x3333333333333333333333333333333333333333"
CHAIN_ID = 31337


class _MutableClock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


class _ReorgableVerifier(StaticChannelVerifier):
    """StaticChannelVerifier with controllable chain timestamp and block canonicality."""

    def __init__(self, clock: _MutableClock) -> None:
        super().__init__()
        self._clock = clock
        self._orphaned_blocks: set[tuple[int, bytes]] = set()

    def orphan_block(self, block_number: int, block_hash: bytes) -> None:
        self._orphaned_blocks.add((block_number, block_hash))

    def current_timestamp(self) -> int:
        return self._clock()

    def confirmed_timestamp(self) -> int:
        return self._clock()

    def is_block_canonical(self, block_number: int, block_hash: bytes) -> bool:
        return (block_number, block_hash) not in self._orphaned_blocks

    def verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        s = super().verify_channel(channel, job)
        return ChannelState(
            channel=s.channel,
            terms=s.terms,
            buyer=s.buyer,
            deposited=s.deposited,
            spent=s.spent,
            closed=s.closed,
            paid_job=s.paid_job,
            chain_timestamp=self._clock(),
            anchor_block_number=100,
            anchor_block_hash=b"\xaa" * 32,
        )


def _make_provider_stack(
    td: str,
    *,
    outbox_token: str | None = "secret-outbox-token",
    clock: _MutableClock | None = None,
    backend: InferenceBackend | None = None,
    deposit: int = 10_000,
    min_margin_seconds: int = 30,
) -> dict[str, Any]:
    clk = clock or _MutableClock(1_700_000_000)
    buyer_sk = SigningKey()
    buyer_addr = address_from_privkey(buyer_sk)
    provider_addr = address_from_privkey(SigningKey())
    reader_sk = X25519PrivateKey.generate()
    meter_signer = LocalDevSigner(model_id=MODEL_ID)
    terms = ChannelTerms(
        provider=provider_addr,
        meter=meter_signer.address,
        reader=bytes(reader_sk.public_key),
        deadline=clk() + 3600,
        rates=RATES,
    )
    ch_id = secrets.token_bytes(32)
    verifier = _ReorgableVerifier(clk)
    verifier.register(
        ChannelState(
            channel=ch_id,
            terms=terms,
            buyer=buyer_addr,
            deposited=deposit,
            spent=0,
            closed=False,
            paid_job=False,
            chain_timestamp=clk(),
        )
    )
    journal = AdmissionJournal(Path(td) / "provider.db")
    service = ProviderService(
        ProviderConfig(
            provider_address=provider_addr,
            chain_id=CHAIN_ID,
            contract_address=CONTRACT_ADDR,
            model_id=MODEL_ID,
            rates=RATES,
            min_margin_seconds=min_margin_seconds,
            outbox_bearer_token=outbox_token,
        ),
        signer=meter_signer,
        journal=journal,
        backend=backend or DeterministicDevBackend(model_id=MODEL_ID),
        verifier=verifier,
        clock=clk,
    )
    return {
        "clock": clk,
        "buyer_sk": buyer_sk,
        "buyer_addr": buyer_addr,
        "provider_addr": provider_addr,
        "reader_sk": reader_sk,
        "meter_signer": meter_signer,
        "terms": terms,
        "channel": ch_id,
        "verifier": verifier,
        "journal": journal,
        "service": service,
        "sep": domain_separator(CHAIN_ID, CONTRACT_ADDR),
    }


def _make_bound_infer_payload(
    fx: dict[str, Any],
    *,
    messages: list[dict[str, Any]] | None = None,
    max_tokens: int = 16,
    ceiling: int = 200,
    valid_until: int | None = None,
    temperature: float | None = 0.0,
    cache_salt: str | None = None,
) -> tuple[dict[str, Any], bytes]:
    msgs = messages or [{"role": "user", "content": "hello security test"}]
    salt = secrets.token_bytes(32)
    job_id = canonical_request_job_id(
        salt,
        model=MODEL_ID,
        messages=msgs,
        max_tokens=max_tokens,
        temperature=temperature,
        cache_salt=cache_salt,
    )
    vu = valid_until if valid_until is not None else fx["clock"]() + 300
    voucher = JobVoucher(channel=fx["channel"], job=job_id, ceiling=ceiling, valid_until=vu)
    sig = sign_voucher(fx["buyer_sk"], fx["sep"], voucher)
    payload: dict[str, Any] = {
        "channel": "0x" + fx["channel"].hex(),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": "0x" + sig.hex(),
        "reader_pk": "0x" + bytes(fx["reader_sk"].public_key).hex(),
        "request_salt": "0x" + salt.hex(),
        "model": MODEL_ID,
        "messages": msgs,
        "max_tokens": max_tokens,
    }
    if temperature is not None:
        payload["temperature"] = temperature
    if cache_salt is not None:
        payload["cache_salt"] = cache_salt
    return payload, job_id


class TestSecurityRegressions(unittest.TestCase):
    # ------------------------------------------------------------------
    # H1: Outbox auth fails closed & ack requires on-chain confirmation
    # ------------------------------------------------------------------
    def test_h1_outbox_auth_fails_closed_when_token_unset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, outbox_token=None)
            server = ProviderServer(("127.0.0.1", 0), fx["service"])
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                for method, path, body in (
                    ("GET", "/v1/outbox", None),
                    ("POST", "/v1/outbox/ack", b'{"channel":"0x' + b"11" * 32 + b'","job":"0x' + b"22" * 32 + b'"}'),
                ):
                    req = Request(
                        f"{server.base_url}{path}",
                        data=body,
                        headers={"Content-Type": "application/json"},
                        method=method,
                    )
                    with self.assertRaises(HTTPError) as ctx:
                        urlopen(req, timeout=5)
                    self.assertEqual(ctx.exception.code, 401)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                fx["journal"].close()

    def test_h1_ack_does_not_abort_in_progress_reservation_or_suppress_unpaid_claim(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, deposit=500)
            try:
                # 1. Unpaid job ack cannot suppress committed claim or free capacity
                payload, job_id = _make_bound_infer_payload(fx, ceiling=300)
                fx["service"].handle_infer(payload)

                ack_res = fx["service"].ack_outbox(
                    {"channel": "0x" + fx["channel"].hex(), "job": "0x" + job_id.hex()}
                )
                self.assertEqual(ack_res["acknowledged"], 0)
                self.assertEqual(len(fx["service"].get_outbox()["items"]), 1)
                summary = fx["journal"].channel_summary(fx["channel"])
                assert summary is not None
                self.assertEqual(summary["reserved_ceiling"], 300)

                # 2. Racing ack_settled against an in-progress 'reserved' job must NOT transition it
                racing_job = secrets.token_bytes(32)
                fx["journal"].reserve(
                    channel=fx["channel"],
                    job=racing_job,
                    buyer=fx["buyer_addr"],
                    terms=fx["terms"],
                    confirmed_deposit=500,
                    confirmed_spent=0,
                    ceiling=100,
                    valid_until=fx["terms"].deadline,
                    now=fx["clock"](),
                )
                self.assertFalse(fx["journal"].ack_settled(fx["channel"], racing_job, tx_hash="0x" + "11" * 32))
                # Commit must still succeed cleanly
                enc, rel = encrypt_delivery(fx["channel"], racing_job, fx["reader_sk"].public_key, b"ok")
                rcpt = FinalReceipt(racing_job, MeterCounts(1, 0, 1, 0), keccak(enc), keccak(rel))
                v = JobVoucher(fx["channel"], racing_job, 100, fx["terms"].deadline)
                env = ClaimEnvelope(
                    channel=fx["channel"],
                    ceiling=100,
                    valid_until=fx["terms"].deadline,
                    voucher_sig=sign_voucher(fx["buyer_sk"], fx["sep"], v),
                    receipt=rcpt,
                    witness_sig=fx["meter_signer"].sign_digest(keccak(b"x")),
                    encrypted=enc,
                    release_key=rel,
                )
                fx["journal"].commit_envelope(envelope=env, buyer=fx["buyer_addr"], actual_charge=5)
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # H2: Provisional settlement keeps capacity reserved & requeues on reorg
    # ------------------------------------------------------------------
    def test_h2_provisional_settlement_reserves_capacity_and_requeues_on_reorg(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, deposit=300)
            try:
                payload1, job1 = _make_bound_infer_payload(fx, ceiling=200)
                fx["service"].handle_infer(payload1)

                # Submit provisional ack while paid_job is still False at confirmation anchor
                blk_hash = b"\xbe" * 32
                ack_res = fx["service"].ack_outbox(
                    {
                        "channel": "0x" + fx["channel"].hex(),
                        "job": "0x" + job1.hex(),
                        "tx_hash": "0x" + "ab" * 32,
                        "block_number": 55,
                        "block_hash": "0x" + blk_hash.hex(),
                    }
                )
                self.assertEqual(ack_res["acknowledged"], 0)
                self.assertEqual(ack_res["provisional"], 1)

                # Capacity MUST still be reserved (200 used of 300 -> 200 more must fail!)
                payload2, _ = _make_bound_infer_payload(fx, ceiling=200)
                with self.assertRaises(ProviderError) as ctx:
                    fx["service"].handle_infer(payload2)
                self.assertEqual(ctx.exception.code, "capacity_exceeded")

                # Simulate reorg orphaning block 55 -> reconcile_provisional requeues it
                fx["verifier"].orphan_block(55, blk_hash)
                reconciled = fx["service"].reconcile_provisional()
                self.assertEqual(reconciled["requeued"], 1)
                self.assertEqual(reconciled["finalized"], 0)
                self.assertEqual(len(fx["journal"].list_provisional()), 0)
                self.assertEqual(len(fx["service"].get_outbox()["items"]), 1)

                # Now simulate canonical confirmation at anchor -> finalized & capacity freed
                fx["verifier"].mark_paid(fx["channel"], job1, amount=50)
                ack_final = fx["service"].ack_outbox(
                    {
                        "channel": "0x" + fx["channel"].hex(),
                        "job": "0x" + job1.hex(),
                        "tx_hash": "0x" + "cd" * 32,
                    }
                )
                self.assertEqual(ack_final["acknowledged"], 1)
                self.assertEqual(len(fx["service"].get_outbox()["items"]), 0)
                summary = fx["journal"].channel_summary(fx["channel"])
                assert summary is not None
                self.assertEqual(summary["reserved_ceiling"], 0)
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M1: Expired envelopes retired from active outbox + cursor pagination
    # ------------------------------------------------------------------
    def test_m1_expired_envelopes_do_not_block_live_outbox_and_pagination_works(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, deposit=10_000_000)
            try:
                now = fx["clock"]()
                # Insert 120 expired committed envelopes directly into journal
                for i in range(120):
                    jb = secrets.token_bytes(32)
                    vu = now - 100 + (i % 50)
                    fx["journal"].reserve(
                        channel=fx["channel"],
                        job=jb,
                        buyer=fx["buyer_addr"],
                        terms=fx["terms"],
                        confirmed_deposit=10_000_000,
                        confirmed_spent=0,
                        ceiling=10,
                        valid_until=vu,
                        now=now - 200,
                    )
                    enc, rel = encrypt_delivery(fx["channel"], jb, fx["reader_sk"].public_key, b"exp")
                    rcpt = FinalReceipt(jb, MeterCounts(1, 0, 1, 0), keccak(enc), keccak(rel))
                    v = JobVoucher(fx["channel"], jb, 10, vu)
                    env = ClaimEnvelope(
                        channel=fx["channel"],
                        ceiling=10,
                        valid_until=vu,
                        voucher_sig=sign_voucher(fx["buyer_sk"], fx["sep"], v),
                        receipt=rcpt,
                        witness_sig=fx["meter_signer"].sign_digest(keccak(b"y")),
                        encrypted=enc,
                        release_key=rel,
                    )
                    fx["journal"].commit_envelope(envelope=env, buyer=fx["buyer_addr"], actual_charge=5, now=now - 150)

                # Insert 5 live envelopes via handle_infer
                live_jobs: set[str] = set()
                for i in range(5):
                    p, jb = _make_bound_infer_payload(fx, messages=[{"role": "user", "content": f"live {i}"}], ceiling=100)
                    fx["service"].handle_infer(p)
                    live_jobs.add("0x" + jb.hex())

                # Paginate with limit=2: must see all 5 live jobs and ZERO expired jobs
                collected: list[str] = []
                cursor: str | None = None
                while True:
                    page = fx["service"].get_outbox(limit=2, cursor=cursor)
                    collected.extend(item["job"] for item in page["items"])
                    cursor = page["next_cursor"]
                    if not cursor:
                        break
                self.assertEqual(set(collected), live_jobs)
                self.assertEqual(len(collected), 5)

                # Audit history is still preserved when include_expired=True
                audit = fx["service"].get_outbox(limit=200, include_expired=True)
                self.assertEqual(len(audit["items"]), 125)
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M2: Deadline margin rechecked AFTER slow inference
    # ------------------------------------------------------------------
    def test_m2_post_inference_deadline_recheck_blocks_key_release(self) -> None:
        clock = _MutableClock(1_700_000_000)

        class _SlowBackend(DeterministicDevBackend):
            def generate(self, request: InferenceRequest) -> InferenceResult:
                clock.now += 280  # Advance past valid_until - min_margin_seconds
                return super().generate(request)

        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, clock=clock, backend=_SlowBackend(model_id=MODEL_ID), min_margin_seconds=30)
            try:
                payload, _ = _make_bound_infer_payload(fx, valid_until=clock() + 300, ceiling=200)
                with self.assertRaises(ProviderError) as ctx:
                    fx["service"].handle_infer(payload)
                self.assertEqual(ctx.exception.code, "settlement_window_expired")
                # Reservation released and nothing committed to outbox
                self.assertEqual(fx["service"].get_outbox()["items"], [])
                summary = fx["journal"].channel_summary(fx["channel"])
                assert summary is not None
                self.assertEqual(summary["reserved_ceiling"], 0)
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # H4: Pre-flight ceiling check prevents zero-cost compute griefing
    # ------------------------------------------------------------------
    def test_h4_preflight_ceiling_check_blocks_underfunded_prompt_and_caps_output(self) -> None:
        calls: list[InferenceRequest] = []

        class _SpyBackend(DeterministicDevBackend):
            def generate(self, request: InferenceRequest) -> InferenceResult:
                calls.append(request)
                return super().generate(request)

        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, backend=_SpyBackend(model_id=MODEL_ID))
            try:
                # Huge prompt (500 words @ min_in_rate 1_000_000/1e6 = 500 micro-USDC) with ceiling=1
                big_prompt = " ".join(["expensive"] * 500)
                payload, _ = _make_bound_infer_payload(
                    fx,
                    messages=[{"role": "user", "content": big_prompt}],
                    max_tokens=100,
                    ceiling=1,
                )
                with self.assertRaises(ProviderError) as ctx:
                    fx["service"].handle_infer(payload)
                self.assertEqual(ctx.exception.code, "ceiling_insufficient_for_prompt")
                self.assertEqual(len(calls), 0, "backend.generate must NOT be called for underfunded prompt")

                # Small prompt (4 words @ min_in_rate 1e6 -> 4 micro-USDC) with ceiling=30 and huge max_tokens=1000
                # Max out rate is 4_000_000/1e6 = 4 micro-USDC/tok -> remaining ~26.999 -> capped at <= 6 tokens
                payload_cap, _ = _make_bound_infer_payload(
                    fx,
                    messages=[{"role": "user", "content": "short prompt here"}],
                    max_tokens=1000,
                    ceiling=30,
                )
                fx["service"].handle_infer(payload_cap)
                self.assertEqual(len(calls), 1)
                self.assertLessEqual(calls[0].max_tokens, 7)
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # H3: Voucher cryptographically binds inference request parameters
    # ------------------------------------------------------------------
    def test_h3_tampered_request_parameters_rejected_by_provider(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td)
            try:
                payload, _ = _make_bound_infer_payload(fx, max_tokens=16, temperature=0.2, cache_salt="ns1")
                # Tamper with prompt
                tampered_prompt = dict(payload)
                tampered_prompt["messages"] = [{"role": "user", "content": "TAMPERED PROMPT"}]
                with self.assertRaises(ProviderError) as ctx1:
                    fx["service"].handle_infer(tampered_prompt)
                self.assertEqual(ctx1.exception.code, "request_binding_mismatch")

                # Tamper with temperature
                tampered_temp = dict(payload)
                tampered_temp["temperature"] = 0.9
                with self.assertRaises(ProviderError) as ctx2:
                    fx["service"].handle_infer(tampered_temp)
                self.assertEqual(ctx2.exception.code, "request_binding_mismatch")

                # Tamper with max_tokens
                tampered_max = dict(payload)
                tampered_max["max_tokens"] = 32
                with self.assertRaises(ProviderError) as ctx3:
                    fx["service"].handle_infer(tampered_max)
                self.assertEqual(ctx3.exception.code, "request_binding_mismatch")

                # Intact payload succeeds
                res = fx["service"].handle_infer(payload)
                self.assertGreater(res["charge"], 0)
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # Codex #8 & #9: Keeper gas-bounded batching, error isolation, quarantine
    # ------------------------------------------------------------------
    def test_keeper_gas_bounded_batch_partitioning_for_max_size_packages(self) -> None:
        buyer_sk = SigningKey()
        meter_sk = SigningKey()
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        ch = secrets.token_bytes(32)
        envelopes: list[tuple[ClaimEnvelope, str | None]] = []
        for _ in range(16):
            jb = secrets.token_bytes(32)
            enc = b"\x55" * MAX_PACKAGE
            rel = secrets.token_bytes(32)
            rcpt = FinalReceipt(jb, MeterCounts(1, 0, 1, 0), keccak(enc), keccak(rel))
            v = JobVoucher(ch, jb, 100, 2_000_000_000)
            env = ClaimEnvelope(
                channel=ch,
                ceiling=100,
                valid_until=2_000_000_000,
                voucher_sig=sign_voucher(buyer_sk, sep, v),
                receipt=rcpt,
                witness_sig=sign_receipt(meter_sk, sep, ch, rcpt),
                encrypted=enc,
                release_key=rel,
            )
            envelopes.append((env, None))

        # Dummy keeper (no RPC needed for _partition_batches)
        keeper = object.__new__(KeeperService)
        keeper.max_batch = 16
        keeper.gas_limit = DEFAULT_GAS_LIMIT

        batches = keeper._partition_batches(envelopes)
        self.assertGreater(len(batches), 1, "16 max-size (32 KiB) envelopes must be split across multiple batches")
        self.assertEqual(sum(len(b) for b in batches), 16)
        for b in batches:
            total_est = 50_000 + sum(_estimate_entry_gas(env) for env, _ in b)
            self.assertLessEqual(total_est, int(DEFAULT_GAS_LIMIT * 0.9))

    def test_keeper_isolates_bad_provider_and_malformed_row_and_persists_quarantine(self) -> None:
        buyer_sk = SigningKey()
        meter_sk = SigningKey()
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        ch = secrets.token_bytes(32)
        jb = secrets.token_bytes(32)
        enc = b"\x44" * 64
        rel = secrets.token_bytes(32)
        rcpt = FinalReceipt(jb, MeterCounts(1, 0, 1, 0), keccak(enc), keccak(rel))
        v = JobVoucher(ch, jb, 100, 2_000_000_000)
        valid_env = ClaimEnvelope(
            channel=ch,
            ceiling=100,
            valid_until=2_000_000_000,
            voucher_sig=sign_voucher(buyer_sk, sep, v),
            receipt=rcpt,
            witness_sig=sign_receipt(meter_sk, sep, ch, rcpt),
            encrypted=enc,
            release_key=rel,
        )

        # Serve one malformed row + one valid row
        class _MixedOutboxHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                body = json.dumps(
                    {
                        "items": [
                            {"envelope": {"channel": "not-valid-hex"}},
                            {"envelope": envelope_to_dict(valid_env)},
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), _MixedOutboxHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                qpath = Path(td) / "quarantine.json"
                keeper = object.__new__(KeeperService)
                keeper.http_timeout = 2.0
                keeper.auth_headers = {}
                keeper.max_transient_retries = 3
                keeper._quarantine_path = qpath
                keeper._quarantine = {}

                host, port = srv.server_address
                polled = keeper.poll_outbox(f"http://{host}:{port}")
                self.assertEqual(len(polled), 1)
                self.assertEqual(polled[0], valid_env)

                # Deterministic failure quarantines immediately and persists across restart
                self.assertFalse(keeper.is_quarantined(valid_env))
                self.assertIn(keccak(text="InvalidDelivery()")[:4], DETERMINISTIC_REVERT_SELECTORS)
                keeper._record_failure(valid_env, deterministic=True)
                self.assertTrue(keeper.is_quarantined(valid_env))

                keeper2 = object.__new__(KeeperService)
                keeper2.max_transient_retries = 3
                keeper2._quarantine_path = qpath
                keeper2._quarantine = {}
                keeper2._load_quarantine()
                self.assertTrue(keeper2.is_quarantined(valid_env))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    # ------------------------------------------------------------------
    # Codex #10: Bounded HTTP response reads in buyer proxy client
    # ------------------------------------------------------------------
    def test_codex10_buyer_rejects_oversized_provider_responses(self) -> None:
        class _OversizedHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if self.path.startswith("/err"):
                    body = b"E" * (MAX_ERROR_RESPONSE_BYTES + 1024)
                    self.send_response(500)
                else:
                    body = b"{" + b"A" * (MAX_INFER_RESPONSE_BYTES + 1024) + b"}"
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), _OversizedHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            host, port = srv.server_address
            with self.assertRaises(RuntimeError) as ctx_ok:
                default_provider_infer(
                    f"http://{host}:{port}",
                    {"test": 1},
                    timeout=5,
                    allow_insecure_http=True,
                )
            self.assertIn("exceeded maximum allowed size", str(ctx_ok.exception))

            with self.assertRaises(RuntimeError) as ctx_err:
                default_provider_infer(
                    f"http://{host}:{port}/err",
                    {"test": 1},
                    timeout=5,
                    allow_insecure_http=True,
                )
            self.assertIn("exceeded maximum allowed size", str(ctx_err.exception))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    # ------------------------------------------------------------------
    # M3, M5, Codex #11: BuyerWallet key custody + expiry reconciliation
    # ------------------------------------------------------------------
    def test_m3_m5_buyer_wallet_key_custody_and_expiry_guards(self) -> None:
        buyer_sk = SigningKey()
        reader_sk1 = X25519PrivateKey.generate()
        reader_sk2 = X25519PrivateKey.generate()
        provider_addr = address_from_privkey(SigningKey())
        meter_addr = address_from_privkey(SigningKey())
        ch_id = secrets.token_bytes(32)
        now = int(time.time())

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "buyer.db"
            # M5: persistent DB without reader_private_key MUST fail
            with self.assertRaises(ValueError):
                BuyerWallet(db_path, buyer_sk, None)

            with BuyerWallet(db_path, buyer_sk, reader_sk1, allow_insecure_http=True) as w:
                w.register_channel(
                    chain_id=CHAIN_ID,
                    contract=CONTRACT_ADDR,
                    channel_id=ch_id,
                    provider_url="http://127.0.0.1:9999",
                    provider_addr=provider_addr,
                    meter_addr=meter_addr,
                    rates=RATES,
                    deposit=1_000,
                    deadline=now + 3600,
                    model=MODEL_ID,
                )
                voucher, _ = w.authorize_job(ch_id, ceiling=400, valid_until=now + 100)
                self.assertEqual(w.channel_capacity(ch_id), 600)

                # M3: mark_expired BEFORE valid_until must raise
                with self.assertRaises(ValueError):
                    w.mark_expired(ch_id, voucher.job, now=now + 50)
                # M3: mark_expired with paid_onchain=True must raise
                with self.assertRaises(ValueError):
                    w.mark_expired(ch_id, voucher.job, now=now + 200, paid_onchain=True)
                self.assertEqual(w.channel_capacity(ch_id), 600)

                # After valid_until, mark_expired releases local capacity
                w.mark_expired(ch_id, voucher.job, now=now + 100)
                self.assertEqual(w.channel_capacity(ch_id), 1_000)

                # M3: late-observed on-chain settlement can still transition expired -> settled
                w.mark_settled(ch_id, voucher.job, actual_charge=120)
                rec = w.get_voucher(ch_id, voucher.job)
                assert rec is not None
                self.assertEqual(rec.status, "settled")
                self.assertEqual(rec.actual_charge, 120)
                self.assertEqual(w.channel_capacity(ch_id), 880)

            # M5: Reopening persistent DB with wrong reader key MUST fail
            with self.assertRaises(ValueError):
                BuyerWallet(db_path, buyer_sk, reader_sk2)

    # ------------------------------------------------------------------
    # L1: Shared DELIVERY_CHANNEL_ABI matches compiled artifact
    # ------------------------------------------------------------------
    def test_l1_delivery_channel_abi_includes_settle_many_and_skipped_reason(self) -> None:
        fn_names = {entry["name"] for entry in DELIVERY_CHANNEL_ABI if entry.get("type") == "function"}
        self.assertIn("settleMany", fn_names)

        skipped_events = [
            entry
            for entry in DELIVERY_CHANNEL_ABI
            if entry.get("type") == "event" and entry.get("name") == "Skipped"
        ]
        self.assertEqual(len(skipped_events), 1)
        input_types = [(i["name"], i["type"], i["indexed"]) for i in skipped_events[0]["inputs"]]
        self.assertEqual(
            input_types,
            [
                ("index", "uint256", True),
                ("channel", "bytes32", True),
                ("job", "bytes32", True),
                ("reason", "bytes", False),
            ],
        )

        # If Foundry artifact exists on disk, verify exact selector & topic0 parity
        artifact_path = (
            Path(__file__).resolve().parents[1]
            / "contracts"
            / "out"
            / "DeliveryChannel.sol"
            / "DeliveryChannel.json"
        )
        if artifact_path.exists():
            artifact_abi = json.loads(artifact_path.read_text(encoding="utf-8"))["abi"]
            art_skipped = [
                e for e in artifact_abi if e.get("type") == "event" and e.get("name") == "Skipped"
            ][0]
            art_types = [(i["name"], i["type"], i["indexed"]) for i in art_skipped["inputs"]]
            self.assertEqual(input_types, art_types)


if __name__ == "__main__":
    unittest.main()
