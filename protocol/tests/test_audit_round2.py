"""Regression tests for Daybreak Blue security audit findings (Round 2).

Covers:
- H-1: Stale channel snapshot / concurrent settlement race rejected and re-read
- H-2: Enclave TLS server + attestation tls_pubkey_sha256 binding verified by buyer
       (and mismatched TLS pubkey rejected)
- H-3: Untrusted outbox feeding invalid envelopes causes 0 keeper broadcasts
       (blocked by offline verification + eth_call simulation + cycle gas budgets)
- H-4: Python AUTH_EOA_ONLY admission check (EIP-7702 vm.etch covered in Foundry)
- M-1: Preflight uses max(uncached, cached) rate and rejects zero-floor charge
- M-2: Buyer proxy Idempotency-Key retry reuses original voucher/response instead of
       double-charging, and rejects mismatched body with HTTP 409
- M-4: RPC failure does NOT expire live envelopes via wall clock
- M-5 & M-6: Buyer keeps full ceiling reserved until confirmed settlement;
             reconcile_expired filters strictly by chain_id
- M-10 & M-11: Upstream model mismatch rejected; empty dstack quote does not report
               hardware_attested=True
- M-14: Keeper scopes bearer tokens strictly per origin and blocks cross-origin
        credential leakage on redirects
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import secrets
import socketserver
import tempfile
import threading
import time
from typing import Any
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from fake_sse import sse
from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey
from web3.exceptions import ContractLogicError

from timp.buyer import (
    BuyerProxyServer,
    BuyerWallet,
    default_provider_infer,
    verify_provider_tls_attestation,
)
from timp.enclave import DstackTdxSigner, LocalDevSigner, REPORT_DATA_SCHEME
from timp.keeper import KeeperService, _CycleGasBudget
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    DeterministicDevBackend,
    InferenceBackend,
    InferenceRequest,
    InferenceResult,
    OpenAICompatBackend,
    ProviderConfig,
    ProviderError,
    ProviderServer,
    ProviderService,
    StaticChannelVerifier,
)
from timp.wire import (
    AUTH_EIP1271,
    AUTH_EOA_ONLY,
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

MODEL_ID = "timp-daybreak-v1"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)
CONTRACT_ADDR = "0x4444444444444444444444444444444444444444"
CHAIN_ID = 31337


class _MutableClock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


class _ControllableVerifier(StaticChannelVerifier):
    def __init__(self, clock: _MutableClock) -> None:
        super().__init__()
        self._clock = clock
        self.anchor_block = 100
        self.anchor_hash = b"\xaa" * 32
        self.fail_confirmed_timestamp = False

    def current_timestamp(self) -> int:
        return self._clock()

    def confirmed_timestamp(self) -> int:
        if self.fail_confirmed_timestamp:
            raise ConnectionError("simulated RPC outage")
        return self._clock()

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
            anchor_block_number=self.anchor_block,
            anchor_block_hash=self.anchor_hash,
        )


def _make_provider_stack(
    td: str,
    *,
    clock: _MutableClock | None = None,
    backend: InferenceBackend | None = None,
    deposit: int = 10_000,
    rates: tuple[int, int, int, int] = RATES,
    auth_mode: int = AUTH_EOA_ONLY,
    allow_eip1271: bool = False,
    min_margin_seconds: int = 30,
    outbox_token: str | None = "daybreak-outbox-token",
    verifier: _ControllableVerifier | None = None,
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
        rates=rates,
        auth_mode=auth_mode,
    )
    ch_id = secrets.token_bytes(32)
    ver = verifier or _ControllableVerifier(clk)
    ver.register(
        ChannelState(
            channel=ch_id,
            terms=terms,
            buyer=buyer_addr,
            deposited=deposit,
            spent=0,
            closed=False,
            paid_job=False,
            chain_timestamp=clk(),
            anchor_block_number=ver.anchor_block,
            anchor_block_hash=ver.anchor_hash,
        )
    )
    journal = AdmissionJournal(Path(td) / "provider.db")
    service = ProviderService(
        ProviderConfig(
            provider_address=provider_addr,
            chain_id=CHAIN_ID,
            contract_address=CONTRACT_ADDR,
            model_id=MODEL_ID,
            rates=rates,
            min_margin_seconds=min_margin_seconds,
            outbox_bearer_token=outbox_token,
            allow_eip1271=allow_eip1271,
        ),
        signer=meter_signer,
        journal=journal,
        backend=backend or DeterministicDevBackend(model_id=MODEL_ID),
        verifier=ver,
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
        "verifier": ver,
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
    msgs = messages or [{"role": "user", "content": "hello daybreak audit"}]
    salt = secrets.token_bytes(32)
    job_id = canonical_request_job_id(
        salt,
        model=MODEL_ID,
        messages=msgs,
        max_tokens=max_tokens,
        temperature=temperature,
        cache_salt=cache_salt,
    )
    vu = valid_until if valid_until is not None else fx["clock"]() + 600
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


def _make_signed_envelope(
    *,
    buyer_sk: SigningKey,
    meter_sk: SigningKey,
    reader_sk: X25519PrivateKey,
    channel: bytes,
    sep: bytes,
    job: bytes | None = None,
    ceiling: int = 200,
    valid_until: int = 2_000_000_000,
    counters: MeterCounts | None = None,
    plaintext: bytes = b'{"content":"ok"}',
) -> ClaimEnvelope:
    jb = job or secrets.token_bytes(32)
    cts = counters or MeterCounts(uncached=2, cached=0, visible=4, reasoning=1)
    enc, rel = encrypt_delivery(channel, jb, reader_sk.public_key, plaintext)
    rcpt = FinalReceipt(job=jb, counters=cts, package_hash=keccak(enc), release_hash=keccak(rel))
    v = JobVoucher(channel=channel, job=jb, ceiling=ceiling, valid_until=valid_until)
    return ClaimEnvelope(
        channel=channel,
        ceiling=ceiling,
        valid_until=valid_until,
        voucher_sig=sign_voucher(buyer_sk, sep, v),
        receipt=rcpt,
        witness_sig=sign_receipt(meter_sk, sep, channel, rcpt),
        encrypted=enc,
        release_key=rel,
    )


class TestDaybreakAuditRound2(unittest.TestCase):
    # ------------------------------------------------------------------
    # H-1: Concurrent settlement + stale-snapshot reserve() race
    # ------------------------------------------------------------------
    def test_h1_stale_snapshot_rejected_by_journal_and_reread_on_concurrent_settlement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, deposit=500)
            journal: AdmissionJournal = fx["journal"]
            channel: bytes = fx["channel"]
            buyer: str = fx["buyer_addr"]
            terms: ChannelTerms = fx["terms"]
            try:
                # 1. Admit and commit job1 (ceiling=200) at block 100, spent=0
                payload1, job1 = _make_bound_infer_payload(fx, ceiling=200)
                fx["service"].handle_infer(payload1)
                gen_before_ack = journal.channel_reservation_gen(channel)

                # Settle job1 with confirmed_spent=200 at block 105
                self.assertTrue(
                    journal.ack_settled(
                        channel,
                        job1,
                        tx_hash="0x" + "ab" * 32,
                        block_number=105,
                        block_hash="0x" + "bb" * 32,
                        confirmed_spent=200,
                        now=fx["clock"](),
                    )
                )
                gen_after_ack = journal.channel_reservation_gen(channel)
                self.assertGreater(gen_after_ack, gen_before_ack)

                # 2. Direct reserve() with stale expected_reservation_gen MUST fail
                with self.assertRaises(ProviderError) as ctx_gen:
                    journal.reserve(
                        channel=channel,
                        job=secrets.token_bytes(32),
                        buyer=buyer,
                        terms=terms,
                        confirmed_deposit=500,
                        confirmed_spent=200,
                        ceiling=100,
                        valid_until=terms.deadline,
                        confirmed_block=105,
                        expected_reservation_gen=gen_before_ack,
                    )
                self.assertEqual(ctx_gen.exception.code, "stale_channel_snapshot")

                # 3. Direct reserve() with regressed confirmed_spent (0 < 200) MUST fail
                with self.assertRaises(ProviderError) as ctx_spent:
                    journal.reserve(
                        channel=channel,
                        job=secrets.token_bytes(32),
                        buyer=buyer,
                        terms=terms,
                        confirmed_deposit=500,
                        confirmed_spent=0,
                        ceiling=400,
                        valid_until=terms.deadline,
                        confirmed_block=105,
                        expected_reservation_gen=gen_after_ack,
                    )
                self.assertEqual(ctx_spent.exception.code, "stale_channel_snapshot")

                # 4. Direct reserve() with regressed confirmed_block (100 < 105) MUST fail
                with self.assertRaises(ProviderError) as ctx_blk:
                    journal.reserve(
                        channel=channel,
                        job=secrets.token_bytes(32),
                        buyer=buyer,
                        terms=terms,
                        confirmed_deposit=500,
                        confirmed_spent=200,
                        ceiling=100,
                        valid_until=terms.deadline,
                        confirmed_block=100,
                        expected_reservation_gen=gen_after_ack,
                    )
                self.assertEqual(ctx_blk.exception.code, "stale_channel_snapshot")

                # 5. Service-level concurrent settlement race:
                #    Deposit=500, job2 already committed with ceiling=200 (spent=200 -> 100 free).
                #    During handle_infer(job3, ceiling=350), verifier returns stale spent=200 on
                #    attempt 1 while concurrently settling job2 (spent becomes 400).
                #    handle_infer MUST catch stale_channel_snapshot, re-read spent=400, and reject
                #    ceiling=350 instead of admitting over-capacity work!
                fx["verifier"].mark_paid(channel, job1, amount=200)
                fx["verifier"].anchor_block = 105
                payload2, job2 = _make_bound_infer_payload(fx, ceiling=200)
                fx["service"].handle_infer(payload2)

                verify_calls = {"n": 0}
                orig_verify = fx["verifier"].verify_channel

                def _racy_verify(ch: bytes, jb: bytes) -> ChannelState:
                    verify_calls["n"] += 1
                    st = orig_verify(ch, jb)
                    if verify_calls["n"] == 1:
                        # Simulate concurrent settlement landing after snapshot read!
                        fx["verifier"].mark_paid(channel, job2, amount=200)
                        fx["verifier"].anchor_block = 110
                        journal.ack_settled(
                            channel,
                            job2,
                            tx_hash="0x" + "cd" * 32,
                            block_number=110,
                            block_hash="0x" + "cc" * 32,
                            confirmed_spent=400,
                            now=fx["clock"](),
                        )
                    return st

                fx["verifier"].verify_channel = _racy_verify  # type: ignore[method-assign]
                payload3, _ = _make_bound_infer_payload(fx, ceiling=350)
                with self.assertRaises(ProviderError) as ctx_race:
                    fx["service"].handle_infer(payload3)
                self.assertIn(
                    ctx_race.exception.code,
                    ("insufficient_channel_balance", "capacity_exceeded"),
                )
                self.assertGreaterEqual(verify_calls["n"], 2, "handle_infer must re-read after stale snapshot")
            finally:
                journal.close()

    # ------------------------------------------------------------------
    # H-2: Enclave TLS server + attestation tls_pubkey_sha256 binding
    # ------------------------------------------------------------------
    def test_h2_enclave_tls_attestation_pinning_accepts_match_and_rejects_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, deposit=10_000)
            server = ProviderServer(("127.0.0.1", 0), fx["service"], tls_enabled=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                self.assertTrue(server.tls_enabled)
                self.assertTrue(server.base_url.startswith("https://"))
                self.assertIsNotNone(server.tls_pubkey_sha256)
                assert server.tls_pubkey_sha256 is not None

                # 1. Buyer verifies live TLS certificate SPKI against attested report_data
                spki, report = verify_provider_tls_attestation(
                    server.base_url,
                    expected_meter_addr=fx["meter_signer"].address,
                    timeout=5.0,
                    allow_unverified_dev_attestation=True,
                )
                self.assertEqual(spki, server.tls_pubkey_sha256)
                self.assertEqual(report["report_data_scheme"], REPORT_DATA_SCHEME)
                self.assertEqual(report["tls_pubkey_sha256"], "0x" + spki.hex())

                # 2. Real HTTPS inference succeeds when expected_spki_sha256 matches
                payload, _ = _make_bound_infer_payload(fx, ceiling=200)
                resp = default_provider_infer(
                    server.base_url,
                    payload,
                    timeout=5.0,
                    expected_spki_sha256=spki,
                    expected_meter_addr=fx["meter_signer"].address,
                )
                self.assertGreater(resp["charge"], 0)

                # 3. Mismatched TLS pubkey pin MUST be rejected before sending prompt
                wrong_spki = bytes([spki[0] ^ 0xFF]) + spki[1:]
                payload2, _ = _make_bound_infer_payload(fx, ceiling=200)
                with self.assertRaises(RuntimeError) as ctx_pin:
                    default_provider_infer(
                        server.base_url,
                        payload2,
                        timeout=5.0,
                        expected_spki_sha256=wrong_spki,
                    )
                self.assertIn("SPKI", str(ctx_pin.exception))

                # 4. Simulated MITM: attestation reports a different tls_pubkey_sha256 than the TLS peer cert
                fx["service"].set_tls_pubkey_sha256(b"\x11" * 32)
                with self.assertRaises(RuntimeError) as ctx_mitm:
                    verify_provider_tls_attestation(
                        server.base_url,
                        expected_meter_addr=fx["meter_signer"].address,
                        timeout=5.0,
                        allow_unverified_dev_attestation=True,
                    )
                self.assertIn("does not match", str(ctx_mitm.exception).lower())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                fx["journal"].close()

    # ------------------------------------------------------------------
    # H-3: Untrusted outbox causes 0 keeper broadcasts
    # ------------------------------------------------------------------
    def test_h3_untrusted_outbox_invalid_envelopes_cause_zero_broadcasts(self) -> None:
        buyer_sk = SigningKey()
        buyer_addr = address_from_privkey(buyer_sk)
        meter_sk = SigningKey()
        meter_addr = address_from_privkey(meter_sk)
        provider_addr = address_from_privkey(SigningKey())
        reader_sk = X25519PrivateKey.generate()
        channel = secrets.token_bytes(32)
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        now = 1_700_000_000
        deadline = now + 3600

        broadcasts: list[Any] = []

        class _FakeFn:
            def __init__(self, call_result: Any, *, sim_error: Exception | None = None) -> None:
                self._call_result = call_result
                self._sim_error = sim_error

            def call(self, tx_params: Any = None, block_identifier: Any = None) -> Any:
                if self._sim_error is not None:
                    raise self._sim_error
                return self._call_result

            def estimate_gas(self, tx_params: Any = None) -> int:
                if self._sim_error is not None:
                    raise self._sim_error
                return 200_000

            def transact(self, tx_params: Any = None) -> bytes:
                broadcasts.append(tx_params)
                return b"\x01" * 32

        class _FakeFunctions:
            def domainSeparator(self) -> _FakeFn:
                return _FakeFn(sep)

            def paidJob(self, ch: bytes, jb: bytes) -> _FakeFn:
                return _FakeFn(False)

            def state(self, ch: bytes) -> _FakeFn:
                # (terms, buyer, deposited, spent, closed)
                return _FakeFn(
                    (
                        (provider_addr, meter_addr, bytes(reader_sk.public_key), deadline, RATES, AUTH_EOA_ONLY),
                        buyer_addr,
                        1_000,
                        0,
                        False,
                    )
                )

            def settleMany(self, entries: Any) -> _FakeFn:
                # Simulate eth_call returning 0 accepted rows (all skipped on-chain)
                return _FakeFn(0)

            def claim(self, *args: Any) -> _FakeFn:
                return _FakeFn(None, sim_error=ContractLogicError("execution reverted: InvalidAuthorization"))

        class _FakeEth:
            accounts = [provider_addr]
            block_number = 50

            def get_block(self, ident: Any) -> dict[str, Any]:
                return {"number": 50, "timestamp": now, "hash": b"\x55" * 32}

        class _FakeW3:
            eth = _FakeEth()

        class _FakeContract:
            address = CONTRACT_ADDR
            functions = _FakeFunctions()

        keeper = KeeperService(
            _FakeW3(),  # type: ignore[arg-type]
            _FakeContract(),  # type: ignore[arg-type]
            sender=provider_addr,
            deadline_margin_sec=10,
            confirmations=0,
            allow_any_origin_identity=True,
        )

        # Build a suite of invalid envelopes from an untrusted outbox:
        valid_base = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=meter_sk,
            reader_sk=reader_sk,
            channel=channel,
            sep=sep,
            ceiling=200,
            valid_until=deadline,
        )
        # 1. Bad release_hash
        bad_release = ClaimEnvelope(
            channel=valid_base.channel,
            ceiling=valid_base.ceiling,
            valid_until=valid_base.valid_until,
            voucher_sig=valid_base.voucher_sig,
            receipt=valid_base.receipt,
            witness_sig=valid_base.witness_sig,
            encrypted=valid_base.encrypted,
            release_key=b"\x00" * 32,
        )
        # 2. Bad package_hash
        bad_pkg = ClaimEnvelope(
            channel=valid_base.channel,
            ceiling=valid_base.ceiling,
            valid_until=valid_base.valid_until,
            voucher_sig=valid_base.voucher_sig,
            receipt=FinalReceipt(
                job=secrets.token_bytes(32),
                counters=valid_base.receipt.counters,
                package_hash=b"\x99" * 32,
                release_hash=valid_base.receipt.release_hash,
            ),
            witness_sig=valid_base.witness_sig,
            encrypted=valid_base.encrypted,
            release_key=valid_base.release_key,
        )
        # 3. Bad voucher signature (signed by wrong key)
        bad_voucher = _make_signed_envelope(
            buyer_sk=SigningKey(),
            meter_sk=meter_sk,
            reader_sk=reader_sk,
            channel=channel,
            sep=sep,
            ceiling=200,
            valid_until=deadline,
        )
        # 4. Bad witness signature (signed by wrong meter)
        bad_witness = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=SigningKey(),
            reader_sk=reader_sk,
            channel=channel,
            sep=sep,
            ceiling=200,
            valid_until=deadline,
        )
        # 5 & 6. Valid offline signatures/commitments, but eth_call simulation returns 0 accepted rows
        # (2 envelopes exercise batch settleMany -> 0 accepted -> 0 broadcasts)
        sim_zero_env_1 = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=meter_sk,
            reader_sk=reader_sk,
            channel=channel,
            sep=sep,
            ceiling=200,
            valid_until=deadline,
        )
        sim_zero_env_2 = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=meter_sk,
            reader_sk=reader_sk,
            channel=channel,
            sep=sep,
            ceiling=200,
            valid_until=deadline,
        )

        report = keeper.settle_envelopes(
            [bad_release, bad_pkg, bad_voucher, bad_witness, sim_zero_env_1, sim_zero_env_2],
            provider_url="http://127.0.0.1:9999",
        )
        self.assertEqual(len(broadcasts), 0, "keeper MUST NOT broadcast any tx for invalid/zero-accept claims")
        self.assertEqual(report.settled_count, 0)
        self.assertEqual(report.skipped_count, 6)
        self.assertEqual(len(report.tx_hashes), 0)

        # Also test single-envelope claim() eth_call revert -> 0 broadcasts
        sim_single = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=meter_sk,
            reader_sk=reader_sk,
            channel=channel,
            sep=sep,
            ceiling=200,
            valid_until=deadline,
        )
        report_single = keeper.settle_envelopes(
            [sim_single],
            provider_url="http://127.0.0.1:9999",
            use_single_claim=True,
        )
        self.assertEqual(len(broadcasts), 0)
        self.assertEqual(report_single.settled_count, 0)
        self.assertEqual(report_single.skipped_count, 1)

        # Also verify per-cycle and per-provider gas budgets cap spend cleanly
        budget = _CycleGasBudget(max_cycle_gas=500_000, max_provider_gas=300_000)
        self.assertTrue(budget.can_afford_cycle(300_000))
        self.assertTrue(budget.can_afford_provider("http://prov-a:8000", 300_000))
        budget.record([(valid_base, "http://prov-a:8000")], 250_000)
        self.assertFalse(budget.can_afford_provider("http://prov-a:8000", 100_000))
        self.assertTrue(budget.can_afford_provider("http://prov-b:8000", 200_000))
        self.assertFalse(budget.can_afford_cycle(300_000))

    # ------------------------------------------------------------------
    # H-4: Python AUTH_EOA_ONLY admission check
    # ------------------------------------------------------------------
    def test_h4_provider_rejects_eip1271_channel_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, auth_mode=AUTH_EIP1271, allow_eip1271=False)
            try:
                payload, _ = _make_bound_infer_payload(fx, ceiling=200)
                with self.assertRaises(ProviderError) as ctx:
                    fx["service"].handle_infer(payload)
                self.assertEqual(ctx.exception.code, "unsupported_auth_mode")
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M-1: Preflight uses max(uncached, cached) & rejects zero-floor charge
    # ------------------------------------------------------------------
    def test_m1_preflight_uses_max_input_rate_and_rejects_zero_floor_before_inference(self) -> None:
        calls: list[InferenceRequest] = []

        class _SpyBackend(DeterministicDevBackend):
            def generate(self, request: InferenceRequest) -> InferenceResult:
                calls.append(request)
                return super().generate(request)

        # Case 1: max(uncached=3_000_000, cached=1_000_000) = 3_000_000.
        # 10 words -> 10 * 3_000_000 = 30_000_000 -> requires ceiling >= 30 (min rate would only need 10).
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(
                td,
                rates=(3_000_000, 1_000_000, 2_000_000, 4_000_000),
                backend=_SpyBackend(model_id=MODEL_ID),
            )
            try:
                ten_words = " ".join(["token"] * 10)
                payload, _ = _make_bound_infer_payload(
                    fx,
                    messages=[{"role": "user", "content": ten_words}],
                    max_tokens=10,
                    ceiling=15,
                )
                with self.assertRaises(ProviderError) as ctx:
                    fx["service"].handle_infer(payload)
                self.assertEqual(ctx.exception.code, "ceiling_insufficient_for_prompt")
                self.assertEqual(len(calls), 0, "backend must NOT be invoked when max input rate exceeds ceiling")
            finally:
                fx["journal"].close()

        # Case 2: Tiny rates where even max_tokens floors total charge to 0 -> rejected pre-inference.
        with tempfile.TemporaryDirectory() as td:
            fx_zero = _make_provider_stack(
                td,
                rates=(1_000, 1_000, 1_000, 1_000),
                backend=_SpyBackend(model_id=MODEL_ID),
            )
            try:
                payload_zero, _ = _make_bound_infer_payload(
                    fx_zero,
                    messages=[{"role": "user", "content": "hi"}],
                    max_tokens=10,
                    ceiling=10,
                )
                with self.assertRaises(ProviderError) as ctx_zero:
                    fx_zero["service"].handle_infer(payload_zero)
                self.assertEqual(ctx_zero.exception.code, "zero_charge")
                self.assertEqual(len(calls), 0, "backend must NOT be invoked for zero-floor charge")
            finally:
                fx_zero["journal"].close()

    # ------------------------------------------------------------------
    # M-2: Buyer proxy Idempotency-Key deduplication & 409 conflict
    # ------------------------------------------------------------------
    def test_m2_buyer_proxy_idempotency_key_reuses_response_and_rejects_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = _make_provider_stack(td, clock=_MutableClock(int(time.time())), deposit=5_000)
            buyer_wallet = BuyerWallet(
                tmp / "buyer.db",
                fx["buyer_sk"],
                fx["reader_sk"],
                allow_insecure_http=True,
            )
            buyer_wallet.register_channel(
                chain_id=CHAIN_ID,
                contract=CONTRACT_ADDR,
                channel_id=fx["channel"],
                provider_url="http://127.0.0.1:1",
                provider_addr=fx["provider_addr"],
                meter_addr=fx["meter_signer"].address,
                rates=RATES,
                deposit=5_000,
                deadline=fx["terms"].deadline,
                model=MODEL_ID,
            )

            call_jobs: list[str] = []
            fail_first = {"drop_response": False}

            def _spy_caller(provider_url: str, payload: dict[str, Any], *, timeout: float = 30.0) -> dict[str, Any]:
                adapted = dict(payload)
                if "request" in adapted and isinstance(adapted["request"], dict):
                    req_obj = adapted.pop("request")
                    for key in ("model", "messages", "temperature", "cache_salt"):
                        if key in req_obj and key not in adapted:
                            adapted[key] = req_obj[key]
                    adapted.setdefault(
                        "max_tokens",
                        req_obj.get("max_completion_tokens") or req_obj.get("max_tokens") or 16,
                    )
                adapted.setdefault("reader_pk", "0x" + buyer_wallet.reader_public_key.hex())
                call_jobs.append(adapted["voucher"]["job"])
                if fail_first["drop_response"]:
                    fail_first["drop_response"] = False
                    raise RuntimeError("simulated network drop before response")
                return fx["service"].handle_infer(adapted)

            api_key = "idem-test-key"
            proxy = BuyerProxyServer(
                ("127.0.0.1", 0),
                buyer_wallet,
                api_key,
                default_max_tokens=16,
                voucher_ttl=300,
                provider_caller=_spy_caller,
                allow_insecure_http=True,
            )
            proxy.start_background()
            try:
                def _post(body_dict: dict[str, Any], idem_key: str) -> tuple[int, dict[str, str], dict[str, Any]]:
                    req = Request(
                        f"{proxy.base_url}/v1/chat/completions",
                        data=json.dumps(body_dict).encode("utf-8"),
                        headers={
                            "Content-Type": "application/json",
                            "Authorization": f"Bearer {api_key}",
                            "Idempotency-Key": idem_key,
                        },
                        method="POST",
                    )
                    with urlopen(req, timeout=10) as resp:
                        hdrs = {k.lower(): v for k, v in resp.headers.items()}
                        return resp.status, hdrs, json.loads(resp.read().decode("utf-8"))

                body_a = {
                    "model": MODEL_ID,
                    "messages": [{"role": "user", "content": "idempotent prompt alpha"}],
                    "max_completion_tokens": 16,
                    "temperature": 0,
                }
                s1, h1, r1 = _post(body_a, "idem-key-1")
                self.assertEqual(s1, 200)
                cap_after_first = buyer_wallet.channel_capacity(fx["channel"])

                # Exact retry returns cached response without calling provider again or double-charging
                s2, h2, r2 = _post(body_a, "idem-key-1")
                self.assertEqual(s2, 200)
                self.assertEqual(h2["x-timp-job"], h1["x-timp-job"])
                self.assertEqual(r2, r1)
                self.assertEqual(len(call_jobs), 1, "provider must NOT be called twice for delivered Idempotency-Key")
                self.assertEqual(buyer_wallet.channel_capacity(fx["channel"]), cap_after_first)

                # Same Idempotency-Key with different payload MUST return 409 Conflict
                body_conflict = {
                    "model": MODEL_ID,
                    "messages": [{"role": "user", "content": "DIFFERENT PROMPT"}],
                    "max_completion_tokens": 16,
                    "temperature": 0,
                }
                with self.assertRaises(HTTPError) as ctx_409:
                    _post(body_conflict, "idem-key-1")
                self.assertEqual(ctx_409.exception.code, 409)

                # Pending retry after transient network drop reuses the EXACT SAME job_id/voucher
                fail_first["drop_response"] = True
                body_b = {
                    "model": MODEL_ID,
                    "messages": [{"role": "user", "content": "retry after network drop"}],
                    "max_completion_tokens": 16,
                    "temperature": 0,
                }
                with self.assertRaises(HTTPError) as ctx_502:
                    _post(body_b, "idem-key-2")
                self.assertEqual(ctx_502.exception.code, 502)
                cap_after_drop = buyer_wallet.channel_capacity(fx["channel"])

                s3, h3, _ = _post(body_b, "idem-key-2")
                self.assertEqual(s3, 200)
                self.assertEqual(len(call_jobs), 3)
                self.assertEqual(call_jobs[1], call_jobs[2], "retry after drop must reuse original voucher job_id")
                self.assertEqual(h3["x-timp-job"], call_jobs[1])
                self.assertEqual(
                    buyer_wallet.channel_capacity(fx["channel"]),
                    cap_after_drop,
                    "retrying a pending Idempotency-Key must not reserve additional capacity",
                )
            finally:
                proxy.stop()
                buyer_wallet.close()
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M-4: RPC failure does NOT expire live envelopes via wall clock
    # ------------------------------------------------------------------
    def test_m4_rpc_failure_does_not_expire_live_envelopes_via_wall_clock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Chain clock is 1_700_000_000 (2023), well behind real wall clock (2026+)
            fx = _make_provider_stack(td, clock=_MutableClock(1_700_000_000))
            try:
                payload, job_id = _make_bound_infer_payload(
                    fx,
                    ceiling=200,
                    valid_until=1_700_000_600,
                )
                fx["service"].handle_infer(payload)

                # Simulate RPC outage on confirmed_timestamp()
                fx["verifier"].fail_confirmed_timestamp = True

                # Outbox MUST still expose the live envelope (not expire it via time.time())
                outbox = fx["service"].get_outbox()
                self.assertEqual(len(outbox["items"]), 1)
                self.assertEqual(outbox["items"][0]["job"], "0x" + job_id.hex())
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M-5 & M-6: Full ceiling reserved until settlement; chain_id filter
    # ------------------------------------------------------------------
    def test_m5_m6_buyer_keeps_full_ceiling_until_settled_and_reconciles_by_chain_id(self) -> None:
        buyer_sk = SigningKey()
        reader_sk = X25519PrivateKey.generate()
        meter_sk = SigningKey()
        meter_addr = address_from_privkey(meter_sk)
        provider_addr = address_from_privkey(SigningKey())
        now = 1_700_000_000
        ch_a = secrets.token_bytes(32)
        ch_b = secrets.token_bytes(32)

        with tempfile.TemporaryDirectory() as td:
            with BuyerWallet(Path(td) / "buyer.db", buyer_sk, reader_sk, allow_insecure_http=True) as w:
                # Register channel A on chain 31337 and channel B on chain 8453
                w.register_channel(
                    chain_id=31337,
                    contract=CONTRACT_ADDR,
                    channel_id=ch_a,
                    provider_url="http://127.0.0.1:9991",
                    provider_addr=provider_addr,
                    meter_addr=meter_addr,
                    rates=RATES,
                    deposit=1_000,
                    deadline=now + 3600,
                    model=MODEL_ID,
                )
                w.register_channel(
                    chain_id=8453,
                    contract=CONTRACT_ADDR,
                    channel_id=ch_b,
                    provider_url="http://127.0.0.1:9992",
                    provider_addr=provider_addr,
                    meter_addr=meter_addr,
                    rates=RATES,
                    deposit=1_000,
                    deadline=now + 3600,
                    model=MODEL_ID,
                )

                # M-5: Authorize ceiling=400, deliver with actual_charge=21 -> capacity MUST stay 600 until settled
                voucher_a, sig_a = w.authorize_job(ch_a, ceiling=400, valid_until=now + 100)
                self.assertEqual(w.channel_capacity(ch_a), 600)

                sep_a = domain_separator(31337, CONTRACT_ADDR)
                enc, rel = encrypt_delivery(ch_a, voucher_a.job, reader_sk.public_key, b'{"content":"m5"}')
                rcpt = FinalReceipt(
                    job=voucher_a.job,
                    counters=MeterCounts(3, 0, 4, 1),  # actual charge = 21
                    package_hash=keccak(enc),
                    release_hash=keccak(rel),
                )
                env_a = ClaimEnvelope(
                    channel=ch_a,
                    ceiling=400,
                    valid_until=now + 100,
                    voucher_sig=sig_a,
                    receipt=rcpt,
                    witness_sig=sign_receipt(meter_sk, sep_a, ch_a, rcpt),
                    encrypted=enc,
                    release_key=rel,
                )
                _, actual = w.verify_and_decrypt(ch_a, voucher_a, env_a)
                self.assertEqual(actual, 21)
                self.assertEqual(w.get_voucher(ch_a, voucher_a.job).status, "delivered")  # type: ignore[union-attr]
                self.assertEqual(
                    w.channel_capacity(ch_a),
                    600,
                    "M-5: full ceiling (400) must remain reserved after off-chain delivery until on-chain settlement",
                )

                # Once settled, unused headroom (400 - 21 = 379) is released -> capacity becomes 979
                w.mark_settled(ch_a, voucher_a.job, actual_charge=21)
                self.assertEqual(w.channel_capacity(ch_a), 979)

                # M-6: Authorize expired vouchers on BOTH chain 31337 and chain 8453
                v_exp_31337, _ = w.authorize_job(ch_a, ceiling=100, valid_until=now + 50)
                v_exp_8453, _ = w.authorize_job(ch_b, ceiling=100, valid_until=now + 50)

                class _FakePaidFn:
                    def __init__(self, paid: bool) -> None:
                        self.paid = paid

                    def call(self, block_identifier: Any = None) -> bool:
                        return self.paid

                class _FakeContract:
                    class functions:
                        @staticmethod
                        def paidJob(ch: bytes, jb: bytes) -> _FakePaidFn:
                            return _FakePaidFn(jb == voucher_a.job)  # A settled job stays paid.

                class _FakeEth:
                    chain_id = 31337
                    block_number = 200

                    def get_block(self, ident: Any) -> dict[str, Any]:
                        return {"number": 200, "timestamp": now + 500, "hash": b"\x77" * 32}

                    def contract(self, address: str, abi: Any) -> _FakeContract:
                        return _FakeContract()

                class _FakeW3:
                    eth = _FakeEth()

                res = w.reconcile_expired(_FakeW3(), confirmations=0)  # type: ignore[arg-type]
                self.assertEqual(res["expired"], 1)
                self.assertEqual(w.get_voucher(ch_a, v_exp_31337.job).status, "expired")  # type: ignore[union-attr]
                self.assertEqual(
                    w.get_voucher(ch_b, v_exp_8453.job).status,  # type: ignore[union-attr]
                    "pending",
                    "M-6: reconcile_expired on chain 31337 MUST NOT expire vouchers belonging to chain 8453",
                )

    # ------------------------------------------------------------------
    # M-10 & M-11: Upstream model mismatch rejected; empty dstack quote
    # ------------------------------------------------------------------
    def test_m10_upstream_model_mismatch_rejected(self) -> None:
        class _WrongModelHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                body = sse(
                    {
                        "id": "chatcmpl-wrong",
                        "object": "chat.completion",
                        "model": "cheaper-impostor-model",
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": "spoofed"},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                    }
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), _WrongModelHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            host, port = srv.server_address
            backend = OpenAICompatBackend(
                f"http://{host}:{port}",
                upstream_model=MODEL_ID,
            )
            with tempfile.TemporaryDirectory() as td:
                fx = _make_provider_stack(td, backend=backend)
                try:
                    payload, _ = _make_bound_infer_payload(fx, ceiling=1000)
                    with self.assertRaises(ProviderError) as ctx:
                        fx["service"].handle_infer(payload)
                    self.assertEqual(ctx.exception.code, "upstream_model_mismatch")
                    # Reservation released and nothing committed to outbox
                    self.assertEqual(fx["service"].get_outbox()["items"], [])
                    summary = fx["journal"].channel_summary(fx["channel"])
                    assert summary is not None
                    self.assertEqual(summary["reserved_ceiling"], 0)
                finally:
                    fx["journal"].close()
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    def test_m11_empty_dstack_quote_never_reports_hardware_attested(self) -> None:
        class _MockDstackHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if "GetKey" in self.path or "DeriveKey" in self.path:
                    resp = {"key": "0x" + ("11" * 32)}
                else:
                    # Return HTTP 200 with an empty quote string
                    resp = {"quote": "", "event_log": "[]"}
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _UnixHTTPServer(socketserver.UnixStreamServer):
            pass

        with tempfile.TemporaryDirectory() as td:
            sock_path = str(Path(td) / "dstack.sock")
            srv = _UnixHTTPServer(sock_path, _MockDstackHandler)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                signer = DstackTdxSigner(
                    socket_path=sock_path,
                    model_id=MODEL_ID,
                    enable_gpu_attestation=False,
                    timeout=5.0,
                )
                report = signer.attestation_report(b"0123456789abcdef")
                self.assertFalse(report["hardware_attested"])
                self.assertFalse(report["tdx_quote_collected"])
                self.assertEqual(report["verification_status"], "missing_or_invalid_quote")
                self.assertIsNone(report["tdx_quote"])
                self.assertEqual(report["tdx_quote_bytes"], 0)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)

    # ------------------------------------------------------------------
    # M-14: Keeper per-origin bearer token isolation & redirect safety
    # ------------------------------------------------------------------
    def test_m14_keeper_scopes_bearer_tokens_per_origin_and_blocks_cross_origin_redirect(self) -> None:
        seen_a: list[str | None] = []
        seen_b: list[str | None] = []
        redirect_target: dict[str, str] = {"url": ""}

        class _ProviderAHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                seen_a.append(self.headers.get("Authorization"))
                if redirect_target["url"]:
                    self.send_response(302)
                    self.send_header("Location", redirect_target["url"])
                    self.end_headers()
                    return
                body = b'{"items": []}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _ProviderBHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                seen_b.append(self.headers.get("Authorization"))
                body = b'{"items": []}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv_a = HTTPServer(("127.0.0.1", 0), _ProviderAHandler)
        srv_b = HTTPServer(("127.0.0.1", 0), _ProviderBHandler)
        ta = threading.Thread(target=srv_a.serve_forever, daemon=True)
        tb = threading.Thread(target=srv_b.serve_forever, daemon=True)
        ta.start()
        tb.start()
        try:
            url_a = f"http://127.0.0.1:{srv_a.server_address[1]}"
            url_b = f"http://127.0.0.1:{srv_b.server_address[1]}"
            dummy_sender = address_from_privkey(SigningKey())

            class _DummyW3:
                class eth:
                    accounts = [dummy_sender]

            class _DummyContract:
                address = CONTRACT_ADDR

            # Shared auth_headers across 2 distinct origins MUST be rejected
            with self.assertRaises(ValueError):
                KeeperService(
                    _DummyW3(),  # type: ignore[arg-type]
                    _DummyContract(),  # type: ignore[arg-type]
                    sender=dummy_sender,
                    provider_urls=[url_a, url_b],
                    auth_headers={"Authorization": "Bearer shared-token"},
                )

            keeper = KeeperService(
                _DummyW3(),  # type: ignore[arg-type]
                _DummyContract(),  # type: ignore[arg-type]
                sender=dummy_sender,
                provider_urls=[url_a, url_b],
                origin_auth_headers={
                    url_a: {"Authorization": "Bearer secret-provider-A"},
                    url_b: {"Authorization": "Bearer secret-provider-B"},
                },
                allow_any_origin_identity=True,
            )
            self.assertEqual(keeper.poll_outbox(url_a), [])
            self.assertEqual(keeper.poll_outbox(url_b), [])
            self.assertEqual(seen_a, ["Bearer secret-provider-A"])
            self.assertEqual(seen_b, ["Bearer secret-provider-B"])

            # Cross-origin redirect from A -> B MUST be blocked and NEVER leak A's bearer token to B
            redirect_target["url"] = f"{url_b}/v1/outbox"
            with self.assertRaises(Exception):
                keeper.poll_outbox(url_a)
            self.assertEqual(seen_b, ["Bearer secret-provider-B"], "Provider A's token leaked on redirect to B!")
        finally:
            srv_a.shutdown()
            srv_a.server_close()
            srv_b.shutdown()
            srv_b.server_close()
            ta.join(timeout=5)
            tb.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
