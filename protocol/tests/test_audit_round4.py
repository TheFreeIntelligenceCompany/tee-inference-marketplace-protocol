"""Regression tests for Round 3 Daybreak Blue audit fixes (Round 4).

Covers all targeted Round 4 findings:
- H-1: Provider expiry uses the exact same verified anchor for timestamp and spend
       (never mixes cached timestamp with an older or reorged anchor).
- H-2: `verify_dcap_tdx_attestation` rejects empty/missing `expected_measurements`;
       `BuyerWallet` / `BuyerProxyServer` refuses to reuse legacy/dev pins when
       `allow_unverified_dev_attestation=False`.
- R3-M1: `reconcile_expired`, `resume_open_intents`, and `RecoveryReader` reject
         an RPC whose `eth_chainId` does not match `expected_chain_id`.
- R3-M2: Outbox read bounds expired-channel RPC verification per call and chunks
         SQL `IN (...)` queries cleanly beyond SQLite's bind chunk size.
- R3-M3: Keeper does NOT call `paidJob` RPC for locally-invalid envelopes
         (bad package hash or bad signature).
- M-1: Payable short request under default rates `(1000, 250, 3000, 3000)` is
       admitted (not falsely rejected by lower-bound check).
- M-7: Reorged `settled_pending_amount` row can transition to `expired` via
       `mark_expired` and `reconcile_expired`.
- M-8: `resume_open_intents` promotes a channel funded via same-nonce replacement
       instead of abandoning it, and checks confirmed nonce rather than `latest`.
- M-13: `InvalidOrPaidJob` is NOT permanently persisted to quarantine.
- M-16: Slow-progress HTTP client sending 1 byte per interval hits total HTTP-stage
        deadline and is disconnected.
- M-18: Oversized/trimmed quarantine file on startup marks dirty and trims cleanly
        on disk.
- M-20: Learned adaptive page size persists across `settle_once()` cycles.
"""

from __future__ import annotations

import json
import secrets
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey
from web3.exceptions import ContractLogicError, TransactionNotFound

from timp.buyer import (
    BuyerProxyServer,
    BuyerWallet,
    verify_dcap_tdx_attestation,
)
from timp.enclave import LocalDevSigner
from timp.keeper import (
    INVALID_OR_PAID_JOB_SELECTOR,
    MAX_QUARANTINE_FILE_BYTES,
    KeeperService,
    _canonical_origin,
)
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    ChannelVerifier,
    DeterministicDevBackend,
    InferenceBackend,
    InferenceResult,
    ProviderConfig,
    ProviderError,
    ProviderServer,
    ProviderService,
    Web3ChannelVerifier,
)
from timp.recovery import RecoveryReader
from timp.wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    canonical_request_job_id,
    channel_id as compute_channel_id,
    domain_separator,
    envelope_to_dict,
    sign_receipt,
    sign_voucher,
    voucher_to_dict,
)

CHAIN_ID = 31337
CONTRACT_ADDR = "0x" + "44" * 20
TOKEN_ADDR = "0x" + "55" * 20
MODEL_ID = "timp-round4-model"
RATES = (1_000_000, 500_000, 2_000_000, 2_000_000)
DEFAULT_PUBLISHED_RATES = (1_000, 250, 3_000, 3_000)


class _MutableClock:
    def __init__(self, initial: int) -> None:
        self.now = initial

    def __call__(self) -> int:
        return self.now


class _AnchorControllableVerifier(ChannelVerifier):
    """Test verifier with explicit control over confirmed_anchor() and read_channel_spent_at_anchor()."""

    def __init__(self, clock: _MutableClock) -> None:
        self.clock = clock
        self.channels: dict[bytes, ChannelState] = {}
        self.paid_jobs: set[tuple[bytes, bytes]] = set()
        self.anchor_block = 100
        self.anchor_hash = b"\xaa" * 32
        self.fail_anchor = False
        self.spent_calls: list[tuple[bytes, int, str | None]] = []
        self.spent_error: Exception | None = None
        self.spent_override: dict[bytes, int] = {}

    def register(self, state: ChannelState) -> None:
        self.channels[state.channel] = state

    def verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        st = self.channels[channel]
        return ChannelState(
            channel=st.channel,
            terms=st.terms,
            buyer=st.buyer,
            deposited=st.deposited,
            spent=st.spent,
            closed=st.closed,
            paid_job=(channel, job) in self.paid_jobs,
            chain_timestamp=self.clock(),
            anchor_block_number=self.anchor_block,
            anchor_block_hash=self.anchor_hash,
        )

    def is_job_paid(self, channel: bytes, job: bytes) -> bool:
        return (channel, job) in self.paid_jobs

    def current_timestamp(self) -> int:
        return self.clock()

    def confirmed_timestamp(self) -> int:
        if self.fail_anchor:
            raise ConnectionError("simulated RPC outage")
        return self.clock()

    def confirmed_anchor(self) -> tuple[int, int, str | None]:
        if self.fail_anchor:
            raise ConnectionError("simulated RPC outage")
        return (self.clock(), self.anchor_block, "0x" + self.anchor_hash.hex())

    def read_channel_spent_at_anchor(
        self,
        channel: bytes,
        anchor_block_number: int,
        anchor_block_hash: str | None,
    ) -> int:
        self.spent_calls.append((channel, anchor_block_number, anchor_block_hash))
        if self.spent_error is not None:
            raise self.spent_error
        if channel in self.spent_override:
            return self.spent_override[channel]
        return int(self.channels[channel].spent)


def _make_provider_stack(
    td: str,
    *,
    clock: _MutableClock | None = None,
    backend: InferenceBackend | None = None,
    deposit: int = 10_000,
    rates: tuple[int, int, int, int] = RATES,
    min_margin_seconds: int = 30,
    outbox_token: str | None = "round4-outbox-token",
    verifier: _AnchorControllableVerifier | None = None,
    max_expiry_channels_per_poll: int = 8,
    max_expiry_elapsed_sec: float = 0.5,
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
        auth_mode=AUTH_EOA_ONLY,
    )
    ch_id = secrets.token_bytes(32)
    ver = verifier or _AnchorControllableVerifier(clk)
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
            max_expiry_channels_per_poll=max_expiry_channels_per_poll,
            max_expiry_elapsed_sec=max_expiry_elapsed_sec,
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
        "outbox_token": outbox_token,
    }


def _make_bound_infer_payload(
    fx: dict[str, Any],
    *,
    messages: list[dict[str, Any]] | None = None,
    max_tokens: int = 16,
    ceiling: int = 200,
    valid_until: int | None = None,
) -> tuple[dict[str, Any], JobVoucher]:
    clk: _MutableClock = fx["clock"]
    msgs = messages or [{"role": "user", "content": "hi"}]
    req_salt = secrets.token_bytes(32)
    job = canonical_request_job_id(
        req_salt,
        model=MODEL_ID,
        messages=msgs,
        max_tokens=max_tokens,
    )
    voucher = JobVoucher(
        channel=fx["channel"],
        job=job,
        ceiling=ceiling,
        valid_until=valid_until if valid_until is not None else clk() + 600,
    )
    sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
    vsig = sign_voucher(fx["buyer_sk"], sep, voucher)
    payload = {
        "channel": "0x" + fx["channel"].hex(),
        "request_salt": "0x" + req_salt.hex(),
        "reader_pk": "0x" + bytes(fx["reader_sk"].public_key).hex(),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": "0x" + vsig.hex(),
        "model": MODEL_ID,
        "messages": msgs,
        "max_tokens": max_tokens,
    }
    return payload, voucher


def _make_signed_envelope(
    *,
    buyer_sk: SigningKey,
    meter_sk: SigningKey,
    channel: bytes,
    sep: bytes,
    job: bytes | None = None,
    ceiling: int = 100,
    valid_until: int = 1_900_000_000,
    encrypted: bytes | None = None,
    corrupt_encrypted: bool = False,
    wrong_meter_sk: SigningKey | None = None,
) -> ClaimEnvelope:
    jb = job or secrets.token_bytes(32)
    release_key = secrets.token_bytes(32)
    enc = encrypted if encrypted is not None else (b"\x42" * 256)
    voucher = JobVoucher(channel=channel, job=jb, ceiling=ceiling, valid_until=valid_until)
    vsig = sign_voucher(buyer_sk, sep, voucher)
    receipt = FinalReceipt(
        job=jb,
        counters=MeterCounts(uncached=10, cached=0, visible=5, reasoning=0),
        package_hash=keccak(enc),
        release_hash=keccak(release_key),
    )
    msig = sign_receipt(wrong_meter_sk or meter_sk, sep, channel, receipt)
    final_enc = (bytes([enc[0] ^ 0xFF]) + enc[1:]) if corrupt_encrypted else enc
    return ClaimEnvelope(
        channel=channel,
        ceiling=ceiling,
        valid_until=valid_until,
        voucher_sig=vsig,
        receipt=receipt,
        witness_sig=msig,
        encrypted=final_enc,
        release_key=release_key,
    )


class TestAuditRound4Regressions(unittest.TestCase):
    # ------------------------------------------------------------------
    # H-1: Single verified anchor for expiry timestamp and spend floor
    # ------------------------------------------------------------------
    def test_h1_expiry_uses_single_verified_anchor_and_never_mixes_cached_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clk = _MutableClock(1_700_000_000)
            fx = _make_provider_stack(td, clock=clk, deposit=100, min_margin_seconds=10)
            journal: AdmissionJournal = fx["journal"]
            service: ProviderService = fx["service"]
            verifier: _AnchorControllableVerifier = fx["verifier"]
            ch: bytes = fx["channel"]
            try:
                # 1. Warm up confirmed_anchor at t=1_700_001_000 (later timestamp)
                clk.now = 1_700_001_000
                service.get_outbox(limit=10)

                # Reserve a job whose valid_until = 1_700_000_500 (would look expired under old cached t=1_700_001_000)
                clk.now = 1_700_000_100
                job_id = secrets.token_bytes(32)
                journal.reserve(
                    channel=ch,
                    job=job_id,
                    buyer=fx["buyer_addr"],
                    terms=fx["terms"],
                    confirmed_deposit=100,
                    confirmed_spent=0,
                    ceiling=60,
                    valid_until=1_700_000_500,
                    now=clk(),
                )
                # Simulate RPC failure: get_outbox MUST NOT fall back to the earlier t=1_700_001_000
                verifier.fail_anchor = True
                service.get_outbox(limit=10)
                summary = journal.channel_summary(ch)
                assert summary is not None
                self.assertEqual(
                    summary["reserved_ceiling"],
                    60,
                    "H-1: failed anchor read must NOT use a cached timestamp to retire jobs",
                )

                # 2. Now advance clock past valid_until, but simulate reorg_detected during spend read at anchor
                verifier.fail_anchor = False
                clk.now = 1_700_000_600
                verifier.anchor_block = 105
                verifier.anchor_hash = b"\xcc" * 32
                verifier.spent_error = ProviderError(
                    503, "reorg_detected", "anchor block hash changed during confirmed expiry spend read"
                )
                service.get_outbox(limit=10)
                summary = journal.channel_summary(ch)
                assert summary is not None
                self.assertEqual(
                    summary["reserved_ceiling"],
                    60,
                    "H-1: reorg_detected during anchor spend read must abort retirement",
                )

                # 3. Clear reorg error and return spent=40 at exact same anchor (105, 0xcc..): retires cleanly!
                verifier.spent_error = None
                verifier.spent_override[ch] = 40
                verifier.spent_calls.clear()
                service.get_outbox(limit=10)
                summary = journal.channel_summary(ch)
                assert summary is not None
                self.assertEqual(summary["reserved_ceiling"], 0)
                self.assertEqual(len(verifier.spent_calls), 1)
                self.assertEqual(verifier.spent_calls[0], (ch, 105, "0x" + ("cc" * 32)))
                row = journal.db.execute(
                    "SELECT confirmed_spent, confirmed_block, confirmed_block_hash FROM channels WHERE channel = ?",
                    (ch,),
                ).fetchone()
                self.assertEqual(int(row["confirmed_spent"]), 40)
                self.assertEqual(int(row["confirmed_block"]), 105)
                self.assertEqual(row["confirmed_block_hash"], "0x" + ("cc" * 32))
            finally:
                journal.close()

    def test_h1_web3_verifier_read_channel_spent_at_anchor_detects_reorg(self) -> None:
        ch = secrets.token_bytes(32)
        buyer_addr = address_from_privkey(SigningKey())
        orig_hash = b"\x11" * 32
        reorg_hash = b"\x22" * 32

        class _FakeBlock:
            def __init__(self, h: bytes) -> None:
                self.hash = h

        class _FakeStateFn:
            def call(self, block_identifier: Any = None) -> tuple[Any, ...]:
                assert block_identifier == 105
                return ((), buyer_addr, 1000, 250, False)

        class _FakeContract:
            class functions:
                @staticmethod
                def state(channel: bytes) -> _FakeStateFn:
                    return _FakeStateFn()

        class _FakeEth:
            def __init__(self) -> None:
                self.block_hash = reorg_hash

            def contract(self, address: str, abi: Any) -> _FakeContract:
                return _FakeContract()

            def get_block(self, ident: Any) -> _FakeBlock:
                return _FakeBlock(self.block_hash)

        class _FakeW3:
            def __init__(self) -> None:
                self.eth = _FakeEth()

        w3 = _FakeW3()
        verifier = Web3ChannelVerifier(w3, CONTRACT_ADDR, confirmations=2)
        with self.assertRaises(ProviderError) as ctx:
            verifier.read_channel_spent_at_anchor(ch, 105, "0x" + orig_hash.hex())
        self.assertEqual(ctx.exception.code, "reorg_detected")

        # When block hash matches, returns exact spent at anchor_block
        w3.eth.block_hash = orig_hash
        self.assertEqual(verifier.read_channel_spent_at_anchor(ch, 105, "0x" + orig_hash.hex()), 250)

    # ------------------------------------------------------------------
    # H-2: Mandatory expected_measurements & pin provenance enforcement
    # ------------------------------------------------------------------
    def test_h2_dcap_verifier_rejects_missing_or_empty_expected_measurements(self) -> None:
        meter_addr = address_from_privkey(SigningKey())
        nonce = secrets.token_bytes(32)
        spki_hex = "0x" + ("ab" * 32)
        dummy_report = {
            "mode": "dstack-tdx",
            "meter_address": meter_addr,
            "tls_pubkey_sha256": spki_hex,
            "tdx_quote": "0x" + ("00" * 600),
        }
        for bad_policy in (None, {}, {"mrtd": []}, {"rtmr3": ["  "]}, set(), []):
            with self.assertRaises(ValueError) as ctx:
                verify_dcap_tdx_attestation(
                    dummy_report,
                    nonce,
                    meter_addr,
                    spki_hex,
                    expected_measurements=bad_policy,  # type: ignore[arg-type]
                )
            self.assertIn("expected_measurements", str(ctx.exception))

    def test_h2_buyer_wallet_rejects_reusing_legacy_or_dev_pins_in_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            infer_called = False

            class _SpyBackend(DeterministicDevBackend):
                def generate(self, **kwargs: Any) -> InferenceResult:
                    nonlocal infer_called
                    infer_called = True
                    return super().generate(**kwargs)

            fx = _make_provider_stack(td, deposit=5_000, backend=_SpyBackend(model_id=MODEL_ID))
            server = ProviderServer(("127.0.0.1", 0), fx["service"], tls_enabled=True)
            t_prov = threading.Thread(target=server.serve_forever, daemon=True)
            t_prov.start()
            try:
                assert server.tls_pubkey_sha256 is not None
                wallet = BuyerWallet(
                    tmp / "buyer.db",
                    fx["buyer_sk"],
                    fx["reader_sk"],
                    allow_unverified_dev_attestation=False,
                )
                try:
                    # Register channel with pre-existing TLS SPKI -> persisted as 'legacy_unverified'
                    wallet.register_channel(
                        chain_id=CHAIN_ID,
                        contract=CONTRACT_ADDR,
                        channel_id=fx["channel"],
                        provider_url=server.base_url,
                        provider_addr=fx["provider_addr"],
                        meter_addr=fx["meter_signer"].address,
                        rates=RATES,
                        deposit=5_000,
                        deadline=fx["terms"].deadline,
                        model=MODEL_ID,
                        tls_spki_sha256=server.tls_pubkey_sha256,
                    )
                    self.assertEqual(
                        wallet.get_pin_appraisal_mode(server.base_url, fx["meter_signer"].address),
                        "legacy_unverified",
                    )
                    self.assertIsNone(
                        wallet.get_pinned_spki(
                            server.base_url, fx["meter_signer"].address, require_verified=True
                        )
                    )

                    # Even after dev-mode enrollment, appraisal_mode is 'dev_unverified', not 'verified_dcap'
                    wallet.enroll_provider_tls_pin(
                        server.base_url,
                        expected_meter_addr=fx["meter_signer"].address,
                        timeout=5.0,
                        allow_unverified_dev_attestation=True,
                    )
                    self.assertEqual(
                        wallet.get_pin_appraisal_mode(server.base_url, fx["meter_signer"].address),
                        "dev_unverified",
                    )
                    self.assertIsNone(
                        wallet.get_pinned_spki(
                            server.base_url, fx["meter_signer"].address, require_verified=True
                        )
                    )

                    # Strict BuyerProxyServer (allow_unverified_dev_attestation=False, no verifier)
                    # MUST NOT reuse the dev_unverified pin — must force re-appraisal and fail closed!
                    proxy_api_key = "h2-strict-test-key"
                    proxy = BuyerProxyServer(
                        ("127.0.0.1", 0),
                        wallet,
                        proxy_api_key,
                        allow_unverified_dev_attestation=False,
                        attestation_verifier=None,
                    )
                    t_proxy = threading.Thread(target=proxy.serve_forever, daemon=True)
                    t_proxy.start()
                    try:
                        req_body = json.dumps(
                            {
                                "model": MODEL_ID,
                                "messages": [{"role": "user", "content": "secret prompt"}],
                                "max_tokens": 16,
                            }
                        ).encode("utf-8")
                        req = Request(
                            f"{proxy.base_url}/v1/chat/completions",
                            data=req_body,
                            headers={
                                "Content-Type": "application/json",
                                "Authorization": f"Bearer {proxy_api_key}",
                                "Idempotency-Key": "h2-strict-pin-test",
                            },
                            method="POST",
                        )
                        with self.assertRaises(HTTPError) as ctx_http:
                            urlopen(req, timeout=5.0)
                        self.assertGreaterEqual(ctx_http.exception.code, 400)
                        self.assertFalse(
                            infer_called,
                            "H-2: provider /v1/infer must NEVER be called with an unverified legacy/dev pin in strict mode",
                        )
                    finally:
                        proxy.shutdown()
                        proxy.server_close()
                        t_proxy.join(timeout=5)
                finally:
                    wallet.close()
            finally:
                server.shutdown()
                server.server_close()
                t_prov.join(timeout=5)
                fx["journal"].close()

    # ------------------------------------------------------------------
    # R3-M1: Multi-chain reconciliation rejects mismatched eth_chainId
    # ------------------------------------------------------------------
    def test_r3_m1_reconcile_and_recovery_reject_rpc_chain_id_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            now = int(time.time())
            buyer_sk = SigningKey()
            reader_sk = X25519PrivateKey.generate()
            provider_addr = address_from_privkey(SigningKey())
            meter_addr = address_from_privkey(SigningKey())
            ch_8453 = secrets.token_bytes(32)

            wallet = BuyerWallet(tmp / "buyer.db", buyer_sk, reader_sk, allow_insecure_http=True)
            try:
                wallet.register_channel(
                    chain_id=8453,
                    contract=CONTRACT_ADDR,
                    channel_id=ch_8453,
                    provider_url="http://127.0.0.1:9999",
                    provider_addr=provider_addr,
                    meter_addr=meter_addr,
                    rates=RATES,
                    deposit=1_000,
                    deadline=now + 3600,
                    model=MODEL_ID,
                )
                v_8453, _ = wallet.authorize_job(ch_8453, ceiling=100, valid_until=now + 60)

                class _SpoofedChain8453W3:
                    class eth:
                        chain_id = 8453
                        block_number = 500

                        @staticmethod
                        def get_block(ident: Any) -> dict[str, Any]:
                            return {"number": 500, "timestamp": now + 1000, "hash": b"\x99" * 32}

                        @staticmethod
                        def contract(address: str, abi: Any) -> Any:
                            class _C:
                                class functions:
                                    @staticmethod
                                    def paidJob(ch: bytes, jb: bytes) -> Any:
                                        class _F:
                                            @staticmethod
                                            def call(block_identifier: Any = None) -> bool:
                                                return False

                                        return _F()

                            return _C()

                spoofed_w3 = _SpoofedChain8453W3()

                # 1. Direct reconcile_expired with expected_chain_id=31337 MUST fail closed
                with self.assertRaises(ValueError) as ctx_rec:
                    wallet.reconcile_expired(spoofed_w3, expected_chain_id=31337, confirmations=0)  # type: ignore[arg-type]
                self.assertIn("rpc_chain_id_mismatch", str(ctx_rec.exception))

                # 2. Direct resume_open_intents with expected_chain_id=31337 MUST fail closed
                with self.assertRaises(ValueError) as ctx_res:
                    wallet.resume_open_intents(spoofed_w3, expected_chain_id=31337, confirmations=0)  # type: ignore[arg-type]
                self.assertIn("rpc_chain_id_mismatch", str(ctx_res.exception))

                # 3. RecoveryReader with expected_chain_id=31337 MUST fail closed
                with self.assertRaises(ValueError) as ctx_rr:
                    RecoveryReader(
                        spoofed_w3,  # type: ignore[arg-type]
                        CONTRACT_ADDR,
                        expected_chain_id=31337,
                        verify_domain=False,
                    )
                self.assertIn("rpc_chain_id_mismatch", str(ctx_rr.exception))

                # 4. BuyerProxyServer with rpc_by_chain={31337: spoofed_w3} MUST NOT touch chain 8453 vouchers
                proxy = BuyerProxyServer(
                    ("127.0.0.1", 0),
                    wallet,
                    "r3-m1-test-key",
                    rpc_by_chain={31337: spoofed_w3},  # type: ignore[dict-item]
                    reconcile_confirmations=0,
                    allow_insecure_http=True,
                )
                try:
                    with self.assertRaises(ValueError) as ctx_proxy:
                        proxy.reconcile_once()
                    self.assertIn("rpc_chain_id_mismatch", str(ctx_proxy.exception))
                    v_rec = wallet.get_voucher(ch_8453, v_8453.job)
                    assert v_rec is not None
                    self.assertEqual(
                        v_rec.status,
                        "pending",
                        "R3-M1: spoofed chain-31337 RPC claiming chain 8453 must NOT expire chain 8453 vouchers",
                    )
                finally:
                    proxy.server_close()
            finally:
                wallet.close()

    # ------------------------------------------------------------------
    # R3-M2: Bounded expiry verification per outbox read & SQL IN chunking
    # ------------------------------------------------------------------
    def test_r3_m2_outbox_bounds_expiry_rpc_calls_and_chunks_sql_in_queries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clk = _MutableClock(1_700_000_000)
            fx = _make_provider_stack(
                td,
                clock=clk,
                deposit=1_000,
                max_expiry_channels_per_poll=4,
                max_expiry_elapsed_sec=5.0,
            )
            journal: AdmissionJournal = fx["journal"]
            service: ProviderService = fx["service"]
            verifier: _AnchorControllableVerifier = fx["verifier"]
            try:
                # 1. Create 12 distinct channels each with an expired job
                channels_12: list[bytes] = []
                for idx in range(12):
                    ch_i = secrets.token_bytes(32)
                    channels_12.append(ch_i)
                    verifier.register(
                        ChannelState(
                            channel=ch_i,
                            terms=fx["terms"],
                            buyer=fx["buyer_addr"],
                            deposited=1_000,
                            spent=0,
                            closed=False,
                            paid_job=False,
                            chain_timestamp=clk(),
                            anchor_block_number=verifier.anchor_block,
                            anchor_block_hash=verifier.anchor_hash,
                        )
                    )
                    journal.reserve(
                        channel=ch_i,
                        job=secrets.token_bytes(32),
                        buyer=fx["buyer_addr"],
                        terms=fx["terms"],
                        confirmed_deposit=1_000,
                        confirmed_spent=0,
                        ceiling=50,
                        valid_until=clk() + 10 + idx,
                        now=clk(),
                    )

                # Advance clock past all 12 valid_until timestamps
                clk.now += 100
                verifier.spent_calls.clear()

                # First outbox read MUST verify at most max_expiry_channels_per_poll (4) channels
                service.get_outbox(limit=10)
                self.assertEqual(len(verifier.spent_calls), 4)
                self.assertEqual(len(journal.channels_with_expirable_jobs(clk())), 8)

                # Two more outbox reads drain the remaining 8 (4 + 4) cleanly
                service.get_outbox(limit=10)
                self.assertEqual(len(verifier.spent_calls), 8)
                service.get_outbox(limit=10)
                self.assertEqual(len(verifier.spent_calls), 12)
                self.assertEqual(len(journal.channels_with_expirable_jobs(clk())), 0)

                # 2. SQL IN (...) chunking: retire 65 channels (> _SQL_IN_CHUNK_SIZE=50) in one call
                channels_65: list[bytes] = []
                for _ in range(65):
                    ch_k = secrets.token_bytes(32)
                    channels_65.append(ch_k)
                    journal.reserve(
                        channel=ch_k,
                        job=secrets.token_bytes(32),
                        buyer=fx["buyer_addr"],
                        terms=fx["terms"],
                        confirmed_deposit=1_000,
                        confirmed_spent=0,
                        ceiling=25,
                        valid_until=clk() + 10,
                        now=clk(),
                    )
                clk.now += 50
                retired = journal.retire_expired(clk(), channels=channels_65)
                self.assertEqual(retired, 65)
                self.assertEqual(len(journal.channels_with_expirable_jobs(clk())), 0)
            finally:
                journal.close()

    # ------------------------------------------------------------------
    # R3-M3: Keeper does NOT call paidJob RPC for locally-invalid envelopes
    # ------------------------------------------------------------------
    def test_r3_m3_keeper_skips_paid_job_rpc_for_locally_invalid_envelopes(self) -> None:
        buyer_sk = SigningKey()
        buyer_addr = address_from_privkey(buyer_sk)
        meter_sk = SigningKey()
        meter_addr = address_from_privkey(meter_sk)
        wrong_meter_sk = SigningKey()
        provider_addr = address_from_privkey(SigningKey())
        keeper_sender = address_from_privkey(SigningKey())
        ch = secrets.token_bytes(32)
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)

        bad_pkg_env = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=meter_sk,
            channel=ch,
            sep=sep,
            corrupt_encrypted=True,
        )
        bad_sig_env = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=meter_sk,
            channel=ch,
            sep=sep,
            wrong_meter_sk=wrong_meter_sk,
        )

        paid_job_calls = 0

        class _CountingContract:
            address = CONTRACT_ADDR

            class functions:
                @staticmethod
                def domainSeparator() -> Any:
                    class _F:
                        @staticmethod
                        def call() -> bytes:
                            return sep

                    return _F()

                @staticmethod
                def state(channel: bytes) -> Any:
                    class _F:
                        @staticmethod
                        def call() -> tuple[Any, ...]:
                            terms_tuple = (
                                provider_addr,
                                meter_addr,
                                b"\x11" * 32,
                                2_000_000_000,
                                RATES,
                                AUTH_EOA_ONLY,
                            )
                            return (terms_tuple, buyer_addr, 10_000, 0, False)

                    return _F()

                @staticmethod
                def paidJob(channel: bytes, job: bytes) -> Any:
                    class _F:
                        @staticmethod
                        def call(block_identifier: Any = None) -> bool:
                            nonlocal paid_job_calls
                            paid_job_calls += 1
                            return False

                    return _F()

        class _FakeW3:
            class eth:
                accounts = [keeper_sender]
                chain_id = CHAIN_ID
                block_number = 200
                gas_price = 1_000_000_000

                @staticmethod
                def get_balance(addr: str) -> int:
                    return 10**18

                @staticmethod
                def get_block(ident: Any) -> dict[str, Any]:
                    return {"number": 200, "timestamp": 1_700_000_000, "hash": b"\xaa" * 32}

        keeper = KeeperService(
            _FakeW3(),  # type: ignore[arg-type]
            _CountingContract(),  # type: ignore[arg-type]
            sender=keeper_sender,
            confirmations=0,
            allow_any_origin_identity=True,
        )
        report = keeper.settle_once(envelopes=[bad_pkg_env, bad_sig_env])
        self.assertEqual(
            paid_job_calls,
            0,
            "R3-M3: paidJob RPC must NEVER be called for locally-invalid envelopes",
        )
        reasons = [s.reason for s in report.skipped]
        self.assertIn("local_invalid:package_hash", reasons)
        self.assertIn("local_invalid:invalid_receipt_sig", reasons)

    # ------------------------------------------------------------------
    # M-1: Payable short request under default rates is admitted
    # ------------------------------------------------------------------
    def test_m1_payable_short_request_under_default_rates_is_admitted(self) -> None:
        class _ShortPayableBackend(InferenceBackend):
            def generate(self, req: Any) -> InferenceResult:
                # 1 uncached input token + 400 visible output tokens at (1000, 250, 3000, 3000):
                # (1*1000 + 400*3000) // 1_000_000 = 1_201_000 // 1_000_000 = 1 (>= 1, payable!)
                return InferenceResult(
                    content="payable response text",
                    counts=MeterCounts(uncached=1, cached=0, visible=400, reasoning=0),
                    finish_reason="stop",
                    model=MODEL_ID,
                )

        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(
                td,
                rates=DEFAULT_PUBLISHED_RATES,
                backend=_ShortPayableBackend(),
                deposit=100,
            )
            try:
                # Under old lower-bound check: (1*250 + 1*3000) // 1_000_000 == 0 -> falsely rejected!
                # Under Round 4 fix: max_possible_charge with max_tokens=500 is (1*1000 + 500*3000)//1e6 = 1 > 0 -> admitted!
                payload, _ = _make_bound_infer_payload(
                    fx,
                    messages=[{"role": "user", "content": "hi"}],
                    max_tokens=500,
                    ceiling=10,
                )
                resp = fx["service"].handle_infer(payload)
                self.assertEqual(resp["charge"], 1)
                self.assertIn("envelope", resp)
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M-7: Reorged settled_pending_amount row transitions to expired
    # ------------------------------------------------------------------
    def test_m7_reorged_settled_pending_amount_transitions_to_expired(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            now = int(time.time())
            buyer_sk = SigningKey()
            reader_sk = X25519PrivateKey.generate()
            ch_id = secrets.token_bytes(32)

            wallet = BuyerWallet(tmp / "buyer.db", buyer_sk, reader_sk, allow_insecure_http=True)
            try:
                wallet.register_channel(
                    chain_id=CHAIN_ID,
                    contract=CONTRACT_ADDR,
                    channel_id=ch_id,
                    provider_url="http://127.0.0.1:8080",
                    provider_addr=address_from_privkey(SigningKey()),
                    meter_addr=address_from_privkey(SigningKey()),
                    rates=RATES,
                    deposit=1_000,
                    deadline=now + 3600,
                    model=MODEL_ID,
                )
                # Case 1: direct mark_expired on settled_pending_amount
                v1, _ = wallet.authorize_job(ch_id, ceiling=300, valid_until=now + 60)
                wallet.mark_settled_pending_amount(ch_id, v1.job)
                self.assertEqual(wallet.channel_capacity(ch_id), 700)
                wallet.mark_expired(ch_id, v1.job, now=now + 65)
                v1_rec = wallet.get_voucher(ch_id, v1.job)
                assert v1_rec is not None
                self.assertEqual(v1_rec.status, "expired")
                self.assertEqual(wallet.channel_capacity(ch_id), 1_000)

                # Case 2: reconcile_expired transitions reorged settled_pending_amount -> expired
                v2, _ = wallet.authorize_job(ch_id, ceiling=400, valid_until=now + 60)
                wallet.mark_settled_pending_amount(ch_id, v2.job)
                self.assertEqual(wallet.channel_capacity(ch_id), 600)

                class _ReorgedUnpaidW3:
                    class eth:
                        chain_id = CHAIN_ID
                        block_number = 250

                        @staticmethod
                        def get_block(ident: Any) -> dict[str, Any]:
                            return {"number": 250, "timestamp": now + 120, "hash": b"\x88" * 32}

                        @staticmethod
                        def contract(address: str, abi: Any) -> Any:
                            class _C:
                                class functions:
                                    @staticmethod
                                    def paidJob(ch: bytes, jb: bytes) -> Any:
                                        class _F:
                                            @staticmethod
                                            def call(block_identifier: Any = None) -> bool:
                                                return False

                                        return _F()

                            return _C()

                with mock.patch("time.time", return_value=now + 120):  # The local clock has to agree.
                    res = wallet.reconcile_expired(
                        _ReorgedUnpaidW3(),  # type: ignore[arg-type]
                        expected_chain_id=CHAIN_ID,
                        confirmations=0,
                    )
                self.assertEqual(res["expired"], 1)
                v2_rec = wallet.get_voucher(ch_id, v2.job)
                assert v2_rec is not None
                self.assertEqual(v2_rec.status, "expired")
                self.assertEqual(wallet.channel_capacity(ch_id), 1_000)
            finally:
                wallet.close()

    # ------------------------------------------------------------------
    # M-8: resume_open_intents promotes same-nonce replacement & checks confirmed nonce
    # ------------------------------------------------------------------
    def test_m8_resume_open_intents_promotes_replacement_and_checks_confirmed_nonce(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            now = int(time.time())
            buyer_sk = SigningKey()
            buyer_addr = address_from_privkey(buyer_sk)
            reader_sk = X25519PrivateKey.generate()
            provider_addr = address_from_privkey(SigningKey())
            meter_addr = address_from_privkey(SigningKey())

            terms = ChannelTerms(
                provider=provider_addr,
                meter=meter_addr,
                reader=bytes(reader_sk.public_key),
                deadline=now + 3600,
                rates=RATES,
                auth_mode=AUTH_EOA_ONLY,
            )

            def _insert_open_sent_intent(wallet: BuyerWallet, salt: bytes, open_nonce: int) -> bytes:
                expected_ch = compute_channel_id(
                    CHAIN_ID,
                    CONTRACT_ADDR,
                    buyer_addr,
                    salt,
                    terms,
                    1000,
                )
                terms_json = json.dumps(
                    {
                        "provider": terms.provider,
                        "meter": terms.meter,
                        "reader": "0x" + terms.reader.hex(),
                        "deadline": terms.deadline,
                        "rates": list(terms.rates),
                        "auth_mode": terms.auth_mode,
                    }
                )
                wallet._db.execute(
                    """
                    INSERT INTO channel_open_intents (
                        intent_id, chain_id, contract, token_address, provider_url, model,
                        buyer, salt, terms_json, deposit, expected_channel_id,
                        open_nonce, open_tx_hash, confirmations, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open_sent', ?, ?)
                    """,
                    (
                        secrets.token_hex(16),
                        CHAIN_ID,
                        CONTRACT_ADDR,
                        TOKEN_ADDR,
                        "http://127.0.0.1:8080",
                        MODEL_ID,
                        buyer_addr,
                        salt,
                        terms_json,
                        "1000",
                        expected_ch,
                        open_nonce,
                        "0x" + secrets.token_hex(32),
                        2,
                        now,
                        now,
                    ),
                )
                wallet._db.commit()
                return expected_ch

            wallet = BuyerWallet(tmp / "buyer.db", buyer_sk, reader_sk, allow_insecure_http=True)
            try:
                # Case A: Same-nonce replacement tx funded the channel on-chain; old open_tx_hash is TransactionNotFound
                ch_replaced = _insert_open_sent_intent(wallet, secrets.token_bytes(32), open_nonce=5)

                class _ReplacementFundedW3:
                    class eth:
                        chain_id = CHAIN_ID
                        block_number = 110

                        @staticmethod
                        def get_block(ident: Any) -> dict[str, Any]:
                            return {"number": int(ident), "timestamp": now + 10, "hash": b"\xaa" * 32}

                        @staticmethod
                        def get_transaction_count(addr: str, block_identifier: Any = "latest") -> int:
                            return 6  # Nonce advanced past 5 via replacement tx

                        @staticmethod
                        def get_transaction_receipt(tx_hash: str) -> Any:
                            raise TransactionNotFound(tx_hash)

                        @staticmethod
                        def contract(address: str, abi: Any) -> Any:
                            class _C:
                                class functions:
                                    @staticmethod
                                    def state(ch: bytes) -> Any:
                                        class _F:
                                            @staticmethod
                                            def call(block_identifier: Any = None) -> tuple[Any, ...]:
                                                if ch == ch_replaced:
                                                    terms_tuple = (
                                                        terms.provider,
                                                        terms.meter,
                                                        terms.reader,
                                                        terms.deadline,
                                                        terms.rates,
                                                        terms.auth_mode,
                                                    )
                                                    return (terms_tuple, buyer_addr, 1000, 0, False)
                                                return ((), "0x" + "00" * 20, 0, 0, False)

                                        return _F()

                            return _C()

                res_a = wallet.resume_open_intents(
                    _ReplacementFundedW3(),  # type: ignore[arg-type]
                    expected_chain_id=CHAIN_ID,
                )
                self.assertEqual(res_a["confirmed"], 1)
                self.assertEqual(res_a["abandoned"], 0)
                self.assertIsNotNone(wallet.get_channel(ch_replaced))

                # Case B: latest nonce > open_nonce, but confirmed nonce at anchor == open_nonce (not yet confirmed)
                ch_unconfirmed = _insert_open_sent_intent(wallet, secrets.token_bytes(32), open_nonce=7)

                class _LatestAdvancedConfirmedUnchangedW3:
                    class eth:
                        chain_id = CHAIN_ID
                        block_number = 120

                        @staticmethod
                        def get_block(ident: Any) -> dict[str, Any]:
                            return {"number": int(ident), "timestamp": now + 10, "hash": b"\xbb" * 32}

                        @staticmethod
                        def get_transaction_count(addr: str, block_identifier: Any = "latest") -> int:
                            if block_identifier == "latest":
                                return 8  # Latest moved past 7
                            return 7  # Confirmed anchor (118) is still at 7!

                        @staticmethod
                        def get_transaction_receipt(tx_hash: str) -> Any:
                            raise TransactionNotFound(tx_hash)

                        @staticmethod
                        def get_transaction(tx_hash: str) -> Any:
                            raise TransactionNotFound(tx_hash)

                        @staticmethod
                        def contract(address: str, abi: Any) -> Any:
                            class _C:
                                class functions:
                                    @staticmethod
                                    def state(ch: bytes) -> Any:
                                        class _F:
                                            @staticmethod
                                            def call(block_identifier: Any = None) -> tuple[Any, ...]:
                                                return ((), "0x" + "00" * 20, 0, 0, False)

                                        return _F()

                            return _C()

                res_b = wallet.resume_open_intents(
                    _LatestAdvancedConfirmedUnchangedW3(),  # type: ignore[arg-type]
                    expected_chain_id=CHAIN_ID,
                )
                self.assertEqual(
                    res_b["abandoned"],
                    0,
                    "M-8: must NOT abandon based on latest nonce when confirmed nonce has not passed open_nonce",
                )
                self.assertEqual(res_b["pending"], 1)
                with self.assertRaises(KeyError):
                    wallet.get_channel(ch_unconfirmed)
            finally:
                wallet.close()

    # ------------------------------------------------------------------
    # M-13: InvalidOrPaidJob is NOT permanently persisted to quarantine
    # ------------------------------------------------------------------
    def test_m13_invalid_or_paid_job_not_permanently_persisted_to_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            qpath = Path(td) / "quarantine.json"
            buyer_sk = SigningKey()
            buyer_addr = address_from_privkey(buyer_sk)
            meter_sk = SigningKey()
            meter_addr = address_from_privkey(meter_sk)
            provider_addr = address_from_privkey(SigningKey())
            keeper_sender = address_from_privkey(SigningKey())
            ch = secrets.token_bytes(32)
            sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
            env = _make_signed_envelope(buyer_sk=buyer_sk, meter_sk=meter_sk, channel=ch, sep=sep)

            class _InvalidOrPaidContract:
                address = CONTRACT_ADDR

                class functions:
                    @staticmethod
                    def domainSeparator() -> Any:
                        class _F:
                            @staticmethod
                            def call() -> bytes:
                                return sep

                        return _F()

                    @staticmethod
                    def state(channel: bytes) -> Any:
                        class _F:
                            @staticmethod
                            def call() -> tuple[Any, ...]:
                                terms_tuple = (
                                    provider_addr,
                                    meter_addr,
                                    b"\x11" * 32,
                                    2_000_000_000,
                                    RATES,
                                    AUTH_EOA_ONLY,
                                )
                                return (terms_tuple, buyer_addr, 10_000, 0, False)

                        return _F()

                    @staticmethod
                    def paidJob(channel: bytes, job: bytes) -> Any:
                        class _F:
                            @staticmethod
                            def call(block_identifier: Any = None) -> bool:
                                return False

                        return _F()

                    @staticmethod
                    def claim(*args: Any) -> Any:
                        class _F:
                            @staticmethod
                            def estimate_gas(tx: Any = None) -> int:
                                return 200_000

                            @staticmethod
                            def call(tx: Any = None) -> Any:
                                raise ContractLogicError(
                                    "execution reverted: InvalidOrPaidJob()",
                                    data="0x" + INVALID_OR_PAID_JOB_SELECTOR.hex(),
                                )

                        return _F()

            class _FakeW3:
                class eth:
                    accounts = [keeper_sender]
                    chain_id = CHAIN_ID
                    block_number = 200
                    gas_price = 1_000_000_000

                    @staticmethod
                    def get_balance(addr: str) -> int:
                        return 10**18

                    @staticmethod
                    def get_block(ident: Any) -> dict[str, Any]:
                        return {"number": 200, "timestamp": 1_700_000_000, "hash": b"\xaa" * 32}

            keeper = KeeperService(
                _FakeW3(),  # type: ignore[arg-type]
                _InvalidOrPaidContract(),  # type: ignore[arg-type]
                sender=keeper_sender,
                confirmations=0,
                quarantine_path=qpath,
                allow_any_origin_identity=True,
            )
            keeper.settle_once(envelopes=[env], use_single_claim=True)

            # In-memory short-TTL cooldown is active immediately
            self.assertTrue(keeper.is_quarantined(env))
            # Persisted quarantine dict & disk file MUST NOT contain InvalidOrPaidJob
            self.assertEqual(keeper._quarantine, {})
            if qpath.exists():
                self.assertEqual(json.loads(qpath.read_text(encoding="utf-8")), {})

            # Fresh KeeperService reloading from disk MUST NOT see env as quarantined
            keeper2 = KeeperService(
                _FakeW3(),  # type: ignore[arg-type]
                _InvalidOrPaidContract(),  # type: ignore[arg-type]
                sender=keeper_sender,
                confirmations=0,
                quarantine_path=qpath,
                allow_any_origin_identity=True,
            )
            self.assertFalse(keeper2.is_quarantined(env))

    # ------------------------------------------------------------------
    # M-16: Slow-progress HTTP client hits total HTTP-stage deadline
    # ------------------------------------------------------------------
    def test_m16_slow_progress_http_client_hits_total_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, deposit=10_000)
            server = ProviderServer(
                ("127.0.0.1", 0),
                fx["service"],
                tls_enabled=False,
                socket_timeout_sec=5.0,
                request_total_timeout_sec=0.6,
            )
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                port = server.server_address[1]
                t0 = time.monotonic()
                timed_out_or_closed = False
                response_bytes = b""

                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
                    sock.settimeout(2.0)
                    # Send headers claiming 100-byte body, then drip 1 byte every 0.15s
                    # (well under socket_timeout_sec=5.0, but exceeding request_total_timeout_sec=0.6)
                    header = (
                        b"POST /v1/infer HTTP/1.1\r\n"
                        b"Host: 127.0.0.1\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Content-Length: 100\r\n\r\n"
                    )
                    sock.sendall(header)
                    for _ in range(25):
                        time.sleep(0.15)
                        try:
                            sock.sendall(b"{")
                        except OSError:
                            timed_out_or_closed = True
                            break
                        # Non-blocking peek to see if server already sent 408 or closed
                        sock.settimeout(0.05)
                        try:
                            chunk = sock.recv(4096)
                            if chunk:
                                response_bytes += chunk
                                timed_out_or_closed = True
                                break
                            if chunk == b"":
                                timed_out_or_closed = True
                                break
                        except socket.timeout:
                            pass
                        except OSError:
                            timed_out_or_closed = True
                            break
                        finally:
                            sock.settimeout(2.0)

                elapsed = time.monotonic() - t0
                self.assertTrue(
                    timed_out_or_closed,
                    "M-16: slow-progress HTTP client must be timed out/disconnected before full body",
                )
                self.assertLess(elapsed, 3.0, f"M-16: deadline took too long ({elapsed:.2f}s)")
                if response_bytes:
                    self.assertIn(b"408", response_bytes)

                # Server remains healthy for normal requests afterward
                with urlopen(f"{server.base_url}/healthz", timeout=3.0) as resp:
                    self.assertEqual(resp.status, 200)
            finally:
                server.shutdown()
                server.server_close()
                t.join(timeout=5)
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M-18: Oversized/trimmed quarantine file on startup marks dirty & trims
    # ------------------------------------------------------------------
    def test_m18_oversized_and_trimmed_quarantine_file_repaired_on_startup(self) -> None:
        dummy_sender = address_from_privkey(SigningKey())

        class _DummyW3:
            class eth:
                accounts = [dummy_sender]

        class _DummyContract:
            address = CONTRACT_ADDR

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            # Case A: Oversized quarantine file (> MAX_QUARANTINE_FILE_BYTES) is reset and flushed
            q_oversized = tmp / "quarantine_oversized.json"
            q_oversized.write_bytes(b" " * (MAX_QUARANTINE_FILE_BYTES + 2048))
            keeper_big = KeeperService(
                _DummyW3(),  # type: ignore[arg-type]
                _DummyContract(),  # type: ignore[arg-type]
                sender=dummy_sender,
                quarantine_path=q_oversized,
                allow_any_origin_identity=True,
            )
            self.assertEqual(keeper_big._quarantine, {})
            self.assertLess(q_oversized.stat().st_size, 64)
            self.assertEqual(json.loads(q_oversized.read_text(encoding="utf-8")), {})

            # Case B: Valid JSON with expired + excess entries (> max_quarantine_per_origin) is trimmed & flushed
            q_trim = tmp / "quarantine_trim.json"
            now = time.time()
            raw_entries: dict[str, Any] = {
                "expired-1": {"origin": "http://prov:8080", "ts": now - 10_000, "count": 1},
                "expired-2": {"origin": "http://prov:8080", "ts": now - 9_000, "count": 1},
            }
            for i in range(8):
                raw_entries[f"live-{i}"] = {
                    "origin": "http://prov:8080",
                    "ts": now - (100 - i),
                    "count": 1,
                }
            q_trim.write_text(json.dumps(raw_entries), encoding="utf-8")

            keeper_trim = KeeperService(
                _DummyW3(),  # type: ignore[arg-type]
                _DummyContract(),  # type: ignore[arg-type]
                sender=dummy_sender,
                quarantine_path=q_trim,
                max_quarantine_per_origin=3,
                quarantine_ttl_sec=3600.0,
                allow_any_origin_identity=True,
            )
            self.assertEqual(len(keeper_trim._quarantine), 3)
            # Disk file was immediately rewritten to match the 3 surviving newest entries
            persisted = json.loads(q_trim.read_text(encoding="utf-8"))
            self.assertEqual(len(persisted), 3)
            self.assertEqual(set(persisted.keys()), {"live-5", "live-6", "live-7"})

    # ------------------------------------------------------------------
    # M-20: Learned adaptive page size persists across settle_once() cycles
    # ------------------------------------------------------------------
    def test_m20_learned_adaptive_page_size_persists_across_settle_once_cycles(self) -> None:
        buyer_sk = SigningKey()
        buyer_addr = address_from_privkey(buyer_sk)
        meter_sk = SigningKey()
        meter_addr = address_from_privkey(meter_sk)
        provider_addr = address_from_privkey(SigningKey())
        keeper_sender = address_from_privkey(SigningKey())
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        ch = secrets.token_bytes(32)

        envs = [
            _make_signed_envelope(
                buyer_sk=buyer_sk,
                meter_sk=meter_sk,
                channel=ch,
                sep=sep,
                encrypted=b"\x33" * 8_192,
            )
            for _ in range(4)
        ]
        seen_limits: list[int] = []

        class _PaginatedOutboxHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                limit = int(qs.get("limit", ["32"])[0])
                offset = int(qs.get("cursor", ["0"])[0])
                seen_limits.append(limit)
                chunk = envs[offset : offset + limit]
                next_offset = offset + len(chunk)
                payload: dict[str, Any] = {
                    "items": [{"envelope": envelope_to_dict(e)} for e in chunk],
                }
                if next_offset < len(envs):
                    payload["next_cursor"] = str(next_offset)
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    self.rfile.read(length)
                body = json.dumps({"acked": 0}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _AlreadyPaidContract:
            address = CONTRACT_ADDR

            class functions:
                @staticmethod
                def domainSeparator() -> Any:
                    class _F:
                        @staticmethod
                        def call() -> bytes:
                            return sep

                    return _F()

                @staticmethod
                def state(channel: bytes) -> Any:
                    class _F:
                        @staticmethod
                        def call() -> tuple[Any, ...]:
                            terms_tuple = (
                                provider_addr,
                                meter_addr,
                                b"\x11" * 32,
                                2_000_000_000,
                                RATES,
                                AUTH_EOA_ONLY,
                            )
                            return (terms_tuple, buyer_addr, 10_000, 0, False)

                    return _F()

                @staticmethod
                def paidJob(channel: bytes, job: bytes) -> Any:
                    class _F:
                        @staticmethod
                        def call(block_identifier: Any = None) -> bool:
                            return True

                    return _F()

        class _FakeW3:
            class eth:
                accounts = [keeper_sender]
                chain_id = CHAIN_ID
                block_number = 200
                gas_price = 1_000_000_000

                @staticmethod
                def get_balance(addr: str) -> int:
                    return 10**18

                @staticmethod
                def get_block(ident: Any) -> dict[str, Any]:
                    return {"number": 200, "timestamp": 1_700_000_000, "hash": b"\xaa" * 32}

        srv = HTTPServer(("127.0.0.1", 0), _PaginatedOutboxHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            keeper = KeeperService(
                _FakeW3(),  # type: ignore[arg-type]
                _AlreadyPaidContract(),  # type: ignore[arg-type]
                sender=keeper_sender,
                provider_urls=[url],
                confirmations=0,
                outbox_page_limit=4,
                max_bytes_per_origin=24_000,
                max_pages_per_origin=1,
                allow_any_origin_identity=True,
            )

            # Cycle 1: learns limit=1 via halving 4 -> 2 -> 1
            rep1 = keeper.settle_once()
            self.assertEqual(len(rep1.already_paid), 1)
            self.assertEqual(seen_limits, [4, 2, 1])
            self.assertEqual(keeper._origin_page_limits[_canonical_origin(f"{url}/v1/outbox")], 1)

            # Cycle 2: starts IMMEDIATELY at learned limit=1 (does NOT reset to 4!)
            rep2 = keeper.settle_once()
            self.assertEqual(len(rep2.already_paid), 1)
            self.assertEqual(
                seen_limits,
                [4, 2, 1, 1],
                "M-20: second settle_once() cycle must reuse persisted learned page limit=1",
            )
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
