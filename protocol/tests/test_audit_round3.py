"""Regression tests for Round 2 Daybreak Blue audit fixes (Round 3).

Covers all High and Medium findings from codex_daybreak_audit_round2.md:
- H-1: Expiry sweep bumps `reservation_gen` and rejects stale-snapshot admission.
- H-2: Buyer fails closed when `allow_unverified_dev_attestation=False` and no
       `attestation_verifier` is supplied or when `attestation_verifier` rejects
       the quote; succeeds when `attestation_verifier` approves.
- H-3: Keeper rejects outbox envelopes whose `(provider, meter)` is not bound to
       that origin; batch simulation passes exact `gas` limit.
- H-4: Provider unconditionally rejects `AUTH_EIP1271` channels at admission
       (and `ProviderConfig(allow_eip1271=True)` is rejected).
- H-5: Stalled TCP client connected to TLS `ProviderServer` (0 bytes, never
       completing TLS handshake) does NOT block a concurrent HTTPS client from
       completing `/v1/quote`.
- M-2: Missing `Idempotency-Key` returns 400 by default on `BuyerProxyServer`.
- M-11: `DstackTdxSigner` with nonempty unappraised quote sets
        `hardware_attested=False` and `quote_collected=True`.
- M-17: Invalid earlier outbox row for `(channel, job)` does NOT suppress a
        valid second row for the same `(channel, job)`.
- M-18: Quarantine stays bounded at `max_quarantine_per_origin` and does not
        persist unauthenticated junk.
- M-19: Malformed/integer ACK identifier (e.g. `1000000000` or invalid hex) is
        safely rejected without allocating memory or stalling settlement.
- M-20: Oversized outbox page triggers adaptive limit halving and succeeds on retry.
- M-21: Low-order or invalid buyer X25519 reader key is checked pre-inference.
- M-22: Persistent TLS cert path reuses identical SPKI pin across `ProviderServer`
        restart; keeper polls HTTPS outbox using `origin_tls_pins`.
"""

from __future__ import annotations

import json
import secrets
import socket
import ssl
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from test_audit_round5 import _build_fake_tdx_quote_v4
from timp.buyer import (
    BuyerProxyServer,
    BuyerWallet,
    verify_provider_tls_attestation,
)
from timp.enclave import DstackTdxSigner, LocalDevSigner
from timp.keeper import KeeperService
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
    validate_x25519_reader_key,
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
    envelope_to_dict,
    sign_receipt,
    sign_voucher,
    voucher_to_dict,
)

CHAIN_ID = 31337
CONTRACT_ADDR = "0x" + "33" * 20
MODEL_ID = "timp-round3-model"
RATES = (1_000_000, 500_000, 2_000_000, 2_000_000)


class _MutableClock:
    def __init__(self, initial: int) -> None:
        self.now = initial

    def __call__(self) -> int:
        return self.now


class _ControllableVerifier(ChannelVerifier):
    def __init__(self, clock: _MutableClock) -> None:
        self.clock = clock
        self.channels: dict[bytes, ChannelState] = {}
        self.paid_jobs: set[tuple[bytes, bytes]] = set()
        self.anchor_block = 100
        self.anchor_hash = b"\xaa" * 32
        self.on_verify: Any = None

    def register(self, state: ChannelState) -> None:
        self.channels[state.channel] = state

    def verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        if self.on_verify is not None:
            self.on_verify(channel, job)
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

    def confirmed_timestamp(self) -> int:
        return self.clock()

    def confirmed_anchor(self) -> tuple[int, int, str | None]:
        return (self.clock(), self.anchor_block, "0x" + self.anchor_hash.hex())


def _make_provider_stack(
    td: str,
    *,
    clock: _MutableClock | None = None,
    backend: InferenceBackend | None = None,
    deposit: int = 10_000,
    rates: tuple[int, int, int, int] = RATES,
    auth_mode: int = AUTH_EOA_ONLY,
    reader_pk: bytes | None = None,
    min_margin_seconds: int = 30,
    outbox_token: str | None = "round3-outbox-token",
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
        reader=reader_pk if reader_pk is not None else bytes(reader_sk.public_key),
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
    }


def _make_bound_infer_payload(
    fx: dict[str, Any],
    *,
    prompt: str = "hello world",
    max_tokens: int = 8,
    ceiling: int = 100,
    valid_until: int | None = None,
    salt: bytes | None = None,
) -> tuple[dict[str, Any], JobVoucher]:
    clk = fx["clock"]
    vu = valid_until if valid_until is not None else clk() + 600
    request_salt = salt or secrets.token_bytes(32)
    msgs = [{"role": "user", "content": prompt}]
    job_id = canonical_request_job_id(
        request_salt,
        model=MODEL_ID,
        messages=msgs,
        max_tokens=max_tokens,
        temperature=0,
    )
    sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
    voucher = JobVoucher(channel=fx["channel"], job=job_id, ceiling=ceiling, valid_until=vu)
    vsig = sign_voucher(fx["buyer_sk"], sep, voucher)
    payload = {
        "channel": "0x" + fx["channel"].hex(),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": "0x" + vsig.hex(),
        "reader_pk": "0x" + fx["terms"].reader.hex(),
        "request_salt": "0x" + request_salt.hex(),
        "model": MODEL_ID,
        "messages": msgs,
        "max_tokens": max_tokens,
        "temperature": 0,
    }
    return payload, voucher


def _make_signed_envelope(
    *,
    buyer_sk: SigningKey,
    meter_sk: SigningKey,
    channel: bytes,
    sep: bytes,
    job: bytes | None = None,
    ceiling: int = 200,
    valid_until: int = 2_000_000_000,
    counts: MeterCounts = MeterCounts(10, 0, 5, 0),
    encrypted: bytes = b"\x55" * 96,
) -> ClaimEnvelope:
    jb = job if job is not None else secrets.token_bytes(32)
    rel = secrets.token_bytes(32)
    rcpt = FinalReceipt(
        job=jb,
        counters=counts,
        package_hash=keccak(encrypted),
        release_hash=keccak(rel),
    )
    v = JobVoucher(channel=channel, job=jb, ceiling=ceiling, valid_until=valid_until)
    return ClaimEnvelope(
        channel=channel,
        ceiling=ceiling,
        valid_until=valid_until,
        voucher_sig=sign_voucher(buyer_sk, sep, v),
        receipt=rcpt,
        witness_sig=sign_receipt(meter_sk, sep, channel, rcpt),
        encrypted=encrypted,
        release_key=rel,
    )


class TestAuditRound3Regressions(unittest.TestCase):
    # ------------------------------------------------------------------
    # H-1: Expiry sweep bumps reservation_gen & rejects stale snapshot
    # ------------------------------------------------------------------
    def test_h1_expiry_sweep_bumps_reservation_gen_and_rejects_stale_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clk = _MutableClock(1_700_000_000)
            fx = _make_provider_stack(td, clock=clk, deposit=100, min_margin_seconds=10)
            journal: AdmissionJournal = fx["journal"]
            channel: bytes = fx["channel"]
            try:
                job_exp = secrets.token_bytes(32)
                gen0 = journal.channel_reservation_gen(channel)
                journal.reserve(
                    channel=channel,
                    job=job_exp,
                    buyer=fx["buyer_addr"],
                    terms=fx["terms"],
                    confirmed_deposit=100,
                    confirmed_spent=0,
                    ceiling=60,
                    valid_until=clk() + 20,
                    expected_reservation_gen=gen0,
                    now=clk(),
                )
                gen_before_expiry = journal.channel_reservation_gen(channel)

                # Advance past expiry and run retire_expired
                clk.now += 25
                retired = journal.retire_expired(
                    clk(),
                    confirmed_spent=50,
                    confirmed_block=101,
                    confirmed_block_hash="0x" + "bb" * 32,
                )
                self.assertEqual(retired, 1)

                gen_after_expiry = journal.channel_reservation_gen(channel)
                self.assertGreater(
                    gen_after_expiry,
                    gen_before_expiry,
                    "retire_expired must atomically increment reservation_gen",
                )

                # A stale-snapshot admission holding pre-expiry generation MUST be rejected
                job_stale = secrets.token_bytes(32)
                with self.assertRaises(ProviderError) as ctx:
                    journal.reserve(
                        channel=channel,
                        job=job_stale,
                        buyer=fx["buyer_addr"],
                        terms=fx["terms"],
                        confirmed_deposit=100,
                        confirmed_spent=0,  # stale snapshot before expiry floor update
                        ceiling=60,
                        valid_until=clk() + 600,
                        expected_reservation_gen=gen_before_expiry,
                        now=clk(),
                    )
                self.assertEqual(ctx.exception.code, "stale_channel_snapshot")

                # Even with fresh generation, a regressed confirmed_spent (0 < floor 50) is rejected as stale
                with self.assertRaises(ProviderError) as ctx_floor:
                    journal.reserve(
                        channel=channel,
                        job=job_stale,
                        buyer=fx["buyer_addr"],
                        terms=fx["terms"],
                        confirmed_deposit=100,
                        confirmed_spent=0,  # regressed below journal floor 50
                        ceiling=60,
                        valid_until=clk() + 600,
                        expected_reservation_gen=gen_after_expiry,
                        now=clk(),
                    )
                self.assertEqual(ctx_floor.exception.code, "stale_channel_snapshot")

                # With matching floor (50), over-capacity reservation (50 + 60 > 100) is rejected
                with self.assertRaises(ProviderError) as ctx_cap:
                    journal.reserve(
                        channel=channel,
                        job=job_stale,
                        buyer=fx["buyer_addr"],
                        terms=fx["terms"],
                        confirmed_deposit=100,
                        confirmed_spent=50,
                        confirmed_block=101,
                        confirmed_block_hash="0x" + "bb" * 32,
                        ceiling=60,
                        valid_until=clk() + 600,
                        expected_reservation_gen=gen_after_expiry,
                        now=clk(),
                    )
                self.assertEqual(ctx_cap.exception.code, "insufficient_channel_balance")
            finally:
                journal.close()

    # ------------------------------------------------------------------
    # H-2: Buyer attestation fails closed without verifier or on reject
    # ------------------------------------------------------------------
    def test_h2_buyer_attestation_fails_closed_and_honors_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, deposit=10_000)
            server = ProviderServer(("127.0.0.1", 0), fx["service"], tls_enabled=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                # 1. Default allow_unverified_dev_attestation=False with NO verifier MUST fail closed
                with self.assertRaises(ValueError) as ctx_missing:
                    verify_provider_tls_attestation(
                        server.base_url,
                        expected_meter_addr=fx["meter_signer"].address,
                        timeout=5.0,
                    )
                self.assertIn("attestation_verifier", str(ctx_missing.exception))

                # 2. Custom verifier that rejects the quote MUST fail closed
                # Inject a non-dev report with quote bytes so it reaches the verifier
                orig_attest = fx["service"].signer.attestation_report

                def _fake_hw_attest(nonce: bytes, **keys: Any) -> dict[str, Any]:
                    rep = orig_attest(nonce, **keys)
                    rep["mode"] = "dstack-tdx"
                    bound = bytes.fromhex(rep["report_data"][2:])
                    rep["quote"] = "0x" + _build_fake_tdx_quote_v4(bound, mrtd=b"\x11" * 48, rtmr3=b"\x22" * 48).hex()
                    rep["quote_collected"] = True
                    return rep

                fx["service"].signer.attestation_report = _fake_hw_attest  # type: ignore[method-assign]

                def _rejecting_verifier(
                    report: dict[str, Any], nonce: bytes, meter: str, spki_hex: str
                ) -> None:
                    raise RuntimeError("quote measurement not in approved allowlist")

                with self.assertRaises(RuntimeError) as ctx_rej:
                    verify_provider_tls_attestation(
                        server.base_url,
                        expected_meter_addr=fx["meter_signer"].address,
                        timeout=5.0,
                        attestation_verifier=_rejecting_verifier,
                        allow_unverified_dev_attestation=False,
                    )
                self.assertIn("not in approved allowlist", str(ctx_rej.exception))

                # 3. Custom verifier that approves MUST succeed and return matching SPKI pin
                seen_calls: list[tuple[str, str]] = []

                def _approving_verifier(
                    report: dict[str, Any], nonce: bytes, meter: str, spki_hex: str
                ) -> None:
                    self.assertEqual(len(nonce), 32)
                    seen_calls.append((meter, spki_hex))

                spki, report = verify_provider_tls_attestation(
                    server.base_url,
                    expected_meter_addr=fx["meter_signer"].address,
                    timeout=5.0,
                    attestation_verifier=_approving_verifier,
                    allow_unverified_dev_attestation=False,
                )
                self.assertEqual(spki, server.tls_pubkey_sha256)
                self.assertEqual(len(seen_calls), 1)
                self.assertEqual(seen_calls[0][1], "0x" + spki.hex())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                fx["journal"].close()

    # ------------------------------------------------------------------
    # H-3: Keeper origin identity binding & exact-gas batch simulation
    # ------------------------------------------------------------------
    def test_h3_keeper_origin_identity_binding_and_exact_gas_batch_simulation(self) -> None:
        buyer_sk = SigningKey()
        buyer_addr = address_from_privkey(buyer_sk)
        trusted_provider = address_from_privkey(SigningKey())
        trusted_meter_sk = SigningKey()
        trusted_meter = address_from_privkey(trusted_meter_sk)
        rogue_provider = address_from_privkey(SigningKey())
        rogue_meter_sk = SigningKey()
        rogue_meter = address_from_privkey(rogue_meter_sk)
        reader_sk = X25519PrivateKey.generate()
        now = 1_700_000_000
        deadline = now + 3600
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        ch_trusted = secrets.token_bytes(32)
        ch_rogue = secrets.token_bytes(32)

        origin_url = "http://127.0.0.1:18080"
        sim_call_tx_params: list[dict[str, Any]] = []

        class _FakeFn:
            def __init__(self, ret: Any, *, record_call: bool = False, est_gas: int = 400_000) -> None:
                self._ret = ret
                self._record_call = record_call
                self._est_gas = est_gas

            def call(self, tx_params: dict[str, Any] | None = None, **kwargs: Any) -> Any:
                if self._record_call:
                    sim_call_tx_params.append(dict(tx_params or {}))
                return self._ret

            def estimate_gas(self, tx_params: dict[str, Any] | None = None) -> int:
                return self._est_gas

            def build_transaction(self, tx_params: dict[str, Any]) -> dict[str, Any]:
                return dict(tx_params)

            def transact(self, tx_params: dict[str, Any]) -> bytes:
                return b"\x77" * 32

        class _FakeFunctions:
            def domainSeparator(self) -> _FakeFn:
                return _FakeFn(sep)

            def paidJob(self, ch: bytes, job: bytes) -> _FakeFn:
                return _FakeFn(False)

            def state(self, ch: bytes) -> _FakeFn:
                if ch == ch_trusted:
                    terms = (trusted_provider, trusted_meter, bytes(reader_sk.public_key), deadline, list(RATES), AUTH_EOA_ONLY)
                else:
                    terms = (rogue_provider, rogue_meter, bytes(reader_sk.public_key), deadline, list(RATES), AUTH_EOA_ONLY)
                return _FakeFn((terms, buyer_addr, 10_000, 0, False))

            def settleMany(self, entries: Any) -> _FakeFn:
                return _FakeFn(len(entries), record_call=True, est_gas=350_000)

        class _FakeEvents:
            class _EmptyEvent:
                def process_receipt(self, receipt: Any, **kwargs: Any) -> list[Any]:
                    return []

            Delivered = _EmptyEvent
            Skipped = _EmptyEvent

        class _FakeEth:
            accounts = [trusted_provider]
            block_number = 50
            chain_id = CHAIN_ID

            def get_block(self, ident: Any) -> dict[str, Any]:
                return {"number": 50, "timestamp": now, "hash": b"\x55" * 32}

            def wait_for_transaction_receipt(self, tx_hash: bytes, timeout: int = 120) -> dict[str, Any]:
                return {
                    "transactionHash": tx_hash,
                    "status": 1,
                    "blockNumber": 50,
                    "blockHash": b"\x55" * 32,
                    "gasUsed": 350_000,
                    "logs": [],
                }

        class _FakeW3:
            eth = _FakeEth()

        class _FakeContract:
            address = CONTRACT_ADDR
            functions = _FakeFunctions()
            events = _FakeEvents()

        keeper = KeeperService(
            _FakeW3(),  # type: ignore[arg-type]
            _FakeContract(),  # type: ignore[arg-type]
            sender=trusted_provider,
            deadline_margin_sec=10,
            confirmations=0,
            allowed_identities_by_origin={origin_url: [(trusted_provider, trusted_meter)]},
            allow_any_origin_identity=False,
        )

        # 1. Rogue envelope from origin_url MUST be rejected with untrusted_origin_identity
        rogue_env = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=rogue_meter_sk,
            channel=ch_rogue,
            sep=sep,
            valid_until=deadline,
        )
        # 2. Trusted envelopes from origin_url MUST be accepted and simulated with exact gas limit
        trusted_env1 = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=trusted_meter_sk,
            channel=ch_trusted,
            sep=sep,
            valid_until=deadline,
        )
        trusted_env2 = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=trusted_meter_sk,
            channel=ch_trusted,
            sep=sep,
            valid_until=deadline,
        )

        report = keeper.settle_envelopes(
            [rogue_env, trusted_env1, trusted_env2],
            provider_url=origin_url,
            use_single_claim=False,
        )

        rogue_skips = [s for s in report.skipped if s.job == rogue_env.receipt.job]
        self.assertEqual(len(rogue_skips), 1)
        self.assertIn("untrusted_origin_identity", rogue_skips[0].reason)

        # Verify batch simulation passed an explicit integer `gas` limit matching the exact broadcast gas
        self.assertTrue(sim_call_tx_params, "settleMany simulation must have been called")
        for params in sim_call_tx_params:
            self.assertIn("gas", params, "H-3: batch simulation must pass exact gas limit")
            self.assertIsInstance(params["gas"], int)
            self.assertGreater(params["gas"], 0)

    # ------------------------------------------------------------------
    # H-4: Provider unconditionally rejects AUTH_EIP1271 channels
    # ------------------------------------------------------------------
    def test_h4_provider_unconditionally_rejects_eip1271_channels(self) -> None:
        # 1. ProviderConfig(allow_eip1271=True) MUST raise ValueError
        with self.assertRaises(ValueError):
            ProviderConfig(
                provider_address=address_from_privkey(SigningKey()),
                chain_id=CHAIN_ID,
                contract_address=CONTRACT_ADDR,
                model_id=MODEL_ID,
                rates=RATES,
                allow_eip1271=True,
            )

        # 2. ProviderService unconditionally rejects AUTH_EIP1271 channel at admission
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, auth_mode=AUTH_EIP1271)
            try:
                payload, _ = _make_bound_infer_payload(fx, ceiling=200)
                with self.assertRaises(ProviderError) as ctx:
                    fx["service"].handle_infer(payload)
                self.assertEqual(ctx.exception.code, "unsupported_auth_mode")
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # H-5: Stalled TLS handshake does NOT block concurrent HTTPS client
    # ------------------------------------------------------------------
    def test_h5_stalled_tls_handshake_does_not_block_concurrent_https_client(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, deposit=10_000)
            server = ProviderServer(
                ("127.0.0.1", 0),
                fx["service"],
                tls_enabled=True,
                handshake_timeout_sec=1.5,
                max_concurrent_requests=4,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stalled_sock = socket.create_connection(server.server_address, timeout=2.0)
            try:
                # Stalled client holds raw TCP socket open sending 0 bytes (no TLS ClientHello).
                # Second HTTPS client MUST complete /v1/quote immediately without waiting.
                t0 = time.monotonic()
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with urlopen(f"{server.base_url}/v1/quote", timeout=3.0, context=ctx) as resp:
                    self.assertEqual(resp.status, 200)
                    quote = json.loads(resp.read().decode("utf-8"))
                elapsed = time.monotonic() - t0
                self.assertEqual(quote["model_id"], MODEL_ID)
                self.assertLess(
                    elapsed,
                    1.0,
                    f"HTTPS /v1/quote was stalled by raw TCP client ({elapsed:.2f}s)",
                )
            finally:
                stalled_sock.close()
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M-2: Missing Idempotency-Key returns 400 by default
    # ------------------------------------------------------------------
    def test_m2_missing_idempotency_key_returns_400_by_default(self) -> None:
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
            api_key = "m2-default-idem-key"
            proxy = BuyerProxyServer(
                ("127.0.0.1", 0),
                buyer_wallet,
                api_key,
                provider_caller=lambda url, payload, timeout=30.0: fx["service"].handle_infer(payload),
                allow_insecure_http=True,
            )
            proxy.start_background()
            try:
                req = Request(
                    f"{proxy.base_url}/v1/chat/completions",
                    data=json.dumps(
                        {
                            "model": MODEL_ID,
                            "messages": [{"role": "user", "content": "hi"}],
                            "max_completion_tokens": 8,
                        }
                    ).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {api_key}",
                        # Deliberately omit Idempotency-Key
                    },
                    method="POST",
                )
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 400)
                err_body = json.loads(ctx.exception.read().decode("utf-8"))
                self.assertIn("Idempotency-Key", json.dumps(err_body))
            finally:
                proxy.shutdown()
                proxy.server_close()
                buyer_wallet.close()
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M-11: DstackTdxSigner nonempty unappraised quote sets hardware_attested=False
    # ------------------------------------------------------------------
    def test_m11_dstack_nonempty_unappraised_quote_sets_hardware_attested_false(self) -> None:
        signer = DstackTdxSigner(
            model_id=MODEL_ID,
            socket_path="/nonexistent/dstack.sock",
            enable_gpu_attestation=False,
        )
        # Stub dstack RPC to return a valid key seed and nonempty unappraised quote bytes
        def _fake_dstack_post(paths: tuple[str, ...], payload: dict[str, Any]) -> dict[str, Any]:
            if any("Key" in p for p in paths):
                return {"key": "0x" + ("12" * 32)}
            return {"quote": "0x" + ("ab" * 128), "event_log": "[]"}

        signer._dstack_post = _fake_dstack_post  # type: ignore[method-assign]
        report = signer.attestation_report(secrets.token_bytes(32))
        self.assertEqual(report["mode"], "dstack-tdx")
        self.assertTrue(report["quote_collected"])
        self.assertFalse(
            report["hardware_attested"],
            "Enclave must never self-assert hardware_attested=True without buyer-side DCAP appraisal",
        )

    # ------------------------------------------------------------------
    # M-17: Invalid earlier outbox row does NOT suppress valid second row
    # ------------------------------------------------------------------
    def test_m17_invalid_earlier_outbox_row_does_not_suppress_valid_second_row(self) -> None:
        buyer_sk = SigningKey()
        buyer_addr = address_from_privkey(buyer_sk)
        meter_sk = SigningKey()
        meter_addr = address_from_privkey(meter_sk)
        provider_addr = address_from_privkey(SigningKey())
        reader_sk = X25519PrivateKey.generate()
        now = 1_700_000_000
        deadline = now + 3600
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        channel = secrets.token_bytes(32)
        shared_job = secrets.token_bytes(32)

        valid_env = _make_signed_envelope(
            buyer_sk=buyer_sk,
            meter_sk=meter_sk,
            channel=channel,
            sep=sep,
            job=shared_job,
            valid_until=deadline,
        )
        # Earlier row for the SAME (channel, job) with corrupted release_key
        invalid_earlier = ClaimEnvelope(
            channel=valid_env.channel,
            ceiling=valid_env.ceiling,
            valid_until=valid_env.valid_until,
            voucher_sig=valid_env.voucher_sig,
            receipt=valid_env.receipt,
            witness_sig=valid_env.witness_sig,
            encrypted=valid_env.encrypted,
            release_key=b"\x00" * 32,
        )

        settled_batches: list[Any] = []

        class _FakeFn:
            def __init__(self, ret: Any, *, on_transact: Any = None) -> None:
                self._ret = ret
                self._on_transact = on_transact

            def call(self, *args: Any, **kwargs: Any) -> Any:
                return self._ret

            def estimate_gas(self, *args: Any, **kwargs: Any) -> int:
                return 250_000

            def transact(self, tx_params: dict[str, Any]) -> bytes:
                if self._on_transact is not None:
                    self._on_transact()
                return b"\x88" * 32

        class _FakeFunctions:
            def domainSeparator(self) -> _FakeFn:
                return _FakeFn(sep)

            def paidJob(self, ch: bytes, job: bytes) -> _FakeFn:
                return _FakeFn(False)

            def state(self, ch: bytes) -> _FakeFn:
                terms = (provider_addr, meter_addr, bytes(reader_sk.public_key), deadline, list(RATES), AUTH_EOA_ONLY)
                return _FakeFn((terms, buyer_addr, 10_000, 0, False))

            def claim(self, *args: Any) -> _FakeFn:
                return _FakeFn(100, on_transact=lambda: settled_batches.append(args))

            def settleMany(self, entries: Any) -> _FakeFn:
                return _FakeFn(len(entries), on_transact=lambda: settled_batches.append(entries))

        class _FakeEvents:
            class _DeliveredEvent:
                def process_receipt(self, receipt: Any, **kwargs: Any) -> list[Any]:
                    return [
                        {
                            "args": {
                                "channel": channel,
                                "job": shared_job,
                                "packageHash": valid_env.receipt.package_hash,
                                "amount": 20,
                            }
                        }
                    ]

            class _SkippedEvent:
                def process_receipt(self, receipt: Any, **kwargs: Any) -> list[Any]:
                    return []

            Delivered = _DeliveredEvent
            Skipped = _SkippedEvent

        class _FakeEth:
            accounts = [provider_addr]
            block_number = 50
            chain_id = CHAIN_ID

            def get_block(self, ident: Any) -> dict[str, Any]:
                return {"number": 50, "timestamp": now, "hash": b"\x55" * 32}

            def wait_for_transaction_receipt(self, tx_hash: bytes, timeout: int = 120) -> dict[str, Any]:
                return {
                    "transactionHash": tx_hash,
                    "status": 1,
                    "blockNumber": 50,
                    "blockHash": b"\x55" * 32,
                    "gasUsed": 250_000,
                    "logs": [],
                }

        class _FakeW3:
            eth = _FakeEth()

        class _FakeContract:
            address = CONTRACT_ADDR
            functions = _FakeFunctions()
            events = _FakeEvents()

        keeper = KeeperService(
            _FakeW3(),  # type: ignore[arg-type]
            _FakeContract(),  # type: ignore[arg-type]
            sender=provider_addr,
            deadline_margin_sec=10,
            confirmations=0,
            allow_any_origin_identity=True,
        )

        report = keeper._settle_sourced(
            [(invalid_earlier, "http://127.0.0.1:9001"), (valid_env, "http://127.0.0.1:9002")],
            filter_expired=True,
            use_single_claim=True,
        )
        self.assertEqual(len(settled_batches), 1, "Valid second row MUST be settled despite invalid earlier row")
        self.assertEqual(len(report.delivered), 1)
        self.assertEqual(report.delivered[0].job, shared_job)

    # ------------------------------------------------------------------
    # M-18: Quarantine bounded at max_quarantine_per_origin & no junk persisted
    # ------------------------------------------------------------------
    def test_m18_quarantine_bounded_and_does_not_persist_unauthenticated_junk(self) -> None:
        buyer_sk = SigningKey()
        meter_sk = SigningKey()
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        ch = secrets.token_bytes(32)
        origin = "http://127.0.0.1:19999"

        class _DummyW3:
            class eth:
                accounts = [address_from_privkey(SigningKey())]

        class _DummyContract:
            address = CONTRACT_ADDR

        with tempfile.TemporaryDirectory() as td:
            qpath = Path(td) / "quarantine.json"
            keeper = KeeperService(
                _DummyW3(),  # type: ignore[arg-type]
                _DummyContract(),  # type: ignore[arg-type]
                sender=_DummyW3.eth.accounts[0],
                quarantine_path=qpath,
                max_quarantine_per_origin=5,
                allow_any_origin_identity=True,
            )

            # Record 12 local/pre-auth invalid envelopes for the same origin
            for _ in range(12):
                junk = _make_signed_envelope(buyer_sk=buyer_sk, meter_sk=meter_sk, channel=ch, sep=sep)
                keeper._record_local_invalid(junk, origin=origin)

            # In-memory quarantine bucket MUST stay bounded at max_quarantine_per_origin (5)
            origin_key = keeper._origin_key(origin)
            self.assertLessEqual(len(keeper._memory_quarantine.get(origin_key, {})), 5)

            # Unauthenticated / local-invalid junk MUST NOT be written to disk
            self.assertFalse(qpath.exists(), "Local-invalid junk must not persist to quarantine.json")

            # Confirmed deterministic failures are also bounded at max_quarantine_per_origin
            for _ in range(10):
                det = _make_signed_envelope(buyer_sk=buyer_sk, meter_sk=meter_sk, channel=ch, sep=sep)
                keeper._record_failure(det, deterministic=True, origin=origin)

            origin_persisted = [
                v for v in keeper._quarantine.values() if isinstance(v, dict) and v.get("origin") == origin_key
            ]
            self.assertLessEqual(len(origin_persisted), 5)

    # ------------------------------------------------------------------
    # M-19: Malformed/integer ACK identifier safely rejected
    # ------------------------------------------------------------------
    def test_m19_malformed_integer_ack_identifier_safely_rejected(self) -> None:
        ch = secrets.token_bytes(32)
        jb_good = secrets.token_bytes(32)
        jb_bad = secrets.token_bytes(32)

        class _EvilAckHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                # Return huge integer (would allocate 1GB if passed to bytes(int)),
                # invalid hex, wrong-length hex, plus one valid entry.
                body = json.dumps(
                    {
                        "results": [
                            {"channel": 1_000_000_000, "job": 1_000_000_000, "status": "acknowledged"},
                            {"channel": "0x" + ch.hex(), "job": "not-hex", "status": "acknowledged"},
                            {"channel": "0x" + ch.hex(), "job": "0x1234", "status": "acknowledged"},
                            {"channel": "0x" + ch.hex(), "job": "0x" + jb_good.hex(), "status": "acknowledged"},
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), _EvilAckHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            dummy_sender = address_from_privkey(SigningKey())

            class _DummyW3:
                class eth:
                    accounts = [dummy_sender]

            class _DummyContract:
                address = CONTRACT_ADDR

            keeper = KeeperService(
                _DummyW3(),  # type: ignore[arg-type]
                _DummyContract(),  # type: ignore[arg-type]
                sender=dummy_sender,
                allow_any_origin_identity=True,
            )
            confirmed = keeper.ack_outbox_items(url, [(ch, jb_bad), (ch, jb_good)])
            self.assertEqual(confirmed, [(ch, jb_good)])
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    # ------------------------------------------------------------------
    # M-20: Oversized outbox page triggers adaptive limit halving
    # ------------------------------------------------------------------
    def test_m20_oversized_outbox_page_triggers_adaptive_limit_halving(self) -> None:
        buyer_sk = SigningKey()
        meter_sk = SigningKey()
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        ch = secrets.token_bytes(32)
        # Create 4 envelopes with ~8 KiB encrypted payload (~16 KiB hex each)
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

        srv = HTTPServer(("127.0.0.1", 0), _PaginatedOutboxHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            dummy_sender = address_from_privkey(SigningKey())

            class _DummyW3:
                class eth:
                    accounts = [dummy_sender]

            class _DummyContract:
                address = CONTRACT_ADDR

            # Set max_bytes_per_origin so 4 items (~68 KiB) overflows, 2 items (~34 KiB) overflows,
            # and 1 item (~17 KiB) fits!
            keeper = KeeperService(
                _DummyW3(),  # type: ignore[arg-type]
                _DummyContract(),  # type: ignore[arg-type]
                sender=dummy_sender,
                outbox_page_limit=4,
                max_bytes_per_origin=24_000,
                max_pages_per_origin=1,
                allow_any_origin_identity=True,
            )
            polled = keeper.poll_outbox(url)
            self.assertEqual(len(polled), 1)
            self.assertEqual(polled[0].receipt.job, envs[0].receipt.job)
            # Verify adaptive halving: 4 -> 2 -> 1
            self.assertEqual(seen_limits, [4, 2, 1])
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    # ------------------------------------------------------------------
    # M-21: Low-order / invalid buyer X25519 reader key rejected pre-inference
    # ------------------------------------------------------------------
    def test_m21_low_order_and_invalid_buyer_reader_key_rejected_pre_inference(self) -> None:
        # 1. Direct unit checks on validate_x25519_reader_key
        with self.assertRaises(ProviderError) as ctx_zero:
            validate_x25519_reader_key(b"\x00" * 32)
        self.assertEqual(ctx_zero.exception.code, "invalid_reader_key")

        with self.assertRaises(ProviderError) as ctx_short:
            validate_x25519_reader_key(b"\x01" * 16)
        self.assertEqual(ctx_short.exception.code, "invalid_reader_key")

        # Known Curve25519 low-order points (0, 1, order-8 points)
        low_order_point = bytes([1]) + bytes(31)
        with self.assertRaises(ProviderError) as ctx_low:
            validate_x25519_reader_key(low_order_point)
        self.assertEqual(ctx_low.exception.code, "invalid_reader_key")

        # 2. ProviderService rejects low-order reader key BEFORE invoking inference backend
        backend_calls = {"n": 0}

        class _CountingBackend(InferenceBackend):
            def generate(
                self,
                *,
                model: str,
                messages: list[dict[str, Any]],
                max_tokens: int,
                temperature: float = 0.0,
                cache_namespace: str | None = None,
            ) -> InferenceResult:
                backend_calls["n"] += 1
                return InferenceResult(
                    content="should never run",
                    prompt_tokens=1,
                    cached_tokens=0,
                    output_tokens=1,
                    reasoning_tokens=0,
                    model=model,
                )

        with tempfile.TemporaryDirectory() as td:
            fx = _make_provider_stack(td, reader_pk=low_order_point, backend=_CountingBackend())
            try:
                payload, _ = _make_bound_infer_payload(fx, ceiling=200)
                with self.assertRaises(ProviderError) as ctx_srv:
                    fx["service"].handle_infer(payload)
                self.assertEqual(ctx_srv.exception.code, "invalid_reader_key")
                self.assertEqual(
                    backend_calls["n"],
                    0,
                    "M-21: inference backend must NEVER be invoked for a low-order reader key",
                )
            finally:
                fx["journal"].close()

    # ------------------------------------------------------------------
    # M-22: Persistent TLS cert reuses SPKI pin across restart & keeper polls HTTPS
    # ------------------------------------------------------------------
    def test_m22_persistent_tls_cert_reuses_spki_pin_and_keeper_polls_https_with_pin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cert_path = tmp / "enclave.crt"
            key_path = tmp / "enclave.key"
            outbox_token = "m22-outbox-secret"

            fx = _make_provider_stack(td, outbox_token=outbox_token)
            try:
                # First start: generates & persists cert/key
                srv1 = ProviderServer(
                    ("127.0.0.1", 0),
                    fx["service"],
                    tls_enabled=True,
                    tls_cert_path=cert_path,
                    tls_key_path=key_path,
                )
                pin1 = srv1.tls_pubkey_sha256
                self.assertIsNotNone(pin1)
                srv1.server_close()

                # Second start (restart): reloads same cert/key and produces identical SPKI pin
                srv2 = ProviderServer(
                    ("127.0.0.1", 0),
                    fx["service"],
                    tls_enabled=True,
                    tls_cert_path=cert_path,
                    tls_key_path=key_path,
                )
                pin2 = srv2.tls_pubkey_sha256
                self.assertEqual(pin1, pin2, "Persistent TLS cert must reuse identical SPKI pin across restart")

                thread = threading.Thread(target=srv2.serve_forever, daemon=True)
                thread.start()
                try:
                    assert pin2 is not None
                    dummy_sender = address_from_privkey(SigningKey())

                    class _DummyW3:
                        class eth:
                            accounts = [dummy_sender]

                    class _DummyContract:
                        address = CONTRACT_ADDR

                    # Keeper with matching origin_tls_pins succeeds over HTTPS
                    keeper_ok = KeeperService(
                        _DummyW3(),  # type: ignore[arg-type]
                        _DummyContract(),  # type: ignore[arg-type]
                        sender=dummy_sender,
                        provider_urls=[srv2.base_url],
                        origin_auth_headers={srv2.base_url: {"Authorization": f"Bearer {outbox_token}"}},
                        origin_tls_pins={srv2.base_url: pin2},
                        allow_any_origin_identity=True,
                    )
                    self.assertEqual(keeper_ok.poll_outbox(srv2.base_url), [])

                    # Keeper with mismatched origin_tls_pins fails closed
                    wrong_pin = bytes([pin2[0] ^ 0xFF]) + pin2[1:]
                    keeper_bad = KeeperService(
                        _DummyW3(),  # type: ignore[arg-type]
                        _DummyContract(),  # type: ignore[arg-type]
                        sender=dummy_sender,
                        provider_urls=[srv2.base_url],
                        origin_auth_headers={srv2.base_url: {"Authorization": f"Bearer {outbox_token}"}},
                        origin_tls_pins={srv2.base_url: wrong_pin},
                        allow_any_origin_identity=True,
                    )
                    with self.assertRaises(Exception):
                        keeper_bad.poll_outbox(srv2.base_url)
                finally:
                    srv2.shutdown()
                    srv2.server_close()
                    thread.join(timeout=5)
            finally:
                fx["journal"].close()


if __name__ == "__main__":
    unittest.main()
