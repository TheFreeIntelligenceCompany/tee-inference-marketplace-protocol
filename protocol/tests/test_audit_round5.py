"""Regression tests for Round 4 Daybreak Blue audit fixes (Round 5).

Covers all targeted Round 5 findings:
- H-2: `verify_dcap_tdx_attestation` rejects `compose_hash`-only policy and rejects
       an unapproved `mrtd`/`rtmr3` even when provider JSON claims an approved
       `compose_hash`; accepts `"OK"` TCB status from `dcap-qvl` (and gates
       `"SW_HARDENING_NEEDED"` behind `allow_sw_hardening=True`).
- R3-M1: `BuyerProxyServer` raises `ValueError` when `reconcile_rpc` is passed
         without `reconcile_chain_id`.
- R4-M1: Keeper refreshes chain timestamp each `settle_once()` cycle so a post-reorg
         lower chain timestamp does NOT suppress valid claims.
- R3-M3: Keeper rejects envelopes from an unknown meter offline with ZERO
         `state(channel)` (and ZERO `paidJob`) RPC calls.
- M-13: `ChannelInactive` and `CapExceeded` are NOT permanently persisted to
        quarantine, and `InvalidOrPaidJob` cooldown is <= 5s.
- M-16: Slow-progress HTTP header trickling (1 byte every 0.1s) hits
        `request_total_timeout_sec` and disconnects cleanly.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import socket
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey
from web3.exceptions import ContractLogicError

from timp.buyer import (
    BuyerProxyServer,
    BuyerWallet,
    verify_dcap_tdx_attestation,
)
from timp.enclave import LocalDevSigner
from timp.keeper import (
    DEFAULT_TRANSIENT_COOLDOWN_SEC,
    KeeperService,
)
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    ChannelVerifier,
    DeterministicDevBackend,
    ProviderConfig,
    ProviderServer,
    ProviderService,
)
from timp.wire import (
    AUTH_EOA_ONLY,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    domain_separator,
    envelope_to_dict,
    sign_receipt,
    sign_voucher,
)

CHAIN_ID = 31337
CONTRACT_ADDR = "0x" + "44" * 20
TOKEN_ADDR = "0x" + "55" * 20
MODEL_ID = "timp-round5-model"
RATES = (1_000_000, 500_000, 2_000_000, 2_000_000)


def _build_fake_tdx_quote_v4(
    report_data_32: bytes,
    *,
    mrtd: bytes,
    rtmr3: bytes,
) -> bytes:
    """Build a structurally valid Intel TDX DCAP v4 quote for unit tests."""
    assert len(report_data_32) == 32
    assert len(mrtd) == 48
    assert len(rtmr3) == 48
    header = struct.pack("<HHI", 4, 2, 0x00000081) + (b"\x00" * 40)
    body = bytearray(584)
    body[136:184] = mrtd
    body[472:520] = rtmr3
    body[520:552] = report_data_32
    sig = b"\xee" * 64
    return header + bytes(body) + struct.pack("<I", len(sig)) + sig


def _make_signed_envelope(
    *,
    buyer_sk: SigningKey,
    provider_addr: str,
    meter_sk: SigningKey,
    channel: bytes | None = None,
    valid_until: int = 1_700_001_000,
    ceiling: int = 100,
) -> tuple[ClaimEnvelope, tuple[Any, ...], bytes]:
    """Build a cryptographically valid ClaimEnvelope, on-chain terms tuple, and domain separator."""
    meter_addr = address_from_privkey(meter_sk)
    ch_id = channel if channel is not None else secrets.token_bytes(32)
    sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
    jb = secrets.token_bytes(32)
    release_key = secrets.token_bytes(32)
    enc = b"\x42" * 256
    voucher = JobVoucher(channel=ch_id, job=jb, ceiling=ceiling, valid_until=valid_until)
    vsig = sign_voucher(buyer_sk, sep, voucher)
    receipt = FinalReceipt(
        job=jb,
        counters=MeterCounts(uncached=10, cached=0, visible=5, reasoning=0),
        package_hash=keccak(enc),
        release_hash=keccak(release_key),
    )
    msig = sign_receipt(meter_sk, sep, ch_id, receipt)
    env = ClaimEnvelope(
        channel=ch_id,
        ceiling=ceiling,
        valid_until=valid_until,
        voucher_sig=vsig,
        receipt=receipt,
        witness_sig=msig,
        encrypted=enc,
        release_key=release_key,
    )
    terms_tuple = (
        provider_addr,
        meter_addr,
        b"\x11" * 32,
        valid_until + 3600,
        RATES,
        AUTH_EOA_ONLY,
    )
    return env, terms_tuple, sep


class _StaticVerifier(ChannelVerifier):
    def verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        raise KeyError(channel)


def _make_minimal_provider_server(
    td: str,
    *,
    socket_timeout_sec: float = 5.0,
    request_total_timeout_sec: float = 0.6,
) -> ProviderServer:
    provider_addr = address_from_privkey(SigningKey())
    signer = LocalDevSigner(model_id=MODEL_ID)
    journal = AdmissionJournal(Path(td) / "journal.sqlite")
    cfg = ProviderConfig(
        provider_address=provider_addr,
        chain_id=CHAIN_ID,
        contract_address=CONTRACT_ADDR,
        model_id=MODEL_ID,
        rates=RATES,
    )
    svc = ProviderService(
        cfg,
        signer=signer,
        verifier=_StaticVerifier(),
        journal=journal,
        backend=DeterministicDevBackend(model_id=MODEL_ID),
        clock=lambda: 1_700_000_000,
    )
    return ProviderServer(
        ("127.0.0.1", 0),
        svc,
        tls_enabled=False,
        socket_timeout_sec=socket_timeout_sec,
        request_total_timeout_sec=request_total_timeout_sec,
    )


class TestAuditRound5(unittest.TestCase):
    """Targeted regression tests for Round 4 audit fixes (Round 5)."""

    # ------------------------------------------------------------------
    # H-2: DCAP measurement policy rejects unauthenticated compose_hash
    #      and accepts dcap-qvl "OK" TCB status
    # ------------------------------------------------------------------
    def _make_dcap_fixture(
        self,
        *,
        mrtd: bytes,
        rtmr3: bytes,
        claimed_compose_hash: str | None = None,
    ) -> tuple[dict[str, Any], bytes, str, str]:
        meter_addr = address_from_privkey(SigningKey())
        nonce = secrets.token_bytes(32)
        spki_bytes = secrets.token_bytes(32)
        spki_hex = "0x" + spki_bytes.hex()
        report_data_32 = hashlib.sha256(
            b"timp.attest.v2\x00" + bytes.fromhex(meter_addr[2:]) + spki_bytes + bytes(32) + nonce
        ).digest()
        quote_bytes = _build_fake_tdx_quote_v4(report_data_32, mrtd=mrtd, rtmr3=rtmr3)
        report: dict[str, Any] = {
            "mode": "dstack-tdx",
            "meter_address": meter_addr,
            "tls_pubkey_sha256": spki_hex,
            "report_data_scheme": "timp.attest.v2",
            "e2ee_x25519_pubkey": "0x" + bytes(32).hex(),
            "report_data": "0x" + report_data_32.hex(),
            "tdx_quote": "0x" + quote_bytes.hex(),
        }
        if claimed_compose_hash is not None:
            report["compose_hash"] = claimed_compose_hash
            report["measurements"] = {"compose_hash": claimed_compose_hash}
        return report, nonce, meter_addr, spki_hex

    def test_h2_dcap_rejects_compose_hash_only_policy(self) -> None:
        mrtd = b"\x11" * 48
        rtmr3 = b"\x22" * 48
        approved_compose = "ab" * 32
        report, nonce, meter_addr, spki_hex = self._make_dcap_fixture(
            mrtd=mrtd,
            rtmr3=rtmr3,
            claimed_compose_hash=approved_compose,
        )
        fake_qvl = types.SimpleNamespace(verify=lambda q, c, ts: SimpleNamespace(status="OK"))
        with patch.dict(sys.modules, {"dcap_qvl": fake_qvl}):
            with self.assertRaises(ValueError) as ctx:
                verify_dcap_tdx_attestation(
                    report,
                    nonce,
                    meter_addr,
                    spki_hex,
                    expected_measurements={"compose_hash": approved_compose},
                    collateral_provider=lambda _q: b"collateral",
                    now=1_700_000_000,
                )
        self.assertIn("mrtd/rtmr0..rtmr3", str(ctx.exception))

    def test_h2_dcap_rejects_unapproved_mrtd_rtmr3_despite_approved_compose_hash(self) -> None:
        unapproved_mrtd = b"\x99" * 48
        unapproved_rtmr3 = b"\x88" * 48
        approved_mrtd = (b"\x11" * 48).hex()
        approved_compose = "cd" * 32
        report, nonce, meter_addr, spki_hex = self._make_dcap_fixture(
            mrtd=unapproved_mrtd,
            rtmr3=unapproved_rtmr3,
            claimed_compose_hash=approved_compose,
        )
        fake_qvl = types.SimpleNamespace(verify=lambda q, c, ts: SimpleNamespace(status="OK"))
        with patch.dict(sys.modules, {"dcap_qvl": fake_qvl}):
            # Flat set policy containing only the spoofed compose_hash must fail
            with self.assertRaises(ValueError):
                verify_dcap_tdx_attestation(
                    report,
                    nonce,
                    meter_addr,
                    spki_hex,
                    expected_measurements={approved_compose},
                    collateral_provider=lambda _q: b"collateral",
                    now=1_700_000_000,
                )
            # Mapping policy on mrtd must fail when quote mrtd does not match
            with self.assertRaises(ValueError):
                verify_dcap_tdx_attestation(
                    report,
                    nonce,
                    meter_addr,
                    spki_hex,
                    expected_measurements={"mrtd": approved_mrtd},
                    collateral_provider=lambda _q: b"collateral",
                    now=1_700_000_000,
                )

    def test_h2_dcap_accepts_ok_tcb_status_and_gates_sw_hardening(self) -> None:
        mrtd = b"\x11" * 48
        rtmr3 = b"\x22" * 48
        report, nonce, meter_addr, spki_hex = self._make_dcap_fixture(mrtd=mrtd, rtmr3=rtmr3)

        # Current dcap-qvl returns "OK"
        fake_qvl_ok = types.SimpleNamespace(verify=lambda q, c, ts: SimpleNamespace(status="OK"))
        with patch.dict(sys.modules, {"dcap_qvl": fake_qvl_ok}):
            verify_dcap_tdx_attestation(
                report,
                nonce,
                meter_addr,
                spki_hex,
                expected_measurements={"mrtd": mrtd.hex(), "rtmr3": rtmr3.hex()},
                collateral_provider=lambda _q: b"collateral",
                now=1_700_000_000,
            )

        # SW_HARDENING_NEEDED is rejected by default, accepted only with allow_sw_hardening=True
        fake_qvl_sw = types.SimpleNamespace(
            verify=lambda q, c, ts: SimpleNamespace(status="SW_HARDENING_NEEDED")
        )
        with patch.dict(sys.modules, {"dcap_qvl": fake_qvl_sw}):
            with self.assertRaises(ValueError):
                verify_dcap_tdx_attestation(
                    report,
                    nonce,
                    meter_addr,
                    spki_hex,
                    expected_measurements={"mrtd": mrtd.hex()},
                    collateral_provider=lambda _q: b"collateral",
                    now=1_700_000_000,
                )
            verify_dcap_tdx_attestation(
                report,
                nonce,
                meter_addr,
                spki_hex,
                expected_measurements={"mrtd": mrtd.hex()},
                collateral_provider=lambda _q: b"collateral",
                now=1_700_000_000,
                allow_sw_hardening=True,
            )

        # CONFIGURATION_NEEDED is rejected even when allow_sw_hardening=True
        fake_qvl_cfg = types.SimpleNamespace(
            verify=lambda q, c, ts: SimpleNamespace(status="CONFIGURATION_NEEDED")
        )
        with patch.dict(sys.modules, {"dcap_qvl": fake_qvl_cfg}):
            with self.assertRaises(ValueError):
                verify_dcap_tdx_attestation(
                    report,
                    nonce,
                    meter_addr,
                    spki_hex,
                    expected_measurements={"mrtd": mrtd.hex()},
                    collateral_provider=lambda _q: b"collateral",
                    now=1_700_000_000,
                    allow_sw_hardening=True,
                )

    # ------------------------------------------------------------------
    # R3-M1: BuyerProxyServer requires reconcile_chain_id with reconcile_rpc
    # ------------------------------------------------------------------
    def test_r3_m1_buyer_proxy_requires_reconcile_chain_id_for_reconcile_rpc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wallet = BuyerWallet(
                Path(td) / "wallet.sqlite",
                SigningKey(),
                reader_private_key=X25519PrivateKey.generate(),
            )
            try:
                with self.assertRaises(ValueError) as ctx:
                    BuyerProxyServer(
                        ("127.0.0.1", 0),
                        wallet,
                        "test-api-key",
                        reconcile_rpc="http://127.0.0.1:8545",
                    )
                self.assertIn("reconcile_chain_id", str(ctx.exception))

                # Explicit reconcile_chain_id succeeds
                srv = BuyerProxyServer(
                    ("127.0.0.1", 0),
                    wallet,
                    "test-api-key",
                    reconcile_rpc="http://127.0.0.1:8545",
                    reconcile_chain_id=CHAIN_ID,
                )
                srv.server_close()
            finally:
                wallet.close()

    # ------------------------------------------------------------------
    # R4-M1: Keeper refreshes chain timestamp each settle_once() cycle
    #        so a post-reorg lower timestamp does NOT suppress valid claims
    # ------------------------------------------------------------------
    def test_r4_m1_keeper_refreshes_chain_timestamp_after_reorg(self) -> None:
        buyer_sk = SigningKey()
        buyer_addr = address_from_privkey(buyer_sk)
        provider_addr = address_from_privkey(SigningKey())
        meter_sk = SigningKey()
        keeper_sender = address_from_privkey(SigningKey())

        env, terms_tuple, sep = _make_signed_envelope(
            buyer_sk=buyer_sk,
            provider_addr=provider_addr,
            meter_sk=meter_sk,
            valid_until=1_700_000_050,
            ceiling=100,
        )

        head_state = {"number": 200, "hash": b"\xaa" * 32, "timestamp": 1_700_000_030}
        tx_sent: list[bytes] = []

        class _SettleContract:
            address = CONTRACT_ADDR

            class events:
                @staticmethod
                def Delivered() -> Any:
                    class _E:
                        @staticmethod
                        def process_receipt(receipt: Any, errors: Any = None) -> list[Any]:
                            return []

                    return _E()

                @staticmethod
                def Skipped() -> Any:
                    class _E:
                        @staticmethod
                        def process_receipt(receipt: Any, errors: Any = None) -> list[Any]:
                            return []

                    return _E()

            class functions:
                @staticmethod
                def domainSeparator() -> Any:
                    class _F:
                        @staticmethod
                        def call() -> bytes:
                            return sep

                    return _F()

                @staticmethod
                def state(ch: bytes) -> Any:
                    class _F:
                        @staticmethod
                        def call() -> tuple[Any, ...]:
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
                            return 150_000

                        @staticmethod
                        def call(tx: Any = None) -> Any:
                            return None

                        @staticmethod
                        def transact(tx: Any = None) -> bytes:
                            txh = secrets.token_bytes(32)
                            tx_sent.append(txh)
                            return txh

                    return _F()

        class _ReorgEth:
            accounts = [keeper_sender]
            chain_id = CHAIN_ID
            gas_price = 1_000_000_000

            @property
            def block_number(self) -> int:
                return head_state["number"]

            @staticmethod
            def get_balance(addr: str) -> int:
                return 10**18

            @staticmethod
            def get_block(ident: Any) -> dict[str, Any]:
                return dict(head_state)

            @staticmethod
            def wait_for_transaction_receipt(txh: bytes, timeout: float = 120) -> dict[str, Any]:
                return {
                    "status": 1,
                    "blockNumber": head_state["number"],
                    "blockHash": head_state["hash"],
                    "gasUsed": 100_000,
                    "transactionHash": txh,
                    "logs": [],
                }

        class _ReorgW3:
            eth = _ReorgEth()

        keeper = KeeperService(
            _ReorgW3(),  # type: ignore[arg-type]
            _SettleContract(),  # type: ignore[arg-type]
            sender=keeper_sender,
            confirmations=0,
            deadline_margin_sec=30,
            allow_any_origin_identity=True,
        )

        # Cycle 1: timestamp=1_700_000_030 -> valid_until (50) <= 30 + 30 -> expired-filtered
        rep1 = keeper.settle_once(envelopes=[env], use_single_claim=True)
        self.assertEqual(len(rep1.expired_filtered), 1)
        self.assertEqual(len(rep1.tx_hashes), 0)
        self.assertEqual(len(tx_sent), 0)

        # Reorg to an alternate history with a LOWER timestamp (1_700_000_000)
        head_state["number"] = 200
        head_state["hash"] = b"\xbb" * 32
        head_state["timestamp"] = 1_700_000_000

        # Cycle 2: keeper MUST refresh chain head timestamp and settle the now-valid claim
        rep2 = keeper.settle_once(envelopes=[env], use_single_claim=True)
        self.assertEqual(rep2.expired_filtered, [])
        self.assertEqual(len(rep2.tx_hashes), 1)
        self.assertEqual(len(tx_sent), 1)

    # ------------------------------------------------------------------
    # R3-M3: Keeper rejects unknown-meter envelopes offline with ZERO
    #        state(channel) RPC calls
    # ------------------------------------------------------------------
    def test_r3_m3_keeper_rejects_unknown_meter_offline_zero_state_rpcs(self) -> None:
        buyer_sk = SigningKey()
        provider_addr = address_from_privkey(SigningKey())
        authorized_meter_sk = SigningKey()
        authorized_meter_addr = address_from_privkey(authorized_meter_sk)
        unknown_meter_sk = SigningKey()
        keeper_sender = address_from_privkey(SigningKey())

        # Build 3 structurally valid envelopes on unique random channels signed by an UNKNOWN meter
        sep = domain_separator(CHAIN_ID, CONTRACT_ADDR)
        rogue_envs = [
            _make_signed_envelope(
                buyer_sk=buyer_sk,
                provider_addr=provider_addr,
                meter_sk=unknown_meter_sk,
                valid_until=1_700_001_000,
                ceiling=100,
            )[0]
            for _ in range(3)
        ]

        outbox_payload = json.dumps(
            {"envelopes": [envelope_to_dict(e) for e in rogue_envs]}
        ).encode("utf-8")

        class _OutboxHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(outbox_payload)))
                self.end_headers()
                self.wfile.write(outbox_payload)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

        state_calls = 0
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
                def state(ch: bytes) -> Any:
                    class _F:
                        @staticmethod
                        def call() -> tuple[Any, ...]:
                            nonlocal state_calls
                            state_calls += 1
                            raise AssertionError("state(channel) must NOT be called for unknown meter")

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

        srv = HTTPServer(("127.0.0.1", 0), _OutboxHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            keeper = KeeperService(
                _FakeW3(),  # type: ignore[arg-type]
                _CountingContract(),  # type: ignore[arg-type]
                sender=keeper_sender,
                provider_urls=[url],
                confirmations=0,
                allowed_identities_by_origin={url: [(provider_addr, authorized_meter_addr)]},
                allow_any_origin_identity=False,
            )
            report = keeper.settle_once()
            self.assertEqual(
                state_calls,
                0,
                "R3-M3: state(channel) RPC must NEVER be called for envelopes signed by an unknown meter",
            )
            self.assertEqual(paid_job_calls, 0)
            self.assertEqual(len(report.skipped), 3)
            self.assertTrue(
                all(s.reason == "local_invalid:untrusted_origin_identity" for s in report.skipped)
            )
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    # ------------------------------------------------------------------
    # M-13: ChannelInactive and CapExceeded are NOT permanently persisted;
    #       InvalidOrPaidJob cooldown is <= 5s
    # ------------------------------------------------------------------
    def test_m13_reorg_sensitive_reverts_not_persisted_and_cooldown_le_5s(self) -> None:
        self.assertLessEqual(DEFAULT_TRANSIENT_COOLDOWN_SEC, 5.0)

        buyer_sk = SigningKey()
        buyer_addr = address_from_privkey(buyer_sk)
        provider_addr = address_from_privkey(SigningKey())
        meter_sk = SigningKey()
        keeper_sender = address_from_privkey(SigningKey())

        for revert_name in ("ChannelInactive", "CapExceeded", "InvalidOrPaidJob"):
            with self.subTest(revert=revert_name), tempfile.TemporaryDirectory() as td:
                qpath = Path(td) / "quarantine.json"
                env, terms_tuple, sep = _make_signed_envelope(
                    buyer_sk=buyer_sk,
                    provider_addr=provider_addr,
                    meter_sk=meter_sk,
                    valid_until=1_700_001_000,
                    ceiling=100,
                )
                selector = keccak(text=f"{revert_name}()")[:4]

                class _RevertingContract:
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
                        def state(ch: bytes) -> Any:
                            class _F:
                                @staticmethod
                                def call() -> tuple[Any, ...]:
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
                                        f"execution reverted: {revert_name}()",
                                        data="0x" + selector.hex(),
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
                    _RevertingContract(),  # type: ignore[arg-type]
                    sender=keeper_sender,
                    confirmations=0,
                    quarantine_path=qpath,
                    allow_any_origin_identity=True,
                )
                keeper.settle_once(envelopes=[env], use_single_claim=True)

                # Transient in-memory cooldown is active immediately and bounded to <= 5s
                self.assertTrue(keeper.is_quarantined(env))
                self.assertLessEqual(keeper._transient_cooldown_ttl(), 5.0)
                self.assertEqual(len(keeper._transient_cooldown), 1)
                bucket = next(iter(keeper._transient_cooldown.values()))
                self.assertEqual(len(bucket), 1)

                # Must NOT be persisted to permanent quarantine dict or disk
                self.assertEqual(keeper._quarantine, {})
                if qpath.exists():
                    self.assertEqual(json.loads(qpath.read_text(encoding="utf-8")), {})

                # Fresh KeeperService reloading from disk must NOT see env as quarantined
                keeper2 = KeeperService(
                    _FakeW3(),  # type: ignore[arg-type]
                    _RevertingContract(),  # type: ignore[arg-type]
                    sender=keeper_sender,
                    confirmations=0,
                    quarantine_path=qpath,
                    allow_any_origin_identity=True,
                )
                self.assertFalse(keeper2.is_quarantined(env))

    # ------------------------------------------------------------------
    # M-16: Slow-progress HTTP header trickling (1 byte every 0.1s)
    #       hits request_total_timeout_sec and disconnects cleanly
    # ------------------------------------------------------------------
    def test_m16_slow_progress_header_trickling_hits_total_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            server = _make_minimal_provider_server(
                td,
                socket_timeout_sec=5.0,
                request_total_timeout_sec=0.6,
            )
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                port = server.server_address[1]
                # Send a valid request line first, then trickle a header 1 byte every 0.1s.
                # Total header length = 30 bytes => 3.0s if unbounded, well below socket_timeout_sec=5.0
                # per byte, so only the strict monotonic request_total_timeout_sec (0.6s) cuts it off.
                trickle_header = b"X-Slow-Header: " + (b"a" * 30) + b"\r\n\r\n"
                t0 = time.monotonic()
                timed_out_or_closed = False
                response_bytes = b""

                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
                    sock.settimeout(2.0)
                    sock.sendall(b"GET /v1/attestation HTTP/1.1\r\n")
                    for idx in range(len(trickle_header)):
                        time.sleep(0.1)
                        try:
                            sock.sendall(trickle_header[idx : idx + 1])
                        except (BrokenPipeError, ConnectionResetError, OSError):
                            timed_out_or_closed = True
                            break
                        # Check non-blocking if server already sent 408 and closed
                        sock.settimeout(0.01)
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
                        finally:
                            sock.settimeout(2.0)

                    if not timed_out_or_closed:
                        try:
                            response_bytes += sock.recv(4096)
                            if response_bytes == b"" or b"408" in response_bytes:
                                timed_out_or_closed = True
                        except (BrokenPipeError, ConnectionResetError, OSError):
                            timed_out_or_closed = True

                elapsed = time.monotonic() - t0
                self.assertTrue(
                    timed_out_or_closed,
                    f"M-16: server failed to disconnect slow header trickler (resp={response_bytes!r})",
                )
                self.assertLess(
                    elapsed,
                    2.5,
                    f"M-16: slow header trickler was not cut off near request_total_timeout_sec=0.6s (took {elapsed:.2f}s)",
                )
                if response_bytes:
                    self.assertIn(b"408", response_bytes)
            finally:
                server.shutdown()
                server.server_close()
                t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
