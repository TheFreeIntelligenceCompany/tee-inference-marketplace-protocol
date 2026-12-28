"""TIMP v1 Provider HTTP gateway, SQLite WAL admission journal, and inference backends.

Implements:
- `AdmissionJournal`: SQLite WAL (`BEGIN IMMEDIATE`, `synchronous=FULL`) tracking
  confirmed channel state, reserved ceilings, settled claims, and durable outbox
  `ClaimEnvelope` records.
- `InferenceBackend` ABC + `DeterministicDevBackend` and `OpenAICompatBackend`
  (stdlib `urllib.request` client for vLLM, SGLang, and OpenRouter `:tee`).
- `ChannelVerifier` ABC + `Web3ChannelVerifier` and `StaticChannelVerifier`.
- `ProviderService` & `ProviderServer` (`ThreadingHTTPServer`) serving:
  - `GET /healthz`
  - `GET /v1/quote`
  - `GET /v1/attestation?nonce=<hex>`
  - `POST /v1/infer`
  - `GET /v1/outbox`
  - `POST /v1/outbox/ack`
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator, Mapping, Sequence
import copy
from dataclasses import dataclass, replace
import datetime
from email.utils import parsedate_to_datetime
import hashlib
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import random
import secrets
import shutil
import socket
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak, to_checksum_address
from nacl.public import PrivateKey as X25519PrivateKey
from nacl.public import PublicKey as X25519PublicKey
from nacl.public import SealedBox

from timp.e2ee import (
    UnsealedE2EERequest,
    format_x25519_pubkey,
    open_e2ee_request,
    seal_e2ee_payload,
)
from timp.enclave import DstackTdxSigner, LocalDevSigner, MeterSigner
from timp.execution_evidence import (
    ConfidentialExecutionProfile,
    SignedExecutionStatement,
    create_job_commitment,
    encrypted_execution_package_size,
)
from timp.settings import (
    NormalizedSettings,
    SettingsValidationError,
    STRICT_PROFILE_MAX_TOKENS,
    compare_settings,
    normalize_settings,
)
from timp.wire import (
    AUTH_EOA_ONLY,
    MAX_BLOCK_AGE,
    MAX_PACKAGE,
    PUBLIC_CHAIN_IDS,
    RATE_DENOMINATOR,
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    canonical_request_job_id,
    compute_charge,
    domain_separator,
    encrypt_delivery,
    envelope_to_dict,
    estimate_prompt_tokens as wire_estimate_prompt_tokens,
    receipt_digest,
    terms_to_dict,
    verify_voucher,
)
from timp.synthetic_execution import SyntheticExecutionProfile

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
DELIVERED_EVENT_TOPIC0: bytes = keccak(text="Delivered(bytes32,bytes32,bytes32,uint128)")
DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES = 1_048_576
DEFAULT_MAX_UPSTREAM_ERROR_BYTES = 8_192
DEFAULT_MAX_HEADER_LINE_BYTES = 8_192
DEFAULT_MAX_TOTAL_HEADER_BYTES = 16_384
DEFAULT_MAX_HEADER_COUNT = 64
# Exact delivery encryption overhead: AAD(116) + SealedBox(48) + XChaCha20-Poly1305(24+16) = 204 bytes
_DELIVERY_ENCRYPTION_OVERHEAD_BYTES = 204
_DELIVERY_JSON_ENVELOPE_OVERHEAD_BYTES = 256
# Conservative UTF-8 + JSON-escape budget per generated output token (~4,000 usable output
# tokens within the 32 KB MAX_PACKAGE hard limit; post-encryption MAX_PACKAGE check still enforces the bound)
_MAX_BYTES_PER_OUTPUT_TOKEN = 8
# Max bind variables per SQL IN (...) clause to stay well below SQLite's bind limit (R3-M2)
_SQL_IN_CHUNK_SIZE = 50
# Maximum Retry-After delay honored on transient RPC responses (L-2)
_MAX_RETRY_AFTER_SEC = 30.0
_RPC_PATIENCE_SEC = 8.0  # In all, for one read: buyers and other jobs wait for it.

# Minimal ABI subset of BilateralChannel / DeliveryChannel needed for confirmed reads.
CHANNEL_CONTRACT_ABI: list[dict[str, Any]] = [
    {
        "inputs": [],
        "name": "domainSeparator",
        "outputs": [{"internalType": "bytes32", "name": "", "type": "bytes32"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "channel", "type": "bytes32"}],
        "name": "state",
        "outputs": [
            {
                "components": [
                    {
                        "components": [
                            {"internalType": "address", "name": "provider", "type": "address"},
                            {"internalType": "address", "name": "meter", "type": "address"},
                            {"internalType": "bytes32", "name": "reader", "type": "bytes32"},
                            {"internalType": "uint64", "name": "deadline", "type": "uint64"},
                            {"internalType": "uint32[4]", "name": "rates", "type": "uint32[4]"},
                            {"internalType": "uint8", "name": "authMode", "type": "uint8"},
                        ],
                        "internalType": "struct BilateralChannel.Terms",
                        "name": "terms",
                        "type": "tuple",
                    },
                    {"internalType": "address", "name": "buyer", "type": "address"},
                    {"internalType": "uint128", "name": "deposited", "type": "uint128"},
                    {"internalType": "uint128", "name": "spent", "type": "uint128"},
                    {"internalType": "bool", "name": "closed", "type": "bool"},
                ],
                "internalType": "struct BilateralChannel.Channel",
                "name": "",
                "type": "tuple",
            }
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "", "type": "bytes32"},
            {"internalType": "bytes32", "name": "", "type": "bytes32"},
        ],
        "name": "paidJob",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
]


def compute_spki_sha256_from_cert_pem(cert_pem: bytes) -> bytes:
    """Compute the 32-byte SHA-256 fingerprint of an X.509 certificate's DER SPKI."""
    cert = x509.load_pem_x509_certificate(cert_pem)
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki_der).digest()


def generate_ephemeral_tls_cert(
    *,
    common_name: str = "timp-provider",
    san_dns: Sequence[str] = ("localhost",),
    san_ips: Sequence[str] = ("127.0.0.1", "::1"),
    valid_days: int = 365,
    private_key_pem: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:
    """Generate a self-signed ECDSA P-256 X.509 cert for enclave TLS termination.

    If `private_key_pem` is provided (e.g. derived deterministically from dstack or
    loaded from persistent storage), the certificate is signed with that key so the
    SPKI pin stays stable across restarts.

    Returns `(cert_pem, key_pem, spki_sha256)`.
    """
    if private_key_pem is not None:
        key: Any = serialization.load_pem_private_key(private_key_pem, password=None)
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    san_entries: list[x509.GeneralName] = []
    for dns_name in san_dns:
        cleaned = dns_name.strip()
        if cleaned:
            san_entries.append(x509.DNSName(cleaned))
    for ip_str in san_ips:
        cleaned = ip_str.strip()
        if cleaned:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(cleaned)))

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=max(1, int(valid_days))))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    spki_sha256 = compute_spki_sha256_from_cert_pem(cert_pem)
    return cert_pem, key_pem, spki_sha256


class ProviderError(Exception):
    """Structured error mapped cleanly to an HTTP response."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _from_hex(value: Any, *, expected_len: int | None = None, name: str = "value") -> bytes:
    if not isinstance(value, str):
        raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_hex", f"{name} must be a hex string")
    raw_hex = value[2:] if value.startswith(("0x", "0X")) else value
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_hex", f"{name} is not valid hex") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ProviderError(
            HTTPStatus.BAD_REQUEST,
            "invalid_length",
            f"{name} must be {expected_len} bytes, got {len(raw)}",
        )
    return raw


def _require_nonneg_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def validate_x25519_reader_key(reader_pk: bytes) -> None:
    """Validate an X25519 buyer reader public key with the actual PyNaCl SealedBox primitive.

    Rejects all-zero, malformed, or low-order curve points before reserving capacity
    or spending inference compute.
    """
    if not isinstance(reader_pk, (bytes, bytearray)) or len(reader_pk) != 32:
        raise ProviderError(
            HTTPStatus.BAD_REQUEST,
            "invalid_reader_key",
            "buyer reader public key must be 32 bytes",
        )
    raw = bytes(reader_pk)
    if raw == b"\x00" * 32:
        raise ProviderError(
            HTTPStatus.BAD_REQUEST,
            "invalid_reader_key",
            "buyer reader public key must not be all-zero",
        )
    try:
        SealedBox(X25519PublicKey(raw)).encrypt(b"")
    except Exception as exc:
        raise ProviderError(
            HTTPStatus.BAD_REQUEST,
            "invalid_reader_key",
            f"buyer reader public key rejected by X25519 sealing primitive: {exc}",
        ) from exc


# ---------------------------------------------------------------------------
# Admission Journal (SQLite WAL + BEGIN IMMEDIATE)
# ---------------------------------------------------------------------------


_MAX_ACK_ITEMS = 100


class AdmissionJournal:
    """Durable SQLite WAL journal for channel capacity reservations and claim outbox.

    All mutations execute inside `BEGIN IMMEDIATE` transactions with `synchronous=FULL`
    so reservations cannot over-commit channel deposits across concurrent HTTP workers
    and committed `ClaimEnvelope` records survive crashes before HTTP 200 is sent.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(
            self.path,
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self._init_schema()

    def _init_schema(self) -> None:
        """Create journal tables, migrate columns, and repair legacy inconsistent settled rows (L-2)."""
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS channels (
                channel BLOB PRIMARY KEY,
                buyer TEXT NOT NULL,
                confirmed_deposit TEXT NOT NULL,
                confirmed_spent TEXT NOT NULL,
                confirmed_block INTEGER NOT NULL DEFAULT 0,
                confirmed_block_hash TEXT,
                reservation_gen INTEGER NOT NULL DEFAULT 0,
                deadline INTEGER NOT NULL,
                terms_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS jobs (
                channel BLOB NOT NULL,
                job BLOB NOT NULL,
                buyer TEXT NOT NULL,
                ceiling TEXT NOT NULL,
                valid_until INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(
                    status IN ('reserved', 'committed', 'settling', 'settled', 'expired', 'failed')
                ),
                actual_charge TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (channel, job)
            );

            CREATE INDEX IF NOT EXISTS idx_jobs_active_channel
                ON jobs (channel)
                WHERE status IN ('reserved', 'committed', 'settling');

            CREATE TABLE IF NOT EXISTS claim_envelopes (
                channel BLOB NOT NULL,
                job BLOB NOT NULL,
                buyer TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                valid_until INTEGER NOT NULL,
                settled INTEGER NOT NULL DEFAULT 0 CHECK(settled IN (0, 1)),
                expired INTEGER NOT NULL DEFAULT 0 CHECK(expired IN (0, 1)),
                tx_hash TEXT,
                settled_block INTEGER,
                settled_block_hash TEXT,
                provenance_verified INTEGER NOT NULL DEFAULT 1 CHECK(provenance_verified IN (0, 1)),
                provisional_tx_hash TEXT,
                provisional_block INTEGER,
                provisional_block_hash TEXT,
                created_at INTEGER NOT NULL,
                settled_at INTEGER,
                PRIMARY KEY (channel, job)
            );

            CREATE INDEX IF NOT EXISTS idx_outbox_unsettled
                ON claim_envelopes (settled, expired, valid_until)
                WHERE settled = 0 AND expired = 0;

            CREATE TABLE IF NOT EXISTS idempotent_streams (
                channel BLOB NOT NULL,
                idempotency_key TEXT NOT NULL,
                job BLOB NOT NULL,
                buyer TEXT NOT NULL,
                model TEXT NOT NULL,
                finish_reason TEXT NOT NULL,
                usage_json TEXT NOT NULL,
                actual_charge TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (channel, idempotency_key)
            );
            """
        )
        self._ensure_channel_columns()
        self._ensure_claim_envelope_columns_and_repair_legacy()
        self.db.execute("CREATE TABLE IF NOT EXISTS revoked_token (sha256 TEXT PRIMARY KEY)")
        # Of a job whose time ended: NULL until the chain was asked, then 1 if nobody was paid for it, else 0.
        if "lost" not in {row["name"] for row in self.db.execute("PRAGMA table_info(claim_envelopes)")}:
            self.db.execute("ALTER TABLE claim_envelopes ADD COLUMN lost INTEGER")

    def _ensure_channel_columns(self) -> None:
        """Migrate existing SQLite databases to include H-1 anchor and generation columns."""
        existing = {
            row["name"] for row in self.db.execute("PRAGMA table_info(channels)").fetchall()
        }
        if "confirmed_block" not in existing:
            self.db.execute("ALTER TABLE channels ADD COLUMN confirmed_block INTEGER NOT NULL DEFAULT 0")
        if "confirmed_block_hash" not in existing:
            self.db.execute("ALTER TABLE channels ADD COLUMN confirmed_block_hash TEXT")
        if "reservation_gen" not in existing:
            self.db.execute("ALTER TABLE channels ADD COLUMN reservation_gen INTEGER NOT NULL DEFAULT 0")

    def _ensure_claim_envelope_columns_and_repair_legacy(self) -> None:
        """Migrate `claim_envelopes` provenance column and repair inconsistent legacy settled rows (L-2)."""
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                existing = {
                    row["name"]
                    for row in self.db.execute("PRAGMA table_info(claim_envelopes)").fetchall()
                }
                if "provenance_verified" not in existing:
                    # Legacy migrated rows start with provenance_verified = 0; unsettled rows get 1.
                    self.db.execute(
                        "ALTER TABLE claim_envelopes ADD COLUMN provenance_verified "
                        "INTEGER NOT NULL DEFAULT 0 CHECK(provenance_verified IN (0, 1))"
                    )
                    self.db.execute(
                        "UPDATE claim_envelopes SET provenance_verified = 1 WHERE settled = 0"
                    )

                # Repair any settled rows with partial/inconsistent inclusion provenance or
                # stale provisional hints by clearing incomplete coordinates and marking unverified.
                self.db.execute(
                    """
                    UPDATE claim_envelopes
                    SET tx_hash = NULL,
                        settled_block = NULL,
                        settled_block_hash = NULL,
                        provisional_tx_hash = NULL,
                        provisional_block = NULL,
                        provisional_block_hash = NULL,
                        provenance_verified = 0
                    WHERE settled = 1
                      AND (
                          (tx_hash IS NOT NULL AND (settled_block IS NULL OR settled_block_hash IS NULL))
                          OR (tx_hash IS NULL AND (settled_block IS NOT NULL OR settled_block_hash IS NOT NULL))
                          OR provisional_tx_hash IS NOT NULL
                          OR provisional_block IS NOT NULL
                          OR provisional_block_hash IS NOT NULL
                      )
                    """
                )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def channel_reservation_gen(self, channel: bytes) -> int:
        """Return the current reservation generation for `channel` (0 if unseen)."""
        with self._lock:
            row = self.db.execute(
                "SELECT reservation_gen FROM channels WHERE channel = ?",
                (channel,),
            ).fetchone()
            return int(row["reservation_gen"]) if row is not None else 0

    def reserve(
        self,
        *,
        channel: bytes,
        job: bytes,
        buyer: str,
        terms: ChannelTerms,
        confirmed_deposit: int,
        confirmed_spent: int,
        ceiling: int,
        valid_until: int,
        now: int | None = None,
        confirmed_block: int = 0,
        confirmed_block_hash: str | None = None,
        expected_reservation_gen: int | None = None,
    ) -> None:
        """Atomically verify snapshot freshness, record confirmed balance, and reserve `ceiling`."""
        ts = int(time.time()) if now is None else int(now)
        buyer_cs = to_checksum_address(buyer)
        block_num = max(0, int(confirmed_block))
        terms_json = json.dumps(terms_to_dict(terms), sort_keys=True, separators=(",", ":"))

        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                ch_row = self.db.execute(
                    """
                    SELECT confirmed_spent, confirmed_block, confirmed_block_hash, reservation_gen
                    FROM channels WHERE channel = ?
                    """,
                    (channel,),
                ).fetchone()

                if ch_row is not None:
                    stored_spent = int(ch_row["confirmed_spent"])
                    stored_block = int(ch_row["confirmed_block"])
                    stored_gen = int(ch_row["reservation_gen"])
                    if expected_reservation_gen is not None and stored_gen != expected_reservation_gen:
                        raise ProviderError(
                            HTTPStatus.CONFLICT,
                            "stale_channel_snapshot",
                            "channel reservation generation changed before admission; retry with fresh state",
                        )
                    if confirmed_spent < stored_spent:
                        raise ProviderError(
                            HTTPStatus.CONFLICT,
                            "stale_channel_snapshot",
                            "channel confirmed_spent snapshot regressed behind journal state",
                        )
                    if block_num > 0 and stored_block > 0 and block_num < stored_block:
                        raise ProviderError(
                            HTTPStatus.CONFLICT,
                            "stale_channel_snapshot",
                            "channel anchor block snapshot is older than journal state",
                        )
                    effective_spent = max(stored_spent, confirmed_spent)
                    effective_block = max(stored_block, block_num)
                    effective_block_hash = (
                        confirmed_block_hash
                        if (block_num >= stored_block and confirmed_block_hash)
                        else ch_row["confirmed_block_hash"]
                    )
                else:
                    if expected_reservation_gen is not None and expected_reservation_gen != 0:
                        raise ProviderError(
                            HTTPStatus.CONFLICT,
                            "stale_channel_snapshot",
                            "unexpected reservation generation for unseen channel",
                        )
                    effective_spent = confirmed_spent
                    effective_block = block_num
                    effective_block_hash = confirmed_block_hash

                available = confirmed_deposit - effective_spent
                if ceiling <= 0 or ceiling > available:
                    raise ProviderError(
                        HTTPStatus.PAYMENT_REQUIRED,
                        "insufficient_channel_balance",
                        "voucher ceiling exceeds available confirmed channel balance",
                    )

                self.db.execute(
                    """
                    INSERT INTO channels (
                        channel, buyer, confirmed_deposit, confirmed_spent,
                        confirmed_block, confirmed_block_hash, reservation_gen,
                        deadline, terms_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                    ON CONFLICT(channel) DO UPDATE SET
                        buyer = excluded.buyer,
                        confirmed_deposit = excluded.confirmed_deposit,
                        confirmed_spent = excluded.confirmed_spent,
                        confirmed_block = excluded.confirmed_block,
                        confirmed_block_hash = excluded.confirmed_block_hash,
                        deadline = excluded.deadline,
                        terms_json = excluded.terms_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        channel,
                        buyer_cs,
                        str(confirmed_deposit),
                        str(effective_spent),
                        effective_block,
                        effective_block_hash,
                        terms.deadline,
                        terms_json,
                        ts,
                    ),
                )
                existing = self.db.execute(
                    "SELECT status FROM jobs WHERE channel = ? AND job = ?",
                    (channel, job),
                ).fetchone()
                if existing is not None:
                    raise ProviderError(
                        HTTPStatus.CONFLICT,
                        "duplicate_job",
                        f"job already recorded with status '{existing['status']}'",
                    )

                rows = self.db.execute(
                    """
                    SELECT ceiling FROM jobs
                    WHERE channel = ? AND status IN ('reserved', 'committed', 'settling')
                    """,
                    (channel,),
                ).fetchall()
                outstanding = sum(int(row["ceiling"]) for row in rows)
                if outstanding + ceiling > available:
                    raise ProviderError(
                        HTTPStatus.PAYMENT_REQUIRED,
                        "capacity_exceeded",
                        "reserved ceilings exceed confirmed channel capacity",
                    )

                self.db.execute(
                    """
                    INSERT INTO jobs (
                        channel, job, buyer, ceiling, valid_until,
                        status, actual_charge, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'reserved', NULL, ?, ?)
                    """,
                    (channel, job, buyer_cs, str(ceiling), valid_until, ts, ts),
                )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def release_reservation(self, channel: bytes, job: bytes, *, now: int | None = None) -> None:
        """Mark an uncommitted reservation as failed so its ceiling capacity is freed."""
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    """
                    UPDATE jobs SET status = 'failed', updated_at = ?
                    WHERE channel = ? AND job = ? AND status = 'reserved'
                    """,
                    (ts, channel, job),
                )
                if cur.rowcount > 0:
                    self.db.execute(
                        """
                        UPDATE channels
                        SET reservation_gen = reservation_gen + 1,
                            updated_at = ?
                        WHERE channel = ?
                        """,
                        (ts, channel),
                    )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def release_abandoned(self) -> None:
        """Free what an earlier process reserved for requests that it never finished.

        Call only before this process accepts requests. Otherwise a crash blocks a buyer's deposit
        until its authorization ends.
        """
        with self._lock:
            rows = self.db.execute("SELECT channel, job FROM jobs WHERE status = 'reserved'").fetchall()
        for row in rows:
            self.release_reservation(bytes(row["channel"]), bytes(row["job"]))

    def get_idempotent_stream(self, channel: bytes, idempotency_key: str) -> dict[str, Any] | None:
        """Look up a previously committed streamed completion by `(channel, idempotency_key)`."""
        with self._lock:
            row = self.db.execute(
                """
                SELECT channel, idempotency_key, job, buyer, model,
                       finish_reason, usage_json, actual_charge,
                       envelope_json, created_at
                FROM idempotent_streams
                WHERE channel = ? AND idempotency_key = ?
                """,
                (channel, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return {
            "channel": bytes(row["channel"]),
            "idempotency_key": str(row["idempotency_key"]),
            "job": bytes(row["job"]),
            "buyer": str(row["buyer"]),
            "model": str(row["model"]),
            "finish_reason": str(row["finish_reason"]),
            "usage": json.loads(row["usage_json"]),
            "actual_charge": int(row["actual_charge"]),
            "envelope": json.loads(row["envelope_json"]),
            "created_at": int(row["created_at"]),
        }

    def commit_envelope(
        self,
        *,
        envelope: ClaimEnvelope,
        buyer: str,
        actual_charge: int,
        now: int | None = None,
        idempotent_stream: Mapping[str, Any] | None = None,
    ) -> None:
        """Durably persist a signed `ClaimEnvelope` into the outbox and mark job `committed`."""
        ts = int(time.time()) if now is None else int(now)
        buyer_cs = to_checksum_address(buyer)
        envelope_json = json.dumps(
            envelope_to_dict(envelope),
            sort_keys=True,
            separators=(",", ":"),
        )
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    """
                    UPDATE jobs
                    SET status = 'committed', actual_charge = ?, updated_at = ?
                    WHERE channel = ? AND job = ? AND status = 'reserved'
                    """,
                    (str(actual_charge), ts, envelope.channel, envelope.receipt.job),
                )
                if cur.rowcount != 1:
                    raise ProviderError(
                        HTTPStatus.CONFLICT,
                        "missing_reservation",
                        "cannot commit envelope without an active reservation",
                    )
                self.db.execute(
                    """
                    INSERT INTO claim_envelopes (
                        channel, job, buyer, envelope_json, valid_until,
                        settled, tx_hash, created_at, settled_at
                    ) VALUES (?, ?, ?, ?, ?, 0, NULL, ?, NULL)
                    """,
                    (
                        envelope.channel,
                        envelope.receipt.job,
                        buyer_cs,
                        envelope_json,
                        envelope.valid_until,
                        ts,
                    ),
                )
                if idempotent_stream is not None:
                    idem_key = str(idempotent_stream["idempotency_key"])
                    usage_json = json.dumps(
                        idempotent_stream["usage"],
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    self.db.execute(
                        """
                        INSERT OR REPLACE INTO idempotent_streams (
                            channel, idempotency_key, job, buyer, model,
                            finish_reason, usage_json, actual_charge,
                            envelope_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            envelope.channel,
                            idem_key,
                            envelope.receipt.job,
                            buyer_cs,
                            str(idempotent_stream["model"]),
                            str(idempotent_stream["finish_reason"]),
                            usage_json,
                            str(actual_charge),
                            envelope_json,
                            ts,
                        ),
                    )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def get_outbox(
        self,
        *,
        limit: int = 100,
        include_settled: bool = False,
        include_expired: bool = False,
        min_valid_until: int | None = None,
        cursor: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return durable outbox records ordered by earliest `valid_until` first.

        Supports cursor-based pagination (`cursor = "<valid_until>:<created_at>:<channel_hex>:<job_hex>"`)
        and filters out settled/expired envelopes by default so expired rows never block live claims.
        """
        limit_clamped = max(1, min(int(limit), 1000))
        clauses: list[str] = []
        params: list[Any] = []
        if not include_settled:
            clauses.append("settled = 0")
        if not include_expired:
            clauses.append("expired = 0")
        if min_valid_until is not None:
            clauses.append("valid_until > ?")
            params.append(int(min_valid_until))
        if cursor:
            parts = cursor.split(":")
            if len(parts) != 4:
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST, "invalid_cursor", "malformed outbox pagination cursor"
                )
            try:
                c_valid = int(parts[0])
                c_created = int(parts[1])
                c_channel = bytes.fromhex(parts[2])
                c_job = bytes.fromhex(parts[3])
            except ValueError as exc:
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST, "invalid_cursor", "malformed outbox pagination cursor"
                ) from exc
            clauses.append(
                "(valid_until > ? OR (valid_until = ? AND (created_at > ? OR "
                "(created_at = ? AND (channel > ? OR (channel = ? AND job > ?))))))"
            )
            params.extend([c_valid, c_valid, c_created, c_created, c_channel, c_channel, c_job])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT channel, job, buyer, envelope_json, valid_until,
                   settled, expired, tx_hash, settled_block, settled_block_hash,
                   provenance_verified,
                   provisional_tx_hash, provisional_block, provisional_block_hash,
                   created_at, settled_at
            FROM claim_envelopes
            {where_sql}
            ORDER BY valid_until ASC, created_at ASC, channel ASC, job ASC
            LIMIT ?
        """
        params.append(limit_clamped)
        with self._lock:
            rows = self.db.execute(query, tuple(params)).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            ch_hex = bytes(row["channel"]).hex()
            jb_hex = bytes(row["job"]).hex()
            results.append(
                {
                    "channel": "0x" + ch_hex,
                    "job": "0x" + jb_hex,
                    "buyer": row["buyer"],
                    "valid_until": int(row["valid_until"]),
                    "settled": bool(row["settled"]),
                    "expired": bool(row["expired"]),
                    "tx_hash": row["tx_hash"],
                    "settled_block": int(row["settled_block"]) if row["settled_block"] is not None else None,
                    "settled_block_hash": row["settled_block_hash"],
                    "provenance_verified": bool(row["provenance_verified"]),
                    "provisional_tx_hash": row["provisional_tx_hash"],
                    "provisional_block": (
                        int(row["provisional_block"]) if row["provisional_block"] is not None else None
                    ),
                    "provisional_block_hash": row["provisional_block_hash"],
                    "created_at": int(row["created_at"]),
                    "settled_at": int(row["settled_at"]) if row["settled_at"] is not None else None,
                    "cursor": f"{int(row['valid_until'])}:{int(row['created_at'])}:{ch_hex}:{jb_hex}",
                    "envelope": json.loads(row["envelope_json"]),
                }
            )
        return results

    def mark_provisional(
        self,
        channel: bytes,
        job: bytes,
        *,
        tx_hash: str,
        block_number: int | None = None,
        block_hash: str | None = None,
        now: int | None = None,
    ) -> bool:
        """Record a non-finalized settlement tx while keeping capacity reserved."""
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    """
                    UPDATE claim_envelopes
                    SET provisional_tx_hash = ?,
                        provisional_block = COALESCE(?, provisional_block),
                        provisional_block_hash = COALESCE(?, provisional_block_hash)
                    WHERE channel = ? AND job = ? AND settled = 0
                    """,
                    (tx_hash, block_number, block_hash, channel, job),
                )
                if cur.rowcount > 0:
                    self.db.execute(
                        """
                        UPDATE jobs
                        SET status = 'settling', updated_at = ?
                        WHERE channel = ? AND job = ? AND status = 'committed'
                        """,
                        (ts, channel, job),
                    )
                self.db.execute("COMMIT")
                return cur.rowcount > 0
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def list_provisional(self, *, limit: int | None = None) -> list[dict[str, Any]]:
        """Return unsettled, non-expired envelopes with a provisional settlement tx recorded."""
        with self._lock:
            if limit is not None:
                rows = self.db.execute(
                    """
                    SELECT channel, job, provisional_tx_hash, provisional_block, provisional_block_hash
                    FROM claim_envelopes
                    WHERE settled = 0 AND expired = 0 AND provisional_tx_hash IS NOT NULL
                    ORDER BY valid_until ASC, created_at ASC
                    LIMIT ?
                    """,
                    (max(1, int(limit)),),
                ).fetchall()
            else:
                rows = self.db.execute(
                    """
                    SELECT channel, job, provisional_tx_hash, provisional_block, provisional_block_hash
                    FROM claim_envelopes
                    WHERE settled = 0 AND expired = 0 AND provisional_tx_hash IS NOT NULL
                    ORDER BY valid_until ASC, created_at ASC
                    """
                ).fetchall()
        return [
            {
                "channel": bytes(r["channel"]),
                "job": bytes(r["job"]),
                "tx_hash": r["provisional_tx_hash"],
                "block_number": int(r["provisional_block"]) if r["provisional_block"] is not None else None,
                "block_hash": r["provisional_block_hash"],
            }
            for r in rows
        ]

    def requeue_provisional(self, channel: bytes, job: bytes, *, now: int | None = None) -> bool:
        """Return an orphaned provisional settlement back to `'committed'` so it is retried."""
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    """
                    UPDATE claim_envelopes
                    SET provisional_tx_hash = NULL,
                        provisional_block = NULL,
                        provisional_block_hash = NULL
                    WHERE channel = ? AND job = ? AND settled = 0 AND provisional_tx_hash IS NOT NULL
                    """,
                    (channel, job),
                )
                if cur.rowcount > 0:
                    self.db.execute(
                        """
                        UPDATE jobs
                        SET status = 'committed', updated_at = ?
                        WHERE channel = ? AND job = ? AND status = 'settling'
                        """,
                        (ts, channel, job),
                    )
                self.db.execute("COMMIT")
                return cur.rowcount > 0
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def ack_settled(
        self,
        channel: bytes,
        job: bytes,
        *,
        tx_hash: str | None = None,
        block_number: int | None = None,
        block_hash: str | None = None,
        confirmed_spent: int | None = None,
        anchor_block_number: int | None = None,
        anchor_block_hash: str | None = None,
        now: int | None = None,
    ) -> bool:
        """Mark a committed claim envelope as canonically settled on-chain.

        Atomically releases the job's reserved ceiling, advances `confirmed_spent` /
        `confirmed_block` / `confirmed_block_hash`, and increments `reservation_gen`
        in the same `BEGIN IMMEDIATE` transaction so concurrent admissions with older
        on-chain snapshots cannot reuse freed capacity.

        Settlement inclusion provenance (`tx_hash`, `settled_block`, `settled_block_hash`)
        is kept strictly separate from confirmation-anchor coordinates
        (`anchor_block_number`, `anchor_block_hash`) and never falls back to unverified
        provisional hints.

        Never transitions an in-progress `'reserved'` job so an ack cannot race
        against `commit_envelope()`.
        """
        ts = int(time.time()) if now is None else int(now)
        # Only persist inclusion coordinates when a complete verified triple is provided;
        # never mix provisional_tx_hash with unrelated block coordinates (L-2).
        has_verified_triple = (
            tx_hash is not None and block_number is not None and block_hash is not None
        )
        incl_tx = tx_hash if has_verified_triple else None
        incl_blk = int(block_number) if has_verified_triple and block_number is not None else None
        incl_hash = block_hash if has_verified_triple else None
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                job_row = self.db.execute(
                    "SELECT status, actual_charge FROM jobs WHERE channel = ? AND job = ?",
                    (channel, job),
                ).fetchone()
                cur = self.db.execute(
                    """
                    UPDATE claim_envelopes
                    SET settled = 1,
                        expired = 0,
                        tx_hash = CASE
                            WHEN ? IS NOT NULL THEN ?
                            WHEN provenance_verified = 1 AND tx_hash IS NOT NULL
                                 AND settled_block IS NOT NULL AND settled_block_hash IS NOT NULL
                                THEN tx_hash
                            ELSE NULL
                        END,
                        settled_block = CASE
                            WHEN ? IS NOT NULL THEN ?
                            WHEN provenance_verified = 1 AND tx_hash IS NOT NULL
                                 AND settled_block IS NOT NULL AND settled_block_hash IS NOT NULL
                                THEN settled_block
                            ELSE NULL
                        END,
                        settled_block_hash = CASE
                            WHEN ? IS NOT NULL THEN ?
                            WHEN provenance_verified = 1 AND tx_hash IS NOT NULL
                                 AND settled_block IS NOT NULL AND settled_block_hash IS NOT NULL
                                THEN settled_block_hash
                            ELSE NULL
                        END,
                        provenance_verified = CASE
                            WHEN ? IS NOT NULL THEN 1
                            WHEN provenance_verified = 1 AND tx_hash IS NOT NULL
                                 AND settled_block IS NOT NULL AND settled_block_hash IS NOT NULL
                                THEN 1
                            ELSE 0
                        END,
                        provisional_tx_hash = NULL,
                        provisional_block = NULL,
                        provisional_block_hash = NULL,
                        settled_at = COALESCE(settled_at, ?)
                    WHERE channel = ? AND job = ?
                    """,
                    (
                        incl_tx,
                        incl_tx,
                        incl_tx,
                        incl_blk,
                        incl_tx,
                        incl_hash,
                        incl_tx,
                        ts,
                        channel,
                        job,
                    ),
                )
                if cur.rowcount > 0:
                    jobs_cur = self.db.execute(
                        """
                        UPDATE jobs
                        SET status = 'settled', updated_at = ?
                        WHERE channel = ? AND job = ? AND status IN ('committed', 'settling')
                        """,
                        (ts, channel, job),
                    )
                    if jobs_cur.rowcount > 0:
                        ch_row = self.db.execute(
                            """
                            SELECT confirmed_spent, confirmed_block, confirmed_block_hash
                            FROM channels WHERE channel = ?
                            """,
                            (channel,),
                        ).fetchone()
                        if ch_row is not None:
                            stored_spent = int(ch_row["confirmed_spent"])
                            stored_block = int(ch_row["confirmed_block"])
                            job_charge = (
                                int(job_row["actual_charge"])
                                if (job_row is not None and job_row["actual_charge"] is not None)
                                else 0
                            )
                            if confirmed_spent is not None:
                                new_spent = max(stored_spent, int(confirmed_spent))
                            else:
                                new_spent = stored_spent + job_charge
                            eff_anchor_blk = (
                                int(anchor_block_number)
                                if anchor_block_number is not None
                                else (int(block_number) if block_number is not None else 0)
                            )
                            eff_anchor_hash = (
                                anchor_block_hash
                                if anchor_block_hash is not None
                                else block_hash
                            )
                            new_block = max(stored_block, eff_anchor_blk)
                            new_block_hash = (
                                eff_anchor_hash
                                if (eff_anchor_blk >= stored_block and eff_anchor_hash)
                                else ch_row["confirmed_block_hash"]
                            )
                            self.db.execute(
                                """
                                UPDATE channels
                                SET confirmed_spent = ?,
                                    confirmed_block = ?,
                                    confirmed_block_hash = ?,
                                    reservation_gen = reservation_gen + 1,
                                    updated_at = ?
                                WHERE channel = ?
                                """,
                                (str(new_spent), new_block, new_block_hash, ts, channel),
                            )
                self.db.execute("COMMIT")
                return cur.rowcount > 0
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def channels_with_expirable_jobs(self, now: int, *, limit: int | None = None) -> list[bytes]:
        """Return distinct channels that currently have active jobs past `valid_until`.

        Ordered by earliest `valid_until` first so the oldest expired channels are
        retired first when bounded by `limit` (R3-M2).
        """
        ts = int(now)
        with self._lock:
            if limit is not None:
                rows = self.db.execute(
                    """
                    SELECT channel
                    FROM jobs
                    WHERE status IN ('reserved', 'committed', 'settling') AND valid_until <= ?
                    GROUP BY channel
                    ORDER BY MIN(valid_until) ASC, channel ASC
                    LIMIT ?
                    """,
                    (ts, max(1, int(limit))),
                ).fetchall()
            else:
                rows = self.db.execute(
                    """
                    SELECT channel
                    FROM jobs
                    WHERE status IN ('reserved', 'committed', 'settling') AND valid_until <= ?
                    GROUP BY channel
                    ORDER BY MIN(valid_until) ASC, channel ASC
                    """,
                    (ts,),
                ).fetchall()
        return [bytes(r["channel"]) for r in rows]

    def retire_expired(
        self,
        now: int,
        *,
        confirmed_spent: int | None = None,
        confirmed_block: int | None = None,
        confirmed_block_hash: str | None = None,
        channel_anchors: Mapping[bytes, tuple[int | None, int | None, str | None]] | None = None,
        channels: Sequence[bytes] | set[bytes] | None = None,
    ) -> int:
        """Atomically retire expired reservations and advance spend floor & generation (H-1).

        Whenever any reservation is retired/released for a channel, this method
        atomically increments `channels.reservation_gen` AND updates `confirmed_spent`,
        `confirmed_block`, and `confirmed_block_hash` (from `channel_anchors` or the
        confirmed anchor arguments) inside the same `BEGIN IMMEDIATE` transaction so
        concurrent admissions holding pre-expiry snapshots are rejected.

        SQL `IN (...)` clauses are chunked to `_SQL_IN_CHUNK_SIZE` (50) items per query
        so large channel sets never hit SQLite bind parameter limits (R3-M2).

        Committed envelopes remain in `claim_envelopes` with `expired = 1` for audit
        history while being excluded from the active outbox page and reservation totals.
        Terminal provisional hints on expired envelopes are cleared.
        """
        ts = int(now)
        channel_filter: list[bytes] | None = (
            [bytes(c) for c in channels] if channels is not None else None
        )
        if channel_filter is not None and len(channel_filter) == 0:
            return 0
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                affected_channels: list[bytes] = []
                seen_affected: set[bytes] = set()
                retired_count = 0

                if channel_filter is not None:
                    for idx in range(0, len(channel_filter), _SQL_IN_CHUNK_SIZE):
                        chunk = channel_filter[idx : idx + _SQL_IN_CHUNK_SIZE]
                        placeholders = ",".join("?" for _ in chunk)
                        rows = self.db.execute(
                            f"""
                            SELECT DISTINCT channel
                            FROM jobs
                            WHERE status IN ('reserved', 'committed', 'settling')
                              AND valid_until <= ?
                              AND channel IN ({placeholders})
                            """,
                            (ts, *chunk),
                        ).fetchall()
                        for row in rows:
                            ch = bytes(row["channel"])
                            if ch not in seen_affected:
                                seen_affected.add(ch)
                                affected_channels.append(ch)
                        cur_jobs = self.db.execute(
                            f"""
                            UPDATE jobs
                            SET status = 'expired', updated_at = ?
                            WHERE status IN ('reserved', 'committed', 'settling')
                              AND valid_until <= ?
                              AND channel IN ({placeholders})
                            """,
                            (ts, ts, *chunk),
                        )
                        retired_count += cur_jobs.rowcount
                        self.db.execute(
                            f"""
                            UPDATE claim_envelopes
                            SET expired = 1,
                                provisional_tx_hash = NULL,
                                provisional_block = NULL,
                                provisional_block_hash = NULL
                            WHERE settled = 0 AND expired = 0 AND valid_until <= ?
                              AND channel IN ({placeholders})
                            """,
                            (ts, *chunk),
                        )
                else:
                    rows = self.db.execute(
                        """
                        SELECT DISTINCT channel
                        FROM jobs
                        WHERE status IN ('reserved', 'committed', 'settling') AND valid_until <= ?
                        """,
                        (ts,),
                    ).fetchall()
                    for row in rows:
                        ch = bytes(row["channel"])
                        if ch not in seen_affected:
                            seen_affected.add(ch)
                            affected_channels.append(ch)
                    cur_jobs = self.db.execute(
                        """
                        UPDATE jobs
                        SET status = 'expired', updated_at = ?
                        WHERE status IN ('reserved', 'committed', 'settling') AND valid_until <= ?
                        """,
                        (ts, ts),
                    )
                    retired_count = cur_jobs.rowcount
                    self.db.execute(
                        """
                        UPDATE claim_envelopes
                        SET expired = 1,
                            provisional_tx_hash = NULL,
                            provisional_block = NULL,
                            provisional_block_hash = NULL
                        WHERE settled = 0 AND expired = 0 AND valid_until <= ?
                        """,
                        (ts,),
                    )

                for ch in affected_channels:
                    ch_row = self.db.execute(
                        """
                        SELECT confirmed_spent, confirmed_block, confirmed_block_hash
                        FROM channels WHERE channel = ?
                        """,
                        (ch,),
                    ).fetchone()
                    if ch_row is None:
                        continue
                    stored_spent = int(ch_row["confirmed_spent"])
                    stored_block = int(ch_row["confirmed_block"])
                    if channel_anchors is not None and ch in channel_anchors:
                        ch_spent, ch_blk, ch_hash = channel_anchors[ch]
                    else:
                        ch_spent, ch_blk, ch_hash = (
                            confirmed_spent,
                            confirmed_block,
                            confirmed_block_hash,
                        )
                    new_spent = (
                        max(stored_spent, int(ch_spent))
                        if ch_spent is not None
                        else stored_spent
                    )
                    blk = int(ch_blk) if ch_blk is not None else 0
                    new_block = max(stored_block, blk)
                    new_block_hash = (
                        ch_hash
                        if (blk >= stored_block and ch_hash)
                        else ch_row["confirmed_block_hash"]
                    )
                    self.db.execute(
                        """
                        UPDATE channels
                        SET confirmed_spent = ?,
                            confirmed_block = ?,
                            confirmed_block_hash = ?,
                            reservation_gen = reservation_gen + 1,
                            updated_at = ?
                        WHERE channel = ?
                        """,
                        (str(new_spent), new_block, new_block_hash, ts, ch),
                    )
                self.db.execute("COMMIT")
                return retired_count
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def mark_expired(
        self,
        now: int,
        *,
        confirmed_spent: int | None = None,
        confirmed_block: int | None = None,
        confirmed_block_hash: str | None = None,
        channel_anchors: Mapping[bytes, tuple[int | None, int | None, str | None]] | None = None,
        channels: Sequence[bytes] | set[bytes] | None = None,
    ) -> int:
        """Backwards-compatible alias for `retire_expired()`."""
        return self.retire_expired(
            now,
            confirmed_spent=confirmed_spent,
            confirmed_block=confirmed_block,
            confirmed_block_hash=confirmed_block_hash,
            channel_anchors=channel_anchors,
            channels=channels,
        )

    def unfinished(self, now: int | None) -> tuple[int, int, int]:
        """Return running requests, then the number and the value of jobs that can still be settled."""
        with self._lock:
            running = self.db.execute("SELECT COUNT(*) AS n FROM jobs WHERE status = 'reserved'").fetchone()["n"]
            rows = self.db.execute(
                """
                SELECT j.actual_charge FROM claim_envelopes e JOIN jobs j ON j.channel = e.channel AND j.job = e.job
                WHERE e.settled = 0 AND e.expired = 0 AND e.valid_until > ?
                """,
                (now or 0,),
            ).fetchall()
        return int(running), len(rows), sum(int(row["actual_charge"] or 0) for row in rows)

    def first_deadline(self, now: int | None) -> int | None:
        """When the first job that can still be settled ends."""
        with self._lock:
            row = self.db.execute(
                "SELECT MIN(valid_until) AS t FROM claim_envelopes WHERE settled = 0 AND expired = 0 AND valid_until > ?",
                (now or 0,),
            ).fetchone()
        return None if row["t"] is None else int(row["t"])

    def undecided(self, now: int, limit: int = -1) -> list[tuple[bytes, bytes]]:
        """Jobs that ended without a settlement that is known here, and that the chain was not asked about."""
        with self._lock:
            rows = self.db.execute(
                "SELECT channel, job FROM claim_envelopes WHERE settled = 0 AND lost IS NULL AND valid_until <= ? "
                "ORDER BY valid_until LIMIT ?",
                (now, limit),
            ).fetchall()
        return [(bytes(r["channel"]), bytes(r["job"])) for r in rows]

    def decide_lost(self, decisions: Sequence[tuple[bytes, bytes, bool]]) -> None:
        with self._lock:
            self.db.executemany(
                "UPDATE claim_envelopes SET lost = ? WHERE channel = ? AND job = ?",
                [(int(lost), channel, job) for channel, job, lost in decisions],
            )

    def has_envelope(self, channel: bytes, job: bytes) -> bool:
        with self._lock:
            row = self.db.execute(
                "SELECT 1 FROM claim_envelopes WHERE channel = ? AND job = ?", (channel, job)
            ).fetchone()
        return row is not None

    def losses(self) -> tuple[int, int]:
        """Number and value of the jobs that ended unpaid."""
        with self._lock:
            rows = self.db.execute(
                "SELECT j.actual_charge FROM claim_envelopes e JOIN jobs j ON j.channel = e.channel AND j.job = e.job "
                "WHERE e.settled = 0 AND e.lost = 1"
            ).fetchall()
        return len(rows), sum(int(row["actual_charge"] or 0) for row in rows)

    def revoke_token(self, sha256_hex: str) -> None:
        with self._lock:
            self.db.execute("INSERT OR IGNORE INTO revoked_token (sha256) VALUES (?)", (sha256_hex,))

    def revoked_tokens(self) -> set[str]:
        with self._lock:
            return {row["sha256"] for row in self.db.execute("SELECT sha256 FROM revoked_token")}

    def channel_summary(self, channel: bytes) -> dict[str, Any] | None:
        """Return confirmed deposit, anchor coordinates, generation, and reservation totals."""
        with self._lock:
            ch = self.db.execute(
                "SELECT * FROM channels WHERE channel = ?",
                (channel,),
            ).fetchone()
            if ch is None:
                return None
            active_rows = self.db.execute(
                """
                SELECT status, ceiling FROM jobs
                WHERE channel = ? AND status IN ('reserved', 'committed', 'settling')
                """,
                (channel,),
            ).fetchall()
            settled_count = self.db.execute(
                "SELECT COUNT(*) AS n FROM jobs WHERE channel = ? AND status = 'settled'",
                (channel,),
            ).fetchone()["n"]
        return {
            "channel": "0x" + channel.hex(),
            "buyer": ch["buyer"],
            "confirmed_deposit": int(ch["confirmed_deposit"]),
            "confirmed_spent": int(ch["confirmed_spent"]),
            "confirmed_block": int(ch["confirmed_block"]),
            "confirmed_block_hash": ch["confirmed_block_hash"],
            "reservation_gen": int(ch["reservation_gen"]),
            "reserved_ceiling": sum(int(r["ceiling"]) for r in active_rows),
            "active_jobs": len(active_rows),
            "settled_jobs": int(settled_count),
            "deadline": int(ch["deadline"]),
        }

    def close(self) -> None:
        with self._lock:
            self.db.close()

    def __enter__(self) -> AdmissionJournal:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Inference Backends
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InferenceRequest:
    """Normalized inference request passed to an `InferenceBackend`."""

    model: str
    messages: tuple[dict[str, Any], ...]
    max_tokens: int
    temperature: float | None = None
    cache_salt: str | None = None
    tenant: str | None = None
    job_id: bytes | None = None
    tools: tuple[dict[str, Any], ...] | None = None
    tool_choice: Any = None
    parallel_tool_calls: bool | None = None


@dataclass(frozen=True)
class InferenceResult:
    """Inference output paired with disjoint 4-bucket `MeterCounts`."""

    content: str
    counts: MeterCounts
    finish_reason: str
    model: str
    raw_usage: dict[str, Any] | None = None
    reasoning_content: str | None = None
    tool_calls: list[dict[str, Any]] | None = None


@dataclass(frozen=True)
class InferenceStreamChunk:
    """Incremental delta or terminal result emitted by `InferenceBackend.generate_stream`."""

    delta_content: str = ""
    delta_reasoning_content: str | None = None
    delta_tool_calls: list[dict[str, Any]] | None = None
    finish_reason: str | None = None
    result: InferenceResult | None = None
    counts: MeterCounts | None = None  # Everything up to here, if the model server says so.


def _merge_tool_call_deltas(
    acc: dict[int, dict[str, Any]],
    deltas: Sequence[Mapping[str, Any]],
) -> None:
    """Accumulate incremental OpenAI `delta.tool_calls` entries keyed by `index`."""
    for pos, raw_tc in enumerate(deltas):
        if not isinstance(raw_tc, Mapping):
            continue
        raw_idx = raw_tc.get("index")
        idx = (
            raw_idx
            if (isinstance(raw_idx, int) and not isinstance(raw_idx, bool) and raw_idx >= 0)
            else pos
        )
        entry = acc.get(idx)
        if entry is None:
            entry = {
                "id": "",
                "type": "function",
                "function": {"name": "", "arguments": ""},
            }
            acc[idx] = entry
        tc_id = raw_tc.get("id")
        if isinstance(tc_id, str) and tc_id:
            entry["id"] = tc_id
        tc_type = raw_tc.get("type")
        if isinstance(tc_type, str) and tc_type:
            entry["type"] = tc_type
        fn = raw_tc.get("function")
        if isinstance(fn, Mapping):
            fn_name = fn.get("name")
            if isinstance(fn_name, str) and fn_name:
                entry["function"]["name"] += fn_name
            fn_args = fn.get("arguments")
            if isinstance(fn_args, str) and fn_args:
                entry["function"]["arguments"] += fn_args


def _finalize_merged_tool_calls(
    acc: Mapping[int, Mapping[str, Any]],
) -> list[dict[str, Any]] | None:
    """Convert accumulated streaming `tool_calls` map into canonical ordered OpenAI list."""
    if not acc:
        return None
    result: list[dict[str, Any]] = []
    for _, entry in sorted(acc.items(), key=lambda kv: kv[0]):
        fn = entry.get("function") if isinstance(entry.get("function"), Mapping) else {}
        result.append(
            {
                "id": str(entry.get("id") or ""),
                "type": str(entry.get("type") or "function"),
                "function": {
                    "name": str(fn.get("name") or ""),
                    "arguments": str(fn.get("arguments") or ""),
                },
            }
        )
    return result


class InferenceBackend(ABC):
    """Abstract inference engine invoked inside the provider's metered boundary."""

    def estimate_prompt_tokens(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        tools: Sequence[Mapping[str, Any]] | None = None,
    ) -> int:
        """Conservative UTF-8 byte-bounded pre-flight prompt token estimate for ceiling checks.

        Delegates to `timp.wire.estimate_prompt_tokens` so all message fields (including
        prior assistant `tool_calls`, `reasoning_content`, multimodal content, and dense
        UTF-8) plus OpenAI `tools` schemas are priced identically to buyer ceiling bounds.
        """
        return wire_estimate_prompt_tokens(messages, tools=tools)

    @abstractmethod
    def generate(self, request: InferenceRequest) -> InferenceResult:
        """Execute inference and return text plus disjoint 4-bucket `MeterCounts`."""

    def generate_stream(self, request: InferenceRequest) -> Iterator[InferenceStreamChunk]:
        """Execute streaming inference, yielding incremental deltas followed by a terminal result."""
        res = self.generate(request)
        if res.reasoning_content:
            yield InferenceStreamChunk(delta_reasoning_content=res.reasoning_content)
        if res.content:
            yield InferenceStreamChunk(delta_content=res.content)
        if res.tool_calls:
            indexed = [{"index": idx, **dict(tc)} for idx, tc in enumerate(res.tool_calls)]
            yield InferenceStreamChunk(delta_tool_calls=indexed)
        yield InferenceStreamChunk(finish_reason=res.finish_reason, result=res)


class DeterministicDevBackend(InferenceBackend):
    """Fast, deterministic inference backend for local development and CI tests.

    Simulates prefix caching keyed by `(tenant or cache_salt, leading_messages)`
    and deterministically produces disjoint `[uncached, cached, visible, reasoning]`
    token counts.
    """

    def __init__(
        self,
        *,
        model_id: str = "dev-deterministic-v1",
        reasoning_ratio: float = 0.0,
        max_cache_entries: int = 256,
    ) -> None:
        if not (0.0 <= reasoning_ratio < 1.0):
            raise ValueError("reasoning_ratio must be in [0.0, 1.0)")
        self.model_id = model_id
        self.reasoning_ratio = reasoning_ratio
        self.max_cache_entries = max_cache_entries
        self._lock = threading.Lock()
        self._prefix_cache: dict[str, int] = {}

    @staticmethod
    def _estimate_tokens(messages: Sequence[Mapping[str, Any]]) -> int:
        total = 0
        for msg in messages:
            role = str(msg.get("role", ""))
            content = str(msg.get("content", ""))
            words = (role + " " + content).split()
            total += max(1, len(words))
        return max(1, total)

    def estimate_prompt_tokens(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        tools: Sequence[Mapping[str, Any]] | None = None,
    ) -> int:
        total = self._estimate_tokens(messages)
        if tools is not None:
            for tool in tools:
                tool_json = json.dumps(tool, separators=(",", ":"))
                total += max(1, (len(tool_json.encode("utf-8")) + 2) // 3)
        return total

    def preview_output(self, request: InferenceRequest) -> tuple[str, str, int, int]:
        """Purely render the deterministic answer without changing cache or generation state."""
        prompt_digest = hashlib.sha256(
            json.dumps(request.messages, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16]
        last_content = str(request.messages[-1].get("content", "")) if request.messages else ""
        preview = " ".join(last_content.split()[:8])
        full_words = [
            f"[timp-dev:{prompt_digest}]",
            "Deterministic",
            "response",
            "for:",
            *(preview.split() or ["empty"]),
        ]
        max_out = max(1, int(request.max_tokens))
        reasoning = int(max_out * self.reasoning_ratio)
        visible_budget = max(1, max_out - reasoning)
        emitted_words = full_words[:visible_budget]
        content = " ".join(emitted_words)
        visible = len(emitted_words)
        finish_reason = "stop" if len(full_words) <= visible_budget else "length"
        return content, finish_reason, reasoning, visible

    def generate(self, request: InferenceRequest) -> InferenceResult:
        prompt_tokens = self._estimate_tokens(request.messages)
        cached = 0
        if len(request.messages) > 1:
            leading = request.messages[:-1]
            prefix_tokens = self._estimate_tokens(leading)
            cache_ns = request.cache_salt or request.tenant or "default"
            prefix_blob = json.dumps(leading, sort_keys=True, separators=(",", ":")).encode("utf-8")
            cache_key = hashlib.sha256(cache_ns.encode("utf-8") + b"\x00" + prefix_blob).hexdigest()
            with self._lock:
                if cache_key in self._prefix_cache:
                    cached = min(prefix_tokens, prompt_tokens)
                else:
                    if len(self._prefix_cache) >= self.max_cache_entries:
                        oldest = next(iter(self._prefix_cache))
                        self._prefix_cache.pop(oldest, None)
                    self._prefix_cache[cache_key] = prefix_tokens

        uncached = prompt_tokens - cached

        content, finish_reason, reasoning, visible = self.preview_output(request)

        counts = MeterCounts(
            uncached=uncached,
            cached=cached,
            visible=visible,
            reasoning=reasoning,
        )
        return InferenceResult(
            content=content,
            counts=counts,
            finish_reason=finish_reason,
            model=request.model or self.model_id,
            raw_usage={
                "prompt_tokens": prompt_tokens,
                "completion_tokens": visible + reasoning,
                "total_tokens": prompt_tokens + visible + reasoning,
                "prompt_tokens_details": {"cached_tokens": cached},
                "completion_tokens_details": {"reasoning_tokens": reasoning},
            },
        )

    def generate_stream(self, request: InferenceRequest) -> Iterator[InferenceStreamChunk]:
        """Deterministically stream word-by-word deltas and yield the terminal metered result."""
        res = self.generate(request)
        if res.reasoning_content:
            yield InferenceStreamChunk(delta_reasoning_content=res.reasoning_content)
        if res.content:
            words = res.content.split(" ")
            for idx, word in enumerate(words):
                piece = word if idx == 0 else f" {word}"
                yield InferenceStreamChunk(delta_content=piece)
        yield InferenceStreamChunk(finish_reason=res.finish_reason, result=res)


class OpenAICompatBackend(InferenceBackend):
    """OpenAI-compatible HTTP backend (vLLM, SGLang, OpenRouter `:tee`) using stdlib `urllib`.

    Parses `usage`, `prompt_tokens_details.cached_tokens`, and
    `completion_tokens_details.reasoning_tokens` into the 4 disjoint `MeterCounts`
    buckets `(uncached, cached, visible, reasoning)`.
    """

    def __init__(
        self,
        base_url: str,
        *,
        upstream_model: str | None = None,
        allowed_model_aliases: Sequence[str] | None = None,
        api_key: str | None = None,
        timeout: float = 120.0,
        strict_usage: bool = False,
        require_cached_tokens: bool = False,
        require_reasoning_tokens: bool = False,
        send_cache_salt: bool = False,
        continuous_usage: bool = False,
        extra_headers: Mapping[str, str] | None = None,
        max_response_bytes: int = DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES,
        max_error_bytes: int = DEFAULT_MAX_UPSTREAM_ERROR_BYTES,
        prompt_token_estimator: Callable[[Sequence[Mapping[str, Any]]], int] | None = None,
    ) -> None:
        cleaned = base_url.rstrip("/")
        if cleaned.endswith("/v1"):
            self.endpoint = f"{cleaned}/chat/completions"
        else:
            self.endpoint = f"{cleaned}/v1/chat/completions"
        self.upstream_model = upstream_model
        self.allowed_model_aliases: frozenset[str] = frozenset(
            alias.strip() for alias in (allowed_model_aliases or ()) if alias and alias.strip()
        )
        self.api_key = api_key
        self.timeout = timeout
        self.strict_usage = strict_usage
        self.require_cached_tokens = bool(require_cached_tokens)
        self.require_reasoning_tokens = bool(require_reasoning_tokens)
        self.send_cache_salt = send_cache_salt
        # vLLM then counts in every event, so that an answer that ends early has an exact price.
        self.continuous_usage = continuous_usage
        self.extra_headers = dict(extra_headers or {})
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self.max_error_bytes = max(256, int(max_error_bytes))
        self._prompt_token_estimator = prompt_token_estimator

    def estimate_prompt_tokens(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        tools: Sequence[Mapping[str, Any]] | None = None,
    ) -> int:
        if self._prompt_token_estimator is not None:
            total = max(1, int(self._prompt_token_estimator(messages)))
            if tools is not None:
                for tool in tools:
                    tool_json = json.dumps(tool, separators=(",", ":"))
                    total += max(1, (len(tool_json.encode("utf-8")) + 2) // 3) + 4
            return total
        return super().estimate_prompt_tokens(messages, tools=tools)

    @staticmethod
    def parse_usage(
        usage: Any,
        *,
        max_tokens: int | None = None,
        strict: bool = False,
        require_cached_tokens: bool = False,
        require_reasoning_tokens: bool = False,
    ) -> MeterCounts:
        """Extract disjoint `(uncached, cached, visible, reasoning)` counts from OpenAI usage."""
        if not isinstance(usage, Mapping):
            raise ValueError("upstream response missing usage object")

        prompt_tokens = _require_nonneg_int(usage.get("prompt_tokens"), "usage.prompt_tokens")
        completion_tokens = _require_nonneg_int(
            usage.get("completion_tokens"), "usage.completion_tokens"
        )

        has_prompt_details_key = "prompt_tokens_details" in usage
        prompt_details = usage.get("prompt_tokens_details")
        cached_raw = prompt_details.get("cached_tokens") if isinstance(prompt_details, Mapping) else None
        if cached_raw is None:
            if strict:
                raise ValueError("strict usage mode requires prompt_tokens_details.cached_tokens")
            if require_cached_tokens and not (
                has_prompt_details_key
                and (
                    prompt_details is None
                    or (isinstance(prompt_details, Mapping) and "cached_tokens" in prompt_details)
                )
            ):
                raise ValueError(
                    "prompt_tokens_details.cached_tokens is required when cached/uncached rates differ"
                )
            cached_tokens = 0
        else:
            cached_tokens = _require_nonneg_int(
                cached_raw, "usage.prompt_tokens_details.cached_tokens"
            )

        has_completion_details_key = "completion_tokens_details" in usage
        completion_details = usage.get("completion_tokens_details")
        detail_reasoning = (
            completion_details.get("reasoning_tokens")
            if isinstance(completion_details, Mapping)
            else None
        )
        legacy_reasoning = usage.get("reasoning_tokens")
        if (
            detail_reasoning is not None
            and legacy_reasoning is not None
            and detail_reasoning != legacy_reasoning
        ):
            raise ValueError("conflicting reasoning_tokens between usage and completion_tokens_details")
        reasoning_raw = detail_reasoning if detail_reasoning is not None else legacy_reasoning
        if reasoning_raw is None:
            if strict:
                raise ValueError(
                    "strict usage mode requires completion_tokens_details.reasoning_tokens"
                )
            if require_reasoning_tokens and not (
                has_completion_details_key
                and (
                    completion_details is None
                    or (
                        isinstance(completion_details, Mapping)
                        and "reasoning_tokens" in completion_details
                    )
                )
            ):
                raise ValueError(
                    "completion_tokens_details.reasoning_tokens is required when visible/reasoning rates differ"
                )
            reasoning_tokens = 0
        else:
            reasoning_tokens = _require_nonneg_int(
                reasoning_raw, "usage.completion_tokens_details.reasoning_tokens"
            )

        if cached_tokens > prompt_tokens:
            raise ValueError("cached_tokens cannot exceed prompt_tokens")
        if reasoning_tokens > completion_tokens:
            raise ValueError("reasoning_tokens cannot exceed completion_tokens")
        if max_tokens is not None and completion_tokens > max_tokens + 2:
            raise ValueError("completion_tokens exceeded requested max_tokens")

        total_tokens = usage.get("total_tokens")
        if total_tokens is not None:
            total_int = _require_nonneg_int(total_tokens, "usage.total_tokens")
            if total_int != prompt_tokens + completion_tokens:
                raise ValueError("inconsistent usage.total_tokens")

        return MeterCounts(
            uncached=prompt_tokens - cached_tokens,
            cached=cached_tokens,
            visible=completion_tokens - reasoning_tokens,
            reasoning=reasoning_tokens,
        )

    def _counts_so_far(self, usage: Any) -> MeterCounts | None:
        """Counts in the middle of an answer."""
        try:
            return self.parse_usage(usage, require_reasoning_tokens=self.require_reasoning_tokens)
        except ValueError:
            return None

    def generate(self, request: InferenceRequest) -> InferenceResult:
        for chunk in self.generate_stream(request):
            if chunk.result is not None:
                return chunk.result
        raise ProviderError(
            HTTPStatus.BAD_GATEWAY, "upstream_incomplete_stream", "upstream stream ended without a result"
        )

    def generate_stream(self, request: InferenceRequest) -> Iterator[InferenceStreamChunk]:
        """Forward `stream: true` with `stream_options.include_usage` to upstream and parse SSE."""
        payload: dict[str, Any] = {
            "model": self.upstream_model or request.model,
            "messages": [{k: v for k, v in m.items() if k in _MESSAGE_FIELDS} for m in request.messages],
            "stream": True,
            "stream_options": {
                "include_usage": True,
                **({"continuous_usage_stats": True} if self.continuous_usage else {}),
            },
            "max_tokens": request.max_tokens,
        }
        if request.temperature is not None:
            payload["temperature"] = request.temperature
        if self.send_cache_salt and request.cache_salt:
            payload["cache_salt"] = request.cache_salt
        if request.tools is not None:
            payload["tools"] = list(request.tools)
        if request.tool_choice is not None:
            payload["tool_choice"] = request.tool_choice
        if request.parallel_tool_calls is not None:
            payload["parallel_tool_calls"] = request.parallel_tool_calls

        headers = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            **self.extra_headers,
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        req = urllib_request.Request(
            self.endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        expected_model = self.upstream_model or request.model
        allowed_models = {expected_model, *self.allowed_model_aliases}

        content_parts: list[str] = []
        reasoning_parts: list[str] = []
        tool_calls_acc: dict[int, dict[str, Any]] = {}
        returned_model: str | None = None
        finish_reason: str | None = None
        prompt_details: dict[str, Any] = {}
        usage_obj: dict[str, Any] | None = None
        total_bytes = 0
        max_bytes = 4 * self.max_response_bytes  # Every token comes in an event of about 300 bytes.

        try:
            with urllib_request.urlopen(req, timeout=self.timeout) as resp:
                while True:
                    raw_line = resp.readline(min(65_536, max_bytes + 1))
                    if not raw_line:
                        break
                    total_bytes += len(raw_line)
                    if total_bytes > max_bytes:
                        raise ProviderError(
                            HTTPStatus.BAD_GATEWAY,
                            "upstream_response_too_large",
                            f"upstream SSE stream exceeded {max_bytes} byte limit",
                        )
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line or line.startswith(":"):
                        continue
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data_str)
                    except json.JSONDecodeError as exc:
                        raise ProviderError(
                            HTTPStatus.BAD_GATEWAY,
                            "upstream_invalid_json",
                            "upstream SSE stream emitted invalid JSON",
                        ) from exc
                    if not isinstance(chunk, Mapping):
                        continue

                    chunk_model = chunk.get("model")
                    if isinstance(chunk_model, str) and chunk_model.strip():
                        if chunk_model not in allowed_models:
                            raise ProviderError(
                                HTTPStatus.BAD_GATEWAY,
                                "upstream_model_mismatch",
                                f"upstream returned model '{chunk_model}', expected '{expected_model}'",
                            )
                        returned_model = chunk_model

                    chunk_usage = chunk.get("usage")
                    if isinstance(chunk_usage, Mapping):
                        # vLLM names the cached part of the prompt on the first chunk and the last one only.
                        chunk_usage = prompt_details | chunk_usage
                        if "prompt_tokens_details" in chunk_usage:
                            prompt_details = {"prompt_tokens_details": chunk_usage["prompt_tokens_details"]}
                        usage_obj = chunk_usage

                    choices = chunk.get("choices")
                    if isinstance(choices, list) and choices:
                        choice = choices[0]
                        if isinstance(choice, Mapping):
                            delta = choice.get("delta") or {}
                            if isinstance(delta, Mapping):
                                d_content = delta.get("content")
                                d_reasoning = delta.get("reasoning_content")
                                if d_reasoning is None:
                                    d_reasoning = delta.get("reasoning")
                                if d_reasoning is not None and not isinstance(d_reasoning, str):
                                    raise ProviderError(
                                        HTTPStatus.BAD_GATEWAY,
                                        "upstream_unsupported_completion",
                                        "upstream stream reasoning_content must be a string when present",
                                    )
                                if d_content is not None and not isinstance(d_content, str):
                                    raise ProviderError(
                                        HTTPStatus.BAD_GATEWAY,
                                        "upstream_unsupported_completion",
                                        "upstream stream delta content must be a string when present",
                                    )
                                d_tool_calls = delta.get("tool_calls")
                                if d_tool_calls is not None:
                                    if not isinstance(d_tool_calls, list) or not all(
                                        isinstance(tc, Mapping) for tc in d_tool_calls
                                    ):
                                        raise ProviderError(
                                            HTTPStatus.BAD_GATEWAY,
                                            "upstream_unsupported_completion",
                                            "upstream stream delta tool_calls must be a list of objects when present",
                                        )
                                    if d_tool_calls:
                                        _merge_tool_call_deltas(tool_calls_acc, d_tool_calls)
                                if d_reasoning:
                                    reasoning_parts.append(d_reasoning)
                                if d_content:
                                    content_parts.append(d_content)
                                if d_content or d_reasoning or d_tool_calls:
                                    yield InferenceStreamChunk(
                                        delta_content=d_content or "",
                                        delta_reasoning_content=d_reasoning or None,
                                        delta_tool_calls=[dict(tc) for tc in d_tool_calls]
                                        if d_tool_calls
                                        else None,
                                        counts=self._counts_so_far(chunk_usage),
                                    )
                            c_finish = choice.get("finish_reason")
                            if c_finish is not None:
                                finish_reason = str(c_finish)
        except urllib_error.HTTPError as exc:
            try:
                detail_bytes = exc.read(self.max_error_bytes + 1)[: self.max_error_bytes]
            finally:
                exc.close()
            detail = detail_bytes.decode("utf-8", "replace")
            if exc.code == HTTPStatus.BAD_REQUEST:  # Such as a prompt that is too long for the model.
                raise ProviderError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "model_refused_request",
                    f"the model server refused the request: {detail}",
                ) from exc
            raise ProviderError(
                HTTPStatus.BAD_GATEWAY,
                "upstream_http_error",
                f"upstream returned HTTP {exc.code}: {detail[:256]}",
            ) from exc
        except (urllib_error.URLError, TimeoutError, OSError) as exc:
            raise ProviderError(
                HTTPStatus.BAD_GATEWAY,
                "upstream_unreachable",
                f"failed to reach upstream inference server: {exc}",
            ) from exc

        if not returned_model:
            raise ProviderError(
                HTTPStatus.BAD_GATEWAY,
                "upstream_missing_model",
                "upstream SSE stream missing required model field",
            )
        if finish_reason not in ("stop", "length", "tool_calls"):
            raise ProviderError(
                HTTPStatus.BAD_GATEWAY,
                "upstream_unsupported_completion",
                "upstream SSE stream must finish with stop/length/tool_calls finish_reason",
            )
        try:
            counts = self.parse_usage(
                usage_obj,
                max_tokens=request.max_tokens,
                strict=self.strict_usage,
                require_cached_tokens=self.require_cached_tokens,
                require_reasoning_tokens=self.require_reasoning_tokens,
            )
        except ValueError as exc:
            raise ProviderError(
                HTTPStatus.BAD_GATEWAY,
                "upstream_invalid_usage",
                str(exc),
            ) from exc

        final_result = InferenceResult(
            content="".join(content_parts),
            counts=counts,
            finish_reason=finish_reason,
            model=returned_model,
            raw_usage=usage_obj,
            reasoning_content="".join(reasoning_parts) if reasoning_parts else None,
            tool_calls=_finalize_merged_tool_calls(tool_calls_acc),
        )
        yield InferenceStreamChunk(finish_reason=finish_reason, result=final_result)


# ---------------------------------------------------------------------------
# Confirmed Channel Verifiers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChannelState:
    """Confirmed on-chain state of a bilateral channel for a candidate job."""

    channel: bytes
    terms: ChannelTerms
    buyer: str
    deposited: int
    spent: int
    closed: bool
    paid_job: bool
    chain_timestamp: int
    anchor_block_number: int = 0
    anchor_block_hash: bytes = b""

    @property
    def available(self) -> int:
        return max(0, self.deposited - self.spent)


class ChannelVerifier(ABC):
    """Reads confirmed channel state prior to admitting an inference job."""

    @abstractmethod
    def verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        """Return confirmed `ChannelState` for `(channel, job)`."""

    def channel_buyer(self, channel: bytes) -> str | None:
        """Return the buyer of a channel with one cheap read, or None if only `verify_channel` can say.

        The buyer of a channel ID never changes. The zero address means that no such channel is funded.
        """
        return None

    def current_timestamp(self) -> int:
        """Return latest chain timestamp (defaults to local wall clock for dev verifiers)."""
        return int(time.time())

    def confirmed_timestamp(self) -> int:
        """Return confirmed anchor block timestamp for safely retiring expired envelopes."""
        return self.current_timestamp()

    def confirmed_anchor(self) -> tuple[int, int, str | None]:
        """Return `(timestamp, block_number, block_hash_hex)` for the confirmed chain anchor."""
        return self.confirmed_timestamp(), 0, None

    def read_channel_spent_at_anchor(
        self,
        channel: bytes,
        anchor_block_number: int,
        anchor_block_hash: str | None,
    ) -> int:
        """Read on-chain `spent` for `channel` at the exact verified `(anchor_block_number, anchor_block_hash)`.

        Ensures expiry timestamp and spend floor come from the exact same verified anchor (H-1).
        """
        st = self.verify_channel(channel, b"\x00" * 32)
        if anchor_block_number > 0 and st.anchor_block_number > 0 and st.anchor_block_number != anchor_block_number:
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "anchor_mismatch",
                "channel state read anchor block does not match expiry anchor block",
            )
        if anchor_block_hash and st.anchor_block_hash:
            state_hash_hex = "0x" + st.anchor_block_hash.hex()
            if state_hash_hex.lower() != anchor_block_hash.lower():
                raise ProviderError(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    "reorg_detected",
                    "channel state read anchor hash does not match expiry anchor hash",
                )
        return int(st.spent)

    def paid_jobs_at_anchor(
        self,
        jobs: Sequence[tuple[bytes, bytes]],
        anchor_block_number: int,
        anchor_block_hash: str | None,
    ) -> list[bool]:
        """Whether each `(channel, job)` was paid at the anchor block."""
        return [self.verify_channel(channel, job).paid_job for channel, job in jobs]

    def is_block_canonical(self, block_number: int, block_hash: bytes) -> bool:
        """Return True if `block_hash` is still canonical at `block_number`."""
        return True

    def verify_domain(
        self,
        expected_chain_id: int,
        expected_contract: str,
        expected_separator: bytes,
    ) -> None:
        """Verify RPC chain ID and contract `domainSeparator()` match configuration."""
        return None

    def verify_provisional_tx(
        self,
        channel: bytes,
        job: bytes,
        tx_hash: str,
        *,
        block_number: int | None = None,
        block_hash: str | None = None,
    ) -> tuple[bool, int | None, str | None]:
        """Validate a provisional settlement hint before persisting it.

        Default dev/static implementation requires valid block coordinates and a
        canonical block hash.
        """
        if block_number is None or block_hash is None:
            return False, None, None
        raw_hash = _from_hex(block_hash, expected_len=32, name="block_hash")
        if not self.is_block_canonical(block_number, raw_hash):
            return False, None, None
        return True, int(block_number), "0x" + raw_hash.hex()

    def resolve_delivered_tx(
        self,
        channel: bytes,
        job: bytes,
        *,
        tx_hash: str | None = None,
        block_number: int | None = None,
        block_hash: str | None = None,
    ) -> tuple[str | None, int | None, str | None]:
        """Verify or derive canonical delivery tx metadata for a paid `(channel, job)`."""
        if tx_hash is None or block_number is None or block_hash is None:
            return None, None, None
        ok, verified_blk, verified_blk_hash = self.verify_provisional_tx(
            channel, job, tx_hash, block_number=block_number, block_hash=block_hash
        )
        if not ok:
            return None, None, None
        return tx_hash, verified_blk, verified_blk_hash


class StaticChannelVerifier(ChannelVerifier):
    """In-memory channel state verifier for local development and deterministic tests."""

    def __init__(self, states: Mapping[bytes, ChannelState] | None = None) -> None:
        self._lock = threading.Lock()
        self._states: dict[bytes, ChannelState] = dict(states or {})
        self._paid_jobs: set[tuple[bytes, bytes]] = set()

    def register(self, state: ChannelState) -> None:
        with self._lock:
            self._states[state.channel] = state

    def mark_paid(self, channel: bytes, job: bytes, amount: int = 0) -> None:
        with self._lock:
            self._paid_jobs.add((channel, job))
            if channel in self._states and amount > 0:
                s = self._states[channel]
                self._states[channel] = ChannelState(
                    channel=s.channel,
                    terms=s.terms,
                    buyer=s.buyer,
                    deposited=s.deposited,
                    spent=s.spent + amount,
                    closed=s.closed,
                    paid_job=s.paid_job,
                    chain_timestamp=s.chain_timestamp,
                )

    def channel_buyer(self, channel: bytes) -> str | None:
        with self._lock:
            state = self._states.get(channel)
            if state is None:
                raise ProviderError(HTTPStatus.NOT_FOUND, "channel_not_found", "channel not found in verifier state")
            return state.buyer

    def verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        with self._lock:
            state = self._states.get(channel)
            if state is None:
                raise ProviderError(
                    HTTPStatus.NOT_FOUND,
                    "channel_not_found",
                    "channel not found in verifier state",
                )
            paid = state.paid_job or (channel, job) in self._paid_jobs
            return ChannelState(
                channel=state.channel,
                terms=state.terms,
                buyer=state.buyer,
                deposited=state.deposited,
                spent=state.spent,
                closed=state.closed,
                paid_job=paid,
                chain_timestamp=int(time.time()),
            )


def _is_retryable_rpc_error(exc: BaseException) -> bool:
    """Return True if an RPC exception represents HTTP 429 or a transient network/timeout error."""
    if isinstance(exc, (TimeoutError, ConnectionError, socket.timeout)):
        return True
    if isinstance(exc, urllib_error.HTTPError) and exc.code in (429, 502, 503, 504):
        return True
    response = getattr(exc, "response", None)
    if response is not None and getattr(response, "status_code", None) in (429, 502, 503, 504):
        return True
    if type(exc).__name__ in (
        "BlockNotFound",
        "ConnectionError",
        "Timeout",
        "ReadTimeout",
        "ConnectTimeout",
        "ChunkedEncodingError",
        "RemoteDisconnected",
        "ProtocolError",
    ):
        return True
    msg = str(exc).lower()
    # The last two: a public address has several nodes, and one may not have the newest block yet.
    return any(
        s in msg for s in ("429", "too many requests", "rate limit", "block not found", "header not found")
    )


def _extract_retry_after_sec(exc: BaseException, *, max_sec: float = _MAX_RETRY_AFTER_SEC) -> float | None:
    """Parse a safely capped Retry-After header from an HTTP/RPC exception, if present."""
    headers = getattr(exc, "headers", None)
    if headers is None:
        response = getattr(exc, "response", None)
        headers = getattr(response, "headers", None) if response is not None else None
    if headers is None:
        return None
    raw: Any = None
    if hasattr(headers, "get"):
        raw = headers.get("Retry-After")
        if raw is None:
            raw = headers.get("retry-after")
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        seconds = float(text)
    except ValueError:
        try:
            dt = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        delta = dt.timestamp() - time.time()
        return max(0.0, min(float(max_sec), delta))
    if not math.isfinite(seconds) or seconds < 0:
        return None
    return min(float(max_sec), seconds)


class Web3ChannelVerifier(ChannelVerifier):
    """Confirmed on-chain channel state reader using `web3.Web3`.

    Anchors reads to either `"finalized"` (`confirmations=None`) or `head - confirmations`
    and re-checks the anchor block hash to protect against reorgs during read.
    Uses a short-TTL thread-safe anchor cache and exponential backoff retry on HTTP 429
    or transient RPC errors to prevent call amplification under high concurrency.
    """

    def __init__(
        self,
        rpc_url_or_w3: Any,
        contract_address: str,
        *,
        confirmations: int | None = None,
        anchor_cache_ttl_sec: float = 2.0,
        rpc_max_retries: int = 7,
        rpc_backoff_base_sec: float = 0.25,
    ) -> None:
        if confirmations is not None and confirmations <= 0:
            raise ValueError("confirmations must be None or a positive integer")
        if anchor_cache_ttl_sec < 0:
            raise ValueError("anchor_cache_ttl_sec must be non-negative")
        if isinstance(rpc_url_or_w3, str):
            from web3 import Web3

            self.w3 = Web3(Web3.HTTPProvider(rpc_url_or_w3))
        else:
            self.w3 = rpc_url_or_w3
        self.contract = self.w3.eth.contract(
            address=to_checksum_address(contract_address),
            abi=CHANNEL_CONTRACT_ABI,
        )
        self.confirmations = confirmations
        self.anchor_cache_ttl_sec = float(anchor_cache_ttl_sec)
        self.rpc_max_retries = max(1, int(rpc_max_retries))
        self.rpc_backoff_base_sec = max(0.01, float(rpc_backoff_base_sec))
        self._anchor_lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._refresh_began = -math.inf
        self._cached_anchor: Any | None = None
        self._cached_anchor_mono: float = 0.0
        self._cached_latest_ts: int | None = None
        self._cached_latest_ts_mono: float = 0.0

    def _rpc_call(self, fn: Callable[[], Any]) -> Any:
        """Execute an RPC call with exponential backoff, Retry-After support, and jitter."""
        last_exc: Exception | None = None
        give_up = time.monotonic() + _RPC_PATIENCE_SEC
        for attempt in range(self.rpc_max_retries):
            try:
                return fn()
            except ProviderError:
                raise
            except Exception as exc:
                if not _is_retryable_rpc_error(exc):
                    raise
                if attempt + 1 >= self.rpc_max_retries or time.monotonic() >= give_up:
                    raise ProviderError(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        "chain_unavailable",
                        "the provider's blockchain node does not answer now",
                    ) from None  # The cause names the node's address, which can hold an API key.
                last_exc = exc
                retry_after = _extract_retry_after_sec(exc, max_sec=_MAX_RETRY_AFTER_SEC)
                if retry_after is not None:
                    delay = retry_after
                else:
                    delay = min(self.rpc_backoff_base_sec * 2**attempt, 2.0) * random.uniform(0.8, 1.2)
                time.sleep(max(0.0, min(delay, give_up - time.monotonic())))
        assert last_exc is not None
        raise last_exc

    def invalidate_anchor_cache(self) -> None:
        """Clear cached confirmed-anchor block and latest timestamp."""
        with self._anchor_lock:
            self._cached_anchor = None
            self._cached_anchor_mono = 0.0
            self._cached_latest_ts = None
            self._cached_latest_ts_mono = 0.0

    def _refreshed_anchor(self) -> Any:
        """Read a new anchor. Calls at the same time share one, so junk channels cannot queue up here."""
        began = time.monotonic()
        with self._refresh_lock:
            if self._refresh_began >= began and self._cached_anchor is not None:
                return self._cached_anchor
            started = time.monotonic()
            anchor = self._read_anchor()  # Without `_anchor_lock`, so others go on with the cached one.
            if self.anchor_cache_ttl_sec > 0.0:
                with self._anchor_lock:
                    self._cached_anchor, self._cached_anchor_mono = anchor, time.monotonic()
                self._refresh_began = started
            return anchor

    def _read_anchor(self) -> Any:
        if self.confirmations is None:
            return self._rpc_call(lambda: self.w3.eth.get_block("finalized"))
        head = self._rpc_call(lambda: self.w3.eth.block_number)
        if head < self.confirmations:
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "insufficient_confirmations",
                "chain has insufficient block depth for confirmed read",
            )
        return self._rpc_call(lambda: self.w3.eth.get_block(head - self.confirmations))

    def _anchor_block_with_hit(self, *, force_refresh: bool = False) -> tuple[Any, bool]:
        if force_refresh:
            return self._refreshed_anchor(), False
        if self.anchor_cache_ttl_sec > 0.0:
            now_mono = time.monotonic()
            with self._anchor_lock:
                if (
                    self._cached_anchor is not None
                    and (now_mono - self._cached_anchor_mono) < self.anchor_cache_ttl_sec
                ):
                    return self._cached_anchor, True
        with self._anchor_lock:
            now_mono = time.monotonic()
            if (
                self.anchor_cache_ttl_sec > 0.0
                and self._cached_anchor is not None
                and (now_mono - self._cached_anchor_mono) < self.anchor_cache_ttl_sec
            ):
                return self._cached_anchor, True
            anchor = self._read_anchor()
            if self.anchor_cache_ttl_sec > 0.0:
                self._cached_anchor = anchor
                self._cached_anchor_mono = time.monotonic()
            return anchor, False

    def _anchor_block(self, *, force_refresh: bool = False) -> Any:
        anchor, _ = self._anchor_block_with_hit(force_refresh=force_refresh)
        return anchor

    def _latest_timestamp(self, *, force_refresh: bool = False) -> int:
        if not force_refresh and self.anchor_cache_ttl_sec > 0.0:
            now_mono = time.monotonic()
            with self._anchor_lock:
                if (
                    self._cached_latest_ts is not None
                    and (now_mono - self._cached_latest_ts_mono) < self.anchor_cache_ttl_sec
                ):
                    return self._cached_latest_ts
        with self._anchor_lock:
            now_mono = time.monotonic()
            if (
                not force_refresh
                and self.anchor_cache_ttl_sec > 0.0
                and self._cached_latest_ts is not None
                and (now_mono - self._cached_latest_ts_mono) < self.anchor_cache_ttl_sec
            ):
                return self._cached_latest_ts
            latest_ts = int(self._rpc_call(lambda: self.w3.eth.get_block("latest")).timestamp)
            if self.anchor_cache_ttl_sec > 0.0:
                self._cached_latest_ts = latest_ts
                self._cached_latest_ts_mono = time.monotonic()
            return latest_ts

    def current_timestamp(self) -> int:
        return self._latest_timestamp()

    def confirmed_timestamp(self) -> int:
        return int(self._anchor_block().timestamp)

    def confirmed_anchor(self) -> tuple[int, int, str | None]:
        anchor = self._anchor_block()
        return int(anchor.timestamp), int(anchor.number), "0x" + bytes(anchor.hash).hex()

    def read_channel_spent_at_anchor(
        self,
        channel: bytes,
        anchor_block_number: int,
        anchor_block_hash: str | None,
    ) -> int:
        """Read `state(channel).spent` at exact `anchor_block_number` and re-verify `anchor_block_hash` (H-1)."""
        if anchor_block_hash is None:
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "missing_anchor_hash",
                "confirmed anchor block hash is required for expiry spend verification",
            )
        expected_hash = _from_hex(anchor_block_hash, expected_len=32, name="anchor_block_hash")
        blk_id = int(anchor_block_number)
        raw_state = self._rpc_call(
            lambda: self.contract.functions.state(channel).call(block_identifier=blk_id)
        )
        if bytes(self._rpc_call(lambda: self.w3.eth.get_block(blk_id)).hash) != expected_hash:
            self.invalidate_anchor_cache()
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "reorg_detected",
                "anchor block hash changed during confirmed expiry spend read",
            )
        _, buyer, _, spent, _ = raw_state
        if to_checksum_address(buyer) == ZERO_ADDRESS:
            raise ProviderError(
                HTTPStatus.NOT_FOUND,
                "channel_not_funded",
                "channel has no confirmed on-chain funding",
            )
        return int(spent)

    def paid_jobs_at_anchor(
        self,
        jobs: Sequence[tuple[bytes, bytes]],
        anchor_block_number: int,
        anchor_block_hash: str | None,
    ) -> list[bool]:
        paid = [
            bool(
                self._rpc_call(
                    lambda: self.contract.functions.paidJob(channel, job).call(block_identifier=anchor_block_number)
                )
            )
            for channel, job in jobs
        ]
        found = self._rpc_call(lambda: self.w3.eth.get_block(anchor_block_number)).hash
        if "0x" + bytes(found).hex() != anchor_block_hash:
            self.invalidate_anchor_cache()
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE, "reorg_detected", "anchor block changed during confirmed read"
            )
        return paid

    def is_block_canonical(self, block_number: int, block_hash: bytes) -> bool:
        try:
            blk = self._rpc_call(lambda: self.w3.eth.get_block(int(block_number)))
        except Exception:
            return False
        return bytes(blk.hash) == bytes(block_hash)

    def verify_domain(
        self,
        expected_chain_id: int,
        expected_contract: str,
        expected_separator: bytes,
    ) -> None:
        rpc_chain_id = int(self._rpc_call(lambda: self.w3.eth.chain_id))
        if rpc_chain_id != int(expected_chain_id):
            raise RuntimeError(
                f"RPC chain_id {rpc_chain_id} does not match configured chain_id {expected_chain_id}"
            )
        contract_addr = to_checksum_address(expected_contract)
        if to_checksum_address(self.contract.address) != contract_addr:
            raise RuntimeError(
                f"verifier contract {self.contract.address} does not match configured {contract_addr}"
            )
        code = self._rpc_call(lambda: self.w3.eth.get_code(contract_addr))
        if not code:
            raise RuntimeError(f"no contract code deployed at {contract_addr} on chain {rpc_chain_id}")
        onchain_sep = bytes(self._rpc_call(lambda: self.contract.functions.domainSeparator().call()))
        if onchain_sep != bytes(expected_separator):
            raise RuntimeError(
                f"on-chain domainSeparator 0x{onchain_sep.hex()} does not match expected "
                f"0x{bytes(expected_separator).hex()}"
            )

    def _receipt_matches_delivered(
        self,
        receipt: Any,
        channel: bytes,
        job: bytes,
    ) -> bool:
        if int(receipt.get("status", 0)) != 1:
            return False
        expected_addr = to_checksum_address(self.contract.address)
        for log in receipt.get("logs") or ():
            log_addr = log.get("address")
            if not log_addr or to_checksum_address(log_addr) != expected_addr:
                continue
            topics = log.get("topics") or ()
            if (
                len(topics) >= 3
                and bytes(topics[0]) == DELIVERED_EVENT_TOPIC0
                and bytes(topics[1]) == channel
                and bytes(topics[2]) == job
            ):
                return True
        return False

    def verify_provisional_tx(
        self,
        channel: bytes,
        job: bytes,
        tx_hash: str,
        *,
        block_number: int | None = None,
        block_hash: str | None = None,
    ) -> tuple[bool, int | None, str | None]:
        try:
            receipt = self._rpc_call(lambda: self.w3.eth.get_transaction_receipt(tx_hash))
        except Exception:
            return False, None, None
        if receipt is None or not self._receipt_matches_delivered(receipt, channel, job):
            return False, None, None
        rcpt_block = int(receipt["blockNumber"])
        rcpt_hash = bytes(receipt["blockHash"])
        rcpt_hash_hex = "0x" + rcpt_hash.hex()
        if block_number is not None and int(block_number) != rcpt_block:
            return False, None, None
        if block_hash is not None:
            supplied_hash = _from_hex(block_hash, expected_len=32, name="block_hash")
            if supplied_hash != rcpt_hash:
                return False, None, None
        if not self.is_block_canonical(rcpt_block, rcpt_hash):
            return False, None, None
        return True, rcpt_block, rcpt_hash_hex

    def resolve_delivered_tx(
        self,
        channel: bytes,
        job: bytes,
        *,
        tx_hash: str | None = None,
        block_number: int | None = None,
        block_hash: str | None = None,
    ) -> tuple[str | None, int | None, str | None]:
        if tx_hash is not None:
            ok, rcpt_block, rcpt_hash = self.verify_provisional_tx(
                channel, job, tx_hash, block_number=block_number, block_hash=block_hash
            )
            if ok:
                return tx_hash, rcpt_block, rcpt_hash
        # Do not persist unverified relayer-supplied tx metadata.
        return None, None, None

    def channel_buyer(self, channel: bytes) -> str | None:
        raw_state = self._rpc_call(lambda: self.contract.functions.state(channel).call())
        return to_checksum_address(raw_state[1])

    def verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        anchor, from_cache = self._anchor_block_with_hit()
        raw_state = self._rpc_call(
            lambda: self.contract.functions.state(channel).call(block_identifier=anchor.number)
        )
        raw_terms, buyer, deposited, spent, closed = raw_state
        buyer_cs = to_checksum_address(buyer)
        if buyer_cs == ZERO_ADDRESS and from_cache:
            # One cheap question stops junk. Only a channel that exists is worth a new anchor.
            newest = self._rpc_call(lambda: self.contract.functions.state(channel).call())
            from_cache = to_checksum_address(newest[1]) != ZERO_ADDRESS
        if buyer_cs == ZERO_ADDRESS and from_cache:
            anchor, _ = self._anchor_block_with_hit(force_refresh=True)
            raw_state = self._rpc_call(
                lambda: self.contract.functions.state(channel).call(block_identifier=anchor.number)
            )
            raw_terms, buyer, deposited, spent, closed = raw_state
            buyer_cs = to_checksum_address(buyer)
        if buyer_cs == ZERO_ADDRESS:
            raise ProviderError(
                HTTPStatus.NOT_FOUND,
                "channel_not_funded",
                "channel has no confirmed on-chain funding",
            )
        paid = bool(
            self._rpc_call(
                lambda: self.contract.functions.paidJob(channel, job).call(
                    block_identifier=anchor.number
                )
            )
        )
        latest_ts = self._latest_timestamp()
        if self._rpc_call(lambda: self.w3.eth.get_block(anchor.number)).hash != anchor.hash:
            self.invalidate_anchor_cache()
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "reorg_detected",
                "anchor block changed during confirmed read",
            )
        auth_mode = int(raw_terms[5]) if len(raw_terms) > 5 else AUTH_EOA_ONLY
        terms = ChannelTerms(
            provider=to_checksum_address(raw_terms[0]),
            meter=to_checksum_address(raw_terms[1]),
            reader=bytes(raw_terms[2]),
            deadline=int(raw_terms[3]),
            rates=(
                int(raw_terms[4][0]),
                int(raw_terms[4][1]),
                int(raw_terms[4][2]),
                int(raw_terms[4][3]),
            ),
            auth_mode=auth_mode,
        )
        return ChannelState(
            channel=channel,
            terms=terms,
            buyer=buyer_cs,
            deposited=int(deposited),
            spent=int(spent),
            closed=bool(closed),
            paid_job=paid,
            chain_timestamp=latest_ts,
            anchor_block_number=int(anchor.number),
            anchor_block_hash=bytes(anchor.hash),
        )


# ---------------------------------------------------------------------------
# Provider Service & ThreadingHTTPServer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProviderConfig:
    """Configuration for a TIMP v1 provider instance."""

    provider_address: str
    chain_id: int
    contract_address: str
    model_id: str
    rates: tuple[int, int, int, int]
    min_margin_seconds: int = 300  # Time the keeper has to collect, after the longest answer.
    outbox_bearer_token: str | None = None  # Up to 16 tokens with commas between them, one for each keeper.
    market_address: str | None = None  # Open market only: where the payee names its daily key.
    max_request_bytes: int = 1_048_576
    require_request_binding: bool = True
    allow_eip1271: bool = False
    allowed_model_aliases: tuple[str, ...] = ()
    cache_salt_secret: bytes | None = None
    max_output_tokens: int | None = 8192
    bytes_per_output_token: int = _MAX_BYTES_PER_OUTPUT_TOKEN
    max_concurrent_attestations: int = 2
    max_attestations_per_minute: int = 60
    reconcile_interval_sec: float = 5.0
    reconcile_batch_limit: int = 25
    max_expiry_channels_per_poll: int = 8
    max_expiry_elapsed_sec: float = 0.5
    prefix_caching_enabled: bool = False
    reasoning_enabled: bool = False
    require_gpu_attestation: bool = False
    # Estimated tokens (about one per byte of prompt) that one channel may have running at once.
    # One request is always admitted, whatever its size.
    max_inflight_prompt_tokens: int = 1_000_000

    def __post_init__(self) -> None:
        object.__setattr__(self, "provider_address", to_checksum_address(self.provider_address))
        object.__setattr__(self, "contract_address", to_checksum_address(self.contract_address))
        rates_tuple = tuple(int(r) for r in self.rates)
        if len(rates_tuple) != 4 or any(r < 0 for r in rates_tuple):
            raise ValueError("rates must be a 4-tuple of non-negative uint32 values")
        object.__setattr__(self, "rates", rates_tuple)
        aliases = tuple(a.strip() for a in self.allowed_model_aliases if a and a.strip())
        object.__setattr__(self, "allowed_model_aliases", aliases)
        if self.outbox_bearer_token and not 1 <= len(self.keeper_tokens) <= 16:
            raise ValueError("TIMP_OUTBOX_TOKEN must hold 1 to 16 tokens with commas between them")
        if self.cache_salt_secret is not None and (
            not isinstance(self.cache_salt_secret, (bytes, bytearray)) or len(self.cache_salt_secret) < 16
        ):
            raise ValueError("cache_salt_secret must be at least 16 bytes")
        if self.max_output_tokens is not None and self.max_output_tokens <= 0:
            raise ValueError("max_output_tokens must be a positive integer or None")
        if self.bytes_per_output_token <= 0:
            raise ValueError("bytes_per_output_token must be a positive integer")
        if self.max_expiry_channels_per_poll <= 0:
            raise ValueError("max_expiry_channels_per_poll must be a positive integer")
        if self.max_expiry_elapsed_sec <= 0:
            raise ValueError("max_expiry_elapsed_sec must be positive")
        if self.allow_eip1271:
            raise ValueError(
                "TIMP v1 provider only supports AUTH_EOA_ONLY channels; allow_eip1271 cannot be enabled"
            )

    @property
    def keeper_tokens(self) -> tuple[str, ...]:
        return tuple(t.strip() for t in (self.outbox_bearer_token or "").split(",") if t.strip())


_MESSAGE_FIELDS = ("role", "content", "name", "tool_calls", "tool_call_id", "reasoning_content", "reasoning")


def _require_text_only(messages: Sequence[Mapping[str, Any]]) -> None:
    """Refuse images, video, audio and files before any money is held for the request.

    The prompt estimate does not count them, and the model server would fetch their URLs.
    """
    for message in messages:
        content = message.get("content")
        if content is None or isinstance(content, str):
            continue
        if isinstance(content, list) and all(
            isinstance(part, Mapping)
            and set(part) == {"type", "text"}
            and part["type"] == "text"
            and isinstance(part["text"], str)
            for part in content
        ):
            continue
        raise ProviderError(HTTPStatus.BAD_REQUEST, "unsupported_content", "message content must be text")


def _lower_bound_counts(
    request: InferenceRequest,
    rates: Sequence[int],
    content: Sequence[str],
    reasoning: Sequence[str],
    content_chunks: int,
    reasoning_chunks: int,
) -> MeterCounts:
    """Counts for an answer that ended early and whose model server did not say: never more than real."""
    prompt = max(1, sum(len(str(m.get("content") or "").encode("utf-8")) for m in request.messages) // 4)
    cached_is_cheaper = rates[1] <= rates[0]

    def output(parts: Sequence[str], chunks: int) -> int:
        if chunks <= 0:
            return 0
        return min(request.max_tokens, chunks, max(1, len("".join(parts).encode("utf-8")) // 4))

    return MeterCounts(
        uncached=0 if cached_is_cheaper else prompt,
        cached=prompt if cached_is_cheaper else 0,
        visible=output(content, content_chunks),
        reasoning=output(reasoning, reasoning_chunks),
    )


def _sealed_failure(exc: Exception) -> ProviderError:
    """Replace an error of a sealed request. The model server's text can quote the prompt."""
    status = exc.status if isinstance(exc, ProviderError) else HTTPStatus.BAD_GATEWAY
    code = exc.code if isinstance(exc, ProviderError) else "upstream_error"
    return ProviderError(status, code, "the model server could not answer this sealed request")


def _sealed_invalid() -> ProviderError:
    return ProviderError(HTTPStatus.BAD_REQUEST, "invalid_e2ee_envelope", "could not open the TIMP-E2EE-v2 request")


def _payer_finish_reason(reason: str, sealed: UnsealedE2EERequest | None) -> str:
    """What the payer reads. "tool_calls" would say that the sealed part has tools."""
    return "stop" if sealed is not None and reason == "tool_calls" else reason


def _encode_cut_to_fit(result: InferenceResult, encode: Callable[[InferenceResult], bytes]) -> bytes:
    """Encode an answer for delivery. One that is too long is cut and says so with finish_reason "length".

    Refusing it after the work would give the work for nothing, again and again with the same deposit.
    """

    def attempt(candidate: InferenceResult) -> bytes | None:
        try:
            plaintext = encode(candidate)
        except ValueError:
            return None
        return plaintext if len(plaintext) + _DELIVERY_ENCRYPTION_OVERHEAD_BYTES <= MAX_PACKAGE else None

    plaintext = attempt(result)
    if plaintext is not None:
        return plaintext
    result = replace(result, finish_reason="length")
    if attempt(replace(result, content="", reasoning_content=None)) is None:
        result = replace(result, tool_calls=None)  # Half a call is useless.
    for name in ("reasoning_content", "content"):  # The answer is worth more than the reasoning.
        text = getattr(result, name)
        if not text:
            continue
        low, high = 0, len(text)
        while low < high:
            middle = (low + high + 1) // 2
            if attempt(replace(result, **{name: text[:middle]})) is None:
                high = middle - 1
            else:
                low = middle
        result = replace(result, **{name: text[:low]})
        plaintext = attempt(result)
        if plaintext is not None:
            return plaintext
    return encode(result)  # Raises, because not even an empty answer fits.


def _draining_error() -> ProviderError:
    return ProviderError(HTTPStatus.SERVICE_UNAVAILABLE, "draining", "this machine is about to stop")


class ProviderService:
    """Core provider admission, metering, encryption, signing, and outbox service."""

    def __init__(
        self,
        config: ProviderConfig,
        *,
        signer: MeterSigner,
        journal: AdmissionJournal,
        backend: InferenceBackend,
        verifier: ChannelVerifier,
        clock: Callable[[], int] | None = None,
        tls_pubkey_sha256: bytes | None = None,
        verify_domain_on_init: bool = True,
        require_cached_tokens: bool | None = None,
        require_reasoning_tokens: bool | None = None,
        strict_settings: bool = False,
        synthetic_execution: SyntheticExecutionProfile | None = None,
        execution_profile: ConfidentialExecutionProfile | None = None,
    ) -> None:
        self.config = config
        self.strict_settings = bool(strict_settings)
        self.signer = signer
        self.journal = journal
        self.backend = backend
        self.verifier = verifier
        if synthetic_execution is not None and execution_profile is not None:
            raise ValueError("synthetic_execution and execution_profile are mutually exclusive")
        if synthetic_execution is not None:
            if not isinstance(synthetic_execution, SyntheticExecutionProfile):
                raise ValueError("synthetic_execution must be a SyntheticExecutionProfile")
            if (
                not self.strict_settings
                or config.chain_id != 31337
                or type(signer) is not LocalDevSigner
                or type(backend) is not DeterministicDevBackend
                or signer.model_id != config.model_id
                or backend.model_id != config.model_id
            ):
                raise ValueError(
                    "synthetic execution requires strict settings, chain 31337, "
                    "a matching LocalDevSigner, and DeterministicDevBackend"
                )
        if execution_profile is not None:
            if not isinstance(execution_profile, ConfidentialExecutionProfile):
                raise ValueError("execution_profile must be a ConfidentialExecutionProfile")
            if not self.strict_settings:
                raise ValueError("execution_profile requires strict_settings=True")
            if execution_profile.execution_signer != signer.address:
                raise ValueError("execution_profile signer must match the provider meter signer")
        self.synthetic_execution = synthetic_execution
        self.execution_profile = execution_profile
        self.require_cached_tokens = bool(
            require_cached_tokens
            if require_cached_tokens is not None
            else (config.rates[0] != config.rates[1] and config.prefix_caching_enabled)
        )
        self.require_reasoning_tokens = bool(
            require_reasoning_tokens
            if require_reasoning_tokens is not None
            else (config.rates[2] != config.rates[3] and config.reasoning_enabled)
        )
        if isinstance(backend, OpenAICompatBackend) and not backend.strict_usage:
            if self.require_cached_tokens:
                backend.require_cached_tokens = True
            if self.require_reasoning_tokens:
                backend.require_reasoning_tokens = True
        self.clock = clock or (lambda: int(time.time()))
        self.separator = domain_separator(config.chain_id, config.contract_address)
        self._tls_pubkey_sha256: bytes | None = None
        if tls_pubkey_sha256 is not None:
            self.set_tls_pubkey_sha256(tls_pubkey_sha256)
        self._cache_salt_secret: bytes = (
            bytes(config.cache_salt_secret)
            if config.cache_salt_secret is not None
            else secrets.token_bytes(32)
        )
        self._e2ee_privkey: X25519PrivateKey = X25519PrivateKey.generate()
        self.e2ee_pubkey_hex: str = format_x25519_pubkey(self._e2ee_privkey.public_key)
        self._attestation_sem = threading.BoundedSemaphore(max(1, int(config.max_concurrent_attestations)))
        self._attestation_rate_lock = threading.Lock()
        self._attestation_timestamps: deque[float] = deque()
        self._shared_lock = threading.Lock()
        self._shared_waiters = threading.BoundedSemaphore(16)
        self._nonce_lock = threading.Lock()
        self._shared_nonces: tuple[float, list[bytes]] = (-math.inf, [])
        self._shared_reports: dict[bytes, dict[str, Any]] = {}
        self._shared_retry_at = -math.inf
        self._reconcile_lock = threading.Lock()
        self._last_reconcile_mono: float = 0.0
        self._unpaid_slots = threading.BoundedSemaphore(16)
        self._buyers: dict[bytes, str] = {}  # Buyer of each channel that was asked about.
        self._in_flight: dict[bytes, int] = {}  # Estimated prompt tokens now running, per channel.
        # Set by the server for its thread: `keep` protects the connection of the request from being dropped.
        self.current_request = threading.local()
        self.draining = False
        self._drain_lock = threading.Lock()
        self._stream_replay_lock = threading.Lock()
        self._stream_replay_cache: OrderedDict[
            tuple[bytes, str],
            tuple[str, str | None, list[dict[str, Any]] | None, dict[str, str]],
        ] = OrderedDict()
        if verify_domain_on_init:
            self.verify_chain_and_domain()
        if config.require_gpu_attestation:
            self.verify_gpu_attestation()

    @property
    def tls_pubkey_sha256(self) -> bytes | None:
        return self._tls_pubkey_sha256

    def set_tls_pubkey_sha256(self, tls_pubkey_sha256: bytes | None) -> None:
        if tls_pubkey_sha256 is None:
            self._tls_pubkey_sha256 = None
            return
        if not isinstance(tls_pubkey_sha256, (bytes, bytearray)) or len(tls_pubkey_sha256) != 32:
            raise ValueError("tls_pubkey_sha256 must be exactly 32 bytes")
        self._tls_pubkey_sha256 = bytes(tls_pubkey_sha256)

    def _attest(self, nonce: bytes) -> dict[str, Any]:
        """Ask the hardware for a quote that binds the meter, TLS key, E2EE key and `nonce`."""
        return self.signer.attestation_report(
            nonce,
            tls_pubkey_sha256=self._tls_pubkey_sha256,
            e2ee_pubkey=bytes(self._e2ee_privkey.public_key),
        )

    def verify_chain_and_domain(self) -> None:
        """Fail fast if configured RPC chain_id or contract domainSeparator() mismatches."""
        self.verifier.verify_domain(
            self.config.chain_id,
            self.config.contract_address,
            self.separator,
        )

    def verify_gpu_attestation(self) -> None:
        """Fail closed at startup if verified GPU attestation evidence is unavailable."""
        if isinstance(self.signer, DstackTdxSigner) and not self.signer.enable_gpu_attestation:
            raise RuntimeError(
                "TIMP_REQUIRE_GPU_ATTESTATION=1 requires DstackTdxSigner(enable_gpu_attestation=True)"
            )
        report = self._attest(secrets.token_bytes(32))
        gpu_ev = report.get("gpu_evidence") if isinstance(report, Mapping) else None
        if (
            not isinstance(gpu_ev, Mapping)
            or gpu_ev.get("collected") is not True
            or gpu_ev.get("verified") is not True
        ):
            if not isinstance(gpu_ev, Mapping):
                reason = "signer did not return gpu_evidence"
            elif gpu_ev.get("collected") is not True:
                reason = gpu_ev.get("reason") or gpu_ev.get("stderr") or "gpu_evidence not collected"
            else:
                reason = gpu_ev.get("reason") or "gpu_evidence collected but not verified"
            raise RuntimeError(
                f"TIMP_REQUIRE_GPU_ATTESTATION=1 failed closed: GPU attestation evidence unavailable ({reason})"
            )

    def _derive_effective_cache_salt(
        self,
        buyer: str,
        model: str,
        caller_cache_salt: str | None,
    ) -> str:
        """Derive an opaque tenant-namespaced cache salt isolated per buyer, model, and caller salt."""
        h = hashlib.sha256()
        h.update(b"timp.cache_salt.v1\x00")
        h.update(self._cache_salt_secret)
        h.update(b"\x00")
        h.update(to_checksum_address(buyer).encode("utf-8"))
        h.update(b"\x00")
        h.update(model.encode("utf-8"))
        h.update(b"\x00")
        h.update((caller_cache_salt or "").encode("utf-8"))
        return h.hexdigest()

    def _shared_attestation(self, nonce: bytes) -> dict[str, Any] | None:
        """Answer the challenge that all open-market buyers share, or return None for any other.

        It is produced once per challenge and skips the rate limit, so junk challenges cannot stop
        buyers from checking this machine.
        """
        w3 = getattr(self.verifier, "w3", None)
        # Only a machine with keys of its own is in the market, so development signers never ask their RPC here.
        if w3 is None or self._tls_pubkey_sha256 is None or not getattr(self.signer, "ephemeral_keys", False):
            return None
        report = self._shared_reports.get(nonce)
        if report is not None:
            return report
        # One request at a time asks the RPC. The others use the last answer, so a slow RPC cannot
        # hold up every request.
        if time.monotonic() - self._shared_nonces[0] > 5.0 and self._nonce_lock.acquire(blocking=False):
            from timp.market import epoch_nonces

            nonces = self._shared_nonces[1]
            try:
                nonces = epoch_nonces(w3)
            except Exception as exc:
                logging.getLogger(__name__).warning("could not read the market challenge: %s", exc)
            finally:
                self._shared_nonces = (time.monotonic(), nonces)
                self._nonce_lock.release()
            if len(nonces) == 3 and nonces[2] not in self._shared_reports:
                # The next challenge. Buyers who wait for a slow report hold connections, which a flood
                # of others would push out. So have it ready before they ask.
                threading.Thread(target=self._prepare_shared, args=(nonces[2],), daemon=True).start()
        if nonce not in self._shared_nonces[1]:
            return None
        return self._make_shared(nonce)

    def _prepare_shared(self, nonce: bytes) -> None:
        try:
            self._make_shared(nonce)
        except Exception as exc:
            logging.getLogger(__name__).warning("could not prepare the next market report: %s", exc)

    def _make_shared(self, nonce: bytes) -> dict[str, Any]:
        if not self._shared_waiters.acquire(blocking=False):
            # Each one that waits holds a connection, which paid work and the keeper need too.
            raise RuntimeError("attestation is temporarily unavailable")
        try:
            return self._make_shared_locked(nonce)
        finally:
            self._shared_waiters.release()

    def _make_shared_locked(self, nonce: bytes) -> dict[str, Any]:
        with self._shared_lock:
            now = time.monotonic()
            report = self._shared_reports.get(nonce)
            if report is None:
                if now < self._shared_retry_at:
                    raise RuntimeError("attestation is temporarily unavailable")
                self._shared_retry_at = now + 5.0
                report = self._attest(nonce)
                gpu = report.get("gpu_evidence")
                if gpu is not None and gpu.get("collected") is not True:
                    raise RuntimeError("GPU evidence is temporarily unavailable")
                if not report.get("tdx_quote") or not report.get("app_compose"):
                    raise RuntimeError("the machine's report is temporarily incomplete")
                self._shared_reports = {
                    n: r for n, r in self._shared_reports.items() if n in self._shared_nonces[1]
                } | {nonce: report}
                self._shared_retry_at = -math.inf
            return report

    def _run_bounded_attestation(self, nonce: bytes) -> dict[str, Any]:
        """Execute attestation generation under concurrency and rate-limit bounds."""
        try:
            shared = self._shared_attestation(nonce)
        except RuntimeError as exc:
            raise ProviderError(HTTPStatus.SERVICE_UNAVAILABLE, "attestation_error", str(exc)) from exc
        if shared is not None:
            return shared
        limit_per_min = max(1, int(self.config.max_attestations_per_minute))
        now_mono = time.monotonic()
        with self._attestation_rate_lock:
            cutoff = now_mono - 60.0
            while self._attestation_timestamps and self._attestation_timestamps[0] < cutoff:
                self._attestation_timestamps.popleft()
            if len(self._attestation_timestamps) >= limit_per_min:
                raise ProviderError(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    "attestation_rate_limited",
                    "attestation rate limit exceeded",
                )
            self._attestation_timestamps.append(now_mono)

        if not self._attestation_sem.acquire(blocking=False):
            raise ProviderError(
                HTTPStatus.TOO_MANY_REQUESTS,
                "attestation_busy",
                "too many concurrent attestation requests",
            )
        try:
            return self._attest(nonce)
        except ValueError as exc:
            raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_nonce", str(exc)) from exc
        except RuntimeError as exc:
            raise ProviderError(HTTPStatus.SERVICE_UNAVAILABLE, "attestation_error", str(exc)) from exc
        finally:
            self._attestation_sem.release()

    def get_quote(
        self,
        *,
        include_attestation: bool = False,
        nonce: bytes | None = None,
    ) -> dict[str, Any]:
        """Return a meter-signed provider quote (and optional attestation bundle)."""
        if self.draining:
            raise _draining_error()
        now = self.clock()
        quote_body: dict[str, Any] = {
            "protocol": "TIMP/1",
            "chain_id": self.config.chain_id,
            "contract": self.config.contract_address,
            "provider": self.config.provider_address,
            "meter": self.signer.address,
            "model_id": self.config.model_id,
            "rates": list(self.config.rates),
            "reader_required": True,
            "supported_auth_modes": [AUTH_EOA_ONLY],
            "min_margin_seconds": self.config.min_margin_seconds,
            "tls_pubkey_sha256": (
                "0x" + self._tls_pubkey_sha256.hex() if self._tls_pubkey_sha256 is not None else None
            ),
            "e2ee_x25519_pubkey": self.e2ee_pubkey_hex,
            "quoted_at": now,
        }
        if self.execution_profile is not None:
            ep = self.execution_profile
            quote_body["execution_profile"] = {
                "model_id": "0x" + ep.model_id.hex(),
                "runtime_id": "0x" + ep.runtime_id.hex(),
                "policy_id": "0x" + ep.policy_id.hex(),
                "attestation_ref": "0x" + ep.attestation_ref.hex(),
                "generation": ep.generation,
            }
        canonical = json.dumps(quote_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        quote_digest = keccak(b"TIMPQuoteV1/" + canonical)
        quote_sig = self.signer.sign_digest(quote_digest)
        result: dict[str, Any] = {
            **quote_body,
            "quote_digest": "0x" + quote_digest.hex(),
            "quote_sig": "0x" + quote_sig.hex(),
        }
        if include_attestation or nonce is not None:
            att_nonce = nonce if nonce is not None else secrets.token_bytes(32)
            result["attestation"] = self._run_bounded_attestation(att_nonce)
        return result

    def get_attestation(self, nonce: bytes) -> dict[str, Any]:
        """Return a fresh attestation report bound to `nonce` (and TLS SPKI when enabled)."""
        return dict(self._run_bounded_attestation(nonce))

    def _reserve(self, *, prompt_tokens: int, **claim: Any) -> None:
        """Admit a job, unless draining. The lock lets `drain_status` count every job that got in before.

        One channel may have only so many prompt tokens running at once. A request that gets no first
        token in time is not charged, so without this one deposit could buy that work many times at once.
        """
        channel = claim["channel"]
        with self._drain_lock:
            if self.draining:
                raise _draining_error()
            running = self._in_flight.get(channel, 0)
            if running and running + prompt_tokens > self.config.max_inflight_prompt_tokens:
                raise ProviderError(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    "channel_busy",
                    "this channel has too many prompt tokens running; wait for one of its requests to end",
                )
            self.journal.reserve(**claim)
            self._in_flight[channel] = running + prompt_tokens

    def _finished(self, channel: bytes, prompt_tokens: int) -> None:
        with self._drain_lock:
            left = self._in_flight.pop(channel, 0) - prompt_tokens
            if left > 0:
                self._in_flight[channel] = left

    def _verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        """Read the channel of a request that nobody has paid for yet. Such requests share a few slots."""
        if not self._unpaid_slots.acquire(timeout=1.0):
            raise ProviderError(HTTPStatus.SERVICE_UNAVAILABLE, "server_busy", "too many unverified requests")
        try:
            getattr(self.current_request, "keep", lambda: None)()
            return self.verifier.verify_channel(channel, job)
        except ProviderError as exc:
            # `_require_funder` saw this channel at the newest block, so only its depth is missing. The buyer
            # repeats this error; no further question to the node is needed to tell the two cases apart.
            if exc.code == "channel_not_funded" and channel in self._buyers:
                raise ProviderError(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    "insufficient_confirmations",
                    "the deposit does not have enough confirmations yet; repeat the request",
                ) from None
            raise
        finally:
            self._unpaid_slots.release()

    def _require_funder(self, channel: bytes, voucher: JobVoucher, voucher_sig: bytes) -> None:
        """Refuse a voucher that the channel's buyer did not sign, before the costly work of admission.

        Without this, anybody could fill the few slots for unpaid requests with signed-by-nobody vouchers,
        or make the machine hash large prompts for channels that do not exist.
        """
        buyer = self._buyers.get(channel)
        if buyer is None:
            if not self._unpaid_slots.acquire(timeout=1.0):
                raise ProviderError(HTTPStatus.SERVICE_UNAVAILABLE, "server_busy", "too many unverified requests")
            try:
                buyer = self.verifier.channel_buyer(channel)
            finally:
                self._unpaid_slots.release()
            if buyer is None:
                return
            if buyer == ZERO_ADDRESS:
                raise ProviderError(
                    HTTPStatus.NOT_FOUND, "channel_not_funded", "channel has no confirmed on-chain funding"
                )
            self._buyers[channel] = buyer
            while len(self._buyers) > 10_000:
                self._buyers.pop(next(iter(self._buyers)), None)
        if not verify_voucher(self.separator, voucher, voucher_sig, buyer):
            raise ProviderError(
                HTTPStatus.UNAUTHORIZED,
                "invalid_voucher_signature",
                "voucher signature does not recover funded channel buyer",
            )

    def _admission_margin(self) -> float:
        """Time that an authorization must have left, so that it is still valid after the longest answer.

        Otherwise a buyer gets the work for nothing: an answer that comes too late cannot be charged.
        """
        return self.config.min_margin_seconds + float(getattr(self.backend, "timeout", 0.0))

    def _is_daily_key(self, signer: str) -> bool:
        """Ask the market contract. Anybody can sign something, so these questions share a few slots."""
        w3 = getattr(self.verifier, "w3", None)
        if w3 is None or not self.config.market_address:
            return False
        if not self._unpaid_slots.acquire(timeout=1.0):
            raise ProviderError(HTTPStatus.SERVICE_UNAVAILABLE, "server_busy", "too many unverified requests")
        try:
            from timp.market import daily_key

            return daily_key(w3, self.config.market_address, self.config.provider_address) == signer
        except Exception as exc:
            logging.getLogger(__name__).warning("could not read the daily key: %s", type(exc).__name__)
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE, "rpc_unavailable", "could not read the daily key; check TIMP_MARKET_ADDRESS and the blockchain node of this machine"
            ) from None
        finally:
            self._unpaid_slots.release()

    def check_owner(self, signature: Any, text: str | None = None) -> None:
        """Require the signature of the payee or its daily key. A keeper's token must not be able to stop the machine."""
        text = text or f"TIMP drain {self.signer.address}"
        try:
            signer = Account.recover_message(encode_defunct(text=text), signature=signature)
        except Exception:
            signer = None
        if signer != self.config.provider_address and (signer is None or not self._is_daily_key(signer)):
            raise ProviderError(
                HTTPStatus.FORBIDDEN,
                "forbidden",
                f"needs an EIP-191 signature of {text!r} by the payee key, or by its daily key if the operator settings "
                "of this machine have TIMP_MARKET_ADDRESS",
            )

    def drain(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Take no new work until the next start, so that the machine can be stopped without losing a job."""
        self.check_owner(payload.get("signature"))
        with self._drain_lock:
            self.draining = True
        return self.drain_status()

    def revoke_keeper_token(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """End one keeper's token for as long as the journal exists."""
        digest = _from_hex(payload.get("token_sha256"), expected_len=32, name="token_sha256")
        self.check_owner(payload.get("signature"), f"TIMP revoke {self.signer.address} {digest.hex()}")
        known = [hashlib.sha256(t.encode()).digest() for t in self.config.keeper_tokens]
        if not any([hmac.compare_digest(digest, k) for k in known]):
            raise ProviderError(HTTPStatus.NOT_FOUND, "unknown_token", "this machine has no token with this hash")
        self.journal.revoke_token(digest.hex())
        revoked = self.journal.revoked_tokens()
        return {"tokens_left": sum(k.hex() not in revoked for k in known)}

    def drain_status(self) -> dict[str, Any]:
        draining = self.draining  # Before counting: a job may still get in until it is set.
        now = self._refresh_settlement_state()
        running, jobs, amount = self.journal.unfinished(now)
        # A machine that is stopped before its ended jobs were looked at would not have told of a loss.
        # Before the losses are counted: another request can decide a job between the two.
        undecided = bool(self.journal.undecided(self.clock() if now is None else now, 1))
        lost, lost_amount = self.journal.losses()
        return {
            "draining": draining,
            "running_requests": running,
            "unsettled_jobs": jobs,
            "unsettled_micro_usdc": amount,
            "safe_to_stop": draining and not running and not jobs and not undecided,
            "lost_jobs": lost,
            "lost_micro_usdc": lost_amount,
            "first_deadline": self.journal.first_deadline(now),
        }

    def _parse_voucher(self, payload: Mapping[str, Any]) -> tuple[bytes, JobVoucher, bytes, bytes]:
        channel = _from_hex(payload.get("channel"), expected_len=32, name="channel")
        voucher_obj = payload.get("voucher")
        if isinstance(voucher_obj, Mapping):
            if "channel" in voucher_obj:
                v_channel = _from_hex(voucher_obj["channel"], expected_len=32, name="voucher.channel")
                if v_channel != channel:
                    raise ProviderError(
                        HTTPStatus.BAD_REQUEST,
                        "channel_mismatch",
                        "voucher.channel does not match top-level channel",
                    )
            job = _from_hex(voucher_obj.get("job"), expected_len=32, name="voucher.job")
            ceiling = voucher_obj.get("ceiling")
            valid_until = voucher_obj.get("valid_until")
        else:
            job = _from_hex(payload.get("job"), expected_len=32, name="job")
            ceiling = payload.get("ceiling")
            valid_until = payload.get("valid_until")

        if isinstance(ceiling, bool) or not isinstance(ceiling, int):
            raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_ceiling", "ceiling must be an integer")
        if isinstance(valid_until, bool) or not isinstance(valid_until, int):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST, "invalid_valid_until", "valid_until must be an integer"
            )

        try:
            voucher = JobVoucher(channel=channel, job=job, ceiling=ceiling, valid_until=valid_until)
        except ValueError as exc:
            raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_voucher", str(exc)) from exc

        voucher_sig = _from_hex(payload.get("voucher_sig"), expected_len=65, name="voucher_sig")
        reader_pk = _from_hex(payload.get("reader_pk"), expected_len=32, name="reader_pk")
        return channel, voucher, voucher_sig, reader_pk

    @staticmethod
    def _parse_tool_params(
        payload: Mapping[str, Any],
    ) -> tuple[list[dict[str, Any]] | None, Any, bool | None]:
        raw_tools = payload.get("tools")
        tools: list[dict[str, Any]] | None = None
        if raw_tools is not None:
            if not isinstance(raw_tools, list) or not all(isinstance(t, Mapping) for t in raw_tools):
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_tools",
                    "tools must be a list of tool objects",
                )
            tools = [dict(t) for t in raw_tools]

        tool_choice = payload.get("tool_choice")
        if tool_choice is not None and not isinstance(tool_choice, (str, Mapping)):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "invalid_tool_choice",
                "tool_choice must be a string or object",
            )

        parallel_tool_calls = payload.get("parallel_tool_calls")
        if parallel_tool_calls is not None and not isinstance(parallel_tool_calls, bool):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "invalid_parallel_tool_calls",
                "parallel_tool_calls must be a boolean",
            )

        return tools, tool_choice, parallel_tool_calls

    def _open_sealed(
        self,
        messages: Sequence[Mapping[str, Any]],
        tools: list[dict[str, Any]] | None,
        tool_choice: Any,
        parallel_tool_calls: bool | None,
    ) -> UnsealedE2EERequest | None:
        """Open a sealed request, or return None for a plain one.

        Tools come only from the sealed part. Whoever pays for the request must not be able to add
        any to a user's sealed prompt, so every outer value is refused. Accepting one that equals the
        sealed value would let the payer guess what is inside.
        """
        content = messages[0].get("content") if len(messages) == 1 else None
        if not isinstance(content, str) or not content.startswith("TIMP-E2EE"):
            return None
        try:
            sealed = open_e2ee_request(enclave_privkey=self._e2ee_privkey, messages=messages)
        except Exception as exc:
            # The text of the error can quote the sealed prompt, which the payer must not see.
            raise _sealed_invalid() from exc
        names = ("tools", "tool_choice", "parallel_tool_calls")
        if any(outer is not None for outer in (tools, tool_choice, parallel_tool_calls)):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "sealed_settings_mismatch",
                "the tool settings of a sealed request must be inside the sealed part only",
            )
        inner = (
            list(sealed.tools) if sealed.tools is not None else None,
            sealed.tool_choice,
            sealed.parallel_tool_calls,
        )
        try:
            self._parse_tool_params(dict(zip(names, inner)))
        except ProviderError as exc:
            raise _sealed_invalid() from exc
        _require_text_only(sealed.messages)
        return sealed

    def _normalize_strict_settings(
        self,
        payload: Mapping[str, Any],
        tools: Sequence[Mapping[str, Any]] | None,
    ) -> NormalizedSettings | None:
        """Normalize local strict-profile settings once for either admission path."""
        if not self.strict_settings:
            return None
        try:
            return normalize_settings(
                payload,
                max_token_limit=STRICT_PROFILE_MAX_TOKENS,
                tools=tools,
            )
        except SettingsValidationError as exc:
            raise ProviderError(HTTPStatus.BAD_REQUEST, "strict_settings_invalid", str(exc)) from exc

    @staticmethod
    def _assert_backend_settings(
        authorized: NormalizedSettings,
        request: InferenceRequest,
    ) -> None:
        """Ensure the request about to enter a backend matches the authorized profile."""
        try:
            compare_settings(
                authorized,
                {
                    "max_tokens": request.max_tokens,
                    "temperature": request.temperature,
                    "tool_choice": request.tool_choice,
                    "parallel_tool_calls": request.parallel_tool_calls,
                    "tools": list(request.tools) if request.tools is not None else None,
                },
            )
        except SettingsValidationError as exc:
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "strict_settings_mismatch",
                str(exc),
            ) from exc

    def _sealed_settings(
        self, sealed: UnsealedE2EERequest, max_tokens: int, temperature: float | None
    ) -> NormalizedSettings:
        """Strict settings for what the model gets from a sealed request.

        The payer's settings, without the sealed tools, stay the ones in the job ID and the evidence.
        """
        request: dict[str, Any] = {"max_tokens": max_tokens, "temperature": temperature}
        if sealed.tool_choice is not None:
            request["tool_choice"] = sealed.tool_choice
        if sealed.parallel_tool_calls is not None:
            request["parallel_tool_calls"] = sealed.parallel_tool_calls
        try:
            return normalize_settings(request, max_token_limit=STRICT_PROFILE_MAX_TOKENS, tools=sealed.tools)
        except SettingsValidationError as exc:
            raise _sealed_invalid() from exc

    def _estimate_prompt_tokens_safe(
        self,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[Mapping[str, Any]] | None,
    ) -> int:
        if tools is not None:
            try:
                return self.backend.estimate_prompt_tokens(messages, tools=tools)
            except TypeError:
                return self.backend.estimate_prompt_tokens(messages)
        return self.backend.estimate_prompt_tokens(messages)

    def handle_infer(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Admit a voucher, run metered inference, seal delivery, and durably commit outbox."""
        channel, voucher, voucher_sig, reader_pk = self._parse_voucher(payload)

        model = str(payload.get("model") or self.config.model_id)
        if model != self.config.model_id:
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "model_mismatch",
                f"provider serves '{self.config.model_id}', got '{model}'",
            )
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages or not all(isinstance(m, Mapping) for m in messages):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "invalid_messages",
                "messages must be a non-empty list of message objects",
            )
        _require_text_only(messages)
        max_tokens = payload.get("max_tokens", 256)
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "invalid_max_tokens",
                "max_tokens must be a positive integer",
            )
        temperature = payload.get("temperature")
        if temperature is not None and (isinstance(temperature, bool) or not isinstance(temperature, (int, float))):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST, "invalid_temperature", "temperature must be a number"
            )
        cache_salt = payload.get("cache_salt")
        if cache_salt is not None and not isinstance(cache_salt, str):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST, "invalid_cache_salt", "cache_salt must be a string"
            )
        tools, tool_choice, parallel_tool_calls = self._parse_tool_params(payload)
        self._require_funder(channel, voucher, voucher_sig)
        normalized_settings = self._normalize_strict_settings(payload, tools)
        if self.synthetic_execution is not None and (
            isinstance(tool_choice, Mapping) or tool_choice == "required"
        ):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "synthetic_execution_tool_choice_unsupported",
                "the deterministic synthetic backend cannot honor named or required tool choices",
            )
        # 0. Verify the private request job. Synthetic mode then commits that
        # job to the separately approved model, runtime, settings, and policy IDs.
        if self.config.require_request_binding or normalized_settings is not None:
            request_salt = _from_hex(payload.get("request_salt"), expected_len=32, name="request_salt")
            request_job = canonical_request_job_id(
                request_salt,
                model=model,
                messages=messages,
                max_tokens=max_tokens,
                temperature=float(temperature) if temperature is not None else None,
                cache_salt=cache_salt,
                tools=tools,
                tool_choice=tool_choice,
                parallel_tool_calls=parallel_tool_calls,
            )
            expected_job = request_job
            active_execution = self.execution_profile or self.synthetic_execution
            if active_execution is not None:
                assert normalized_settings is not None
                commitment = create_job_commitment(
                    request_job,
                    model_id=active_execution.model_id,
                    runtime_id=active_execution.runtime_id,
                    settings_id=bytes.fromhex(normalized_settings.digest),
                    policy_id=active_execution.bound_policy_id,
                )
                expected_job = commitment.job_id
            if expected_job != voucher.job:
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST,
                    "request_binding_mismatch",
                    "voucher job_id does not match canonical hash of inference request parameters",
                )

        if normalized_settings is not None:
            max_tokens = normalized_settings.max_tokens
            temperature = normalized_settings.temperature
            tool_choice = normalized_settings.tool_choice
            parallel_tool_calls = normalized_settings.parallel_tool_calls

        # 0b. Pre-flight ceiling affordability check, MAX_PACKAGE output cap, & zero-charge guard
        est_prompt_tokens = self._estimate_prompt_tokens_safe(messages, tools)
        max_in_rate = max(self.config.rates[0], self.config.rates[1])
        max_out_rate = max(self.config.rates[2], self.config.rates[3])
        max_prompt_num = est_prompt_tokens * max_in_rate
        max_allowed_num = (voucher.ceiling + 1) * RATE_DENOMINATOR - 1
        if max_prompt_num > max_allowed_num:
            raise ProviderError(
                HTTPStatus.PAYMENT_REQUIRED,
                "ceiling_insufficient_for_prompt",
                "voucher ceiling cannot cover worst-case estimated prompt token cost",
            )
        remaining_num = max_allowed_num - max_prompt_num
        effective_max_tokens = max_tokens
        if self.config.max_output_tokens is not None:
            effective_max_tokens = min(effective_max_tokens, self.config.max_output_tokens)
        if max_out_rate > 0:
            affordable_out = remaining_num // max_out_rate
            if affordable_out <= 0:
                raise ProviderError(
                    HTTPStatus.PAYMENT_REQUIRED,
                    "ceiling_insufficient_for_output",
                    "voucher ceiling leaves no budget for output generation tokens",
                )
            effective_max_tokens = min(effective_max_tokens, affordable_out)

        if self.synthetic_execution is None:
            # Legacy backends retain the conservative token-to-byte estimate.
            # Synthetic mode sizes its exact preview and signed execution record below.
            available_content_bytes = (
                MAX_PACKAGE
                - _DELIVERY_ENCRYPTION_OVERHEAD_BYTES
                - _DELIVERY_JSON_ENVELOPE_OVERHEAD_BYTES
                - len(model.encode("utf-8"))
            )
            package_max_tokens = available_content_bytes // self.config.bytes_per_output_token
            if package_max_tokens <= 0:
                raise ProviderError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "package_size_out_of_bounds",
                    "model metadata leaves no payload budget within MAX_PACKAGE",
                )
            effective_max_tokens = min(effective_max_tokens, package_max_tokens)

        if normalized_settings is not None and effective_max_tokens != normalized_settings.max_tokens:
            raise ProviderError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "strict_settings_unavailable",
                f"requested max_tokens={normalized_settings.max_tokens} exceeds the supportable limit {effective_max_tokens}",
            )

        if self.synthetic_execution is not None:
            assert normalized_settings is not None
            preview_request = InferenceRequest(
                model=model,
                messages=tuple(dict(message) for message in messages),
                max_tokens=effective_max_tokens,
            )
            preview_content, preview_finish_reason, _reasoning, _visible = self.backend.preview_output(
                preview_request
            )
            placeholder_statement = SignedExecutionStatement(
                channel=channel,
                job_id=voucher.job,
                generation=self.synthetic_execution.generation,
                model_id=self.synthetic_execution.model_id,
                runtime_id=self.synthetic_execution.runtime_id,
                settings_id=bytes.fromhex(normalized_settings.digest),
                policy_id=self.synthetic_execution.bound_policy_id,
                attestation_ref=self.synthetic_execution.attestation_ref,
                result={
                    "status": "complete",
                    "model": model,
                    "content": preview_content,
                    "finish_reason": preview_finish_reason,
                    "usage": {
                        "uncached": (1 << 32) - 1,
                        "cached": (1 << 32) - 1,
                        "visible": (1 << 32) - 1,
                        "reasoning": (1 << 32) - 1,
                    },
                },
                signer=self.synthetic_execution.execution_signer,
                signature=bytes(65),
            )
            if encrypted_execution_package_size(placeholder_statement) > MAX_PACKAGE:
                raise ProviderError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "package_size_out_of_bounds",
                    "worst-case synthetic execution delivery exceeds MAX_PACKAGE",
                )

        max_possible_counts = MeterCounts(
            uncached=est_prompt_tokens if self.config.rates[0] >= self.config.rates[1] else 0,
            cached=0 if self.config.rates[0] >= self.config.rates[1] else est_prompt_tokens,
            visible=effective_max_tokens if self.config.rates[2] >= self.config.rates[3] else 0,
            reasoning=0 if self.config.rates[2] >= self.config.rates[3] else effective_max_tokens,
        )
        if compute_charge(max_possible_counts, self.config.rates) <= 0:
            raise ProviderError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "zero_charge",
                "maximum possible charge for request floors to zero",
            )

        e2ee_req = self._open_sealed(
            messages, payload.get("tools"), payload.get("tool_choice"), payload.get("parallel_tool_calls")
        )

        # 1-3. Verify confirmed on-chain channel state, auth_mode, signature, window, and
        # atomically reserve ceiling with H-1 reservation-generation / anchor-block checking.
        state: ChannelState | None = None
        for attempt in range(3):
            pre_gen = self.journal.channel_reservation_gen(channel)
            state = self._verify_channel(channel, voucher.job)
            if state.buyer == ZERO_ADDRESS or state.closed:
                raise ProviderError(
                    HTTPStatus.PAYMENT_REQUIRED,
                    "channel_inactive",
                    "channel is unfunded or closed",
                )
            if state.paid_job:
                raise ProviderError(
                    HTTPStatus.CONFLICT,
                    "job_already_paid",
                    "job has already been settled on-chain",
                )
            if (
                state.terms.provider != self.config.provider_address
                or state.terms.meter != self.signer.address
                or state.terms.rates != self.config.rates
            ):
                raise ProviderError(
                    HTTPStatus.FORBIDDEN,
                    "terms_mismatch",
                    "channel terms do not match provider address, meter address, or rates",
                )
            if state.terms.reader != reader_pk:
                raise ProviderError(
                    HTTPStatus.FORBIDDEN,
                    "reader_mismatch",
                    "reader_pk does not match channel terms.reader",
                )
            validate_x25519_reader_key(state.terms.reader)
            if state.terms.auth_mode != AUTH_EOA_ONLY:
                raise ProviderError(
                    HTTPStatus.FORBIDDEN,
                    "unsupported_auth_mode",
                    "provider only admits AUTH_EOA_ONLY channels",
                )

            if not verify_voucher(self.separator, voucher, voucher_sig, state.buyer):
                raise ProviderError(
                    HTTPStatus.UNAUTHORIZED,
                    "invalid_voucher_signature",
                    "voucher signature does not recover funded channel buyer",
                )

            self._require_live_chain(state.chain_timestamp)
            now = max(self.clock(), state.chain_timestamp)
            if not (now + self._admission_margin() < voucher.valid_until <= state.terms.deadline):
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST,
                    "voucher_expired_or_short_window",
                    "voucher valid_until leaves too little time for the answer and its settlement, or exceeds the channel deadline",
                )

            anchor_hash_hex = (
                "0x" + state.anchor_block_hash.hex() if state.anchor_block_hash else None
            )
            try:
                self._reserve(
                    prompt_tokens=est_prompt_tokens,
                    channel=channel,
                    job=voucher.job,
                    buyer=state.buyer,
                    terms=state.terms,
                    confirmed_deposit=state.deposited,
                    confirmed_spent=state.spent,
                    ceiling=voucher.ceiling,
                    valid_until=voucher.valid_until,
                    now=now,
                    confirmed_block=state.anchor_block_number,
                    confirmed_block_hash=anchor_hash_hex,
                    expected_reservation_gen=pre_gen,
                )
                break
            except ProviderError as exc:
                if exc.code == "stale_channel_snapshot" and attempt < 2:
                    continue
                raise

        assert state is not None

        # 4. Run inference backend; release reservation on any pre-receipt failure
        try:
            eff_messages = tuple(dict(m) for m in messages)
            eff_tools = tuple(tools) if tools is not None else None
            eff_tool_choice = tool_choice
            eff_parallel_tool_calls = parallel_tool_calls
            eff_temperature = float(temperature) if temperature is not None else None
            eff_cache_salt_input = cache_salt
            if e2ee_req is not None:
                eff_messages = e2ee_req.messages
                eff_tools = e2ee_req.tools
                if e2ee_req.tool_choice is not None:
                    eff_tool_choice = e2ee_req.tool_choice
                if e2ee_req.parallel_tool_calls is not None:
                    eff_parallel_tool_calls = e2ee_req.parallel_tool_calls
                if e2ee_req.temperature is not None:
                    eff_temperature = e2ee_req.temperature
                if e2ee_req.max_tokens is not None and e2ee_req.max_tokens > 0:
                    effective_max_tokens = min(effective_max_tokens, e2ee_req.max_tokens)
                eff_cache_salt_input = f"e2ee:{e2ee_req.client_pubkey_hex}:{e2ee_req.cache_salt or ''}"
            authorized = normalized_settings
            if e2ee_req is not None and authorized is not None:
                authorized = self._sealed_settings(e2ee_req, effective_max_tokens, eff_temperature)
                eff_tool_choice = authorized.tool_choice
                eff_parallel_tool_calls = authorized.parallel_tool_calls
            effective_cache_salt = self._derive_effective_cache_salt(state.buyer, model, eff_cache_salt_input)
            inf_req = InferenceRequest(
                model=model,
                messages=eff_messages,
                max_tokens=effective_max_tokens,
                temperature=eff_temperature,
                cache_salt=effective_cache_salt,
                tenant=e2ee_req.client_pubkey_hex if e2ee_req is not None else state.buyer,
                job_id=voucher.job,
                tools=eff_tools,
                tool_choice=eff_tool_choice,
                parallel_tool_calls=eff_parallel_tool_calls,
            )
            if authorized is not None:
                self._assert_backend_settings(authorized, inf_req)
            try:
                result = self._generate_within_limit(inf_req, voucher)
            except Exception as exc:
                if e2ee_req is None:
                    raise
                raise _sealed_failure(exc) from None

            # Verify upstream returned model matches configured model or approved aliases (M-10)
            allowed_models = {self.config.model_id, *self.config.allowed_model_aliases}
            upstream_model = getattr(self.backend, "upstream_model", None)
            if isinstance(upstream_model, str) and upstream_model.strip():
                allowed_models.add(upstream_model)
            backend_aliases = getattr(self.backend, "allowed_model_aliases", ())
            for alias in backend_aliases:
                if isinstance(alias, str) and alias.strip():
                    allowed_models.add(alias)
            if not isinstance(result.model, str) or not result.model.strip() or result.model not in allowed_models:
                raise ProviderError(
                    HTTPStatus.BAD_GATEWAY,
                    "upstream_model_mismatch",
                    f"backend returned unexpected model '{result.model}'",
                )

            actual_charge = compute_charge(result.counts, self.config.rates)
            if actual_charge <= 0:
                raise ProviderError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "zero_charge",
                    "computed charge must be greater than zero for on-chain settlement",
                )
            if actual_charge > voucher.ceiling:
                raise ProviderError(
                    HTTPStatus.PAYMENT_REQUIRED,
                    "charge_exceeds_ceiling",
                    f"computed charge {actual_charge} exceeds voucher ceiling {voucher.ceiling}",
                )

            # Re-verify settlement deadline margin AFTER inference and BEFORE committing
            # or releasing ciphertext + release_key to the buyer.
            post_now = self._now_after_work()
            if post_now + self.config.min_margin_seconds >= voucher.valid_until:
                raise ProviderError(
                    HTTPStatus.GATEWAY_TIMEOUT,
                    "settlement_window_expired",
                    "remaining voucher validity window after inference is below min_margin_seconds",
                )

            def encode(result: InferenceResult) -> bytes:
                if e2ee_req is not None:
                    sealed_inner: dict[str, Any] = {
                        "content": result.content,
                        "finish_reason": result.finish_reason,
                        "rid": e2ee_req.request_id,
                    }
                    if result.reasoning_content is not None:
                        sealed_inner["reasoning_content"] = result.reasoning_content
                    if result.tool_calls is not None:
                        sealed_inner["tool_calls"] = result.tool_calls
                    wire_content = seal_e2ee_payload(
                        enclave_privkey=self._e2ee_privkey,
                        client_pubkey=e2ee_req.client_pubkey_hex,
                        payload=sealed_inner,
                        chunk=False,
                    )
                    delivery_payload: dict[str, Any] = {
                        "model": result.model,
                        "content": wire_content,
                        "finish_reason": _payer_finish_reason(result.finish_reason, e2ee_req),
                        "usage": {
                            "uncached": result.counts.uncached,
                            "cached": result.counts.cached,
                            "visible": result.counts.visible,
                            "reasoning": result.counts.reasoning,
                        },
                    }
                else:
                    delivery_payload = {
                        "model": result.model,
                        "content": result.content,
                        "finish_reason": result.finish_reason,
                        "usage": {
                            "uncached": result.counts.uncached,
                            "cached": result.counts.cached,
                            "visible": result.counts.visible,
                            "reasoning": result.counts.reasoning,
                        },
                    }
                    if result.reasoning_content is not None:
                        delivery_payload["reasoning_content"] = result.reasoning_content
                    if result.tool_calls is not None:
                        delivery_payload["tool_calls"] = result.tool_calls
                active_execution = self.execution_profile or self.synthetic_execution
                if active_execution is not None:
                    assert normalized_settings is not None
                    return active_execution.encode_result(
                        channel=channel,
                        job_id=voucher.job,
                        settings_id=bytes.fromhex(normalized_settings.digest),
                        result={"status": "complete", **delivery_payload},
                    )
                return json.dumps(
                    delivery_payload,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")

            try:
                plaintext = _encode_cut_to_fit(result, encode)
            except ValueError as exc:
                raise ProviderError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "package_size_out_of_bounds",
                    str(exc),
                ) from exc

            try:
                encrypted, release_key = encrypt_delivery(channel, voucher.job, reader_pk, plaintext)
            except ValueError as exc:
                raise ProviderError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "package_size_out_of_bounds",
                    str(exc),
                ) from exc

            receipt = FinalReceipt(
                job=voucher.job,
                counters=result.counts,
                package_hash=keccak(encrypted),
                release_hash=keccak(release_key),
            )
            r_digest = receipt_digest(self.separator, channel, receipt)
            witness_sig = self.signer.sign_digest(r_digest)

            envelope = ClaimEnvelope(
                channel=channel,
                ceiling=voucher.ceiling,
                valid_until=voucher.valid_until,
                voucher_sig=voucher_sig,
                receipt=receipt,
                witness_sig=witness_sig,
                encrypted=encrypted,
                release_key=release_key,
            )

            # 5. Durably commit ClaimEnvelope to SQLite outbox BEFORE returning HTTP 200
            self.journal.commit_envelope(
                envelope=envelope,
                buyer=state.buyer,
                actual_charge=actual_charge,
                now=self.clock(),
            )
        except BaseException:
            self.journal.release_reservation(channel, voucher.job, now=self.clock())
            raise
        finally:
            self._finished(channel, est_prompt_tokens)

        env_dict = envelope_to_dict(envelope)
        return {
            "envelope": env_dict,
            "encrypted": env_dict["encrypted"],
            "release_key": env_dict["release_key"],
            "charge": actual_charge,
            "usage": env_dict["receipt"]["counters"],
        }

    def _require_live_chain(self, newest: int) -> None:
        """Take no work while the chain or node has stopped: the job could not be settled in time."""
        if self.config.chain_id in PUBLIC_CHAIN_IDS and time.time() - newest > MAX_BLOCK_AGE:
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "chain_stale",
                "the blockchain or its node has stopped, or the provider's clock is wrong; nothing was done",
            )

    def _now_after_work(self) -> float:
        try:
            return max(self.clock(), self.verifier.current_timestamp())
        except Exception:  # The work is done. Charge for it even if the node does not answer.
            return self.clock()

    def _generate_within_limit(self, request: InferenceRequest, voucher: JobVoucher) -> InferenceResult:
        """Run a non-streaming request. One that takes too long ends here, is signed and is charged.

        The model server streams to us, so that an answer that is not finished is not lost.
        """
        give_up = time.monotonic() + float(getattr(self.backend, "timeout", math.inf))
        content: list[str] = []
        reasoning: list[str] = []
        tool_calls: dict[int, dict[str, Any]] = {}
        counts: MeterCounts | None = None
        stream = self.backend.generate_stream(request)
        try:
            for chunk in stream:
                if chunk.result is not None:
                    return chunk.result
                counts = chunk.counts or counts
                if chunk.delta_content:
                    content.append(chunk.delta_content)
                if chunk.delta_reasoning_content:
                    reasoning.append(chunk.delta_reasoning_content)
                if chunk.delta_tool_calls:
                    _merge_tool_call_deltas(tool_calls, chunk.delta_tool_calls)
                if time.monotonic() > give_up or voucher.valid_until - self.clock() <= self.config.min_margin_seconds:
                    break
        except ProviderError as exc:
            # The model server went silent for the whole time limit. Keep what it wrote before that.
            if not isinstance(exc.__cause__, TimeoutError) or not (content or reasoning or tool_calls):
                raise
        finally:
            close = getattr(stream, "close", None)
            if callable(close):
                close()
        words = bool(content or reasoning or tool_calls)
        if counts is None and words:
            counts = _lower_bound_counts(
                request, self.config.rates, content, reasoning, len(content) + len(tool_calls), len(reasoning)
            )
        # With an execution profile the model server counts, even for a tool call that cannot be read yet.
        if counts is None or not (words or self.execution_profile is not None):
            raise ProviderError(
                HTTPStatus.GATEWAY_TIMEOUT, "upstream_timeout", "the model server did not finish in time"
            )
        counts, _ = self._cap_counts_to_ceiling(counts, self.config.rates, voucher.ceiling)
        return InferenceResult(
            content="".join(content),
            counts=counts,
            finish_reason="length",
            model=self.config.model_id,
            reasoning_content="".join(reasoning) or None,
            tool_calls=_finalize_merged_tool_calls(tool_calls),
        )

    @staticmethod
    def _cap_counts_to_ceiling(
        counts: MeterCounts,
        rates: tuple[int, int, int, int],
        ceiling: int,
    ) -> tuple[MeterCounts, int]:
        """Return `(counts, actual_charge)` capped so `compute_charge(counts, rates) <= ceiling`."""
        actual = compute_charge(counts, rates)
        if actual <= ceiling:
            return counts, actual

        max_num = (ceiling + 1) * RATE_DENOMINATOR - 1
        vals = [counts.uncached, counts.cached, counts.visible, counts.reasoning]
        total_num = sum(v * r for v, r in zip(vals, rates))
        excess = total_num - max_num
        # Trim output tokens first, then input tokens, so the buyer is never billed over ceiling.
        for idx in (2, 3, 0, 1):
            if excess <= 0:
                break
            rate = rates[idx]
            if rate > 0 and vals[idx] > 0:
                cut = min(vals[idx], (excess + rate - 1) // rate)
                vals[idx] -= cut
                excess -= cut * rate
        capped = MeterCounts(
            uncached=vals[0],
            cached=vals[1],
            visible=vals[2],
            reasoning=vals[3],
        )
        return capped, compute_charge(capped, rates)

    @staticmethod
    def _counts_to_openai_usage(counts: MeterCounts) -> dict[str, Any]:
        prompt_tokens = counts.uncached + counts.cached
        completion_tokens = counts.visible + counts.reasoning
        return {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "prompt_tokens_details": {"cached_tokens": counts.cached},
            "completion_tokens_details": {"reasoning_tokens": counts.reasoning},
        }

    def handle_infer_stream(
        self,
        payload: Mapping[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Admit a streaming voucher (or locate an idempotent replay) and return an SSE chunk iterator.

        All pre-inference validation, EIP-712 voucher signature verification, deadline checks,
        and SQLite WAL capacity reservation execute synchronously BEFORE this method returns,
        so callers can emit standard JSON HTTP errors before committing to HTTP 200 SSE.
        """
        if self.synthetic_execution is not None:
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "synthetic_execution_stream_unsupported",
                "the synthetic execution profile only supports non-streaming requests",
            )
        channel, voucher, voucher_sig, reader_pk = self._parse_voucher(payload)

        model = str(payload.get("model") or self.config.model_id)
        if model != self.config.model_id:
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "model_mismatch",
                f"provider serves '{self.config.model_id}', got '{model}'",
            )
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages or not all(isinstance(m, Mapping) for m in messages):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "invalid_messages",
                "messages must be a non-empty list of message objects",
            )
        _require_text_only(messages)
        max_tokens = payload.get("max_tokens", 256)
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "invalid_max_tokens",
                "max_tokens must be a positive integer",
            )
        temperature = payload.get("temperature")
        if temperature is not None and (isinstance(temperature, bool) or not isinstance(temperature, (int, float))):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST, "invalid_temperature", "temperature must be a number"
            )
        cache_salt = payload.get("cache_salt")
        if cache_salt is not None and not isinstance(cache_salt, str):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST, "invalid_cache_salt", "cache_salt must be a string"
            )
        tools, tool_choice, parallel_tool_calls = self._parse_tool_params(payload)
        self._require_funder(channel, voucher, voucher_sig)
        normalized_settings = self._normalize_strict_settings(payload, tools)

        raw_idem = idempotency_key if idempotency_key is not None else payload.get("idempotency_key")
        idem_key = raw_idem.strip() if isinstance(raw_idem, str) and raw_idem.strip() else None

        # 0. Verify cryptographic request binding (job_id == request_id(request_salt, policy, prompt))
        if self.config.require_request_binding or normalized_settings is not None:
            request_salt = _from_hex(payload.get("request_salt"), expected_len=32, name="request_salt")
            expected_job = canonical_request_job_id(
                request_salt,
                model=model,
                messages=messages,
                max_tokens=max_tokens,
                temperature=float(temperature) if temperature is not None else None,
                cache_salt=cache_salt,
                tools=tools,
                tool_choice=tool_choice,
                parallel_tool_calls=parallel_tool_calls,
            )
            if self.execution_profile is not None:
                assert normalized_settings is not None
                expected_job = create_job_commitment(
                    expected_job,
                    model_id=self.execution_profile.model_id,
                    runtime_id=self.execution_profile.runtime_id,
                    settings_id=bytes.fromhex(normalized_settings.digest),
                    policy_id=self.execution_profile.bound_policy_id,
                ).job_id
            if expected_job != voucher.job:
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST,
                    "request_binding_mismatch",
                    "voucher job_id does not match canonical hash of inference request parameters",
                )

        if normalized_settings is not None:
            max_tokens = normalized_settings.max_tokens
            temperature = normalized_settings.temperature
            tool_choice = normalized_settings.tool_choice
            parallel_tool_calls = normalized_settings.parallel_tool_calls

        # 0b. Pre-flight ceiling affordability check, MAX_PACKAGE output cap, & zero-charge guard
        est_prompt_tokens = self._estimate_prompt_tokens_safe(messages, tools)
        max_in_rate = max(self.config.rates[0], self.config.rates[1])
        max_out_rate = max(self.config.rates[2], self.config.rates[3])
        max_prompt_num = est_prompt_tokens * max_in_rate
        max_allowed_num = (voucher.ceiling + 1) * RATE_DENOMINATOR - 1
        if max_prompt_num > max_allowed_num:
            raise ProviderError(
                HTTPStatus.PAYMENT_REQUIRED,
                "ceiling_insufficient_for_prompt",
                "voucher ceiling cannot cover worst-case estimated prompt token cost",
            )
        remaining_num = max_allowed_num - max_prompt_num
        effective_max_tokens = max_tokens
        if self.config.max_output_tokens is not None:
            effective_max_tokens = min(effective_max_tokens, self.config.max_output_tokens)
        if max_out_rate > 0:
            affordable_out = remaining_num // max_out_rate
            if affordable_out <= 0:
                raise ProviderError(
                    HTTPStatus.PAYMENT_REQUIRED,
                    "ceiling_insufficient_for_output",
                    "voucher ceiling leaves no budget for output generation tokens",
                )
            effective_max_tokens = min(effective_max_tokens, affordable_out)

        available_content_bytes = (
            MAX_PACKAGE
            - _DELIVERY_ENCRYPTION_OVERHEAD_BYTES
            - _DELIVERY_JSON_ENVELOPE_OVERHEAD_BYTES
            - len(model.encode("utf-8"))
        )
        package_max_tokens = available_content_bytes // self.config.bytes_per_output_token
        if package_max_tokens <= 0:
            raise ProviderError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "package_size_out_of_bounds",
                "model metadata leaves no payload budget within MAX_PACKAGE",
            )
        effective_max_tokens = min(effective_max_tokens, package_max_tokens)

        max_possible_counts = MeterCounts(
            uncached=est_prompt_tokens if self.config.rates[0] >= self.config.rates[1] else 0,
            cached=0 if self.config.rates[0] >= self.config.rates[1] else est_prompt_tokens,
            visible=effective_max_tokens if self.config.rates[2] >= self.config.rates[3] else 0,
            reasoning=0 if self.config.rates[2] >= self.config.rates[3] else effective_max_tokens,
        )
        if compute_charge(max_possible_counts, self.config.rates) <= 0:
            raise ProviderError(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "zero_charge",
                "maximum possible charge for request floors to zero",
            )

        # 1-3. Verify confirmed on-chain channel state, auth_mode, signature, window, and
        # check idempotent replay (only after authenticating the buyer voucher) or reserve capacity.
        state: ChannelState | None = None
        replay_record: dict[str, Any] | None = None
        for attempt in range(3):
            pre_gen = self.journal.channel_reservation_gen(channel)
            state = self._verify_channel(channel, voucher.job)
            if state.buyer == ZERO_ADDRESS or state.closed:
                raise ProviderError(
                    HTTPStatus.PAYMENT_REQUIRED,
                    "channel_inactive",
                    "channel is unfunded or closed",
                )
            if state.terms.provider != self.config.provider_address or state.terms.rates != self.config.rates:
                raise ProviderError(
                    HTTPStatus.FORBIDDEN,
                    "terms_mismatch",
                    "channel terms do not match provider address, meter address, or rates",
                )
            if state.terms.reader != reader_pk:
                raise ProviderError(
                    HTTPStatus.FORBIDDEN,
                    "reader_mismatch",
                    "reader_pk does not match channel terms.reader",
                )
            validate_x25519_reader_key(state.terms.reader)
            if state.terms.auth_mode != AUTH_EOA_ONLY:
                raise ProviderError(
                    HTTPStatus.FORBIDDEN,
                    "unsupported_auth_mode",
                    "provider only admits AUTH_EOA_ONLY channels",
                )
            if not verify_voucher(self.separator, voucher, voucher_sig, state.buyer):
                raise ProviderError(
                    HTTPStatus.UNAUTHORIZED,
                    "invalid_voucher_signature",
                    "voucher signature does not recover funded channel buyer",
                )

            # Check authenticated idempotent replay before reserving new capacity.
            if idem_key is not None:
                stored = self.journal.get_idempotent_stream(channel, idem_key)
                if stored is not None:
                    if stored["job"] != voucher.job:
                        raise ProviderError(
                            HTTPStatus.CONFLICT,
                            "idempotency_conflict",
                            "Idempotency-Key already used for a different job on this channel",
                        )
                    replay_record = stored
                    break

            # The meter key changes at each start. A stored answer (above) is still the buyer's to fetch,
            # but new work needs a channel that names the present key.
            if state.terms.meter != self.signer.address:
                raise ProviderError(
                    HTTPStatus.FORBIDDEN,
                    "terms_mismatch",
                    "channel terms do not match provider address, meter address, or rates",
                )

            # Apply the current-generation token cap only after checking for an
            # authenticated replay. Existing completed work must remain replayable
            # after provider capacity or package policy changes.
            if normalized_settings is not None and effective_max_tokens != normalized_settings.max_tokens:
                raise ProviderError(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "strict_settings_unavailable",
                    f"requested max_tokens={normalized_settings.max_tokens} exceeds the supportable limit {effective_max_tokens}",
                )

            if state.paid_job:
                raise ProviderError(
                    HTTPStatus.CONFLICT,
                    "job_already_paid",
                    "job has already been settled on-chain",
                )

            # Not before the replay check: after a restart the old sealed request cannot be opened.
            e2ee_req = self._open_sealed(
                messages, payload.get("tools"), payload.get("tool_choice"), payload.get("parallel_tool_calls")
            )

            self._require_live_chain(state.chain_timestamp)
            now = max(self.clock(), state.chain_timestamp)
            if not (now + self._admission_margin() < voucher.valid_until <= state.terms.deadline):
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST,
                    "voucher_expired_or_short_window",
                    "voucher valid_until leaves too little time for the answer and its settlement, or exceeds the channel deadline",
                )

            anchor_hash_hex = (
                "0x" + state.anchor_block_hash.hex() if state.anchor_block_hash else None
            )
            try:
                self._reserve(
                    prompt_tokens=est_prompt_tokens,
                    channel=channel,
                    job=voucher.job,
                    buyer=state.buyer,
                    terms=state.terms,
                    confirmed_deposit=state.deposited,
                    confirmed_spent=state.spent,
                    ceiling=voucher.ceiling,
                    valid_until=voucher.valid_until,
                    now=now,
                    confirmed_block=state.anchor_block_number,
                    confirmed_block_hash=anchor_hash_hex,
                    expected_reservation_gen=pre_gen,
                )
                break
            except ProviderError as exc:
                if exc.code == "stale_channel_snapshot" and attempt < 2:
                    continue
                raise

        assert state is not None
        channel_hex = "0x" + channel.hex()
        job_hex = "0x" + voucher.job.hex()
        comp_id = f"chatcmpl-{voucher.job.hex()}"

        if replay_record is not None:
            cached_text: tuple[str, str | None, list[dict[str, Any]] | None, dict[str, str]] | None = None
            if idem_key is not None:
                with self._stream_replay_lock:
                    cached_text = self._stream_replay_cache.get((channel, idem_key))
                    if cached_text is not None:
                        self._stream_replay_cache.move_to_end((channel, idem_key))
            replay_content = cached_text[0] if cached_text is not None else ""
            replay_reasoning = cached_text[1] if cached_text is not None else None
            replay_tool_calls = cached_text[2] if cached_text is not None else None
            replay_final = cached_text[3] if cached_text is not None else {}

            def _replay_generator() -> Iterator[dict[str, Any]]:
                created = int(replay_record["created_at"])
                rep_model = str(replay_record["model"])
                env_dict = replay_record["envelope"]
                yield {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": rep_model,
                    "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}],
                }
                if replay_reasoning:
                    yield {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": rep_model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"reasoning_content": replay_reasoning},
                                "finish_reason": None,
                            }
                        ],
                    }
                if replay_content:
                    yield {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": rep_model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"content": replay_content},
                                "finish_reason": None,
                            }
                        ],
                    }
                if replay_tool_calls:
                    indexed_tc = [
                        {"index": tc_idx, **dict(tc)}
                        for tc_idx, tc in enumerate(replay_tool_calls)
                    ]
                    yield {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": rep_model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"tool_calls": indexed_tc},
                                "finish_reason": None,
                            }
                        ],
                    }
                yield {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": rep_model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": replay_final,
                            "finish_reason": replay_record["finish_reason"],
                        }
                    ],
                    "usage": replay_record["usage"],
                    "timp": {
                        "channel_id": channel_hex,
                        "job_id": job_hex,
                        "actual_charge": int(replay_record["actual_charge"]),
                        "receipt": env_dict["receipt"],
                        "witness_sig": env_dict["witness_sig"],
                        "envelope": env_dict,
                    },
                }

            return _replay_generator()

        def _give_back() -> None:
            self.journal.release_reservation(channel, voucher.job, now=self.clock())

        try:
            eff_messages = tuple(dict(m) for m in messages)
            eff_tools = tuple(tools) if tools is not None else None
            eff_tool_choice = tool_choice
            eff_parallel_tool_calls = parallel_tool_calls
            eff_temperature = float(temperature) if temperature is not None else None
            eff_cache_salt_input = cache_salt
            if e2ee_req is not None:
                eff_messages = e2ee_req.messages
                eff_tools = e2ee_req.tools
                if e2ee_req.tool_choice is not None:
                    eff_tool_choice = e2ee_req.tool_choice
                if e2ee_req.parallel_tool_calls is not None:
                    eff_parallel_tool_calls = e2ee_req.parallel_tool_calls
                if e2ee_req.temperature is not None:
                    eff_temperature = e2ee_req.temperature
                if e2ee_req.max_tokens is not None and e2ee_req.max_tokens > 0:
                    effective_max_tokens = min(effective_max_tokens, e2ee_req.max_tokens)
                eff_cache_salt_input = f"e2ee:{e2ee_req.client_pubkey_hex}:{e2ee_req.cache_salt or ''}"
            authorized = normalized_settings
            if e2ee_req is not None and authorized is not None:
                authorized = self._sealed_settings(e2ee_req, effective_max_tokens, eff_temperature)
                eff_tool_choice = authorized.tool_choice
                eff_parallel_tool_calls = authorized.parallel_tool_calls
            effective_cache_salt = self._derive_effective_cache_salt(state.buyer, model, eff_cache_salt_input)
            inf_req = InferenceRequest(
                model=model,
                messages=eff_messages,
                max_tokens=effective_max_tokens,
                temperature=eff_temperature,
                cache_salt=effective_cache_salt,
                tenant=e2ee_req.client_pubkey_hex if e2ee_req is not None else state.buyer,
                job_id=voucher.job,
                tools=eff_tools,
                tool_choice=eff_tool_choice,
                parallel_tool_calls=eff_parallel_tool_calls,
            )
            if authorized is not None:
                self._assert_backend_settings(authorized, inf_req)
        except BaseException:  # Such as a cache_salt that cannot be encoded.
            _give_back()
            self._finished(channel, est_prompt_tokens)
            raise
        created_ts = int(self.clock())

        def _live_generator() -> Iterator[dict[str, Any]]:
            committed = False
            partial_commit_attempted = False
            ended_early = False
            counts_so_far: MeterCounts | None = None
            pending: list[dict[str, Any]] = []
            payable = False
            emitted_any_delta = False
            emitted_content_chunks: int = 0
            emitted_reasoning_chunks: int = 0
            emitted_content_parts: list[str] = []
            emitted_reasoning_parts: list[str] = []
            emitted_tool_calls_acc: dict[int, dict[str, Any]] = {}
            e2ee_chunk_seq: int = 0
            e2ee_answer_id = secrets.token_hex(16)
            result: InferenceResult | None = None
            give_up = math.inf
            if self.execution_profile is not None:
                # As in `handle_infer`, where this limits the whole answer. It holds a slot of the server.
                give_up = time.monotonic() + float(getattr(self.backend, "timeout", math.inf))

            def _seal_stream_chunk(chunk_fields: dict[str, Any]) -> str:
                nonlocal e2ee_chunk_seq
                assert e2ee_req is not None
                inner_chunk = dict(chunk_fields)
                inner_chunk["seq"] = e2ee_chunk_seq
                inner_chunk["rid"] = e2ee_req.request_id
                inner_chunk["aid"] = e2ee_answer_id
                e2ee_chunk_seq += 1
                return seal_e2ee_payload(
                    enclave_privkey=self._e2ee_privkey,
                    client_pubkey=e2ee_req.client_pubkey_hex,
                    payload=inner_chunk,
                    chunk=True,
                )

            def _final_delta(finish_reason: str) -> dict[str, str]:
                """The last delta of a sealed stream says, inside the box, that the answer is whole."""
                if e2ee_req is None:
                    return {}
                final = {"final": True, "finish_reason": finish_reason, "chunks": e2ee_chunk_seq + 1}
                return {"content": _seal_stream_chunk(final)}

            def _build_stream_delivery_payload(
                *,
                d_model: str,
                d_content: str,
                d_finish_reason: str,
                d_counts: MeterCounts,
                d_reasoning: str | None,
                d_tool_calls: Any,
            ) -> dict[str, Any]:
                usage_obj = {
                    "uncached": d_counts.uncached,
                    "cached": d_counts.cached,
                    "visible": d_counts.visible,
                    "reasoning": d_counts.reasoning,
                }
                if e2ee_req is not None:
                    sealed_inner: dict[str, Any] = {
                        "content": d_content,
                        "finish_reason": d_finish_reason,
                        "rid": e2ee_req.request_id,
                    }
                    if d_reasoning is not None:
                        sealed_inner["reasoning_content"] = d_reasoning
                    if d_tool_calls is not None:
                        sealed_inner["tool_calls"] = d_tool_calls
                    return {
                        "model": d_model,
                        "content": seal_e2ee_payload(
                            enclave_privkey=self._e2ee_privkey,
                            client_pubkey=e2ee_req.client_pubkey_hex,
                            payload=sealed_inner,
                            chunk=False,
                        ),
                        "finish_reason": _payer_finish_reason(d_finish_reason, e2ee_req),
                        "usage": usage_obj,
                    }
                out: dict[str, Any] = {
                    "model": d_model,
                    "content": d_content,
                    "finish_reason": d_finish_reason,
                    "usage": usage_obj,
                }
                if d_reasoning is not None:
                    out["reasoning_content"] = d_reasoning
                if d_tool_calls is not None:
                    out["tool_calls"] = d_tool_calls
                return out

            def _encode_delivery(delivery: Mapping[str, Any], status: str = "complete") -> bytes:
                if self.execution_profile is not None:
                    assert normalized_settings is not None
                    return self.execution_profile.encode_result(
                        channel=channel,
                        job_id=voucher.job,
                        settings_id=bytes.fromhex(normalized_settings.digest),
                        result={"status": status, **delivery},
                    )
                return json.dumps(delivery, sort_keys=True, separators=(",", ":")).encode("utf-8")

            room = 0

            def _room_for_text() -> int:
                """Bytes of text that fit into one signed answer."""
                most = (1 << 32) - 1
                empty = _build_stream_delivery_payload(
                    d_model=max(model, self.config.model_id, *self.config.allowed_model_aliases, key=len),
                    d_content="",
                    d_finish_reason="tool_calls",
                    d_counts=MeterCounts(most, most, most, most),
                    d_reasoning="",
                    d_tool_calls=[],
                )
                free = MAX_PACKAGE - _DELIVERY_ENCRYPTION_OVERHEAD_BYTES - len(_encode_delivery(empty))
                # Sealing encodes the text in base64 twice.
                return free if e2ee_req is None else free * 9 // 16 - 8

            def _size(value: Any) -> int:
                """Bytes that this adds to the signed answer. Raises if it cannot be encoded."""
                plain = self.execution_profile is not None and e2ee_req is None
                return len(json.dumps(value, ensure_ascii=not plain, separators=(",", ":")).encode("utf-8")) - 2

            def _cut_to_room(text: str) -> str:
                nonlocal room
                try:
                    size = _size(text)
                    if size <= room:
                        room -= size
                        return text
                except UnicodeEncodeError:
                    pass
                for end, char in enumerate(text):
                    try:
                        size = _size(char)
                    except UnicodeEncodeError:
                        size = room + 1
                    if size > room:
                        return text[:end]
                    room -= size
                return text

            def _tool_calls_fit(deltas: list[dict[str, Any]]) -> bool:
                nonlocal room
                merged = copy.deepcopy(emitted_tool_calls_acc)
                _merge_tool_call_deltas(merged, deltas)
                try:
                    size = _size(_finalize_merged_tool_calls(merged) or [])
                    size -= _size(_finalize_merged_tool_calls(emitted_tool_calls_acc) or [])
                except UnicodeEncodeError:
                    return False
                if size > room:
                    return False
                room -= size
                return True

            def _margin_breached() -> bool:
                if time.monotonic() > give_up:
                    return True
                now_ts = self.clock()
                remaining_window = voucher.valid_until - now_ts
                channel_remaining = state.terms.deadline - now_ts
                return min(remaining_window, channel_remaining) <= self.config.min_margin_seconds

            def _now() -> float:
                try:
                    return max(self.clock(), self.verifier.current_timestamp())
                except Exception:  # The work is done. Charge for it even if the node does not answer.
                    return self.clock()

            def _counts_until_now() -> MeterCounts:
                """Counts for an answer that ends here: exact ones, or a lower bound from what was sent."""
                if counts_so_far is not None:
                    return counts_so_far
                return _lower_bound_counts(
                    inf_req,
                    self.config.rates,
                    emitted_content_parts,
                    emitted_reasoning_parts,
                    emitted_content_chunks,
                    emitted_reasoning_chunks,
                )

            def _when_payable(chunk: dict[str, Any]) -> list[dict[str, Any]]:
                """Hold text back while it costs less than 1 micro-USDC. Nobody could charge for it."""
                nonlocal payable
                pending.append(chunk)
                counts, rates = _counts_until_now(), self.config.rates
                # Only the end says how much of the prompt was cached, so assume the cheapest case.
                rates = (min(rates[:2]), min(rates[:2]), rates[2], rates[3])
                payable = payable or compute_charge(counts, rates) > 0
                ready = pending[:] if payable else []
                del pending[: len(ready)]
                return ready

            def _commit_emitted_partial() -> dict[str, Any] | None:
                """Commit a collectible ClaimEnvelope for already-emitted deltas on disconnect/timeout."""
                try:
                    effective_now = _now()
                    if effective_now >= voucher.valid_until or effective_now >= state.terms.deadline:
                        return None

                    if result is not None:
                        raw_counts = result.counts
                        partial_content = result.content
                        partial_reasoning = result.reasoning_content
                        partial_tool_calls = result.tool_calls
                        partial_finish_reason = result.finish_reason
                        partial_model = (
                            result.model
                            if isinstance(result.model, str) and result.model.strip()
                            else model
                        )
                    else:
                        partial_content = "".join(emitted_content_parts)
                        partial_reasoning = "".join(emitted_reasoning_parts) or None
                        partial_tool_calls = _finalize_merged_tool_calls(emitted_tool_calls_acc)
                        partial_finish_reason = "length"
                        partial_model = model
                        raw_counts = _counts_until_now()

                    p_counts, p_charge = self._cap_counts_to_ceiling(
                        raw_counts, self.config.rates, voucher.ceiling
                    )
                    if p_charge <= 0 or p_charge > voucher.ceiling:
                        return None

                    p_payload = _build_stream_delivery_payload(
                        d_model=partial_model,
                        d_content=partial_content,
                        d_finish_reason=partial_finish_reason,
                        d_counts=p_counts,
                        d_reasoning=partial_reasoning,
                        d_tool_calls=partial_tool_calls,
                    )
                    p_plaintext = _encode_delivery(p_payload, "complete" if result is not None else "partial")
                    p_encrypted, p_release_key = encrypt_delivery(
                        channel, voucher.job, reader_pk, p_plaintext
                    )
                    p_receipt = FinalReceipt(
                        job=voucher.job,
                        counters=p_counts,
                        package_hash=keccak(p_encrypted),
                        release_hash=keccak(p_release_key),
                    )
                    p_digest = receipt_digest(self.separator, channel, p_receipt)
                    p_witness_sig = self.signer.sign_digest(p_digest)
                    p_envelope = ClaimEnvelope(
                        channel=channel,
                        ceiling=voucher.ceiling,
                        valid_until=voucher.valid_until,
                        voucher_sig=voucher_sig,
                        receipt=p_receipt,
                        witness_sig=p_witness_sig,
                        encrypted=p_encrypted,
                        release_key=p_release_key,
                    )
                    openai_usage = self._counts_to_openai_usage(p_counts)
                    self.journal.commit_envelope(
                        envelope=p_envelope,
                        buyer=state.buyer,
                        actual_charge=p_charge,
                        now=effective_now,
                        # A buyer that lost its connection gets the same text again, for the same payment.
                        idempotent_stream=None
                        if idem_key is None
                        else {
                            "idempotency_key": idem_key,
                            "model": partial_model,
                            "finish_reason": _payer_finish_reason(partial_finish_reason, e2ee_req),
                            "usage": openai_usage,
                        },
                    )
                    env_dict = envelope_to_dict(p_envelope)
                    return {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": partial_model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": _final_delta(partial_finish_reason),
                                "finish_reason": _payer_finish_reason(partial_finish_reason, e2ee_req),
                            }
                        ],
                        "usage": openai_usage,
                        "timp": {
                            "channel_id": channel_hex,
                            "job_id": job_hex,
                            "actual_charge": p_charge,
                            "receipt": env_dict["receipt"],
                            "witness_sig": env_dict["witness_sig"],
                            "envelope": env_dict,
                        },
                    }
                except Exception as exc:  # A full disk, say. The answer is then not paid: tell the operator.
                    logging.getLogger(__name__).error("could not commit a partial answer: %s", type(exc).__name__)
                    return None

            try:
                # What was sent cannot be taken back, so stop before the answer is too long to deliver.
                room = _room_for_text()
                yield {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created_ts,
                    "model": model,
                    "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}],
                }

                try:
                    backend_stream = self.backend.generate_stream(inf_req)
                    try:
                        for chunk in backend_stream:
                            counts_so_far = chunk.counts or counts_so_far
                            if chunk.delta_reasoning_content:
                                if _margin_breached():
                                    ended_early = True
                                    break
                                text = _cut_to_room(chunk.delta_reasoning_content)
                                if not text:
                                    ended_early = True
                                    break
                                emitted_reasoning_parts.append(text)
                                emitted_reasoning_chunks += 1
                                emitted_any_delta = True
                                delta_obj = (
                                    {"content": _seal_stream_chunk({"reasoning_content": text})}
                                    if e2ee_req is not None
                                    else {"reasoning_content": text}
                                )
                                yield from _when_payable(
                                    {
                                        "id": comp_id,
                                        "object": "chat.completion.chunk",
                                        "created": created_ts,
                                        "model": model,
                                        "choices": [
                                            {
                                                "index": 0,
                                                "delta": delta_obj,
                                                "finish_reason": None,
                                            }
                                        ],
                                    }
                                )
                                if len(text) < len(chunk.delta_reasoning_content):
                                    ended_early = True
                                    break
                            if chunk.delta_content:
                                if _margin_breached():
                                    ended_early = True
                                    break
                                text = _cut_to_room(chunk.delta_content)
                                if not text:
                                    ended_early = True
                                    break
                                emitted_content_parts.append(text)
                                emitted_content_chunks += 1
                                emitted_any_delta = True
                                delta_obj = (
                                    {"content": _seal_stream_chunk({"content": text})}
                                    if e2ee_req is not None
                                    else {"content": text}
                                )
                                yield from _when_payable(
                                    {
                                        "id": comp_id,
                                        "object": "chat.completion.chunk",
                                        "created": created_ts,
                                        "model": model,
                                        "choices": [
                                            {
                                                "index": 0,
                                                "delta": delta_obj,
                                                "finish_reason": None,
                                            }
                                        ],
                                    }
                                )
                                if len(text) < len(chunk.delta_content):
                                    ended_early = True
                                    break
                            if chunk.delta_tool_calls:
                                if _margin_breached() or not _tool_calls_fit(chunk.delta_tool_calls):
                                    ended_early = True
                                    break
                                _merge_tool_call_deltas(emitted_tool_calls_acc, chunk.delta_tool_calls)
                                emitted_content_chunks += 1
                                emitted_any_delta = True
                                delta_obj = (
                                    {"content": _seal_stream_chunk({"tool_calls": chunk.delta_tool_calls})}
                                    if e2ee_req is not None
                                    else {"tool_calls": chunk.delta_tool_calls}
                                )
                                yield from _when_payable(
                                    {
                                        "id": comp_id,
                                        "object": "chat.completion.chunk",
                                        "created": created_ts,
                                        "model": model,
                                        "choices": [
                                            {
                                                "index": 0,
                                                "delta": delta_obj,
                                                "finish_reason": None,
                                            }
                                        ],
                                    }
                                )
                            if chunk.result is not None:
                                result = chunk.result
                    finally:
                        close_backend = getattr(backend_stream, "close", None)
                        if callable(close_backend):
                            close_backend()
                except Exception as exc:
                    if e2ee_req is None:
                        raise
                    raise _sealed_failure(exc) from None

                if ended_early:
                    partial_commit_attempted = True
                    in_time = self.clock() < min(voucher.valid_until, state.terms.deadline)
                    # The model may have worked without a word that could be sent, such as a very long tool call.
                    if in_time and (emitted_any_delta or self.execution_profile is not None):
                        terminal_chunk = _commit_emitted_partial()
                        if terminal_chunk is not None:
                            committed = True
                            yield from pending
                            yield terminal_chunk
                    return

                if result is None:
                    raise ProviderError(
                        HTTPStatus.BAD_GATEWAY,
                        "upstream_incomplete_stream",
                        "inference backend stream ended without a terminal result",
                    )

                allowed_models = {self.config.model_id, *self.config.allowed_model_aliases}
                upstream_model = getattr(self.backend, "upstream_model", None)
                if isinstance(upstream_model, str) and upstream_model.strip():
                    allowed_models.add(upstream_model)
                backend_aliases = getattr(self.backend, "allowed_model_aliases", ())
                for alias in backend_aliases:
                    if isinstance(alias, str) and alias.strip():
                        allowed_models.add(alias)
                if not isinstance(result.model, str) or not result.model.strip() or result.model not in allowed_models:
                    raise ProviderError(
                        HTTPStatus.BAD_GATEWAY,
                        "upstream_model_mismatch",
                        f"backend returned unexpected model '{result.model}'",
                    )

                final_counts, actual_charge = self._cap_counts_to_ceiling(
                    result.counts, self.config.rates, voucher.ceiling
                )
                if actual_charge <= 0:
                    raise ProviderError(
                        HTTPStatus.UNPROCESSABLE_ENTITY,
                        "zero_charge",
                        "computed charge must be greater than zero for on-chain settlement",
                    )
                if actual_charge > voucher.ceiling:
                    raise ProviderError(
                        HTTPStatus.PAYMENT_REQUIRED,
                        "charge_exceeds_ceiling",
                        f"computed charge {actual_charge} exceeds voucher ceiling {voucher.ceiling}",
                    )

                if _now() + self.config.min_margin_seconds >= voucher.valid_until:
                    raise ProviderError(
                        HTTPStatus.GATEWAY_TIMEOUT,
                        "settlement_window_expired",
                        "remaining voucher validity window after inference is below min_margin_seconds",
                    )

                delivery_payload = _build_stream_delivery_payload(
                    d_model=result.model,
                    d_content=result.content,
                    d_finish_reason=result.finish_reason,
                    d_counts=final_counts,
                    d_reasoning=result.reasoning_content,
                    d_tool_calls=result.tool_calls,
                )
                try:
                    plaintext = _encode_delivery(delivery_payload)
                    encrypted, release_key = encrypt_delivery(channel, voucher.job, reader_pk, plaintext)
                except ValueError as exc:
                    raise ProviderError(
                        HTTPStatus.UNPROCESSABLE_ENTITY,
                        "package_size_out_of_bounds",
                        str(exc),
                    ) from exc

                receipt = FinalReceipt(
                    job=voucher.job,
                    counters=final_counts,
                    package_hash=keccak(encrypted),
                    release_hash=keccak(release_key),
                )
                r_digest = receipt_digest(self.separator, channel, receipt)
                witness_sig = self.signer.sign_digest(r_digest)

                envelope = ClaimEnvelope(
                    channel=channel,
                    ceiling=voucher.ceiling,
                    valid_until=voucher.valid_until,
                    voucher_sig=voucher_sig,
                    receipt=receipt,
                    witness_sig=witness_sig,
                    encrypted=encrypted,
                    release_key=release_key,
                )
                openai_usage = self._counts_to_openai_usage(final_counts)
                idem_stream_meta: dict[str, Any] | None = None
                if idem_key is not None:
                    idem_stream_meta = {
                        "idempotency_key": idem_key,
                        "model": result.model,
                        "finish_reason": _payer_finish_reason(result.finish_reason, e2ee_req),
                        "usage": openai_usage,
                    }

                self.journal.commit_envelope(
                    envelope=envelope,
                    buyer=state.buyer,
                    actual_charge=actual_charge,
                    now=self.clock(),
                    idempotent_stream=idem_stream_meta,
                )
                committed = True
                if idem_key is not None:
                    with self._stream_replay_lock:
                        if e2ee_req is not None:
                            # Sealed now, to the key that asked. A retry gets exactly these two chunks.
                            # They have their own `aid`: the final one must not end the live chunks.
                            live = e2ee_chunk_seq, e2ee_answer_id
                            e2ee_chunk_seq, e2ee_answer_id = 0, secrets.token_hex(16)
                            body: dict[str, Any] = {"content": result.content}
                            if result.reasoning_content is not None:
                                body["reasoning_content"] = result.reasoning_content
                            if result.tool_calls is not None:
                                body["tool_calls"] = result.tool_calls
                            self._stream_replay_cache[(channel, idem_key)] = (
                                _seal_stream_chunk(body),
                                None,
                                None,
                                _final_delta(result.finish_reason),
                            )
                            e2ee_chunk_seq, e2ee_answer_id = live
                        else:
                            self._stream_replay_cache[(channel, idem_key)] = (
                                result.content,
                                result.reasoning_content,
                                result.tool_calls,
                                {},
                            )
                        self._stream_replay_cache.move_to_end((channel, idem_key))
                        while len(self._stream_replay_cache) > 512:
                            self._stream_replay_cache.popitem(last=False)

                env_dict = envelope_to_dict(envelope)
                yield from pending
                yield {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created_ts,
                    "model": result.model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": _final_delta(result.finish_reason),
                            "finish_reason": _payer_finish_reason(result.finish_reason, e2ee_req),
                        }
                    ],
                    "usage": openai_usage,
                    "timp": {
                        "channel_id": channel_hex,
                        "job_id": job_hex,
                        "actual_charge": actual_charge,
                        "receipt": env_dict["receipt"],
                        "witness_sig": env_dict["witness_sig"],
                        "envelope": env_dict,
                    },
                }
            finally:
                if not committed and not partial_commit_attempted and emitted_any_delta:
                    partial_commit_attempted = True
                    committed = _commit_emitted_partial() is not None
                if not committed:
                    _give_back()
                self._finished(channel, est_prompt_tokens)

        live_gen = _live_generator()

        class _GuardedStreamIterator(Iterator[dict[str, Any]]):
            def __init__(self) -> None:
                self._started = False
                self._closed = False

            def __iter__(self) -> Iterator[dict[str, Any]]:
                return self

            def __next__(self) -> dict[str, Any]:
                self._started = True
                return next(live_gen)

            def close(self) -> None:
                if self._closed:
                    return
                self._closed = True
                live_gen.close()
                if not self._started:
                    _give_back()
                    self_ref._finished(channel, est_prompt_tokens)

        self_ref = self
        return _GuardedStreamIterator()

    def reconcile_provisional(self, *, max_items: int | None = None) -> dict[str, int]:
        """Promote confirmed provisional settlements to settled and requeue orphaned ones."""
        finalized = 0
        requeued = 0
        now = self.clock()
        limit = max_items if max_items is not None else self.config.reconcile_batch_limit
        provisional_items = self.journal.list_provisional(limit=limit)
        if provisional_items:
            invalidate = getattr(self.verifier, "invalidate_anchor_cache", None)
            if callable(invalidate):
                invalidate()
        for item in provisional_items:
            ch = item["channel"]
            jb = item["job"]
            try:
                state = self.verifier.verify_channel(ch, jb)
            except ProviderError:
                continue
            if state.paid_job:
                verified_tx, verified_blk, verified_blk_hash = self.verifier.resolve_delivered_tx(
                    ch,
                    jb,
                    tx_hash=item["tx_hash"],
                    block_number=item["block_number"],
                    block_hash=item["block_hash"],
                )
                if verified_tx is None or verified_blk is None or verified_blk_hash is None:
                    verified_tx, verified_blk, verified_blk_hash = None, None, None
                anchor_hash_hex = (
                    "0x" + state.anchor_block_hash.hex() if state.anchor_block_hash else None
                )
                if self.journal.ack_settled(
                    ch,
                    jb,
                    tx_hash=verified_tx,
                    block_number=verified_blk,
                    block_hash=verified_blk_hash,
                    confirmed_spent=state.spent,
                    anchor_block_number=state.anchor_block_number or None,
                    anchor_block_hash=anchor_hash_hex,
                    now=now,
                ):
                    finalized += 1
            elif item["block_number"] is not None and item["block_hash"]:
                raw_hash = _from_hex(item["block_hash"], expected_len=32, name="block_hash")
                if not self.verifier.is_block_canonical(item["block_number"], raw_hash):
                    if self.journal.requeue_provisional(ch, jb, now=now):
                        requeued += 1
            else:
                # Clear dangling provisional hint lacking block coordinates.
                if self.journal.requeue_provisional(ch, jb, now=now):
                    requeued += 1
        return {"finalized": finalized, "requeued": requeued}

    def _get_confirmed_anchor_safe(self) -> tuple[int, int, str | None] | None:
        """Fetch a single fresh confirmed anchor `(timestamp, block_number, block_hash)`.

        Never falls back to a cached timestamp or anchor from an earlier RPC view (H-1).
        Returns `None` if the RPC cannot supply a fresh confirmed anchor.
        """
        try:
            ts, blk_num, blk_hash = self.verifier.confirmed_anchor()
            return int(ts), max(0, int(blk_num)), blk_hash
        except Exception:
            return None

    def _get_confirmed_timestamp_safe(self) -> int | None:
        """Read a fresh confirmed chain timestamp without ever falling back to cache or wall clock."""
        anchor = self._get_confirmed_anchor_safe()
        return anchor[0] if anchor is not None else None

    def _retire_expired_channels(
        self,
        anchor_ts: int,
        anchor_blk: int,
        anchor_hash: str | None,
    ) -> int:
        """Retire a bounded batch of expired channels against one single verified anchor (H-1, R3-M2).

        Reads each channel's `spent` at the exact `anchor_blk` (verifying `anchor_hash`
        after reading) and uses `anchor_ts` from that exact same anchor to retire expired
        jobs. Bounded by `max_expiry_channels_per_poll` and `max_expiry_elapsed_sec` so a
        backlog of expired channels can never stall live outbox reads.
        """
        expirable_channels = self.journal.channels_with_expirable_jobs(
            anchor_ts,
            limit=self.config.max_expiry_channels_per_poll,
        )
        if not expirable_channels:
            return 0
        deadline = time.monotonic() + self.config.max_expiry_elapsed_sec
        verified_anchors: dict[bytes, tuple[int | None, int | None, str | None]] = {}
        for ch in expirable_channels:
            if time.monotonic() >= deadline:
                break
            try:
                spent = self.verifier.read_channel_spent_at_anchor(ch, anchor_blk, anchor_hash)
            except ProviderError as exc:
                if exc.code in ("reorg_detected", "anchor_mismatch", "missing_anchor_hash"):
                    # Anchor is no longer consistent/canonical; abort the entire batch.
                    return 0
                continue
            except Exception:
                # Never release capacity for a channel without a verified spend/anchor floor.
                continue
            verified_anchors[ch] = (spent, anchor_blk, anchor_hash)
        if not verified_anchors:
            return 0
        return self.journal.retire_expired(
            anchor_ts,
            confirmed_block=anchor_blk,
            confirmed_block_hash=anchor_hash,
            channel_anchors=verified_anchors,
            channels=list(verified_anchors.keys()),
        )

    def _count_lost_jobs(self, anchor_ts: int, anchor_blk: int, anchor_hash: str | None) -> None:
        """Ask the chain about a batch of jobs that ended. After its end nobody can be paid for a job any more.

        While the chain cannot be read, a job stays undecided. It is asked about again later.
        """
        jobs = self.journal.undecided(anchor_ts, self.config.reconcile_batch_limit)
        if not jobs:
            return
        try:
            paid = self.verifier.paid_jobs_at_anchor(jobs, anchor_blk, anchor_hash)
        except Exception as exc:
            logging.getLogger(__name__).warning("could not check ended jobs: %s", type(exc).__name__)
            return
        self.journal.decide_lost([(channel, job, not done) for (channel, job), done in zip(jobs, paid)])

    def _refresh_settlement_state(self) -> int | None:
        """Record confirmed settlements and expired jobs. Return the confirmed chain time, if known."""
        # Throttled, bounded provisional reconciliation decoupled from hot outbox reads.
        now_mono = time.monotonic()
        should_reconcile = False
        with self._reconcile_lock:
            if now_mono - self._last_reconcile_mono >= self.config.reconcile_interval_sec:
                self._last_reconcile_mono = now_mono
                should_reconcile = True
        if should_reconcile:
            self.reconcile_provisional(max_items=self.config.reconcile_batch_limit)

        confirmed_anchor = self._get_confirmed_anchor_safe()
        confirmed_ts = confirmed_anchor[0] if confirmed_anchor is not None else None
        if confirmed_anchor is not None:
            anchor_ts, anchor_blk, anchor_hash = confirmed_anchor
            self._retire_expired_channels(anchor_ts, anchor_blk, anchor_hash)
            self._count_lost_jobs(anchor_ts, anchor_blk, anchor_hash)
        return confirmed_ts

    def get_outbox(
        self,
        *,
        limit: int = 100,
        include_settled: bool = False,
        include_expired: bool = False,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        confirmed_ts = self._refresh_settlement_state()
        items = self.journal.get_outbox(
            limit=limit,
            include_settled=include_settled,
            include_expired=include_expired,
            min_valid_until=None if (include_expired or confirmed_ts is None) else confirmed_ts,
            cursor=cursor,
        )
        next_cursor = items[-1]["cursor"] if len(items) == max(1, min(int(limit), 1000)) else None
        return {"items": items, "count": len(items), "next_cursor": next_cursor, "draining": self.draining}

    def ack_outbox(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Process settlement hints by verifying canonical on-chain payment at the anchor block.

        Only finalizes settlement (releasing reservation capacity) when `paidJob` is confirmed
        at the provider's configured confirmation anchor. Otherwise records a verified
        provisional hint while keeping capacity reserved until confirmation or reorg requeue.
        Returns typed per-item results alongside aggregate counts.
        """
        raw_items = payload.get("items")
        if raw_items is None:
            raw_items = [payload]
        if not isinstance(raw_items, list) or not raw_items:
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "invalid_ack_payload",
                "provide either {channel, job} or a non-empty {items: [...]} list",
            )
        if len(raw_items) > _MAX_ACK_ITEMS:  # Each job can cost several calls to the node.
            raise ProviderError(
                HTTPStatus.BAD_REQUEST, "too_many_ack_items", f"send at most {_MAX_ACK_ITEMS} items in one request"
            )
        acked = 0
        provisional = 0
        rejected = 0
        per_item_results: list[dict[str, Any]] = []
        now = self.clock()
        invalidate = getattr(self.verifier, "invalidate_anchor_cache", None)
        if callable(invalidate):
            invalidate()
        for entry in raw_items:
            if not isinstance(entry, Mapping):
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST, "invalid_ack_item", "each ack item must be an object"
                )
            channel = _from_hex(entry.get("channel"), expected_len=32, name="channel")
            job = _from_hex(entry.get("job"), expected_len=32, name="job")
            ch_hex = "0x" + channel.hex()
            jb_hex = "0x" + job.hex()

            tx_hash_raw = entry.get("tx_hash")
            tx_hash: str | None = None
            if tx_hash_raw is not None:
                tx_hash_bytes = _from_hex(tx_hash_raw, expected_len=32, name="tx_hash")
                tx_hash = "0x" + tx_hash_bytes.hex()

            block_number = entry.get("block_number")
            if block_number is not None and (
                isinstance(block_number, bool) or not isinstance(block_number, int) or block_number < 0
            ):
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST, "invalid_block_number", "block_number must be a non-negative integer"
                )
            block_hash_raw = entry.get("block_hash")
            block_hash: str | None = None
            if block_hash_raw is not None:
                block_hash = "0x" + _from_hex(block_hash_raw, expected_len=32, name="block_hash").hex()

            if not self.journal.has_envelope(channel, job):
                rejected += 1
                per_item_results.append(
                    {"channel": ch_hex, "job": jb_hex, "status": "rejected", "reason": "unknown_job"}
                )
                continue

            try:
                state = self.verifier.verify_channel(channel, job)
            except ProviderError as exc:
                rejected += 1
                per_item_results.append(
                    {"channel": ch_hex, "job": jb_hex, "status": "rejected", "reason": exc.code}
                )
                continue

            if state.paid_job:
                verified_tx, verified_blk, verified_blk_hash = self.verifier.resolve_delivered_tx(
                    channel,
                    job,
                    tx_hash=tx_hash,
                    block_number=block_number,
                    block_hash=block_hash,
                )
                # Only persist tx_hash paired with its exact verified inclusion blockNumber & blockHash (L-2).
                if verified_tx is None or verified_blk is None or verified_blk_hash is None:
                    verified_tx, verified_blk, verified_blk_hash = None, None, None
                anchor_hash_hex = (
                    "0x" + state.anchor_block_hash.hex() if state.anchor_block_hash else None
                )
                if self.journal.ack_settled(
                    channel,
                    job,
                    tx_hash=verified_tx,
                    block_number=verified_blk,
                    block_hash=verified_blk_hash,
                    confirmed_spent=state.spent,
                    anchor_block_number=state.anchor_block_number or None,
                    anchor_block_hash=anchor_hash_hex,
                    now=now,
                ):
                    acked += 1
                    per_item_results.append(
                        {
                            "channel": ch_hex,
                            "job": jb_hex,
                            "status": "settled",
                            "tx_hash": verified_tx,
                            "block_number": verified_blk,
                            "block_hash": verified_blk_hash,
                        }
                    )
                else:
                    rejected += 1
                    per_item_results.append(
                        {"channel": ch_hex, "job": jb_hex, "status": "rejected", "reason": "unknown_job"}
                    )
            elif tx_hash is not None:
                ok, verified_blk, verified_blk_hash = self.verifier.verify_provisional_tx(
                    channel,
                    job,
                    tx_hash,
                    block_number=block_number,
                    block_hash=block_hash,
                )
                if not ok:
                    rejected += 1
                    per_item_results.append(
                        {
                            "channel": ch_hex,
                            "job": jb_hex,
                            "status": "rejected",
                            "reason": "unverified_provisional_tx",
                        }
                    )
                elif self.journal.mark_provisional(
                    channel,
                    job,
                    tx_hash=tx_hash,
                    block_number=verified_blk,
                    block_hash=verified_blk_hash,
                    now=now,
                ):
                    provisional += 1
                    per_item_results.append(
                        {
                            "channel": ch_hex,
                            "job": jb_hex,
                            "status": "provisional",
                            "tx_hash": tx_hash,
                            "block_number": verified_blk,
                        }
                    )
                else:
                    rejected += 1
                    per_item_results.append(
                        {
                            "channel": ch_hex,
                            "job": jb_hex,
                            "status": "rejected",
                            "reason": "unknown_or_settled_job",
                        }
                    )
            else:
                rejected += 1
                per_item_results.append(
                    {"channel": ch_hex, "job": jb_hex, "status": "rejected", "reason": "not_paid_onchain"}
                )
        return {
            "acknowledged": acked,
            "provisional": provisional,
            "rejected": rejected,
            "requested": len(raw_items),
            "results": per_item_results,
        }


def _internal_error(exc: Exception) -> str:
    """Keep the text of unexpected errors away from clients: it can hold the RPC URL and its API key."""
    logging.getLogger(__name__).error("internal error: %s", type(exc).__name__)
    return "internal error"


class ProviderServer(ThreadingHTTPServer):
    """Standalone multi-threaded HTTP/HTTPS server exposing the TIMP v1 provider API."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128  # The default of 5 resets connections when requests arrive together.

    def __init__(
        self,
        server_address: tuple[str, int],
        service: ProviderService,
        *,
        tls_enabled: bool = False,
        tls_cert_path: str | Path | None = None,
        tls_key_path: str | Path | None = None,
        tls_san_dns: Sequence[str] = ("localhost",),
        tls_san_ips: Sequence[str] = ("127.0.0.1", "::1"),
        tls_valid_days: int = 365,
        max_concurrent_requests: int = 256,
        socket_timeout_sec: float = 30.0,
        handshake_timeout_sec: float = 5.0,
        request_total_timeout_sec: float = 15.0,
    ) -> None:
        self.service = service
        self.tls_valid_days = max(1, int(tls_valid_days))
        self.socket_timeout_sec = max(1.0, float(socket_timeout_sec))
        self.handshake_timeout_sec = max(0.5, float(handshake_timeout_sec))
        self.request_total_timeout_sec = max(0.5, float(request_total_timeout_sec))
        self.max_concurrent_requests = max(1, int(max_concurrent_requests))
        self._request_semaphore = threading.BoundedSemaphore(self.max_concurrent_requests)
        # Connections, oldest first, that may be dropped to make room: client address -> socket.
        self._droppable: dict[int, socket.socket] = {}
        self._droppable_lock = threading.Lock()
        self.tls_enabled = False
        self.tls_pubkey_sha256: bytes | None = None
        self._ssl_context: ssl.SSLContext | None = None
        self._ephemeral_tls_dir: Path | None = None

        super().__init__(server_address, _ProviderRequestHandler)

        use_tls = bool(tls_enabled or tls_cert_path is not None or tls_key_path is not None)
        if use_tls:
            if (tls_cert_path is None) != (tls_key_path is None):
                self.server_close()
                raise ValueError("tls_cert_path and tls_key_path must both be set or both omitted")
            try:
                ctx, spki_fp = self._ensure_tls_cert(
                    tls_cert_path=tls_cert_path,
                    tls_key_path=tls_key_path,
                    tls_san_dns=tls_san_dns,
                    tls_san_ips=tls_san_ips,
                    tls_valid_days=self.tls_valid_days,
                )
                # Keep listening socket as raw TCP; TLS handshake runs inside bounded
                # worker threads under `handshake_timeout_sec` (H-5 / M-16).
                self._ssl_context = ctx
                self.tls_enabled = True
                self.tls_pubkey_sha256 = spki_fp
                self.service.set_tls_pubkey_sha256(spki_fp)
            except BaseException:
                self.server_close()
                raise

    def _derive_signer_tls_key_pem(self) -> bytes | None:
        """Derive a deterministic TLS key PEM from the enclave signer when supported."""
        derive_fn = getattr(self.service.signer, "new_tls_key_pem", None)
        if callable(derive_fn):
            return bytes(derive_fn())
        return None

    def _load_pem_pair_ephemeral(
        self,
        ctx: ssl.SSLContext,
        cert_pem: bytes,
        key_pem: bytes,
    ) -> None:
        """Load cert/key PEM into `SSLContext` using a RAM-backed tmpdir deleted immediately after load."""
        base_dir = "/dev/shm" if (os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK)) else None
        tmp_dir = Path(tempfile.mkdtemp(prefix="timp_tls_", dir=base_dir))
        try:
            os.chmod(tmp_dir, 0o700)
            cert_file = tmp_dir / "cert.pem"
            key_file = tmp_dir / "key.pem"
            cert_file.write_bytes(cert_pem)
            fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, key_pem)
            finally:
                os.close(fd)
            os.chmod(key_file, 0o600)
            ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _ensure_tls_cert(
        self,
        *,
        tls_cert_path: str | Path | None,
        tls_key_path: str | Path | None,
        tls_san_dns: Sequence[str],
        tls_san_ips: Sequence[str],
        tls_valid_days: int = 365,
    ) -> tuple[ssl.SSLContext, bytes]:
        """Load or deterministically generate TLS cert/key (M-22).

        When running under `DstackTdxSigner` (`TIMP_SIGNER_MODE=dstack`), the TLS private
        key is ALWAYS derived in-memory via `DstackTdxSigner.new_tls_key_pem()` and
        NEVER persisted to a host-accessible volume (`tls_cert_path` / `tls_key_path`).
        """
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        is_dstack = isinstance(self.service.signer, DstackTdxSigner)
        if not is_dstack and tls_cert_path is not None and tls_key_path is not None:
            cert_file = Path(tls_cert_path)
            key_file = Path(tls_key_path)
            if cert_file.exists() and key_file.exists():
                cert_pem = cert_file.read_bytes()
                spki_fp = compute_spki_sha256_from_cert_pem(cert_pem)
                ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
                return ctx, spki_fp
            if cert_file.exists() and not key_file.exists():
                raise ValueError("tls_cert_path exists without matching tls_key_path")
            existing_key_pem = key_file.read_bytes() if key_file.exists() else self._derive_signer_tls_key_pem()
            cert_pem, key_pem, spki_fp = generate_ephemeral_tls_cert(
                san_dns=tls_san_dns,
                san_ips=tls_san_ips,
                valid_days=tls_valid_days,
                private_key_pem=existing_key_pem,
            )
            cert_file.parent.mkdir(parents=True, exist_ok=True)
            key_file.parent.mkdir(parents=True, exist_ok=True)
            if not key_file.exists():
                fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd, key_pem)
                finally:
                    os.close(fd)
                os.chmod(key_file, 0o600)
            cert_file.write_bytes(cert_pem)
            ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
            return ctx, spki_fp

        derived_key_pem = self._derive_signer_tls_key_pem()
        cert_pem, key_pem, spki_fp = generate_ephemeral_tls_cert(
            san_dns=tls_san_dns,
            san_ips=tls_san_ips,
            valid_days=tls_valid_days,
            private_key_pem=derived_key_pem,
        )
        self._load_pem_pair_ephemeral(ctx, cert_pem, key_pem)
        return ctx, spki_fp

    def keep_connection(self, client_address: Any) -> None:
        """Never drop this connection: it carries a request that is being verified or done, or an authorized one."""
        with self._droppable_lock:
            handle = self._droppable.pop(id(client_address), None)
        if handle is not None:
            handle.close()

    def _drop_oldest(self) -> bool:
        with self._droppable_lock:
            if not self._droppable:
                return False
            handle = self._droppable.pop(next(iter(self._droppable)))
        try:
            handle.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        finally:
            handle.close()
        return True

    def process_request(self, request: Any, client_address: Any) -> None:
        """Enforce bounded worker concurrency before spawning a request thread.

        When most slots hold connections without real work, the oldest of them gives way, so that a
        few idle clients cannot keep everyone else out. Counting by IP address would not work:
        behind a gateway or a virtual machine's port mapping, all clients can share one.
        """
        if not self._request_semaphore.acquire(blocking=False) and not (
            self._drop_oldest() and self._request_semaphore.acquire(timeout=0.25)
        ):
            try:
                if not self.tls_enabled:
                    request.settimeout(2.0)
                    body = b'{"error":"server_busy","message":"max concurrent requests exceeded"}'
                    response = (
                        b"HTTP/1.1 503 Service Unavailable\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Connection: close\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
                    request.sendall(response)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            # TLS takes over `request`, so dropping it needs a separate handle.
            handle = request.dup()
            with self._droppable_lock:
                # By identity: a client can reuse a port while its previous connection is still ending.
                self._droppable[id(client_address)] = handle
                crowded = len(self._droppable) > max(1, self.max_concurrent_requests * 3 // 4)
            if crowded:  # Make room early, because a dropped connection needs a moment to end.
                self._drop_oldest()
            super().process_request(request, client_address)
        except BaseException:
            self.keep_connection(client_address)
            self._request_semaphore.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        conn = request
        try:
            if self._ssl_context is not None:
                try:
                    request.settimeout(self.handshake_timeout_sec)
                    tls_sock = self._ssl_context.wrap_socket(
                        request,
                        server_side=True,
                        do_handshake_on_connect=False,
                    )
                    conn = tls_sock
                    tls_sock.settimeout(self.handshake_timeout_sec)
                    tls_sock.do_handshake()
                except (ssl.SSLError, TimeoutError, socket.timeout, OSError):
                    return
            self.finish_request(conn, client_address)
        except Exception:
            self.handle_error(conn, client_address)
        finally:
            self.keep_connection(client_address)
            self.shutdown_request(conn)
            self._request_semaphore.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not isinstance(sys.exc_info()[1], OSError):  # A lost connection is normal and needs no log.
            super().handle_error(request, client_address)

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            if self._ephemeral_tls_dir is not None:
                shutil.rmtree(self._ephemeral_tls_dir, ignore_errors=True)
                self._ephemeral_tls_dir = None

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        display_host = "127.0.0.1" if host in ("", "0.0.0.0") else host
        scheme = "https" if self.tls_enabled else "http"
        return f"{scheme}://{display_host}:{port}"


class _HeaderLimitError(Exception):
    """Raised when HTTP request line or headers exceed size/count limits (M-16)."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class _DeadlineBufferedReader:
    """Socket `rfile` wrapper enforcing a total wall-clock deadline and header caps (M-16).

    Avoids delegating to `io.BufferedReader.readline()` / `read()`, which loop in C
    across multiple `recv()` calls and would let slow-progress header trickling reset
    the per-call socket inactivity timeout. All reads step one `read1()` at a time
    through an internal buffer, updating `self._conn.settimeout(...)` before every
    underlying socket read and raising `TimeoutError` immediately once
    `time.monotonic() >= self._deadline`.
    """

    def __init__(
        self,
        rfile: Any,
        conn: Any,
        deadline: float,
        max_timeout: float,
        *,
        max_header_line_bytes: int = DEFAULT_MAX_HEADER_LINE_BYTES,
        max_total_header_bytes: int = DEFAULT_MAX_TOTAL_HEADER_BYTES,
        max_header_count: int = DEFAULT_MAX_HEADER_COUNT,
    ) -> None:
        self._rfile = rfile
        self._conn = conn
        self._deadline = deadline
        self._max_timeout = max_timeout
        self._max_header_line_bytes = max_header_line_bytes
        self._max_total_header_bytes = max_total_header_bytes
        self._max_header_count = max_header_count
        self._buf = bytearray()
        self._header_phase = True
        self._request_line_done = False
        self._header_bytes = 0
        self._header_count = 0

    def reset_request(
        self,
        *,
        deadline: float,
        max_header_line_bytes: int = DEFAULT_MAX_HEADER_LINE_BYTES,
        max_total_header_bytes: int = DEFAULT_MAX_TOTAL_HEADER_BYTES,
        max_header_count: int = DEFAULT_MAX_HEADER_COUNT,
    ) -> None:
        """Reset deadline and header accounting for the next HTTP request on this connection."""
        self._deadline = deadline
        self._max_header_line_bytes = max_header_line_bytes
        self._max_total_header_bytes = max_total_header_bytes
        self._max_header_count = max_header_count
        self._header_phase = True
        self._request_line_done = False
        self._header_bytes = 0
        self._header_count = 0

    def end_header_phase(self) -> None:
        """Mark HTTP header parsing complete; deadline enforcement continues for body reads."""
        self._header_phase = False

    def _apply_deadline(self) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0.0:
            raise TimeoutError("total HTTP request deadline exceeded")
        self._conn.settimeout(min(self._max_timeout, max(0.05, remaining)))

    def _read1_raw(self, size: int) -> bytes:
        self._apply_deadline()
        fn = getattr(self._rfile, "read1", self._rfile.read)
        chunk = fn(size)
        if time.monotonic() >= self._deadline:
            raise TimeoutError("total HTTP request deadline exceeded")
        return chunk

    def _account_header_line(self, line: bytes) -> None:
        if not self._header_phase or not line:
            return
        was_request_line = not self._request_line_done
        if len(line) > self._max_header_line_bytes:
            if was_request_line:
                raise _HeaderLimitError(
                    HTTPStatus.REQUEST_URI_TOO_LONG,
                    "request_uri_too_long",
                    f"HTTP request line exceeds {self._max_header_line_bytes} bytes",
                )
            raise _HeaderLimitError(
                HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                "header_line_too_long",
                f"HTTP header line exceeds {self._max_header_line_bytes} bytes",
            )
        self._header_bytes += len(line)
        if self._header_bytes > self._max_total_header_bytes:
            raise _HeaderLimitError(
                HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                "headers_too_large",
                f"total HTTP headers exceed {self._max_total_header_bytes} bytes",
            )
        if was_request_line:
            self._request_line_done = True
        elif line in (b"\r\n", b"\n"):
            self._header_phase = False
        else:
            self._header_count += 1
            if self._header_count > self._max_header_count:
                raise _HeaderLimitError(
                    HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                    "too_many_headers",
                    f"HTTP header count exceeds {self._max_header_count}",
                )

    def _check_partial_header_limits(self) -> None:
        if not self._header_phase:
            return
        if len(self._buf) > self._max_header_line_bytes:
            if not self._request_line_done:
                raise _HeaderLimitError(
                    HTTPStatus.REQUEST_URI_TOO_LONG,
                    "request_uri_too_long",
                    f"HTTP request line exceeds {self._max_header_line_bytes} bytes",
                )
            raise _HeaderLimitError(
                HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                "header_line_too_long",
                f"HTTP header line exceeds {self._max_header_line_bytes} bytes",
            )
        if self._header_bytes + len(self._buf) > self._max_total_header_bytes:
            raise _HeaderLimitError(
                HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                "headers_too_large",
                f"total HTTP headers exceed {self._max_total_header_bytes} bytes",
            )

    def readline(self, size: int = -1) -> bytes:
        if time.monotonic() >= self._deadline:
            raise TimeoutError("total HTTP request deadline exceeded")
        if size == 0:
            return b""

        search_pos = 0
        while True:
            nl = self._buf.find(b"\n", search_pos)
            if nl != -1:
                end = nl + 1
                if size >= 0 and end > size:
                    end = size
                line = bytes(self._buf[:end])
                del self._buf[:end]
                self._account_header_line(line)
                return line

            # No newline yet: all bytes in self._buf belong to the current line.
            self._check_partial_header_limits()

            if size >= 0 and len(self._buf) >= size:
                line = bytes(self._buf[:size])
                del self._buf[:size]
                self._account_header_line(line)
                return line

            search_pos = len(self._buf)
            to_read = 4096
            if size >= 0:
                to_read = min(to_read, size - len(self._buf))
                if to_read <= 0:
                    line = bytes(self._buf[:size])
                    del self._buf[:size]
                    self._account_header_line(line)
                    return line
            chunk = self._read1_raw(to_read)
            if not chunk:
                line = bytes(self._buf)
                self._buf.clear()
                self._account_header_line(line)
                return line
            self._buf.extend(chunk)

    def read1(self, size: int = -1) -> bytes:
        if time.monotonic() >= self._deadline:
            raise TimeoutError("total HTTP request deadline exceeded")
        if size == 0:
            return b""
        if self._buf:
            if size < 0 or size >= len(self._buf):
                data = bytes(self._buf)
                self._buf.clear()
            else:
                data = bytes(self._buf[:size])
                del self._buf[:size]
            return data
        return self._read1_raw(4096 if size < 0 else size)

    def read(self, size: int = -1) -> bytes:
        if time.monotonic() >= self._deadline:
            raise TimeoutError("total HTTP request deadline exceeded")
        if size == 0:
            return b""
        chunks: list[bytes] = []
        total = 0
        if self._buf:
            if size < 0 or size >= len(self._buf):
                chunks.append(bytes(self._buf))
                total = len(self._buf)
                self._buf.clear()
            else:
                chunks.append(bytes(self._buf[:size]))
                del self._buf[:size]
                return chunks[0]
        while size < 0 or total < size:
            to_read = 4096 if size < 0 else min(4096, size - total)
            chunk = self._read1_raw(to_read)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        self._rfile.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._rfile, name)


class _ProviderRequestHandler(BaseHTTPRequestHandler):
    server: ProviderServer  # type: ignore[assignment]

    def setup(self) -> None:
        # Record total HTTP-stage wall-clock deadline immediately after TLS handshake (M-16).
        self._handled_requests = 0
        self._request_deadline = time.monotonic() + self.server.request_total_timeout_sec
        initial_timeout = min(
            self.server.socket_timeout_sec,
            max(0.05, self.server.request_total_timeout_sec),
        )
        self.request.settimeout(initial_timeout)
        super().setup()
        self.rfile = _DeadlineBufferedReader(
            self.rfile,
            self.connection,
            self._request_deadline,
            self.server.socket_timeout_sec,
        )

    def _send_early_error(self, status: int, code: str, message: str) -> None:
        self.close_connection = True
        if getattr(self, "request_version", "HTTP/0.9") in ("", "HTTP/0.9"):
            self.request_version = "HTTP/1.1"
        try:
            self.connection.settimeout(min(1.0, self.server.socket_timeout_sec))
            self._send_json(status, {"error": code, "message": message})
            self.wfile.flush()
        except OSError:
            pass

    def handle_one_request(self) -> None:
        """Read and dispatch one HTTP request under a single wall-clock deadline and header caps (M-16)."""
        self.requestline = ""
        self.request_version = self.default_request_version
        self.command = ""
        if self._handled_requests > 0:
            self._request_deadline = time.monotonic() + self.server.request_total_timeout_sec
        self._handled_requests += 1
        if isinstance(self.rfile, _DeadlineBufferedReader):
            self.rfile.reset_request(
                deadline=self._request_deadline,
                max_header_line_bytes=DEFAULT_MAX_HEADER_LINE_BYTES,
                max_total_header_bytes=DEFAULT_MAX_TOTAL_HEADER_BYTES,
                max_header_count=DEFAULT_MAX_HEADER_COUNT,
            )
        try:
            self.raw_requestline = self.rfile.readline(DEFAULT_MAX_HEADER_LINE_BYTES + 1)
            if not self.raw_requestline:
                self.close_connection = True
                return
            if len(self.raw_requestline) > DEFAULT_MAX_HEADER_LINE_BYTES:
                self.requestline = ""
                self.command = ""
                self._send_early_error(
                    HTTPStatus.REQUEST_URI_TOO_LONG,
                    "request_uri_too_long",
                    f"HTTP request line exceeds {DEFAULT_MAX_HEADER_LINE_BYTES} bytes",
                )
                return
            if not self.parse_request():
                return
            if isinstance(self.rfile, _DeadlineBufferedReader):
                self.rfile.end_header_phase()
            mname = "do_" + self.command
            if not hasattr(self, mname):
                self.connection.settimeout(self.server.socket_timeout_sec)
                self.send_error(HTTPStatus.NOT_IMPLEMENTED, f"Unsupported method ({self.command!r})")
                return
            method = getattr(self, mname)
            method()
            self.wfile.flush()
        except _HeaderLimitError as exc:
            self._send_early_error(exc.status, exc.code, exc.message)
            return
        except (TimeoutError, socket.timeout):
            self._send_early_error(
                HTTPStatus.REQUEST_TIMEOUT,
                "request_timeout",
                "total HTTP request deadline exceeded",
            )
            return

    def parse_request(self) -> bool:
        if time.monotonic() >= self._request_deadline:
            self._send_early_error(
                HTTPStatus.REQUEST_TIMEOUT,
                "request_timeout",
                "total HTTP request deadline exceeded",
            )
            return False
        try:
            return super().parse_request()
        except _HeaderLimitError as exc:
            self._send_early_error(exc.status, exc.code, exc.message)
            return False
        except (TimeoutError, socket.timeout):
            self._send_early_error(
                HTTPStatus.REQUEST_TIMEOUT,
                "request_timeout",
                "timed out reading HTTP headers",
            )
            return False

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress noisy stderr logging by default; override or wrap if access logs desired.
        if os.environ.get("TIMP_HTTP_LOG"):
            super().log_message(format, *args)

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, Idempotency-Key")
        self.send_header("Access-Control-Max-Age", "86400")

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_json(self, status: int, body: Mapping[str, Any]) -> None:
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self._send_cors_headers()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_bounded_body(self, length: int) -> bytes:
        """Read `length` bytes in 4096-byte chunks under `self._request_deadline` (M-16)."""
        chunks: list[bytes] = []
        remaining_bytes = length
        chunk_size = 4096
        while remaining_bytes > 0:
            remaining_time = self._request_deadline - time.monotonic()
            if remaining_time <= 0.0:
                self.close_connection = True
                raise ProviderError(
                    HTTPStatus.REQUEST_TIMEOUT,
                    "request_timeout",
                    "total HTTP request deadline exceeded while reading request body",
                )
            self.connection.settimeout(min(self.server.socket_timeout_sec, max(0.05, remaining_time)))
            to_read = min(chunk_size, remaining_bytes)
            try:
                chunk = self.rfile.read1(to_read)
            except (TimeoutError, socket.timeout) as exc:
                self.close_connection = True
                raise ProviderError(
                    HTTPStatus.REQUEST_TIMEOUT,
                    "request_timeout",
                    "timed out reading request body",
                ) from exc
            if not chunk:
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST,
                    "incomplete_body",
                    "client closed connection before sending full Content-Length body",
                )
            chunks.append(chunk)
            remaining_bytes -= len(chunk)
            if remaining_bytes > 0 and time.monotonic() >= self._request_deadline:
                self.close_connection = True
                raise ProviderError(
                    HTTPStatus.REQUEST_TIMEOUT,
                    "request_timeout",
                    "total HTTP request deadline exceeded while reading request body",
                )
        # Restore standard socket timeout for post-read response writing.
        self.connection.settimeout(self.server.socket_timeout_sec)
        return b"".join(chunks)

    def _read_json(self) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            raise ProviderError(HTTPStatus.LENGTH_REQUIRED, "missing_content_length", "Content-Length required")
        try:
            length = int(length_header)
        except ValueError as exc:
            raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_content_length", "invalid Content-Length") from exc
        if length < 0 or length > self.server.service.config.max_request_bytes:
            raise ProviderError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "payload_too_large",
                "request body exceeds configured limit",
            )
        raw = self._read_bounded_body(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_json", "request body must be valid JSON") from exc
        if not isinstance(parsed, dict):
            raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_json", "request body must be a JSON object")
        return parsed

    def _require_outbox_auth(self) -> None:
        tokens = self.server.service.config.keeper_tokens
        if not tokens:
            raise ProviderError(
                HTTPStatus.UNAUTHORIZED,
                "outbox_auth_not_configured",
                "outbox endpoints require a configured bearer token",
            )
        header = self.headers.get("Authorization", "")
        prefix = "Bearer "
        if not header.startswith(prefix):
            raise ProviderError(HTTPStatus.UNAUTHORIZED, "unauthorized", "missing bearer token")
        provided = header[len(prefix) :].encode()
        # Every token is compared, so that the time taken does not tell which one is close.
        known = any([hmac.compare_digest(provided, t.encode()) for t in tokens])
        if not known or hashlib.sha256(provided).hexdigest() in self.server.service.journal.revoked_tokens():
            raise ProviderError(HTTPStatus.FORBIDDEN, "forbidden", "invalid bearer token")
        self.server.keep_connection(self.client_address)

    def _require_drain_auth(self) -> None:
        """Earnings are nobody else's business: accept the signature that drains, or the keeper's token."""
        kind, _, signature = self.headers.get("Authorization", "").partition(" ")
        if kind != "TIMP-Drain":
            self._require_outbox_auth()
            return
        self.server.service.check_owner(signature)
        self.server.keep_connection(self.client_address)

    def _dispatch(self, fn: Callable[[], dict[str, Any]]) -> None:
        try:
            result = fn()
            self._send_json(HTTPStatus.OK, result)
        except ProviderError as exc:
            self._send_json(exc.status, {"error": exc.code, "message": exc.message})
        except Exception as exc:  # pragma: no cover - defensive fallback
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "internal_error", "message": _internal_error(exc)},
            )

    def do_GET(self) -> None:
        self.connection.settimeout(self.server.socket_timeout_sec)
        parsed = urllib_parse.urlsplit(self.path)
        params = urllib_parse.parse_qs(parsed.query)

        if parsed.path == "/healthz":
            self._dispatch(
                lambda: {
                    "status": "ok",
                    "meter": self.server.service.signer.address,
                    "model_id": self.server.service.config.model_id,
                    "tls_enabled": self.server.tls_enabled,
                    "tls_pubkey_sha256": (
                        "0x" + self.server.tls_pubkey_sha256.hex()
                        if self.server.tls_pubkey_sha256 is not None
                        else None
                    ),
                }
            )
            return

        if parsed.path == "/v1/quote":
            def _quote() -> dict[str, Any]:
                inc = params.get("include_attestation", ["0"])[0].lower() in ("1", "true", "yes")
                nonce_vals = params.get("nonce")
                nonce = _from_hex(nonce_vals[0], name="nonce") if nonce_vals else None
                return self.server.service.get_quote(include_attestation=inc, nonce=nonce)

            self._dispatch(_quote)
            return

        if parsed.path == "/v1/attestation":
            def _attest() -> dict[str, Any]:
                nonce_vals = params.get("nonce")
                if not nonce_vals or not nonce_vals[0]:
                    raise ProviderError(
                        HTTPStatus.BAD_REQUEST, "missing_nonce", "query parameter 'nonce' (hex) is required"
                    )
                nonce = _from_hex(nonce_vals[0], name="nonce")
                return self.server.service.get_attestation(nonce)

            self._dispatch(_attest)
            return

        if parsed.path == "/v1/drain":
            def _drain_status() -> dict[str, Any]:
                self._require_drain_auth()
                return self.server.service.drain_status()

            self._dispatch(_drain_status)
            return

        if parsed.path == "/v1/outbox":
            def _outbox() -> dict[str, Any]:
                self._require_outbox_auth()
                limit_str = params.get("limit", ["100"])[0]
                try:
                    limit = int(limit_str)
                except ValueError as exc:
                    raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_limit", "limit must be an integer") from exc
                include_settled = params.get("include_settled", ["0"])[0].lower() in ("1", "true", "yes")
                include_expired = params.get("include_expired", ["0"])[0].lower() in ("1", "true", "yes")
                cursor_vals = params.get("cursor")
                cursor = cursor_vals[0] if cursor_vals and cursor_vals[0] else None
                return self.server.service.get_outbox(
                    limit=limit,
                    include_settled=include_settled,
                    include_expired=include_expired,
                    cursor=cursor,
                )

            self._dispatch(_outbox)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "message": f"unknown path {parsed.path}"})

    def _dispatch_infer(self) -> None:
        try:
            body = self._read_json()
        except ProviderError as exc:
            self._send_json(exc.status, {"error": exc.code, "message": exc.message})
            return
        except Exception as exc:  # pragma: no cover - defensive fallback
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "internal_error", "message": _internal_error(exc)},
            )
            return

        # Not yet safe from being dropped: anyone can send a request with an unknown channel. The service
        # calls this once the request has one of the few slots for unpaid requests.
        current = self.server.service.current_request
        current.keep = lambda: self.server.keep_connection(self.client_address)
        raw_stream = body.get("stream", False)
        if raw_stream is None:
            raw_stream = False
        if not isinstance(raw_stream, bool):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "invalid_stream", "message": "stream must be a boolean"},
            )
            return
        if not raw_stream:
            self._dispatch(lambda: self.server.service.handle_infer(body))
            return

        raw_idem = self.headers.get("Idempotency-Key")
        idem_key = raw_idem.strip() if isinstance(raw_idem, str) and raw_idem.strip() else None
        try:
            stream_iter = self.server.service.handle_infer_stream(body, idempotency_key=idem_key)
        except ProviderError as exc:
            self._send_json(exc.status, {"error": exc.code, "message": exc.message})
            return
        except Exception as exc:  # pragma: no cover - defensive fallback
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "internal_error", "message": _internal_error(exc)},
            )
            return

        try:
            self.close_connection = True
            self.send_response(HTTPStatus.OK)
            self._send_cors_headers()
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            for chunk in stream_iter:
                frame = f"data: {json.dumps(chunk, separators=(',', ':'))}\n\n".encode("utf-8")
                self.wfile.write(frame)
                self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
        except ProviderError as exc:
            try:
                err_frame = (
                    f"data: {json.dumps({'error': {'code': exc.code, 'message': exc.message, 'status': int(exc.status)}}, separators=(',', ':'))}\n\n"
                ).encode("utf-8")
                self.wfile.write(err_frame)
                self.wfile.flush()
            except OSError:
                pass
        except OSError:
            pass
        except Exception as exc:  # pragma: no cover - defensive fallback
            try:
                err_frame = (
                    f"data: {json.dumps({'error': {'code': 'internal_error', 'message': _internal_error(exc)}}, separators=(',', ':'))}\n\n"
                ).encode("utf-8")
                self.wfile.write(err_frame)
                self.wfile.flush()
            except OSError:
                pass
        finally:
            close_fn = getattr(stream_iter, "close", None)
            if callable(close_fn):
                close_fn()

    def do_POST(self) -> None:
        parsed = urllib_parse.urlsplit(self.path)

        if parsed.path in ("/v1/infer", "/v1/chat/completions"):
            self._dispatch_infer()
            return

        if parsed.path == "/v1/outbox/ack":
            def _ack() -> dict[str, Any]:
                self._require_outbox_auth()
                return self.server.service.ack_outbox(self._read_json())

            self._dispatch(_ack)
            return

        if parsed.path == "/v1/drain":
            self._dispatch(lambda: self.server.service.drain(self._read_json()))
            return

        if parsed.path == "/v1/keeper-token/revoke":
            self._dispatch(lambda: self.server.service.revoke_keeper_token(self._read_json()))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "message": f"unknown path {parsed.path}"})


# ---------------------------------------------------------------------------
# Environment-driven CLI Entrypoint (for container / dstack deployment)
# ---------------------------------------------------------------------------


def _parse_confirmations_env(raw: str | None) -> int | None:
    """Parse TIMP_CONFIRMATIONS as a positive integer or 'finalized' (case-insensitive -> None)."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() == "finalized":
        return None
    try:
        value = int(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"TIMP_CONFIRMATIONS must be a positive integer or 'finalized', got {raw!r}"
        ) from exc
    if value <= 0:
        raise ValueError("TIMP_CONFIRMATIONS must be a positive integer or 'finalized'")
    return value


def _load_operator_settings(path: Path = Path("/run/timp-operator.json")) -> None:
    """Read the settings that an open-market operator supplies outside the measured compose file.

    Market machines have no key service, so dstack cannot give them encrypted variables. Nothing
    here may affect what the provider does with prompts: a dishonest RPC can only deny service.
    """
    if not path.is_file():  # /dev/null unless this is a market deployment
        return
    settings = json.loads(path.read_text("utf-8"))
    for name in ("TIMP_RPC_URL", "TIMP_OUTBOX_TOKEN"):
        if not isinstance(settings.get(name), str) or not settings[name]:
            raise ValueError(f"operator settings need {name}")
        os.environ[name] = settings[name]
    market = settings.get("TIMP_MARKET_ADDRESS")  # Optional: lets the payee's daily key drain the machine.
    if market:
        from timp.market import _address

        os.environ["TIMP_MARKET_ADDRESS"] = _address(market)


def _build_service_from_env() -> ProviderService:
    _load_operator_settings()
    model_id = os.environ.get("TIMP_MODEL_ID", "dev-deterministic-v1")
    signer_mode = os.environ.get("TIMP_SIGNER_MODE", "dev").lower()
    require_gpu_attestation = os.environ.get("TIMP_REQUIRE_GPU_ATTESTATION", "0") == "1"
    if signer_mode == "dstack":
        enable_gpu_attestation = (
            os.environ.get("TIMP_ENABLE_GPU_ATTESTATION", "0") == "1"
            or require_gpu_attestation
        )
        nvattest_bin = os.environ.get("TIMP_NVATTEST_BIN", "nvattest")
        if enable_gpu_attestation and shutil.which(nvattest_bin) is None:
            raise RuntimeError(
                f"TIMP_ENABLE_GPU_ATTESTATION=1 requires '{nvattest_bin}' to be installed and on PATH"
            )
        signer: MeterSigner = DstackTdxSigner(
            socket_path=os.environ.get("DSTACK_SOCKET"),
            model_id=model_id,
            enable_gpu_attestation=enable_gpu_attestation,
            nvattest_bin=nvattest_bin,
        )
    elif signer_mode == "dev":
        priv_hex = os.environ.get("TIMP_DEV_METER_PRIVKEY")
        priv_bytes = bytes.fromhex(priv_hex[2:] if priv_hex.startswith("0x") else priv_hex) if priv_hex else None
        signer = LocalDevSigner(priv_bytes, model_id=model_id)
    else:
        raise ValueError(f"unsupported TIMP_SIGNER_MODE: {signer_mode}")

    rates_raw = os.environ.get("TIMP_RATES", "300000,60000,1200000,1200000").split(",")
    if len(rates_raw) != 4:
        raise ValueError("TIMP_RATES must have 4 comma-separated uint32 values")
    rates = (int(rates_raw[0]), int(rates_raw[1]), int(rates_raw[2]), int(rates_raw[3]))

    outbox_token = os.environ.get("TIMP_OUTBOX_TOKEN") or None
    if not outbox_token:
        if signer_mode == "dev":
            outbox_token = secrets.token_urlsafe(32)
        else:
            raise ValueError("TIMP_OUTBOX_TOKEN must be set when TIMP_SIGNER_MODE != 'dev'")

    aliases_raw = os.environ.get("TIMP_ALLOWED_MODEL_ALIASES", "")
    allowed_aliases = tuple(a.strip() for a in aliases_raw.split(",") if a.strip())

    if os.environ.get("TIMP_ALLOW_EIP1271", "0") == "1":
        raise ValueError(
            "TIMP_ALLOW_EIP1271 is disabled in TIMP v1; provider only admits AUTH_EOA_ONLY channels"
        )

    prefix_caching_enabled = os.environ.get("TIMP_PREFIX_CACHING_ENABLED", "0") == "1"
    send_cache_salt = os.environ.get("TIMP_SEND_CACHE_SALT", "0") == "1"
    if prefix_caching_enabled and not send_cache_salt:
        raise ValueError(
            "TIMP_PREFIX_CACHING_ENABLED=1 requires TIMP_SEND_CACHE_SALT=1 to isolate KV caches per buyer"
        )
    reasoning_enabled = os.environ.get("TIMP_REASONING_ENABLED", "0") == "1"

    config = ProviderConfig(
        provider_address=os.environ.get("TIMP_PROVIDER_ADDRESS", signer.address),
        chain_id=int(os.environ.get("TIMP_CHAIN_ID", "31337")),
        contract_address=os.environ.get(
            "TIMP_CONTRACT_ADDRESS", "0x0000000000000000000000000000000000000001"
        ),
        model_id=model_id,
        rates=rates,
        min_margin_seconds=int(os.environ.get("TIMP_MIN_MARGIN_SECONDS", "300")),
        outbox_bearer_token=outbox_token,
        market_address=os.environ.get("TIMP_MARKET_ADDRESS") or None,
        allowed_model_aliases=allowed_aliases,
        max_concurrent_attestations=int(os.environ.get("TIMP_MAX_CONCURRENT_ATTESTATIONS", "2")),
        max_attestations_per_minute=int(os.environ.get("TIMP_MAX_ATTESTATIONS_PER_MINUTE", "60")),
        prefix_caching_enabled=prefix_caching_enabled,
        reasoning_enabled=reasoning_enabled,
        require_gpu_attestation=require_gpu_attestation,
    )

    journal_path = os.environ.get("TIMP_JOURNAL_PATH", "/data/provider.db")
    journal = AdmissionJournal(journal_path)

    backend_kind = os.environ.get("TIMP_BACKEND", "dev").lower()
    require_cached_tokens: bool | None = None
    require_reasoning_tokens: bool | None = None
    if backend_kind == "openai":
        upstream_url = os.environ.get("TIMP_UPSTREAM_URL", "http://vllm:8000")
        strict_usage = os.environ.get("TIMP_STRICT_USAGE", "0") == "1"
        req_cached_env = os.environ.get("TIMP_REQUIRE_CACHED_TOKENS", "").strip()
        if req_cached_env in ("0", "1"):
            require_cached_tokens = req_cached_env == "1"
        else:
            require_cached_tokens = not strict_usage and rates[0] != rates[1] and prefix_caching_enabled
        req_reasoning_env = os.environ.get("TIMP_REQUIRE_REASONING_TOKENS", "").strip()
        if req_reasoning_env in ("0", "1"):
            require_reasoning_tokens = req_reasoning_env == "1"
        else:
            require_reasoning_tokens = not strict_usage and rates[2] != rates[3] and reasoning_enabled
        backend: InferenceBackend = OpenAICompatBackend(
            upstream_url,
            upstream_model=os.environ.get("TIMP_UPSTREAM_MODEL") or model_id,
            allowed_model_aliases=allowed_aliases,
            api_key=os.environ.get("TIMP_UPSTREAM_API_KEY") or None,
            timeout=float(os.environ.get("TIMP_UPSTREAM_TIMEOUT_SEC", "120.0")),
            strict_usage=strict_usage,
            require_cached_tokens=require_cached_tokens,
            require_reasoning_tokens=require_reasoning_tokens,
            send_cache_salt=send_cache_salt,
            # Other model servers may refuse the option. With an execution profile, it is our vLLM.
            continuous_usage=bool(os.environ.get("TIMP_EXECUTION_MODEL_ID", "").strip()),
        )
    elif backend_kind == "dev":
        backend = DeterministicDevBackend(model_id=model_id)
    else:
        raise ValueError(f"unsupported TIMP_BACKEND: {backend_kind}")

    rpc_url = os.environ.get("TIMP_RPC_URL")
    if rpc_url:
        confirmations = _parse_confirmations_env(os.environ.get("TIMP_CONFIRMATIONS"))
        anchor_cache_ttl = float(os.environ.get("TIMP_ANCHOR_CACHE_TTL_SEC", "2.0"))
        verifier: ChannelVerifier = Web3ChannelVerifier(
            rpc_url,
            config.contract_address,
            confirmations=confirmations,
            anchor_cache_ttl_sec=anchor_cache_ttl,
        )
    else:
        verifier = StaticChannelVerifier()

    strict_settings = os.environ.get("TIMP_STRICT_SETTINGS", "0") == "1"
    execution_profile: ConfidentialExecutionProfile | None = None
    exec_model_hex = os.environ.get("TIMP_EXECUTION_MODEL_ID", "").strip()
    exec_runtime_hex = os.environ.get("TIMP_EXECUTION_RUNTIME_ID", "").strip()
    exec_policy_hex = os.environ.get("TIMP_EXECUTION_POLICY_ID", "").strip()
    exec_attestation_hex = os.environ.get("TIMP_EXECUTION_ATTESTATION_REF", "").strip()
    if any((exec_model_hex, exec_runtime_hex, exec_policy_hex, exec_attestation_hex)):
        if not all((exec_model_hex, exec_runtime_hex, exec_policy_hex, exec_attestation_hex)):
            raise ValueError(
                "TIMP_EXECUTION_MODEL_ID, TIMP_EXECUTION_RUNTIME_ID, "
                "TIMP_EXECUTION_POLICY_ID, and TIMP_EXECUTION_ATTESTATION_REF must all be set together"
            )
        strict_settings = True
        execution_profile = ConfidentialExecutionProfile(
            model_id=_from_hex(exec_model_hex, expected_len=32, name="TIMP_EXECUTION_MODEL_ID"),
            runtime_id=_from_hex(exec_runtime_hex, expected_len=32, name="TIMP_EXECUTION_RUNTIME_ID"),
            policy_id=_from_hex(exec_policy_hex, expected_len=32, name="TIMP_EXECUTION_POLICY_ID"),
            generation=int(os.environ.get("TIMP_EXECUTION_GENERATION", "1")),
            attestation_ref=_from_hex(
                exec_attestation_hex, expected_len=32, name="TIMP_EXECUTION_ATTESTATION_REF"
            ),
            signer=signer,
        )

    return ProviderService(
        config,
        signer=signer,
        journal=journal,
        backend=backend,
        verifier=verifier,
        require_cached_tokens=require_cached_tokens,
        require_reasoning_tokens=require_reasoning_tokens,
        strict_settings=strict_settings,
        execution_profile=execution_profile,
    )


def wait_for_model(url: str, *, pause: float = 5.0) -> None:
    """Return once the model server answers. It takes minutes to load, and Docker restarts it if it crashes meanwhile."""
    told = False
    while True:
        try:
            with urllib_request.urlopen(url.rstrip("/") + "/health", timeout=3):
                return
        except urllib_error.HTTPError as exc:
            if exc.code < 500:  # It runs, but has no such page.
                return
        except OSError:
            pass
        if not told:
            print("waiting for the model server", file=sys.stderr, flush=True)
            told = True
        time.sleep(pause)


def check_usage_reporting(service: ProviderService) -> None:
    """Refuse to start if the model server does not report what the configured prices depend on."""
    config = service.config
    uncached, cached, visible, reasoning = config.rates
    check_cache = config.prefix_caching_enabled and uncached != cached
    check_reasoning = config.reasoning_enabled and visible != reasoning
    if not (check_cache or check_reasoning):
        return
    # A new salt, so that nothing is cached before the first call. About 3,000 tokens: several cache blocks.
    request = InferenceRequest(
        model=config.model_id,
        messages=({"role": "user", "content": " ".join(str(n) for n in range(1_500)) + " Say hello."},),
        max_tokens=64,
        temperature=0.0,
        cache_salt="0x" + secrets.token_hex(32),
    )
    first = service.backend.generate(request).counts
    second = service.backend.generate(request).counts
    if check_cache and second.cached <= 0:
        raise RuntimeError(
            "the model server reported no cached tokens for a repeated prompt: "
            "start it with --enable-prefix-caching and --enable-prompt-tokens-details"
        )
    if check_reasoning and first.reasoning + second.reasoning <= 0:
        raise RuntimeError(
            "the model server reports no reasoning tokens: set the visible and reasoning rates to the same price"
        )


def main() -> None:
    """Run the standalone TIMP v1 provider HTTP/HTTPS server."""
    host = os.environ.get("TIMP_HOST", "0.0.0.0")
    port = int(os.environ.get("TIMP_PORT", "8080"))
    signer_mode = os.environ.get("TIMP_SIGNER_MODE", "dev").lower()
    tls_enabled = os.environ.get("TIMP_TLS_ENABLED", "0") == "1"
    # In dstack mode, always derive the TLS key in-memory via DstackTdxSigner.new_tls_key_pem()
    # rather than persisting the TLS private key to a host-accessible volume.
    if signer_mode == "dstack":
        tls_cert_path = None
        tls_key_path = None
    else:
        tls_cert_path = os.environ.get("TIMP_TLS_CERT_PATH") or None
        tls_key_path = os.environ.get("TIMP_TLS_KEY_PATH") or None
    san_dns_raw = os.environ.get("TIMP_TLS_SAN_DNS", "localhost")
    san_dns = tuple(d.strip() for d in san_dns_raw.split(",") if d.strip())
    tls_valid_days = int(os.environ.get("TIMP_TLS_VALID_DAYS", "365"))
    max_concurrent = int(os.environ.get("TIMP_MAX_CONCURRENT_REQUESTS", "256"))
    socket_timeout = float(os.environ.get("TIMP_SOCKET_TIMEOUT_SEC", "30.0"))
    handshake_timeout = float(os.environ.get("TIMP_HANDSHAKE_TIMEOUT_SEC", "5.0"))
    request_total_timeout = float(os.environ.get("TIMP_REQUEST_TOTAL_TIMEOUT_SEC", "15.0"))

    service = _build_service_from_env()
    if isinstance(service.backend, OpenAICompatBackend):
        wait_for_model(os.environ.get("TIMP_UPSTREAM_URL", "http://vllm:8000"))
        check_usage_reporting(service)
    server = ProviderServer(
        (host, port),
        service,
        tls_enabled=tls_enabled,
        tls_cert_path=tls_cert_path,
        tls_key_path=tls_key_path,
        tls_san_dns=san_dns,
        tls_valid_days=tls_valid_days,
        max_concurrent_requests=max_concurrent,
        socket_timeout_sec=socket_timeout,
        handshake_timeout_sec=handshake_timeout,
        request_total_timeout_sec=request_total_timeout,
    )
    # Only now: the port proves that no other process is still working on these jobs.
    service.journal.release_abandoned()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        service.journal.close()


__all__ = [
    "AdmissionJournal",
    "CHANNEL_CONTRACT_ABI",
    "ChannelState",
    "ChannelVerifier",
    "DEFAULT_MAX_UPSTREAM_ERROR_BYTES",
    "DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES",
    "DELIVERED_EVENT_TOPIC0",
    "DeterministicDevBackend",
    "InferenceBackend",
    "InferenceRequest",
    "InferenceResult",
    "InferenceStreamChunk",
    "OpenAICompatBackend",
    "ProviderConfig",
    "ProviderError",
    "ProviderServer",
    "ProviderService",
    "StaticChannelVerifier",
    "Web3ChannelVerifier",
    "compute_spki_sha256_from_cert_pem",
    "generate_ephemeral_tls_cert",
    "main",
    "validate_x25519_reader_key",
]


if __name__ == "__main__":
    main()
