"""Buyer wallet ledger, off-chain fast-path verifier, and OpenAI-compatible proxy server.

Implements:
- `BuyerWallet`: SQLite WAL persistent ledger for funded `DeliveryChannel`
  allocations, atomic per-job voucher ceiling reservations, on-chain channel
  opening via `web3.py`, and zero-RPC off-chain `ClaimEnvelope` verification
  and decryption.
- `BuyerProxyServer`: Standalone `ThreadingHTTPServer` exposing OpenAI-compatible
  `GET /v1/models` and `POST /v1/chat/completions` (JSON and buffered SSE)
  backed by `BuyerWallet` and a TIMP provider's `POST /v1/infer` endpoint.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak, to_checksum_address
from nacl.public import PrivateKey as X25519PrivateKey
from web3 import Web3

from timp.recovery import DELIVERY_CHANNEL_ABI, ERC20_ABI
from timp.wire import (
    RATE_DENOMINATOR,
    ChannelTerms,
    ClaimEnvelope,
    JobVoucher,
    address_from_privkey,
    canonical_request_job_id,
    channel_id as compute_channel_id,
    compute_charge,
    decrypt_delivery,
    domain_separator,
    envelope_from_dict,
    sign_voucher,
    verify_receipt,
    verify_voucher,
    voucher_to_dict,
)

_ZERO_BYTES32 = b"\x00" * 32
_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB
MAX_INFER_RESPONSE_BYTES = 262_144  # 256 KiB (covers max 32 KiB hex-encoded package + JSON envelope)
MAX_ERROR_RESPONSE_BYTES = 8_192  # 8 KiB


def _read_bounded(stream: Any, max_bytes: int, label: str = "response") -> bytes:
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise RuntimeError(f"provider {label} exceeded maximum allowed size ({max_bytes} bytes)")
    return bytes(data)


# ---------------------------------------------------------------------------
# Helpers & Data Records
# ---------------------------------------------------------------------------


def _parse_evm_privkey(key: SigningKey | bytes | str) -> tuple[SigningKey, bytes]:
    if isinstance(key, SigningKey):
        return key, key.secret
    if isinstance(key, str):
        raw_hex = key[2:] if key.startswith(("0x", "0X")) else key
        raw = bytes.fromhex(raw_hex)
    elif isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    else:
        raise TypeError("evm_private_key must be SigningKey, bytes, or hex string")
    if len(raw) != 32:
        raise ValueError("evm_private_key must be exactly 32 bytes")
    return SigningKey(raw), raw


def _parse_x25519_privkey(key: X25519PrivateKey | bytes | None) -> X25519PrivateKey:
    if key is None:
        return X25519PrivateKey.generate()
    if isinstance(key, X25519PrivateKey):
        return key
    if isinstance(key, (bytes, bytearray)) and len(key) == 32:
        return X25519PrivateKey(bytes(key))
    raise ValueError("reader_private_key must be an X25519 PrivateKey or 32 bytes")


def _normalize_bytes32(value: bytes | str, name: str) -> bytes:
    if isinstance(value, str):
        raw_hex = value[2:] if value.startswith(("0x", "0X")) else value
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise ValueError(f"{name} is not valid hex") from exc
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raise TypeError(f"{name} must be bytes or hex string")
    if len(raw) != 32:
        raise ValueError(f"{name} must be exactly 32 bytes, got {len(raw)}")
    return raw


@dataclass(frozen=True)
class ChannelRecord:
    """Persisted metadata for a funded bilateral channel owned by the buyer."""

    chain_id: int
    contract: str
    channel_id: bytes
    provider_url: str
    provider_addr: str
    meter_addr: str
    reader_pk: bytes
    rates: tuple[int, int, int, int]
    deposit: int
    deadline: int
    model: str = ""
    salt: bytes = _ZERO_BYTES32
    closed: bool = False

    @property
    def terms(self) -> ChannelTerms:
        return ChannelTerms(
            provider=self.provider_addr,
            meter=self.meter_addr,
            reader=self.reader_pk,
            deadline=self.deadline,
            rates=self.rates,
        )

    @property
    def separator(self) -> bytes:
        return domain_separator(self.chain_id, self.contract)


@dataclass(frozen=True)
class VoucherRecord:
    """Persisted record of an issued `JobVoucher` and its settlement status."""

    channel_id: bytes
    job_id: bytes
    ceiling: int
    valid_until: int
    voucher_sig: bytes
    status: str
    actual_charge: int | None
    created_at: int


class InsufficientChannelCapacityError(ValueError):
    """Raised when a channel lacks enough uncommitted deposit for a requested job."""


# ---------------------------------------------------------------------------
# BuyerWallet (SQLite WAL Persistent Ledger)
# ---------------------------------------------------------------------------


class BuyerWallet:
    """Persistent buyer wallet managing channels, voucher reservations, and fast-path verification."""

    def __init__(
        self,
        db_path: str | Path,
        evm_private_key: SigningKey | bytes | str,
        reader_private_key: X25519PrivateKey | bytes | None = None,
    ) -> None:
        self._evm_sk, self._evm_privkey_bytes = _parse_evm_privkey(evm_private_key)
        self.buyer_address: str = address_from_privkey(self._evm_sk)
        self.db_path = str(db_path)
        if reader_private_key is None and self.db_path != ":memory:":
            raise ValueError(
                "reader_private_key is required for persistent BuyerWallet to avoid stranding "
                "deliveries across restarts"
            )
        self.reader_sk: X25519PrivateKey = _parse_x25519_privkey(reader_private_key)
        self.reader_public_key: bytes = bytes(self.reader_sk.public_key)

        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            self.db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._init_schema()
        self._verify_reader_key_consistency()

    def _verify_reader_key_consistency(self) -> None:
        rows = self._db.execute(
            "SELECT channel_id, reader_pk FROM channels WHERE closed = 0"
        ).fetchall()
        for row in rows:
            if bytes(row["reader_pk"]) != self.reader_public_key:
                ch_hex = bytes(row["channel_id"]).hex()
                raise ValueError(
                    f"loaded reader_private_key does not match persisted reader_pk for channel 0x{ch_hex}"
                )

    def _init_schema(self) -> None:
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS channels (
                channel_id    BLOB PRIMARY KEY,
                chain_id      INTEGER NOT NULL,
                contract      TEXT NOT NULL,
                provider_url  TEXT NOT NULL,
                provider_addr TEXT NOT NULL,
                meter_addr    TEXT NOT NULL,
                reader_pk     BLOB NOT NULL,
                rate_uncached INTEGER NOT NULL,
                rate_cached   INTEGER NOT NULL,
                rate_visible  INTEGER NOT NULL,
                rate_reason   INTEGER NOT NULL,
                deposit       TEXT NOT NULL,
                deadline      INTEGER NOT NULL,
                model         TEXT NOT NULL DEFAULT '',
                salt          BLOB NOT NULL,
                closed        INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS vouchers (
                channel_id    BLOB NOT NULL,
                job_id        BLOB NOT NULL UNIQUE,
                ceiling       TEXT NOT NULL,
                valid_until   INTEGER NOT NULL,
                voucher_sig   BLOB NOT NULL,
                status        TEXT NOT NULL CHECK(status IN ('pending', 'delivered', 'settled', 'expired')),
                actual_charge TEXT,
                created_at    INTEGER NOT NULL,
                PRIMARY KEY (channel_id, job_id),
                FOREIGN KEY (channel_id) REFERENCES channels(channel_id)
            );

            CREATE INDEX IF NOT EXISTS idx_vouchers_channel_status
                ON vouchers(channel_id, status);
            """
        )

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> BuyerWallet:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Channel Registration & On-Chain Opening
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_channel(row: sqlite3.Row) -> ChannelRecord:
        return ChannelRecord(
            chain_id=int(row["chain_id"]),
            contract=str(row["contract"]),
            channel_id=bytes(row["channel_id"]),
            provider_url=str(row["provider_url"]),
            provider_addr=str(row["provider_addr"]),
            meter_addr=str(row["meter_addr"]),
            reader_pk=bytes(row["reader_pk"]),
            rates=(
                int(row["rate_uncached"]),
                int(row["rate_cached"]),
                int(row["rate_visible"]),
                int(row["rate_reason"]),
            ),
            deposit=int(row["deposit"]),
            deadline=int(row["deadline"]),
            model=str(row["model"]),
            salt=bytes(row["salt"]),
            closed=bool(row["closed"]),
        )

    @staticmethod
    def _row_to_voucher(row: sqlite3.Row) -> VoucherRecord:
        return VoucherRecord(
            channel_id=bytes(row["channel_id"]),
            job_id=bytes(row["job_id"]),
            ceiling=int(row["ceiling"]),
            valid_until=int(row["valid_until"]),
            voucher_sig=bytes(row["voucher_sig"]),
            status=str(row["status"]),
            actual_charge=int(row["actual_charge"]) if row["actual_charge"] is not None else None,
            created_at=int(row["created_at"]),
        )

    def register_channel(
        self,
        *,
        chain_id: int,
        contract: str,
        channel_id: bytes | str,
        provider_url: str,
        provider_addr: str,
        meter_addr: str,
        rates: Sequence[int],
        deposit: int,
        deadline: int,
        model: str = "",
        salt: bytes | str = _ZERO_BYTES32,
        reader_pk: bytes | None = None,
    ) -> ChannelRecord:
        """Record an already-funded channel in the local SQLite ledger."""
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        salt_b = _normalize_bytes32(salt, "salt")
        reader_b = self.reader_public_key if reader_pk is None else _normalize_bytes32(reader_pk, "reader_pk")
        terms = ChannelTerms(
            provider=provider_addr,
            meter=meter_addr,
            reader=reader_b,
            deadline=deadline,
            rates=(int(rates[0]), int(rates[1]), int(rates[2]), int(rates[3])),
        )
        contract_addr = to_checksum_address(contract)
        if deposit <= 0 or deposit >= (1 << 128):
            raise ValueError("deposit must be a positive uint128")

        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """
                    INSERT INTO channels (
                        channel_id, chain_id, contract, provider_url, provider_addr,
                        meter_addr, reader_pk, rate_uncached, rate_cached, rate_visible,
                        rate_reason, deposit, deadline, model, salt, closed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        ch_id,
                        int(chain_id),
                        contract_addr,
                        provider_url.rstrip("/"),
                        terms.provider,
                        terms.meter,
                        terms.reader,
                        terms.rates[0],
                        terms.rates[1],
                        terms.rates[2],
                        terms.rates[3],
                        str(int(deposit)),
                        terms.deadline,
                        model,
                        salt_b,
                    ),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return self.get_channel(ch_id)

    def _send_signed_tx(self, w3: Web3, fn_call: Any, *, nonce: int, chain_id: int, timeout: int) -> Any:
        tx = fn_call.build_transaction(
            {
                "from": self.buyer_address,
                "nonce": nonce,
                "chainId": chain_id,
            }
        )
        signed = w3.eth.account.sign_transaction(tx, private_key=self._evm_privkey_bytes)
        tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=timeout)
        if int(receipt.status) != 1:
            raise RuntimeError(f"on-chain transaction reverted: 0x{bytes(tx_hash).hex()}")
        return receipt

    def open_channel(
        self,
        rpc_or_w3: Web3 | str,
        contract_address: str,
        provider_url: str,
        provider_addr: str,
        meter_addr: str,
        rates: Sequence[int],
        deposit: int,
        deadline: int,
        *,
        model: str = "",
        salt: bytes | None = None,
        token_address: str | None = None,
        tx_timeout: int = 120,
    ) -> bytes:
        """Approve ERC-20 `deposit`, call `DeliveryChannel.open(...)`, and persist the channel.

        Returns the 32-byte deterministic `channel_id`.
        """
        if len(rates) != 4:
            raise ValueError("rates must contain exactly 4 uint32 values")
        if deposit <= 0 or deposit >= (1 << 128):
            raise ValueError("deposit must be a positive uint128")

        w3 = Web3(Web3.HTTPProvider(rpc_or_w3)) if isinstance(rpc_or_w3, str) else rpc_or_w3
        contract_addr = to_checksum_address(contract_address)
        salt_b = secrets.token_bytes(32) if salt is None else _normalize_bytes32(salt, "salt")

        terms = ChannelTerms(
            provider=provider_addr,
            meter=meter_addr,
            reader=self.reader_public_key,
            deadline=int(deadline),
            rates=(int(rates[0]), int(rates[1]), int(rates[2]), int(rates[3])),
        )
        chain_id = int(w3.eth.chain_id)
        ch_id = compute_channel_id(
            chain_id, contract_addr, self.buyer_address, salt_b, terms, int(deposit)
        )

        channel_contract = w3.eth.contract(address=contract_addr, abi=DELIVERY_CHANNEL_ABI)
        resolved_token = (
            to_checksum_address(token_address)
            if token_address is not None
            else to_checksum_address(channel_contract.functions.token().call())
        )
        token_contract = w3.eth.contract(address=resolved_token, abi=ERC20_ABI)

        with self._lock:
            nonce = int(w3.eth.get_transaction_count(self.buyer_address, "pending"))
            self._send_signed_tx(
                w3,
                token_contract.functions.approve(contract_addr, int(deposit)),
                nonce=nonce,
                chain_id=chain_id,
                timeout=tx_timeout,
            )
            self._send_signed_tx(
                w3,
                channel_contract.functions.open(salt_b, terms.as_tuple(), int(deposit)),
                nonce=nonce + 1,
                chain_id=chain_id,
                timeout=tx_timeout,
            )

        self.register_channel(
            chain_id=chain_id,
            contract=contract_addr,
            channel_id=ch_id,
            provider_url=provider_url,
            provider_addr=terms.provider,
            meter_addr=terms.meter,
            rates=terms.rates,
            deposit=int(deposit),
            deadline=terms.deadline,
            model=model,
            salt=salt_b,
            reader_pk=self.reader_public_key,
        )
        return ch_id

    # ------------------------------------------------------------------
    # Channel Queries & Accounting
    # ------------------------------------------------------------------

    def get_channel(self, channel_id: bytes | str) -> ChannelRecord:
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM channels WHERE channel_id = ?", (ch_id,)
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown channel 0x{ch_id.hex()}")
        return self._row_to_channel(row)

    def get_voucher(self, channel_id: bytes | str, job_id: bytes | str) -> VoucherRecord | None:
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        jb_id = _normalize_bytes32(job_id, "job_id")
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM vouchers WHERE channel_id = ? AND job_id = ?",
                (ch_id, jb_id),
            ).fetchone()
        return self._row_to_voucher(row) if row is not None else None

    def _committed_unlocked(self, ch_id: bytes) -> int:
        rows = self._db.execute(
            """
            SELECT status, ceiling, actual_charge
            FROM vouchers
            WHERE channel_id = ? AND status IN ('pending', 'delivered', 'settled')
            """,
            (ch_id,),
        ).fetchall()
        total = 0
        for row in rows:
            if row["status"] == "pending" or row["actual_charge"] is None:
                total += int(row["ceiling"])
            else:
                total += int(row["actual_charge"])
        return total

    def channel_capacity(self, channel_id: bytes | str) -> int:
        """Return uncommitted micro-USDC remaining on `channel_id`."""
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        with self._lock:
            channel = self.get_channel(ch_id)
            committed = self._committed_unlocked(ch_id)
            return max(0, channel.deposit - committed)

    def list_channels(
        self,
        *,
        model: str | None = None,
        active_only: bool = True,
        now: int | None = None,
    ) -> list[ChannelRecord]:
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            rows = self._db.execute("SELECT * FROM channels ORDER BY deadline DESC").fetchall()
        channels = [self._row_to_channel(r) for r in rows]
        result: list[ChannelRecord] = []
        for ch in channels:
            if active_only and (ch.closed or ch.deadline <= ts):
                continue
            if model is not None and ch.model not in (model, "", "*"):
                continue
            result.append(ch)
        return result

    def select_channel(
        self,
        model: str,
        min_ceiling: int = 1,
        *,
        now: int | None = None,
    ) -> ChannelRecord:
        """Select an active funded channel supporting `model` with at least `min_ceiling` available."""
        ts = int(time.time()) if now is None else int(now)
        candidates = self.list_channels(model=model, active_only=True, now=ts)
        # Prefer exact model matches before wildcard channels.
        candidates.sort(key=lambda c: (0 if c.model == model else 1, -self.channel_capacity(c.channel_id)))
        for ch in candidates:
            if self.channel_capacity(ch.channel_id) >= min_ceiling:
                return ch
        raise InsufficientChannelCapacityError(
            f"no funded channel for model {model!r} with capacity >= {min_ceiling}"
        )

    # ------------------------------------------------------------------
    # Atomic Voucher Authorization
    # ------------------------------------------------------------------

    def authorize_job(
        self,
        channel_id: bytes | str,
        ceiling: int,
        valid_until: int,
        *,
        job_id: bytes | None = None,
    ) -> tuple[JobVoucher, bytes]:
        """Atomically reserve `ceiling` locally, generate a fresh nonzero 32-byte `job_id`,
        and sign the EIP-712 `JobVoucher`.

        Returns `(voucher, voucher_sig)`.
        """
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        if isinstance(ceiling, bool) or not isinstance(ceiling, int) or ceiling <= 0:
            raise ValueError("ceiling must be a positive integer")
        if isinstance(valid_until, bool) or not isinstance(valid_until, int) or valid_until <= 0:
            raise ValueError("valid_until must be a positive unix timestamp")

        if job_id is not None:
            jb_id = _normalize_bytes32(job_id, "job_id")
            if jb_id == _ZERO_BYTES32:
                raise ValueError("job_id must be nonzero")
        else:
            jb_id = secrets.token_bytes(32)
            while jb_id == _ZERO_BYTES32:
                jb_id = secrets.token_bytes(32)

        now = int(time.time())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT * FROM channels WHERE channel_id = ?", (ch_id,)
                ).fetchone()
                if row is None:
                    raise KeyError(f"unknown channel 0x{ch_id.hex()}")
                channel = self._row_to_channel(row)
                if channel.closed:
                    raise ValueError("channel is closed")
                if valid_until > channel.deadline:
                    raise ValueError(
                        f"valid_until ({valid_until}) exceeds channel deadline ({channel.deadline})"
                    )
                committed = self._committed_unlocked(ch_id)
                if committed + ceiling > channel.deposit:
                    raise InsufficientChannelCapacityError(
                        f"ceiling {ceiling} exceeds remaining channel capacity "
                        f"{channel.deposit - committed} (deposit={channel.deposit}, committed={committed})"
                    )

                voucher = JobVoucher(
                    channel=ch_id,
                    job=jb_id,
                    ceiling=ceiling,
                    valid_until=valid_until,
                )
                voucher_sig = sign_voucher(self._evm_sk, channel.separator, voucher)

                self._db.execute(
                    """
                    INSERT INTO vouchers (
                        channel_id, job_id, ceiling, valid_until, voucher_sig,
                        status, actual_charge, created_at
                    ) VALUES (?, ?, ?, ?, ?, 'pending', NULL, ?)
                    """,
                    (ch_id, jb_id, str(ceiling), valid_until, voucher_sig, now),
                )
                self._db.execute("COMMIT")
                return voucher, voucher_sig
            except sqlite3.IntegrityError as exc:
                self._db.execute("ROLLBACK")
                raise ValueError("duplicate job_id authorization") from exc
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Off-Chain Fast-Path Verification & Decryption (ZERO chain writes!)
    # ------------------------------------------------------------------

    def verify_and_decrypt(
        self,
        channel_id: bytes | str,
        voucher: JobVoucher,
        envelope: ClaimEnvelope | Mapping[str, Any],
    ) -> tuple[bytes, int]:
        """Verify a provider's `ClaimEnvelope` completely offline and decrypt the payload.

        Performs ZERO RPC calls and ZERO chain writes:
        1. Checks channel enrollment and voucher/envelope field equality.
        2. Verifies buyer EIP-712 `JobVoucher` signature (low-s secp256k1).
        3. Verifies `keccak256(encrypted) == receipt.package_hash` and
           `keccak256(release_key) == receipt.release_hash`.
        4. Computes `actual = compute_charge(receipt.counters, channel.rates)` and
           checks `0 < actual <= voucher.ceiling`.
        5. Verifies TEE meter EIP-712 `FinalReceipt` signature against enrolled `meter_addr`.
        6. Decrypts payload using the buyer's X25519 private key via `decrypt_delivery`.
        7. Marks the job `'delivered'` with `actual_charge` in SQLite.

        Returns `(plaintext_bytes, actual_charge)`.
        """
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        env = envelope if isinstance(envelope, ClaimEnvelope) else envelope_from_dict(envelope)
        channel = self.get_channel(ch_id)

        if channel.reader_pk != self.reader_public_key:
            raise ValueError("channel reader public key does not match wallet X25519 key")
        if voucher.channel != ch_id or env.channel != ch_id:
            raise ValueError("channel ID mismatch between arguments, voucher, and envelope")
        if env.receipt.job != voucher.job:
            raise ValueError("receipt job ID does not match voucher job ID")
        if env.ceiling != voucher.ceiling or env.valid_until != voucher.valid_until:
            raise ValueError("envelope authorization fields do not match voucher")
        if voucher.valid_until > channel.deadline:
            raise ValueError("voucher valid_until exceeds channel deadline")

        separator = channel.separator
        if not verify_voucher(separator, voucher, env.voucher_sig, self.buyer_address):
            raise ValueError("invalid buyer voucher signature")

        if keccak(env.encrypted) != env.receipt.package_hash:
            raise ValueError("packageHash commitment mismatch")
        if keccak(env.release_key) != env.receipt.release_hash:
            raise ValueError("releaseHash commitment mismatch")

        actual = compute_charge(env.receipt.counters, channel.rates)
        if not (0 < actual <= voucher.ceiling):
            raise ValueError(f"computed charge {actual} outside (0, {voucher.ceiling}]")

        if not verify_receipt(
            separator, ch_id, env.receipt, env.witness_sig, channel.meter_addr
        ):
            raise ValueError("invalid meter receipt signature")

        plaintext = decrypt_delivery(
            env.encrypted, env.release_key, ch_id, voucher.job, self.reader_sk
        )

        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    """
                    SELECT status, ceiling, valid_until
                    FROM vouchers
                    WHERE channel_id = ? AND job_id = ?
                    """,
                    (ch_id, voucher.job),
                ).fetchone()
                if row is None:
                    raise ValueError("voucher was not issued by this wallet")
                if int(row["ceiling"]) != voucher.ceiling or int(row["valid_until"]) != voucher.valid_until:
                    raise ValueError("voucher parameters differ from persisted reservation")
                if row["status"] == "pending":
                    self._db.execute(
                        """
                        UPDATE vouchers
                        SET status = 'delivered', actual_charge = ?
                        WHERE channel_id = ? AND job_id = ? AND status = 'pending'
                        """,
                        (str(actual), ch_id, voucher.job),
                    )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

        return plaintext, actual

    def mark_expired(
        self,
        channel_id: bytes | str,
        job_id: bytes | str,
        *,
        now: int | None = None,
        paid_onchain: bool = False,
    ) -> None:
        """Mark a pending voucher expired (releasing its reserved capacity) strictly after `valid_until`."""
        if paid_onchain:
            raise ValueError("cannot mark a voucher expired when it is paid on-chain")
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        jb_id = _normalize_bytes32(job_id, "job_id")
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    """
                    SELECT status, valid_until
                    FROM vouchers
                    WHERE channel_id = ? AND job_id = ?
                    """,
                    (ch_id, jb_id),
                ).fetchone()
                if row is not None and row["status"] == "pending":
                    if ts < int(row["valid_until"]):
                        raise ValueError(
                            f"voucher has not expired yet (now={ts} < valid_until={int(row['valid_until'])})"
                        )
                    self._db.execute(
                        """
                        UPDATE vouchers
                        SET status = 'expired'
                        WHERE channel_id = ? AND job_id = ? AND status = 'pending'
                        """,
                        (ch_id, jb_id),
                    )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def mark_settled(self, channel_id: bytes | str, job_id: bytes | str, actual_charge: int) -> None:
        """Record canonical on-chain settlement of a job (even if previously marked expired)."""
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        jb_id = _normalize_bytes32(job_id, "job_id")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """
                    UPDATE vouchers
                    SET status = 'settled', actual_charge = ?
                    WHERE channel_id = ? AND job_id = ? AND status IN ('pending', 'delivered', 'expired')
                    """,
                    (str(int(actual_charge)), ch_id, jb_id),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def reconcile_expired(
        self,
        rpc_or_w3: Web3 | str,
        *,
        confirmations: int | None = None,
        from_block: int = 0,
    ) -> dict[str, int]:
        """Reconcile expired `'pending'` vouchers against canonical on-chain settlement state.

        For every pending voucher whose `valid_until <= confirmed_anchor.timestamp`:
        - If `paidJob(channel, job)` is True at the confirmed anchor, records `'settled'` with
          the actual `Delivered` amount (or ceiling fallback if log is outside `from_block`).
        - Otherwise marks the voucher `'expired'`, releasing its unused local reservation.
        """
        w3 = Web3(Web3.HTTPProvider(rpc_or_w3)) if isinstance(rpc_or_w3, str) else rpc_or_w3
        if confirmations is None:
            anchor = w3.eth.get_block("finalized")
        else:
            head = int(w3.eth.block_number)
            anchor = w3.eth.get_block(max(0, head - confirmations))
        anchor_num = int(anchor["number"])
        anchor_ts = int(anchor["timestamp"])

        with self._lock:
            rows = self._db.execute(
                """
                SELECT v.channel_id, v.job_id, v.ceiling, v.valid_until, c.contract
                FROM vouchers v
                JOIN channels c ON c.channel_id = v.channel_id
                WHERE v.status = 'pending' AND v.valid_until <= ?
                """,
                (anchor_ts,),
            ).fetchall()

        settled_count = 0
        expired_count = 0
        contracts: dict[str, Any] = {}
        for row in rows:
            ch_id = bytes(row["channel_id"])
            jb_id = bytes(row["job_id"])
            ceiling = int(row["ceiling"])
            contract_addr = to_checksum_address(str(row["contract"]))
            contract = contracts.get(contract_addr)
            if contract is None:
                contract = w3.eth.contract(address=contract_addr, abi=DELIVERY_CHANNEL_ABI)
                contracts[contract_addr] = contract

            is_paid = bool(
                contract.functions.paidJob(ch_id, jb_id).call(block_identifier=anchor_num)
            )
            if is_paid:
                amount = ceiling
                try:
                    logs = contract.events.Delivered().get_logs(
                        from_block=from_block,
                        to_block=anchor_num,
                        argument_filters={"channel": ch_id, "job": jb_id},
                    )
                    if logs:
                        amount = int(logs[0]["args"]["amount"])
                except Exception:
                    pass
                self.mark_settled(ch_id, jb_id, amount)
                settled_count += 1
            else:
                self.mark_expired(ch_id, jb_id, now=anchor_ts, paid_onchain=False)
                expired_count += 1

        return {"settled": settled_count, "expired": expired_count}


# ---------------------------------------------------------------------------
# Token Estimation & Provider HTTP Client Helpers
# ---------------------------------------------------------------------------


def estimate_prompt_tokens(messages: Sequence[Mapping[str, Any]]) -> int:
    """Conservative upper-bound prompt token estimate for ceiling calculation."""
    total = 8  # Conversation framing overhead
    for msg in messages:
        content = msg.get("content", "")
        if isinstance(content, str):
            text = content
        elif isinstance(content, list):
            parts = []
            for item in content:
                if isinstance(item, Mapping) and isinstance(item.get("text"), str):
                    parts.append(item["text"])
            text = " ".join(parts)
        else:
            text = str(content)
        words = len(text.split())
        byte_est = (len(text.encode("utf-8")) + 2) // 3
        total += max(words, byte_est, 1) + 16
    return total


def compute_worst_case_ceiling(
    messages: Sequence[Mapping[str, Any]],
    max_tokens: int,
    rates: Sequence[int],
    *,
    prompt_estimator: Callable[[Sequence[Mapping[str, Any]]], int] = estimate_prompt_tokens,
) -> int:
    """Compute a conservative micro-USDC ceiling covering worst-case input & output rates."""
    if max_tokens <= 0:
        raise ValueError("max_tokens must be positive")
    prompt_est = max(1, int(prompt_estimator(messages)))
    max_in_rate = max(int(rates[0]), int(rates[1]))
    max_out_rate = max(int(rates[2]), int(rates[3]))
    numerator = prompt_est * max_in_rate + int(max_tokens) * max_out_rate
    # Ceil division so we never under-authorize due to integer truncation.
    ceiling = (numerator + RATE_DENOMINATOR - 1) // RATE_DENOMINATOR
    return max(1, ceiling)


def default_provider_infer(
    provider_url: str,
    payload: Mapping[str, Any],
    *,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """POST a voucher-authorized inference request to `<provider_url>/v1/infer`."""
    url = provider_url.rstrip("/") + "/v1/infer"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = _read_bounded(resp, MAX_INFER_RESPONSE_BYTES, label="infer response")
    except HTTPError as exc:
        detail = _read_bounded(exc, MAX_ERROR_RESPONSE_BYTES, label="error response").decode(
            "utf-8", errors="replace"
        )
        raise RuntimeError(f"provider HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"provider connection error: {exc.reason}") from exc

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"provider returned invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("provider response must be a JSON object")
    return parsed


def _normalize_completion_payload(
    plaintext: bytes,
    *,
    model: str,
    job_id: bytes,
) -> dict[str, Any]:
    """Decode verified plaintext into a standard OpenAI `chat.completion` JSON object."""
    try:
        decoded = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        text = plaintext.decode("utf-8", errors="replace")
        return {
            "id": f"chatcmpl-{job_id.hex()}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }
            ],
        }

    if isinstance(decoded, dict):
        if decoded.get("object") == "chat.completion" and "choices" in decoded:
            return decoded
        if isinstance(decoded.get("reply"), dict) and "choices" in decoded["reply"]:
            return decoded["reply"]
        if "choices" in decoded:
            decoded.setdefault("id", f"chatcmpl-{job_id.hex()}")
            decoded.setdefault("object", "chat.completion")
            decoded.setdefault("created", int(time.time()))
            decoded.setdefault("model", model)
            return decoded
        if "content" in decoded and isinstance(decoded.get("content"), str):
            usage_raw = decoded.get("usage")
            usage_obj: dict[str, Any] | None = None
            if isinstance(usage_raw, dict):
                if "prompt_tokens" in usage_raw:
                    usage_obj = usage_raw
                elif {"uncached", "cached", "visible", "reasoning"}.issubset(usage_raw):
                    uncached = int(usage_raw["uncached"])
                    cached = int(usage_raw["cached"])
                    visible = int(usage_raw["visible"])
                    reasoning = int(usage_raw["reasoning"])
                    prompt_tokens = uncached + cached
                    completion_tokens = visible + reasoning
                    usage_obj = {
                        "prompt_tokens": prompt_tokens,
                        "completion_tokens": completion_tokens,
                        "total_tokens": prompt_tokens + completion_tokens,
                        "prompt_tokens_details": {"cached_tokens": cached},
                        "completion_tokens_details": {"reasoning_tokens": reasoning},
                    }
            completion: dict[str, Any] = {
                "id": f"chatcmpl-{job_id.hex()}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": str(decoded.get("model") or model),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": decoded["content"]},
                        "finish_reason": str(decoded.get("finish_reason") or "stop"),
                    }
                ],
            }
            if usage_obj is not None:
                completion["usage"] = usage_obj
            return completion

    return {
        "id": f"chatcmpl-{job_id.hex()}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": json.dumps(decoded)},
                "finish_reason": "stop",
            }
        ],
    }


def _completion_to_sse_chunks(completion: Mapping[str, Any]) -> list[bytes]:
    """Convert a verified OpenAI `chat.completion` dict into buffered SSE `chat.completion.chunk` frames."""
    comp_id = str(completion.get("id", f"chatcmpl-{secrets.token_hex(12)}"))
    created = int(completion.get("created", int(time.time())))
    model = str(completion.get("model", ""))
    choices = completion.get("choices") or []
    usage = completion.get("usage")

    frames: list[bytes] = []

    def _emit(chunk: dict[str, Any]) -> None:
        frames.append(f"data: {json.dumps(chunk, separators=(',', ':'))}\n\n".encode("utf-8"))

    for idx, choice in enumerate(choices):
        c_index = int(choice.get("index", idx))
        message = choice.get("message") or {}
        role = str(message.get("role", "assistant"))
        content = message.get("content") or ""
        finish_reason = choice.get("finish_reason") or "stop"

        _emit(
            {
                "id": comp_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": c_index, "delta": {"role": role, "content": ""}, "finish_reason": None}],
            }
        )
        if content:
            _emit(
                {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{"index": c_index, "delta": {"content": content}, "finish_reason": None}],
                }
            )
        final_chunk: dict[str, Any] = {
            "id": comp_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{"index": c_index, "delta": {}, "finish_reason": finish_reason}],
        }
        if usage is not None and idx == len(choices) - 1:
            final_chunk["usage"] = usage
        _emit(final_chunk)

    frames.append(b"data: [DONE]\n\n")
    return frames


# ---------------------------------------------------------------------------
# BuyerProxyServer (OpenAI-Compatible ThreadingHTTPServer)
# ---------------------------------------------------------------------------


class _BuyerProxyHandler(BaseHTTPRequestHandler):
    server: BuyerProxyServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr spam; callers can override if desired.
        return

    def _check_auth(self) -> bool:
        expected = f"Bearer {self.server.api_key}"
        provided = self.headers.get("Authorization", "")
        return secrets.compare_digest(provided, expected)

    def _send_json(
        self,
        status: int,
        payload: Mapping[str, Any],
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def _send_error_json(self, status: int, message: str, err_type: str = "invalid_request_error") -> None:
        self._send_json(status, {"error": {"message": message, "type": err_type}})

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if not self._check_auth():
            self._send_error_json(401, "invalid or missing bearer token", "authentication_error")
            return
        if path != "/v1/models":
            self._send_error_json(404, f"unknown endpoint: {path}")
            return

        channels = self.server.wallet.list_channels(active_only=True)
        seen: set[str] = set()
        models: list[dict[str, Any]] = []
        now = int(time.time())
        for ch in channels:
            model_id = ch.model or "default"
            if model_id in seen:
                continue
            seen.add(model_id)
            models.append(
                {
                    "id": model_id,
                    "object": "model",
                    "created": now,
                    "owned_by": "timp-provider",
                }
            )
        self._send_json(200, {"object": "list", "data": models})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if not self._check_auth():
            self._send_error_json(401, "invalid or missing bearer token", "authentication_error")
            return
        if path != "/v1/chat/completions":
            self._send_error_json(404, f"unknown endpoint: {path}")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_error_json(400, "invalid Content-Length header")
            return
        if not (0 < length <= _MAX_REQUEST_BODY_BYTES):
            self._send_error_json(400, "request body empty or exceeds size limit")
            return

        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_error_json(400, f"malformed JSON body: {exc}")
            return

        if not isinstance(body, dict):
            self._send_error_json(400, "request body must be a JSON object")
            return

        model = body.get("model")
        messages = body.get("messages")
        if not isinstance(model, str) or not model:
            self._send_error_json(400, "missing or invalid 'model'")
            return
        if not isinstance(messages, list) or not messages or not all(isinstance(m, dict) for m in messages):
            self._send_error_json(400, "missing or invalid 'messages'")
            return

        stream = bool(body.get("stream", False))
        raw_max_tokens = body.get("max_completion_tokens")
        if raw_max_tokens is None:
            raw_max_tokens = body.get("max_tokens", self.server.default_max_tokens)
        if isinstance(raw_max_tokens, bool) or not isinstance(raw_max_tokens, int) or raw_max_tokens <= 0:
            self._send_error_json(400, "max_tokens / max_completion_tokens must be a positive integer")
            return

        # 1. Select funded channel and compute worst-case ceiling.
        now = int(time.time())
        candidates = self.server.wallet.list_channels(model=model, active_only=True, now=now)
        if not candidates:
            self._send_error_json(402, f"no active funded channel for model {model!r}", "insufficient_quota")
            return

        candidates.sort(
            key=lambda c: (0 if c.model == model else 1, -self.server.wallet.channel_capacity(c.channel_id))
        )
        selected: ChannelRecord | None = None
        ceiling = 0
        for ch in candidates:
            est = compute_worst_case_ceiling(
                messages,
                raw_max_tokens,
                ch.rates,
                prompt_estimator=self.server.prompt_estimator,
            )
            if self.server.wallet.channel_capacity(ch.channel_id) >= est:
                selected = ch
                ceiling = est
                break

        if selected is None:
            self._send_error_json(
                402,
                f"insufficient channel capacity for model {model!r}",
                "insufficient_quota",
            )
            return

        valid_until = min(now + self.server.voucher_ttl, selected.deadline)
        if valid_until <= now:
            self._send_error_json(402, "selected channel has expired", "insufficient_quota")
            return

        # 2. Compute request-bound job_id and authorize voucher atomically in local SQLite ledger.
        raw_temp = body.get("temperature")
        if raw_temp is not None and (isinstance(raw_temp, bool) or not isinstance(raw_temp, (int, float))):
            self._send_error_json(400, "temperature must be a number")
            return
        raw_cache_salt = body.get("cache_salt")
        if raw_cache_salt is not None and not isinstance(raw_cache_salt, str):
            self._send_error_json(400, "cache_salt must be a string")
            return

        request_salt = secrets.token_bytes(32)
        bound_job_id = canonical_request_job_id(
            request_salt,
            model=model,
            messages=messages,
            max_tokens=raw_max_tokens,
            temperature=float(raw_temp) if raw_temp is not None else None,
            cache_salt=raw_cache_salt,
        )
        try:
            voucher, voucher_sig = self.server.wallet.authorize_job(
                selected.channel_id, ceiling, valid_until, job_id=bound_job_id
            )
        except InsufficientChannelCapacityError as exc:
            self._send_error_json(402, str(exc), "insufficient_quota")
            return
        except ValueError as exc:
            self._send_error_json(400, str(exc))
            return

        # 3. Forward to provider POST /v1/infer (provider always returns sealed ClaimEnvelope).
        infer_payload: dict[str, Any] = {
            "channel": "0x" + selected.channel_id.hex(),
            "voucher": voucher_to_dict(voucher),
            "voucher_sig": "0x" + voucher_sig.hex(),
            "reader_pk": "0x" + self.server.wallet.reader_public_key.hex(),
            "request_salt": "0x" + request_salt.hex(),
            "model": model,
            "messages": messages,
            "max_tokens": raw_max_tokens,
        }
        if raw_temp is not None:
            infer_payload["temperature"] = raw_temp
        if raw_cache_salt is not None:
            infer_payload["cache_salt"] = raw_cache_salt

        try:
            provider_resp = self.server.provider_caller(
                selected.provider_url,
                infer_payload,
                timeout=self.server.provider_timeout,
            )
        except Exception as exc:
            self._send_error_json(502, f"provider inference failed: {exc}", "upstream_error")
            return

        # 4. Verify ClaimEnvelope off-chain (ZERO chain writes!) and decrypt.
        env_data = (
            provider_resp["envelope"]
            if isinstance(provider_resp.get("envelope"), dict)
            else provider_resp
        )
        try:
            envelope = envelope_from_dict(env_data)
            plaintext, charge = self.server.wallet.verify_and_decrypt(
                selected.channel_id, voucher, envelope
            )
        except Exception as exc:
            self._send_error_json(
                502,
                f"provider delivery failed cryptographic verification: {exc}",
                "verification_error",
            )
            return

        completion = _normalize_completion_payload(plaintext, model=model, job_id=voucher.job)
        timp_headers = {
            "x-timp-channel": "0x" + selected.channel_id.hex(),
            "x-timp-job": "0x" + voucher.job.hex(),
            "x-timp-charge": str(charge),
        }

        # 5. Return standard OpenAI JSON or buffered SSE stream.
        if not stream:
            self._send_json(200, completion, extra_headers=timp_headers)
            return

        chunks = _completion_to_sse_chunks(completion)
        body_bytes = b"".join(chunks)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body_bytes)))
        for key, value in timp_headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body_bytes)
        self.wfile.flush()


class BuyerProxyServer(ThreadingHTTPServer):
    """Standalone OpenAI-compatible HTTP proxy backed by `BuyerWallet`."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        wallet: BuyerWallet,
        api_key: str,
        *,
        default_max_tokens: int = 256,
        voucher_ttl: int = 300,
        provider_timeout: float = 120.0,
        provider_caller: Callable[..., dict[str, Any]] = default_provider_infer,
        prompt_estimator: Callable[[Sequence[Mapping[str, Any]]], int] = estimate_prompt_tokens,
    ) -> None:
        if not api_key:
            raise ValueError("api_key must be non-empty")
        if default_max_tokens <= 0:
            raise ValueError("default_max_tokens must be positive")
        if voucher_ttl <= 0:
            raise ValueError("voucher_ttl must be positive")

        self.wallet = wallet
        self.api_key = api_key
        self.default_max_tokens = default_max_tokens
        self.voucher_ttl = voucher_ttl
        self.provider_timeout = provider_timeout
        self.provider_caller = provider_caller
        self.prompt_estimator = prompt_estimator
        self._thread: threading.Thread | None = None
        super().__init__(server_address, _BuyerProxyHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        display_host = "127.0.0.1" if host in ("0.0.0.0", "") else host
        return f"http://{display_host}:{port}"

    def start_background(self) -> threading.Thread:
        """Start serving requests in a daemon background thread."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        """Shut down the HTTP server and join its background thread if started."""
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
