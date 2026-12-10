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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from eth_utils import keccak, to_checksum_address

from timp.enclave import DstackTdxSigner, LocalDevSigner, MeterSigner
from timp.wire import (
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    compute_charge,
    domain_separator,
    encrypt_delivery,
    envelope_to_dict,
    receipt_digest,
    terms_to_dict,
    verify_voucher,
)

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"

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


# ---------------------------------------------------------------------------
# Admission Journal (SQLite WAL + BEGIN IMMEDIATE)
# ---------------------------------------------------------------------------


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
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS channels (
                channel BLOB PRIMARY KEY,
                buyer TEXT NOT NULL,
                confirmed_deposit TEXT NOT NULL,
                confirmed_spent TEXT NOT NULL,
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
                    status IN ('reserved', 'committed', 'settled', 'expired', 'failed')
                ),
                actual_charge TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (channel, job)
            );

            CREATE INDEX IF NOT EXISTS idx_jobs_active_channel
                ON jobs (channel)
                WHERE status IN ('reserved', 'committed');

            CREATE TABLE IF NOT EXISTS claim_envelopes (
                channel BLOB NOT NULL,
                job BLOB NOT NULL,
                buyer TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                valid_until INTEGER NOT NULL,
                settled INTEGER NOT NULL DEFAULT 0 CHECK(settled IN (0, 1)),
                tx_hash TEXT,
                created_at INTEGER NOT NULL,
                settled_at INTEGER,
                PRIMARY KEY (channel, job)
            );

            CREATE INDEX IF NOT EXISTS idx_outbox_unsettled
                ON claim_envelopes (settled, valid_until)
                WHERE settled = 0;
            """
        )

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
    ) -> None:
        """Atomically record confirmed channel balance and reserve `ceiling` for `(channel, job)`."""
        ts = int(time.time()) if now is None else int(now)
        buyer_cs = to_checksum_address(buyer)
        available = confirmed_deposit - confirmed_spent
        if ceiling <= 0 or ceiling > available:
            raise ProviderError(
                HTTPStatus.PAYMENT_REQUIRED,
                "insufficient_channel_balance",
                "voucher ceiling exceeds available confirmed channel balance",
            )
        terms_json = json.dumps(terms_to_dict(terms), sort_keys=True, separators=(",", ":"))

        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute(
                    """
                    INSERT INTO channels (
                        channel, buyer, confirmed_deposit, confirmed_spent,
                        deadline, terms_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(channel) DO UPDATE SET
                        buyer = excluded.buyer,
                        confirmed_deposit = excluded.confirmed_deposit,
                        confirmed_spent = excluded.confirmed_spent,
                        deadline = excluded.deadline,
                        terms_json = excluded.terms_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        channel,
                        buyer_cs,
                        str(confirmed_deposit),
                        str(confirmed_spent),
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
                    WHERE channel = ? AND status IN ('reserved', 'committed')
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
                self.db.execute(
                    """
                    UPDATE jobs SET status = 'failed', updated_at = ?
                    WHERE channel = ? AND job = ? AND status = 'reserved'
                    """,
                    (ts, channel, job),
                )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def commit_envelope(
        self,
        *,
        envelope: ClaimEnvelope,
        buyer: str,
        actual_charge: int,
        now: int | None = None,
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
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def get_outbox(
        self,
        *,
        limit: int = 100,
        include_settled: bool = False,
    ) -> list[dict[str, Any]]:
        """Return durable outbox records ordered by earliest `valid_until` first."""
        limit_clamped = max(1, min(int(limit), 1000))
        with self._lock:
            if include_settled:
                rows = self.db.execute(
                    """
                    SELECT channel, job, buyer, envelope_json, valid_until,
                           settled, tx_hash, created_at, settled_at
                    FROM claim_envelopes
                    ORDER BY valid_until ASC, created_at ASC
                    LIMIT ?
                    """,
                    (limit_clamped,),
                ).fetchall()
            else:
                rows = self.db.execute(
                    """
                    SELECT channel, job, buyer, envelope_json, valid_until,
                           settled, tx_hash, created_at, settled_at
                    FROM claim_envelopes
                    WHERE settled = 0
                    ORDER BY valid_until ASC, created_at ASC
                    LIMIT ?
                    """,
                    (limit_clamped,),
                ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "channel": "0x" + bytes(row["channel"]).hex(),
                    "job": "0x" + bytes(row["job"]).hex(),
                    "buyer": row["buyer"],
                    "valid_until": int(row["valid_until"]),
                    "settled": bool(row["settled"]),
                    "tx_hash": row["tx_hash"],
                    "created_at": int(row["created_at"]),
                    "settled_at": int(row["settled_at"]) if row["settled_at"] is not None else None,
                    "envelope": json.loads(row["envelope_json"]),
                }
            )
        return results

    def ack_settled(
        self,
        channel: bytes,
        job: bytes,
        *,
        tx_hash: str | None = None,
        now: int | None = None,
    ) -> bool:
        """Mark a committed claim envelope as settled on-chain."""
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    """
                    UPDATE claim_envelopes
                    SET settled = 1, tx_hash = COALESCE(?, tx_hash), settled_at = COALESCE(settled_at, ?)
                    WHERE channel = ? AND job = ?
                    """,
                    (tx_hash, ts, channel, job),
                )
                self.db.execute(
                    """
                    UPDATE jobs
                    SET status = 'settled', updated_at = ?
                    WHERE channel = ? AND job = ? AND status IN ('reserved', 'committed')
                    """,
                    (ts, channel, job),
                )
                self.db.execute("COMMIT")
                return cur.rowcount > 0
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def mark_expired(self, now: int) -> int:
        """Transition expired reservations past `valid_until` to `expired`."""
        ts = int(now)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    """
                    UPDATE jobs
                    SET status = 'expired', updated_at = ?
                    WHERE status = 'reserved' AND valid_until <= ?
                    """,
                    (ts, ts),
                )
                self.db.execute("COMMIT")
                return cur.rowcount
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def channel_summary(self, channel: bytes) -> dict[str, Any] | None:
        """Return confirmed deposit and reservation totals for `channel`."""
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
                WHERE channel = ? AND status IN ('reserved', 'committed')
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


@dataclass(frozen=True)
class InferenceResult:
    """Inference output paired with disjoint 4-bucket `MeterCounts`."""

    content: str
    counts: MeterCounts
    finish_reason: str
    model: str
    raw_usage: dict[str, Any] | None = None


class InferenceBackend(ABC):
    """Abstract inference engine invoked inside the provider's metered boundary."""

    @abstractmethod
    def generate(self, request: InferenceRequest) -> InferenceResult:
        """Execute inference and return text plus disjoint 4-bucket `MeterCounts`."""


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
        api_key: str | None = None,
        timeout: float = 120.0,
        strict_usage: bool = False,
        send_cache_salt: bool = False,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        cleaned = base_url.rstrip("/")
        if cleaned.endswith("/v1"):
            self.endpoint = f"{cleaned}/chat/completions"
        else:
            self.endpoint = f"{cleaned}/v1/chat/completions"
        self.upstream_model = upstream_model
        self.api_key = api_key
        self.timeout = timeout
        self.strict_usage = strict_usage
        self.send_cache_salt = send_cache_salt
        self.extra_headers = dict(extra_headers or {})

    @staticmethod
    def parse_usage(
        usage: Any,
        *,
        max_tokens: int | None = None,
        strict: bool = False,
    ) -> MeterCounts:
        """Extract disjoint `(uncached, cached, visible, reasoning)` counts from OpenAI usage."""
        if not isinstance(usage, Mapping):
            raise ValueError("upstream response missing usage object")

        prompt_tokens = _require_nonneg_int(usage.get("prompt_tokens"), "usage.prompt_tokens")
        completion_tokens = _require_nonneg_int(
            usage.get("completion_tokens"), "usage.completion_tokens"
        )

        prompt_details = usage.get("prompt_tokens_details")
        cached_raw = prompt_details.get("cached_tokens") if isinstance(prompt_details, Mapping) else None
        if cached_raw is None:
            if strict:
                raise ValueError("strict usage mode requires prompt_tokens_details.cached_tokens")
            cached_tokens = 0
        else:
            cached_tokens = _require_nonneg_int(
                cached_raw, "usage.prompt_tokens_details.cached_tokens"
            )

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
            reasoning_tokens = 0
        else:
            reasoning_tokens = _require_nonneg_int(
                reasoning_raw, "usage.completion_tokens_details.reasoning_tokens"
            )

        if cached_tokens > prompt_tokens:
            raise ValueError("cached_tokens cannot exceed prompt_tokens")
        if reasoning_tokens > completion_tokens:
            raise ValueError("reasoning_tokens cannot exceed completion_tokens")
        if max_tokens is not None and completion_tokens > max_tokens:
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

    def generate(self, request: InferenceRequest) -> InferenceResult:
        payload: dict[str, Any] = {
            "model": self.upstream_model or request.model,
            "messages": list(request.messages),
            "stream": False,
            "max_tokens": request.max_tokens,
        }
        if request.temperature is not None:
            payload["temperature"] = request.temperature
        if self.send_cache_salt and request.cache_salt:
            payload["cache_salt"] = request.cache_salt

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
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
        try:
            with urllib_request.urlopen(req, timeout=self.timeout) as resp:
                raw_body = resp.read().decode("utf-8")
        except urllib_error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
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

        try:
            data = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise ProviderError(
                HTTPStatus.BAD_GATEWAY,
                "upstream_invalid_json",
                "upstream returned invalid JSON",
            ) from exc

        choices = data.get("choices")
        if not isinstance(choices, list) or len(choices) != 1:
            raise ProviderError(
                HTTPStatus.BAD_GATEWAY,
                "upstream_invalid_choices",
                "upstream response must contain exactly one choice",
            )
        choice = choices[0]
        message = choice.get("message") or {}
        content = message.get("content")
        finish_reason = choice.get("finish_reason")
        if not isinstance(content, str) or finish_reason not in ("stop", "length"):
            raise ProviderError(
                HTTPStatus.BAD_GATEWAY,
                "upstream_unsupported_completion",
                "upstream choice must contain string content and stop/length finish_reason",
            )

        try:
            counts = self.parse_usage(
                data.get("usage"),
                max_tokens=request.max_tokens,
                strict=self.strict_usage,
            )
        except ValueError as exc:
            raise ProviderError(
                HTTPStatus.BAD_GATEWAY,
                "upstream_invalid_usage",
                str(exc),
            ) from exc

        return InferenceResult(
            content=content,
            counts=counts,
            finish_reason=finish_reason,
            model=str(data.get("model") or payload["model"]),
            raw_usage=dict(data["usage"]),
        )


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

    @property
    def available(self) -> int:
        return max(0, self.deposited - self.spent)


class ChannelVerifier(ABC):
    """Reads confirmed channel state prior to admitting an inference job."""

    @abstractmethod
    def verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        """Return confirmed `ChannelState` for `(channel, job)`."""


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


class Web3ChannelVerifier(ChannelVerifier):
    """Confirmed on-chain channel state reader using `web3.Web3`.

    Anchors reads to either `"finalized"` (`confirmations=None`) or `head - confirmations`
    and re-checks the anchor block hash to protect against reorgs during read.
    """

    def __init__(
        self,
        rpc_url_or_w3: Any,
        contract_address: str,
        *,
        confirmations: int | None = None,
    ) -> None:
        if confirmations is not None and confirmations <= 0:
            raise ValueError("confirmations must be None or a positive integer")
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

    def _anchor_block(self) -> Any:
        if self.confirmations is None:
            return self.w3.eth.get_block("finalized")
        head = self.w3.eth.block_number
        if head < self.confirmations:
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "insufficient_confirmations",
                "chain has insufficient block depth for confirmed read",
            )
        return self.w3.eth.get_block(head - self.confirmations)

    def verify_channel(self, channel: bytes, job: bytes) -> ChannelState:
        anchor = self._anchor_block()
        raw_state = self.contract.functions.state(channel).call(block_identifier=anchor.number)
        paid = bool(self.contract.functions.paidJob(channel, job).call(block_identifier=anchor.number))
        latest_ts = int(self.w3.eth.get_block("latest").timestamp)
        if self.w3.eth.get_block(anchor.number).hash != anchor.hash:
            raise ProviderError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "reorg_detected",
                "anchor block changed during confirmed read",
            )

        raw_terms, buyer, deposited, spent, closed = raw_state
        buyer_cs = to_checksum_address(buyer)
        if buyer_cs == ZERO_ADDRESS:
            raise ProviderError(
                HTTPStatus.NOT_FOUND,
                "channel_not_funded",
                "channel has no confirmed on-chain funding",
            )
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
    min_margin_seconds: int = 30
    outbox_bearer_token: str | None = None
    max_request_bytes: int = 1_048_576

    def __post_init__(self) -> None:
        object.__setattr__(self, "provider_address", to_checksum_address(self.provider_address))
        object.__setattr__(self, "contract_address", to_checksum_address(self.contract_address))
        rates_tuple = tuple(int(r) for r in self.rates)
        if len(rates_tuple) != 4 or any(r < 0 for r in rates_tuple):
            raise ValueError("rates must be a 4-tuple of non-negative uint32 values")
        object.__setattr__(self, "rates", rates_tuple)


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
    ) -> None:
        self.config = config
        self.signer = signer
        self.journal = journal
        self.backend = backend
        self.verifier = verifier
        self.clock = clock or (lambda: int(time.time()))
        self.separator = domain_separator(config.chain_id, config.contract_address)

    def get_quote(
        self,
        *,
        include_attestation: bool = False,
        nonce: bytes | None = None,
    ) -> dict[str, Any]:
        """Return a meter-signed provider quote (and optional attestation bundle)."""
        now = self.clock()
        quote_body = {
            "protocol": "TIMP/1",
            "chain_id": self.config.chain_id,
            "contract": self.config.contract_address,
            "provider": self.config.provider_address,
            "meter": self.signer.address,
            "model_id": self.config.model_id,
            "rates": list(self.config.rates),
            "reader_required": True,
            "min_margin_seconds": self.config.min_margin_seconds,
            "quoted_at": now,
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
            result["attestation"] = self.signer.attestation_report(att_nonce)
        return result

    def get_attestation(self, nonce: bytes) -> dict[str, Any]:
        """Return a fresh attestation report bound to `nonce`."""
        try:
            return self.signer.attestation_report(nonce)
        except ValueError as exc:
            raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_nonce", str(exc)) from exc
        except RuntimeError as exc:
            raise ProviderError(HTTPStatus.SERVICE_UNAVAILABLE, "attestation_error", str(exc)) from exc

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

        # 1. Verify confirmed on-chain channel state & enrollment
        state = self.verifier.verify_channel(channel, voucher.job)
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

        # 2. Verify buyer voucher signature and claim window expiry
        if not verify_voucher(self.separator, voucher, voucher_sig, state.buyer):
            raise ProviderError(
                HTTPStatus.UNAUTHORIZED,
                "invalid_voucher_signature",
                "voucher signature does not recover funded channel buyer",
            )

        now = max(self.clock(), state.chain_timestamp)
        if not (now + self.config.min_margin_seconds < voucher.valid_until <= state.terms.deadline):
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "voucher_expired_or_short_window",
                "voucher valid_until must exceed now + min_margin_seconds and not exceed channel deadline",
            )

        # 3. Atomically reserve ceiling in AdmissionJournal
        self.journal.reserve(
            channel=channel,
            job=voucher.job,
            buyer=state.buyer,
            terms=state.terms,
            confirmed_deposit=state.deposited,
            confirmed_spent=state.spent,
            ceiling=voucher.ceiling,
            valid_until=voucher.valid_until,
            now=now,
        )

        # 4. Run inference backend; release reservation on any pre-receipt failure
        try:
            inf_req = InferenceRequest(
                model=model,
                messages=tuple(dict(m) for m in messages),
                max_tokens=max_tokens,
                temperature=float(temperature) if temperature is not None else None,
                cache_salt=cache_salt,
                tenant=state.buyer,
                job_id=voucher.job,
            )
            result = self.backend.generate(inf_req)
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

            plaintext = json.dumps(
                {
                    "model": result.model,
                    "content": result.content,
                    "finish_reason": result.finish_reason,
                    "usage": {
                        "uncached": result.counts.uncached,
                        "cached": result.counts.cached,
                        "visible": result.counts.visible,
                        "reasoning": result.counts.reasoning,
                    },
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")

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

        env_dict = envelope_to_dict(envelope)
        return {
            "envelope": env_dict,
            "encrypted": env_dict["encrypted"],
            "release_key": env_dict["release_key"],
            "charge": actual_charge,
            "usage": env_dict["receipt"]["counters"],
        }

    def get_outbox(self, *, limit: int = 100, include_settled: bool = False) -> dict[str, Any]:
        items = self.journal.get_outbox(limit=limit, include_settled=include_settled)
        return {"items": items, "count": len(items)}

    def ack_outbox(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        raw_items = payload.get("items")
        if raw_items is None:
            raw_items = [payload]
        if not isinstance(raw_items, list) or not raw_items:
            raise ProviderError(
                HTTPStatus.BAD_REQUEST,
                "invalid_ack_payload",
                "provide either {channel, job} or a non-empty {items: [...]} list",
            )
        acked = 0
        now = self.clock()
        for entry in raw_items:
            if not isinstance(entry, Mapping):
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST, "invalid_ack_item", "each ack item must be an object"
                )
            channel = _from_hex(entry.get("channel"), expected_len=32, name="channel")
            job = _from_hex(entry.get("job"), expected_len=32, name="job")
            tx_hash = entry.get("tx_hash")
            if tx_hash is not None and not isinstance(tx_hash, str):
                raise ProviderError(
                    HTTPStatus.BAD_REQUEST, "invalid_tx_hash", "tx_hash must be a string"
                )
            if self.journal.ack_settled(channel, job, tx_hash=tx_hash, now=now):
                acked += 1
        return {"acknowledged": acked, "requested": len(raw_items)}


class ProviderServer(ThreadingHTTPServer):
    """Standalone multi-threaded HTTP server exposing the TIMP v1 provider API."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        service: ProviderService,
    ) -> None:
        self.service = service
        super().__init__(server_address, _ProviderRequestHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        display_host = "127.0.0.1" if host in ("", "0.0.0.0") else host
        return f"http://{display_host}:{port}"


class _ProviderRequestHandler(BaseHTTPRequestHandler):
    server: ProviderServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress noisy stderr logging by default; override or wrap if access logs desired.
        if os.environ.get("TIMP_HTTP_LOG"):
            super().log_message(format, *args)

    def _send_json(self, status: int, body: Mapping[str, Any]) -> None:
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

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
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_json", "request body must be valid JSON") from exc
        if not isinstance(parsed, dict):
            raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_json", "request body must be a JSON object")
        return parsed

    def _require_outbox_auth(self) -> None:
        expected = self.server.service.config.outbox_bearer_token
        if not expected:
            return
        header = self.headers.get("Authorization", "")
        prefix = "Bearer "
        if not header.startswith(prefix):
            raise ProviderError(HTTPStatus.UNAUTHORIZED, "unauthorized", "missing bearer token")
        provided = header[len(prefix) :]
        if not hmac.compare_digest(provided, expected):
            raise ProviderError(HTTPStatus.FORBIDDEN, "forbidden", "invalid bearer token")

    def _dispatch(self, fn: Callable[[], dict[str, Any]]) -> None:
        try:
            result = fn()
            self._send_json(HTTPStatus.OK, result)
        except ProviderError as exc:
            self._send_json(exc.status, {"error": exc.code, "message": exc.message})
        except Exception as exc:  # pragma: no cover - defensive fallback
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "internal_error", "message": str(exc)},
            )

    def do_GET(self) -> None:
        parsed = urllib_parse.urlsplit(self.path)
        params = urllib_parse.parse_qs(parsed.query)

        if parsed.path == "/healthz":
            self._dispatch(
                lambda: {
                    "status": "ok",
                    "meter": self.server.service.signer.address,
                    "model_id": self.server.service.config.model_id,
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

        if parsed.path == "/v1/outbox":
            def _outbox() -> dict[str, Any]:
                self._require_outbox_auth()
                limit_str = params.get("limit", ["100"])[0]
                try:
                    limit = int(limit_str)
                except ValueError as exc:
                    raise ProviderError(HTTPStatus.BAD_REQUEST, "invalid_limit", "limit must be an integer") from exc
                include_settled = params.get("include_settled", ["0"])[0].lower() in ("1", "true", "yes")
                return self.server.service.get_outbox(limit=limit, include_settled=include_settled)

            self._dispatch(_outbox)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "message": f"unknown path {parsed.path}"})

    def do_POST(self) -> None:
        parsed = urllib_parse.urlsplit(self.path)

        if parsed.path == "/v1/infer":
            self._dispatch(lambda: self.server.service.handle_infer(self._read_json()))
            return

        if parsed.path == "/v1/outbox/ack":
            def _ack() -> dict[str, Any]:
                self._require_outbox_auth()
                return self.server.service.ack_outbox(self._read_json())

            self._dispatch(_ack)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "message": f"unknown path {parsed.path}"})


# ---------------------------------------------------------------------------
# Environment-driven CLI Entrypoint (for container / dstack deployment)
# ---------------------------------------------------------------------------


def _build_service_from_env() -> ProviderService:
    model_id = os.environ.get("TIMP_MODEL_ID", "dev-deterministic-v1")
    signer_mode = os.environ.get("TIMP_SIGNER_MODE", "dev").lower()
    if signer_mode == "dstack":
        signer: MeterSigner = DstackTdxSigner(
            socket_path=os.environ.get("DSTACK_SOCKET"),
            key_path=os.environ.get("TIMP_DSTACK_KEY_PATH", "timp/v1/meter"),
            model_id=model_id,
            enable_gpu_attestation=os.environ.get("TIMP_ENABLE_GPU_ATTESTATION", "1") == "1",
        )
    elif signer_mode == "dev":
        priv_hex = os.environ.get("TIMP_DEV_METER_PRIVKEY")
        priv_bytes = bytes.fromhex(priv_hex[2:] if priv_hex.startswith("0x") else priv_hex) if priv_hex else None
        signer = LocalDevSigner(priv_bytes, model_id=model_id)
    else:
        raise ValueError(f"unsupported TIMP_SIGNER_MODE: {signer_mode}")

    rates_raw = os.environ.get("TIMP_RATES", "1000,250,3000,3000").split(",")
    if len(rates_raw) != 4:
        raise ValueError("TIMP_RATES must have 4 comma-separated uint32 values")
    rates = (int(rates_raw[0]), int(rates_raw[1]), int(rates_raw[2]), int(rates_raw[3]))

    config = ProviderConfig(
        provider_address=os.environ.get("TIMP_PROVIDER_ADDRESS", signer.address),
        chain_id=int(os.environ.get("TIMP_CHAIN_ID", "31337")),
        contract_address=os.environ.get(
            "TIMP_CONTRACT_ADDRESS", "0x0000000000000000000000000000000000000001"
        ),
        model_id=model_id,
        rates=rates,
        min_margin_seconds=int(os.environ.get("TIMP_MIN_MARGIN_SECONDS", "30")),
        outbox_bearer_token=os.environ.get("TIMP_OUTBOX_TOKEN") or None,
    )

    journal_path = os.environ.get("TIMP_JOURNAL_PATH", "/data/provider.db")
    journal = AdmissionJournal(journal_path)

    backend_kind = os.environ.get("TIMP_BACKEND", "dev").lower()
    if backend_kind == "openai":
        upstream_url = os.environ.get("TIMP_UPSTREAM_URL", "http://vllm:8000")
        backend: InferenceBackend = OpenAICompatBackend(
            upstream_url,
            upstream_model=os.environ.get("TIMP_UPSTREAM_MODEL") or model_id,
            api_key=os.environ.get("TIMP_UPSTREAM_API_KEY") or None,
            strict_usage=os.environ.get("TIMP_STRICT_USAGE", "0") == "1",
            send_cache_salt=os.environ.get("TIMP_SEND_CACHE_SALT", "0") == "1",
        )
    elif backend_kind == "dev":
        backend = DeterministicDevBackend(model_id=model_id)
    else:
        raise ValueError(f"unsupported TIMP_BACKEND: {backend_kind}")

    rpc_url = os.environ.get("TIMP_RPC_URL")
    if rpc_url:
        conf_env = os.environ.get("TIMP_CONFIRMATIONS")
        confirmations = int(conf_env) if conf_env else None
        verifier: ChannelVerifier = Web3ChannelVerifier(
            rpc_url, config.contract_address, confirmations=confirmations
        )
    else:
        verifier = StaticChannelVerifier()

    return ProviderService(
        config,
        signer=signer,
        journal=journal,
        backend=backend,
        verifier=verifier,
    )


def main() -> None:
    """Run the standalone TIMP v1 provider HTTP server."""
    host = os.environ.get("TIMP_HOST", "0.0.0.0")
    port = int(os.environ.get("TIMP_PORT", "8080"))
    service = _build_service_from_env()
    server = ProviderServer((host, port), service)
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
    "DeterministicDevBackend",
    "InferenceBackend",
    "InferenceRequest",
    "InferenceResult",
    "OpenAICompatBackend",
    "ProviderConfig",
    "ProviderError",
    "ProviderServer",
    "ProviderService",
    "StaticChannelVerifier",
    "Web3ChannelVerifier",
    "main",
]


if __name__ == "__main__":
    main()
