"""TIMP v1 settlement keeper: polls provider outboxes, batches claims, and closes expired channels."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
import argparse
import csv
from datetime import date, datetime, timezone
from decimal import Decimal
import difflib
from dataclasses import dataclass, field, is_dataclass, replace
from email.utils import parsedate_to_datetime
import errno
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]
import hashlib
import http.client
import importlib.util
import io
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import random
import re
import secrets
import signal
import ssl
import sys
import threading
import time
import traceback
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPHandler, HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_utils import keccak, to_checksum_address
from requests.exceptions import RequestException
from web3 import Web3
from web3.contract import Contract
from web3.exceptions import ContractLogicError, TimeExhausted, TransactionNotFound, Web3Exception
from web3.logs import DISCARD

from .alerts import REPEAT_SECONDS, Alerts, setting
from .recovery import DELIVERY_CHANNEL_ABI
from .wire import (
    AUTH_EOA_ONLY,
    MAX_PACKAGE,
    MIN_PACKAGE,
    MAX_BLOCK_AGE,
    PUBLIC_CHAIN_IDS,
    ClaimEnvelope,
    address_from_privkey,
    compute_charge,
    domain_separator,
    envelope_from_dict,
    envelope_to_dict,
    receipt_digest,
    recover_signer,
    verify_receipt,
    verify_voucher,
)

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
DEFAULT_MAX_BATCH = 8
MAX_ALLOWED_BATCH = 16
DEFAULT_DEADLINE_MARGIN_SEC = 30
DEFAULT_GAS_LIMIT = 6_000_000
DEFAULT_MAX_GAS_PER_CYCLE = 24_000_000
DEFAULT_MAX_GAS_PER_PROVIDER_PER_CYCLE = 12_000_000
DEFAULT_MAX_FEE_BUMPS = 3
DEFAULT_FEE_BUMP_FACTOR = 1.25
DEFAULT_TX_RECEIPT_TIMEOUT_SEC = 120.0
DEFAULT_UNCONFIRMED_INTENT_GRACE_SEC = 15.0
# Voucher lifetime: once a stuck tx is this old its batch can no longer be rebuilt or paid.
DEFAULT_STUCK_TX_REPLACE_SEC = 300.0
DEFAULT_FALLBACK_PRIORITY_FEE_WEI = 10_000_000  # 0.01 gwei
DEFAULT_MAX_FEE_PER_GAS_WEI = 10_000_000_000  # 10 gwei
DEFAULT_MAX_PRIORITY_FEE_PER_GAS_WEI = 500_000_000  # 0.5 gwei
MAX_RPC_RETRY_AFTER_SEC = 30.0
MAX_OUTBOX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_OUTBOX_PAGES = 50
DEFAULT_OUTBOX_PAGE_LIMIT = 32
DEFAULT_MAX_PAGES_PER_ORIGIN = 5
DEFAULT_MAX_BYTES_PER_ORIGIN = 4 * 1024 * 1024  # 4 MiB
DEFAULT_MAX_ROWS_PER_ORIGIN = 256
DEFAULT_MAX_POLL_SECONDS_PER_ORIGIN = 5.0
DEFAULT_MAX_CHANNEL_LOOKUPS_PER_ORIGIN = 32
DEFAULT_MAX_QUARANTINE_PER_ORIGIN = 1024
DEFAULT_QUARANTINE_TTL_SEC = 3600.0
DEFAULT_TRANSIENT_COOLDOWN_SEC = 5.0
MAX_QUARANTINE_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
_ADAPTIVE_PAGE_RECOVERY_CLEAN_PAGES = 3
_ADAPTIVE_PAGE_STEP_UP = 2
_MAX_SETTLED_COORDS_CACHE = 4096
_MAX_FIRST_SEEN_CACHE = 4096
# A job whose transaction reverted waits this long, five times longer after each further revert, at most an hour.
REVERT_BACKOFF_SEC = 60.0
MAX_REVERT_BACKOFF_SEC = 3_600.0
# A provider that says it drains gets its jobs settled at any price for this long, once in each period.
DRAINING_HONOUR_SEC = 1_800.0
DRAINING_PERIOD_SEC = 21_600.0
# A cycle that has not ended after this time hangs. A stuck transaction can hold a normal cycle for over 8 minutes.
CYCLE_STALL_SEC = 900.0
# A transaction without a receipt, whose jobs are paid all the same, is remembered this long: the node can lag,
# or another keeper paid them.
_UNMINED_BOOK_SEC = 3_600.0
# Acknowledgements: a request stays small enough for the provider to answer in time and in 65,536 bytes.
_ACK_ITEMS = 50
_ACK_REQUESTS = 4  # For each provider in one call; more jobs are told when its outbox lists them again.
MARKET_CHECK_INTERVAL_SEC = 60.0
MARKET_FIRST_CHECK_SEC = 60.0
MARKET_CHECK_SEC = 600.0  # One check of a machine, without NVIDIA.
PROBLEM_LOG_INTERVAL_SEC = 60.0
LISTING_CHECK_INTERVAL_SEC = 600.0
_MAX_WATCHED_JOBS = 256  # For each provider.
_MAX_PAID_CHECKS = 32  # For each provider in one cycle, and all of them end after the next number of seconds.
_MAX_PAID_CHECK_SEC = 5.0
DEFAULT_MIN_BATCH_SIZE = 1
DEFAULT_MAX_BATCH_WAIT_SECONDS = 0.0
# Longest hold when no wait is set. A job has at least an hour, so 15 minutes leave time for an outage.
DEFAULT_HOLD_SECONDS = 900.0
DEFAULT_DEADLINE_URGENCY_SECONDS = 300.0
DEFAULT_MIN_BATCH_VALUE_MICRO_USDC = 0
DEFAULT_MAX_BATCH_BYTES = 110_000
_ENTRY_KEYS = (
    "outbox_token", "market_policy", "measurements", "payee", "tls_spki_sha256", "allowed_identities",
    "min_job_micro_usdc", "max_gas_per_day",
)  # fmt: skip
DEFAULT_L1_CALLDATA_GAS_PER_BYTE = 16

logger = logging.getLogger(__name__)

INVALID_AUTHORIZATION_SELECTOR: bytes = keccak(text="InvalidAuthorization()")[:4]
INVALID_OR_PAID_JOB_SELECTOR: bytes = keccak(text="InvalidOrPaidJob()")[:4]

# M-13: State-dependent / reorg-sensitive reverts (`InvalidOrPaidJob`, `ChannelInactive`,
# `CapExceeded`) are excluded from permanent/deterministic quarantine and instead use a short
# 5s in-memory cooldown so chain reorgs cannot permanently strand valid claims.
_REORG_SENSITIVE_REVERT_NAMES: tuple[str, ...] = (
    "InvalidOrPaidJob",
    "ChannelInactive",
    "CapExceeded",
)

REORG_SENSITIVE_REVERT_SELECTORS: frozenset[bytes] = frozenset(
    keccak(text=f"{name}()")[:4] for name in _REORG_SENSITIVE_REVERT_NAMES
)

_DETERMINISTIC_REVERT_NAMES: tuple[str, ...] = (
    "InvalidClaimWindow",
    "InvalidAuthorization",
    "InvalidReceipt",
    "InvalidPackageSize",
    "InvalidDelivery",
)

# Deterministic BilateralChannel custom error selectors that will never succeed on retry.
DETERMINISTIC_REVERT_SELECTORS: frozenset[bytes] = frozenset(
    keccak(text=f"{name}()")[:4] for name in _DETERMINISTIC_REVERT_NAMES
)

_ACK_CONFIRMED_STATUSES: frozenset[str] = frozenset({"acknowledged", "settled"})


def _canonical_origin(url: str) -> str:
    """Return the canonical `(scheme, host, port)` origin string for `url`."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError(f"URL missing host: {url!r}")
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return f"{scheme}://{host}:{port}"


def _is_loopback_host(host: str | None) -> bool:
    """Return True if `host` is a loopback address (`localhost`, `127.0.0.1`, `::1`, etc.)."""
    if not host:
        return False
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _has_auth_header(headers: Mapping[str, str]) -> bool:
    """Return True if `headers` contains a non-empty bearer/auth credential header."""
    for key, val in headers.items():
        if key.strip().lower() in ("authorization", "proxy-authorization", "x-api-key"):
            if str(val).strip():
                return True
    return False


def _validate_authenticated_origin_transport(
    origin_url: str,
    headers: Mapping[str, str],
    *,
    allow_insecure_http: bool,
) -> None:
    """Reject plaintext HTTP with auth credentials for non-loopback hosts unless explicitly allowed."""
    if allow_insecure_http or not _has_auth_header(headers):
        return
    parsed = urlsplit(origin_url)
    if parsed.scheme.lower() == "http" and not _is_loopback_host(parsed.hostname):
        raise ValueError(
            f"refusing to send bearer/auth credentials over plaintext HTTP to non-loopback host "
            f"{origin_url!r}; use https:// or pass --allow-insecure-http"
        )


def _fsync_dir(directory: Path) -> None:
    """Fsync `directory` so renames and unlinks within it are durable across power loss."""
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    dir_fd = os.open(str(directory), flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


class _NoCrossOriginRedirectHandler(HTTPRedirectHandler):
    """Rejects all HTTP redirects immediately without reading/draining the redirect response body."""

    def __init__(
        self,
        *,
        authenticated: bool = False,
        allowed_origin: str = "",
        deadline: float | None = None,
    ) -> None:
        super().__init__()
        self._authenticated = authenticated
        self._allowed_origin = allowed_origin
        self._deadline = deadline

    @staticmethod
    def _reject_redirect(fp: Any) -> None:
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise URLError("redirects_disabled")

    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Request | None:
        self._reject_redirect(fp)
        return None

    def http_error_302(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        self._reject_redirect(fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_SafeRedirectHandler = _NoCrossOriginRedirectHandler


def _extract_cert_spki_sha256(cert_der: bytes) -> bytes:
    """Compute the SHA-256 digest of an X.509 certificate's SubjectPublicKeyInfo (DER)."""
    cert = x509.load_der_x509_certificate(cert_der)
    spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki_der).digest()


def _build_pinned_ssl_context() -> ssl.SSLContext:
    """Build a TLS >= 1.2 context for self-signed enclave HTTPS authenticated by SPKI pin."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _remaining_timeout(deadline: float | None, fallback: float | None) -> float | None:
    """Compute remaining socket timeout bounded by monotonic `deadline`, raising TimeoutError on expiry."""
    if deadline is None:
        return fallback
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("per-origin poll time budget exceeded")
    bounded = max(0.05, remaining)
    if fallback is not None:
        return min(fallback, bounded)
    return bounded


class _DeadlineRawSocketIO(io.RawIOBase):
    """Raw socket reader enforcing a hard monotonic wall-clock deadline on every `readinto()`."""

    def __init__(self, sock: Any, deadline: float) -> None:
        self._raw = sock.makefile("rb", buffering=0)
        self._sock = sock
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int | None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("per-origin poll time budget exceeded")
        if self._sock is not None and hasattr(self._sock, "settimeout"):
            try:
                self._sock.settimeout(max(0.05, remaining))
            except Exception:
                pass
        return self._raw.readinto(b)

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()


class _DeadlineHTTPResponse(http.client.HTTPResponse):
    """HTTPResponse whose status, headers, and body reads all obey a hard monotonic deadline."""

    def __init__(
        self,
        sock: Any,
        *args: Any,
        deadline: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(sock, *args, **kwargs)
        if deadline is not None and sock is not None:
            old_fp = self.fp
            self.fp = io.BufferedReader(_DeadlineRawSocketIO(sock, deadline))
            if old_fp is not None:
                try:
                    old_fp.close()
                except Exception:
                    pass


def _connect_within(conn: http.client.HTTPConnection, connect: Any, deadline: float) -> None:
    """Run `connect` with one time limit over the name lookup, at most 3 addresses, and the TLS handshake."""
    from .market import _GuardedDial

    # The owner names the providers, so private and loopback addresses stay allowed.
    dial = _GuardedDial(_remaining_timeout(deadline, None), allow_private=True)
    conn._create_connection = dial
    try:
        connect()
    finally:
        dial.close()


class _DeadlineHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection enforcing a hard monotonic wall-clock deadline across connect, send, and response."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        deadline: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, **kwargs)
        self._deadline = deadline

    def response_class(self, sock: Any, *args: Any, **kwargs: Any) -> http.client.HTTPResponse:
        return _DeadlineHTTPResponse(sock, *args, deadline=self._deadline, **kwargs)

    def connect(self) -> None:
        if self._deadline is None:
            super().connect()
        else:
            _connect_within(self, super().connect, self._deadline)
        if self._deadline is not None and self.sock is not None:
            self.sock.settimeout(_remaining_timeout(self._deadline, self.timeout))

    def send(self, data: Any) -> None:
        if self._deadline is not None and self.sock is not None:
            self.sock.settimeout(_remaining_timeout(self._deadline, self.timeout))
        super().send(data)

    def getresponse(self) -> http.client.HTTPResponse:
        if self._deadline is not None and self.sock is not None:
            self.sock.settimeout(_remaining_timeout(self._deadline, self.timeout))
        return super().getresponse()


class _DeadlineHTTPHandler(HTTPHandler):
    """urllib HTTPHandler enforcing a hard monotonic wall-clock deadline."""

    def __init__(self, *, deadline: float | None = None) -> None:
        super().__init__()
        self._deadline = deadline

    def http_open(self, req: Request) -> Any:
        return self.do_open(_DeadlineHTTPConnection, req, deadline=self._deadline)


class _TLSKeyChangedError(ssl.SSLError):
    """The provider shows another TLS key than the pinned one, as a market machine does after a restart."""


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection verifying peer certificate SPKI SHA-256 and enforcing a hard monotonic deadline."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        expected_spki_sha256: bytes | None = None,
        deadline: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, **kwargs)
        self._expected_spki_sha256 = expected_spki_sha256
        self._deadline = deadline

    def response_class(self, sock: Any, *args: Any, **kwargs: Any) -> http.client.HTTPResponse:
        return _DeadlineHTTPResponse(sock, *args, deadline=self._deadline, **kwargs)

    def connect(self) -> None:
        if self._deadline is None:
            super().connect()
        else:
            _connect_within(self, super().connect, self._deadline)
        if self._deadline is not None and self.sock is not None:
            self.sock.settimeout(_remaining_timeout(self._deadline, self.timeout))
        if self._expected_spki_sha256 is not None:
            if self.sock is None:
                raise ssl.SSLError("TLS connection failed to establish socket")
            peer_der = self.sock.getpeercert(binary_form=True)
            if not peer_der:
                self.close()
                raise ssl.SSLError("provider TLS peer did not present a certificate")
            peer_spki = _extract_cert_spki_sha256(peer_der)
            if not secrets.compare_digest(peer_spki, self._expected_spki_sha256):
                self.close()
                raise _TLSKeyChangedError("provider TLS certificate SPKI SHA-256 pin mismatch")

    def send(self, data: Any) -> None:
        if self._deadline is not None and self.sock is not None:
            self.sock.settimeout(_remaining_timeout(self._deadline, self.timeout))
        super().send(data)

    def getresponse(self) -> http.client.HTTPResponse:
        if self._deadline is not None and self.sock is not None:
            self.sock.settimeout(_remaining_timeout(self._deadline, self.timeout))
        return super().getresponse()


class _PinnedHTTPSHandler(HTTPSHandler):
    """urllib HTTPSHandler enforcing per-origin SPKI SHA-256 pins, optional SSLContext, and deadline."""

    def __init__(
        self,
        *,
        origin_tls_pins: Mapping[str, bytes] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        deadline: float | None = None,
    ) -> None:
        super().__init__(context=ssl_context)
        self._origin_tls_pins = dict(origin_tls_pins) if origin_tls_pins else {}
        self._custom_ssl_context = ssl_context
        self._deadline = deadline

    def https_open(self, req: Request) -> Any:
        origin = _canonical_origin(req.full_url)
        pin = self._origin_tls_pins.get(origin)
        if pin is not None:
            ctx = self._custom_ssl_context if self._custom_ssl_context is not None else _build_pinned_ssl_context()
            return self.do_open(
                _PinnedHTTPSConnection,
                req,
                context=ctx,
                expected_spki_sha256=pin,
                deadline=self._deadline,
            )
        ctx = self._custom_ssl_context if self._custom_ssl_context is not None else ssl.create_default_context()
        return self.do_open(
            _PinnedHTTPSConnection,
            req,
            context=ctx,
            expected_spki_sha256=None,
            deadline=self._deadline,
        )


class _ResponseTooLargeError(ValueError):
    """Raised when an HTTP response body exceeds its configured byte limit."""

    def __init__(self, message: str, *, bytes_read: int = 0) -> None:
        super().__init__(message)
        self.bytes_read = bytes_read


class PendingTxConflictError(RuntimeError):
    """Raised when a new tx with different calldata is attempted while a prior nonce is still pending."""


class KeeperTxPausedError(RuntimeError):
    """Raised when a pending nonce hits the lifetime fee-bump limit or absolute gas fee ceiling."""


class KeeperWalError(OSError):
    """Raised when durable transaction WAL persistence or cross-process locking fails."""


class _ReentrantTxLock:
    """Reentrant thread lock paired with an optional cross-process `fcntl.flock` WAL lock."""

    def __init__(self, get_state_path: Callable[[], Path | None]) -> None:
        self._rlock = threading.RLock()
        self._get_state_path = get_state_path
        self._depth = 0
        self._lock_fd: int | None = None

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        acquired = self._rlock.acquire(blocking, timeout)
        if not acquired:
            return False
        if self._depth == 0:
            state_path = self._get_state_path()
            if state_path is not None and fcntl is not None:
                lock_path = state_path.with_suffix(state_path.suffix + ".lock")
                fd: int | None = None
                try:
                    lock_path.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
                    flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
                    fcntl.flock(fd, flags)
                    self._lock_fd = fd
                except OSError as exc:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    self._rlock.release()
                    raise KeeperWalError(
                        f"failed to acquire tx WAL lock {lock_path}: {exc}"
                    ) from exc
                except BaseException:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    self._rlock.release()
                    raise
        self._depth += 1
        return True

    def release(self) -> None:
        if self._depth <= 0:
            raise RuntimeError("cannot release un-acquired lock")
        self._depth -= 1
        if self._depth == 0 and self._lock_fd is not None:
            fd = self._lock_fd
            self._lock_fd = None
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self._rlock.release()

    def __enter__(self) -> _ReentrantTxLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def _tx_hash_to_hex(tx_hash: bytes | bytearray | str) -> str:
    if isinstance(tx_hash, (bytes, bytearray)):
        return "0x" + bytes(tx_hash).hex()
    raw = str(tx_hash).strip()
    if raw.startswith(("0x", "0X")):
        return "0x" + raw[2:].lower()
    return "0x" + raw.lower()


def _tx_hash_to_bytes(tx_hash: bytes | bytearray | str) -> bytes:
    if isinstance(tx_hash, (bytes, bytearray)):
        return bytes(tx_hash)
    raw = str(tx_hash).strip()
    if raw.startswith(("0x", "0X")):
        raw = raw[2:]
    return bytes.fromhex(raw)


def _canonicalize_for_hash(value: Any, *, _depth: int = 0) -> Any:
    """Recursively convert arbitrary Python objects into JSON-serializable canonical structures."""
    if _depth > 8:
        return repr(value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    if isinstance(value, Mapping):
        return {
            str(k): _canonicalize_for_hash(v, _depth=_depth + 1)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_canonicalize_for_hash(v, _depth=_depth + 1) for v in value]
    if isinstance(value, (set, frozenset)):
        items = [_canonicalize_for_hash(v, _depth=_depth + 1) for v in value]
        return sorted(items, key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":")))
    if is_dataclass(value) and not isinstance(value, type):
        return {
            k: _canonicalize_for_hash(getattr(value, k), _depth=_depth + 1)
            for k in sorted(value.__dataclass_fields__.keys())
        }
    return repr(value)


def _extract_retry_after_seconds(exc: Exception, *, cap: float = MAX_RPC_RETRY_AFTER_SEC) -> float | None:
    """Extract and safely cap an HTTP `Retry-After` delay (seconds or HTTP-date) from `exc`."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        headers_candidates: list[Any] = []
        resp = getattr(cur, "response", None)
        if resp is not None:
            headers_candidates.append(getattr(resp, "headers", None))
        headers_candidates.append(getattr(cur, "headers", None))

        for hdrs in headers_candidates:
            if hdrs is None:
                continue
            raw_val: Any = None
            if hasattr(hdrs, "get"):
                raw_val = hdrs.get("Retry-After")
                if raw_val is None:
                    raw_val = hdrs.get("retry-after")
            if raw_val is None:
                continue
            text = str(raw_val).strip()
            if not text:
                continue
            try:
                sec = float(text)
            except ValueError:
                try:
                    dt = parsedate_to_datetime(text)
                    sec = dt.timestamp() - time.time()
                except Exception:
                    continue
            if sec < 0:
                return 0.0
            return min(float(cap), sec)

        cur = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)
    return None


def _rpc_retry_sleep_seconds(
    exc: Exception,
    base_delay: float,
    *,
    cap: float = MAX_RPC_RETRY_AFTER_SEC,
) -> float:
    """Return bounded retry sleep honoring capped `Retry-After` or jittered exponential backoff."""
    retry_after = _extract_retry_after_seconds(exc, cap=cap)
    if retry_after is not None:
        return min(float(cap), max(0.0, retry_after))
    jittered = float(base_delay) * random.uniform(0.8, 1.2)
    return min(float(cap), max(0.0, jittered))


def _is_invalid_or_paid_error(exc: Exception) -> bool:
    """Return True if `exc` carries the state-dependent `InvalidOrPaidJob()` revert."""
    data = getattr(exc, "data", None)
    if isinstance(data, (bytes, bytearray)) and len(data) >= 4:
        if bytes(data[:4]) == INVALID_OR_PAID_JOB_SELECTOR:
            return True
    elif isinstance(data, str):
        raw_hex = data[2:] if data.startswith(("0x", "0X")) else data
        if len(raw_hex) >= 8:
            try:
                if bytes.fromhex(raw_hex[:8]) == INVALID_OR_PAID_JOB_SELECTOR:
                    return True
            except ValueError:
                pass
    msg = str(exc)
    if "InvalidOrPaidJob" in msg or INVALID_OR_PAID_JOB_SELECTOR.hex() in msg.lower():
        return True
    return False


def _is_reorg_sensitive_error(exc: Exception) -> bool:
    """Return True if `exc` carries a state-dependent / reorg-sensitive revert."""
    data = getattr(exc, "data", None)
    if isinstance(data, (bytes, bytearray)) and len(data) >= 4:
        if bytes(data[:4]) in REORG_SENSITIVE_REVERT_SELECTORS:
            return True
    elif isinstance(data, str):
        raw_hex = data[2:] if data.startswith(("0x", "0X")) else data
        if len(raw_hex) >= 8:
            try:
                if bytes.fromhex(raw_hex[:8]) in REORG_SENSITIVE_REVERT_SELECTORS:
                    return True
            except ValueError:
                pass
    msg = str(exc)
    for name in _REORG_SENSITIVE_REVERT_NAMES:
        if name in msg:
            return True
    for sel in REORG_SENSITIVE_REVERT_SELECTORS:
        if sel.hex() in msg.lower():
            return True
    return False


def _is_deterministic_error(exc: Exception) -> bool:
    """Return True if `exc` carries a deterministic `BilateralChannel` custom error."""
    data = getattr(exc, "data", None)
    if isinstance(data, (bytes, bytearray)) and len(data) >= 4:
        if bytes(data[:4]) in DETERMINISTIC_REVERT_SELECTORS:
            return True
    elif isinstance(data, str):
        raw_hex = data[2:] if data.startswith(("0x", "0X")) else data
        if len(raw_hex) >= 8:
            try:
                if bytes.fromhex(raw_hex[:8]) in DETERMINISTIC_REVERT_SELECTORS:
                    return True
            except ValueError:
                pass
    msg = str(exc)
    for name in _DETERMINISTIC_REVERT_NAMES:
        if name in msg:
            return True
    for sel in DETERMINISTIC_REVERT_SELECTORS:
        if sel.hex() in msg.lower():
            return True
    return False


def _set_stream_timeout(stream: Any, timeout: float) -> None:
    """Best-effort update of underlying socket timeout on a urllib/http.client response."""
    candidates = [
        getattr(stream, "fp", None),
        getattr(getattr(stream, "fp", None), "raw", None),
        getattr(getattr(getattr(stream, "fp", None), "raw", None), "_sock", None),
    ]
    for obj in candidates:
        sock = getattr(obj, "_sock", obj)
        if sock is not None and hasattr(sock, "settimeout"):
            try:
                sock.settimeout(max(0.05, timeout))
                return
            except Exception:
                continue


def _read_bounded(stream: Any, max_bytes: int, *, deadline: float | None = None) -> bytes:
    """Read at most `max_bytes` from `stream`, enforcing an optional monotonic `deadline`."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = min(65_536, max_bytes + 1)
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("per-origin poll time budget exceeded while reading response")
            _set_stream_timeout(stream, remaining)
        to_read = min(chunk_size, (max_bytes + 1) - total)
        if to_read <= 0:
            raise _ResponseTooLargeError(
                f"HTTP response exceeded maximum allowed size ({max_bytes} bytes)",
                bytes_read=total,
            )
        chunk = stream.read(to_read)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise _ResponseTooLargeError(
                f"HTTP response exceeded maximum allowed size ({max_bytes} bytes)",
                bytes_read=total,
            )
        chunks.append(bytes(chunk))
    return b"".join(chunks)


def _envelope_fingerprint(env: ClaimEnvelope) -> str:
    raw = json.dumps(envelope_to_dict(env), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _estimate_entry_gas(env: ClaimEnvelope) -> int:
    """Conservative upper-bound gas estimate for a single `DeliveryChannel.Entry`.

    Per package byte: 16 calldata + 12 reserved by `settleMany` for later rows + 4 for memory.
    """
    return (
        280_000
        + len(env.encrypted) * 32
        + len(env.voucher_sig) * 16
        + len(env.witness_sig) * 16
    )


def _parse_hex_bytes32(value: Any) -> bytes:
    """Strictly parse an untrusted JSON 32-byte hex string (exact 64 hex chars, optional 0x)."""
    if not isinstance(value, str):
        raise ValueError(f"expected hex string for bytes32, got {type(value).__name__}")
    raw_hex = value[2:] if value.startswith(("0x", "0X")) else value
    if len(raw_hex) != 64:
        raise ValueError(f"expected 64 hex chars for bytes32, got {len(raw_hex)}")
    return bytes.fromhex(raw_hex)


def _normalize_bytes32(value: bytes | bytearray | str) -> bytes:
    if isinstance(value, str):
        return _parse_hex_bytes32(value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != 32:
            raise ValueError(f"expected 32 bytes, got {len(raw)}")
        return raw
    raise ValueError(f"expected bytes or hex string for bytes32, got {type(value).__name__}")


@dataclass(frozen=True)
class SettledJob:
    """A single job confirmed via a `Delivered` event."""

    channel: bytes
    job: bytes
    amount: int
    package_hash: bytes
    tx_hash: bytes
    provider_url: str | None = None


@dataclass(frozen=True)
class SkippedJob:
    """A job skipped either before submission or on-chain via `Skipped`."""

    channel: bytes
    job: bytes
    reason: str
    index: int | None = None
    tx_hash: bytes | None = None
    provider_url: str | None = None
    revert_data: bytes = b""


@dataclass(frozen=True)
class ClosedChannel:
    """Result of closing an expired channel on-chain."""

    channel: bytes
    returned: int
    tx_hash: bytes
    gas_used: int


@dataclass(frozen=True)
class PendingSettlement:
    """A mined settlement awaiting confirmation depth before final acknowledgement."""

    channel: bytes
    job: bytes
    tx_hash: bytes
    block_number: int
    block_hash: bytes
    provider_url: str


@dataclass(frozen=True)
class AckItemResult:
    """Typed per-item acknowledgement result parsed from `/v1/outbox/ack`."""

    channel: bytes
    job: bytes
    status: str


@dataclass(frozen=True)
class _ChannelSnapshot:
    """On-chain `BilateralChannel.Channel` snapshot used for local pre-verification."""

    provider: str
    meter: str
    reader: bytes
    deadline: int
    rates: tuple[int, int, int, int]
    auth_mode: int
    buyer: str
    deposited: int
    spent: int
    closed: bool


def _public_url(url: str) -> str:
    """The URL without user name, password, query and fragment."""
    parts = urlsplit(url)
    return parts._replace(netloc=parts.netloc.rpartition("@")[2], query="", fragment="").geturl()


def _gas_shares(urls: Sequence[str | None], gas: int) -> dict[str, int]:
    """Split the gas of one transaction between the providers of its jobs, rounding up."""
    counts: dict[str, int] = {}
    for url in urls:
        key = _CycleGasBudget.provider_key(url)
        counts[key] = counts.get(key, 0) + 1
    return {key: (gas * count + len(urls) - 1) // len(urls) for key, count in counts.items()}


class _DailyGas:
    """Gas used for each provider on the present UTC day, on disk so that a restart does not reset the limit."""

    def __init__(self, limit: int | None, path: Path | None) -> None:
        self.limit, self.path = limit, path
        self.limits: dict[str, int] = {}  # A provider's own limit replaces the global one.
        self.day, self.used = 0, {}
        self.counted: list[str] = []  # Transactions that are in the count, so that none is counted twice.
        self._unsaved = False
        self._load()

    def _load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.day, self.used = int(data["day"]), {str(k): int(v) for k, v in data["used"].items()}
            self.counted = [str(h) for h in data.get("counted", [])]
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            logger.warning("Starting the daily gas count anew: %s", type(exc).__name__)

    def limit_for(self, key: str) -> int | None:
        return self.limits.get(key, self.limit)

    def reload(self) -> None:
        """Take in what another process with this state file has counted."""
        if not self._unsaved:
            self._load()

    def spent(self, key: str) -> int:
        today = int(time.time() // 86_400)
        if self.day != today:
            self.day, self.used = today, {}
        return self.used.get(key, 0)

    def add(self, shares: Mapping[str, int], tx_hash: str | None = None) -> bool:
        """Count one transaction. False if the count is not on disk yet."""
        self.reload()
        if tx_hash is None or tx_hash not in self.counted:
            for key, gas in shares.items():
                self.used[key] = self.spent(key) + gas
            if tx_hash is not None:
                self.counted = [*self.counted, tx_hash][-1024:]  # Far more than can be open at one time.
            self._unsaved = True
        if self.path is not None and self._unsaved:
            try:
                temporary = self.path.with_name(self.path.name + ".new")
                with temporary.open("w", encoding="utf-8") as fh:
                    json.dump({"day": self.day, "used": self.used, "counted": self.counted}, fh)
                    fh.flush()
                    os.fsync(fh.fileno())
                temporary.replace(self.path)
            except OSError as exc:  # The transaction is already mined, so go on.
                logger.warning("Could not save the daily gas count: %s", type(exc).__name__)
                return False
        self._unsaved = False
        return True


class _CycleGasBudget:
    """Per-cycle and per-provider gas budget accounting."""

    def __init__(self, max_cycle_gas: int | None, max_provider_gas: int | None, daily: _DailyGas | None = None) -> None:
        self.daily = daily
        self.max_cycle_gas = max_cycle_gas
        self.max_provider_gas = max_provider_gas
        self.cycle_gas_used = 0
        self.provider_gas_used: dict[str, int] = {}

    @staticmethod
    def provider_key(url: str | None) -> str:
        if url is None:
            return ""
        try:
            return _canonical_origin(url)
        except ValueError:
            return url

    def can_afford_cycle(self, gas: int) -> bool:
        if self.max_cycle_gas is None:
            return True
        return self.cycle_gas_used + gas <= self.max_cycle_gas

    def can_afford_provider(self, url: str | None, gas: int) -> bool:
        key = self.provider_key(url)
        limit = None if self.daily is None else self.daily.limit_for(key)
        if limit is not None and self.daily.spent(key) + gas > limit:
            return False
        if self.max_provider_gas is None:
            return True
        return self.provider_gas_used.get(key, 0) + gas <= self.max_provider_gas

    def filter_affordable_providers(
        self,
        batch: Sequence[tuple[ClaimEnvelope, str | None]],
        gas: int,
    ) -> tuple[list[tuple[ClaimEnvelope, str | None]], list[tuple[ClaimEnvelope, str | None]]]:
        """Split `batch` into entries whose providers can afford their gas share vs over-budget entries."""
        if (self.max_provider_gas is None and self.daily is None) or not batch:
            return list(batch), []
        counts: dict[str, int] = {}
        for _, url in batch:
            k = self.provider_key(url)
            counts[k] = counts.get(k, 0) + 1
        total = len(batch)
        over_budget: set[str] = set()
        for k, cnt in counts.items():
            share = max(1, (gas * cnt + total - 1) // total)
            if not self.can_afford_provider(k or None, share):
                over_budget.add(k)
        if not over_budget:
            return list(batch), []
        kept: list[tuple[ClaimEnvelope, str | None]] = []
        deferred: list[tuple[ClaimEnvelope, str | None]] = []
        for entry in batch:
            if self.provider_key(entry[1]) in over_budget:
                deferred.append(entry)
            else:
                kept.append(entry)
        return kept, deferred

    def record(
        self, batch: Sequence[tuple[ClaimEnvelope, str | None]], gas_used: int, tx_hash: bytes | None = None
    ) -> None:
        self.cycle_gas_used += gas_used
        if not batch or gas_used <= 0:
            return
        shares = _gas_shares([url for _, url in batch], gas_used)
        for key, share in shares.items():
            self.provider_gas_used[key] = self.provider_gas_used.get(key, 0) + share
        if self.daily is not None:
            self.daily.add(shares, None if tx_hash is None else _tx_hash_to_hex(tx_hash))


@dataclass
class PendingTxIntent:
    """Durable in-flight transaction intent for same-nonce, same-calldata replacement."""

    chain_id: int
    sender: str
    nonce: int
    calldata_hash: str
    tx_hashes: list[str] = field(default_factory=list)
    max_fee: int = 0
    max_priority_fee: int = 0
    bump_count: int = 0
    broadcast_confirmed: bool = False
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": int(self.chain_id),
            "sender": str(self.sender),
            "nonce": int(self.nonce),
            "calldata_hash": str(self.calldata_hash),
            "tx_hashes": [_tx_hash_to_hex(h) for h in self.tx_hashes],
            "max_fee": int(self.max_fee),
            "max_priority_fee": int(self.max_priority_fee),
            "bump_count": int(self.bump_count),
            "broadcast_confirmed": bool(self.broadcast_confirmed),
            "created_at": float(self.created_at),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PendingTxIntent:
        raw_hashes = data.get("tx_hashes", [])
        if not isinstance(raw_hashes, list):
            raise ValueError("tx_hashes must be a list")
        raw_created_at = data.get("created_at")
        created_at = float(raw_created_at) if raw_created_at is not None else 0.0
        return cls(
            chain_id=int(data["chain_id"]),
            sender=str(data["sender"]),
            nonce=int(data["nonce"]),
            calldata_hash=str(data["calldata_hash"]),
            tx_hashes=[_tx_hash_to_hex(h) for h in raw_hashes if isinstance(h, str) and h],
            max_fee=int(data.get("max_fee", 0)),
            max_priority_fee=int(data.get("max_priority_fee", 0)),
            bump_count=int(data.get("bump_count", 0)),
            # Default True when loading legacy WAL files lacking this field so recovery stays fail-safe.
            broadcast_confirmed=bool(data.get("broadcast_confirmed", True)),
            created_at=created_at,
        )

    def __getitem__(self, index: int) -> Any:
        """Backward-compatible positional access `(nonce, last_tx_hash_bytes, max_fee, max_priority_fee)`."""
        if index == 0:
            return self.nonce
        if index == 1:
            return _tx_hash_to_bytes(self.tx_hashes[-1]) if self.tx_hashes else b""
        if index == 2:
            return self.max_fee
        if index == 3:
            return self.max_priority_fee
        raise IndexError(index)


@dataclass(frozen=True)
class KeeperConfig:
    """Batch-economics and profitability guardrails for `KeeperService`."""

    min_batch_size: int = DEFAULT_MIN_BATCH_SIZE
    max_batch_wait_seconds: float = DEFAULT_MAX_BATCH_WAIT_SECONDS
    deadline_urgency_seconds: float = DEFAULT_DEADLINE_URGENCY_SECONDS
    max_gas_cost_wei: int | None = None
    min_batch_value_micro_usdc: int = DEFAULT_MIN_BATCH_VALUE_MICRO_USDC
    eth_usd_price: float | None = None
    max_gas_to_value_ratio: float | None = None
    max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES
    l1_data_fee_per_byte_wei: int | None = None

    def __post_init__(self) -> None:
        if (
            isinstance(self.min_batch_size, bool)
            or not isinstance(self.min_batch_size, int)
            or self.min_batch_size < 1
        ):
            raise ValueError("min_batch_size must be an integer >= 1")
        if (
            isinstance(self.max_batch_wait_seconds, bool)
            or not isinstance(self.max_batch_wait_seconds, (int, float))
            or not math.isfinite(self.max_batch_wait_seconds)
            or self.max_batch_wait_seconds < 0
        ):
            raise ValueError("max_batch_wait_seconds must be a finite number >= 0")
        object.__setattr__(self, "max_batch_wait_seconds", float(self.max_batch_wait_seconds))
        if (
            isinstance(self.deadline_urgency_seconds, bool)
            or not isinstance(self.deadline_urgency_seconds, (int, float))
            or not math.isfinite(self.deadline_urgency_seconds)
            or self.deadline_urgency_seconds < 0
        ):
            raise ValueError("deadline_urgency_seconds must be a finite number >= 0")
        object.__setattr__(self, "deadline_urgency_seconds", float(self.deadline_urgency_seconds))
        if self.max_gas_cost_wei is not None and (
            isinstance(self.max_gas_cost_wei, bool)
            or not isinstance(self.max_gas_cost_wei, int)
            or self.max_gas_cost_wei <= 0
        ):
            raise ValueError("max_gas_cost_wei must be None or a positive integer")
        if (
            isinstance(self.min_batch_value_micro_usdc, bool)
            or not isinstance(self.min_batch_value_micro_usdc, int)
            or self.min_batch_value_micro_usdc < 0
        ):
            raise ValueError("min_batch_value_micro_usdc must be a non-negative integer")
        if self.eth_usd_price is not None:
            if (
                isinstance(self.eth_usd_price, bool)
                or not isinstance(self.eth_usd_price, (int, float))
                or not math.isfinite(self.eth_usd_price)
                or self.eth_usd_price <= 0
            ):
                raise ValueError("eth_usd_price must be None or a positive finite number")
            object.__setattr__(self, "eth_usd_price", float(self.eth_usd_price))
        if self.max_gas_to_value_ratio is not None:
            if (
                isinstance(self.max_gas_to_value_ratio, bool)
                or not isinstance(self.max_gas_to_value_ratio, (int, float))
                or not math.isfinite(self.max_gas_to_value_ratio)
                or self.max_gas_to_value_ratio <= 0
            ):
                raise ValueError("max_gas_to_value_ratio must be None or a positive finite number")
            object.__setattr__(self, "max_gas_to_value_ratio", float(self.max_gas_to_value_ratio))
        if (
            isinstance(self.max_batch_bytes, bool)
            or not isinstance(self.max_batch_bytes, int)
            or self.max_batch_bytes <= 0
        ):
            raise ValueError("max_batch_bytes must be a positive integer")
        if self.l1_data_fee_per_byte_wei is not None and (
            isinstance(self.l1_data_fee_per_byte_wei, bool)
            or not isinstance(self.l1_data_fee_per_byte_wei, int)
            or self.l1_data_fee_per_byte_wei < 0
        ):
            raise ValueError("l1_data_fee_per_byte_wei must be None or a non-negative integer")


@dataclass(frozen=True)
class ProvidersConfig:
    """The providers that a keeper serves. All maps are keyed by provider URL."""

    urls: list[str]
    auth_headers: Mapping[str, Mapping[str, str]] = field(repr=False)
    tls_pins: Mapping[str, str | bytes]
    identities: Mapping[str, Iterable[tuple[str, str]]]
    # Policy file or measurements, the file's hash, and payee, instead of a pin and identities.
    market: Mapping[str, tuple[Path | dict[str, Any], str, str]]
    # For each URL: the smallest charge that is settled, and the provider's own daily gas limit.
    limits: Mapping[str, tuple[int, int | None]] = field(default_factory=dict)


@dataclass
class _MarketOrigin:
    """A provider whose keys come from its attestation. `terms` is a result that is not applied yet."""

    url: str
    policy: Path | dict[str, Any]  # A market policy file, or the five pinned measurements of one deployment.
    policy_hash: str
    payee: str
    stale: bool = True
    checked_at: float = -math.inf
    thread: threading.Thread | None = None
    terms: Any = None
    verified: Any = None  # The terms that are applied.
    error: str = "the check has not finished"

    @property
    def settings(self) -> tuple[str, Path | dict[str, Any], str]:
        return self.url, self.policy, self.payee


@dataclass
class SettlementReport:
    """Structured summary of one keeper settlement cycle."""

    tx_hashes: list[bytes] = field(default_factory=list)
    delivered: list[SettledJob] = field(default_factory=list)
    skipped: list[SkippedJob] = field(default_factory=list)
    already_paid: list[tuple[bytes, bytes]] = field(default_factory=list)
    node_errors: int = 0  # Jobs that were left out because the node did not answer for them.
    expired_filtered: list[tuple[bytes, bytes]] = field(default_factory=list)
    acknowledged: list[tuple[bytes, bytes]] = field(default_factory=list)
    provider_errors: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    malformed_rows: int = 0
    gas_used: int = 0
    deferred_count: int = 0
    deferred_reasons: dict[str, int] = field(default_factory=dict)
    held: set[tuple[bytes, bytes]] = field(default_factory=set)
    # For each origin, the end of the authorization of every job in its outbox. Not verified.
    deadlines: dict[str, dict[tuple[bytes, bytes], int]] = field(default_factory=dict)
    chain_time: int | None = None
    polled: set[str] = field(default_factory=set)  # The URLs that answered.
    refused: list[tuple[bytes, bytes]] = field(default_factory=list)  # Charges below the provider's minimum.

    @property
    def settled_count(self) -> int:
        return len(self.delivered)

    @property
    def skipped_count(self) -> int:
        return len(self.skipped)

    @property
    def total_amount(self) -> int:
        return sum(item.amount for item in self.delivered)


KeeperCycleReport = SettlementReport


class KeeperService:
    """Relayer/keeper that drains provider outboxes into `DeliveryChannel`."""

    def __init__(
        self,
        w3: Web3,
        contract: Contract,
        *,
        sender: str | None = None,
        private_key: bytes | str | None = None,
        provider_urls: Sequence[str] = (),
        max_batch: int = DEFAULT_MAX_BATCH,
        deadline_margin_sec: int = DEFAULT_DEADLINE_MARGIN_SEC,
        http_timeout: float = 10.0,
        gas_limit: int = DEFAULT_GAS_LIMIT,
        max_gas_per_cycle: int | None = DEFAULT_MAX_GAS_PER_CYCLE,
        max_gas_per_provider_per_cycle: int | None = DEFAULT_MAX_GAS_PER_PROVIDER_PER_CYCLE,
        max_gas_per_provider_per_day: int | None = None,
        origin_auth_headers: Mapping[str, Mapping[str, str]] | None = None,
        auth_headers: Mapping[str, str] | None = None,
        allowed_identities_by_origin: Mapping[str, Iterable[tuple[str, str]]] | None = None,
        allow_any_origin_identity: bool = False,
        origin_tls_pins: Mapping[str, str | bytes] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        outbox_page_limit: int = DEFAULT_OUTBOX_PAGE_LIMIT,
        max_pages_per_origin: int = DEFAULT_MAX_PAGES_PER_ORIGIN,
        max_bytes_per_origin: int = DEFAULT_MAX_BYTES_PER_ORIGIN,
        max_rows_per_origin: int = DEFAULT_MAX_ROWS_PER_ORIGIN,
        max_poll_time_per_origin: float = DEFAULT_MAX_POLL_SECONDS_PER_ORIGIN,
        max_channel_lookups_per_origin: int = DEFAULT_MAX_CHANNEL_LOOKUPS_PER_ORIGIN,
        confirmations: int | None = None,
        quarantine_path: str | Path | None = None,
        tx_state_path: str | Path | None = None,
        max_transient_retries: int = 3,
        max_quarantine_per_origin: int = DEFAULT_MAX_QUARANTINE_PER_ORIGIN,
        quarantine_ttl_sec: float = DEFAULT_QUARANTINE_TTL_SEC,
        max_fee_bumps: int = DEFAULT_MAX_FEE_BUMPS,
        tx_receipt_timeout_sec: float = DEFAULT_TX_RECEIPT_TIMEOUT_SEC,
        unconfirmed_intent_grace_sec: float = DEFAULT_UNCONFIRMED_INTENT_GRACE_SEC,
        stuck_tx_replace_sec: float = DEFAULT_STUCK_TX_REPLACE_SEC,
        max_fee_per_gas_wei: int = DEFAULT_MAX_FEE_PER_GAS_WEI,
        max_priority_fee_per_gas_wei: int = DEFAULT_MAX_PRIORITY_FEE_PER_GAS_WEI,
        expected_chain_id: int | None = None,
        allow_insecure_http: bool = False,
        config: KeeperConfig | None = None,
        min_batch_size: int | None = None,
        max_batch_wait_seconds: float | None = None,
        deadline_urgency_seconds: float | None = None,
        max_gas_cost_wei: int | None = None,
        min_batch_value_micro_usdc: int | None = None,
        eth_usd_price: float | None = None,
        max_gas_to_value_ratio: float | None = None,
        max_batch_bytes: int | None = None,
        l1_data_fee_per_byte_wei: int | None = None,
        market_origins: Mapping[str, tuple[Path | dict[str, Any], str, str]] | None = None,
        providers_config_path: str | Path | None = None,
        ledger: bool = True,
    ) -> None:
        if not (1 <= max_batch <= MAX_ALLOWED_BATCH):
            raise ValueError(f"max_batch must be in [1, {MAX_ALLOWED_BATCH}]")
        if deadline_margin_sec < 0:
            raise ValueError("deadline_margin_sec must be non-negative")
        if confirmations is not None and (isinstance(confirmations, bool) or confirmations < 0):
            raise ValueError("confirmations must be None or a non-negative integer")
        if max_transient_retries < 1:
            raise ValueError("max_transient_retries must be >= 1")
        if max_quarantine_per_origin < 1:
            raise ValueError("max_quarantine_per_origin must be >= 1")
        if quarantine_ttl_sec <= 0:
            raise ValueError("quarantine_ttl_sec must be positive")
        if max_fee_bumps < 0:
            raise ValueError("max_fee_bumps must be non-negative")
        if tx_receipt_timeout_sec <= 0:
            raise ValueError("tx_receipt_timeout_sec must be positive")
        if unconfirmed_intent_grace_sec < 0:
            raise ValueError("unconfirmed_intent_grace_sec must be non-negative")
        if stuck_tx_replace_sec < 0:
            raise ValueError("stuck_tx_replace_sec must be non-negative")
        self.stuck_tx_replace_sec = float(stuck_tx_replace_sec)
        if isinstance(max_fee_per_gas_wei, bool) or max_fee_per_gas_wei <= 0:
            raise ValueError("max_fee_per_gas_wei must be a positive integer")
        if isinstance(max_priority_fee_per_gas_wei, bool) or max_priority_fee_per_gas_wei <= 0:
            raise ValueError("max_priority_fee_per_gas_wei must be a positive integer")
        if max_priority_fee_per_gas_wei > max_fee_per_gas_wei:
            raise ValueError("max_priority_fee_per_gas_wei must not exceed max_fee_per_gas_wei")
        if max_gas_per_cycle is not None and (isinstance(max_gas_per_cycle, bool) or max_gas_per_cycle <= 0):
            raise ValueError("max_gas_per_cycle must be None or a positive integer")
        if max_gas_per_provider_per_cycle is not None and (
            isinstance(max_gas_per_provider_per_cycle, bool) or max_gas_per_provider_per_cycle <= 0
        ):
            raise ValueError("max_gas_per_provider_per_cycle must be None or a positive integer")
        if max_gas_per_provider_per_day is not None and max_gas_per_provider_per_day <= 0:
            raise ValueError("max_gas_per_provider_per_day must be None or a positive integer")
        if outbox_page_limit < 1 or outbox_page_limit > 1000:
            raise ValueError("outbox_page_limit must be in [1, 1000]")
        if max_pages_per_origin < 1 or max_pages_per_origin > MAX_OUTBOX_PAGES:
            raise ValueError(f"max_pages_per_origin must be in [1, {MAX_OUTBOX_PAGES}]")
        if max_bytes_per_origin < 1 or max_bytes_per_origin > MAX_OUTBOX_RESPONSE_BYTES:
            raise ValueError(f"max_bytes_per_origin must be in [1, {MAX_OUTBOX_RESPONSE_BYTES}]")
        if max_rows_per_origin < 1:
            raise ValueError("max_rows_per_origin must be >= 1")
        if max_poll_time_per_origin <= 0:
            raise ValueError("max_poll_time_per_origin must be positive")
        if max_channel_lookups_per_origin < 1:
            raise ValueError("max_channel_lookups_per_origin must be >= 1")
        if expected_chain_id is not None and (
            isinstance(expected_chain_id, bool) or expected_chain_id <= 0
        ):
            raise ValueError("expected_chain_id must be None or a positive integer")
        if origin_auth_headers is not None and auth_headers:
            raise ValueError("pass either origin_auth_headers or single-provider auth_headers, not both")

        base_cfg = config if config is not None else KeeperConfig()
        self.config = KeeperConfig(
            min_batch_size=(
                base_cfg.min_batch_size if min_batch_size is None else min_batch_size
            ),
            max_batch_wait_seconds=(
                base_cfg.max_batch_wait_seconds
                if max_batch_wait_seconds is None
                else max_batch_wait_seconds
            ),
            deadline_urgency_seconds=(
                base_cfg.deadline_urgency_seconds
                if deadline_urgency_seconds is None
                else deadline_urgency_seconds
            ),
            max_gas_cost_wei=(
                base_cfg.max_gas_cost_wei if max_gas_cost_wei is None else max_gas_cost_wei
            ),
            min_batch_value_micro_usdc=(
                base_cfg.min_batch_value_micro_usdc
                if min_batch_value_micro_usdc is None
                else min_batch_value_micro_usdc
            ),
            eth_usd_price=(
                base_cfg.eth_usd_price if eth_usd_price is None else eth_usd_price
            ),
            max_gas_to_value_ratio=(
                base_cfg.max_gas_to_value_ratio
                if max_gas_to_value_ratio is None
                else max_gas_to_value_ratio
            ),
            max_batch_bytes=(
                base_cfg.max_batch_bytes if max_batch_bytes is None else max_batch_bytes
            ),
            l1_data_fee_per_byte_wei=(
                base_cfg.l1_data_fee_per_byte_wei
                if l1_data_fee_per_byte_wei is None
                else l1_data_fee_per_byte_wei
            ),
        )
        if self.config.min_batch_size > max_batch:
            raise ValueError("min_batch_size must not exceed max_batch")
        has_deferral_guard = (
            self.config.min_batch_size > 1
            or self.config.min_batch_value_micro_usdc > 0
            or self.config.max_gas_cost_wei is not None
            or self.config.max_gas_to_value_ratio is not None
        )
        if has_deferral_guard and self.config.deadline_urgency_seconds <= deadline_margin_sec:
            raise ValueError(
                "deadline_urgency_seconds must be strictly greater than deadline_margin_sec "
                "when batch deferral or profitability guards are enabled"
            )
        self.min_batch_size = self.config.min_batch_size
        self.max_batch_wait_seconds = self.config.max_batch_wait_seconds
        self.deadline_urgency_seconds = self.config.deadline_urgency_seconds
        self.max_gas_cost_wei = self.config.max_gas_cost_wei
        self.min_batch_value_micro_usdc = self.config.min_batch_value_micro_usdc
        self.eth_usd_price = self.config.eth_usd_price
        self.max_gas_to_value_ratio = self.config.max_gas_to_value_ratio
        self.max_batch_bytes = self.config.max_batch_bytes
        self.l1_data_fee_per_byte_wei = self.config.l1_data_fee_per_byte_wei

        self.w3 = w3
        self.contract = contract
        self.max_batch = max_batch
        self.deadline_margin_sec = deadline_margin_sec
        self.http_timeout = http_timeout
        self.gas_limit = gas_limit
        self.max_gas_per_cycle = max_gas_per_cycle
        self.max_gas_per_provider_per_cycle = max_gas_per_provider_per_cycle
        self.outbox_page_limit = outbox_page_limit
        self.max_pages_per_origin = max_pages_per_origin
        self.max_bytes_per_origin = max_bytes_per_origin
        self.max_rows_per_origin = max_rows_per_origin
        self.max_poll_time_per_origin = max_poll_time_per_origin
        self.max_channel_lookups_per_origin = max_channel_lookups_per_origin

        self.allow_insecure_http: bool = bool(allow_insecure_http)
        self.allow_any_origin_identity: bool = bool(allow_any_origin_identity)
        self.ssl_context = ssl_context

        self.confirmations = confirmations
        self.max_transient_retries = max_transient_retries
        self.max_quarantine_per_origin = max_quarantine_per_origin
        self.quarantine_ttl_sec = float(quarantine_ttl_sec)
        self.max_fee_bumps = int(max_fee_bumps)
        self.tx_receipt_timeout_sec = float(tx_receipt_timeout_sec)
        self.unconfirmed_intent_grace_sec = float(unconfirmed_intent_grace_sec)
        self.max_fee_per_gas_wei = int(max_fee_per_gas_wei)
        self.max_priority_fee_per_gas_wei = int(max_priority_fee_per_gas_wei)
        self.transient_cooldown_sec = DEFAULT_TRANSIENT_COOLDOWN_SEC
        self._quarantine_path = Path(quarantine_path) if quarantine_path is not None else None
        if tx_state_path is not None:
            self._tx_state_path: Path | None = Path(tx_state_path)
        elif self._quarantine_path is not None:
            self._tx_state_path = self._quarantine_path.with_name(
                f"{self._quarantine_path.name}.tx_state.json"
            )
        else:
            self._tx_state_path = None
        state = self._tx_state_path
        # Gas is counted without a limit too: a provider can get its own limit while the keeper runs.
        self._daily_gas = _DailyGas(
            None if max_gas_per_provider_per_day is None else int(max_gas_per_provider_per_day),
            None if state is None else state.with_name(state.name + ".gas.json"),
        )
        self._ledger_path = state.with_name(state.name + ".ledger.jsonl") if state is not None and ledger else None
        self._books: dict[str, dict[str, Any]] = {}  # Sent transactions that are not fully written down yet.
        self.books_problem = False  # The last try to write them down failed.
        self._next_jobs: list[dict[str, Any]] = []
        self._cycle_channels: dict[bytes, _ChannelSnapshot] = {}
        self._min_job: dict[str, int] = {}
        self._refused: dict[tuple[bytes, bytes], str] = {}  # Job -> origin.
        self.refused_total = 0
        self._said_nobody = False
        self._quarantine: dict[str, Any] = {}
        self._memory_quarantine: dict[str, dict[str, float]] = {}
        self._transient_cooldown: dict[str, dict[str, float]] = {}
        self._quarantine_dirty: bool = False
        self._defer_quarantine_flush: bool = False
        self._pending_acks: dict[tuple[bytes, bytes], PendingSettlement] = {}
        self._settled_coords: dict[tuple[bytes, bytes], tuple[bytes, int, bytes]] = {}
        self._claim_first_seen: dict[tuple[bytes, bytes], float] = {}
        self._draining_origins: set[str] = set()
        self._reported_errors: dict[str, tuple[str, float]] = {}
        self._reported_jobs: set[tuple[bytes, bytes, str]] = set()
        self._poll_cursors: dict[str, str | None] = {}
        self._deferred_page_offsets: dict[str, int] = {}
        self._origin_page_limits: dict[str, int] = {}
        self._origin_clean_pages: dict[str, int] = {}
        self._cached_domain_separator: bytes | None = None
        self._chain_id: int | None = None
        if expected_chain_id is not None:
            actual_chain_id = int(self.w3.eth.chain_id)
            if actual_chain_id != int(expected_chain_id):
                raise ValueError(
                    f"RPC chain_id mismatch: got {actual_chain_id}, expected {int(expected_chain_id)}"
                )
            self._chain_id = actual_chain_id
        self._tx_lock = _ReentrantTxLock(lambda: getattr(self, "_tx_state_path", None))
        self._inflight_tx: PendingTxIntent | None = None
        self._last_close_errors: dict[str, str] = {}
        self._load_quarantine()

        if auth_headers:
            distinct_origins = {_canonical_origin(u) for u in provider_urls}
            if len(distinct_origins) != 1:
                raise ValueError(
                    "auth_headers is only supported for a single provider origin; "
                    "use origin_auth_headers to scope credentials per origin"
                )
            origin_auth_headers = {next(iter(distinct_origins)): auth_headers}
        self.provider_urls: list[str] = []
        self.origin_auth_headers: dict[str, dict[str, str]] = {}
        self.allowed_identities_by_origin: dict[str, set[tuple[str, str]]] = {}
        self.origin_tls_pins: dict[str, str] = {}
        self._origin_tls_pin_bytes: dict[str, bytes] = {}
        self._market_origins: dict[str, _MarketOrigin] = {}
        self.set_providers(
            ProvidersConfig(
                list(provider_urls), origin_auth_headers or {}, origin_tls_pins or {},
                allowed_identities_by_origin or {}, market_origins or {},
            )
        )  # fmt: skip
        self.providers_config_path = Path(providers_config_path) if providers_config_path is not None else None
        self._providers_config_text: str | None = None
        self._providers_config_error: str | None = None
        self._first_cycle = True
        self.wait_for_every_check = False  # For one run, which cannot use a check that ends after it.
        self._cycles = 0

        self._private_key: bytes | None = None
        if private_key is not None:
            if isinstance(private_key, str):
                raw_hex = private_key[2:] if private_key.startswith(("0x", "0X")) else private_key
                self._private_key = bytes.fromhex(raw_hex)
            else:
                self._private_key = bytes(private_key)
            derived = address_from_privkey(self._private_key)
            if sender is not None and to_checksum_address(sender) != derived:
                raise ValueError("sender address does not match private_key")
            self.sender = derived
        elif sender is not None:
            self.sender = to_checksum_address(sender)
        elif w3.eth.accounts:
            self.sender = to_checksum_address(w3.eth.accounts[0])
        else:
            raise ValueError("either sender, private_key, or an unlocked w3 account is required")

        with self._get_tx_lock():
            self._load_tx_state()
        self._stop_event = threading.Event()
        self.watch: KeeperWatch | None = None

    # ------------------------------------------------------------------
    # Providers
    # ------------------------------------------------------------------

    def set_providers(self, config: ProvidersConfig) -> None:
        """Serve these providers from now on. Raises before it changes anything."""
        headers = {_canonical_origin(url): dict(value) for url, value in config.auth_headers.items()}
        for origin, value in headers.items():
            _validate_authenticated_origin_transport(origin, value, allow_insecure_http=self.allow_insecure_http)
        identities: dict[str, set[tuple[str, str]]] = {}
        for url, pairs in config.identities.items():
            identities.setdefault(_canonical_origin(url), set()).update(
                (to_checksum_address(payee).lower(), to_checksum_address(meter).lower()) for payee, meter in pairs
            )
        pins = {_canonical_origin(url): _normalize_bytes32(pin) for url, pin in config.tls_pins.items()}
        market: dict[str, _MarketOrigin] = {}
        for url, (policy, policy_hash, payee) in config.market.items():
            origin, item = _canonical_origin(url), _MarketOrigin(url, policy, policy_hash, payee)
            if origin in market or origin in pins or origin in identities:
                raise ValueError(f"{url!r} is listed twice, with different ways to verify it")
            known = self._market_origins.get(origin)
            # A machine that was verified keeps its keys, also when its version leaves the policy: it must still be paid.
            if known is not None and known.settings == item.settings and (
                known.policy_hash == policy_hash or not known.stale
            ):
                item = known if known.policy_hash == policy_hash else replace(known, policy_hash=policy_hash)
                if origin in self._origin_tls_pin_bytes:
                    pins[origin] = self._origin_tls_pin_bytes[origin]
                    identities[origin] = self.allowed_identities_by_origin[origin]
            market[origin] = item

        urls = [url.rstrip("/") for url in config.urls]
        served = {_canonical_origin(url) for url in urls}
        old = (self.origin_auth_headers, self._origin_tls_pin_bytes, self.allowed_identities_by_origin)
        for origin in {_canonical_origin(url) for url in self.provider_urls}:
            if any(before.get(origin) != after.get(origin) for before, after in zip(old, (headers, pins, identities))):
                self._forget_origin(origin)
        # A provider that comes back learns about these payments when its jobs are read again.
        self._pending_acks = {
            key: item
            for key, item in self._pending_acks.items()
            if not item.provider_url or _canonical_origin(item.provider_url) in served
        }
        self.provider_urls = urls
        self.origin_auth_headers = headers
        self.allowed_identities_by_origin = identities
        self._origin_tls_pin_bytes = pins
        self.origin_tls_pins = {origin: pin.hex() for origin, pin in pins.items()}
        self._market_origins = market
        limits = {_canonical_origin(url): value for url, value in config.limits.items()}
        self._min_job = {origin: minimum for origin, (minimum, _day) in limits.items() if minimum}
        self._daily_gas.limits = {origin: day for origin, (_minimum, day) in limits.items() if day is not None}

    def _forget_origin(self, origin: str) -> None:
        """Read the jobs of a provider from the start, and judge them anew."""
        self._memory_quarantine.pop(origin, None)
        for positions in (self._poll_cursors, self._deferred_page_offsets):
            for base in [base for base in positions if _canonical_origin(base) == origin]:
                del positions[base]

    def reload_providers(self) -> None:
        """Follow changes of the configuration file and its policies. Keep the earlier configuration while it is invalid."""
        if self.providers_config_path is None:
            return
        try:
            text = self.providers_config_path.read_text(encoding="utf-8")
            if text == self._providers_config_text and all(
                _file_hash(item.policy) == item.policy_hash
                for item in self._market_origins.values()
                if isinstance(item.policy, Path)
            ):
                return
            self.set_providers(_parse_providers_config(text, self.providers_config_path))
        except Exception as exc:
            if str(exc) != self._providers_config_error:
                logger.error("Keeping the earlier provider configuration: %s", exc)
            self._providers_config_error = str(exc)
            return
        if self._providers_config_text is not None:
            logger.info("Loaded the changed provider configuration: %d provider(s)", len(self.provider_urls))
        self._providers_config_text, self._providers_config_error = text, None

    def _check_market_origins(self, wait: float) -> None:
        """Verify machines that are new or show another TLS key. Slow ones do not hold up the others."""
        for item in self._market_origins.values():
            if item.stale and item.thread is None and time.monotonic() - item.checked_at >= MARKET_CHECK_INTERVAL_SEC:
                item.checked_at = time.monotonic()
                item.thread = threading.Thread(target=self._check_market_origin, args=(item,), daemon=True)
                item.thread.start()
        until = time.monotonic() + wait
        for origin, item in self._market_origins.items():
            if item.thread is None:
                continue
            item.thread.join(max(0.0, until - time.monotonic()))
            if item.thread.is_alive():
                continue
            item.thread = None
            if item.terms is None:
                logger.warning("Provider %s was not verified: %s", item.url, item.error)
                continue
            terms, item.terms, item.stale = item.terms, None, False
            item.verified = terms
            logger.info("Verified provider %s: meter %s", item.url, terms.meter)
            self._origin_tls_pin_bytes[origin] = _normalize_bytes32(terms.tls_spki)
            self.origin_tls_pins[origin] = self._origin_tls_pin_bytes[origin].hex()
            self.allowed_identities_by_origin.setdefault(origin, set()).add(
                (terms.provider.lower(), terms.meter.lower())
            )
            self._forget_origin(origin)

    def _longest_market_check(self) -> float:
        """How long the check of one machine can take at most. The checks run side by side."""
        from .gpu_verification import NVATTEST_SECONDS, NVIDIA_PROBE_SECONDS
        from .market import MarketPolicy

        gpus = 0
        for item in self._market_origins.values():
            if isinstance(item.policy, Path):
                try:
                    gpus = max(gpus, len(MarketPolicy.load(item.policy).gpus))
                except (OSError, ValueError):
                    pass  # The check of this machine fails at once.
        # nvattest runs once for each GPU profile at most. ponytail: the download from Intel has no limit of
        # its own here, so MARKET_CHECK_SEC allows for it together with the machine and the node.
        return MARKET_CHECK_SEC + gpus * (NVATTEST_SECONDS + 2 * NVIDIA_PROBE_SECONDS)

    def _check_market_origin(self, item: _MarketOrigin) -> None:
        from .market import MarketPolicy, epoch_nonces

        try:
            if not isinstance(item.policy, Path):
                item.terms = _check_pinned_machine(item.url, item.policy, item.payee)
                return
            policy = MarketPolicy.load(item.policy)
            try:
                chain_id, nonce = self._get_chain_id(), epoch_nonces(self.w3)[0]
            except Exception as exc:  # Only the type: the text can hold the RPC URL and its API key.
                raise RuntimeError(f"the blockchain node did not answer: {type(exc).__name__}") from None
            if (policy.chain_id, policy.contract) != (chain_id, self.contract.address):
                raise ValueError("the market policy is for another chain or payment contract")
            terms = policy.check_machine(item.url, nonce)
            if terms.provider != item.payee:
                raise ValueError(f"the machine pays {terms.provider}, not {item.payee}")
            item.terms = terms
        except Exception as exc:
            item.error = str(exc) or type(exc).__name__

    # ------------------------------------------------------------------
    # Quarantine & Confirmation Anchor Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _origin_key(url: str | None) -> str:
        if not url:
            return ""
        try:
            return _canonical_origin(url)
        except ValueError:
            return url

    def _quarantine_ttl(self) -> float:
        return float(getattr(self, "quarantine_ttl_sec", DEFAULT_QUARANTINE_TTL_SEC))

    def _transient_cooldown_ttl(self) -> float:
        return float(getattr(self, "transient_cooldown_sec", DEFAULT_TRANSIENT_COOLDOWN_SEC))

    def _max_quarantine_cap(self) -> int:
        return int(getattr(self, "max_quarantine_per_origin", DEFAULT_MAX_QUARANTINE_PER_ORIGIN))

    def _load_quarantine(self) -> None:
        qpath = getattr(self, "_quarantine_path", None)
        if qpath is None or not qpath.exists():
            return
        try:
            file_size = os.path.getsize(qpath)
        except OSError:
            self._quarantine = {}
            return
        if file_size > MAX_QUARANTINE_FILE_BYTES:
            logger.warning(
                "Quarantine file %s exceeds %d bytes (%d bytes); resetting to fresh bounded state",
                qpath,
                MAX_QUARANTINE_FILE_BYTES,
                file_size,
            )
            self._quarantine = {}
            self._quarantine_dirty = True
            self._flush_quarantine()
            return

        now_ts = time.time()
        ttl = self._quarantine_ttl()
        max_cap = self._max_quarantine_cap()
        loaded: dict[str, dict[str, Any]] = {}
        trimmed = False
        try:
            with open(qpath, "rb") as fh:
                raw_bytes = fh.read(MAX_QUARANTINE_FILE_BYTES + 1)
            if len(raw_bytes) > MAX_QUARANTINE_FILE_BYTES:
                logger.warning(
                    "Quarantine file %s grew past %d bytes during read; resetting to fresh bounded state",
                    qpath,
                    MAX_QUARANTINE_FILE_BYTES,
                )
                self._quarantine = {}
                self._quarantine_dirty = True
                self._flush_quarantine()
                return
            data = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(data, dict):
                for k, v in data.items():
                    key = str(k)
                    if isinstance(v, Mapping):
                        ts = float(v.get("ts", now_ts))
                        if now_ts - ts > ttl:
                            trimmed = True
                            continue
                        # M-13: Drop legacy persisted entries caused by reorg-sensitive reverts.
                        reason = str(v.get("reason", ""))
                        if reason and (
                            any(name in reason for name in _REORG_SENSITIVE_REVERT_NAMES)
                            or any(sel.hex() in reason.lower() for sel in REORG_SENSITIVE_REVERT_SELECTORS)
                        ):
                            trimmed = True
                            continue
                        entry: dict[str, Any] = {
                            "origin": str(v.get("origin", "")),
                            "ts": ts,
                            "count": int(v.get("count", getattr(self, "max_transient_retries", 3))),
                        }
                        if reason:
                            entry["reason"] = reason
                        loaded[key] = entry
                    elif isinstance(v, (int, float)) and not isinstance(v, bool):
                        loaded[key] = {
                            "origin": "",
                            "ts": now_ts,
                            "count": int(v),
                        }
                        trimmed = True
                    else:
                        trimmed = True
            else:
                trimmed = True
        except Exception:
            self._quarantine = {}
            return
        # Enforce per-origin cap on loaded entries (keep newest).
        by_origin: dict[str, list[tuple[float, str]]] = {}
        for key, rec in loaded.items():
            by_origin.setdefault(rec["origin"], []).append((float(rec["ts"]), key))
        for origin_entries in by_origin.values():
            if len(origin_entries) > max_cap:
                origin_entries.sort()
                for _ts, drop_key in origin_entries[: len(origin_entries) - max_cap]:
                    loaded.pop(drop_key, None)
                    trimmed = True
        self._quarantine = loaded
        if trimmed:
            self._quarantine_dirty = True
            self._flush_quarantine()

    def _save_quarantine(self) -> None:
        qpath = getattr(self, "_quarantine_path", None)
        if qpath is None:
            return
        qpath.parent.mkdir(parents=True, exist_ok=True)
        tmp = qpath.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._quarantine, sort_keys=True), encoding="utf-8")
        tmp.replace(qpath)

    def _flush_quarantine(self) -> None:
        if not getattr(self, "_quarantine_dirty", False):
            return
        self._prune_expired_quarantine()
        self._save_quarantine()
        self._quarantine_dirty = False

    def _prune_expired_quarantine(self, now_ts: float | None = None) -> None:
        now = time.time() if now_ts is None else now_ts
        ttl = self._quarantine_ttl()
        persisted = getattr(self, "_quarantine", None)
        if isinstance(persisted, dict):
            expired_keys = [
                k
                for k, v in persisted.items()
                if isinstance(v, Mapping) and (now - float(v.get("ts", now)) > ttl)
            ]
            for k in expired_keys:
                persisted.pop(k, None)
                self._quarantine_dirty = True
        mem = getattr(self, "_memory_quarantine", None)
        if isinstance(mem, dict):
            for origin_k, bucket in list(mem.items()):
                expired_mem = [k for k, ts in bucket.items() if now - ts > ttl]
                for k in expired_mem:
                    bucket.pop(k, None)
                if not bucket:
                    mem.pop(origin_k, None)
        cooldown_ttl = self._transient_cooldown_ttl()
        cooldown = getattr(self, "_transient_cooldown", None)
        if isinstance(cooldown, dict):
            for origin_k, bucket in list(cooldown.items()):
                expired_cd = [k for k, ts in bucket.items() if now - ts > cooldown_ttl]
                for k in expired_cd:
                    bucket.pop(k, None)
                if not bucket:
                    cooldown.pop(origin_k, None)

    def _quarantine_key(self, env: ClaimEnvelope) -> str:
        return f"{env.channel.hex()}:{env.receipt.job.hex()}:{_envelope_fingerprint(env)}"

    def is_quarantined(self, env: ClaimEnvelope, *, origin: str | None = None) -> bool:
        key = self._quarantine_key(env)
        now = time.time()
        ttl = self._quarantine_ttl()
        origin_k = self._origin_key(origin)

        reverted = self.__dict__.get("_reverted", {}).get((origin_k, env.channel, env.receipt.job))
        if reverted is not None and self._monotonic_now() < reverted[1]:
            return True

        # Check bounded in-memory pre-auth / local-validation quarantine first.
        mem = getattr(self, "_memory_quarantine", None)
        if isinstance(mem, dict):
            bucket = mem.get(origin_k)
            if bucket is not None and key in bucket:
                if now - bucket[key] <= ttl:
                    return True
                bucket.pop(key, None)

        # Check short-TTL in-memory state-dependent cooldown (e.g. InvalidOrPaidJob).
        cooldown = getattr(self, "_transient_cooldown", None)
        if isinstance(cooldown, dict):
            cd_ttl = self._transient_cooldown_ttl()
            cd_bucket = cooldown.get(origin_k)
            if cd_bucket is not None and key in cd_bucket:
                if now - cd_bucket[key] <= cd_ttl:
                    return True
                cd_bucket.pop(key, None)

        # Check persisted deterministic quarantine.
        persisted = getattr(self, "_quarantine", None)
        if isinstance(persisted, dict) and key in persisted:
            entry = persisted[key]
            threshold = getattr(self, "max_transient_retries", 3)
            if isinstance(entry, Mapping):
                ts = float(entry.get("ts", now))
                if now - ts > ttl:
                    persisted.pop(key, None)
                    self._quarantine_dirty = True
                    return False
                return int(entry.get("count", threshold)) >= threshold
            if isinstance(entry, (int, float)):
                return int(entry) >= threshold
        return False

    def _record_transient_cooldown(self, env: ClaimEnvelope, *, origin: str | None = None) -> None:
        """Record a short-TTL in-memory cooldown for state-dependent reverts (never persisted)."""
        cooldown = getattr(self, "_transient_cooldown", None)
        if cooldown is None:
            cooldown = {}
            self._transient_cooldown = cooldown
        origin_k = self._origin_key(origin)
        bucket = cooldown.setdefault(origin_k, {})
        now = time.time()
        cd_ttl = self._transient_cooldown_ttl()
        max_cap = self._max_quarantine_cap()
        key = self._quarantine_key(env)

        expired = [k for k, ts in bucket.items() if now - ts > cd_ttl]
        for k in expired:
            bucket.pop(k, None)

        bucket.pop(key, None)
        while len(bucket) >= max_cap:
            oldest_key = next(iter(bucket))
            bucket.pop(oldest_key, None)
        bucket[key] = now

    def _record_revert(self, env: ClaimEnvelope, *, origin: str | None = None) -> None:
        """Set a job aside whose mined transaction reverted, so that it cannot burn gas in every cycle.

        The cause can pass (a reorganization, or another settlement that got there first), so the job is tried
        again later and never dropped.
        """
        try:
            if self.contract.functions.paidJob(env.channel, env.receipt.job).call():
                return
        except Exception:
            pass
        reverted: dict[tuple[str, bytes, bytes], tuple[int, float]] = self.__dict__.setdefault("_reverted", {})
        key = (self._origin_key(origin), env.channel, env.receipt.job)
        count = reverted.pop(key, (0, 0.0))[0] + 1
        while len(reverted) >= _MAX_FIRST_SEEN_CACHE:
            reverted.pop(next(iter(reverted)))
        delay = min(MAX_REVERT_BACKOFF_SEC, REVERT_BACKOFF_SEC * 5 ** min(count - 1, 8))
        reverted[key] = (count, self._monotonic_now() + delay)

    def _record_local_invalid(self, env: ClaimEnvelope, *, origin: str | None = None) -> None:
        """Record a pre-auth / local-validation invalid envelope in bounded memory only (never disk)."""
        mem = getattr(self, "_memory_quarantine", None)
        if mem is None:
            mem = {}
            self._memory_quarantine = mem
        origin_k = self._origin_key(origin)
        bucket = mem.setdefault(origin_k, {})
        now = time.time()
        ttl = self._quarantine_ttl()
        max_cap = self._max_quarantine_cap()
        key = self._quarantine_key(env)

        # Evict expired entries in this origin's bucket first.
        expired = [k for k, ts in bucket.items() if now - ts > ttl]
        for k in expired:
            bucket.pop(k, None)

        bucket.pop(key, None)
        while len(bucket) >= max_cap:
            oldest_key = next(iter(bucket))
            bucket.pop(oldest_key, None)
        bucket[key] = now

    def _record_failure(
        self,
        env: ClaimEnvelope,
        *,
        deterministic: bool,
        origin: str | None = None,
        persist: bool = True,
    ) -> None:
        """Quarantine an envelope ONLY on confirmed deterministic failures; transient errors never quarantine."""
        if not deterministic:
            return
        if not persist:
            self._record_local_invalid(env, origin=origin)
            return

        persisted = getattr(self, "_quarantine", None)
        if persisted is None:
            persisted = {}
            self._quarantine = persisted
        origin_k = self._origin_key(origin)
        now = time.time()
        ttl = self._quarantine_ttl()
        max_cap = self._max_quarantine_cap()
        key = self._quarantine_key(env)

        # Prune expired entries and enforce per-origin cap (evicting oldest for this origin).
        same_origin: list[tuple[float, str]] = []
        for existing_k, existing_v in list(persisted.items()):
            if isinstance(existing_v, Mapping):
                ts = float(existing_v.get("ts", now))
                if now - ts > ttl:
                    persisted.pop(existing_k, None)
                    continue
                if existing_v.get("origin", "") == origin_k and existing_k != key:
                    same_origin.append((ts, existing_k))
            elif origin_k == "" and existing_k != key:
                same_origin.append((0.0, existing_k))

        if len(same_origin) >= max_cap:
            same_origin.sort()
            for _ts, drop_k in same_origin[: len(same_origin) - max_cap + 1]:
                persisted.pop(drop_k, None)

        persisted[key] = {
            "origin": origin_k,
            "ts": now,
            "count": getattr(self, "max_transient_retries", 3),
        }
        self._quarantine_dirty = True
        if not getattr(self, "_defer_quarantine_flush", False):
            self._flush_quarantine()

    def _remember_settled_coords(
        self,
        key: tuple[bytes, bytes],
        tx_hash: bytes,
        block_number: int,
        block_hash: bytes,
    ) -> None:
        coords = getattr(self, "_settled_coords", None)
        if coords is None:
            coords = {}
            self._settled_coords = coords
        coords.pop(key, None)
        while len(coords) >= _MAX_SETTLED_COORDS_CACHE:
            coords.pop(next(iter(coords)), None)
        coords[key] = (tx_hash, block_number, block_hash)

    def _known_settlement_ack_entry(
        self,
        ch: bytes,
        jb: bytes,
    ) -> tuple[bytes, bytes, bytes | None, int | None, bytes | None]:
        """Return actual receipt coordinates if known; never substitute the confirmation anchor."""
        key = (ch, jb)
        pending = getattr(self, "_pending_acks", {}).get(key)
        if pending is not None:
            return (ch, jb, pending.tx_hash, pending.block_number, pending.block_hash)
        coords = getattr(self, "_settled_coords", {}).get(key)
        if coords is not None:
            tx_h, blk_num, blk_hash = coords
            return (ch, jb, tx_h, blk_num, blk_hash)
        return (ch, jb, None, None, None)

    def _anchor_block(self) -> Any:
        """Fetch the configured finality anchor block (`"finalized"` or `head - confirmations`).

        Retries up to 3 times with capped `Retry-After` / jittered exponential backoff on
        transient RPC / HTTP 429 errors. Never silently downgrades `"finalized"` to
        0-confirmation `"latest"`, and refuses to treat genesis as an anchor when
        `head < confirmations`.
        """
        max_attempts = 3
        backoff = 0.25
        last_exc: Exception | None = None
        for attempt in range(max_attempts):
            try:
                if self.confirmations is None:
                    return self.w3.eth.get_block("finalized")
                head = int(self.w3.eth.block_number)
                if head < self.confirmations:
                    raise RuntimeError("chain_depth_below_confirmations")
                target = head - self.confirmations
                return self.w3.eth.get_block(target)
            except RuntimeError as exc:
                if str(exc) == "chain_depth_below_confirmations":
                    raise
                last_exc = exc
                if attempt + 1 < max_attempts:
                    logger.warning(
                        "Anchor block fetch failed (attempt %d/%d, confirmations=%r): %s",
                        attempt + 1,
                        max_attempts,
                        self.confirmations,
                        exc,
                    )
                    time.sleep(_rpc_retry_sleep_seconds(exc, backoff * (2**attempt)))
            except Exception as exc:
                last_exc = exc
                if attempt + 1 < max_attempts:
                    logger.warning(
                        "Anchor block fetch failed (attempt %d/%d, confirmations=%r): %s",
                        attempt + 1,
                        max_attempts,
                        self.confirmations,
                        exc,
                    )
                    time.sleep(_rpc_retry_sleep_seconds(exc, backoff * (2**attempt)))
        assert last_exc is not None
        raise last_exc

    def _paid_at_anchor(self, env: ClaimEnvelope, anchor_num: int | None = None) -> bool:
        """Whether the payment is final. A node that cannot read that block has no final payment to show."""
        try:
            if anchor_num is None:
                anchor_num = int(self._anchor_block()["number"])
            if anchor_num < 0:  # No final block is known. web3 would read -1 as the latest one.
                return False
            call = self.contract.functions.paidJob(env.channel, env.receipt.job)
            return bool(call.call(block_identifier=anchor_num))
        except Exception as exc:
            logger.debug("Could not read the final payment state: %s", type(exc).__name__)
            return False

    # ------------------------------------------------------------------
    # Books: what a sent transaction still has to be written down
    # ------------------------------------------------------------------
    #
    # The order of the writes to disk. A restart after any of them repeats only what is missing:
    #   1. state file: the intent, and the book with its jobs and transaction hash. Before the send.
    #   2. state file: the send is confirmed.
    #   3. gas file: the gas, together with the transaction hash. As soon as there is a receipt.
    #   4. ledger: one line for each job. When the block has the confirmation depth, before the acknowledgement.
    #   5. state file: the book is removed. Only after 3 and 4.

    def _receipt_of(self, tx_hash: str, known: Any) -> tuple[Any, bool]:
        """The receipt, and whether the node said that there is none."""
        raw = _tx_hash_to_bytes(tx_hash)
        if known is not None and bytes(known["transactionHash"]) == raw:
            return known, False
        get_receipt = getattr(self.w3.eth, "get_transaction_receipt", None)
        if get_receipt is None:
            return None, False
        try:
            receipt = get_receipt(raw)
        except TransactionNotFound:
            return None, True
        except Exception:
            return None, False
        return receipt, receipt is None

    def _settle_books(self, known: Any = None, *, jobs: Sequence[Sequence[Any]] | None = None) -> bool:
        """Resolve the saved transaction, count its gas and write its ledger lines. Sends nothing.

        With `known`, only for the transaction of this receipt; with `jobs`, only for the transactions that pay
        one of them; otherwise for all, once in a cycle. False if a line could not be written: then no
        acknowledgement may go out, and the next cycle tries again.
        """
        try:
            return self._write_books(known, jobs)
        except Exception as exc:  # The lock or the state file. Only the type: the text can hold the RPC URL.
            logger.error("Could not write down the transactions: %s", type(exc).__name__)
            self.books_problem = True
            return False

    def _write_books(self, known: Any, jobs: Sequence[Sequence[Any]] | None) -> bool:
        if known is None and jobs is None:
            self.books_problem = False
        with self._get_tx_lock():
            self._load_tx_state()
            intent, books = getattr(self, "_inflight_tx", None), dict(getattr(self, "_books", {}))
            if not isinstance(intent, PendingTxIntent) and not books:
                return True
            selected = list(books)
            if known is not None:
                sent = _tx_hash_to_hex(bytes(known["transactionHash"]))
                selected = [key for key in selected if sent in books[key]["tx_hashes"]]
            elif jobs is not None:
                wanted = {("0x" + item[0].hex(), "0x" + item[1].hex()) for item in jobs}
                selected = [k for k in selected if any((j["channel"], j["job"]) in wanted for j in books[k]["jobs"])]
            try:
                anchor: int | None = int(self._anchor_block()["number"])
            except Exception:
                anchor = None
            changed = False
            if isinstance(intent, PendingTxIntent) and any(
                self._receipt_of(tx, known)[0] is not None for tx in intent.tx_hashes
            ):
                intent, changed = None, True
            written = True
            for key in selected:
                book = dict(books[key])
                self._ledger_failed = False
                try:
                    if self._close_book(book, anchor, known):
                        del books[key]
                        changed = True
                    elif book != books[key]:  # The mark that its gas is counted.
                        books[key], changed = book, True
                except Exception as exc:  # Only the type: the text can hold the RPC URL.
                    logger.warning("Could not write down a transaction: %s", type(exc).__name__)
                if self._ledger_failed:  # The others would fail in the same way.
                    self.books_problem, written = True, False
                    break
            if changed:
                try:
                    self._set_inflight_tx(intent, books=books)
                except KeeperWalError as exc:  # The next cycle repeats it. Nothing is counted twice.
                    logger.error("%s", exc)
            return written

    def _close_book(self, book: Mapping[str, Any], anchor: int | None, known: Any) -> bool:
        """Whether nothing is left to write down for this transaction."""
        absent = True
        for tx in reversed(book["tx_hashes"]):
            receipt, none = self._receipt_of(tx, known)
            if receipt is not None:
                break
            absent &= none
        else:
            # Never mined: final blocks used its number for another transaction.
            if not absent or anchor is None or book["chain_id"] != self._get_chain_id():
                return False
            if int(self.w3.eth.get_transaction_count(book["sender"], anchor)) <= book["nonce"]:
                return False
            paid = any(
                self.contract.functions.paidJob(*(bytes.fromhex(job[k][2:]) for k in ("channel", "job"))).call(
                    block_identifier=anchor
                )
                for job in book["jobs"]
            )
            if paid:
                if time.time() - book.setdefault("paid_without_receipt_since", int(time.time())) < _UNMINED_BOOK_SEC:
                    return False
                logger.warning("No receipt for transaction %s, and its jobs are paid; forgetting it", book["tx_hashes"][-1])
            return True
        # The gas file remembers only the latest transactions, so the book itself says that it is in the count.
        counted = book.get("gas_counted") == tx
        if not counted:
            urls = [job["url"] or None for job in book["jobs"]]
            counted = self._daily_gas.add(_gas_shares(urls, int(receipt["gasUsed"])), tx)
            if counted:
                book["gas_counted"] = tx
        if anchor is None or int(receipt["blockNumber"]) > anchor:
            return False
        block = self.w3.eth.get_block(receipt["blockNumber"])
        if bytes(block["hash"]) != bytes(receipt["blockHash"]):
            return False  # A receipt from a block that the chain replaced. The next cycle reads it again.
        return self._write_ledger(book, receipt, tx, int(block["timestamp"])) and counted

    def _write_ledger(self, book: Mapping[str, Any], receipt: Any, tx: str, stamp: int) -> bool:
        """Append the lines of one transaction. Each job is in the ledger once."""
        path = getattr(self, "_ledger_path", None)
        if path is None:
            return True
        try:
            jobs = {(job["channel"], job["job"]): job for job in book["jobs"]}
            paid: list[tuple[Mapping[str, Any], int]] = []
            if receipt["status"] == 1:
                for log in self.contract.events.Delivered().process_receipt(receipt, errors=DISCARD):
                    args = log["args"]
                    key = ("0x" + bytes(args["channel"]).hex(), "0x" + bytes(args["job"]).hex())
                    if key in jobs:
                        paid.append((jobs[key], int(args["amount"])))
            l1_fee = receipt.get("l1Fee") or 0
            cost = int(receipt["gasUsed"]) * int(receipt.get("effectiveGasPrice") or 0)
            cost += int(l1_fee, 16) if isinstance(l1_fee, str) else int(l1_fee)
            if paid:
                entries = [(job, job["job"], amount, 1) for job, amount in paid]
            else:  # Reverted, or nothing delivered: the cost, for each provider.
                by_url: dict[str, list[Any]] = {}
                for job in book["jobs"]:
                    by_url.setdefault(job["url"], [{**job, "channel": None}, None, 0, 0])[3] += 1
                entries = [tuple(entry) for entry in by_url.values()]
            total = sum(entry[3] for entry in entries)
            shares = [cost * entry[3] // total for entry in entries]
            shares[0] += cost - sum(shares)
            rows = [
                {
                    "time": stamp, "provider": job["url"], "payee": job["payee"], "channel": job["channel"],
                    "job": job_id, "amount_micro_usdc": amount, "tx": tx, "gas_cost_wei": share,
                }
                for (job, job_id, amount, _count), share in zip(entries, shares)
            ]  # fmt: skip
            self._append_ledger(path, rows)
        except Exception as exc:  # Settlement goes on, and the book stays for another try.
            logger.error("Could not write the ledger: %s", type(exc).__name__)
            self._ledger_failed = True
            return False
        return True

    @staticmethod
    def _append_ledger(path: Path, rows: Sequence[Mapping[str, Any]]) -> None:
        def key(row: Mapping[str, Any]) -> tuple[Any, ...]:
            return (row["channel"], row["job"]) if row["job"] is not None else (row["tx"], row["provider"])

        # ponytail: reads the whole file for each transaction; keep an index if ledgers get very large.
        old = path.read_bytes() if path.exists() else b""
        whole = old[: old.rfind(b"\n") + 1]  # A crash can leave half a line. It is written again below.
        new = {key(row): row for row in rows if row["job"] is not None}
        seen, kept, replaced = set(), [], False
        for line in whole.splitlines(keepends=True):
            try:
                row = json.loads(line)
                name = key(row)
                # After a deep reorganisation the job can be paid again, in another transaction.
                if name in new and row["tx"] != new[name]["tx"]:
                    replaced = True
                    continue
                seen.add(name)
            except (ValueError, KeyError, TypeError):
                pass
            kept.append(line)
        data = "".join(json.dumps(row) + "\n" for row in rows if key(row) not in seen).encode("utf-8")
        if replaced:  # Rare, so only then is the whole file written anew, in one step.
            temporary = path.with_name(path.name + ".new")
            with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
                fh.write(b"".join(kept) + data)
                fh.flush()
                os.fsync(fh.fileno())
            temporary.replace(path)
            _fsync_dir(path.parent)
            return
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            os.ftruncate(fd, len(whole))
            os.lseek(fd, 0, os.SEEK_END)
            while data:
                data = data[os.write(fd, data) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir(path.parent)

    def reconcile_pending(self) -> list[tuple[bytes, bytes]]:
        """Finalize acks for confirmed settlements and drop reorged/orphaned ones, isolated per origin."""
        self._silent_acks = set()  # A new cycle.
        anchor_num: int | None = None
        if self._pending_acks:
            try:
                anchor_num = int(self._anchor_block()["number"])
            except Exception:
                pass
        # After the anchor is read: a job is in the ledger before it is acknowledged.
        if not self._settle_books() or anchor_num is None:
            return []
        confirmed_acks: list[tuple[bytes, bytes]] = []
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None, int | None, bytes | None]]] = {}
        reorged_keys: list[tuple[bytes, bytes]] = []

        block_hashes: dict[int, bytes | None] = {}  # Jobs of one transaction share their block.
        for key, pending in list(self._pending_acks.items()):
            if pending.block_number not in block_hashes:
                try:
                    block_hashes[pending.block_number] = bytes(self.w3.eth.get_block(pending.block_number)["hash"])
                except Exception:
                    block_hashes[pending.block_number] = None
            is_canonical = block_hashes[pending.block_number] == pending.block_hash
            if not is_canonical:
                # Reorged out: drop from pending so the next poll/cycle retries it.
                reorged_keys.append(key)
                continue
            if pending.block_number <= anchor_num:
                try:
                    is_paid = bool(
                        self.contract.functions.paidJob(pending.channel, pending.job).call(
                            block_identifier=anchor_num
                        )
                    )
                except Exception:
                    continue
                if is_paid:
                    to_ack.setdefault(pending.provider_url, []).append(
                        (
                            pending.channel,
                            pending.job,
                            pending.tx_hash,
                            pending.block_number,
                            pending.block_hash,
                        )
                    )

        for key in reorged_keys:
            self._pending_acks.pop(key, None)

        for url, ack_items in to_ack.items():
            sent = ack_items[: _ACK_ITEMS * _ACK_REQUESTS]
            # One attempt: a job that the provider did not take stays in its outbox, and is told again from there.
            for item in sent:
                self._pending_acks.pop((item[0], item[1]), None)
            try:
                confirmed_acks.extend(self.ack_outbox_items(url, sent))
            except Exception:
                continue
        return confirmed_acks

    # ------------------------------------------------------------------
    # HTTP Outbox Transport
    # ------------------------------------------------------------------

    def _headers_for_url(self, url: str) -> dict[str, str]:
        """Return credentials scoped strictly to `url`'s canonical `(scheme, host, port)` origin."""
        origin = _canonical_origin(url)
        origin_map = getattr(self, "origin_auth_headers", None)
        if isinstance(origin_map, Mapping):
            scoped = origin_map.get(origin)
            return dict(scoped) if scoped else {}
        return {}

    def _open_http(
        self,
        req: Request,
        *,
        timeout: float,
        authenticated: bool,
        allowed_origin: str,
        deadline: float | None = None,
    ) -> Any:
        if authenticated and not getattr(self, "allow_insecure_http", False):
            parsed = urlsplit(req.full_url)
            if parsed.scheme.lower() == "http" and not _is_loopback_host(parsed.hostname):
                raise ValueError(
                    f"refusing to send bearer/auth credentials over plaintext HTTP to non-loopback host "
                    f"{req.full_url!r}; use https:// or pass --allow-insecure-http"
                )
        origin = _canonical_origin(req.full_url)
        market_origin = getattr(self, "_market_origins", {}).get(origin)
        if market_origin is not None and origin not in self._origin_tls_pin_bytes:
            # Never fall back to an ordinary certificate: the request carries the outbox token.
            raise RuntimeError(f"this provider has not been verified: {market_origin.error}")
        if deadline is None:  # An acknowledgement has no budget of its own. It still must end.
            deadline = time.monotonic() + timeout
        open_timeout = _remaining_timeout(deadline, timeout)
        pin_bytes = getattr(self, "_origin_tls_pin_bytes", None)
        if pin_bytes is None:
            raw_pins = getattr(self, "origin_tls_pins", None)
            if isinstance(raw_pins, Mapping) and raw_pins:
                pin_bytes = {_canonical_origin(k): _normalize_bytes32(v) for k, v in raw_pins.items()}
            else:
                pin_bytes = {}
        ssl_ctx = getattr(self, "ssl_context", None)
        opener = build_opener(
            _NoCrossOriginRedirectHandler(
                authenticated=authenticated,
                allowed_origin=allowed_origin,
                deadline=deadline,
            ),
            _DeadlineHTTPHandler(deadline=deadline),
            _PinnedHTTPSHandler(origin_tls_pins=pin_bytes, ssl_context=ssl_ctx, deadline=deadline),
        )
        try:
            return opener.open(req, timeout=open_timeout)
        except URLError as exc:
            if market_origin is not None and isinstance(exc.reason, _TLSKeyChangedError):
                market_origin.stale = True
            raise

    def _poll_outbox_page(
        self,
        provider_url: str,
        *,
        remaining_time: float,
        remaining_bytes: int,
        remaining_rows: int,
        seen_cursors: set[str] | None = None,
        page_meta: dict[str, Any] | None = None,
    ) -> tuple[list[ClaimEnvelope], bool, int, int]:
        """Fetch at most ONE bounded page from `<provider_url>/v1/outbox`.

        Enforces socket + body read deadlines bounded by `remaining_time`, accounts for ALL
        adaptive retry attempts' bytes and requests toward per-origin budgets, and persists
        learned per-origin adaptive page sizes across cycles.
        Returns `(envelopes, has_more_pages, bytes_read, requests_used)`.
        """
        base = f"{provider_url.rstrip('/')}/v1/outbox"
        origin = _canonical_origin(base)
        auth_hdrs = self._headers_for_url(base)
        cursors: dict[str, str | None] | None = getattr(self, "_poll_cursors", None)
        if cursors is None:
            cursors = {}
            self._poll_cursors = cursors

        page_limits: dict[str, int] | None = getattr(self, "_origin_page_limits", None)
        if page_limits is None:
            page_limits = {}
            self._origin_page_limits = page_limits
        clean_pages: dict[str, int] | None = getattr(self, "_origin_clean_pages", None)
        if clean_pages is None:
            clean_pages = {}
            self._origin_clean_pages = clean_pages

        cursor: str | None = cursors.get(base)
        if seen_cursors is None:
            seen_cursors = {cursor} if cursor else set()

        if remaining_time <= 0 or remaining_bytes <= 0 or remaining_rows <= 0:
            if cursor is not None:
                cursors[base] = cursor
            return [], False, 0, 0

        deadline = time.monotonic() + remaining_time
        default_page_limit = getattr(self, "outbox_page_limit", DEFAULT_OUTBOX_PAGE_LIMIT)
        learned_limit = page_limits.get(origin, default_page_limit)
        page_limit = min(remaining_rows, max(1, min(default_page_limit, learned_limit)))

        raw_body: bytes | None = None
        total_bytes_read = 0
        requests_used = 0
        halved_this_page = False

        while True:
            time_left = deadline - time.monotonic()
            attempt_byte_cap = min(MAX_OUTBOX_RESPONSE_BYTES, remaining_bytes - total_bytes_read)
            if time_left <= 0 or attempt_byte_cap <= 0:
                if cursor is not None:
                    cursors[base] = cursor
                return [], False, total_bytes_read, requests_used

            query: dict[str, str] = {"limit": str(page_limit)}
            if cursor:
                query["cursor"] = cursor
            url = f"{base}?{urlencode(query)}"
            req = Request(url, headers={"Accept": "application/json", **auth_hdrs}, method="GET")
            req_timeout = min(self.http_timeout, max(0.05, time_left))

            requests_used += 1
            with self._open_http(
                req,
                timeout=req_timeout,
                authenticated=bool(auth_hdrs),
                allowed_origin=origin,
                deadline=deadline,
            ) as resp:
                try:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("per-origin poll time budget exceeded")
                    raw_cl = resp.headers.get("Content-Length") if getattr(resp, "headers", None) is not None else None
                    if raw_cl is not None:
                        try:
                            cl_val = int(raw_cl)
                        except ValueError:
                            cl_val = -1
                        if cl_val > attempt_byte_cap:
                            raise _ResponseTooLargeError(
                                f"HTTP response Content-Length ({cl_val}) exceeded maximum allowed size ({attempt_byte_cap} bytes)",
                                bytes_read=0,
                            )
                    raw_body = _read_bounded(resp, attempt_byte_cap, deadline=deadline)
                    total_bytes_read += len(raw_body)
                    break
                except _ResponseTooLargeError as exc:
                    total_bytes_read += exc.bytes_read
                    clean_pages[origin] = 0
                    if page_limit > 1:
                        page_limit = max(1, page_limit // 2)
                        # M-20: Persist halved page limit immediately across cycles.
                        page_limits[origin] = page_limit
                        halved_this_page = True
                        # M-15: Abort adaptive retries immediately if the per-origin deadline expired.
                        if time.monotonic() >= deadline:
                            if cursor is not None:
                                cursors[base] = cursor
                            return [], False, total_bytes_read, requests_used
                        continue
                    page_limits[origin] = 1
                    raise

        if halved_this_page:
            page_limits[origin] = page_limit
            clean_pages[origin] = 0
        elif learned_limit < default_page_limit:
            streak = clean_pages.get(origin, 0) + 1
            if streak >= _ADAPTIVE_PAGE_RECOVERY_CLEAN_PAGES:
                page_limits[origin] = min(default_page_limit, learned_limit + _ADAPTIVE_PAGE_STEP_UP)
                clean_pages[origin] = 0
            else:
                clean_pages[origin] = streak
        else:
            clean_pages[origin] = 0

        payload = json.loads(raw_body.decode("utf-8"))

        next_cursor: str | None = None
        if isinstance(payload, list):
            raw_items = payload
        elif isinstance(payload, Mapping):
            raw_items = (
                payload.get("envelopes")
                or payload.get("items")
                or payload.get("outbox")
                or []
            )
            nc = payload.get("next_cursor")
            if isinstance(nc, str) and nc:
                next_cursor = nc
        else:
            raise ValueError(f"unexpected /v1/outbox payload type: {type(payload).__name__}")

        envelopes: list[ClaimEnvelope] = []
        item_cursors: list[str | None] = []
        hit_row_cap = False
        for item in raw_items:
            if len(envelopes) >= remaining_rows:
                hit_row_cap = True
                break
            try:
                if isinstance(item, Mapping) and "envelope" in item and isinstance(item["envelope"], Mapping):
                    envelopes.append(envelope_from_dict(item["envelope"]))
                    created = item.get("created_at")
                    if isinstance(created, int):
                        # A hold counts from the end of the job, so a backlog is not held page by page.
                        key = (envelopes[-1].channel, envelopes[-1].receipt.job)
                        self._record_claim_first_seen(key, self._monotonic_now() - max(0.0, time.time() - created))
                    raw_item_cursor = item.get("cursor")
                    item_cursors.append(
                        raw_item_cursor if isinstance(raw_item_cursor, str) and raw_item_cursor else None
                    )
                else:
                    envelopes.append(envelope_from_dict(item))
                    item_cursors.append(None)
            except Exception:
                continue

        self._saw_draining(origin, isinstance(payload, Mapping) and payload.get("draining") is True)

        if page_meta is not None:
            page_meta["start_cursor"] = cursor
            page_meta["item_cursors"] = item_cursors

        if not next_cursor or next_cursor in seen_cursors:
            if not hit_row_cap:
                cursors.pop(base, None)
            elif cursor is not None:
                cursors[base] = cursor
            return envelopes, False, total_bytes_read, requests_used

        seen_cursors.add(next_cursor)
        cursors[base] = next_cursor
        return envelopes, True, total_bytes_read, requests_used

    def poll_outbox(self, provider_url: str) -> list[ClaimEnvelope]:
        """Fetch pending `ClaimEnvelope` items from `<provider_url>/v1/outbox` within per-origin budgets.

        Enforces per-origin page, byte, row, and wall-time budgets, adaptive page sizing on byte-cap
        overflow, and retains pagination cursors across cycles so one slow or huge provider cannot
        delay healthy providers. Malformed individual rows are isolated and skipped.
        """
        base = f"{provider_url.rstrip('/')}/v1/outbox"
        max_pages = getattr(self, "max_pages_per_origin", DEFAULT_MAX_PAGES_PER_ORIGIN)
        max_bytes = getattr(self, "max_bytes_per_origin", DEFAULT_MAX_BYTES_PER_ORIGIN)
        max_rows = getattr(self, "max_rows_per_origin", DEFAULT_MAX_ROWS_PER_ORIGIN)
        max_poll_time = getattr(self, "max_poll_time_per_origin", DEFAULT_MAX_POLL_SECONDS_PER_ORIGIN)
        cursors: dict[str, str | None] | None = getattr(self, "_poll_cursors", None)
        if cursors is None:
            cursors = {}
            self._poll_cursors = cursors

        envelopes: list[ClaimEnvelope] = []
        initial_cursor = cursors.get(base)
        seen_cursors: set[str] = {initial_cursor} if initial_cursor else set()
        started = time.monotonic()
        bytes_read = 0
        pages_fetched = 0

        while pages_fetched < max_pages:
            remaining_time = max_poll_time - (time.monotonic() - started)
            remaining_bytes = max_bytes - bytes_read
            remaining_rows = max_rows - len(envelopes)
            if remaining_time <= 0 or remaining_bytes <= 0 or remaining_rows <= 0:
                break
            try:
                page_envs, has_more, page_bytes, requests_used = self._poll_outbox_page(
                    provider_url,
                    remaining_time=remaining_time,
                    remaining_bytes=remaining_bytes,
                    remaining_rows=remaining_rows,
                    seen_cursors=seen_cursors,
                )
            except (ValueError, TimeoutError):
                if pages_fetched > 0:
                    break
                raise
            envelopes.extend(page_envs)
            bytes_read += page_bytes
            pages_fetched += requests_used
            if not has_more:
                break

        return envelopes

    def ack_outbox_items(
        self,
        provider_url: str,
        settled: Sequence[
            tuple[bytes, bytes]
            | tuple[bytes, bytes, bytes | None]
            | tuple[bytes, bytes, bytes | None, int | None, bytes | None]
        ],
    ) -> list[tuple[bytes, bytes]]:
        """Acknowledge settled items and return only those confirmed via typed `{"results": [...]}` JSON."""
        silent = getattr(self, "_silent_acks", None)
        if silent is None:
            silent = self._silent_acks = set()
        confirmed: list[tuple[bytes, bytes]] = []
        for start in range(0, min(len(settled), _ACK_ITEMS * _ACK_REQUESTS), _ACK_ITEMS):
            # A provider that did not answer is not asked again in this cycle.
            if provider_url in silent:
                break
            answered = self._ack_request(provider_url, settled[start : start + _ACK_ITEMS])
            if answered is None:
                silent.add(provider_url)
                break
            confirmed.extend(answered)
        return confirmed

    def _ack_request(self, provider_url: str, settled: Sequence[tuple[Any, ...]]) -> list[tuple[bytes, bytes]] | None:
        """Send one acknowledgement request. None if no usable answer came."""
        url = f"{provider_url.rstrip('/')}/v1/outbox/ack"
        origin = _canonical_origin(url)
        auth_hdrs = self._headers_for_url(url)
        items: list[dict[str, Any]] = []
        requested_keys: set[tuple[bytes, bytes]] = set()
        for entry in settled:
            ch = entry[0]
            jb = entry[1]
            requested_keys.add((ch, jb))
            tx_hash = entry[2] if len(entry) > 2 else None
            block_number = entry[3] if len(entry) > 3 else None
            block_hash = entry[4] if len(entry) > 4 else None
            item: dict[str, Any] = {
                "channel": "0x" + ch.hex(),
                "job": "0x" + jb.hex(),
            }
            if tx_hash is not None:
                item["tx_hash"] = "0x" + tx_hash.hex()
            if block_number is not None:
                item["block_number"] = int(block_number)
            if block_hash is not None:
                item["block_hash"] = "0x" + bytes(block_hash).hex()
            items.append(item)
        body = json.dumps({"items": items}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            **auth_hdrs,
        }
        req = Request(url, data=body, headers=headers, method="POST")
        ack_deadline = time.monotonic() + self.http_timeout
        try:
            with self._open_http(
                req,
                timeout=self.http_timeout,
                authenticated=bool(auth_hdrs),
                allowed_origin=origin,
                deadline=ack_deadline,
            ) as resp:
                if not (200 <= resp.status < 300):
                    return None
                raw = _read_bounded(resp, 65_536, deadline=ack_deadline)
                if not raw:
                    return None
                data = json.loads(raw.decode("utf-8"))
        except Exception:
            return None

        if not isinstance(data, Mapping):
            return None
        raw_results = data.get("results")
        if not isinstance(raw_results, list):
            return None

        confirmed: list[tuple[bytes, bytes]] = []
        seen_confirmed: set[tuple[bytes, bytes]] = set()
        for entry in raw_results:
            if not isinstance(entry, Mapping):
                continue
            raw_ch = entry.get("channel")
            raw_jb = entry.get("job")
            try:
                ch = _parse_hex_bytes32(raw_ch)
                jb = _parse_hex_bytes32(raw_jb)
            except ValueError:
                continue
            key = (ch, jb)
            if key not in requested_keys or key in seen_confirmed:
                continue
            status = entry.get("status")
            is_acked = False
            if isinstance(status, str):
                is_acked = status.strip().lower() in _ACK_CONFIRMED_STATUSES
            elif isinstance(entry.get("acknowledged"), bool):
                is_acked = entry["acknowledged"]
            if is_acked:
                seen_confirmed.add(key)
                confirmed.append(key)
        return confirmed

    def ack_outbox(
        self,
        provider_url: str,
        settled: Sequence[
            tuple[bytes, bytes]
            | tuple[bytes, bytes, bytes | None]
            | tuple[bytes, bytes, bytes | None, int | None, bytes | None]
        ],
    ) -> bool:
        """Acknowledge settled items; returns True only when every requested item is confirmed."""
        if not settled:
            return True
        requested_keys = {(entry[0], entry[1]) for entry in settled}
        confirmed = self.ack_outbox_items(provider_url, settled)
        return len(confirmed) == len(requested_keys)

    # ------------------------------------------------------------------
    # Local Pre-Verification & Transaction Submission
    # ------------------------------------------------------------------

    def _get_chain_id(self) -> int:
        """Lazily fetch and cache `eth_chainId` once per keeper instance."""
        cached = getattr(self, "_chain_id", None)
        if cached is not None:
            return int(cached)
        chain_id = int(self.w3.eth.chain_id)
        self._chain_id = chain_id
        return chain_id

    def _domain_separator(self) -> bytes:
        cached = getattr(self, "_cached_domain_separator", None)
        if cached is not None:
            return cached
        try:
            sep = bytes(self.contract.functions.domainSeparator().call())
        except Exception:
            sep = domain_separator(self._get_chain_id(), self.contract.address)
        self._cached_domain_separator = sep
        return sep

    def _get_channel_state(
        self,
        channel: bytes,
        cache: dict[bytes, _ChannelSnapshot],
    ) -> _ChannelSnapshot:
        cached = cache.get(channel)
        if cached is not None:
            return cached
        raw_state = self.contract.functions.state(channel).call()
        terms, buyer, deposited, spent, is_closed = raw_state
        auth_mode = int(terms[5]) if len(terms) > 5 else AUTH_EOA_ONLY
        snap = _ChannelSnapshot(
            provider=to_checksum_address(terms[0]),
            meter=to_checksum_address(terms[1]),
            reader=bytes(terms[2]),
            deadline=int(terms[3]),
            rates=(int(terms[4][0]), int(terms[4][1]), int(terms[4][2]), int(terms[4][3])),
            auth_mode=auth_mode,
            buyer=to_checksum_address(buyer),
            deposited=int(deposited),
            spent=int(spent),
            closed=bool(is_closed),
        )
        cache[channel] = snap
        return snap

    def _verify_envelope_commitments(self, env: ClaimEnvelope) -> str | None:
        """Pure offline structure, length, and commitment checks requiring zero RPC calls."""
        if (
            not isinstance(env.channel, (bytes, bytearray))
            or len(env.channel) != 32
            or not isinstance(env.receipt.job, (bytes, bytearray))
            or len(env.receipt.job) != 32
            or not isinstance(env.receipt.package_hash, (bytes, bytearray))
            or len(env.receipt.package_hash) != 32
            or not isinstance(env.receipt.release_hash, (bytes, bytearray))
            or len(env.receipt.release_hash) != 32
            or not isinstance(env.release_key, (bytes, bytearray))
            or len(env.release_key) != 32
            or not isinstance(env.encrypted, (bytes, bytearray))
        ):
            return "local_invalid:malformed_fields"
        if env.ceiling <= 0 or env.valid_until <= 0:
            return "local_invalid:invalid_voucher_fields"
        if not (MIN_PACKAGE <= len(env.encrypted) <= MAX_PACKAGE):
            return "local_invalid:package_size"
        if keccak(env.encrypted) != env.receipt.package_hash:
            return "local_invalid:package_hash"
        if keccak(env.release_key) != env.receipt.release_hash:
            return "local_invalid:release_hash"
        return None

    def _verify_envelope_static_rules(
        self,
        env: ClaimEnvelope,
        ch: _ChannelSnapshot,
    ) -> str | None:
        """Verify immutable channel terms, EIP-712 signatures, and charge bounds (valid even if already paid)."""
        if ch.buyer == ZERO_ADDRESS:
            return "local_invalid:channel_inactive"
        if env.valid_until > ch.deadline:
            return "local_invalid:valid_until_after_deadline"
        # Providers admit no other kind, and a contract wallet can make a claim that simulates and then reverts.
        if ch.auth_mode != AUTH_EOA_ONLY:
            return "local_invalid:unsupported_auth_mode"

        sep = self._domain_separator()
        if not verify_voucher(sep, env.voucher, env.voucher_sig, ch.buyer):
            return "local_invalid:invalid_voucher_sig"
        if not verify_receipt(sep, env.channel, env.receipt, env.witness_sig, ch.meter):
            return "local_invalid:invalid_receipt_sig"

        actual = compute_charge(env.receipt.counters, ch.rates)
        if actual <= 0 or actual > env.ceiling:
            return "local_invalid:invalid_charge"
        return None

    def _verify_envelope_live_rules(
        self,
        env: ClaimEnvelope,
        ch: _ChannelSnapshot,
        *,
        now: int,
    ) -> str | None:
        """Verify mutable/time-dependent channel state for an unpaid envelope."""
        if ch.closed:
            return "local_invalid:channel_inactive"
        if env.valid_until <= now:
            return "local_invalid:expired"
        if env.ceiling > ch.deposited - ch.spent:
            return "local_invalid:cap_exceeded"
        return None

    def _verify_envelope_channel_rules(
        self,
        env: ClaimEnvelope,
        ch: _ChannelSnapshot,
        *,
        now: int,
    ) -> str | None:
        """Local verification against cached on-chain channel terms and EIP-712 signatures."""
        static_err = self._verify_envelope_static_rules(env, ch)
        if static_err is not None:
            return static_err
        return self._verify_envelope_live_rules(env, ch, now=now)

    def _is_origin_meter_allowed(self, url: str | None, meter_addr: str) -> bool:
        """R3-M3 pre-RPC check: return True if `meter_addr` is in any allowed (provider, meter) pair for `url`."""
        if url is None or getattr(self, "allow_any_origin_identity", False):
            return True
        allowed_map = getattr(self, "allowed_identities_by_origin", None)
        if not isinstance(allowed_map, Mapping):
            return False
        try:
            origin = _canonical_origin(url)
        except ValueError:
            return False
        allowed_pairs = allowed_map.get(origin)
        if not allowed_pairs:
            return False
        if origin in getattr(self, "_market_origins", {}):
            return True  # See `_is_origin_explicitly_authorized`.
        meter_lower = meter_addr.lower()
        return any(mtr == meter_lower for _prov, mtr in allowed_pairs)

    def _is_origin_explicitly_authorized(self, url: str | None, ch: _ChannelSnapshot) -> bool:
        """M-17 strict check: return True ONLY when `url` is explicitly listed for `(provider, meter)`."""
        if url is None:
            return False
        allowed_map = getattr(self, "allowed_identities_by_origin", None)
        if not isinstance(allowed_map, Mapping):
            return False
        try:
            origin = _canonical_origin(url)
        except ValueError:
            return False
        allowed_pairs = allowed_map.get(origin)
        if not allowed_pairs:
            return False
        if origin in getattr(self, "_market_origins", {}):
            # Verified software. After a crash of its process, it has a new meter but still holds jobs of the
            # old one. The contract compares each receipt with the meter of its channel.
            return any(ch.provider.lower() == payee for payee, _meter in allowed_pairs)
        return (ch.provider.lower(), ch.meter.lower()) in allowed_pairs

    def _is_origin_identity_allowed(self, url: str | None, ch: _ChannelSnapshot) -> bool:
        """Enforce H-3 origin-to-(provider, meter) binding unless explicitly disabled for dev/tests."""
        if url is None or getattr(self, "allow_any_origin_identity", False):
            return True
        return self._is_origin_explicitly_authorized(url, ch)

    def _fetch_cycle_head(self) -> tuple[int, bytes, int]:
        """R4-M1: Fetch the fresh chain head `(block_number, block_hash, timestamp)` once per cycle."""
        blk = self.w3.eth.get_block("latest")
        if isinstance(blk, Mapping):
            num = int(blk.get("number", 0))
            blk_hash = bytes(blk.get("hash", b""))
            ts = int(blk["timestamp"])
        else:
            num = int(getattr(blk, "number", 0))
            blk_hash = bytes(getattr(blk, "hash", b""))
            ts = int(blk["timestamp"])
        return num, blk_hash, ts

    def _simulate_and_estimate(
        self,
        fn: Any,
        *,
        check_return_nonzero: bool = False,
        min_gas: int = 0,
    ) -> tuple[Any, int]:
        """Estimate gas and simulate `fn` via `eth_call` at the exact broadcast gas limit."""
        estimated = int(fn.estimate_gas({"from": self.sender}))
        if estimated > self.gas_limit:
            raise ValueError(f"estimated gas {estimated} exceeds gas_limit {self.gas_limit}")
        gas_to_use = min(max(int(estimated * 1.25), estimated + 50_000, int(min_gas)), self.gas_limit)
        sim_result = fn.call({"from": self.sender, "gas": gas_to_use})
        if check_return_nonzero and int(sim_result) == 0:
            return sim_result, 0
        return sim_result, gas_to_use

    @staticmethod
    def _bump_fee(value: int, factor: float = DEFAULT_FEE_BUMP_FACTOR) -> int:
        """Increase a fee value by `factor` (default +25%), ensuring a strict >= 1 wei bump when > 0."""
        if value <= 0:
            return 0
        return max(int(value * factor), value + 1)

    def _try_get_receipt(self, tx_hash: bytes) -> Any | None:
        """Best-effort non-blocking receipt lookup returning None if still pending."""
        get_receipt = getattr(self.w3.eth, "get_transaction_receipt", None)
        if get_receipt is None:
            return None
        try:
            return get_receipt(tx_hash)
        except (TransactionNotFound, Exception):
            return None

    def _try_get_transaction(self, tx_hash: bytes) -> tuple[bool, Any | None]:
        """Best-effort transaction lookup returning `(lookup_succeeded, tx_or_none)`.

        Returns `(True, None)` when the node confirms the transaction is unknown
        (`None` or `TransactionNotFound`), `(True, tx)` when found in mempool/chain,
        and `(False, None)` when lookup is unavailable or encounters a transport error.
        """
        get_tx = getattr(self.w3.eth, "get_transaction", None)
        if get_tx is None:
            return False, None
        try:
            tx = get_tx(tx_hash)
        except TransactionNotFound:
            return True, None
        except Exception:
            return False, None
        return True, tx

    def _try_get_nonce(self, block_identifier: str) -> int | None:
        """Best-effort nonce lookup; returns None on minimal test stubs lacking `get_transaction_count`."""
        get_nonce = getattr(self.w3.eth, "get_transaction_count", None)
        if get_nonce is None:
            return None
        try:
            return int(get_nonce(self.sender, block_identifier))
        except Exception:
            return None

    def _priority_fee(self) -> int:
        """The tip that the node suggests, never above the limit of the owner.

        Asked directly: when the node refuses, web3's `max_priority_fee` makes up a tip of at least 1 gwei.
        """
        try:
            answer = self.w3.provider.make_request("eth_maxPriorityFeePerGas", [])
            self._last_priority_fee = int(answer["result"], 16)
        except Exception:
            pass
        return min(
            getattr(self, "_last_priority_fee", DEFAULT_FALLBACK_PRIORITY_FEE_WEI),
            getattr(self, "max_priority_fee_per_gas_wei", DEFAULT_MAX_PRIORITY_FEE_PER_GAS_WEI),
        )

    def _build_fee_params(
        self,
        *,
        min_max_fee: int = 0,
        min_priority_fee: int = 0,
    ) -> dict[str, int]:
        """Build EIP-1559 fee params (`maxFeePerGas` = 2*baseFee + priorityFee), with legacy `gasPrice` fallback."""
        base_fee: int | None = None
        try:
            latest = self.w3.eth.get_block("latest")
            raw_base = (
                latest.get("baseFeePerGas")
                if isinstance(latest, Mapping)
                else getattr(latest, "baseFeePerGas", None)
            )
            if raw_base is not None:
                base_fee = int(raw_base)
        except Exception:
            base_fee = None

        if base_fee is not None:
            priority_fee = max(self._priority_fee(), min_priority_fee)
            max_fee = max(2 * base_fee + priority_fee, min_max_fee, priority_fee)
            # The doubled base fee is headroom. It must not stop a payment that the limit still allows.
            cap = getattr(self, "max_fee_per_gas_wei", DEFAULT_MAX_FEE_PER_GAS_WEI)
            if max(min_max_fee, base_fee + priority_fee) <= cap:
                max_fee = min(max_fee, cap)
            return {
                "maxFeePerGas": max_fee,
                "maxPriorityFeePerGas": priority_fee,
            }

        # Legacy fallback only when `baseFeePerGas` is absent.
        try:
            gas_price = int(self.w3.eth.gas_price)
        except Exception:
            if min_max_fee > 0:
                if min_priority_fee > 0:
                    return {
                        "maxFeePerGas": max(min_max_fee, min_priority_fee),
                        "maxPriorityFeePerGas": min_priority_fee,
                    }
                return {"gasPrice": min_max_fee}
            return {}
        return {"gasPrice": max(gas_price, min_max_fee)}

    def _send_once(self, fn: Any, tx_params: dict[str, Any]) -> bytes:
        """Sign (if private key is configured) and broadcast a single transaction."""
        if self._private_key is not None:
            params = dict(tx_params)
            params["chainId"] = self._get_chain_id()
            built = fn.build_transaction(params)
            signed = self.w3.eth.account.sign_transaction(built, self._private_key)
            return bytes(self.w3.eth.send_raw_transaction(signed.raw_transaction))
        return bytes(fn.transact(tx_params))

    def _get_tx_lock(self) -> _ReentrantTxLock:
        """Return the reentrant lock (plus cross-process WAL flock when configured) serializing tx submissions."""
        lock = getattr(self, "_tx_lock", None)
        if lock is None:
            lock = _ReentrantTxLock(lambda: getattr(self, "_tx_state_path", None))
            self._tx_lock = lock
        return lock

    def _load_tx_state(self) -> None:
        """Load persisted in-flight transaction intent from disk when configured.

        Fails closed (raises RuntimeError) if the WAL file exists but is unreadable,
        malformed, or belongs to a different sender.
        """
        path = getattr(self, "_tx_state_path", None)
        if path is None:
            return
        if not path.exists():
            self._books = {}
            return
        try:
            raw = path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except Exception as exc:
            raise RuntimeError(f"failed to load persisted tx state from {path}: {exc}") from exc
        if not isinstance(data, Mapping):
            raise RuntimeError(f"malformed tx state file {path}: expected JSON object")
        try:
            books = dict(data.get("books") or {})
            intent = PendingTxIntent.from_dict(data) if "nonce" in data or not books else None
        except Exception as exc:
            raise RuntimeError(f"malformed tx state file {path}: {exc}") from exc
        self._books = books
        sender = getattr(self, "sender", None)
        if intent is not None and sender and intent.sender.lower() != str(sender).lower():
            raise RuntimeError(
                f"persisted tx state sender mismatch in {path}: "
                f"found {intent.sender}, expected {sender}"
            )
        self._inflight_tx = intent

    def _save_tx_state(self) -> None:
        """Atomically persist (or remove) the current in-flight transaction intent on disk.

        Writes to a unique temp file, fsyncs the file, atomically replaces the target path,
        and fsyncs the containing directory after both replace and unlink. Fails closed
        (raises `KeeperWalError`, a subclass of `OSError`) on any I/O error.
        """
        path = getattr(self, "_tx_state_path", None)
        if path is None:
            return
        intent = getattr(self, "_inflight_tx", None)
        books = getattr(self, "_books", {})
        try:
            if intent is None and not books:
                removed = False
                try:
                    path.unlink()
                    removed = True
                except FileNotFoundError:
                    pass
                if removed:
                    _fsync_dir(path.parent)
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
            data = {} if intent is None else intent.to_dict()
            if books:
                data["books"] = books
            payload = json.dumps(data, sort_keys=True)
            try:
                with tmp.open("w", encoding="utf-8") as fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
                tmp.replace(path)
            except BaseException:
                try:
                    tmp.unlink()
                except OSError:
                    pass
                raise
            _fsync_dir(path.parent)
        except KeeperWalError:
            raise
        except OSError as exc:
            raise KeeperWalError(f"tx WAL persistence failed for {path}: {exc}") from exc

    def _set_inflight_tx(
        self,
        intent: PendingTxIntent | None,
        *,
        books: dict[str, dict[str, Any]] | None = None,
        jobs: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """Save the intent and the books in one write. `jobs` are the jobs that the intent pays."""
        prev = getattr(self, "_inflight_tx", None)
        prev_books = getattr(self, "_books", {})
        books = dict(prev_books if books is None else books)
        if jobs and intent is not None:
            key = f"{intent.nonce}:{intent.calldata_hash}"
            hashes = books.get(key, {}).get("tx_hashes", [])
            books[key] = {
                "chain_id": intent.chain_id, "sender": intent.sender, "nonce": intent.nonce, "jobs": list(jobs),
                "tx_hashes": hashes + [h for h in intent.tx_hashes if h not in hashes],
            }  # fmt: skip
        self._inflight_tx, self._books = intent, books
        try:
            self._save_tx_state()
        except KeeperWalError:
            self._inflight_tx, self._books = prev, prev_books
            raise
        except OSError as exc:
            self._inflight_tx, self._books = prev, prev_books
            raise KeeperWalError(f"tx WAL persistence failed: {exc}") from exc
        except BaseException:
            self._inflight_tx, self._books = prev, prev_books
            raise

    def _books_without(self, nonce: int, calldata_hash: str, unsent: Sequence[str]) -> dict[str, dict[str, Any]]:
        """The books after it is certain that the transactions `unsent` never reached the node."""
        books = dict(getattr(self, "_books", {}))
        key = f"{nonce}:{calldata_hash}"
        if key in books:
            hashes = [h for h in books[key]["tx_hashes"] if h not in unsent]
            books[key] = {**books[key], "tx_hashes": hashes}
            if not hashes:
                del books[key]
        return books

    def _compute_calldata_hash(self, fn: Any) -> str:
        """Compute a deterministic SHA-256 hash of target contract + encoded calldata."""
        target_addr = str(
            getattr(fn, "address", None) or getattr(self.contract, "address", "") or ""
        ).lower()
        raw_data: bytes | None = None
        for method_name in ("_encode_transaction_data", "encode_abi"):
            encoder = getattr(fn, method_name, None)
            if callable(encoder):
                try:
                    encoded = encoder()
                except Exception:
                    continue
                if isinstance(encoded, (bytes, bytearray)):
                    raw_data = bytes(encoded)
                    break
                if isinstance(encoded, str):
                    raw_hex = encoded[2:] if encoded.startswith(("0x", "0X")) else encoded
                    try:
                        raw_data = bytes.fromhex(raw_hex)
                    except ValueError:
                        raw_data = encoded.encode("utf-8")
                    break
        if raw_data is None:
            direct_data = getattr(fn, "data", None)
            if isinstance(direct_data, (bytes, bytearray)):
                raw_data = bytes(direct_data)
            elif isinstance(direct_data, str):
                raw_hex = direct_data[2:] if direct_data.startswith(("0x", "0X")) else direct_data
                try:
                    raw_data = bytes.fromhex(raw_hex)
                except ValueError:
                    raw_data = direct_data.encode("utf-8")
        if raw_data is not None:
            return "0x" + hashlib.sha256(target_addr.encode("utf-8") + b":" + raw_data).hexdigest()

        # Fallback for minimal test stubs lacking web3 ABI encoding.
        payload = {
            "to": target_addr,
            "type": type(fn).__qualname__,
            "fn_name": getattr(fn, "fn_name", None),
            "args": _canonicalize_for_hash(getattr(fn, "args", None)),
            "kwargs": _canonicalize_for_hash(getattr(fn, "kwargs", None)),
            "attrs": _canonicalize_for_hash(getattr(fn, "__dict__", {})),
        }
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return "0x" + hashlib.sha256(serialized).hexdigest()

    @staticmethod
    def _check_fee_caps(
        fee_params: Mapping[str, int],
        *,
        nonce: int | None,
        max_fee_cap: int,
        max_prio_cap: int,
    ) -> None:
        """Raise `KeeperTxPausedError` if `fee_params` exceed operator-configured gas ceilings."""
        if "maxFeePerGas" in fee_params and int(fee_params["maxFeePerGas"]) > max_fee_cap:
            raise KeeperTxPausedError(
                f"nonce={nonce} maxFeePerGas {int(fee_params['maxFeePerGas'])} wei exceeds "
                f"cap {max_fee_cap} wei; keeper paused pending operator intervention"
            )
        if (
            "maxPriorityFeePerGas" in fee_params
            and int(fee_params["maxPriorityFeePerGas"]) > max_prio_cap
        ):
            raise KeeperTxPausedError(
                f"nonce={nonce} maxPriorityFeePerGas {int(fee_params['maxPriorityFeePerGas'])} wei "
                f"exceeds cap {max_prio_cap} wei; keeper paused pending operator intervention"
            )
        if "gasPrice" in fee_params and int(fee_params["gasPrice"]) > max_fee_cap:
            raise KeeperTxPausedError(
                f"nonce={nonce} gasPrice {int(fee_params['gasPrice'])} wei exceeds "
                f"cap {max_fee_cap} wei; keeper paused pending operator intervention"
            )

    @staticmethod
    def _mark_tx_halted(report: SettlementReport, reason: str) -> None:
        setattr(report, "_tx_halted_reason", reason)

    @staticmethod
    def _tx_halted_in_report(report: SettlementReport) -> bool:
        return bool(getattr(report, "_tx_halted_reason", None))

    @staticmethod
    def _halt_skip_reason(report: SettlementReport) -> str:
        return str(getattr(report, "_tx_halted_reason", None) or "tx_timeout_pending")

    @classmethod
    def _skip_halted_batch(
        cls,
        batch: Sequence[tuple[ClaimEnvelope, str | None]],
        report: SettlementReport,
    ) -> None:
        reason = cls._halt_skip_reason(report)
        for idx, (env, url) in enumerate(batch):
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason=reason,
                    index=idx,
                    provider_url=url,
                )
            )

    _DEFINITE_PRE_ACCEPTANCE_REJECTION_PATTERNS: tuple[str, ...] = (
        "insufficient funds",
        "nonce too low",
        "replacement transaction underpriced",
        "intrinsic gas too low",
        "max fee per gas less than block base fee",
        "fee cap less than block base fee",
        "execution reverted",
        "gas required exceeds allowance",
        "exceeds block gas limit",
        "oversized data",
        "txpool is full",
        "transaction pool is full",
        "transaction underpriced",
        "max priority fee per gas higher than max fee per gas",
        "invalid sender",
        "invalid chain id",
        "chain id mismatch",
    )

    @classmethod
    def _is_definite_pre_acceptance_rejection(cls, exc: BaseException) -> bool:
        """Return True only when `exc` is a definite pre-acceptance RPC rejection.

        Timeouts, connection resets, transport/OS errors, and ambiguous messages
        (including "already known", which indicates mempool acceptance) return False.
        """
        if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
            return False
        msg = str(exc).lower()
        if not msg:
            return False
        if "already known" in msg or "known transaction" in msg:
            return False
        return any(pattern in msg for pattern in cls._DEFINITE_PRE_ACCEPTANCE_REJECTION_PATTERNS)

    def _broadcast_tx(self, fn: Any, gas: int) -> Any:
        """Broadcast `fn` with EIP-1559 fees, durable same-calldata intent tracking, and bounded bumps.

        Serializes all submissions under `self._tx_lock`. If a prior transaction intent is still
        pending in the mempool:
        - Checks receipts for ALL candidate tx hashes and `get_transaction_count(sender, "latest")`.
        - If still pending with DIFFERENT calldata, refuses to replace it and raises
          `PendingTxConflictError` (unless `broadcast_confirmed` is False and the node confirms
          the tx is absent and both confirmed and pending nonces still equal `intent.nonce`).
          Once the pending tx is `stuck_tx_replace_sec` old, the new calldata replaces it at the
          same nonce, so one unmined tx cannot halt settlement. Only one of the two can mine.
        - If still pending with the SAME calldata, enforces the lifetime per-nonce `max_fee_bumps`
          limit and absolute fee caps (`max_fee_per_gas_wei`, `max_priority_fee_per_gas_wei`),
          raising `KeeperTxPausedError` without broadcasting if either ceiling is reached.
        """
        with self._get_tx_lock():
            wal_path = getattr(self, "_tx_state_path", None)
            if wal_path is not None and wal_path.exists():
                self._load_tx_state()
            max_fee_bumps = int(getattr(self, "max_fee_bumps", DEFAULT_MAX_FEE_BUMPS))
            receipt_timeout = float(
                getattr(self, "tx_receipt_timeout_sec", DEFAULT_TX_RECEIPT_TIMEOUT_SEC)
            )
            unconfirmed_grace_sec = float(
                getattr(self, "unconfirmed_intent_grace_sec", DEFAULT_UNCONFIRMED_INTENT_GRACE_SEC)
            )
            max_fee_cap = int(getattr(self, "max_fee_per_gas_wei", DEFAULT_MAX_FEE_PER_GAS_WEI))
            max_prio_cap = int(
                getattr(self, "max_priority_fee_per_gas_wei", DEFAULT_MAX_PRIORITY_FEE_PER_GAS_WEI)
            )
            chain_id = self._get_chain_id()
            calldata_hash = self._compute_calldata_hash(fn)

            inflight = getattr(self, "_inflight_tx", None)
            if isinstance(inflight, tuple) and len(inflight) == 4:
                # Normalize any legacy tuple injected by tests.
                inflight = PendingTxIntent(
                    chain_id=chain_id,
                    sender=self.sender,
                    nonce=int(inflight[0]),
                    calldata_hash=calldata_hash,
                    tx_hashes=[_tx_hash_to_hex(inflight[1])],
                    max_fee=int(inflight[2]),
                    max_priority_fee=int(inflight[3]),
                    bump_count=0,
                    broadcast_confirmed=True,
                )

            reuse_nonce: int | None = None
            sent_hashes: list[str] = []
            cur_bump_count = 0
            min_max_fee = 0
            min_priority_fee = 0
            prior_broadcast_confirmed = False
            # The last tx the node accepted at this nonce, restored if it refuses a replacement.
            last_accepted: PendingTxIntent | None = None

            if inflight is not None:
                # Check receipts for ALL candidate hashes first.
                for candidate_hex in reversed(inflight.tx_hashes):
                    existing_receipt = self._try_get_receipt(_tx_hash_to_bytes(candidate_hex))
                    if existing_receipt is not None:
                        same_calldata = (
                            inflight.chain_id == chain_id
                            and inflight.sender.lower() == self.sender.lower()
                            and inflight.calldata_hash == calldata_hash
                        )
                        self._set_inflight_tx(None)
                        if same_calldata:
                            return existing_receipt
                        inflight = None
                        break

                confirmed_nonce: int | None = None
                if inflight is not None:
                    confirmed_nonce = self._try_get_nonce("latest")
                    if confirmed_nonce is not None and confirmed_nonce > inflight.nonce:
                        self._set_inflight_tx(None)
                        inflight = None

                # A reorganization, or a dropped transaction of another sender, can leave the saved nonce above
                # the next free one. Then it can never be mined, so send at the free nonce instead.
                gap = (
                    inflight is not None
                    and confirmed_nonce is not None
                    and confirmed_nonce < inflight.nonce
                    and inflight.chain_id == chain_id
                    and inflight.sender.lower() == self.sender.lower()
                )
                if not gap:
                    self._nonce_gap_since = None
                elif getattr(self, "_nonce_gap_since", None) is None:
                    self._nonce_gap_since = self._monotonic_now()
                if gap and self._monotonic_now() - self._nonce_gap_since >= self.stuck_tx_replace_sec:
                    logger.warning(
                        "The saved transaction at nonce=%d cannot be mined; sending at nonce=%d",
                        inflight.nonce,
                        confirmed_nonce,
                    )
                    reuse_nonce = confirmed_nonce
                    if self._try_get_nonce("pending") != confirmed_nonce:  # Something holds this nonce.
                        min_max_fee = self._bump_fee(inflight.max_fee)
                        min_priority_fee = self._bump_fee(inflight.max_priority_fee)
                    self._nonce_gap_since = None
                    inflight = None  # The write-ahead below replaces the saved transaction.

                if (
                    inflight is not None
                    and not inflight.broadcast_confirmed
                    and inflight.chain_id == chain_id
                    and inflight.sender.lower() == self.sender.lower()
                    and inflight.tx_hashes
                    and confirmed_nonce is not None
                    and confirmed_nonce == inflight.nonce
                    and abs(time.time() - inflight.created_at) >= unconfirmed_grace_sec
                ):
                    # H3 / New #2: Before entering the conflict OR same-calldata fee-bump
                    # branch, check whether a retained unconfirmed intent
                    # (`broadcast_confirmed=False`) genuinely never entered the mempool.
                    # Require the grace period to have elapsed, confirmed absence of all
                    # candidate tx hashes (no RPC error), AND
                    # `pending_nonce == inflight.nonce == confirmed_nonce`.
                    pending_nonce = self._try_get_nonce("pending")
                    if pending_nonce is not None and pending_nonce == inflight.nonce:
                        all_absent = True
                        for cand_hex in inflight.tx_hashes:
                            lookup_ok, tx_obj = self._try_get_transaction(
                                _tx_hash_to_bytes(cand_hex)
                            )
                            if not lookup_ok or tx_obj is not None:
                                all_absent = False
                                break
                        if all_absent:
                            logger.warning(
                                "Clearing stale unsent tx intent at nonce=%d "
                                "(broadcast_confirmed=False, tx absent from mempool)",
                                inflight.nonce,
                            )
                            self._set_inflight_tx(
                                None,
                                books=self._books_without(inflight.nonce, inflight.calldata_hash, inflight.tx_hashes),
                            )
                            inflight = None

                if inflight is not None:
                    same_account = (
                        inflight.chain_id == chain_id
                        and inflight.sender.lower() == self.sender.lower()
                    )
                    replacing = False
                    if not same_account or inflight.calldata_hash != calldata_hash:
                        if same_account and inflight.created_at <= 0:
                            # Legacy WAL without a timestamp: start its clock now.
                            inflight = replace(inflight, created_at=time.time())
                            self._set_inflight_tx(inflight)
                        replacing = (
                            same_account
                            and confirmed_nonce == inflight.nonce
                            and time.time() - inflight.created_at >= self.stuck_tx_replace_sec
                        )
                        if not replacing:
                            raise PendingTxConflictError(
                                f"pending tx at nonce={inflight.nonce} (chain={inflight.chain_id}, "
                                f"calldata={inflight.calldata_hash[:18]}) blocks unrelated tx "
                                f"(chain={chain_id}, calldata={calldata_hash[:18]})"
                            )
                    if replacing:
                        reuse_nonce = inflight.nonce
                        last_accepted = inflight
                        cur_bump_count = inflight.bump_count
                        # Bump only over a tx the node still holds; a dropped one has no fee floor,
                        # and bumping it anyway would climb to the fee cap while unfunded.
                        if self._try_get_nonce("pending") != inflight.nonce:
                            min_max_fee = self._bump_fee(inflight.max_fee)
                            min_priority_fee = self._bump_fee(inflight.max_priority_fee)
                        prior_broadcast_confirmed = True
                        logger.warning("Replacing stuck tx at nonce=%d with a new batch", reuse_nonce)
                    else:
                        # The limit stops rapid bumping. Once the tx is stuck, allow one more bump per
                        # `stuck_tx_replace_sec` up to the fee caps, or an unchanged batch halts forever.
                        stuck = (
                            inflight.created_at > 0
                            and time.time() - inflight.created_at >= self.stuck_tx_replace_sec
                        )
                        # A transaction that the node accepted and then dropped has no fee floor. Send it
                        # again at today's fees: a bump could pass the cap while the price has fallen.
                        dropped = inflight.broadcast_confirmed and self._try_get_nonce("pending") == inflight.nonce
                        if inflight.bump_count >= max_fee_bumps and not stuck and not dropped:
                            raise KeeperTxPausedError(
                                f"nonce={inflight.nonce} reached lifetime max_fee_bumps "
                                f"({inflight.bump_count}/{max_fee_bumps}); manual intervention required"
                            )
                        reuse_nonce = inflight.nonce
                        sent_hashes = list(inflight.tx_hashes)
                        cur_bump_count = inflight.bump_count
                        if not dropped:
                            cur_bump_count += 1
                            min_max_fee = self._bump_fee(inflight.max_fee)
                            min_priority_fee = self._bump_fee(inflight.max_priority_fee)
                        prior_broadcast_confirmed = bool(inflight.broadcast_confirmed)
                        last_accepted = inflight if prior_broadcast_confirmed else None

            if reuse_nonce is not None:
                nonce: int | None = reuse_nonce
            elif self._private_key is not None:
                nonce = int(self.w3.eth.get_transaction_count(self.sender, "pending"))
            else:
                nonce = self._try_get_nonce("pending")

            if nonce is None and getattr(self, "_tx_state_path", None) is not None:
                raise RuntimeError("cannot_broadcast_without_nonce_when_wal_enabled")

            fee_params = self._build_fee_params(
                min_max_fee=min_max_fee,
                min_priority_fee=min_priority_fee,
            )
            if not fee_params and min_max_fee > 0:
                if min_priority_fee > 0:
                    fee_params = {
                        "maxFeePerGas": max(min_max_fee, min_priority_fee),
                        "maxPriorityFeePerGas": min_priority_fee,
                    }
                else:
                    fee_params = {"gasPrice": min_max_fee}

            self._check_fee_caps(
                fee_params,
                nonce=nonce,
                max_fee_cap=max_fee_cap,
                max_prio_cap=max_prio_cap,
            )

            while True:
                tx_params: dict[str, Any] = {"from": self.sender, "gas": gas, **fee_params}
                if nonce is not None:
                    tx_params["nonce"] = nonce

                if "maxFeePerGas" in fee_params:
                    cur_max_fee = int(fee_params["maxFeePerGas"])
                    cur_priority_fee = int(fee_params.get("maxPriorityFeePerGas", 0))
                else:
                    cur_max_fee = int(fee_params.get("gasPrice", 0))
                    cur_priority_fee = 0

                # Write-ahead persistence BEFORE broadcasting so a crash during or
                # right after broadcast never loses nonce, calldata_hash, or bump_count.
                pre_signed_raw: bytes | None = None
                if self._private_key is not None:
                    sign_params = dict(tx_params)
                    sign_params["chainId"] = chain_id
                    built = fn.build_transaction(sign_params)
                    signed = self.w3.eth.account.sign_transaction(built, self._private_key)
                    pre_signed_raw = bytes(signed.raw_transaction)
                    signed_hash = getattr(signed, "hash", None)
                    if signed_hash is not None:
                        pre_hash_hex = _tx_hash_to_hex(bytes(signed_hash))
                        if pre_hash_hex not in sent_hashes:
                            sent_hashes.append(pre_hash_hex)

                if nonce is not None:
                    self._set_inflight_tx(
                        PendingTxIntent(
                            chain_id=chain_id,
                            sender=self.sender,
                            nonce=nonce,
                            calldata_hash=calldata_hash,
                            tx_hashes=list(sent_hashes),
                            max_fee=cur_max_fee,
                            max_priority_fee=cur_priority_fee,
                            bump_count=cur_bump_count,
                            broadcast_confirmed=prior_broadcast_confirmed,
                        ),
                        jobs=getattr(self, "_next_jobs", ()),
                    )

                try:
                    if pre_signed_raw is not None:
                        tx_hash = bytes(self.w3.eth.send_raw_transaction(pre_signed_raw))
                    else:
                        tx_hash = self._send_once(fn, tx_params)
                except Exception as exc:
                    # If a prior attempt for this same nonce mined just before our replacement
                    # landed (e.g. "nonce too low"), return its receipt cleanly.
                    for prev_hex in reversed(sent_hashes):
                        mined = self._try_get_receipt(_tx_hash_to_bytes(prev_hex))
                        if mined is not None:
                            self._set_inflight_tx(None)
                            return mined
                    if nonce is not None:
                        confirmed_nonce = self._try_get_nonce("latest")
                        if confirmed_nonce is not None and confirmed_nonce > nonce:
                            self._set_inflight_tx(None)
                        elif last_accepted is not None and self._is_definite_pre_acceptance_rejection(exc):
                            # The node refused this attempt, so the last accepted tx still stands.
                            if "underpriced" in str(exc).lower():
                                # The node wants a higher fee than we recorded; bump from this one next.
                                last_accepted = replace(
                                    last_accepted,
                                    max_fee=max(cur_max_fee, last_accepted.max_fee),
                                    max_priority_fee=max(cur_priority_fee, last_accepted.max_priority_fee),
                                )
                            rejected = [h for h in sent_hashes if h not in last_accepted.tx_hashes]
                            books = self._books_without(nonce, calldata_hash, rejected)
                            self._set_inflight_tx(last_accepted, books=books)
                        elif (
                            not prior_broadcast_confirmed
                            and len(sent_hashes) == 1
                            and confirmed_nonce is not None
                            and confirmed_nonce <= nonce
                            and self._is_definite_pre_acceptance_rejection(exc)
                        ):
                            # Only attempt immediate cleanup on a definite pre-acceptance RPC
                            # rejection, and ONLY when BOTH:
                            #   a) pending nonce lookup succeeded AND pending_nonce == nonce, AND
                            #   b) get_transaction succeeded for every candidate hash AND returned None.
                            pending_nonce = self._try_get_nonce("pending")
                            if (
                                sent_hashes
                                and pending_nonce is not None
                                and pending_nonce == nonce
                            ):
                                all_absent = True
                                for cand_hex in sent_hashes:
                                    lookup_ok, tx_obj = self._try_get_transaction(
                                        _tx_hash_to_bytes(cand_hex)
                                    )
                                    if not lookup_ok or tx_obj is not None:
                                        all_absent = False
                                        break
                                if all_absent:
                                    self._set_inflight_tx(
                                        None, books=self._books_without(nonce, calldata_hash, sent_hashes)
                                    )
                    raise

                tx_hash_hex = _tx_hash_to_hex(tx_hash)
                hash_added = tx_hash_hex not in sent_hashes
                if hash_added:
                    sent_hashes.append(tx_hash_hex)
                if nonce is not None and (hash_added or not prior_broadcast_confirmed):
                    self._set_inflight_tx(
                        PendingTxIntent(
                            chain_id=chain_id,
                            sender=self.sender,
                            nonce=nonce,
                            calldata_hash=calldata_hash,
                            tx_hashes=list(sent_hashes),
                            max_fee=cur_max_fee,
                            max_priority_fee=cur_priority_fee,
                            bump_count=cur_bump_count,
                            broadcast_confirmed=True,
                        ),
                        jobs=getattr(self, "_next_jobs", ()),
                    )
                prior_broadcast_confirmed = True
                last_accepted = getattr(self, "_inflight_tx", None)

                try:
                    receipt = self.w3.eth.wait_for_transaction_receipt(
                        tx_hash, timeout=receipt_timeout
                    )
                    self._set_inflight_tx(None)
                    return receipt
                except TimeExhausted:
                    # Check whether this or any earlier same-nonce tx mined right at timeout.
                    for candidate_hex in reversed(sent_hashes):
                        late_receipt = self._try_get_receipt(_tx_hash_to_bytes(candidate_hex))
                        if late_receipt is not None:
                            self._set_inflight_tx(None)
                            return late_receipt

                    if cur_bump_count >= max_fee_bumps:
                        # Leave `self._inflight_tx` populated so the next cycle checks receipts
                        # or pauses without replacing with unrelated calldata.
                        logger.warning(
                            "Transaction %s (nonce=%s) timed out after %d/%d fee bump(s); keeping in-flight",
                            tx_hash_hex,
                            nonce,
                            cur_bump_count,
                            max_fee_bumps,
                        )
                        raise

                    next_min_max = self._bump_fee(cur_max_fee)
                    next_min_prio = self._bump_fee(cur_priority_fee)
                    fee_params = self._build_fee_params(
                        min_max_fee=next_min_max,
                        min_priority_fee=next_min_prio,
                    )
                    if not fee_params and next_min_max > 0:
                        if cur_priority_fee > 0:
                            fee_params = {
                                "maxFeePerGas": max(next_min_max, next_min_prio),
                                "maxPriorityFeePerGas": next_min_prio,
                            }
                        else:
                            fee_params = {"gasPrice": next_min_max}

                    self._check_fee_caps(
                        fee_params,
                        nonce=nonce,
                        max_fee_cap=max_fee_cap,
                        max_prio_cap=max_prio_cap,
                    )

                    cur_bump_count += 1
                    logger.warning(
                        "Transaction %s (nonce=%s) timed out; rebroadcasting same-nonce replacement "
                        "(bump %d/%d, fees=%s)",
                        tx_hash_hex,
                        nonce,
                        cur_bump_count,
                        max_fee_bumps,
                        fee_params,
                    )

    def _broadcast_jobs(
        self, batch: Sequence[tuple[ClaimEnvelope, str | None]], fn: Any, gas: int
    ) -> Any:
        """Broadcast a transaction that pays jobs, so that they are saved with it."""
        jobs = []
        for env, url in batch:
            channel = self._get_channel_state(env.channel, self._cycle_channels)
            jobs.append({
                "channel": "0x" + env.channel.hex(), "job": "0x" + env.receipt.job.hex(),
                "url": _public_url(url) if url else "", "payee": channel.provider,
                "amount": compute_charge(env.receipt.counters, channel.rates),
            })  # fmt: skip
        self._next_jobs = jobs
        try:
            return self._broadcast_tx(fn, gas)
        finally:
            self._next_jobs = []

    def _send_tx(self, fn: Any, *, strict_gas_estimate: bool = True) -> Any:
        """Simulate via `eth_call` at exact broadcast gas limit and broadcast only on success."""
        _sim, gas_to_use = self._simulate_and_estimate(fn)
        return self._broadcast_tx(fn, gas_to_use)

    # ------------------------------------------------------------------
    # Settlement & Batch Economics
    # ------------------------------------------------------------------

    @staticmethod
    def _monotonic_now() -> float:
        return time.monotonic()

    def _get_economics_config(self) -> KeeperConfig:
        cfg = getattr(self, "config", None)
        if isinstance(cfg, KeeperConfig):
            return cfg
        return KeeperConfig(
            min_batch_size=getattr(self, "min_batch_size", DEFAULT_MIN_BATCH_SIZE),
            max_batch_wait_seconds=getattr(
                self, "max_batch_wait_seconds", DEFAULT_MAX_BATCH_WAIT_SECONDS
            ),
            deadline_urgency_seconds=getattr(
                self, "deadline_urgency_seconds", DEFAULT_DEADLINE_URGENCY_SECONDS
            ),
            max_gas_cost_wei=getattr(self, "max_gas_cost_wei", None),
            min_batch_value_micro_usdc=getattr(
                self, "min_batch_value_micro_usdc", DEFAULT_MIN_BATCH_VALUE_MICRO_USDC
            ),
            eth_usd_price=getattr(self, "eth_usd_price", None),
            max_gas_to_value_ratio=getattr(self, "max_gas_to_value_ratio", None),
            max_batch_bytes=getattr(self, "max_batch_bytes", DEFAULT_MAX_BATCH_BYTES),
            l1_data_fee_per_byte_wei=getattr(self, "l1_data_fee_per_byte_wei", None),
        )

    def _record_claim_first_seen(
        self,
        key: tuple[bytes, bytes],
        now_mono: float,
    ) -> float:
        first_seen: dict[tuple[bytes, bytes], float] | None = getattr(
            self, "_claim_first_seen", None
        )
        if first_seen is None:
            first_seen = {}
            self._claim_first_seen = first_seen
        existing = first_seen.get(key)
        if existing is not None:
            return existing
        while len(first_seen) >= _MAX_FIRST_SEEN_CACHE:
            first_seen.pop(next(iter(first_seen)), None)
        first_seen[key] = now_mono
        return now_mono

    def _clear_claim_first_seen(self, key: tuple[bytes, bytes]) -> None:
        first_seen: dict[tuple[bytes, bytes], float] | None = getattr(
            self, "_claim_first_seen", None
        )
        if first_seen is not None:
            first_seen.pop(key, None)

    def _estimate_gas_price_wei(self) -> int:
        """Estimate current effective gas price in wei (`baseFeePerGas + priorityFee` or legacy `gasPrice`)."""
        base_fee: int | None = None
        try:
            latest = self.w3.eth.get_block("latest")
            raw_base = (
                latest.get("baseFeePerGas")
                if isinstance(latest, Mapping)
                else getattr(latest, "baseFeePerGas", None)
            )
            if raw_base is not None:
                base_fee = int(raw_base)
        except Exception:
            base_fee = None

        if base_fee is not None:
            return max(0, base_fee) + max(0, self._priority_fee())

        try:
            return max(0, int(self.w3.eth.gas_price))
        except Exception:
            return 0

    def _estimate_batch_gas_units(
        self,
        live_batch: Sequence[tuple[ClaimEnvelope, str | None]],
        *,
        use_single_claim: bool,
    ) -> int:
        """Estimate gas units for submitting `live_batch` via `claim` or `settleMany`."""
        if not live_batch:
            return 0
        if len(live_batch) == 1 and use_single_claim:
            env = live_batch[0][0]
            try:
                fn = self.contract.functions.claim(*env.as_claim_args())
                est = int(fn.estimate_gas({"from": self.sender}))
                if est > 0:
                    return est
            except Exception:
                pass
            return _estimate_entry_gas(env)

        try:
            entries = [env.as_claim_args() for env, _ in live_batch]
            fn = self.contract.functions.settleMany(entries)
            est = int(fn.estimate_gas({"from": self.sender}))
            if est > 0:
                return est
        except Exception:
            pass
        return 50_000 + sum(_estimate_entry_gas(env) for env, _ in live_batch)

    def _estimate_batch_gas_cost_wei(
        self,
        live_batch: Sequence[tuple[ClaimEnvelope, str | None]],
        *,
        use_single_claim: bool,
    ) -> int:
        """Estimate total transaction gas cost in wei for `live_batch`, including L1 calldata fee allowance."""
        gas_units = self._estimate_batch_gas_units(
            live_batch, use_single_claim=use_single_claim
        )
        gas_price_wei = self._estimate_gas_price_wei()
        calldata_bytes = sum(
            len(env.encrypted) + len(env.voucher_sig) + len(env.witness_sig)
            for env, _ in live_batch
        )
        cfg = self._get_economics_config()
        if cfg.l1_data_fee_per_byte_wei is not None:
            l1_data_cost_wei = calldata_bytes * cfg.l1_data_fee_per_byte_wei
        else:
            l1_data_cost_wei = calldata_bytes * DEFAULT_L1_CALLDATA_GAS_PER_BYTE * gas_price_wei
        return gas_units * gas_price_wei + l1_data_cost_wei

    def _saw_draining(self, origin: str, draining: bool) -> None:
        origins: set[str] = self.__dict__.setdefault("_draining_origins", set())
        if draining:
            origins.add(origin)
        else:
            origins.discard(origin)
            self._end_drain_spell(origin)

    def _end_drain_spell(self, origin: str) -> None:
        """Count the time since the rules were first lifted against the allowance of this provider."""
        spell = self.__dict__.get("_drain_spells", {}).get(origin)
        if spell is not None and spell[2] is not None:
            spell[1] += self._monotonic_now() - spell[2]
            spell[2] = None

    def _honours_draining(self, origin: str) -> bool:
        """A provider chooses what it says, so its word lifts the gas rules only for a limited time.

        Not kept over a restart: a provider cannot restart the keeper, and each restart allows one more window.
        """
        now = self._monotonic_now()
        spells: dict[str, list[Any]] = self.__dict__.setdefault("_drain_spells", {})
        spell = spells.get(origin)  # [start of the period, seconds used in it, start of the present spell]
        if spell is None or now - spell[0] >= DRAINING_PERIOD_SEC:
            spell = spells[origin] = [now, 0.0, None]
        if spell[2] is None:
            spell[2] = now
        return spell[1] + now - spell[2] < DRAINING_HONOUR_SEC

    def _new_gas_budget(self) -> _CycleGasBudget:
        return _CycleGasBudget(
            getattr(self, "max_gas_per_cycle", DEFAULT_MAX_GAS_PER_CYCLE),
            getattr(self, "max_gas_per_provider_per_cycle", DEFAULT_MAX_GAS_PER_PROVIDER_PER_CYCLE),
            getattr(self, "_daily_gas", None),
        )

    def _evaluate_batch_economics(
        self,
        live_batch: Sequence[tuple[ClaimEnvelope, str | None]],
        *,
        channel_cache: Mapping[bytes, _ChannelSnapshot],
        batch_now: int,
        use_single_claim: bool,
    ) -> str | None:
        """Return a deferral reason if `live_batch` should be held, or None to submit immediately."""
        cfg = self._get_economics_config()
        has_size_guard = cfg.min_batch_size > 1
        has_value_guard = cfg.min_batch_value_micro_usdc > 0
        has_gas_cap = cfg.max_gas_cost_wei is not None
        has_ratio_guard = (
            cfg.eth_usd_price is not None and cfg.max_gas_to_value_ratio is not None
        )
        if not (has_size_guard or has_value_guard or has_gas_cap or has_ratio_guard):
            return None

        # The owner waits for these jobs before it stops the machine.
        draining = getattr(self, "_draining_origins", ())
        if draining and any(
            origin in draining and self._honours_draining(origin)
            for origin in {self._origin_key(url) for _env, url in live_batch}
        ):
            return None

        # SAFETY INVARIANT: if ANY ready claim's deadline is within `deadline_urgency_seconds`
        # of `batch_now`, ALWAYS bypass min_batch_size and profitability holds and submit now.
        for env, _url in live_batch:
            ch_snap = channel_cache.get(env.channel)
            effective_deadline = (
                min(env.valid_until, ch_snap.deadline)
                if ch_snap is not None
                else env.valid_until
            )
            if effective_deadline - batch_now <= cfg.deadline_urgency_seconds:
                return None

        now_mono = self._monotonic_now()
        first_seen_times = [
            self._record_claim_first_seen((env.channel, env.receipt.job), now_mono)
            for env, _url in live_batch
        ]
        oldest_wait = now_mono - min(first_seen_times) if first_seen_times else 0.0
        # Holding until the deadline is near would lose the job if the keeper then has an outage.
        wait_expired = oldest_wait >= (cfg.max_batch_wait_seconds or DEFAULT_HOLD_SECONDS)
        if oldest_wait >= max(cfg.max_batch_wait_seconds, DEFAULT_HOLD_SECONDS):
            return None

        if has_size_guard and len(live_batch) < cfg.min_batch_size and not wait_expired:
            return "min_batch_size"

        batch_value_micro_usdc = 0
        if has_value_guard or has_ratio_guard:
            for env, _url in live_batch:
                ch_snap = channel_cache.get(env.channel)
                if ch_snap is not None:
                    batch_value_micro_usdc += compute_charge(env.receipt.counters, ch_snap.rates)
                else:
                    batch_value_micro_usdc += env.ceiling

        if (
            has_value_guard
            and batch_value_micro_usdc < cfg.min_batch_value_micro_usdc
            and not wait_expired
        ):
            return "min_batch_value"

        if has_gas_cap or has_ratio_guard:
            est_gas_cost_wei = self._estimate_batch_gas_cost_wei(
                live_batch, use_single_claim=use_single_claim
            )
            if has_gas_cap and cfg.max_gas_cost_wei is not None:
                if est_gas_cost_wei > cfg.max_gas_cost_wei:
                    return "max_gas_cost_wei"
            if (
                has_ratio_guard
                and cfg.eth_usd_price is not None
                and cfg.max_gas_to_value_ratio is not None
            ):
                gas_cost_usd = (est_gas_cost_wei / 1e18) * cfg.eth_usd_price
                batch_value_usd = batch_value_micro_usdc / 1_000_000.0
                if batch_value_usd <= 0.0:
                    if gas_cost_usd > 0.0:
                        return "max_gas_to_value_ratio"
                elif (gas_cost_usd / batch_value_usd) > cfg.max_gas_to_value_ratio:
                    return "max_gas_to_value_ratio"

        return None

    def _partition_batches(
        self,
        eligible: Sequence[tuple[ClaimEnvelope, str | None]],
    ) -> list[list[tuple[ClaimEnvelope, str | None]]]:
        """Pack eligible envelopes into gas- and calldata-bounded batches respecting `max_batch`, `gas_limit`, and `max_batch_bytes`."""
        gas_budget = max(300_000, int(self.gas_limit * 0.9))
        byte_budget = int(getattr(self, "max_batch_bytes", DEFAULT_MAX_BATCH_BYTES))
        batches: list[list[tuple[ClaimEnvelope, str | None]]] = []
        current: list[tuple[ClaimEnvelope, str | None]] = []
        current_gas = 50_000  # base tx + settleMany overhead
        current_bytes = 0

        for entry in eligible:
            env = entry[0]
            est = _estimate_entry_gas(env)
            entry_bytes = len(env.encrypted)
            if current and (
                len(current) >= self.max_batch
                or current_gas + est > gas_budget
                or current_bytes + entry_bytes > byte_budget
            ):
                batches.append(current)
                current = []
                current_gas = 50_000
                current_bytes = 0
            current.append(entry)
            current_gas += est
            current_bytes += entry_bytes

        if current:
            batches.append(current)
        return batches

    def settle_once(
        self,
        envelopes: Sequence[ClaimEnvelope] | None = None,
        *,
        provider_urls: Sequence[str] | None = None,
        filter_expired: bool = True,
        use_single_claim: bool = True,
    ) -> SettlementReport:
        """Interleave bounded per-origin polling (1 page/pass) with earliest-expiry settlement."""
        prev_defer = getattr(self, "_defer_quarantine_flush", False)
        self._defer_quarantine_flush = True
        try:
            if envelopes is not None:
                return self._settle_sourced(
                    [(env, None) for env in envelopes],
                    filter_expired=filter_expired,
                    use_single_claim=use_single_claim,
                )

            self.reload_providers()
            wait = MARKET_FIRST_CHECK_SEC if self._first_cycle else 0.0
            if self.wait_for_every_check:
                wait = self._longest_market_check()
            self._check_market_origins(wait)
            self._first_cycle = False
            report = SettlementReport()
            try:
                report.acknowledged.extend(self.reconcile_pending())
            except Exception:
                pass

            urls = list(provider_urls) if provider_urls is not None else self.provider_urls
            if not urls:
                if self.providers_config_path is not None and not self._said_nobody:
                    self._said_nobody = True
                    logger.info("The provider configuration is empty: the keeper serves nobody until one is added")
                return report
            self._said_nobody = False
            # Start with another provider each time, so that the first ones cannot always use up the gas of a cycle.
            first = self._cycles % len(urls)
            self._cycles += 1
            urls = urls[first:] + urls[:first]

            max_pages = getattr(self, "max_pages_per_origin", DEFAULT_MAX_PAGES_PER_ORIGIN)
            max_bytes = getattr(self, "max_bytes_per_origin", DEFAULT_MAX_BYTES_PER_ORIGIN)
            max_rows = getattr(self, "max_rows_per_origin", DEFAULT_MAX_ROWS_PER_ORIGIN)
            max_poll_time = getattr(self, "max_poll_time_per_origin", DEFAULT_MAX_POLL_SECONDS_PER_ORIGIN)
            cursors: dict[str, str | None] | None = getattr(self, "_poll_cursors", None)
            if cursors is None:
                cursors = {}
                self._poll_cursors = cursors
            deferred_offsets: dict[str, int] | None = getattr(self, "_deferred_page_offsets", None)
            if deferred_offsets is None:
                deferred_offsets = {}
                self._deferred_page_offsets = deferred_offsets

            origin_states: list[dict[str, Any]] = []
            for url in urls:
                base = f"{url.rstrip('/')}/v1/outbox"
                init_cursor = cursors.get(base)
                origin_states.append(
                    {
                        "url": url,
                        "pages": 0,
                        "bytes": 0,
                        "rows": 0,
                        "elapsed": 0.0,
                        "done": False,
                        "seen_cursors": {init_cursor} if init_cursor else set(),
                    }
                )

            seen: set[tuple[bytes, bytes]] = set()
            seen_paid_by_origin: set[tuple[str, bytes, bytes]] = set()
            channel_cache: dict[bytes, _ChannelSnapshot] = {}
            channel_lookups_by_origin: dict[str, int] = {}
            gas_budget = self._new_gas_budget()
            # R4-M1: Fetch the current chain head ONCE at the start of this cycle; never reuse
            # a cached timestamp across cycles or across chain reorgs.
            cycle_chain_time: int | None = None
            if filter_expired:
                try:
                    _head_num, _head_hash, cycle_chain_time = self._fetch_cycle_head()
                except Exception:
                    cycle_chain_time = None
            report.chain_time = cycle_chain_time

            for _pass_idx in range(max_pages):
                any_polled = False

                # M-15: True per-origin round-robin: poll 1 bounded page from Origin A ->
                # immediately settle Origin A's eligible claims -> move to Origin B -> etc.
                for state in origin_states:
                    if state["done"]:
                        continue
                    if self._tx_halted_in_report(report):
                        break
                    if not gas_budget.can_afford_cycle(1):
                        break
                    remaining_time = max_poll_time - state["elapsed"]
                    remaining_bytes = max_bytes - state["bytes"]
                    remaining_rows = max_rows - state["rows"]
                    if (
                        state["pages"] >= max_pages
                        or remaining_time <= 0
                        or remaining_bytes <= 0
                        or remaining_rows <= 0
                    ):
                        state["done"] = True
                        continue

                    url = state["url"]
                    base = f"{url.rstrip('/')}/v1/outbox"
                    page_meta: dict[str, Any] = {}
                    t0 = time.monotonic()
                    try:
                        page_envs, has_more, page_bytes, requests_used = self._poll_outbox_page(
                            url,
                            remaining_time=remaining_time,
                            remaining_bytes=remaining_bytes,
                            remaining_rows=remaining_rows,
                            seen_cursors=state["seen_cursors"],
                            page_meta=page_meta,
                        )
                    except Exception as exc:
                        self._end_drain_spell(self._origin_key(url))
                        state["elapsed"] += time.monotonic() - t0
                        state["done"] = True
                        if state["pages"] == 0:
                            report.provider_errors[url] = str(exc)
                        continue

                    state["elapsed"] += time.monotonic() - t0
                    state["pages"] += requests_used
                    state["bytes"] += page_bytes
                    state["rows"] += len(page_envs)
                    any_polled = True
                    report.polled.add(url)
                    if not has_more:
                        state["done"] = True

                    item_cursors: list[str | None] = page_meta.get("item_cursors", [])
                    start_cursor: str | None = page_meta.get("start_cursor")
                    base_offset = 0
                    saved_offset = deferred_offsets.pop(base, 0)
                    if saved_offset > 0 and saved_offset < len(page_envs):
                        page_envs = page_envs[saved_offset:]
                        item_cursors = item_cursors[saved_offset:]
                        base_offset = saved_offset

                    if page_envs:
                        held_before = report.deferred_count
                        try:
                            first_deferred_idx = self._settle_pass(
                                [(env, url) for env in page_envs],
                                report=report,
                                seen=seen,
                                seen_paid_by_origin=seen_paid_by_origin,
                                channel_cache=channel_cache,
                                channel_lookups_by_origin=channel_lookups_by_origin,
                                cycle_chain_time=cycle_chain_time,
                                gas_budget=gas_budget,
                                filter_expired=filter_expired,
                                use_single_claim=use_single_claim,
                            )
                        except Exception as exc:  # The other providers must still be served.
                            logger.error("Could not settle the jobs of %s: %s", url, type(exc).__name__)
                            report.errors.append(f"a provider's jobs failed: {type(exc).__name__}")
                            state["done"] = True
                            continue
                        if report.deferred_count > held_before:
                            # Read from the start again: a newer job that ends sooner comes before the held one.
                            cursors.pop(base, None)
                            deferred_offsets.pop(base, None)
                            state["done"] = True
                        elif first_deferred_idx is not None:
                            # R5-M1: Preserve the first deferred cursor/offset so the next
                            # settle_once() cycle resumes there instead of re-scanning the same
                            # capped channels forever and starving later payable claims.
                            prev_item_cursor = (
                                item_cursors[first_deferred_idx - 1]
                                if first_deferred_idx > 0 and first_deferred_idx - 1 < len(item_cursors)
                                else None
                            )
                            if prev_item_cursor:
                                cursors[base] = prev_item_cursor
                                deferred_offsets.pop(base, None)
                            elif first_deferred_idx == 0 and base_offset == 0:
                                if start_cursor is not None:
                                    cursors[base] = start_cursor
                                else:
                                    cursors.pop(base, None)
                                deferred_offsets.pop(base, None)
                            else:
                                if start_cursor is not None:
                                    cursors[base] = start_cursor
                                else:
                                    cursors.pop(base, None)
                                deferred_offsets[base] = base_offset + first_deferred_idx
                            state["done"] = True
                        if self._tx_halted_in_report(report):
                            break
                        if not gas_budget.can_afford_cycle(1):
                            break

                if self._tx_halted_in_report(report):
                    break
                if not any_polled or all(s["done"] for s in origin_states):
                    break
                if not gas_budget.can_afford_cycle(1):
                    break

            return report
        finally:
            self._defer_quarantine_flush = prev_defer
            if not prev_defer:
                self._flush_quarantine()

    def settle_envelopes(
        self,
        envelopes: Sequence[ClaimEnvelope],
        *,
        provider_url: str | None = None,
        filter_expired: bool = True,
        use_single_claim: bool = True,
    ) -> SettlementReport:
        """Filter, batch, and submit a list of `ClaimEnvelope` objects."""
        sourced = [(env, provider_url) for env in envelopes]
        return self._settle_sourced(
            sourced,
            filter_expired=filter_expired,
            use_single_claim=use_single_claim,
        )

    def _settle_sourced(
        self,
        sourced: Sequence[tuple[ClaimEnvelope, str | None]],
        *,
        filter_expired: bool,
        use_single_claim: bool,
    ) -> SettlementReport:
        prev_defer = getattr(self, "_defer_quarantine_flush", False)
        self._defer_quarantine_flush = True
        try:
            report = SettlementReport()
            # First reconcile any previously mined provisional settlements (isolated per origin).
            try:
                report.acknowledged.extend(self.reconcile_pending())
            except Exception:
                pass
            if not sourced:
                return report

            seen: set[tuple[bytes, bytes]] = set()
            seen_paid_by_origin: set[tuple[str, bytes, bytes]] = set()
            channel_cache: dict[bytes, _ChannelSnapshot] = {}
            channel_lookups_by_origin: dict[str, int] = {}
            gas_budget = self._new_gas_budget()
            # R4-M1: Fetch the current chain head ONCE for this settlement cycle.
            cycle_chain_time: int | None = None
            if filter_expired:
                try:
                    _head_num, _head_hash, cycle_chain_time = self._fetch_cycle_head()
                except Exception:
                    cycle_chain_time = None
            self._settle_pass(
                sourced,
                report=report,
                seen=seen,
                seen_paid_by_origin=seen_paid_by_origin,
                channel_cache=channel_cache,
                channel_lookups_by_origin=channel_lookups_by_origin,
                cycle_chain_time=cycle_chain_time,
                gas_budget=gas_budget,
                filter_expired=filter_expired,
                use_single_claim=use_single_claim,
            )
            return report
        finally:
            self._defer_quarantine_flush = prev_defer
            if not prev_defer:
                self._flush_quarantine()

    def _log_left_out(self, exc: Exception) -> None:
        """Say what failed and where, at most once an hour for each. Never the text: it can hold the RPC URL."""
        place = "?"
        for frame in traceback.extract_tb(exc.__traceback__):
            if frame.filename == __file__:
                place = f"{frame.name}, line {frame.lineno}"
        kind = type(exc).__name__
        if isinstance(exc, OSError) and exc.errno in errno.errorcode:
            kind += f" {errno.errorcode[exc.errno]}"
        logged: dict[tuple[str, str], float] = self.__dict__.setdefault("_logged_failures", {})
        now = self._monotonic_now()
        if now - logged.get((kind, place), -math.inf) >= REPEAT_SECONDS:
            logged[(kind, place)] = now
            logger.error("Jobs were left out after an error: %s in %s", kind, place)

    def _skip_unread(self, env: ClaimEnvelope, url: str | None, exc: Exception, report: SettlementReport) -> None:
        """Leave out one job that the node did not answer for, for a short time."""
        logger.debug("Node error for job 0x%s: %s", env.receipt.job.hex(), type(exc).__name__)
        self._log_left_out(exc)
        self._record_transient_cooldown(env, origin=url)
        report.node_errors += 1
        report.skipped.append(
            SkippedJob(channel=env.channel, job=env.receipt.job, reason="node_error", provider_url=url)
        )

    def _settle_pass(
        self,
        sourced: Sequence[tuple[ClaimEnvelope, str | None]],
        *,
        report: SettlementReport,
        seen: set[tuple[bytes, bytes]],
        channel_cache: dict[bytes, _ChannelSnapshot],
        gas_budget: _CycleGasBudget,
        filter_expired: bool,
        use_single_claim: bool,
        seen_paid_by_origin: set[tuple[str, bytes, bytes]] | None = None,
        channel_lookups_by_origin: dict[str, int] | None = None,
        cycle_chain_time: int | None = None,
    ) -> int | None:
        if seen_paid_by_origin is None:
            seen_paid_by_origin = set()
        if channel_lookups_by_origin is None:
            channel_lookups_by_origin = {}
        self._cycle_channels = channel_cache

        anchor_num: int | None = None
        now: int | None = None

        def _ensure_chain_head() -> tuple[int | None, int]:
            nonlocal anchor_num, now
            if now is None:
                try:
                    anchor_num = int(self._anchor_block()["number"])
                except Exception:
                    anchor_num = None  # Nothing counts as final in this pass.
                now = int(self.w3.eth.get_block("latest")["timestamp"])
            return anchor_num, now

        max_lookups = getattr(
            self, "max_channel_lookups_per_origin", DEFAULT_MAX_CHANNEL_LOOKUPS_PER_ORIGIN
        )
        eligible: list[tuple[ClaimEnvelope, str | None]] = []
        idx_by_key: dict[tuple[bytes, bytes], int] = {}
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None, int | None, bytes | None]]] = {}
        first_deferred_idx: int | None = None

        for idx, (env, url) in enumerate(sourced):
            key = (env.channel, env.receipt.job)
            origin_k = self._origin_key(url)
            if url is not None:
                report.deadlines.setdefault(origin_k, {})[key] = env.valid_until
            # M-17: `seen` only contains fully-validated unpaid keys; already-paid deduplication
            # is scoped per origin so one replica can never suppress another replica's ACK.
            if key in seen or (origin_k, key[0], key[1]) in seen_paid_by_origin:
                continue

            # R3-M3 Step 1: Pure offline structure, length, and commitment verification (0 RPC).
            # M-18: pre-auth / local-validation failures stay in bounded memory only (never disk).
            commit_err = self._verify_envelope_commitments(env)
            if commit_err is not None:
                self._record_local_invalid(env, origin=url)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason=commit_err,
                        provider_url=url,
                    )
                )
                continue

            # R3-M3 Step 2: Check local in-memory, short-TTL cooldown, and persisted quarantine (0 RPC).
            if self.is_quarantined(env, origin=url):
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="quarantined",
                        provider_url=url,
                    )
                )
                continue

            # R3-M3 Step 3: Offline meter recovery & origin-meter allowlist check BEFORE any `state(channel)` RPC.
            sep = self._domain_separator()
            try:
                recovered_meter = recover_signer(
                    receipt_digest(sep, env.channel, env.receipt),
                    env.witness_sig,
                )
            except ValueError:
                self._record_local_invalid(env, origin=url)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="local_invalid:invalid_receipt_sig",
                        provider_url=url,
                    )
                )
                continue

            if not self._is_origin_meter_allowed(url, recovered_meter):
                self._record_local_invalid(env, origin=url)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="local_invalid:untrusted_origin_identity",
                        provider_url=url,
                    )
                )
                continue

            # R4-M1 / R5-L1 Step 4: Check deadline margin against fresh per-cycle chain head
            # timestamp. Rows inside the margin will not be broadcast, but we still check
            # confirmed `paidJob` (for origin-authorized channels within lookup cap) so
            # externally settled jobs inside the margin get ACKed instead of expiring.
            expiring_soon = bool(
                filter_expired
                and cycle_chain_time is not None
                and env.valid_until <= cycle_chain_time + self.deadline_margin_sec
            )

            # R3-M3 / R5-M1 Step 5: Cap uncached `state(channel)` RPC lookups per origin per cycle.
            if env.channel not in channel_cache and url is not None:
                used_lookups = channel_lookups_by_origin.get(origin_k, 0)
                if used_lookups >= max_lookups:
                    if expiring_soon:
                        report.expired_filtered.append(key)
                        report.skipped.append(
                            SkippedJob(
                                channel=env.channel,
                                job=env.receipt.job,
                                reason="expiring_soon",
                                provider_url=url,
                            )
                        )
                        continue
                    if first_deferred_idx is None:
                        first_deferred_idx = idx
                    report.skipped.append(
                        SkippedJob(
                            channel=env.channel,
                            job=env.receipt.job,
                            reason="channel_lookup_budget_exceeded",
                            provider_url=url,
                        )
                    )
                    continue
                channel_lookups_by_origin[origin_k] = used_lookups + 1

            # H-3, M-13 & M-17 Step 6: Fetch channel terms (cached per cycle) and verify
            # origin-to-(provider, meter) binding + EIP-712 signatures BEFORE any `paidJob` RPC.
            try:
                ch_snap = self._get_channel_state(env.channel, channel_cache)
            except Exception as exc:
                self._skip_unread(env, url, exc, report)
                continue
            if ch_snap.buyer == ZERO_ADDRESS:
                # M-13: An absent channel (e.g., unconfirmed or reorged) has zeroed terms;
                # apply the short 5s cooldown instead of long identity-mismatch quarantine.
                self._record_transient_cooldown(env, origin=url)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="local_invalid:channel_inactive",
                        provider_url=url,
                    )
                )
                continue
            if not self._is_origin_identity_allowed(url, ch_snap):
                self._record_local_invalid(env, origin=url)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="local_invalid:untrusted_origin_identity",
                        provider_url=url,
                    )
                )
                continue

            if url is not None:
                report.deadlines[origin_k][key] = min(env.valid_until, ch_snap.deadline)
            static_err = self._verify_envelope_static_rules(env, ch_snap)
            if static_err is not None:
                if static_err == "local_invalid:channel_inactive":
                    self._record_transient_cooldown(env, origin=url)
                else:
                    self._record_local_invalid(env, origin=url)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason=static_err,
                        provider_url=url,
                    )
                )
                continue

            # R3-M3 Step 7: ONLY after all offline, origin-binding, and signature checks pass,
            # read chain head and check `paidJob` on-chain.
            try:
                cur_anchor_num, cur_now = _ensure_chain_head()
                paid_final = cur_anchor_num is not None and self._paid_at_anchor(env, cur_anchor_num)
                paid_latest = not (paid_final or expiring_soon) and bool(
                    self.contract.functions.paidJob(env.channel, env.receipt.job).call()
                )
            except Exception as exc:
                self._skip_unread(env, url, exc, report)
                continue

            if paid_final:
                seen_paid_by_origin.add((origin_k, key[0], key[1]))
                self._clear_claim_first_seen(key)
                report.already_paid.append(key)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="already_paid",
                        provider_url=url,
                    )
                )
                if url is not None:
                    to_ack.setdefault(url, []).append(
                        self._known_settlement_ack_entry(env.channel, env.receipt.job)
                    )
                continue

            # Never sent, however close its end is.
            minimum = self._min_job.get(origin_k)
            if not paid_latest and minimum and compute_charge(env.receipt.counters, ch_snap.rates) < minimum:
                self._clear_claim_first_seen(key)
                if key not in self._refused:
                    self.refused_total += 1
                    while len(self._refused) >= _MAX_FIRST_SEEN_CACHE:
                        del self._refused[next(iter(self._refused))]
                    self._refused[key] = origin_k
                report.refused.append(key)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel, job=env.receipt.job, reason="below_min_job", provider_url=url
                    )
                )
                continue
            self._refused.pop(key, None)

            # R5-L1: Inside deadline margin and not confirmed paid — do not broadcast.
            if expiring_soon:
                self._clear_claim_first_seen(key)
                report.expired_filtered.append(key)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="expiring_soon",
                        provider_url=url,
                    )
                )
                continue

            # If paid at latest but not yet at anchor, avoid duplicate submission without premature ack.
            if paid_latest:
                seen_paid_by_origin.add((origin_k, key[0], key[1]))
                self._clear_claim_first_seen(key)
                report.already_paid.append(key)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="pending_finality",
                        provider_url=url,
                    )
                )
                continue

            if filter_expired and env.valid_until <= cur_now + self.deadline_margin_sec:
                self._clear_claim_first_seen(key)
                report.expired_filtered.append(key)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="expiring_soon",
                        provider_url=url,
                    )
                )
                continue

            live_err = self._verify_envelope_live_rules(env, ch_snap, now=cur_now)
            if live_err is not None:
                # M-13: Live channel rules (`channel_inactive`, `expired`, `cap_exceeded`) are
                # reorg-sensitive; use the short 5s in-memory cooldown instead of long quarantine.
                self._record_transient_cooldown(env, origin=url)
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason=live_err,
                        provider_url=url,
                    )
                )
                continue

            # Before batching, so that a provider without gas left for today costs no simulation.
            if not gas_budget.can_afford_provider(url, 1):
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="provider_gas_budget_exceeded",
                        provider_url=url,
                    )
                )
                continue

            # M-17: Deduplicate `(channel, job)` ONLY after all validation checks pass.
            seen.add(key)
            idx_by_key[key] = idx
            eligible.append((env, url))

        # Schedule claims globally by earliest effective expiry (`min(valid_until, channel.deadline)`) first
        # so claims with imminent channel deadlines are never queued behind longer-lived claims.
        eligible.sort(
            key=lambda item: (
                min(item[0].valid_until, channel_cache[item[0].channel].deadline)
                if item[0].channel in channel_cache
                else item[0].valid_until
            )
        )

        for batch in self._partition_batches(eligible):
            if self._tx_halted_in_report(report):
                self._skip_halted_batch(batch, report)
                continue
            try:
                # Re-check chain timestamp immediately before every batch submission.
                batch_now = int(self.w3.eth.get_block("latest")["timestamp"])
                live_batch: list[tuple[ClaimEnvelope, str | None]] = []
                for env, url in batch:
                    ch_snap = channel_cache.get(env.channel)
                    eff_deadline = (
                        min(env.valid_until, ch_snap.deadline)
                        if ch_snap is not None
                        else env.valid_until
                    )
                    if filter_expired and eff_deadline <= batch_now + self.deadline_margin_sec:
                        self._clear_claim_first_seen((env.channel, env.receipt.job))
                        report.expired_filtered.append((env.channel, env.receipt.job))
                        report.skipped.append(
                            SkippedJob(
                                channel=env.channel,
                                job=env.receipt.job,
                                reason="expiring_soon",
                                provider_url=url,
                            )
                        )
                        continue
                    live_batch.append((env, url))
                if live_batch:
                    defer_reason = self._evaluate_batch_economics(
                        live_batch,
                        channel_cache=channel_cache,
                        batch_now=batch_now,
                        use_single_claim=use_single_claim,
                    )
                    if defer_reason is not None:
                        report.deferred_count += len(live_batch)
                        report.deferred_reasons[defer_reason] = (
                            report.deferred_reasons.get(defer_reason, 0) + len(live_batch)
                        )
                        report.held.update((env.channel, env.receipt.job) for env, _url in live_batch)
                        for env, _url in live_batch:
                            src_idx = idx_by_key.get((env.channel, env.receipt.job))
                            if src_idx is not None and (
                                first_deferred_idx is None or src_idx < first_deferred_idx
                            ):
                                first_deferred_idx = src_idx
                        continue
                    self._submit_batch(
                        live_batch,
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
            except Exception as exc:  # The other batches must still be submitted.
                for env, url in batch:
                    self._skip_unread(env, url, exc, report)

        # A job is in the ledger before it is acknowledged.
        if to_ack and not self._settle_books(jobs=[item for items in to_ack.values() for item in items]):
            to_ack.clear()
        for url, ack_items in to_ack.items():
            try:
                acked = self.ack_outbox_items(url, ack_items)
                report.acknowledged.extend(acked)
            except Exception as exc:
                report.provider_errors[url] = str(exc)

        return first_deferred_idx

    def _try_direct_claim(
        self,
        env: ClaimEnvelope,
        url: str | None,
        report: SettlementReport,
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None, int | None, bytes | None]]],
        gas_budget: _CycleGasBudget,
        *,
        index: int = 0,
        fallback_reason: str = "simulation_failed",
        fallback_tx_hash: bytes | None = None,
        fallback_revert_data: bytes = b"",
    ) -> bool:
        """Simulate and submit a direct `claim(...)`, returning True if settled or already paid."""
        key = (env.channel, env.receipt.job)
        if self._paid_at_anchor(env):
            report.already_paid.append(key)
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="already_paid",
                    index=index,
                    provider_url=url,
                )
            )
            if url is not None:
                to_ack.setdefault(url, []).append(
                    self._known_settlement_ack_entry(env.channel, env.receipt.job)
                )
            return True

        if self.contract.functions.paidJob(env.channel, env.receipt.job).call():
            report.already_paid.append(key)
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="pending_finality",
                    index=index,
                    provider_url=url,
                )
            )
            return True

        fn = self.contract.functions.claim(*env.as_claim_args())
        try:
            _sim, gas_to_use = self._simulate_and_estimate(fn)
        except (ContractLogicError, Web3Exception, ValueError, OSError, TimeoutError) as exc:
            # M-13: Never inherit a deterministic batch error when direct simulation fails
            # with a transient RPC/network error. Only quarantine when the direct path itself
            # confirms a deterministic contract revert selector; treat reorg-sensitive reverts
            # (`InvalidOrPaidJob`, `ChannelInactive`, `CapExceeded`) as a short 5s in-memory cooldown.
            if _is_deterministic_error(exc):
                self._record_failure(env, deterministic=True, origin=url, persist=True)
            elif _is_reorg_sensitive_error(exc):
                self._record_transient_cooldown(env, origin=url)
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason=fallback_reason,
                    index=index,
                    tx_hash=fallback_tx_hash,
                    provider_url=url,
                    revert_data=fallback_revert_data,
                )
            )
            return False

        if not gas_budget.can_afford_cycle(gas_to_use):
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="cycle_gas_budget_exceeded",
                    index=index,
                    provider_url=url,
                )
            )
            return False
        if not gas_budget.can_afford_provider(url, gas_to_use):
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="provider_gas_budget_exceeded",
                    index=index,
                    provider_url=url,
                )
            )
            return False

        try:
            receipt = self._broadcast_jobs([(env, url)], fn, gas_to_use)
        except TimeExhausted:
            # P0 #5: Tx is still pending in the mempool and tracked in `self._inflight_tx`.
            self._mark_tx_halted(report, "tx_timeout_pending")
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="tx_timeout_pending",
                    index=index,
                    provider_url=url,
                )
            )
            return False
        except PendingTxConflictError as exc:
            report.errors.append(str(exc))
            self._mark_tx_halted(report, "tx_conflict_pending")
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="tx_conflict_pending",
                    index=index,
                    provider_url=url,
                )
            )
            return False
        except KeeperTxPausedError as exc:
            report.errors.append(str(exc))
            self._mark_tx_halted(report, "tx_paused")
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="tx_paused",
                    index=index,
                    provider_url=url,
                )
            )
            return False
        except KeeperWalError as exc:
            report.errors.append(str(exc))
            self._mark_tx_halted(report, "tx_wal_error")
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="tx_wal_error",
                    index=index,
                    provider_url=url,
                )
            )
            return False
        except TimeoutError as exc:
            # New #2: Halt the cycle on send TimeoutError; do not proceed to further batches.
            report.errors.append(str(exc))
            self._mark_tx_halted(report, "tx_timeout_pending")
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="tx_timeout_pending",
                    index=index,
                    provider_url=url,
                )
            )
            return False
        except (ContractLogicError, Web3Exception, ValueError, OSError) as exc:
            if getattr(self, "_inflight_tx", None) is not None:
                report.errors.append(str(exc))
                self._mark_tx_halted(report, "tx_broadcast_ambiguous")
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="tx_broadcast_ambiguous",
                        index=index,
                        provider_url=url,
                    )
                )
                return False
            # M-13: Never permanently quarantine on transient RPC/broadcast errors.
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="tx_reverted",
                    index=index,
                    provider_url=url,
                )
            )
            return False

        tx_hash = bytes(receipt["transactionHash"])
        gas_used = int(receipt["gasUsed"])
        report.tx_hashes.append(tx_hash)
        report.gas_used += gas_used
        gas_budget.record([(env, url)], gas_used, tx_hash)
        self._settle_books(receipt)

        if receipt["status"] != 1:
            # M-13: Do not permanently quarantine on unknown receipt reverts; next cycle will
            # check paidJob or confirm any deterministic revert via direct simulation.
            self._record_revert(env, origin=url)
            report.skipped.append(
                SkippedJob(
                    channel=env.channel,
                    job=env.receipt.job,
                    reason="tx_reverted",
                    index=index,
                    tx_hash=tx_hash,
                    provider_url=url,
                )
            )
            return False

        self._parse_receipt_logs(
            receipt,
            tx_hash,
            {key: url},
            {key: env},
            report,
            to_ack,
            gas_budget=gas_budget,
        )
        return True

    def _submit_batch(
        self,
        batch: Sequence[tuple[ClaimEnvelope, str | None]],
        report: SettlementReport,
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None, int | None, bytes | None]]],
        *,
        use_single_claim: bool,
        gas_budget: _CycleGasBudget | None = None,
    ) -> None:
        with self._get_tx_lock():
            if self._tx_halted_in_report(report):
                self._skip_halted_batch(batch, report)
                return

            if gas_budget is None:
                gas_budget = self._new_gas_budget()
            self._daily_gas.reload()  # Under the lock: a second keeper can have sent since this one looked.

            if len(batch) == 1 and use_single_claim:
                env, url = batch[0]
                self._try_direct_claim(env, url, report, to_ack, gas_budget, index=0)
                return

            entries = [env.as_claim_args() for env, _ in batch]
            fn = self.contract.functions.settleMany(entries)
            batch_min_gas = 100_000 + sum(_estimate_entry_gas(env) for env, _ in batch)
            try:
                accepted, gas_to_use = self._simulate_and_estimate(
                    fn,
                    check_return_nonzero=True,
                    min_gas=batch_min_gas,
                )
            except (ContractLogicError, Web3Exception, ValueError, OSError, TimeoutError):
                if len(batch) > 1:
                    mid = len(batch) // 2
                    self._submit_batch(
                        batch[:mid],
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
                    if self._tx_halted_in_report(report):
                        self._skip_halted_batch(batch[mid:], report)
                        return
                    self._submit_batch(
                        batch[mid:],
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
                    return
                env, url = batch[0]
                self._try_direct_claim(env, url, report, to_ack, gas_budget, index=0)
                return

            # H-3: Refuse to broadcast an all-Skipped batch; inspect rows via direct claim simulation
            # (which also preserves M-13 uncapped EIP-1271 direct claims without burning gas on invalid rows).
            if int(accepted) == 0:
                for idx, (env, url) in enumerate(batch):
                    if self._tx_halted_in_report(report):
                        report.skipped.append(
                            SkippedJob(
                                channel=env.channel,
                                job=env.receipt.job,
                                reason=self._halt_skip_reason(report),
                                index=idx,
                                provider_url=url,
                            )
                        )
                        continue
                    self._try_direct_claim(env, url, report, to_ack, gas_budget, index=idx)
                return

            # Enforce per-provider and per-cycle gas budgets before broadcasting.
            _kept, deferred = gas_budget.filter_affordable_providers(batch, gas_to_use)
            if deferred:
                # Try again without the job of each such provider that ends last. `batch` is sorted by end.
                trimmed = list(batch)
                for key in {gas_budget.provider_key(url) for _env, url in deferred}:
                    idx = max(i for i, (_env, url) in enumerate(trimmed) if gas_budget.provider_key(url) == key)
                    env, url = trimmed.pop(idx)
                    report.skipped.append(
                        SkippedJob(
                            channel=env.channel,
                            job=env.receipt.job,
                            reason="provider_gas_budget_exceeded",
                            index=idx,
                            provider_url=url,
                        )
                    )
                if trimmed:
                    self._submit_batch(
                        trimmed,
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
                return

            if not gas_budget.can_afford_cycle(gas_to_use):
                if len(batch) > 1:
                    mid = len(batch) // 2
                    self._submit_batch(
                        batch[:mid],
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
                    if self._tx_halted_in_report(report):
                        self._skip_halted_batch(batch[mid:], report)
                        return
                    self._submit_batch(
                        batch[mid:],
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
                    return
                env, url = batch[0]
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="cycle_gas_budget_exceeded",
                        index=0,
                        provider_url=url,
                    )
                )
                return

            url_by_key = {(env.channel, env.receipt.job): url for env, url in batch}
            env_by_key = {(env.channel, env.receipt.job): env for env, _ in batch}

            try:
                receipt = self._broadcast_jobs(batch, fn, gas_to_use)
            except TimeExhausted:
                # P0 #5: NEVER bisect on TimeExhausted or broadcast new nonces N+1, N+2!
                # The pending tx is tracked in `self._inflight_tx` and will be checked/replaced
                # on the same nonce in the next cycle.
                self._mark_tx_halted(report, "tx_timeout_pending")
                self._skip_halted_batch(batch, report)
                return
            except PendingTxConflictError as exc:
                report.errors.append(str(exc))
                self._mark_tx_halted(report, "tx_conflict_pending")
                self._skip_halted_batch(batch, report)
                return
            except KeeperTxPausedError as exc:
                report.errors.append(str(exc))
                self._mark_tx_halted(report, "tx_paused")
                self._skip_halted_batch(batch, report)
                return
            except KeeperWalError as exc:
                report.errors.append(str(exc))
                self._mark_tx_halted(report, "tx_wal_error")
                self._skip_halted_batch(batch, report)
                return
            except TimeoutError as exc:
                # New #2: NEVER split/bisect a batch on send TimeoutError; an unconfirmed
                # intent may still be in flight at the RPC node. Halt the cycle and wait.
                report.errors.append(str(exc))
                self._mark_tx_halted(report, "tx_timeout_pending")
                self._skip_halted_batch(batch, report)
                return
            except (ContractLogicError, Web3Exception, ValueError, OSError) as exc:
                if getattr(self, "_inflight_tx", None) is not None:
                    # New #2: Ambiguous broadcast error left an unconfirmed intent retained;
                    # do NOT split and recursively re-submit in the same cycle.
                    report.errors.append(str(exc))
                    self._mark_tx_halted(report, "tx_broadcast_ambiguous")
                    self._skip_halted_batch(batch, report)
                    return
                if len(batch) > 1:
                    mid = len(batch) // 2
                    self._submit_batch(
                        batch[:mid],
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
                    if self._tx_halted_in_report(report):
                        self._skip_halted_batch(batch[mid:], report)
                        return
                    self._submit_batch(
                        batch[mid:],
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
                    return
                env, url = batch[0]
                # M-13: Never permanently quarantine on transient broadcast errors.
                report.skipped.append(
                    SkippedJob(
                        channel=env.channel,
                        job=env.receipt.job,
                        reason="tx_reverted",
                        index=0,
                        provider_url=url,
                    )
                )
                return

            tx_hash = bytes(receipt["transactionHash"])
            gas_used = int(receipt["gasUsed"])
            report.tx_hashes.append(tx_hash)
            report.gas_used += gas_used
            gas_budget.record(batch, gas_used, tx_hash)
            self._settle_books(receipt)

            if receipt["status"] != 1:
                if len(batch) > 1:
                    mid = len(batch) // 2
                    self._submit_batch(
                        batch[:mid],
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
                    if self._tx_halted_in_report(report):
                        self._skip_halted_batch(batch[mid:], report)
                        return
                    self._submit_batch(
                        batch[mid:],
                        report,
                        to_ack,
                        use_single_claim=use_single_claim,
                        gas_budget=gas_budget,
                    )
                    return
                for idx, (env, url) in enumerate(batch):
                    # M-13: Never permanently quarantine on unknown receipt reverts.
                    self._record_revert(env, origin=url)
                    report.skipped.append(
                        SkippedJob(
                            channel=env.channel,
                            job=env.receipt.job,
                            reason="tx_reverted",
                            index=idx,
                            tx_hash=tx_hash,
                            provider_url=url,
                        )
                    )
                return

            self._parse_receipt_logs(
                receipt,
                tx_hash,
                url_by_key,
                env_by_key,
                report,
                to_ack,
                gas_budget=gas_budget,
            )

    def _parse_receipt_logs(
        self,
        receipt: Any,
        tx_hash: bytes,
        url_by_key: Mapping[tuple[bytes, bytes], str | None],
        env_by_key: Mapping[tuple[bytes, bytes], ClaimEnvelope],
        report: SettlementReport,
        to_ack: dict[str, list[tuple[bytes, bytes, bytes | None, int | None, bytes | None]]],
        *,
        gas_budget: _CycleGasBudget | None = None,
    ) -> None:
        if gas_budget is None:
            gas_budget = self._new_gas_budget()
        block_number = int(receipt["blockNumber"])
        block_hash = bytes(receipt["blockHash"])
        try:
            anchor_num = int(self._anchor_block()["number"])
        except Exception:
            anchor_num = -1  # Not final yet.
        is_confirmed = block_number <= anchor_num

        delivered_logs = self.contract.events.Delivered().process_receipt(receipt, errors=DISCARD)
        for log in delivered_logs:
            args = log["args"]
            ch = bytes(args["channel"])
            jb = bytes(args["job"])
            url = url_by_key.get((ch, jb))
            # L-2: Record exact receipt inclusion coordinates (blockNumber, blockHash).
            self._remember_settled_coords((ch, jb), tx_hash, block_number, block_hash)
            self._clear_claim_first_seen((ch, jb))
            report.delivered.append(
                SettledJob(
                    channel=ch,
                    job=jb,
                    amount=int(args["amount"]),
                    package_hash=bytes(args["packageHash"]),
                    tx_hash=tx_hash,
                    provider_url=url,
                )
            )
            if url is not None:
                if is_confirmed:
                    to_ack.setdefault(url, []).append((ch, jb, tx_hash, block_number, block_hash))
                else:
                    # The provider hears of it only at the confirmation depth.
                    self._pending_acks[(ch, jb)] = PendingSettlement(
                        channel=ch,
                        job=jb,
                        tx_hash=tx_hash,
                        block_number=block_number,
                        block_hash=block_hash,
                        provider_url=url,
                    )

        if hasattr(self.contract.events, "Skipped"):
            skipped_logs = self.contract.events.Skipped().process_receipt(receipt, errors=DISCARD)
            for log in skipped_logs:
                args = log["args"]
                ch = bytes(args["channel"])
                jb = bytes(args["job"])
                idx = int(args["index"])
                url = url_by_key.get((ch, jb))
                raw_reason = args.get("reason", b"") if hasattr(args, "get") else getattr(args, "reason", b"")
                revert_bytes = bytes(raw_reason) if raw_reason else b""
                env = env_by_key.get((ch, jb))

                # M-13: Check canonical paidJob before quarantining any skipped row.
                if env is not None and self._paid_at_anchor(env, anchor_num):
                    report.already_paid.append((ch, jb))
                    report.skipped.append(
                        SkippedJob(
                            channel=ch,
                            job=jb,
                            reason="already_paid",
                            index=idx,
                            tx_hash=tx_hash,
                            provider_url=url,
                            revert_data=revert_bytes,
                        )
                    )
                    if url is not None:
                        to_ack.setdefault(url, []).append(self._known_settlement_ack_entry(ch, jb))
                    continue
                if self.contract.functions.paidJob(ch, jb).call():
                    report.already_paid.append((ch, jb))
                    report.skipped.append(
                        SkippedJob(
                            channel=ch,
                            job=jb,
                            reason="pending_finality",
                            index=idx,
                            tx_hash=tx_hash,
                            provider_url=url,
                            revert_data=revert_bytes,
                        )
                    )
                    continue

                # M-13: Always confirm Skipped rows via direct `claim()` simulation before
                # quarantining (handles capped batch EIP-1271 checks and batch gas skips, and
                # ensures transient RPC errors never inherit batch revert selectors).
                if env is not None:
                    if self._tx_halted_in_report(report):
                        report.skipped.append(
                            SkippedJob(
                                channel=ch,
                                job=jb,
                                reason=self._halt_skip_reason(report),
                                index=idx,
                                tx_hash=tx_hash,
                                provider_url=url,
                                revert_data=revert_bytes,
                            )
                        )
                        continue
                    self._try_direct_claim(
                        env,
                        url,
                        report,
                        to_ack,
                        gas_budget,
                        index=idx,
                        fallback_reason="onchain_skipped",
                        fallback_tx_hash=tx_hash,
                        fallback_revert_data=revert_bytes,
                    )
                    continue

                report.skipped.append(
                    SkippedJob(
                        channel=ch,
                        job=jb,
                        reason="onchain_skipped",
                        index=idx,
                        tx_hash=tx_hash,
                        provider_url=url,
                        revert_data=revert_bytes,
                    )
                )

    # ------------------------------------------------------------------
    # Channel Closure
    # ------------------------------------------------------------------

    def close_expired_channels(self, channel_ids: Iterable[bytes | str]) -> list[ClosedChannel]:
        """Call `close(channel)` for every channel in `channel_ids` that is past deadline and open."""
        with self._get_tx_lock():
            now = int(self.w3.eth.get_block("latest")["timestamp"])
            closed_results: list[ClosedChannel] = []
            close_errors: dict[str, str] = {}

            for raw_id in channel_ids:
                ch_label = raw_id.hex() if isinstance(raw_id, (bytes, bytearray)) else str(raw_id)
                try:
                    ch = _normalize_bytes32(raw_id)
                    ch_label = "0x" + ch.hex()
                    state = self.contract.functions.state(ch).call()
                    terms, buyer, _deposited, _spent, is_closed = state
                    deadline = int(terms[3])
                    if buyer == ZERO_ADDRESS or is_closed or now < deadline:
                        continue

                    receipt = self._send_tx(self.contract.functions.close(ch))
                    if receipt["status"] != 1:
                        close_errors[ch_label] = f"close tx reverted (status={receipt['status']})"
                        logger.warning("close_expired_channels: channel %s tx reverted", ch_label)
                        continue
                    tx_hash = bytes(receipt["transactionHash"])
                    returned = 0
                    closed_logs = self.contract.events.Closed().process_receipt(receipt, errors=DISCARD)
                    for log in closed_logs:
                        if bytes(log["args"]["channel"]) == ch:
                            returned = int(log["args"]["returned"])
                            break
                    closed_results.append(
                        ClosedChannel(
                            channel=ch,
                            returned=returned,
                            tx_hash=tx_hash,
                            gas_used=int(receipt["gasUsed"]),
                        )
                    )
                except (TimeExhausted, PendingTxConflictError, KeeperTxPausedError, KeeperWalError) as exc:
                    close_errors[ch_label] = str(exc)
                    logger.warning(
                        "close_expired_channels: halting remaining closes after tx error on %s: %s",
                        ch_label,
                        exc,
                    )
                    break
                except Exception as exc:
                    close_errors[ch_label] = str(exc)
                    logger.warning(
                        "close_expired_channels: skipping channel %s after error: %s",
                        ch_label,
                        exc,
                    )
                    continue

            self._last_close_errors = close_errors
            return closed_results

    # ------------------------------------------------------------------
    # Optional Polling Loop
    # ------------------------------------------------------------------

    def _log_problems(self, report: SettlementReport) -> None:
        """Say what costs the owner money: errors, unreachable providers, and jobs that are not paid."""
        if self._tx_halted_in_report(report) or report.errors:
            logger.error(
                "Keeper settle_once halted/errored (reason=%s, errors=%s)",
                getattr(report, "_tx_halted_reason", None),
                report.errors,
            )
        now = time.monotonic()
        before, self._reported_errors = self._reported_errors, {}
        for url, error in report.provider_errors.items():
            text, at = before.get(url, ("", -math.inf))
            if error != text or now - at >= PROBLEM_LOG_INTERVAL_SEC:
                logger.warning("Provider %s: %s", url, error)
                text, at = error, now
            self._reported_errors[url] = (text, at)
        fresh = 0
        for item in report.skipped:
            key = (item.channel, item.job, item.reason)
            if item.reason in ("already_paid", "pending_finality", "quarantined", "below_min_job") or key in self._reported_jobs:
                continue
            if len(self._reported_jobs) >= _MAX_FIRST_SEEN_CACHE:
                self._reported_jobs.clear()
            self._reported_jobs.add(key)
            fresh += 1
            logger.warning("Job 0x%s of %s is not settled: %s", item.job.hex(), item.provider_url, item.reason)
        if fresh:
            try:
                wei = int(self.w3.eth.get_balance(self.sender))
            except Exception:
                return
            logger.warning("The keeper wallet %s holds %.6f ETH for gas", self.sender, wei / 1e18)
        if report.settled_count:
            logger.info("Settled %d job(s) worth %d micro-USDC", report.settled_count, report.total_amount)

    def run_forever(self, poll_interval_sec: float = 2.0) -> None:
        """Continuously poll provider outboxes until `stop()` is called."""
        self._stop_event.clear()
        while not self._stop_event.is_set():
            try:
                report = self.settle_once()
                self._log_problems(report)
            except Exception:
                logger.exception("Unhandled error in keeper settle_once cycle")
                report = None
            if self.watch is not None:
                self.watch.after_cycle(report)
            self._stop_event.wait(poll_interval_sec)

    def stop(self) -> None:
        """Signal `run_forever()` to exit."""
        self._stop_event.set()


class KeeperWatch:
    """Knows after each cycle what threatens the money of the owner, and tells `alerts`.

    The status page shows the same facts. No text holds an error message: it can contain a secret, or words that
    a provider chose.
    """

    def __init__(self, keeper: KeeperService, alerts: Alerts | None = None) -> None:
        self.keeper = keeper
        self.alerts = alerts
        self.low_eth_wei = int(setting("TIMP_LOW_GAS_THRESHOLD_WEI", 1_000_000_000_000_000))  # 0.001 ETH
        self.down_seconds = setting("TIMP_ALERT_PROVIDER_DOWN_SECONDS", 300.0)
        self.deadline_seconds = setting("TIMP_ALERT_DEADLINE_SECONDS", 900.0)
        self.listing_days = setting("TIMP_ALERT_LISTING_DAYS", 5.0)
        market = os.environ.get("TIMP_MARKET_ADDRESS", "").strip()
        if market and not Web3.is_address(market):
            raise ValueError("TIMP_MARKET_ADDRESS is not a valid address")
        self.market = to_checksum_address(market) if market else None
        self.balance_wei: int | None = None
        self.problems: dict[str, str] = {}
        self.providers: list[dict[str, Any]] = []
        self._started = time.time()
        self._fee_limit: bool | None = None
        self._failing_since: float | None = None
        self._reached: set[str] = set()
        self._down: dict[str, tuple[float, str]] = {}  # Since when, and whether it is unreachable or unverified.
        self._jobs: dict[str, dict[tuple[bytes, bytes], int]] = {}
        self._expired: dict[str, tuple[int, float]] = {}  # Number of jobs, and when the last one ended.
        # For each provider, in one piece: whether the last read worked, the listing (model, number, end of the
        # paid time, prices), and the machine (model, prices) that it was chosen for.
        self._listings: dict[str, tuple[bool, tuple[str, int, int, tuple[int, ...]] | None, Any]] = {}
        # Providers that had a listing, also before a restart.
        self._listed: set[str] = set(alerts.kept()) if alerts is not None else set()
        self._blocked: dict[str, frozenset[bytes]] = {}  # For each blocklist. Nothing is ever unblocked.
        # Policy file hash, blocklist, what was asked about, and the names.
        self._blocklist_read: dict[str, tuple[str, str | None, frozenset[bytes], dict[bytes, str]]] = {}
        self._unknown: set[str] = set()  # Alerts about software and listings that cannot be judged now.
        self._block_age: float | None = None
        self._listings_at = -math.inf
        self._listings_thread: threading.Thread | None = None
        self.cycle_ended = time.monotonic()
        self._stall_told = False
        if alerts is not None:  # The other alerts are only checked between cycles.
            threading.Thread(target=self._watch_stall, daemon=True, name="timp-stall").start()

    def _watch_stall(self) -> None:
        while True:
            threading.Event().wait(30.0)
            self.check_stall()

    def check_stall(self) -> None:
        """Say once that a cycle hangs."""
        if self.alerts is None or self._stall_told or time.monotonic() - self.cycle_ended < CYCLE_STALL_SEC:
            return
        self._stall_told = True
        text = (
            f"The keeper cannot do its work. A cycle has not ended for {CYCLE_STALL_SEC / 60:g} minutes. "
            "The log of the keeper says why."
        )
        self.alerts.update({"failing": text}, self.alerts.open())

    def after_cycle(self, report: SettlementReport | None) -> None:
        """Take note of one cycle, or of None if it failed. Never raises, and never waits for the webhook."""
        self.cycle_ended, self._stall_told = time.monotonic(), False
        try:
            self._observe(report)
            if self.alerts is not None:
                self.alerts.update(self.problems, [k for k in self.alerts.open() if self._is_unknown(k)])
        except Exception as exc:
            logger.error("Could not check for problems: %s", type(exc).__name__)

    def _is_unknown(self, key: str) -> bool:
        """Whether nothing is known yet about a problem, such as right after a restart."""
        kind, _, origin = key.partition(" ")
        if key == "low_eth":
            return self.balance_wei is None
        if key == "fee_limit":
            return self._fee_limit is None
        if key == "failing":
            return self._failing_since is not None
        if key == "chain_stopped":
            return self._block_age is None
        if origin not in {item["url"] for item in self.providers}:
            return False
        if kind == "expired":  # This process does not remember the jobs that an earlier one lost.
            return 0 <= time.time() - self._started < REPEAT_SECONDS
        if kind in ("blocked", "listing", "unlisted", "price"):
            return key in self._unknown
        return origin in self._down or origin not in self._reached

    def _machine(self, origin: str) -> tuple[str, tuple[int, ...]] | None:
        """The model and prices of the machine now, if that is known."""
        item = self.keeper._market_origins.get(origin)
        if item is None or item.stale or item.verified is None:
            return None
        model, rates = getattr(item.verified, "model", None), getattr(item.verified, "rates", None)
        return None if model is None or rates is None else (model, tuple(rates))

    def _blocked_software(self, origin: str) -> list[str] | None:
        """Names of what the machine runs and is blocked. None if that is not known."""
        item = self.keeper._market_origins.get(origin)
        if item is None or not isinstance(item.policy, Path):
            return []  # Pinned measurements have no blocklist.
        approvals = getattr(item.verified, "approvals", None)
        read = self._blocklist_read.get(origin)
        if item.stale or approvals is None or read is None:
            return None
        policy_hash, blocklist, asked, names = read
        if policy_hash != item.policy_hash or not approvals <= asked:  # The file or the machine has changed.
            return None
        blocked = approvals & self._blocked.get(str(blocklist), frozenset())
        return sorted(names.get(i, "software that the policy no longer lists") for i in blocked)

    def _remember(self, origin: str) -> None:
        self._listed.add(origin)
        if self.alerts is not None:
            self.alerts.keep(origin)

    def _listing_problems(self, origin: str, url: str, now: float, problems: dict[str, str]) -> None:
        if self.market is None:
            return
        read, machine = self._listings.get(origin), self._machine(origin)
        if read is None or not read[0] or (machine is not None and read[2] != machine):
            for key in (f"listing {origin}", f"unlisted {origin}", f"price {origin}"):
                self._unknown.add(key)
                if key in self.problems:  # What was found before stays. Nothing new is said.
                    problems[key] = self.problems[key]
            return
        listing = read[1]
        if listing is None:
            open_keys = self.alerts.open() if self.alerts is not None else []
            if origin in self._listed or any(f"{k} {origin}" in open_keys for k in ("listing", "unlisted", "price")):
                self._remember(origin)
                problems[f"unlisted {origin}"] = (
                    f"Provider {origin} has no market listing any more, so market buyers do not find it. If that "
                    f"is not what you want, list it again with `timp market register {url} --bond USDC "
                    "--private-key-file KEY_FILE`."
                )
            return
        self._remember(origin)
        _, number, paid_until, rates = listing
        if machine is None:
            self._unknown.add(f"price {origin}")
        elif paid_until >= now and tuple(rates) != machine[1]:
            problems[f"price {origin}"] = (
                f"Listing {number} of provider {origin} shows other prices than the machine charges, so buyers "
                f"refuse it. Change it with `timp market update {number} {url} --private-key-file KEY_FILE`."
            )
        if paid_until < now + self.listing_days * 86_400:
            day = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(paid_until))
            problems[f"listing {origin}"] = (
                f"Listing {number} of provider {origin} {'ends' if paid_until >= now else 'ended'} on {day}. "
                f"Pay for 30 more days with `timp market renew {number} --private-key-file KEY_FILE`."
            )

    def _observe(self, report: SettlementReport | None) -> None:
        keeper, now = self.keeper, time.time()
        urls = {_canonical_origin(url): url for url in keeper.provider_urls}
        try:
            self.balance_wei, node = int(keeper.w3.eth.get_balance(keeper.sender)), True
        except Exception:
            node = False
        halted = getattr(report, "_tx_halted_reason", None)
        if report is not None:
            self._fee_limit = halted == "tx_paused"
        broken = bool(halted or report is None or report.errors or (report.node_errors and not report.delivered))
        if node and report is not None and (self._fee_limit or not broken):
            self._failing_since = None
        elif self._failing_since is None:
            self._failing_since = now

        if report is not None:
            for origin, url in urls.items():
                if url in report.provider_errors:
                    item = keeper._market_origins.get(origin)
                    state = "unverified" if item is not None and item.stale else "unreachable"
                    self._down[origin] = (self._down.get(origin, (now, ""))[0], state)
                elif url in report.polled:  # A cycle can end before it reaches every provider.
                    self._down.pop(origin, None)
                    self._reached.add(origin)
        self._down = {origin: value for origin, value in self._down.items() if origin in urls}
        self._reached &= urls.keys()
        near = self._watch_jobs(report, urls, now)
        self._block_age = None
        try:
            public = keeper._get_chain_id() in PUBLIC_CHAIN_IDS
            self._block_age = now - int(keeper.w3.eth.get_block("latest")["timestamp"]) if public else 0.0
        except Exception:
            pass  # A node that does not answer is the problem "failing".
        self._start_listing_check()

        problems: dict[str, str] = {}
        if self.balance_wei is not None and self.balance_wei < self.low_eth_wei:
            problems["low_eth"] = (
                f"The keeper wallet {keeper.sender} holds only {self.balance_wei / 1e18:.6f} ETH for gas. "
                "Without gas no job is settled."
            )
        if keeper.books_problem:
            problems["ledger"] = (
                "The keeper cannot write down its payments, so it does not tell the providers about them. "
                "Its log says why. Check the disk and the state folder."
            )
        if self._fee_limit:
            problems["fee_limit"] = (
                "The fee limit stops all settlement. Network fees are above it, or a transaction is stuck after the "
                "most allowed increases. Raise the fee limit or wait until fees fall."
            )
        if self._failing_since is not None and now - self._failing_since >= self.down_seconds:
            problems["failing"] = (
                "The keeper cannot do its work. Its blockchain node does not answer, or every cycle fails. "
                "The log of the keeper says why."
            )
        if self._block_age is not None and self._block_age > MAX_BLOCK_AGE:
            problems["chain_stopped"] = (
                f"The newest block of the keeper's node is more than {MAX_BLOCK_AGE // 60} minutes old. The "
                "blockchain or its node has stopped, or this computer's clock is wrong. Until that ends, jobs may "
                "not be settled in time."
            )
        self.providers = []
        self._unknown = set()
        for origin, url in urls.items():
            down = self._down.get(origin)
            if down is not None and now - down[0] >= self.down_seconds:
                what = "reach" if down[1] == "unreachable" else "verify"
                problems[f"down {origin}"] = f"The keeper cannot {what} provider {origin}. Its log says why."
            if near.get(origin):
                problems[f"deadline {origin}"] = (
                    f"{near[origin]} job(s) of provider {origin} are not settled and end within "
                    f"{self.deadline_seconds / 60:g} minutes. After that nobody can be paid for them."
                )
            expired, at = self._expired.get(origin, (0, -math.inf))
            if expired:
                problems[f"expired {origin}"] = f"{expired} job(s) of provider {origin} ended without payment."
            blocked = self._blocked_software(origin)
            if blocked is None:
                self._unknown.add(f"blocked {origin}")
            elif blocked:
                problems[f"blocked {origin}"] = (
                    f"The publisher of the market policy has blocked what provider {origin} runs: {'; '.join(blocked)}. "
                    "Buyers send it nothing. Install the version that the policy accepts now. Finished jobs are "
                    "still paid."
                )
            self._listing_problems(origin, url, now, problems)
            listing = self._listings.get(origin, (False, None, None))[1]
            self.providers.append(
                {
                    "url": origin,
                    "state": down[1] if down else "ok" if origin in self._reached else "unknown",
                    "down_since": int(down[0]) if down else None,
                    "draining": origin in keeper._draining_origins,
                    "jobs_near_deadline": near.get(origin, 0),
                    "jobs_expired_unpaid": expired,
                    "jobs_refused": list(keeper._refused.values()).count(origin),
                    "listing_id": listing[1] if listing else None,
                    "listing_paid_until": listing[2] if listing else None,
                }
            )
        self.problems = problems

    def _watch_jobs(self, report: SettlementReport | None, urls: Mapping[str, str], now: float) -> dict[str, int]:
        """Follow each job until it is paid or its time is over. Returns how many are close to that."""
        self._expired = {o: v for o, v in self._expired.items() if o in urls and 0 <= now - v[1] < REPEAT_SECONDS}
        self._jobs = {origin: self._jobs.get(origin, {}) for origin in urls}
        chain_now, done, held = int(now), set(), set()
        if report is not None:
            chain_now = report.chain_time or chain_now
            done = {(item.channel, item.job) for item in report.delivered} | set(report.already_paid)
            held = report.held  # By the owner's own rules, which let go in time.
            for origin, jobs in report.deadlines.items():
                if origin in self._jobs:
                    self._jobs[origin].update({key: end for key, end in jobs.items() if end > chain_now})
        done |= self.keeper._refused.keys()  # The owner chose not to have them paid.
        near: dict[str, int] = {}
        stop_at, node = time.monotonic() + _MAX_PAID_CHECK_SEC, True
        # In random order, so that a provider with many bad jobs cannot always take the time of the others.
        for origin in random.sample(list(self._jobs), len(self._jobs)):
            ordered = sorted(self._jobs[origin].items(), key=lambda item: item[1])[:_MAX_WATCHED_JOBS]
            jobs = self._jobs[origin] = {key: end for key, end in ordered if key not in done}
            checks = 0
            for key, end in list(jobs.items()):
                if end > chain_now + self.deadline_seconds:
                    break
                if key in held:
                    continue
                paid = None
                if node and checks < _MAX_PAID_CHECKS and time.monotonic() < stop_at:
                    checks += 1
                    try:  # Another keeper may have settled it.
                        paid = bool(self.keeper.contract.functions.paidJob(*key).call())
                    except Exception:
                        node = False
                if paid or (paid is False and end <= chain_now):
                    del jobs[key]
                    if not paid:
                        self._expired[origin] = (self._expired.get(origin, (0, 0.0))[0] + 1, now)
                elif end > chain_now:
                    near[origin] = near.get(origin, 0) + 1
        return near

    def _start_listing_check(self) -> None:
        """Read the listings in a thread, because a flood of listings makes it slow."""
        running = self._listings_thread is not None and self._listings_thread.is_alive()
        if running or time.monotonic() - self._listings_at < LISTING_CHECK_INTERVAL_SEC:
            return
        self._listings_at = time.monotonic()
        self._listings_thread = threading.Thread(target=self._check_listings, daemon=True, name="timp-listings")
        self._listings_thread.start()

    def _check_listings(self) -> None:
        for origin, item in list(self.keeper._market_origins.items()):
            if not isinstance(item.policy, Path):  # Pinned measurements: not a market machine, so no listing.
                continue
            self._check_blocklist(origin, item)
            if self.market is None:
                continue
            _, known, chosen_for = self._listings.get(origin, (False, None, None))
            machine = self._machine(origin)
            try:
                listing = self._find_listing(item, known if chosen_for == machine else None, machine)
                self._listings[origin] = (True, listing, machine)
            except Exception as exc:  # Only the type: the text can hold the address of the node.
                logger.warning("Could not read the listing of %s: %s", origin, type(exc).__name__)
                self._listings[origin] = (False, known, chosen_for)

    def _check_blocklist(self, origin: str, item: _MarketOrigin) -> None:
        from .market import MarketPolicy, read_blocked

        approvals = getattr(item.verified, "approvals", None)
        if approvals is None:
            return
        try:
            w3, policy, names, stale = self.keeper.w3, MarketPolicy.load(item.policy), {}, False
            blocklist = policy.blocklist
            if blocklist is not None:
                block = w3.eth.get_block("latest")
                found = read_blocked(w3, blocklist, list(approvals), block["number"])
                self._blocked[blocklist] = self._blocked.get(blocklist, frozenset()) | found
                names = policy.approvals
                public = self.keeper._get_chain_id() in PUBLIC_CHAIN_IDS
                stale = public and time.time() - block["timestamp"] > MAX_BLOCK_AGE and not found
            if not stale:  # A stopped node cannot say that nothing is blocked.
                self._blocklist_read[origin] = (item.policy_hash, blocklist, approvals, names)
        except Exception as exc:  # Only the type: the text can hold the address of the node.
            logger.warning("Could not read the software blocklist for %s: %s", origin, type(exc).__name__)

    def _find_listing(
        self, item: _MarketOrigin, known: tuple[str, int, int, tuple[int, ...]] | None,
        machine: tuple[str, tuple[int, ...]] | None,
    ) -> tuple[str, int, int, tuple[int, ...]] | None:
        """The listing that buyers use for this machine: its model, and its prices if one has them."""
        from .market import MarketPolicy, read_listings

        def is_ours(listing: Any) -> bool:
            try:
                return listing.provider == item.payee and _canonical_origin(listing.url) == _canonical_origin(item.url)
            except ValueError:
                return False

        w3, market = self.keeper.w3, str(self.market)
        ours = []
        if (
            known is not None
            and known[2] >= time.time() + self.listing_days * 86_400
            and (machine is None or tuple(known[3]) == machine[1])
        ):
            # Reading one listing is cheap. Search if it left the market, or ends soon and could have a successor.
            ours = [(known[0], x) for x in read_listings(w3, market, known[0], [known[1]], expired=True) if is_ours(x)]
        if not ours:
            for model in MarketPolicy.load(item.policy).models if machine is None else [machine[0]]:
                every = read_listings(w3, market, model, expired=True, sample=False)
                ours += [(model, listing) for listing in every if is_ours(listing)]
        if not ours:
            return None
        current = [pair for pair in ours if pair[1].paid_until >= time.time()]
        priced = [pair for pair in current if machine is not None and tuple(pair[1].rates) == machine[1]]
        model, listing = max(priced or current or ours, key=lambda pair: pair[1].paid_until)
        return model, listing.id, listing.paid_until, listing.rates


# ---------------------------------------------------------------------------
# Production CLI (`python -m timp.keeper`)
# ---------------------------------------------------------------------------


def _parse_confirmations(raw: str) -> int | None:
    """Parse `--confirmations` as either `'finalized'` (`None`) or a non-negative integer."""
    text = raw.strip()
    if text.lower() == "finalized":
        return None
    try:
        value = int(text, 10)
    except ValueError as exc:
        raise ValueError(
            f"invalid --confirmations value {raw!r}: expected non-negative integer or 'finalized'"
        ) from exc
    if value < 0:
        raise ValueError(f"invalid --confirmations value {raw!r}: must be >= 0 or 'finalized'")
    return value


def _parse_private_key(raw: str) -> bytes:
    """Strictly parse a 32-byte hex private key without echoing the secret on error."""
    text = raw.strip()
    if text.startswith(("0x", "0X")):
        text = text[2:]
    if len(text) != 64:
        raise ValueError("invalid private key: expected 32-byte (64 hex chars) value")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError("invalid private key: expected valid hexadecimal characters") from exc


def _parse_channel_ids(raw: str) -> list[bytes]:
    """Parse a comma-separated list of 32-byte hex channel IDs."""
    tokens = [tok.strip() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        raise ValueError("--close-expired must contain at least one 32-byte hex channel ID")
    return [_normalize_bytes32(tok) for tok in tokens]


def _gwei_to_wei(value: float, flag_name: str) -> int:
    """Convert a positive finite gwei float into a positive integer wei value."""
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{flag_name} must be a positive finite number")
    wei = int(round(value * 1_000_000_000))
    if wei <= 0:
        raise ValueError(f"{flag_name} converts to 0 wei; increase the value")
    return wei


def _clean_token(token: str, name: str) -> str:
    """Refuse what `http.client` would refuse later, with the token in its error message."""
    token = token.strip()
    if not (token.isascii() and token.isprintable()):
        raise ValueError(f"{name} must be one line of ordinary characters")
    return token


def _parse_providers_config(text: str, cfg_path: Path) -> ProvidersConfig:
    """Validate `--providers-config` JSON, which maps each provider URL to its settings."""
    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        entry: dict[str, Any] = {}
        for name, value in pairs:
            if name in entry:  # JSON would silently keep the last one, with its limits.
                raise ValueError(f"--providers-config {cfg_path} has the key {name!r} twice; remove one")
            entry[name] = value
        return entry

    try:
        parsed = json.loads(text, object_pairs_hook=unique_keys)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in --providers-config {cfg_path}: {exc}") from exc

    if not isinstance(parsed, Mapping):
        raise ValueError("--providers-config must be a JSON object mapping URL -> config")

    provider_urls: list[str] = []
    origin_auth_headers: dict[str, dict[str, str]] = {}
    origin_tls_pins: dict[str, str] = {}
    allowed_identities_by_origin: dict[str, list[tuple[str, str]]] = {}
    market: dict[str, tuple[Path, str]] = {}
    limits: dict[str, tuple[int, int | None]] = {}

    origins: dict[str, str] = {}
    for url, entry in parsed.items():
        if not isinstance(url, str) or not url.strip():
            raise ValueError("--providers-config keys must be non-empty provider URLs")
        clean_url = url.strip()
        origin = _canonical_origin(clean_url)
        if origin in origins:
            raise ValueError(f"{origins[origin]!r} and {clean_url!r} are the same provider; keep one entry")
        origins[origin] = clean_url
        if not isinstance(entry, Mapping):
            raise ValueError(f"--providers-config entry for {clean_url!r} must be a JSON object")
        for name in entry:
            if name not in _ENTRY_KEYS:
                closest = difflib.get_close_matches(str(name), _ENTRY_KEYS, n=1, cutoff=0.0)[0]
                raise ValueError(f"{clean_url!r} has the unknown key {name!r}; the closest known key is {closest!r}")

        provider_urls.append(clean_url)

        token = entry.get("outbox_token")
        if token is not None:
            if not isinstance(token, str):
                raise ValueError(f"outbox_token for {clean_url!r} must be a string")
            token_clean = _clean_token(token, f"outbox_token for {clean_url!r}")
            if token_clean:
                origin_auth_headers[clean_url] = {"Authorization": f"Bearer {token_clean}"}

        if "market_policy" in entry or "measurements" in entry or "payee" in entry:
            market[clean_url] = _parse_market_entry(clean_url, entry, cfg_path)

        pin = entry.get("tls_spki_sha256")
        if pin is not None:
            if not isinstance(pin, str):
                raise ValueError(f"tls_spki_sha256 for {clean_url!r} must be a hex string")
            pin_clean = pin.strip()
            if pin_clean:
                _normalize_bytes32(pin_clean)
                origin_tls_pins[clean_url] = pin_clean

        identities = entry.get("allowed_identities")
        if identities is not None:
            if not isinstance(identities, list):
                raise ValueError(
                    f"allowed_identities for {clean_url!r} must be a list of [provider, meter] pairs"
                )
            pairs: list[tuple[str, str]] = []
            for idx, pair in enumerate(identities):
                if (
                    not isinstance(pair, (list, tuple))
                    or len(pair) != 2
                    or not isinstance(pair[0], str)
                    or not isinstance(pair[1], str)
                ):
                    raise ValueError(
                        f"allowed_identities[{idx}] for {clean_url!r} must be a [provider, meter] address pair"
                    )
                pairs.append((to_checksum_address(pair[0]), to_checksum_address(pair[1])))
            allowed_identities_by_origin[clean_url] = pairs

        if clean_url not in origin_auth_headers:
            raise ValueError(f"{clean_url!r} needs outbox_token: without it no job can be read")
        if clean_url not in market and not allowed_identities_by_origin.get(clean_url):
            raise ValueError(
                f"{clean_url!r} needs payee with market_policy or measurements, or allowed_identities: "
                "without them no job is settled"
            )
        minimum, per_day = entry.get("min_job_micro_usdc", 0), entry.get("max_gas_per_day")
        if type(minimum) is not int or minimum < 0:
            raise ValueError(f"min_job_micro_usdc for {clean_url!r} must be a whole number, 0 or more")
        if "max_gas_per_day" in entry and (type(per_day) is not int or per_day <= 0):
            raise ValueError(f"max_gas_per_day for {clean_url!r} must be a whole number above 0")
        limits[clean_url] = (minimum, per_day)

    return ProvidersConfig(
        provider_urls, origin_auth_headers, origin_tls_pins, allowed_identities_by_origin, market, limits
    )


def _file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_market_entry(url: str, entry: Mapping[str, Any], cfg_path: Path) -> tuple[Path | dict[str, Any], str, str]:
    """An entry whose meter and TLS key come from the attestation of the machine."""
    from .market import MarketPolicy, clean_url

    policy, measurements, payee = entry.get("market_policy"), entry.get("measurements"), entry.get("payee")
    if ("market_policy" in entry) == ("measurements" in entry) or payee is None:
        raise ValueError(f"{url!r} needs payee (an address) and one of market_policy (a file) or measurements")
    if not isinstance(payee, str) or not Web3.is_address(payee):
        raise ValueError(f"{url!r}: payee {str(payee)[:60]!r} is not an address")
    if "tls_spki_sha256" in entry or "allowed_identities" in entry:
        raise ValueError(
            f"{url!r}: market_policy and measurements replace tls_spki_sha256 and allowed_identities; remove them"
        )
    clean_url(url)
    if "measurements" in entry:
        registers = ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
        if not isinstance(measurements, Mapping) or sorted(measurements) != list(registers) or not all(
            values and all(isinstance(v, str) and re.fullmatch(r"(0x)?[0-9a-fA-F]{96}", v) for v in values)
            for values in (v if isinstance(v, list) else [v] for v in measurements.values())
        ):
            raise ValueError(f"{url!r}: measurements needs {', '.join(registers)}, each 96 hex digits")
        if importlib.util.find_spec("dcap_qvl") is None:
            raise ValueError("measurements needs dcap-qvl: pip install 'timp-protocol[dcap]'")
        return dict(measurements), "", to_checksum_address(payee)
    if not isinstance(policy, str):
        raise ValueError(f"market_policy for {url!r} must be a file name")
    path = cfg_path.parent / Path(policy).expanduser()
    try:
        policy_hash = _file_hash(path)  # First, so that a change in between is noticed later.
        MarketPolicy.load(path).require_tools()
    except OSError as exc:
        raise ValueError(f"failed to read the market policy for {url!r}: {exc}") from exc
    return path, policy_hash, to_checksum_address(payee)


def _check_pinned_machine(url: str, measurements: Mapping[str, Any], payee: str) -> Any:
    """Ask Intel about the machine at `url`. Only its own verified report names the meter and TLS key."""
    from .buyer import make_dcap_tdx_attestation_verifier, verify_provider_tls_attestation
    from .market import clean_url

    verify = make_dcap_tdx_attestation_verifier(expected_measurements=measurements)
    spki, report = verify_provider_tls_attestation(clean_url(url), attestation_verifier=verify)
    return SimpleNamespace(
        provider=payee, meter=to_checksum_address(str(report["meter_address"])), tls_spki="0x" + spki.hex()
    )


def _settlement_report_to_dict(
    report: SettlementReport,
    *,
    closed_channels: Sequence[ClosedChannel] | None = None,
    close_errors: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Convert a `SettlementReport` (and optional channel closures) into a JSON-safe summary dict."""

    def _hex(val: bytes) -> str:
        return "0x" + val.hex()

    summary: dict[str, Any] = {
        "settled_count": report.settled_count,
        "skipped_count": report.skipped_count,
        "deferred_count": report.deferred_count,
        "deferred_reasons": dict(report.deferred_reasons),
        "total_amount": report.total_amount,
        "gas_used": report.gas_used,
        "malformed_rows": report.malformed_rows,
        "tx_hashes": [_hex(h) for h in report.tx_hashes],
        "delivered": [
            {
                "channel": _hex(item.channel),
                "job": _hex(item.job),
                "amount": item.amount,
                "package_hash": _hex(item.package_hash),
                "tx_hash": _hex(item.tx_hash),
                "provider_url": item.provider_url,
            }
            for item in report.delivered
        ],
        "skipped": [
            {
                "channel": _hex(item.channel),
                "job": _hex(item.job),
                "reason": item.reason,
                "index": item.index,
                "tx_hash": _hex(item.tx_hash) if item.tx_hash is not None else None,
                "provider_url": item.provider_url,
            }
            for item in report.skipped
        ],
        "already_paid": [
            {"channel": _hex(ch), "job": _hex(job)} for ch, job in report.already_paid
        ],
        "refused": [{"channel": _hex(ch), "job": _hex(job)} for ch, job in report.refused],
        "expired_filtered": [
            {"channel": _hex(ch), "job": _hex(job)} for ch, job in report.expired_filtered
        ],
        "acknowledged": [
            {"channel": _hex(ch), "job": _hex(job)} for ch, job in report.acknowledged
        ],
        "provider_errors": dict(report.provider_errors),
        "errors": list(report.errors),
    }
    if closed_channels is not None:
        summary["closed_channels"] = [
            {
                "channel": _hex(item.channel),
                "returned": item.returned,
                "tx_hash": _hex(item.tx_hash),
                "gas_used": item.gas_used,
            }
            for item in closed_channels
        ]
    if close_errors:
        summary["close_errors"] = dict(close_errors)
    return summary


def _print_statement(path: Path, since: date | None, until: date | None) -> None:
    """Sum the ledger for each provider and payee, as CSV. `since` and `until` are UTC days, both included."""
    totals: dict[tuple[str, str], list[int]] = {}  # Jobs, micro-USDC, wei, first time, last time.
    with path.open(encoding="utf-8", errors="replace") as fh:
        for number, line in enumerate(fh, 1):
            try:
                row = json.loads(line)
                key = str(row["provider"]), str(row["payee"])
                stamp, jobs = int(row["time"]), int(row["job"] is not None)
                amount, gas = int(row["amount_micro_usdc"]), int(row["gas_cost_wei"])
                day = datetime.fromtimestamp(stamp, timezone.utc).date()
            except (ValueError, KeyError, TypeError, OverflowError, OSError):
                print(f"warning: line {number} of {path} is broken and was skipped", file=sys.stderr)
                continue
            if (since and day < since) or (until and day > until):
                continue
            total = totals.setdefault(key, [0, 0, 0, stamp, stamp])
            total[:] = [total[0] + jobs, total[1] + amount, total[2] + gas, min(total[3], stamp), max(total[4], stamp)]

    def cell(text: str) -> str:  # A spreadsheet must not run text of a provider as a formula.
        return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text

    def usdc(micro: int) -> str:
        whole, fraction = f"{Decimal(micro).scaleb(-6):.6f}".split(".")
        return f"{whole}.{fraction.rstrip('0').ljust(2, '0')}"

    def when(stamp: int) -> str:
        return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(["provider", "payee", "jobs", "settled_usdc", "gas_eth", "first_time", "last_time"])
    for (provider, payee), (jobs, amount, gas, first, last) in sorted(totals.items()):
        whole, wei = divmod(gas, 10**18)  # Exact: one job costs less than 0.000001 ETH.
        gas_eth = f"{whole}.{wei:018d}".rstrip("0").rstrip(".")
        out.writerow([cell(provider), cell(payee), jobs, usdc(amount), gas_eth, when(first), when(last)])


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m timp.keeper",
        description="TIMP v1 settlement keeper: polls provider outboxes, batches claims, and closes expired channels.",
    )
    parser.add_argument(
        "--rpc-url",
        default=None,
        help="Ethereum JSON-RPC HTTP URL (or set TIMP_RPC_URL).",
    )
    parser.add_argument(
        "--contract",
        default=None,
        help="DeliveryChannel contract address (or set TIMP_CONTRACT_ADDRESS).",
    )
    parser.add_argument(
        "--private-key-file",
        default=None,
        help=(
            "Path to a file containing the keeper signing private key hex "
            "(or set TIMP_KEEPER_PRIVATE_KEY env var)."
        ),
    )
    parser.add_argument(
        "--expected-chain-id",
        type=int,
        default=None,
        help="Expected EVM chain ID; startup fails if RPC eth_chainId does not match (or set TIMP_EXPECTED_CHAIN_ID).",
    )
    parser.add_argument(
        "--providers-config",
        default=None,
        help=(
            "Path to JSON file mapping provider/outbox URL -> "
            '{"outbox_token": ..., "tls_spki_sha256": ..., "allowed_identities": [["0xProvider", "0xMeter"]]} '
            'or, to follow restarts of a machine, {"outbox_token": ..., "payee": "0x..."} with "market_policy": "policy.json" '
            'or "measurements": {"mrtd": ..., "rtmr0": ..., ..., "rtmr3": ...}. '
            "A policy path is relative to this file. Changes are read without a restart."
        ),
    )
    parser.add_argument(
        "--provider-url",
        default=None,
        help="Single provider outbox base URL (mutually exclusive with --providers-config; set TIMP_OUTBOX_TOKEN for bearer auth).",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Explicitly allow plaintext http:// provider URLs with bearer auth on non-loopback hosts (dev only).",
    )
    parser.add_argument(
        "--tls-pin",
        default=None,
        help="Expected TLS SPKI SHA-256 hex pin (32 bytes) for --provider-url.",
    )
    parser.add_argument(
        "--allowed-provider",
        default=None,
        help="Authorized on-chain provider address for --provider-url (requires --allowed-meter).",
    )
    parser.add_argument(
        "--allowed-meter",
        default=None,
        help="Authorized on-chain meter address for --provider-url (requires --allowed-provider).",
    )
    parser.add_argument(
        "--tx-state-path",
        default=None,
        help="Durable JSON WAL path for in-flight nonce/tx state (required unless --allow-ephemeral-tx-state).",
    )
    parser.add_argument(
        "--allow-ephemeral-tx-state",
        action="store_true",
        help="Explicitly allow running without a durable --tx-state-path WAL (dev/testing only).",
    )
    parser.add_argument(
        "--quarantine-path",
        default=None,
        help="Optional JSON file path for persisting deterministic claim quarantine state.",
    )
    parser.add_argument(
        "--confirmations",
        default="15",
        help='Confirmation depth integer or "finalized" before acknowledging settled jobs (default: 15).',
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=5.0,
        help="Polling interval in seconds for continuous mode (default: 5.0).",
    )
    parser.add_argument(
        "--max-batch",
        type=int,
        default=DEFAULT_MAX_BATCH,
        help=f"Maximum claims per settleMany batch, 1..{MAX_ALLOWED_BATCH} (default: {DEFAULT_MAX_BATCH}).",
    )
    parser.add_argument(
        "--min-batch-size",
        type=int,
        default=DEFAULT_MIN_BATCH_SIZE,
        help=f"Minimum ready claims before submitting a non-urgent batch (default: {DEFAULT_MIN_BATCH_SIZE}).",
    )
    parser.add_argument(
        "--max-batch-wait-seconds",
        type=float,
        default=DEFAULT_MAX_BATCH_WAIT_SECONDS,
        help=(
            "Max seconds to hold a partial/small-value batch before flushing. 0 (default) means "
            f"{DEFAULT_HOLD_SECONDS:g}. The gas rules hold for at least {DEFAULT_HOLD_SECONDS:g} seconds, then also submit."
        ),
    )
    parser.add_argument(
        "--deadline-urgency-seconds",
        type=float,
        default=DEFAULT_DEADLINE_URGENCY_SECONDS,
        help=(
            "Always bypass batch-size and profitability holds when any ready claim is within "
            f"this many seconds of expiry (default: {DEFAULT_DEADLINE_URGENCY_SECONDS})."
        ),
    )
    parser.add_argument(
        "--max-gas-cost-wei",
        type=int,
        default=None,
        help="Defer non-urgent batch if estimated transaction gas cost exceeds this cap in wei.",
    )
    parser.add_argument(
        "--min-batch-value-micro-usdc",
        type=int,
        default=DEFAULT_MIN_BATCH_VALUE_MICRO_USDC,
        help=(
            "Defer non-urgent batch if total claim charge is below this micro-USDC threshold "
            f"until --max-batch-wait-seconds elapses (default: {DEFAULT_MIN_BATCH_VALUE_MICRO_USDC})."
        ),
    )
    parser.add_argument(
        "--eth-usd-price",
        type=float,
        default=None,
        help="Reference ETH/USD price used with --max-gas-to-value-ratio profitability checks.",
    )
    parser.add_argument(
        "--max-gas-to-value-ratio",
        type=float,
        default=None,
        help="Defer non-urgent batch if estimated USD gas cost / batch USD value exceeds this ratio.",
    )
    parser.add_argument(
        "--max-batch-bytes",
        type=int,
        default=DEFAULT_MAX_BATCH_BYTES,
        help=(
            "Maximum total encrypted package bytes per settleMany batch "
            f"(default: {DEFAULT_MAX_BATCH_BYTES})."
        ),
    )
    parser.add_argument(
        "--l1-data-fee-per-byte-wei",
        type=int,
        default=None,
        help="Optional L1 calldata fee in wei per byte used for batch profitability checks.",
    )
    parser.add_argument(
        "--max-fee-gwei",
        type=float,
        default=DEFAULT_MAX_FEE_PER_GAS_WEI / 1e9,
        help="Absolute EIP-1559 maxFeePerGas ceiling in gwei (default: %(default)s).",
    )
    parser.add_argument(
        "--max-priority-fee-gwei",
        type=float,
        default=None,
        help=(
            "Absolute EIP-1559 maxPriorityFeePerGas ceiling in gwei "
            f"(default: {DEFAULT_MAX_PRIORITY_FEE_PER_GAS_WEI / 1e9}, or --max-fee-gwei if that is lower)."
        ),
    )
    parser.add_argument(
        "--max-gas-per-provider-per-day",
        type=int,
        default=None,
        help="Gas that the jobs of one provider may use in one UTC day. Without it there is no daily limit.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single settle_once() cycle (and optional --close-expired), print JSON summary, and exit non-zero on halt/errors.",
    )
    parser.add_argument(
        "--close-expired",
        default=None,
        help="Optional comma-separated 32-byte hex channel IDs to close if expired.",
    )
    parser.add_argument(
        "--statement",
        metavar="FILE",
        help="Print CSV totals of a ledger (<tx-state-path>.ledger.jsonl) and exit. Needs no key or node.",
    )
    for name, help_text in (("--since", "First"), ("--until", "Last")):
        parser.add_argument(
            name,
            type=date.fromisoformat,
            metavar="YYYY-MM-DD",
            help=f"{help_text} UTC day of --statement, included (default: no limit).",
        )
    return parser


class _NodeConnection(Web3.HTTPProvider):
    """Keeps the address of the node, which often holds an API key, out of errors, logs and tracebacks."""

    def make_request(self, method: Any, params: Any) -> Any:
        try:
            return super().make_request(method, params)
        except RequestException as exc:
            status = getattr(exc.response, "status_code", None)
            detail = type(exc).__name__ + (f", HTTP {status}" if status else "")
            exc.args = (f"the blockchain node failed ({detail})",)
            raise exc from None


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for `python -m timp.keeper`."""
    if not logging.getLogger().handlers:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
            stream=sys.stderr,
        )

    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.statement:
        if args.since and args.until and args.since > args.until:
            parser.error("--since is after --until")
        try:
            _print_statement(Path(args.statement), args.since, args.until)
        except OSError as exc:
            parser.error(f"cannot read --statement {args.statement}: {exc.strerror}")
        return 0
    if args.since or args.until:
        parser.error("--since and --until need --statement")
    missing = [
        f"{flag} (or {name})"
        for flag, given, name in (
            ("--rpc-url", args.rpc_url, "TIMP_RPC_URL"),
            ("--contract", args.contract, "TIMP_CONTRACT_ADDRESS"),
        )
        if not (given or os.environ.get(name) or "").strip()
    ]
    if len(missing) > 1:
        parser.error(f"{' and '.join(missing)} are required")

    rpc_url = (args.rpc_url or os.environ.get("TIMP_RPC_URL") or "").strip()
    if not rpc_url:
        parser.error("--rpc-url (or TIMP_RPC_URL) is required")

    contract_raw = (args.contract or os.environ.get("TIMP_CONTRACT_ADDRESS") or "").strip()
    if not contract_raw:
        parser.error("--contract (or TIMP_CONTRACT_ADDRESS) is required")
    try:
        contract_address = to_checksum_address(contract_raw)
    except Exception as exc:
        parser.error(f"invalid --contract address: {exc}")

    private_key_raw = ""
    if args.private_key_file:
        try:
            private_key_raw = Path(args.private_key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            parser.error(f"failed to read --private-key-file {args.private_key_file}: {exc}")
    else:
        private_key_raw = (os.environ.get("TIMP_KEEPER_PRIVATE_KEY") or "").strip()
    if not private_key_raw:
        parser.error("--private-key-file or TIMP_KEEPER_PRIVATE_KEY env var is required")
    try:
        private_key_bytes = _parse_private_key(private_key_raw)
    except ValueError as exc:
        parser.error(str(exc))

    expected_chain_id: int | None = args.expected_chain_id
    if expected_chain_id is None:
        env_chain_id = (os.environ.get("TIMP_EXPECTED_CHAIN_ID") or "").strip()
        if env_chain_id:
            try:
                expected_chain_id = int(env_chain_id, 10)
            except ValueError:
                parser.error(f"invalid TIMP_EXPECTED_CHAIN_ID: {env_chain_id!r}")
    if expected_chain_id is not None and expected_chain_id <= 0:
        parser.error("--expected-chain-id must be a positive integer")

    if not args.tx_state_path and not args.allow_ephemeral_tx_state:
        parser.error(
            "--tx-state-path is required for durable nonce/tx WAL persistence "
            "(or pass --allow-ephemeral-tx-state for ephemeral runs)"
        )

    try:
        confirmations = _parse_confirmations(args.confirmations)
    except ValueError as exc:
        parser.error(str(exc))

    if not math.isfinite(args.poll_interval) or args.poll_interval <= 0:
        parser.error("--poll-interval must be a positive finite number")

    if not (1 <= args.max_batch <= MAX_ALLOWED_BATCH):
        parser.error(f"--max-batch must be in [1, {MAX_ALLOWED_BATCH}]")

    try:
        keeper_config = KeeperConfig(
            # A single run cannot wait for more jobs.
            min_batch_size=1 if args.once else args.min_batch_size,
            max_batch_wait_seconds=args.max_batch_wait_seconds,
            deadline_urgency_seconds=args.deadline_urgency_seconds,
            max_gas_cost_wei=args.max_gas_cost_wei,
            min_batch_value_micro_usdc=0 if args.once else args.min_batch_value_micro_usdc,
            eth_usd_price=args.eth_usd_price,
            max_gas_to_value_ratio=args.max_gas_to_value_ratio,
            max_batch_bytes=args.max_batch_bytes,
            l1_data_fee_per_byte_wei=args.l1_data_fee_per_byte_wei,
        )
    except ValueError as exc:
        parser.error(str(exc))
    if keeper_config.min_batch_size > args.max_batch:
        parser.error("--min-batch-size must not exceed --max-batch")

    try:
        max_fee_wei = _gwei_to_wei(args.max_fee_gwei, "--max-fee-gwei")
        max_priority_fee_wei = (
            min(DEFAULT_MAX_PRIORITY_FEE_PER_GAS_WEI, max_fee_wei)
            if args.max_priority_fee_gwei is None
            else _gwei_to_wei(args.max_priority_fee_gwei, "--max-priority-fee-gwei")
        )
    except ValueError as exc:
        parser.error(str(exc))
    if max_priority_fee_wei > max_fee_wei:
        parser.error("--max-priority-fee-gwei must not exceed --max-fee-gwei")

    close_channel_ids: list[bytes] = []
    if args.close_expired is not None:
        try:
            close_channel_ids = _parse_channel_ids(args.close_expired)
        except ValueError as exc:
            parser.error(str(exc))

    single_provider_flags = (
        args.provider_url,
        args.tls_pin,
        args.allowed_provider,
        args.allowed_meter,
    )
    if args.providers_config and any(flag is not None for flag in single_provider_flags):
        parser.error(
            "--providers-config cannot be combined with --provider-url, "
            "--tls-pin, --allowed-provider, or --allowed-meter"
        )

    if args.max_gas_to_value_ratio is not None and args.eth_usd_price is None:
        parser.error("--max-gas-to-value-ratio needs --eth-usd-price")

    provider_urls: list[str] = []
    origin_auth_headers: Mapping[str, Mapping[str, str]] | None = None
    origin_tls_pins: Mapping[str, str | bytes] | None = None
    allowed_identities_by_origin: Mapping[str, Iterable[tuple[str, str]]] | None = None
    market_origins: Mapping[str, tuple[Path | dict[str, Any], str, str]] | None = None
    providers: ProvidersConfig | None = None

    if args.providers_config:
        try:
            providers = _parse_providers_config(
                Path(args.providers_config).read_text(encoding="utf-8"), Path(args.providers_config)
            )
        except OSError as exc:
            parser.error(f"failed to read --providers-config: {exc}")
        except ValueError as exc:
            parser.error(str(exc))
        provider_urls = providers.urls
        origin_auth_headers = providers.auth_headers
        origin_tls_pins = providers.tls_pins
        allowed_identities_by_origin = providers.identities
        market_origins = providers.market
    elif args.provider_url is not None:
        clean_url = args.provider_url.strip()
        if not clean_url:
            parser.error("--provider-url must not be empty")
        try:
            _canonical_origin(clean_url)
        except ValueError as exc:
            parser.error(f"invalid --provider-url: {exc}")
        provider_urls = [clean_url]

        token_raw = os.environ.get("TIMP_OUTBOX_TOKEN")
        if token_raw is not None and token_raw.strip():
            try:
                token = _clean_token(token_raw, "TIMP_OUTBOX_TOKEN")
            except ValueError as exc:
                parser.error(str(exc))
            origin_auth_headers = {clean_url: {"Authorization": f"Bearer {token}"}}

        if args.tls_pin is not None:
            pin_clean = args.tls_pin.strip()
            if not pin_clean:
                parser.error("--tls-pin must not be empty")
            try:
                _normalize_bytes32(pin_clean)
            except ValueError as exc:
                parser.error(f"invalid --tls-pin: {exc}")
            origin_tls_pins = {clean_url: pin_clean}

        if not (args.allowed_provider and args.allowed_meter):
            parser.error("--provider-url needs --allowed-provider and --allowed-meter: without them no job is settled")
        try:
            allowed_prov = to_checksum_address(args.allowed_provider)
            allowed_mtr = to_checksum_address(args.allowed_meter)
        except Exception as exc:
            parser.error(f"invalid --allowed-provider/--allowed-meter address: {exc}")
        allowed_identities_by_origin = {clean_url: [(allowed_prov, allowed_mtr)]}
    elif any(flag is not None for flag in single_provider_flags):
        parser.error("--provider-url is required when using single-provider flags")
    elif not close_channel_ids:
        parser.error("either --providers-config, --provider-url, or --close-expired is required")

    if origin_auth_headers:
        for auth_url, hdrs in origin_auth_headers.items():
            try:
                _validate_authenticated_origin_transport(
                    auth_url,
                    hdrs,
                    allow_insecure_http=args.allow_insecure_http,
                )
            except ValueError as exc:
                parser.error(str(exc))

    w3 = Web3(_NodeConnection(rpc_url, request_kwargs={"timeout": 30}))
    if expected_chain_id is not None:
        try:
            actual_chain_id = int(w3.eth.chain_id)
        except Exception as exc:
            logger.error("Failed to fetch RPC chain_id for --expected-chain-id check: %s", exc)
            return 1
        if actual_chain_id != expected_chain_id:
            logger.error(
                "RPC chain_id mismatch: got %d, expected %d",
                actual_chain_id,
                expected_chain_id,
            )
            return 1

    contract = w3.eth.contract(address=contract_address, abi=DELIVERY_CHANNEL_ABI)

    try:
        keeper = KeeperService(
            w3,
            contract,
            private_key=private_key_bytes,
            provider_urls=provider_urls,
            max_batch=args.max_batch,
            origin_auth_headers=origin_auth_headers,
            allowed_identities_by_origin=allowed_identities_by_origin,
            origin_tls_pins=origin_tls_pins,
            market_origins=market_origins,
            providers_config_path=args.providers_config,
            confirmations=confirmations,
            max_gas_per_provider_per_day=args.max_gas_per_provider_per_day,
            quarantine_path=args.quarantine_path,
            tx_state_path=args.tx_state_path,
            max_fee_per_gas_wei=max_fee_wei,
            max_priority_fee_per_gas_wei=max_priority_fee_wei,
            expected_chain_id=expected_chain_id,
            allow_insecure_http=args.allow_insecure_http,
            config=keeper_config,
            ledger=not args.allow_ephemeral_tx_state,
        )
    except ValueError as exc:
        parser.error(str(exc))
    if providers is not None:
        keeper.set_providers(providers)  # With its limits.
    keeper.wait_for_every_check = args.once
    alerts: Alerts | None = None
    if not args.once and (provider_urls or args.providers_config):
        state = Path(args.tx_state_path or "keeper-tx.json")
        try:
            alerts = Alerts.from_env("TIMP keeper", state.with_name(state.name + ".alerts.json"))
            if alerts is not None:
                keeper.watch = KeeperWatch(keeper, alerts)
        except ValueError as exc:
            parser.error(str(exc))

    is_main_thread = threading.current_thread() is threading.main_thread()
    prev_sigint: Any = None
    prev_sigterm: Any = None
    if is_main_thread:
        def _handle_signal(_signum: int, _frame: Any) -> None:
            keeper.stop()

        prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
        prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)

    try:
        logger.info(
            "Starting TIMP keeper sender=%s contract=%s providers=%d confirmations=%s max_batch=%d",
            keeper.sender,
            contract_address,
            len(provider_urls),
            "finalized" if confirmations is None else confirmations,
            args.max_batch,
        )

        if args.once:
            report = keeper.settle_once()  # Without providers it only resolves the saved transaction.
            closed: list[ClosedChannel] | None = None
            close_errors: dict[str, str] | None = None
            if close_channel_ids:
                closed = keeper.close_expired_channels(close_channel_ids)
                close_errors = dict(keeper._last_close_errors)
            summary = _settlement_report_to_dict(
                report,
                closed_channels=closed,
                close_errors=close_errors,
            )
            print(json.dumps(summary, indent=2), flush=True)
            if (
                keeper._tx_halted_in_report(report)
                or report.errors
                or report.provider_errors
                or close_errors
            ):
                return 1
            return 0

        if not close_channel_ids:
            keeper.run_forever(poll_interval_sec=args.poll_interval)
        elif not provider_urls and not args.providers_config:
            closed = keeper.close_expired_channels(close_channel_ids)
            close_errors = dict(keeper._last_close_errors)
            summary = _settlement_report_to_dict(
                SettlementReport(),
                closed_channels=closed,
                close_errors=close_errors,
            )
            print(json.dumps(summary, indent=2), flush=True)
            if close_errors:
                return 1
        else:
            remaining_close = list(close_channel_ids)
            keeper._stop_event.clear()
            while not keeper._stop_event.is_set():
                try:
                    report = keeper.settle_once()
                    keeper._log_problems(report)
                except Exception:
                    logger.exception("Unhandled error in keeper settle_once cycle")
                    report = None
                if keeper.watch is not None:
                    keeper.watch.after_cycle(report)
                if remaining_close and not keeper._stop_event.is_set():
                    try:
                        closed = keeper.close_expired_channels(remaining_close)
                        closed_set = {item.channel for item in closed}
                        if closed_set:
                            remaining_close = [ch for ch in remaining_close if ch not in closed_set]
                    except Exception:
                        logger.exception("Unhandled error in keeper close_expired_channels")
                keeper._stop_event.wait(args.poll_interval)
        logger.info("TIMP keeper stopped cleanly.")
        return 0
    finally:
        if alerts is not None:
            alerts.close()
        if is_main_thread:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)


if __name__ == "__main__":
    raise SystemExit(main())
