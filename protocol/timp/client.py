"""Core TIMP buyer client powering the Python SDK, CLI/proxy, and MCP server.

Single DRY orchestration layer over `BuyerWallet`, `RecoveryReader`, and `timp.wire`:
- Provider quote discovery (`GET /v1/quote`) with 30s caching and SPKI pinning
- Automatic just-in-time bilateral channel opening bounded by `budget_micro_usdc`
- Zero-RPC off-chain fast-path inference (`POST /v1/infer`) with cryptographic
  `ClaimEnvelope` verification and X25519/XChaCha20-Poly1305 decryption
- Transparent on-chain delivery auto-recovery via `RecoveryReader` on ambiguous
  post-reservation HTTP failures
- Live wallet/channel status inspection and expired-channel fund reclamation
"""

from __future__ import annotations

from collections.abc import Callable, Generator, Iterator, Mapping, Sequence
import contextlib
import copy
from dataclasses import dataclass, field, replace
import hashlib
import http.client
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import ssl
import threading
import time
from pathlib import Path
from typing import Any, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import uuid

from eth_utils import to_checksum_address
from nacl.public import PrivateKey as X25519PrivateKey
from requests.exceptions import RequestException
from web3 import Web3
from web3.exceptions import TimeExhausted, Web3Exception

from timp.buyer import (
    DEFAULT_MAX_TOKENS,
    AttestationVerifier,
    BuyerWallet,
    ChannelFundingError,
    ChannelRecord,
    BlockedSoftwareError,
    CollateralError,
    DailyLimitError,
    IdempotencyConflictError,
    InsufficientBudgetError,
    InsufficientChannelCapacityError,
    MAX_ERROR_RESPONSE_BYTES,
    MAX_INFER_RESPONSE_BYTES,
    ProviderHTTPError,
    ProviderRestartedError,
    ShownText,
    TLSPinMismatchError,
    TimpClientError,
    _build_pinned_ssl_context,
    _normalize_bytes32,
    _completion_to_sse_chunk_dicts,
    _normalize_completion_payload,
    _parse_x25519_privkey,
    _read_bounded,
    _resolve_reader_private_key,
    bind_request_fingerprint_to_gpu_policy,
    channel_is_configured,
    is_busy,
    compute_request_fingerprint,
    compute_worst_case_ceiling,
    default_provider_infer,
    default_provider_infer_stream,
    guard_connection,
    extract_cert_spki_sha256,
    read_live_answer,
    verify_dcap_tdx_attestation,
    verify_provider_tls_attestation,
)
from timp.e2ee import is_e2ee_messages
from timp.execution_evidence import (
    create_job_commitment,
    decode_execution_package,
    verify_execution_statement,
)
from timp.gpu_verification import verify_gpu_evidence
from timp.keeper import KeeperWalError, _NodeConnection, _ReentrantTxLock
from timp.settings import STRICT_PROFILE_MAX_TOKENS, SettingsValidationError, normalize_settings
from timp.recovery import (
    DEFAULT_LOG_CHUNK_SIZE,
    DELIVERY_CHANNEL_ABI,
    ERC20_ABI,
    RecoveredDelivery,
    RecoveryReader,
    get_logs_chunked,
)
from timp.registry import (
    FULL_MEASUREMENT_CHAIN_IDS,
    lacks_required_registers,
    TDX_REGISTERS,
    ProviderEntry,
    ProviderRegistry,
    _normalize_hex,
    _verify_measurement_allowlist,
    verify_measurement_allowlist,
)
from timp.wire import (
    MeterCounts,
    JobVoucher,
    canonical_request_job_id,
    envelope_from_dict,
    voucher_to_dict,
)

_LOG = logging.getLogger(__name__)

# A provider ends an answer at its own limit and signs it. Wait a little longer than that.
_ANSWER_EXTRA_SEC = 30.0
# A shipped provider asks for 420: 300 seconds for settlement, plus the model's 120 for the answer.
_MIN_CHANNEL_DEADLINE_MARGIN_SEC = 450
# In the open market a keeper may be down this long and must still settle in time.
_KEEPER_OUTAGE_SEC = 3_600
_KEEPER_POLL_SEC = 60
_EXPIRING_SOON_SEC = 600
# Below this, taking a deposit back costs about as much gas as it returns.
WORTH_RECLAIMING_MICRO_USDC = 10_000
_DEFAULT_DB_PATH = Path.home() / ".timp" / "wallet.db"
_HTTP_5XX_RE = re.compile(r"\bHTTP\s+(5\d{2})\b")
_ENTRY_NOT_PROVIDED = object()


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class InsufficientBalanceError(TimpClientError):
    """Raised when the buyer's on-chain USDC balance cannot fund a required channel."""


class QuotePriceError(ValueError):
    """Raised when a provider quotes more than its listed price or the buyer's cap."""


class ProviderNotFoundError(TimpClientError):
    """Raised when no configured provider advertises the requested model."""


class ExpiredAuthorizationError(TimpClientError):
    """This Idempotency-Key's authorization expired unpaid, as far as the blockchain node says."""


class ProviderInferenceError(TimpClientError):
    """Raised when provider inference fails and on-chain auto-recovery finds no delivery."""

    def __init__(
        self,
        message: str,
        *,
        job_id_hex: str | None = None,
        channel_id_hex: str | None = None,
        ambiguous_commitment: bool = False,
    ) -> None:
        super().__init__(message)
        self.job_id_hex = job_id_hex
        self.channel_id_hex = channel_id_hex
        self.ambiguous_commitment = ambiguous_commitment


class ProviderBusyError(ProviderInferenceError):
    """The provider could not start the job in time. A retry with the same Idempotency-Key sends it again."""


class ModelMismatchError(ValueError):
    """A provider serves another model than the requested one. Nothing was paid or sent."""


def format_usdc(micro: int) -> str:
    """Write micro-USDC as people read it: `12.50 USDC`, with up to 6 decimals."""
    whole, part = divmod(int(micro), 1_000_000)
    return f"{whole}.{f'{part:06d}'.rstrip('0').ljust(2, '0')} USDC"


def format_utc(timestamp: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(timestamp))


# OpenAI request fields that would change the answer and that TIMP cannot honour, with the values that change nothing.
_UNSUPPORTED_FIELDS: dict[str, tuple[Any, ...]] = {
    "stop": ([],),
    "n": (1,),
    "top_p": (1,),
    "response_format": ({"type": "text"},),
    "seed": (),
    "presence_penalty": (0,),
    "frequency_penalty": (0,),
    "logit_bias": ({},),
    "logprobs": (False,),
    "top_logprobs": (),
    "modalities": (["text"],),
    "functions": ([],),
    "function_call": (),
}
_UNSUPPORTED_RESPONSES_FIELDS: dict[str, tuple[Any, ...]] = {
    "previous_response_id": (),
    "background": (False,),
    "conversation": (),
}


def unsupported_field(options: Mapping[str, Any], *, responses: bool = False) -> str | None:
    """Return the name of the first field that asks for something TIMP does not do, or None."""
    fields = _UNSUPPORTED_FIELDS | (_UNSUPPORTED_RESPONSES_FIELDS if responses else {})
    for name, neutral in fields.items():
        value = options.get(name)
        if value is None or value in neutral or (name == "seed" and not options.get("temperature")):
            continue
        return name
    text = options.get("text")
    if responses and isinstance(text, Mapping) and text.get("format") not in (None, {"type": "text"}):
        return "text.format"
    return None


# ---------------------------------------------------------------------------
# Config & Result Data Types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TimpConfig:
    """Configuration for `TimpClient`."""

    rpc_url: str = field(repr=False)
    contract_address: str
    provider_urls: tuple[str, ...] = field(repr=False)
    private_key: str = field(repr=False)
    db_path: str | Path = _DEFAULT_DB_PATH
    reader_key_path: str | Path | None = None
    reader_private_key: bytes | None = field(default=None, repr=False)
    expected_chain_id: int | None = None
    # Most money locked in channels at one time.
    budget_micro_usdc: int = 1_000_000
    # Most spent on answers in any 24 hours. None means the same as budget_micro_usdc.
    daily_micro_usdc: int | None = None
    channel_deadline_sec: int = 7200
    confirmations: int = 2
    attestation_verifier: AttestationVerifier | None = None
    allow_unverified_dev_attestation: bool = False
    allow_insecure_http: bool = False
    auto_recover_timeout_sec: float = 15.0
    auto_recover_poll_sec: float = 1.0
    voucher_ttl_sec: int = 7200  # Never beyond the channel deadline.
    provider_timeout_sec: float = 120.0
    quote_cache_ttl_sec: float = 30.0
    tx_timeout_sec: int = 120
    registry_path: Optional[str] = None
    registry_url: Optional[str] = None
    registry_signer: Optional[str] = None
    registry: Optional[ProviderRegistry] = None
    require_gpu_attestation: bool = False
    # Highest rate this buyer will fund on any token class (micro-USDC per 1M tokens).
    max_price_per_1m_micro_usdc: int = 100_000_000
    # Gas limits for every transaction. None means TIMP_MAX_FEE_PER_GAS_GWEI and TIMP_MAX_TX_FEE_ETH.
    max_fee_per_gas_wei: Optional[int] = None
    max_tx_fee_wei: Optional[int] = None
    # Find providers in the open market (timp/market.py) instead of a fixed list.
    market_address: Optional[str] = None
    market_policy: Any = None  # MarketPolicy, or the path of its JSON file

    def __post_init__(self) -> None:
        if not isinstance(self.rpc_url, str) or not self.rpc_url.strip():
            raise ValueError("rpc_url must be a non-empty string")
        if self.market_policy is not None:
            self._take_from_policy()
        object.__setattr__(self, "contract_address", to_checksum_address(self.contract_address))

        if isinstance(self.provider_urls, str):
            urls = (self.provider_urls.rstrip("/"),)
        else:
            urls = tuple(str(u).strip().rstrip("/") for u in self.provider_urls if str(u).strip())
        object.__setattr__(self, "provider_urls", urls)

        if not isinstance(self.private_key, str) or not self.private_key.strip():
            raise ValueError("private_key must be a non-empty hex string")
        if self.expected_chain_id is not None and (
            isinstance(self.expected_chain_id, bool)
            or not isinstance(self.expected_chain_id, int)
        ):
            raise ValueError("expected_chain_id must be an integer or None")
        if (
            isinstance(self.budget_micro_usdc, bool)
            or not isinstance(self.budget_micro_usdc, int)
            or self.budget_micro_usdc <= 0
        ):
            raise ValueError("budget_micro_usdc must be a positive integer")
        daily = self.daily_micro_usdc
        if daily is not None and (isinstance(daily, bool) or not isinstance(daily, int) or daily <= 0):
            raise ValueError("daily_micro_usdc must be a positive integer or None")
        if (
            isinstance(self.max_price_per_1m_micro_usdc, bool)
            or not isinstance(self.max_price_per_1m_micro_usdc, int)
            or self.max_price_per_1m_micro_usdc <= 0
        ):
            raise ValueError("max_price_per_1m_micro_usdc must be a positive integer")
        for name in ("max_fee_per_gas_wei", "max_tx_fee_wei"):
            value = getattr(self, name)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value <= 0):
                raise ValueError(f"{name} must be a positive integer or None")
        if (
            isinstance(self.channel_deadline_sec, bool)
            or not isinstance(self.channel_deadline_sec, int)
            # The payment contract allows 30 days from its own clock, which can be behind this one.
            or not 0 < self.channel_deadline_sec <= 29 * 86_400
        ):
            raise ValueError("channel_deadline_sec must be a positive integer of at most 29 days (2505600)")
        if (
            isinstance(self.confirmations, bool)
            or not isinstance(self.confirmations, int)
            or self.confirmations < 0
        ):
            raise ValueError("confirmations must be a non-negative integer")
        if self.auto_recover_timeout_sec < 0:
            raise ValueError("auto_recover_timeout_sec must be non-negative")
        if self.auto_recover_poll_sec <= 0:
            raise ValueError("auto_recover_poll_sec must be positive")
        if (
            isinstance(self.voucher_ttl_sec, bool)
            or not isinstance(self.voucher_ttl_sec, int)
            or self.voucher_ttl_sec <= 0
        ):
            raise ValueError("voucher_ttl_sec must be a positive integer")
        if self.provider_timeout_sec <= 0:
            raise ValueError("provider_timeout_sec must be positive")
        if self.quote_cache_ttl_sec < 0:
            raise ValueError("quote_cache_ttl_sec must be non-negative")
        if (
            isinstance(self.tx_timeout_sec, bool)
            or not isinstance(self.tx_timeout_sec, int)
            or self.tx_timeout_sec <= 0
        ):
            raise ValueError("tx_timeout_sec must be a positive integer")

        if self.registry is not None and not isinstance(self.registry, ProviderRegistry):
            raise TypeError("registry must be a ProviderRegistry instance or None")
        if not isinstance(self.require_gpu_attestation, bool):
            raise ValueError("require_gpu_attestation must be a boolean")

        reg_path: Optional[str] = (
            str(self.registry_path).strip()
            if isinstance(self.registry_path, (str, Path)) and str(self.registry_path).strip()
            else None
        )
        reg_url: Optional[str] = (
            self.registry_url.strip()
            if isinstance(self.registry_url, str) and self.registry_url.strip()
            else None
        )
        reg_signer: Optional[str] = (
            self.registry_signer.strip()
            if isinstance(self.registry_signer, str) and self.registry_signer.strip()
            else None
        )

        if self.registry is None:
            if reg_path is None:
                env_path = os.environ.get("TIMP_REGISTRY_PATH", "").strip()
                if env_path:
                    reg_path = env_path
            if reg_url is None:
                env_url = os.environ.get("TIMP_REGISTRY_URL", "").strip()
                if env_url:
                    reg_url = env_url
            if reg_signer is None:
                env_signer = os.environ.get("TIMP_REGISTRY_SIGNER", "").strip()
                if env_signer:
                    reg_signer = env_signer

        if reg_signer is not None:
            reg_signer = to_checksum_address(reg_signer)

        object.__setattr__(self, "registry_path", reg_path)
        object.__setattr__(self, "registry_url", reg_url)
        object.__setattr__(self, "registry_signer", reg_signer)

        if (self.market_address is None) != (self.market_policy is None):
            raise ValueError(
                "market_address and market_policy must be set together: give --market-policy (TIMP_MARKET_POLICY), "
                "and --market (TIMP_MARKET_ADDRESS) if the policy does not name the market"
            )
        if self.market_address is not None:
            needed = math.ceil(_KEEPER_OUTAGE_SEC + self.provider_timeout_sec + _KEEPER_POLL_SEC)
            # A job ends with its voucher or its channel, whichever is first.
            for name in ("channel_deadline_sec", "voucher_ttl_sec"):
                if getattr(self, name) <= needed:
                    raise ValueError(
                        f"{name} must be more than {needed} in the open market, so that a keeper "
                        "can be down for an hour and still be paid"
                    )
        if self.market_address is not None and (
            urls
            or self.registry is not None
            or reg_path
            or reg_url
            or self.attestation_verifier is not None
            or self.allow_unverified_dev_attestation
            or self.allow_insecure_http
            or self.require_gpu_attestation
        ):
            raise ValueError("the open market cannot be combined with other provider or attestation settings")

        if self.require_gpu_attestation:
            if self.allow_unverified_dev_attestation:
                raise ValueError("require_gpu_attestation refuses dev attestation")
            if self.registry is None and reg_path is None and reg_url is None:
                raise ValueError("require_gpu_attestation requires a buyer-controlled registry")
            if self.registry is None and reg_signer is None:
                raise ValueError("require_gpu_attestation requires a pinned registry signer")
            if self.attestation_verifier is None:
                raise ValueError("require_gpu_attestation requires attestation_verifier")

    def _take_from_policy(self) -> None:
        from timp.market import MarketPolicy

        policy = self.market_policy
        if not isinstance(policy, MarketPolicy):
            policy = MarketPolicy.load(policy)
        object.__setattr__(self, "market_policy", policy)
        for name, what, stated in (
            ("contract_address", "payment contract", policy.contract),
            ("market_address", "market", getattr(policy, "market", None)),
            ("expected_chain_id", "chain", policy.chain_id),
        ):
            given = getattr(self, name)
            if stated is None:
                continue
            if given is None or given == "":
                object.__setattr__(self, name, stated)
            elif str(given).lower() != str(stated).lower():
                raise ValueError(f"the {what} {given} differs from the market policy's {stated}; remove one of them")


@dataclass(frozen=True)
class ProviderQuote:
    """Normalized quote returned by a TIMP provider's `GET /v1/quote` endpoint."""

    provider_url: str
    provider_address: str
    meter_address: str
    model: str
    rates: tuple[int, int, int, int]
    tls_spki_sha256: str | None
    raw: dict[str, Any]


@dataclass(frozen=True)
class ChatResult:
    """Verified, decrypted inference result from `TimpClient.chat()`."""

    id: str
    model: str
    content: str
    reasoning_content: str | None
    finish_reason: str
    usage: dict[str, Any]
    channel_id_hex: str
    job_id_hex: str
    charge_micro_usdc: int
    provider_url: str
    recovered_from_chain: bool
    raw_response: dict[str, Any]
    tool_calls: list[dict[str, Any]] | None = None


@dataclass(frozen=True)
class BalanceStatus:
    """Live wallet balances, active channel capacities, and pending voucher counts."""

    buyer_address: str
    chain_id: int
    eth_balance_wei: int
    usdc_balance_micro: int
    active_channels: list[dict[str, Any]]
    total_remaining_micro_usdc: int
    expiring_soon_count: int
    pending_vouchers: int
    expired_micro_usdc: int = 0  # In expired deposits of this payment contract. It can come back now.
    credit_micro_usdc: int = 0  # In the payment contract, ready to withdraw.
    other_contracts: list[dict[str, Any]] = field(default_factory=list)
    # A deposit could not be read, so `expired_micro_usdc` is the most that can be there.
    expired_is_upper_bound: bool = False


@dataclass(frozen=True)
class ReclaimResult:
    """Summary of expired channel closes and on-chain credit withdrawal."""

    closed_channels: list[str]
    withdrawn_micro_usdc: int
    withdraw_tx_hash: str | None
    errors: list[str]
    # Deposits found on the chain that cannot be taken back yet: channel, micro-USDC, and the time when they can.
    waiting: list[tuple[str, int, int]] = field(default_factory=list)
    # Money in other payment contracts that this run did not touch.
    other_contracts: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _is_failover_error(exc: BaseException) -> bool:
    """Return True if `exc` represents a pre-voucher transport or HTTP 5xx failure eligible for failover.

    Failover is ONLY permitted before any voucher is created/persisted in
    `BuyerWallet` (e.g., `/v1/quote`, `/v1/attestation`, TLS handshake, or
    channel-open transport/5xx failures). `ProviderInferenceError` is never
    failover-eligible because it is raised after voucher persistence/transmission.
    """
    if isinstance(exc, QuotePriceError):
        return True
    if isinstance(
        exc,
        (
            ProviderInferenceError,
            TLSPinMismatchError,
            ValueError,
            IdempotencyConflictError,
            InsufficientBudgetError,
            InsufficientBalanceError,
            InsufficientChannelCapacityError,
            ProviderNotFoundError,
        ),
    ):
        return False

    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, HTTPError):
            code = int(cur.code)
            return 500 <= code <= 599
        if isinstance(cur, (URLError, OSError, TimeoutError, http.client.HTTPException)):
            return True
        msg = str(cur)
        if _HTTP_5XX_RE.search(msg) is not None:
            return True
        lower = msg.lower()
        if (
            "connection error" in lower
            or "tls connection failed" in lower
            or "connection refused" in lower
            or "timed out" in lower
            or "remote end closed" in lower
        ):
            return True
        cur = cur.__cause__
    return False


# A provider can sign at most a 32 KiB reply, which it counts as 8 bytes a token less some overhead
# (4,034 for our model name). Refuse more here, before any money is reserved.
_MAX_OUTPUT_TOKENS = 4_000


# Answers from `/v1/infer` that depend only on the buyer's request. Everything else a provider can
# answer may depend on its own blockchain connection, model server or network.
_REQUEST_ERROR_CODES = frozenset(
    {
        "ceiling_insufficient_for_output",
        "ceiling_insufficient_for_prompt",
        "execution_profile_stream_unsupported",
        "idempotency_conflict",
        "invalid_cache_salt",
        "invalid_ceiling",
        "invalid_max_tokens",
        "invalid_messages",
        "invalid_parallel_tool_calls",
        "invalid_temperature",
        "invalid_tool_choice",
        "invalid_tools",
        "model_refused_request",
        "package_size_out_of_bounds",
        "payload_too_large",
        "strict_settings_invalid",
        "strict_settings_mismatch",
        "strict_settings_unavailable",
        "voucher_expired_or_short_window",
    }
)


def _is_market_provider_fault(exc: BaseException) -> bool:
    """Return False only when the buyer's own request, wallet or blockchain connection caused `exc`."""
    if type(exc) is TimpClientError or isinstance(
        exc,
        (
            SettingsValidationError,
            IdempotencyConflictError,
            InsufficientBudgetError,
            InsufficientBalanceError,
            InsufficientChannelCapacityError,
            KeeperWalError,  # The lock file next to the wallet cannot be used.
            ModelMismatchError,
        ),
    ):
        return False
    # Decide by type, never by text: anyone on the provider's network can write the text.
    cur: BaseException | None = exc
    while cur is not None:
        # Provider connections use `http.client`, so `requests` errors come from the buyer's RPC.
        if isinstance(cur, (RequestException, Web3Exception, sqlite3.Error, ChannelFundingError)):
            return False
        if isinstance(cur, ProviderHTTPError):
            if cur.code == "channel_busy":
                return False  # The buyer's own requests fill the channel.
            return not (400 <= cur.status < 500 and cur.code in _REQUEST_ERROR_CODES)
        cur = cur.__cause__
    return True


def _is_unjudged(exc: BaseException | None) -> bool:
    """Whether this says nothing about the provider: Intel's certificates were missing, or its software was blocked."""
    while exc is not None:
        if isinstance(exc, (CollateralError, BlockedSoftwareError)):
            return True
        exc = exc.__cause__
    return False


def error_text(exc: BaseException) -> str:
    """Return the text of an error, without the RPC URL: it often holds an API key."""
    cur: BaseException | None = exc
    while cur is not None:
        if isinstance(cur, RequestException):
            return f"the connection to the blockchain node failed ({type(cur).__name__})"
        cur = cur.__cause__
    return str(exc)


def _is_draining(exc: ProviderHTTPError) -> bool:
    """The machine is about to restart. Anyone on its network can say so, as anyone there can show another key."""
    return exc.status == 503 and exc.code == "draining"


def _chain_unavailable(exc: BaseException | None) -> bool:
    """The provider says this before it looks for a stored answer, so an earlier call may have started the job."""
    while exc is not None:
        if isinstance(exc, ProviderHTTPError):
            return exc.code == "chain_unavailable"
        exc = exc.__cause__
    return False


def _has_new_keys(exc: BaseException | None) -> bool:
    while exc is not None:
        if isinstance(exc, (TLSPinMismatchError, ProviderRestartedError)):
            return True
        if isinstance(exc, ProviderHTTPError) and _is_draining(exc):
            return True
        exc = exc.__cause__
    return False


def _load_or_create_reader_key(
    db_path: str | Path,
    reader_key_path: str | Path | None,
    reader_private_key: bytes | None,
) -> X25519PrivateKey | None:
    """Resolve a persistent X25519 reader key for `BuyerWallet`."""
    if reader_private_key is not None:
        return _parse_x25519_privkey(reader_private_key)

    resolved_path: Path | None = None
    if reader_key_path is not None:
        resolved_path = Path(reader_key_path).expanduser()
    elif str(db_path) != ":memory:":
        resolved_path = Path(db_path).expanduser().with_suffix(".reader.key")

    if resolved_path is None:
        return None

    try:
        return _resolve_reader_private_key(str(resolved_path), db_path=db_path)
    except FileExistsError:
        # Another process created the key concurrently; read the existing file.
        return _resolve_reader_private_key(str(resolved_path), db_path=db_path)


def default_wallet_reader_key(db_path: str | Path) -> Path | None:
    """The reader key file of the default wallet, the same one for `timp`, the SDK and the MCP server.

    None for another wallet file, whose key lies next to it. Earlier SDK and MCP versions put the key
    of the default wallet next to it too; that file is still used where it is the one that opens.
    """
    wallet = Path(db_path).expanduser()
    if str(db_path) == ":memory:" or wallet.resolve() != _DEFAULT_DB_PATH.resolve():
        return None
    shared, beside = _DEFAULT_DB_PATH.with_name("reader.key"), _DEFAULT_DB_PATH.with_suffix(".reader.key")
    if not beside.exists():
        return shared
    if not shared.exists():
        return beside
    try:  # Both exist: take the one that the open deposits name.
        public = bytes(_resolve_reader_private_key(str(beside)).public_key)
        with contextlib.closing(sqlite3.connect(f"{wallet.resolve().as_uri()}?mode=ro", uri=True)) as db:
            named = db.execute("SELECT 1 FROM channels WHERE closed = 0 AND reader_pk = ?", (public,)).fetchone()
    except sqlite3.Error:
        return shared
    return beside if named else shared


def _busy_error(voucher: JobVoucher, channel: ChannelRecord, exc: BaseException) -> ProviderBusyError:
    return ProviderBusyError(
        f"the provider is busy and has not started job 0x{voucher.job.hex()}: {exc}",
        job_id_hex="0x" + voucher.job.hex(),
        channel_id_hex="0x" + channel.channel_id.hex(),
        ambiguous_commitment=True,  # The provider holds the signed voucher.
    )


def _drain(run: Generator[Any, None, ChatResult]) -> ChatResult:
    """Return the result of a request that shows nothing before it is complete."""
    try:
        next(run)
    except StopIteration as done:
        return done.value
    raise AssertionError("a request that is not live yielded text")


def _live_chunks(
    stream: Iterator[dict[str, Any]], shown: ShownText, channel: ChannelRecord, job: bytes, model: str
) -> Generator[dict[str, Any], None, Mapping[str, Any]]:
    """Yield OpenAI chunks for the text of `stream`, and return the envelope at its end."""
    head = {
        "id": f"chatcmpl-{job.hex()}",
        "object": "chat.completion.chunk",
        "created": int(time.time()),
        "model": model,
    }

    def chunk(delta: dict[str, Any]) -> dict[str, Any]:
        return {**head, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}

    deltas = read_live_answer(stream, shown)
    started = False
    try:
        while True:
            delta = next(deltas)
            if not started:  # Not earlier, so that a request that fails before its first word is a plain error.
                started = True
                ids = {"channel_id": "0x" + channel.channel_id.hex(), "job_id": "0x" + job.hex()}
                yield {**chunk({"role": "assistant", "content": ""}), "timp": ids}
            yield chunk(delta)
    except StopIteration as done:
        return done.value
    finally:
        stream.close()  # type: ignore[attr-defined]


def _open_execution_package(
    plaintext: bytes,
    channel: ChannelRecord,
    job_id: bytes,
    *,
    private_job: bytes,
    settings_id: Callable[[], bytes],
    receipt_usage: MeterCounts | None = None,
) -> bytes:
    """Return the result inside signed execution evidence, for resumed and recovered jobs.

    The provider may have a new execution profile by now, so the approved one comes from the job ID
    that the buyer signed: it commits to the model, runtime, settings and policy. Evidence is
    mandatory for such a job. A chain recovery has no other signature check, so without this a
    dishonest RPC could invent the reply.
    """
    if job_id == private_job:
        return plaintext  # the voucher was signed without an execution profile
    statement = decode_execution_package(plaintext)
    commitment = create_job_commitment(
        private_job,
        model_id=statement.model_id,
        runtime_id=statement.runtime_id,
        settings_id=settings_id(),
        policy_id=statement.policy_id,
    )
    if commitment.job_id != job_id:
        raise ValueError("execution evidence does not match the job the buyer approved")
    result = verify_execution_statement(
        statement,
        approved_signer=channel.meter_addr,
        expected_context={
            "channel": channel.channel_id,
            "job_id": job_id,
            "model_id": statement.model_id,
            "runtime_id": statement.runtime_id,
            "settings_id": settings_id(),
            "policy_id": statement.policy_id,
            "generation": statement.generation,
            "attestation_ref": statement.attestation_ref,
        },
        receipt_usage=receipt_usage,
    )
    return json.dumps(result).encode("utf-8")


# ---------------------------------------------------------------------------
# TimpClient
# ---------------------------------------------------------------------------


class TimpClient:
    """Thread-safe, high-level TIMP buyer client.

    Use as a context manager (`with TimpClient(cfg) as client:`) or call
    `client.close()` explicitly when finished.
    """

    def __init__(self, config: TimpConfig, *, w3: Web3 | None = None) -> None:
        self.config = config
        self._w3: Web3 = (
            w3 if w3 is not None else Web3(_NodeConnection(config.rpc_url))
        )
        self.chain_id: int = int(self._w3.eth.chain_id)
        if config.expected_chain_id is not None and self.chain_id != int(config.expected_chain_id):
            raise ValueError(
                f"rpc_chain_id_mismatch: expected {int(config.expected_chain_id)}, got {self.chain_id}"
            )

        if str(config.db_path) != ":memory:":
            # Before anything is created in it. An existing folder is left as the user made it.
            Path(config.db_path).expanduser().parent.mkdir(mode=0o700, parents=True, exist_ok=True)

        if config.market_address is not None:
            from timp.market import MarketRegistry

            policy = config.market_policy
            if str(config.db_path) != ":memory:":
                history = f"{Path(config.db_path).expanduser()}.market"
                os.close(os.open(history, os.O_CREAT, 0o600))  # SQLite gives its side files the same mode.
                os.chmod(history, 0o600)
            market = MarketRegistry(
                self._w3,
                config.market_address,
                policy,
                history_path=(
                    ":memory:"
                    if str(config.db_path) == ":memory:"
                    else f"{Path(config.db_path).expanduser()}.market"
                ),
                max_price=config.max_price_per_1m_micro_usdc,
            )
            object.__setattr__(config, "registry", market)
            object.__setattr__(config, "attestation_verifier", policy.verifier(self._w3))

        pinned = getattr(config.attestation_verifier, "pinned_registers", None)
        if self.chain_id in FULL_MEASUREMENT_CHAIN_IDS and pinned is not None:
            missing = [r for r in TDX_REGISTERS if r not in pinned]
            if missing:
                raise ValueError(
                    f"attestation policy on chain {self.chain_id} must pin every TDX register; "
                    f"missing {', '.join(missing)}"
                )

        self._contract = self._w3.eth.contract(
            address=config.contract_address,
            abi=DELIVERY_CHANNEL_ABI,
        )

        db_path_str = str(config.db_path)
        if db_path_str != ":memory:":
            expanded_db = Path(config.db_path).expanduser()
            db_arg: str | Path = expanded_db
        else:
            db_arg = ":memory:"

        reader_sk = _load_or_create_reader_key(
            db_arg,
            config.reader_key_path or default_wallet_reader_key(db_arg),
            config.reader_private_key,
        )

        self._wallet = BuyerWallet(
            db_arg,
            config.private_key,
            reader_private_key=reader_sk,
            allow_insecure_http=config.allow_insecure_http,
            attestation_verifier=config.attestation_verifier,
            allow_unverified_dev_attestation=config.allow_unverified_dev_attestation,
        )
        if config.max_fee_per_gas_wei is not None:
            self._wallet.max_fee_per_gas_wei = config.max_fee_per_gas_wei
        if config.max_tx_fee_wei is not None:
            self._wallet.max_tx_fee_wei = config.max_tx_fee_wei
        self._wallet.daily_micro_usdc = (
            config.budget_micro_usdc if config.daily_micro_usdc is None else config.daily_micro_usdc
        )

        self._quote_lock = threading.Lock()
        self._quote_cache: list[ProviderQuote] = []
        # Meters of providers that have a deposit and are not in provider_urls: url -> (read at, meter).
        self._deposit_meters: dict[str, tuple[float, str]] = {}
        self._left_behind: set[bytes] = set()  # Deposits whose provider showed another meter.
        # Hears what a person should know while a request runs: ("price", text) and ("deposit", text).
        self.on_notice: Callable[[str, str], None] = lambda _kind, _text: None
        self._quote_cache_at: float = 0.0

        self._open_locks_guard = threading.Lock()
        self._open_locks: dict[tuple[str, str], threading.Lock] = {}
        # Also an flock on `<db_path>.lock`: processes sharing one wallet fund one at a time.
        self._funding_lock = _ReentrantTxLock(
            lambda: None if db_arg == ":memory:" else Path(db_arg)
        )

        self._reconcile_failure = ""

        self._token_lock = threading.Lock()
        self._token_address: str | None = None

        self._recovery_lock = threading.Lock()
        self._recovery_reader: RecoveryReader | None = None

        self._verified_entries_lock = threading.Lock()
        self._verified_entries: set[
            tuple[
                str,
                str | None,
                str | None,
                str | None,
                str | None,
                bool,
                str | None,
                tuple[tuple[str, str], ...] | None,
            ]
        ] = set()

        self._last_proof_lock = threading.Lock()
        self._last_proof: dict[str, Any] | None = None

        if config.registry is not None:
            self._registry: ProviderRegistry | None = config.registry
        elif config.registry_path is not None:
            self._registry = ProviderRegistry.from_file(
                config.registry_path,
                expected_signer=config.registry_signer,
            )
        elif config.registry_url is not None:
            self._registry = ProviderRegistry.from_url(
                config.registry_url,
                expected_signer=config.registry_signer,
            )
        else:
            self._registry = None

    # ------------------------------------------------------------------
    # Properties & Lifecycle
    # ------------------------------------------------------------------

    @property
    def registry(self) -> ProviderRegistry | None:
        return self._registry

    @property
    def wallet(self) -> BuyerWallet:
        return self._wallet

    @property
    def w3(self) -> Web3:
        return self._w3

    @property
    def buyer_address(self) -> str:
        return self._wallet.buyer_address

    def __enter__(self) -> TimpClient:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying SQLite wallet database cleanly."""
        self._wallet.close()
        if self._registry is not None and self._registry.open_market:
            self._registry.close()

    # ------------------------------------------------------------------
    # Provider Discovery & Model Listing
    # ------------------------------------------------------------------

    @property
    def _appraises(self) -> bool:
        """Whether fixed providers are verified against a measurement policy (not the open market or dev mode)."""
        return (
            self.config.attestation_verifier is not None
            and not self.config.allow_unverified_dev_attestation
            and not (self._registry is not None and self._registry.open_market)
        )

    def _current_identity(self, provider_url: str) -> tuple[str, bytes] | None:
        """Return the (meter, TLS key) that an open-market check just proved for this address."""
        if self._registry is None or not self._registry.open_market:
            return None
        for entry in self._registry.entries:
            if entry.url == provider_url.rstrip("/"):
                return entry.expected_meter_address, _normalize_bytes32(  # type: ignore[return-value]
                    entry.expected_tls_pubkey_sha256, "entry.expected_tls_pubkey_sha256"
                )
        return None

    def _is_stale_channel(self, channel: ChannelRecord) -> bool:
        """A market provider gets new keys at each start and refuses channels made with the old ones."""
        if channel.channel_id in self._left_behind:
            return True
        current = self._current_identity(channel.provider_url)
        if current is not None:
            return channel.meter_addr != current[0]
        if not self._appraises:
            return False
        url = channel.provider_url.rstrip("/")
        meters = {q.meter_address for q in self._quote_cache if q.provider_url == url}
        if url in self._deposit_meters:
            meters.add(self._deposit_meters[url][1])
        return bool(meters) and channel.meter_addr not in meters

    def _read_deposit_meters(self, channels: Sequence[ChannelRecord]) -> None:
        listed = {u.rstrip("/") for u in self.config.provider_urls}
        for url in {c.provider_url.rstrip("/") for c in channels} - listed:
            read = self._deposit_meters.get(url)
            if read is not None and time.monotonic() - read[0] < self.config.quote_cache_ttl_sec:
                continue
            try:
                self._deposit_meters[url] = (time.monotonic(), self._fetch_provider_quote(url).meter_address)
            except Exception as exc:
                self._deposit_meters.pop(url, None)
                _LOG.warning("Failed to fetch quote from %s: %s", url, exc)

    def _find_pinned_spki_for_url(self, provider_url: str) -> bytes | None:
        normalized = provider_url.rstrip("/")
        current = self._current_identity(provider_url)
        if current is not None:
            return current[1]
        for ch in self._wallet.list_channels(active_only=False):
            if ch.provider_url.rstrip("/") != normalized:
                continue
            pin_rec = self._wallet.get_pinned_spki_record(ch.provider_url, ch.meter_addr)
            if pin_rec is not None:
                pin, appraisal_mode = pin_rec
                if self.config.allow_unverified_dev_attestation or appraisal_mode == "verified_dcap_v4":
                    return pin
            elif ch.tls_spki_sha256 is not None and self.config.allow_unverified_dev_attestation:
                return ch.tls_spki_sha256
        return None

    def _entry_for_url(
        self,
        provider_url: str,
        *,
        model: str | None = None,
        channel: ChannelRecord | None = None,
    ) -> ProviderEntry | None:
        if self._registry is None:
            return None
        normalized = provider_url.rstrip("/")
        entries = [
            entry
            for entry in self._registry.entries
            if entry.url.rstrip("/") == normalized
            and entry.chain_id == self.chain_id
            and entry.contract_address == self.config.contract_address
        ]
        if (
            channel is not None
            and model
            and channel.model
            and model != channel.model
            and any(entry.require_gpu_attestation for entry in entries)
        ):
            raise ValueError("requested model does not match the funded GPU-attested channel model")
        entries = [e for e in entries if not lacks_required_registers(e)] or entries
        requested_model = model or (channel.model if channel is not None else None)
        if requested_model:
            model_entries = [entry for entry in entries if requested_model in entry.models]
            if not model_entries:
                if any(entry.require_gpu_attestation for entry in entries):
                    raise ValueError(
                        f"GPU-attested provider URL {normalized!r} does not advertise model {requested_model!r}"
                    )
                return entries[0] if entries else None
            entries = model_entries
        elif any(entry.require_gpu_attestation for entry in entries):
            raise ValueError(
                f"GPU-attested provider URL {normalized!r} requires an explicit model for policy resolution"
            )

        gpu_entries = [entry for entry in entries if entry.require_gpu_attestation]
        if channel is not None and gpu_entries:
            gpu_entries = [
                entry
                for entry in gpu_entries
                if (
                    entry.expected_meter_address is None
                    or to_checksum_address(entry.expected_meter_address)
                    == to_checksum_address(channel.meter_addr)
                )
                and (
                    entry.expected_tls_pubkey_sha256 is None
                    or channel.tls_spki_sha256 is None
                    or bytes.fromhex(
                        entry.expected_tls_pubkey_sha256.removeprefix("0x").removeprefix("0X")
                    )
                    == channel.tls_spki_sha256
                )
            ]
            if not gpu_entries:
                raise ValueError(
                    f"GPU-attested provider URL {normalized!r} has no policy matching the funded channel pins"
                )
            entries = gpu_entries

        if not entries:
            return None
        if any(entry.require_gpu_attestation for entry in entries):
            def gpu_policy_key(entry: ProviderEntry) -> tuple[Any, ...]:
                return (
                    entry.require_gpu_attestation,
                    entry.gpu_policy,
                    *(getattr(entry, f"expected_{r}") for r in TDX_REGISTERS),
                    entry.expected_tls_pubkey_sha256,
                    entry.expected_meter_address,
                )

            policy_key = gpu_policy_key(entries[0])
            if any(gpu_policy_key(entry) != policy_key for entry in entries[1:]):
                raise ValueError(
                    f"GPU-attested provider URL {normalized!r} has an ambiguous GPU policy for model {requested_model!r}"
                )
        return entries[0]

    @staticmethod
    def _entry_has_allowlist(entry: ProviderEntry) -> bool:
        # Mainnet entries always go through the check, so one without pins is refused.
        return entry.require_gpu_attestation or entry.chain_id in FULL_MEASUREMENT_CHAIN_IDS or any(
            v is not None
            for v in (
                *(getattr(entry, f"expected_{r}") for r in TDX_REGISTERS),
                entry.expected_tls_pubkey_sha256,
                entry.expected_meter_address,
            )
        )

    @staticmethod
    def _entry_cache_key(
        entry: ProviderEntry,
    ) -> tuple[Any, ...]:
        return (
            entry.url.rstrip("/"),
            *(getattr(entry, f"expected_{r}") for r in TDX_REGISTERS),
            entry.expected_tls_pubkey_sha256,
            entry.expected_meter_address,
            bool(entry.require_gpu_attestation),
            entry.gpu_model,
            tuple(sorted(entry.gpu_policy.items())) if entry.gpu_policy is not None else None,
        )

    def _clear_verified_entry(self, provider_url: str) -> None:
        normalized = provider_url.rstrip("/")
        with self._verified_entries_lock:
            self._verified_entries = {
                k for k in self._verified_entries if k[0] != normalized
            }

    @staticmethod
    def _snapshot_provider_entry(entry: ProviderEntry | None) -> ProviderEntry | None:
        """Copy a mutable registry entry before using its policy for verification."""
        return copy.deepcopy(entry) if entry is not None else None

    def _gpu_policy_hash_for_channel(
        self, entry: ProviderEntry, model: str, channel: ChannelRecord
    ) -> str:
        """Hash the buyer's full strict policy and the funded channel identity."""
        parsed = urlsplit(entry.url)
        normalized_url = entry.url.rstrip("/")
        if parsed.scheme and parsed.hostname:
            host = parsed.hostname.lower()
            if parsed.port is not None:
                host = f"{host}:{parsed.port}"
            normalized_url = f"{parsed.scheme.lower()}://{host}{parsed.path.rstrip('/')}"
            if parsed.query:
                normalized_url += "?" + parsed.query
        context = {
            "version": 1,
            "chain_id": int(channel.chain_id),
            "contract_address": to_checksum_address(channel.contract),
            "channel_id": channel.channel_id.hex(),
            "registry_chain_id": int(entry.chain_id),
            "registry_contract_address": to_checksum_address(entry.contract_address),
            "provider_id": entry.provider_id,
            "provider_url": normalized_url,
            "model": model,
            "require_gpu_attestation": bool(entry.require_gpu_attestation),
            "gpu_policy": dict(entry.gpu_policy) if entry.gpu_policy is not None else None,
            "expected_mrtd": (
                _normalize_hex(entry.expected_mrtd, field_name="expected_mrtd")
                if entry.expected_mrtd
                else None
            ),
            "expected_rtmr3": (
                _normalize_hex(entry.expected_rtmr3, field_name="expected_rtmr3")
                if entry.expected_rtmr3
                else None
            ),
            "expected_tls_pubkey_sha256": (
                _normalize_hex(
                    entry.expected_tls_pubkey_sha256,
                    field_name="expected_tls_pubkey_sha256",
                )
                if entry.expected_tls_pubkey_sha256
                else None
            ),
            "expected_meter_address": (
                to_checksum_address(entry.expected_meter_address)
                if entry.expected_meter_address
                else None
            ),
            "channel_meter_address": to_checksum_address(channel.meter_addr),
        }
        for name in ("expected_rtmr0", "expected_rtmr1", "expected_rtmr2"):
            # Added only when pinned, so hashes stored for older entries stay valid.
            if getattr(entry, name):
                context[name] = _normalize_hex(getattr(entry, name), field_name=name)
        canonical = json.dumps(context, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(
            b"timp.idempotency.gpu-policy-context.v1\x00" + canonical
        ).hexdigest()

    def _fingerprint_for_entry(
        self,
        request_fingerprint: str,
        entry: ProviderEntry | None,
        model: str,
        channel: ChannelRecord,
    ) -> str:
        if entry is None or not entry.require_gpu_attestation:
            return request_fingerprint
        return bind_request_fingerprint_to_gpu_policy(
            request_fingerprint, self._gpu_policy_hash_for_channel(entry, model, channel)
        )

    def _attestation_verifier_for_entry(
        self,
        entry: ProviderEntry | None,
        *,
        model: str | None = None,
        channel: ChannelRecord | None = None,
    ) -> AttestationVerifier | None:
        entry = self._snapshot_provider_entry(entry)
        base_verifier = self.config.attestation_verifier
        # Never mask a missing cryptographic DCAP verifier with an allowlist-only
        # wrapper (doing so would cause BuyerWallet to persist appraisal_mode as
        # "verified_dcap_v4" in dev mode when no cryptographic appraisal ran).
        if base_verifier is None:
            return None
        if entry is None or not self._entry_has_allowlist(entry):
            return base_verifier

        def _entry_verifier(
            report: dict[str, Any],
            nonce: bytes,
            meter_address: str,
            peer_spki_hex: str,
        ) -> None:
            base_verifier(report, nonce, meter_address, peer_spki_hex)
            if entry.require_gpu_attestation:
                if entry.gpu_policy is None:
                    raise ValueError(
                        f"provider {entry.provider_id!r} requires GPU attestation but has no buyer GPU policy"
                    )
                verify_gpu_evidence(
                    report,
                    nonce,
                    meter_address,
                    bytes.fromhex(peer_spki_hex.removeprefix("0x")),
                    entry.gpu_policy,
                )
                _verify_measurement_allowlist(entry, report)
            else:
                verify_measurement_allowlist(entry, report)

        _entry_verifier._timp_policy = (  # type: ignore[attr-defined]
            getattr(base_verifier, "_timp_policy", None),
            self._entry_cache_key(entry),
        )
        if hasattr(base_verifier, "shared_nonce"):
            _entry_verifier.shared_nonce = base_verifier.shared_nonce  # type: ignore[attr-defined]
            _entry_verifier.dial = base_verifier.dial  # type: ignore[attr-defined]
        if entry.require_gpu_attestation:
            _entry_verifier._timp_require_fresh_gpu_attestation = True  # type: ignore[attr-defined]
            if model is not None and channel is not None:
                _entry_verifier._timp_gpu_policy_hash = self._gpu_policy_hash_for_channel(  # type: ignore[attr-defined]
                    entry, model, channel
                )
        return _entry_verifier

    def _require_gpu_stream_verification(
        self,
        entry: ProviderEntry | None,
        provider_url: str,
        verifier: AttestationVerifier | None,
    ) -> bool:
        """Require buyer-local GPU appraisal for configured strict requests."""
        required = self.config.require_gpu_attestation or (
            entry is not None and entry.require_gpu_attestation
        )
        if not required:
            return False
        if (entry is None or not entry.require_gpu_attestation or entry.gpu_policy is None
                or self._registry is None):
            raise ValueError(
                "require_gpu_attestation requires a matching registry GPU policy"
            )
        if urlsplit(provider_url).scheme.lower() != "https":
            raise ValueError("GPU-attested streaming requires authenticated HTTPS")
        if self.config.allow_unverified_dev_attestation:
            raise ValueError("GPU-attested streaming refuses dev-only attestation")
        if self.config.attestation_verifier is None:
            raise ValueError("GPU-attested requests require authenticated TDX verification")
        if verifier is None or not getattr(
            verifier, "_timp_require_fresh_gpu_attestation", False
        ):
            raise ValueError(
                "GPU-attested streaming requires authenticated TDX and buyer-local GPU verification"
            )
        return True

    def _require_gpu_candidate(
        self, entry: ProviderEntry | None, provider_url: str | None, model: str
    ) -> bool:
        """Preflight a request against buyer registry policy before wallet effects."""
        required = self.config.require_gpu_attestation or (
            entry is not None and entry.require_gpu_attestation
        )
        if not required:
            return False
        if self._registry is None or entry is None or not entry.require_gpu_attestation:
            raise ValueError(
                "require_gpu_attestation requires a registry-approved GPU provider for this model"
            )
        if provider_url is None:
            raise ValueError("GPU-attested inference requires a registry provider URL")
        registry_entry = self._entry_for_url(provider_url, model=model)
        if registry_entry is None or registry_entry != entry:
            raise ValueError("GPU provider policy changed or is not buyer-approved")
        if model not in entry.models or entry.gpu_policy is None:
            raise ValueError("require_gpu_attestation requires a complete registry GPU policy")
        if urlsplit(provider_url).scheme.lower() != "https":
            raise ValueError("GPU-attested inference requires authenticated HTTPS")
        verifier = self._attestation_verifier_for_entry(entry, model=model)
        self._require_gpu_stream_verification(entry, provider_url, verifier)
        return True

    def _enroll_pin_for_entry(
        self,
        provider_url: str,
        *,
        expected_meter_addr: str | None,
        timeout: float,
        entry: ProviderEntry | None,
    ) -> tuple[bytes, dict[str, Any]]:
        """Enroll a provider TLS pin while enforcing registry allowlists and dev-mode provenance."""
        allow_dev = self.config.allow_unverified_dev_attestation
        eff_verifier = self._attestation_verifier_for_entry(entry)
        has_allowlist = entry is not None and self._entry_has_allowlist(entry)
        require_gpu = entry is not None and entry.require_gpu_attestation
        if require_gpu and eff_verifier is None:
            raise ValueError(
                "require_gpu_attestation requires authenticated TDX verification; dev attestation is not allowed"
            )
        effective_allow_dev = allow_dev and not require_gpu
        if eff_verifier is None and allow_dev and has_allowlist:
            assert entry is not None
            # Enforce the registry entry's allowlist before persisting any pin,
            # while still passing attestation_verifier=None and
            # allow_unverified_dev_attestation=True to enroll_provider_tls_pin
            # so BuyerWallet records appraisal_mode="dev_unverified".
            verify_provider_tls_attestation(
                provider_url,
                expected_meter_addr=expected_meter_addr,
                timeout=timeout,
                attestation_verifier=lambda r, _n, _m, _s: verify_measurement_allowlist(entry, r),
                allow_unverified_dev_attestation=effective_allow_dev,
            )
        pin, report = self._wallet.enroll_provider_tls_pin(
            provider_url,
            expected_meter_addr=expected_meter_addr,
            timeout=timeout,
            attestation_verifier=eff_verifier,
            allow_unverified_dev_attestation=effective_allow_dev,
        )
        if eff_verifier is None and has_allowlist:
            assert entry is not None
            verify_measurement_allowlist(entry, report)
        return pin, report

    def _verify_entry_allowlist(self, entry: ProviderEntry) -> None:
        """Enforce `entry`'s TEE measurement and pin allowlist against `/v1/attestation`."""
        if not self._entry_has_allowlist(entry):
            return
        cache_key = self._entry_cache_key(entry)
        if not entry.require_gpu_attestation:
            with self._verified_entries_lock:
                if cache_key in self._verified_entries:
                    return

        base = entry.url.rstrip("/")
        scheme = urlsplit(base).scheme.lower()
        timeout = min(self.config.provider_timeout_sec, 15.0)
        if scheme == "https":
            self._enroll_pin_for_entry(
                base,
                expected_meter_addr=entry.expected_meter_address,
                timeout=timeout,
                entry=entry,
            )
        elif scheme == "http":
            if entry.require_gpu_attestation:
                raise ValueError("GPU-attested provider policy requires authenticated HTTPS and TDX")
            if not self.config.allow_insecure_http:
                raise ValueError(
                    f"refusing plaintext HTTP provider URL {entry.url!r}; "
                    "use HTTPS or set allow_insecure_http=True explicitly"
                )
            nonce = secrets.token_bytes(32)
            req = Request(
                f"{base}/v1/attestation?nonce=0x{nonce.hex()}",
                headers={"Accept": "application/json"},
                method="GET",
            )
            try:
                with urlopen(req, timeout=timeout) as resp:
                    raw_bytes = _read_bounded(
                        resp, MAX_INFER_RESPONSE_BYTES, label="attestation response"
                    )
            except HTTPError as exc:
                detail = _read_bounded(
                    exc, MAX_ERROR_RESPONSE_BYTES, label="attestation error"
                ).decode("utf-8", errors="replace")
                raise RuntimeError(f"provider attestation HTTP {exc.code}: {detail}") from exc
            except URLError as exc:
                raise RuntimeError(
                    f"provider attestation connection error: {exc.reason}"
                ) from exc

            try:
                report = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RuntimeError(
                    f"provider attestation returned invalid JSON: {exc}"
                ) from exc
            if not isinstance(report, dict):
                raise RuntimeError("provider attestation response must be a JSON object")

            raw_nonce = report.get("nonce")
            if isinstance(raw_nonce, str) and raw_nonce.strip():
                cleaned_nonce = raw_nonce.strip().lower()
                nonce_hex = cleaned_nonce[2:] if cleaned_nonce.startswith("0x") else cleaned_nonce
                if not secrets.compare_digest(nonce_hex, nonce.hex()):
                    raise ValueError("provider attestation nonce mismatch")

            verify_measurement_allowlist(entry, report)
        else:
            raise ValueError(f"unsupported provider URL scheme: {scheme!r}")

        if not entry.require_gpu_attestation:
            with self._verified_entries_lock:
                self._verified_entries.add(cache_key)

    def _select_registry_candidates(self, model: str) -> list[ProviderEntry]:
        if self._registry is None:
            return []
        candidates = [
            entry
            for entry in self._registry.select_providers(model=model, chain_id=self.chain_id)
            if entry.contract_address == self.config.contract_address
        ]
        # Skip entries that verification would refuse. If all are, keep them so its error is shown.
        return [e for e in candidates if not lacks_required_registers(e)] or candidates

    def _select_strict_gpu_candidates(self, model: str) -> list[ProviderEntry]:
        """Select GPU registry entries allowed by the configured provider URL scope."""
        if self._registry is None:
            raise ValueError("require_gpu_attestation requires a buyer-controlled registry")
        candidates = [
            entry
            for entry in self._select_registry_candidates(model)
            if entry.require_gpu_attestation
        ]
        if self.config.provider_urls:
            allowed_urls = {url.rstrip("/") for url in self.config.provider_urls}
            candidates = [entry for entry in candidates if entry.url.rstrip("/") in allowed_urls]
            if not candidates:
                raise ValueError(
                    "no registry GPU policy for the model matches configured provider URLs"
                )
        elif not candidates:
            raise ValueError(
                f"no registry GPU policy requires attestation for model {model!r}"
            )
        return candidates

    def _fetch_provider_quote(
        self,
        provider_url: str,
        *,
        entry: ProviderEntry | None = None,
    ) -> ProviderQuote:
        base = provider_url.rstrip("/")
        parsed = urlsplit(base)
        scheme = parsed.scheme.lower()
        timeout = min(self.config.provider_timeout_sec, 15.0)
        peer_spki: bytes | None = None
        appraise = scheme == "https" and self._appraises

        if scheme == "http":
            if not self.config.allow_insecure_http:
                raise ValueError(
                    f"refusing plaintext HTTP provider URL {provider_url!r}; "
                    "use HTTPS or set allow_insecure_http=True explicitly"
                )
            req = Request(
                base + "/v1/quote",
                headers={"Accept": "application/json"},
                method="GET",
            )
            try:
                with urlopen(req, timeout=timeout) as resp:
                    raw_bytes = _read_bounded(resp, MAX_INFER_RESPONSE_BYTES, label="quote response")
            except HTTPError as exc:
                detail = _read_bounded(exc, MAX_ERROR_RESPONSE_BYTES, label="quote error").decode(
                    "utf-8", errors="replace"
                )
                raise RuntimeError(f"provider quote HTTP {exc.code}: {detail}") from exc
            except URLError as exc:
                raise RuntimeError(f"provider quote connection error: {exc.reason}") from exc
        elif scheme == "https":
            if not parsed.hostname:
                raise ValueError(f"invalid provider URL: {provider_url!r}")
            # A verified provider gets a new TLS key at a restart. It is checked below, not refused here.
            pinned_spki = None if appraise else self._find_pinned_spki_for_url(base)
            quote_path = parsed.path.rstrip("/") + "/v1/quote"
            ctx = _build_pinned_ssl_context()
            conn = http.client.HTTPSConnection(
                parsed.hostname,
                parsed.port or 443,
                timeout=timeout,
                context=ctx,
            )
            dial = guard_connection(conn, self.config.attestation_verifier, timeout)
            try:
                conn.connect()
                if conn.sock is None:
                    raise RuntimeError("TLS connection failed to establish socket")
                peer_der = conn.sock.getpeercert(binary_form=True)
                if not peer_der:
                    raise RuntimeError("provider TLS peer did not present a certificate")
                peer_spki = extract_cert_spki_sha256(peer_der)
                if pinned_spki is not None and not secrets.compare_digest(peer_spki, pinned_spki):
                    raise TLSPinMismatchError(
                        f"provider {base!r} TLS SPKI SHA-256 mismatch during quote fetch"
                    )
                conn.request("GET", quote_path, headers={"Accept": "application/json"})
                resp = conn.getresponse()
                if resp.status >= 400:
                    detail = _read_bounded(
                        resp, MAX_ERROR_RESPONSE_BYTES, label="quote error"
                    ).decode("utf-8", errors="replace")
                    kind = ProviderRestartedError if _is_draining(ProviderHTTPError(resp.status, detail)) else RuntimeError
                    raise kind(f"provider quote HTTP {resp.status}: {detail}")
                raw_bytes = _read_bounded(resp, MAX_INFER_RESPONSE_BYTES, label="quote response")
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                raise RuntimeError(f"provider quote connection error: {exc}") from exc
            finally:
                conn.close()
                dial.close()
        else:
            raise ValueError(f"unsupported provider URL scheme: {scheme!r}")

        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"provider quote returned invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise RuntimeError("provider quote response must be a JSON object")

        if "chain_id" in data and int(data["chain_id"]) != self.chain_id:
            raise ValueError(
                f"provider quote chain_id {data['chain_id']} does not match client chain_id {self.chain_id}"
            )
        if "contract" in data and to_checksum_address(str(data["contract"])) != self.config.contract_address:
            raise ValueError(
                f"provider quote contract {data['contract']} does not match {self.config.contract_address}"
            )

        rates_raw = data.get("rates")
        if not isinstance(rates_raw, Sequence) or isinstance(rates_raw, (str, bytes)) or len(rates_raw) != 4:
            raise ValueError("provider quote missing 4-element 'rates'")
        rates = (int(rates_raw[0]), int(rates_raw[1]), int(rates_raw[2]), int(rates_raw[3]))

        quoted_spki = data.get("tls_pubkey_sha256")
        if peer_spki is not None and quoted_spki is not None:
            quoted_spki_bytes = _normalize_bytes32(quoted_spki, "quote.tls_pubkey_sha256")
            if not secrets.compare_digest(peer_spki, quoted_spki_bytes):
                raise TLSPinMismatchError(
                    f"provider {base!r} quote tls_pubkey_sha256 does not match peer TLS certificate"
                )

        tls_spki_hex: str | None
        if peer_spki is not None:
            tls_spki_hex = "0x" + peer_spki.hex()
        elif isinstance(quoted_spki, str) and quoted_spki.strip():
            tls_spki_hex = quoted_spki.strip()
        else:
            tls_spki_hex = None

        if appraise:
            self._appraise_quoted(base, to_checksum_address(str(data["meter"])), peer_spki, entry)

        model = str(data.get("model_id") or data.get("model") or "")
        if not model:
            raise ValueError("provider quote missing 'model_id'")

        quote = ProviderQuote(
            provider_url=base,
            provider_address=to_checksum_address(str(data["provider"])),
            meter_address=to_checksum_address(str(data["meter"])),
            model=model,
            rates=rates,
            tls_spki_sha256=tls_spki_hex,
            raw=data,
        )

        if entry is not None:
            if entry.expected_meter_address is not None:
                expected_meter = to_checksum_address(entry.expected_meter_address)
                if not secrets.compare_digest(quote.meter_address, expected_meter):
                    raise ValueError(
                        f"meter_address mismatch for provider {entry.provider_id!r}: "
                        f"expected {expected_meter}, got {quote.meter_address}"
                    )
            if entry.expected_tls_pubkey_sha256 is not None and quote.tls_spki_sha256 is not None:
                expected_spki = _normalize_bytes32(
                    entry.expected_tls_pubkey_sha256,
                    "entry.expected_tls_pubkey_sha256",
                )
                actual_spki = _normalize_bytes32(
                    quote.tls_spki_sha256,
                    "quote.tls_spki_sha256",
                )
                if not secrets.compare_digest(actual_spki, expected_spki):
                    raise ValueError(
                        f"tls_pubkey_sha256 mismatch for provider {entry.provider_id!r}: "
                        f"expected 0x{expected_spki.hex()}, got 0x{actual_spki.hex()}"
                    )

        return quote

    def _appraise_quoted(self, url: str, meter: str, peer_spki: bytes, entry: ProviderEntry | None) -> None:
        """Verify the machine behind a quote before anything is paid to it, unless that was done recently."""
        if entry is None and self._registry is not None:
            listed = [e for e in self._registry.entries if e.url.rstrip("/") == url]
            if any(e.require_gpu_attestation for e in listed):
                return  # Verified afresh on every request, before the prompt is sent.
            entry = self._entry_for_url(url)
        if entry is not None and entry.require_gpu_attestation:
            return
        verifier = self._attestation_verifier_for_entry(entry)
        pin = self._wallet.verified_tls_pin(url, meter, verifier)
        if pin != peer_spki:
            pin, _ = self._enroll_pin_for_entry(
                url, expected_meter_addr=meter, timeout=self.config.provider_timeout_sec, entry=entry
            )
        if pin != peer_spki:
            raise TLSPinMismatchError(f"provider {url!r} showed another TLS key for its quote than the verified one")

    def discover_providers(self, force_refresh: bool = False) -> list[ProviderQuote]:
        """Query `GET /v1/quote` across `config.provider_urls` (cached for `quote_cache_ttl_sec`)."""
        now = time.monotonic()
        with self._quote_lock:
            if (
                not force_refresh
                and self._quote_cache_at > 0.0
                and (now - self._quote_cache_at) < self.config.quote_cache_ttl_sec
            ):
                return list(self._quote_cache)

        quotes: list[ProviderQuote] = []
        for url in self.config.provider_urls:
            scheme = urlsplit(url).scheme.lower()
            if scheme == "http" and not self.config.allow_insecure_http:
                raise ValueError(
                    f"refusing plaintext HTTP provider URL {url!r}; "
                    "use HTTPS or set allow_insecure_http=True explicitly"
                )
            try:
                quotes.append(self._fetch_provider_quote(url))
            except TLSPinMismatchError:
                raise
            except Exception as exc:
                _LOG.warning("Failed to fetch quote from %s: %s", url, exc)

        with self._quote_lock:
            self._quote_cache = quotes
            self._quote_cache_at = time.monotonic()
            return list(self._quote_cache)

    def list_models(self) -> list[dict[str, Any]]:
        """Aggregate unique models and pricing from discovered providers and active channels."""
        models: dict[str, dict[str, Any]] = {}
        active_channels = self._wallet.list_channels(active_only=True)
        active_models: set[str] = set()

        for ch in active_channels:
            model_id = ch.model or "default"
            active_models.add(model_id)
            entry = models.setdefault(
                model_id,
                {
                    "id": model_id,
                    "object": "model",
                    "owned_by": "timp-provider",
                    "rates": list(ch.rates),
                    "providers": [],
                    "has_active_channel": True,
                },
            )
            if ch.provider_url not in entry["providers"]:
                entry["providers"].append(ch.provider_url)

        for quote in self.discover_providers():
            entry = models.setdefault(
                quote.model,
                {
                    "id": quote.model,
                    "object": "model",
                    "owned_by": "timp-provider",
                    "rates": list(quote.rates),
                    "providers": [],
                    "has_active_channel": quote.model in active_models,
                },
            )
            if quote.provider_url not in entry["providers"]:
                entry["providers"].append(quote.provider_url)

        if self._registry is not None:
            for reg_entry in self._registry.entries:
                if reg_entry.chain_id != self.chain_id:
                    continue
                if reg_entry.contract_address != self.config.contract_address:
                    continue
                reg_rates: list[int] = []
                if (
                    reg_entry.price_per_1m_input_micro_usdc is not None
                    or reg_entry.price_per_1m_output_micro_usdc is not None
                ):
                    reg_rates = [
                        reg_entry.price_per_1m_input_micro_usdc or 0,
                        0,
                        reg_entry.price_per_1m_output_micro_usdc or 0,
                        0,
                    ]
                for model_id in reg_entry.models:
                    entry = models.setdefault(
                        model_id,
                        {
                            "id": model_id,
                            "object": "model",
                            "owned_by": "timp-provider",
                            "rates": reg_rates,
                            "providers": [],
                            "has_active_channel": model_id in active_models,
                        },
                    )
                    if reg_entry.url not in entry["providers"]:
                        entry["providers"].append(reg_entry.url)

            if self._registry.open_market:
                # The market is only searched when a model is asked for, so name what can be asked for.
                for model_id in self._registry.policy.models:
                    models.setdefault(
                        model_id,
                        {
                            "id": model_id,
                            "object": "model",
                            "owned_by": "timp-provider",
                            "rates": [],
                            "providers": [],
                            "has_active_channel": model_id in active_models,
                        },
                    )

        return list(models.values())

    # ------------------------------------------------------------------
    # Channel Management & On-Chain Helpers
    # ------------------------------------------------------------------

    def _get_open_lock(self, model: str, provider_url: str) -> threading.Lock:
        key = (model, provider_url.rstrip("/"))
        with self._open_locks_guard:
            lock = self._open_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._open_locks[key] = lock
            return lock

    def _get_token_address(self) -> str:
        with self._token_lock:
            if self._token_address is None:
                self._token_address = to_checksum_address(
                    self._contract.functions.token().call()
                )
            return self._token_address

    def _get_usdc_balance(self) -> int:
        token_contract = self._w3.eth.contract(
            address=self._get_token_address(),
            abi=ERC20_ABI,
        )
        return int(token_contract.functions.balanceOf(self.buyer_address).call())

    def _reuse_margin_sec(self) -> int:
        """Stop using a channel in the last half of its life, so that a keeper has time to settle each job.

        In the open market there is also time for a keeper that is down for an hour.
        """
        margin = max(_MIN_CHANNEL_DEADLINE_MARGIN_SEC, self.config.channel_deadline_sec // 2)
        if self.config.market_address is None:
            return margin
        return max(margin, math.ceil(_KEEPER_OUTAGE_SEC + self.config.provider_timeout_sec + _KEEPER_POLL_SEC))

    def _find_usable_channel(
        self,
        model: str,
        min_capacity: int,
        *,
        min_margin_sec: int | None = None,
        provider_url: str | None = None,
    ) -> ChannelRecord | None:
        now = int(time.time())
        cutoff = now + (self._reuse_margin_sec() if min_margin_sec is None else min_margin_sec)
        candidates = [
            ch
            for ch in self._usable_channels(model, cutoff, provider_url)
            if (provider_url is not None or self._registry is None or self._registry.is_healthy(ch.provider_url))
            and self._wallet.channel_capacity(ch.channel_id) >= min_capacity
        ]
        if not candidates:
            return None
        # Exact model matches before wildcard channels.
        return min(candidates, key=lambda c: (c.model != model, -self._wallet.channel_capacity(c.channel_id)))

    def _is_configured(self, channel: ChannelRecord, named_url: str | None) -> bool:
        """Whether a prompt and a voucher may go to this deposit's provider now.

        One wallet file serves all chains and keeps deposits of providers that the user has removed.
        `named_url` is a provider that this request names; without it, `provider_urls` decides.
        """
        urls = (named_url,) if named_url is not None else self.config.provider_urls
        return channel_is_configured(channel, self.chain_id, self.config.contract_address, urls)

    def _usable_channels(self, model: str, cutoff: int, provider_url: str | None) -> list[ChannelRecord]:
        channels = [
            ch
            for ch in self._wallet.list_channels(model=model, active_only=True, now=cutoff)
            if self._is_configured(ch, provider_url) and max(ch.rates) <= self.config.max_price_per_1m_micro_usdc
        ]
        if self._appraises:  # Cached briefly. Shows which deposits a restarted provider left behind.
            self.discover_providers()
            self._read_deposit_meters(channels)
        return [ch for ch in channels if not self._is_stale_channel(ch)]

    def _find_provider_quote(self, model: str) -> ProviderQuote:
        quotes = self.discover_providers(force_refresh=False)
        for q in quotes:
            if q.model == model:
                return q
        quotes = self.discover_providers(force_refresh=True)
        for q in quotes:
            if q.model == model:
                return q
        raise ProviderNotFoundError(
            f"no configured provider offers model {model!r} "
            f"(checked {len(self.config.provider_urls)} provider URL(s))"
        )

    def _check_quote_price(self, quote: ProviderQuote, entry: ProviderEntry | None) -> None:
        """Refuse to fund rates above the buyer's cap or the provider's published price."""
        cap = self.config.max_price_per_1m_micro_usdc
        listed_in = entry.price_per_1m_input_micro_usdc if entry is not None else None
        listed_out = entry.price_per_1m_output_micro_usdc if entry is not None else None
        limits = (listed_in, listed_in, listed_out, listed_out)
        for name, rate, listed in zip(("uncached", "cached", "visible", "reasoning"), quote.rates, limits):
            limit = cap if listed is None else min(cap, listed)
            if rate > limit:
                raise QuotePriceError(
                    f"provider {quote.provider_url!r} quoted {rate} micro-USDC per 1M {name} tokens, "
                    f"above the allowed {limit}"
                )

    def _settle_earlier_opens(self, *, all_contracts: bool = False) -> int | None:
        """Adopt already-broadcast opens and release expired unpaid vouchers before funding more.

        Raises if an earlier open may still be mined, because opening again would deposit twice.
        With `all_contracts`, opens sent to other payment contracts of this chain are followed too.
        Returns the nonce a new open must start at to displace an unsent one, or None.
        """
        if self._unfinished_opens(all_contracts=all_contracts):
            self._wallet.resume_open_intents(
                self._w3,
                expected_chain_id=self.chain_id,
                tx_timeout=self.config.tx_timeout_sec,
                wait_for_confirmations=True,
                track_only=True,
            )
        # `needs_rebroadcast` means the node does not hold the tx and its nonce is still free. A new
        # open that starts at that nonce displaces it; `open_channel` enforces this via `max_nonce`.
        unfinished = self._unfinished_opens()
        pending = [i for i in unfinished if i.status != "needs_rebroadcast" or i.open_nonce is None]
        if pending:
            raise TimpClientError(
                f"an earlier channel deposit of {pending[0].deposit} micro-USDC is still pending "
                f"(tx {pending[0].open_tx_hash}); retry once it is mined"
            )
        try:
            if self._wallet.has_unfinal_settlements(self.chain_id) or any(
                self._wallet.outstanding_ceiling(ch.channel_id)
                for ch in self._wallet.list_channels(active_only=False)
                if ch.chain_id == self.chain_id
            ):
                self._wallet.reconcile_expired(self._w3, expected_chain_id=self.chain_id)
        except Exception as exc:
            # Unresolved vouchers stay counted at their full amount below.
            if str(exc) != self._reconcile_failure:  # Automatic reclaim comes here every 10 minutes.
                _LOG.warning("Could not reconcile earlier channels before funding: %s", exc)
            self._reconcile_failure = str(exc)
        return min((int(i.open_nonce) for i in unfinished), default=None)

    def _unfinished_opens(self, *, all_contracts: bool = False) -> list[Any]:
        return [
            intent
            for intent in self._wallet.list_open_intents()
            if intent.chain_id == self.chain_id
            and (all_contracts or to_checksum_address(intent.contract) == self.config.contract_address)
            and intent.status not in ("confirmed", "failed", "abandoned")
            and (intent.open_tx_hash or intent.open_tx_hashes)
        ]

    def _committed_budget(self) -> int:
        """Micro-USDC locked now: unconfirmed opens, live deposits, and what expired channels still hold.

        Expired amounts that are too small to be worth their gas are left out. Otherwise they would
        add up and use the whole budget.
        """
        now = int(time.time())
        total = sum(
            int(intent.deposit)
            for intent in self._unfinished_opens()
            if intent.status != "needs_rebroadcast"
        )
        total += self._given_up_but_possibly_locked(now)
        for ch in self._wallet.list_channels(active_only=False):
            if (
                ch.chain_id != self.chain_id
                or to_checksum_address(ch.contract) != self.config.contract_address
            ):
                continue
            if ch.closed:
                continue
            held = int(ch.deposit)
            if ch.deadline <= now:
                if self._most_unused(ch) < WORTH_RECLAIMING_MICRO_USDC:
                    continue
                try:
                    state = self._contract.functions.state(ch.channel_id).call()
                except Exception as exc:
                    _LOG.warning("Could not read expired channel 0x%s: %s", ch.channel_id.hex(), exc)
                else:
                    held = self._unused_deposit(state)
                    if state[4]:
                        self._wallet.mark_closed(ch.channel_id)
                if held < WORTH_RECLAIMING_MICRO_USDC:
                    continue
            total += held
        return total

    def _given_up_but_possibly_locked(self, now: int) -> int:
        """Deposits that were sent and then given up on the node's word. They count until their deadline."""
        intents = [
            i
            for i in self._wallet.list_open_intents()
            if i.chain_id == self.chain_id
            and to_checksum_address(i.contract) == self.config.contract_address
            and (i.open_tx_hash or i.open_tx_hashes)
        ]
        # Only one transaction of a nonce can be mined, so a confirmed open covers one that it replaced.
        mined = {i.open_nonce: i.deposit for i in intents if i.status == "confirmed"}
        by_nonce: dict[int | None, int] = {}
        for i in intents:
            if i.status in ("abandoned", "failed") and i.terms.deadline > now and i.deposit > mined.get(i.open_nonce, 0):
                by_nonce[i.open_nonce] = max(by_nonce.get(i.open_nonce, 0), int(i.deposit))
        return sum(by_nonce.values())

    def _has_expired_deposit(self) -> bool:
        now = int(time.time())
        return any(
            not ch.closed
            and ch.deadline <= now
            and ch.chain_id == self.chain_id
            and to_checksum_address(ch.contract) == self.config.contract_address
            and self._most_unused(ch) >= WORTH_RECLAIMING_MICRO_USDC
            for ch in self._wallet.list_channels(active_only=False)
        )

    def _refuse_if_transaction_pending(self) -> None:
        """A stuck transaction blocks all later ones, and repeating it would pay gas for each copy."""
        count = self._w3.eth.get_transaction_count
        if count(self.buyer_address, "pending") > count(self.buyer_address, "latest"):
            raise TimpClientError("an earlier transaction of this wallet is still pending; retry once it is mined")

    def _most_unused(self, channel: ChannelRecord) -> int:
        """Return the deposit minus jobs known to be settled. The contract can only hold as much or less."""
        return self._wallet.channel_capacity(channel.channel_id) + self._wallet.outstanding_ceiling(
            channel.channel_id
        )

    @staticmethod
    def _unused_deposit(state: Any) -> int:
        """Return what a channel still holds, from the contract's `state(channel)`."""
        _terms, _buyer, deposited, spent, closed = state
        return 0 if closed else int(deposited) - int(spent)

    def _check_daily_limit(self, ceiling: int) -> None:
        try:
            self._wallet.check_daily_limit(self.chain_id, ceiling)
        except DailyLimitError:
            if not self._wallet.has_lapsed_jobs(self.chain_id):
                raise
            try:
                # Jobs that expired unpaid stop counting.
                self._wallet.reconcile_expired(
                    self._w3, expected_chain_id=self.chain_id, confirmations=self.config.confirmations
                )
            except Exception as exc:
                _LOG.warning("Could not reconcile earlier jobs: %s", exc)
            self._wallet.check_daily_limit(self.chain_id, ceiling)

    @staticmethod
    def _require_model(model: str, offered: Sequence[str], provider_url: str) -> None:
        if model not in offered:
            served = "".join(c for c in ", ".join(offered) if c.isprintable())[:200]
            raise ModelMismatchError(
                f"{provider_url} serves model {served}, not {model}; ask for that model or another provider"
            )

    def ensure_channel(
        self,
        model: str,
        min_capacity: int,
        *,
        provider_url: str | None = None,
        entry: ProviderEntry | None = None,
    ) -> ChannelRecord:
        """Return an active funded channel for `model` with capacity >= `min_capacity`,
        automatically opening and funding one if needed.
        """
        if isinstance(min_capacity, bool) or not isinstance(min_capacity, int) or min_capacity <= 0:
            raise ValueError("min_capacity must be a positive integer")

        if self.config.require_gpu_attestation and provider_url is None:
            if entry is not None:
                if not entry.require_gpu_attestation:
                    raise ValueError(
                        "require_gpu_attestation does not allow a CPU-only provider entry"
                    )
                candidates = self._select_strict_gpu_candidates(model)
                if entry not in candidates:
                    raise ValueError(
                        "GPU provider is outside the configured provider URLs or registry policy"
                    )
                provider_url = entry.url
            else:
                candidates = self._select_strict_gpu_candidates(model)
                entry = candidates[0]
                provider_url = entry.url
        elif provider_url is not None and entry is None and self._registry is not None:
            entry = self._entry_for_url(provider_url, model=model)
        if entry is not None and entry.require_gpu_attestation and provider_url is None:
            provider_url = entry.url

        if entry is not None:
            entry = self._snapshot_provider_entry(entry)
        if self.config.require_gpu_attestation or (
            entry is not None and entry.require_gpu_attestation
        ):
            self._require_gpu_candidate(entry, provider_url or (entry.url if entry else None), model)

        if entry is not None:
            self._require_model(model, entry.models, entry.url)
            self._verify_entry_allowlist(entry)

        existing = self._find_usable_channel(model, min_capacity, provider_url=provider_url)
        if existing is not None:
            self._check_daily_limit(min_capacity)
            return existing

        if min_capacity > self.config.budget_micro_usdc:
            raise InsufficientBudgetError(
                f"required capacity {min_capacity} micro-USDC exceeds configured "
                f"budget_micro_usdc ({self.config.budget_micro_usdc})"
            )
        self._check_daily_limit(min_capacity)  # Before the deposit, so that a refusal costs nothing.

        if provider_url is not None:
            quote = self._fetch_provider_quote(provider_url, entry=entry)
        else:
            quote = self._find_provider_quote(model)
        self._require_model(model, [quote.model], quote.provider_url)
        open_lock = self._get_open_lock(model, quote.provider_url)

        if entry is None:
            entry = self._entry_for_url(quote.provider_url, model=model)
            if entry is not None:
                self._require_model(model, entry.models, entry.url)
                self._verify_entry_allowlist(entry)
        if entry is None and self._registry is not None and self._registry.open_market:
            raise ProviderNotFoundError(f"{quote.provider_url!r} has not been checked against its market listing")
        self._check_quote_price(quote, entry)

        with open_lock, self._funding_lock:
            max_nonce = self._settle_earlier_opens()
            existing = self._find_usable_channel(
                model, min_capacity, provider_url=quote.provider_url
            )
            if existing is not None:
                return existing

            already_committed = self._committed_budget()
            remaining_budget = max(0, int(self.config.budget_micro_usdc) - already_committed)
            if min_capacity > remaining_budget and self._has_expired_deposit():
                # Expired deposits use up the budget. Take them back now instead of refusing.
                self.reclaim(
                    min_unused_micro_usdc=WORTH_RECLAIMING_MICRO_USDC,
                    min_withdraw_micro_usdc=WORTH_RECLAIMING_MICRO_USDC,
                )
                max_nonce = self._settle_earlier_opens()
                already_committed = self._committed_budget()
                remaining_budget = max(0, int(self.config.budget_micro_usdc) - already_committed)
            usdc_balance = self._get_usdc_balance()
            if min_capacity > min(remaining_budget, usdc_balance):
                # The older deposit still counts against the budget. Using it is better than no answer.
                older = self._find_usable_channel(
                    model,
                    min_capacity,
                    min_margin_sec=_MIN_CHANNEL_DEADLINE_MARGIN_SEC,
                    provider_url=quote.provider_url,
                )
                if older is not None:
                    return older
            if min_capacity > remaining_budget:
                raise InsufficientBudgetError(
                    f"required capacity {min_capacity} micro-USDC exceeds what may still be locked "
                    f"({remaining_budget} of budget {self.config.budget_micro_usdc} micro-USDC); "
                    "raise the budget, or wait until a deposit expires and take it back with `timp reclaim`"
                )

            target_deposit = min(
                remaining_budget,
                max(min_capacity * 10, min_capacity),
            )
            if usdc_balance < min_capacity:
                raise InsufficientBalanceError(
                    f"insufficient USDC balance for {self.buyer_address}: "
                    f"have {usdc_balance} micro-USDC, need at least {min_capacity} micro-USDC"
                )
            if not self._w3.eth.get_balance(self.buyer_address):
                raise InsufficientBalanceError(
                    f"{self.buyer_address} has no ETH on chain {self.chain_id}, which pays the gas of a deposit"
                )
            deposit = min(target_deposit, usdc_balance)
            self._check_daily_limit(min_capacity)  # Others may have spent while this waited for the lock.
            self._refuse_blocked(quote.provider_url, quote.meter_address)
            deadline = int(time.time()) + self.config.channel_deadline_sec
            self.on_notice(
                "deposit",
                f"depositing {format_usdc(deposit)}; what you do not use comes back with `timp reclaim` "
                f"after {format_utc(deadline)}",
            )

            ch_id = self._wallet.open_channel(
                self._w3,
                self.config.contract_address,
                quote.provider_url,
                quote.provider_address,
                quote.meter_address,
                quote.rates,
                deposit,
                deadline,
                model=model,
                token_address=self._get_token_address(),
                confirmations=self.config.confirmations,
                tx_timeout=self.config.tx_timeout_sec,
                expected_chain_id=self.chain_id,
                max_nonce=max_nonce,
            )
            return self._wallet.get_channel(ch_id)

    # ------------------------------------------------------------------
    # Transport Pinning & On-Chain Auto-Recovery
    # ------------------------------------------------------------------

    def _refuse_blocked(self, provider_url: str, meter: str) -> None:
        if self._registry is not None and self._registry.open_market:
            self._registry.require_not_blocked(provider_url, meter)

    def _ensure_provider_transport_pinned(
        self,
        channel: ChannelRecord,
        *,
        entry: Any = _ENTRY_NOT_PROVIDED,
        model: str | None = None,
    ) -> bytes | None:
        if entry is _ENTRY_NOT_PROVIDED:
            resolved_entry = (
                self._entry_for_url(channel.provider_url, model=model, channel=channel)
                if self._registry is not None
                else None
            )
        else:
            # Callers resolve against the funded channel and pass a snapshot. Re-reading
            # the registry here could silently substitute a different GPU policy.
            resolved_entry = entry
        scheme = urlsplit(channel.provider_url).scheme.lower()
        if resolved_entry is not None and resolved_entry.require_gpu_attestation:
            if scheme != "https":
                raise ValueError("GPU-attested provider policy requires authenticated HTTPS and TDX")
            pin, _ = self._enroll_pin_for_entry(
                channel.provider_url,
                expected_meter_addr=channel.meter_addr,
                timeout=self.config.provider_timeout_sec,
                entry=resolved_entry,
            )
            return pin
        if resolved_entry is not None:
            self._verify_entry_allowlist(resolved_entry)

        if scheme == "http":
            if not self.config.allow_insecure_http:
                raise RuntimeError(
                    "refusing plaintext HTTP provider URL; use HTTPS with attestation pinning "
                    "or set allow_insecure_http=True explicitly"
                )
            return None
        if scheme == "https":
            allow_dev = self.config.allow_unverified_dev_attestation
            pin = self._wallet.usable_tls_pin(
                channel, self._attestation_verifier_for_entry(resolved_entry), allow_dev
            )
            if pin is None:
                pin, _ = self._enroll_pin_for_entry(
                    channel.provider_url,
                    expected_meter_addr=channel.meter_addr,
                    timeout=self.config.provider_timeout_sec,
                    entry=resolved_entry,
                )
            return pin
        raise RuntimeError(f"unsupported provider URL scheme: {scheme!r}")

    def _get_recovery_reader(self) -> RecoveryReader:
        with self._recovery_lock:
            if self._recovery_reader is None:
                self._recovery_reader = RecoveryReader(
                    self._w3,
                    self.config.contract_address,
                    expected_chain_id=self.chain_id,
                    confirmations=self.config.confirmations,
                    chunk_size=DEFAULT_LOG_CHUNK_SIZE,
                )
            return self._recovery_reader

    def _try_recover_once(
        self,
        channel: ChannelRecord,
        job_id: bytes,
    ) -> RecoveredDelivery | None:
        try:
            reader = self._get_recovery_reader()
            anchor = reader.anchor_block()
            is_paid = bool(
                reader.contract.functions.paidJob(channel.channel_id, job_id).call(
                    block_identifier=int(anchor["number"])
                )
            )
            if not is_paid:
                return None
            from_block = max(0, channel.opened_block) if channel.opened_block is not None else 0
            recovered = reader.recover(
                channel.channel_id,
                job_id,
                self._wallet.reader_sk,
                from_block=from_block,
            )
            # Logs prove nothing: take the answer and its price only with the meter's signature.
            amount = self._wallet.signed_charge(
                self._w3, channel.channel_id, job_id, recovered.tx_hash, package_hash=recovered.package_hash
            )
            return replace(recovered, amount=amount)
        except Exception as exc:
            _LOG.debug(
                "On-chain recovery probe for channel=0x%s job=0x%s returned no delivery: %s",
                channel.channel_id.hex()[:12],
                job_id.hex()[:12],
                exc,
            )
            return None

    def _poll_onchain_recovery(
        self,
        channel: ChannelRecord,
        job_id: bytes,
    ) -> RecoveredDelivery | None:
        timeout = self.config.auto_recover_timeout_sec
        if timeout <= 0:
            return self._try_recover_once(channel, job_id)

        deadline = time.monotonic() + timeout
        while True:
            recovered = self._try_recover_once(channel, job_id)
            if recovered is not None:
                return recovered
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(self.config.auto_recover_poll_sec, remaining))

    @staticmethod
    def _extract_safe_receipt(raw_receipt: Any) -> dict[str, Any] | None:
        if not isinstance(raw_receipt, Mapping):
            return None
        counters_raw = raw_receipt.get("counters")
        counters: dict[str, int] | None = None
        if isinstance(counters_raw, Mapping):
            counters = {
                "uncached": int(counters_raw.get("uncached", 0)),
                "cached": int(counters_raw.get("cached", 0)),
                "visible": int(counters_raw.get("visible", 0)),
                "reasoning": int(counters_raw.get("reasoning", 0)),
            }
        elif (
            isinstance(counters_raw, Sequence)
            and not isinstance(counters_raw, (str, bytes))
            and len(counters_raw) == 4
        ):
            counters = {
                "uncached": int(counters_raw[0]),
                "cached": int(counters_raw[1]),
                "visible": int(counters_raw[2]),
                "reasoning": int(counters_raw[3]),
            }
        out: dict[str, Any] = {}
        if raw_receipt.get("job") is not None:
            out["job"] = str(raw_receipt["job"])
        if counters is not None:
            out["counters"] = counters
        if raw_receipt.get("package_hash") is not None:
            out["package_hash"] = str(raw_receipt["package_hash"])
        if raw_receipt.get("release_hash") is not None:
            out["release_hash"] = str(raw_receipt["release_hash"])
        return out or None

    def _record_last_proof(
        self,
        *,
        job_id: str,
        channel_id: str,
        model: str,
        provider_url: str,
        actual_charge_micro_usdc: int,
        receipt: dict[str, Any] | None = None,
        witness_sig: str | None = None,
        timestamp: int | None = None,
    ) -> None:
        """Record non-secret cryptographic proof metadata for the latest verified job."""
        proof: dict[str, Any] = {
            "job_id": str(job_id),
            "channel_id": str(channel_id),
            "model": str(model),
            "provider_url": str(provider_url),
            "actual_charge_micro_usdc": int(actual_charge_micro_usdc),
            "timestamp": int(timestamp if timestamp is not None else time.time()),
        }
        if receipt is not None:
            proof["receipt"] = receipt
        if witness_sig is not None:
            proof["witness_sig"] = str(witness_sig)
        with self._last_proof_lock:
            prev = self._last_proof
            if (
                prev is not None
                and prev.get("job_id") == proof["job_id"]
                and "receipt" not in proof
                and "receipt" in prev
            ):
                return
            self._last_proof = proof

    @staticmethod
    def _build_chat_result(
        completion: Mapping[str, Any],
        *,
        channel: ChannelRecord,
        job_id: bytes,
        charge: int,
        recovered_from_chain: bool,
    ) -> ChatResult:
        choices = completion.get("choices") or []
        first_choice = choices[0] if choices and isinstance(choices[0], Mapping) else {}
        message = (
            first_choice.get("message")
            if isinstance(first_choice.get("message"), Mapping)
            else {}
        )
        content_raw = message.get("content")
        content = content_raw if isinstance(content_raw, str) else (
            "" if content_raw is None else str(content_raw)
        )
        reasoning_raw = message.get("reasoning_content")
        reasoning_content = reasoning_raw if isinstance(reasoning_raw, str) else None
        raw_tc = message.get("tool_calls")
        tool_calls = (
            [dict(tc) for tc in raw_tc if isinstance(tc, Mapping)]
            if isinstance(raw_tc, list) and raw_tc
            else None
        )
        finish_reason = str(first_choice.get("finish_reason") or "stop")
        usage_raw = completion.get("usage")
        usage = dict(usage_raw) if isinstance(usage_raw, Mapping) else {}

        return ChatResult(
            id=str(completion.get("id") or f"chatcmpl-{job_id.hex()}"),
            model=str(completion.get("model") or channel.model),
            content=content,
            reasoning_content=reasoning_content,
            finish_reason=finish_reason,
            usage=usage,
            channel_id_hex="0x" + channel.channel_id.hex(),
            job_id_hex="0x" + job_id.hex(),
            charge_micro_usdc=int(charge),
            provider_url=channel.provider_url,
            recovered_from_chain=recovered_from_chain,
            raw_response=dict(completion),
            tool_calls=tool_calls,
        )

    # ------------------------------------------------------------------
    # Hot-Path Inference (Zero On-Chain Writes)
    # ------------------------------------------------------------------

    def _resolve_candidates(
        self,
        model: str,
        *,
        provider_url: str | None = None,
        unlisted: bool = False,
    ) -> list[tuple[str | None, ProviderEntry | None]]:
        if self._registry is not None and self._registry.open_market:
            self._registry.drop_blocked()
        if provider_url is not None:
            cleaned = provider_url.strip().rstrip("/")
            if not cleaned:
                raise ValueError("provider_url must be a non-empty string when provided")
            if unlisted:
                # The same checks as for a listed machine. The price is the one its measured configuration states.
                entry = self._registry.check_url(model, cleaned, unlisted=True)
                self.on_notice(
                    "price",
                    f"this unlisted machine asks up to {format_usdc(entry.price_per_1m_input_micro_usdc)} per million "
                    f"input tokens and {format_usdc(entry.price_per_1m_output_micro_usdc)} per million output tokens",
                )
                return [(entry.url, entry)]
            entry = self._entry_for_url(cleaned, model=model)
            open_market = self._registry is not None and self._registry.open_market
            if open_market and (entry is None or model not in entry.models):
                entry = self._registry.check_url(model, cleaned)
                cleaned = entry.url
            return [(cleaned, entry)]

        if self.config.require_gpu_attestation:
            candidates = self._select_strict_gpu_candidates(model)
            return [(entry.url, entry) for entry in candidates]

        if self._registry is not None and not self.config.provider_urls:
            reg_candidates = self._select_registry_candidates(model)
            if not reg_candidates:
                raise ProviderNotFoundError(
                    f"no registry provider offers model {model!r} on chain {self.chain_id}{self._why_none(model)}"
                )
            return [(entry.url, entry) for entry in reg_candidates]

        if self._registry is not None and self.config.provider_urls:
            reg_candidates = self._select_registry_candidates(model)
            if reg_candidates:
                try:
                    quote = self._find_provider_quote(model)
                    return [
                        (
                            quote.provider_url,
                            self._entry_for_url(quote.provider_url, model=model),
                        )
                    ]
                except ProviderNotFoundError:
                    return [(entry.url, entry) for entry in reg_candidates]

        return [(None, None)]

    def _why_none(self, model: str) -> str:
        if self._registry is None or not self._registry.open_market:
            return ""
        if model not in self._registry.policy.models:
            return f": the policy approves only {', '.join(self._registry.policy.models)}"
        found = self._registry.last_search.get(model)
        return f": {found}" if found else ""

    def _rates_for_candidate(
        self,
        model: str,
        *,
        cand_url: str | None,
        cand_entry: ProviderEntry | None,
    ) -> tuple[int, int, int, int]:
        usable = self._usable_channels(model, int(time.time()) + self._reuse_margin_sec(), cand_url)
        if usable:
            return usable[0].rates
        if cand_url is not None:
            return self._fetch_provider_quote(cand_url, entry=cand_entry).rates
        return self._find_provider_quote(model).rates

    def _chat_single(self, *args: Any, **options: Any) -> ChatResult:
        return _drain(self._attempt(*args, **options))

    def _leave_deposit(self, channel: ChannelRecord) -> None:
        self._left_behind.add(channel.channel_id)
        self._deposit_meters.pop(channel.provider_url.rstrip("/"), None)
        self._quote_cache_at = 0.0

    def _require_configured(self, channel: ChannelRecord, named_url: str | None, job: bytes) -> None:
        if self._is_configured(channel, None) or (named_url is not None and self._is_configured(channel, named_url)):
            return
        raise ProviderInferenceError(
            f"job 0x{job.hex()} of this Idempotency-Key was sent to {channel.provider_url!r} on chain "
            f"{channel.chain_id}, which is not configured now; configure it again to finish the job",
            job_id_hex="0x" + job.hex(),
            channel_id_hex="0x" + channel.channel_id.hex(),
            ambiguous_commitment=True,
        )

    def _attempt(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int,
        temperature: float,
        idem_key: str,
        request_fingerprint: str,
        cache_salt: str | None,
        cand_url: str | None,
        cand_entry: ProviderEntry | None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any = None,
        parallel_tool_calls: bool | None = None,
        live: bool = False,
        named_url: str | None = None,
    ) -> Generator[dict[str, Any], None, ChatResult]:
        """Ask one provider. With `live`, yield the text as chunks while the provider writes it."""
        shown = ShownText()
        cand_entry = self._snapshot_provider_entry(cand_entry)
        channel: ChannelRecord | None = None
        resolved_entry: ProviderEntry | None = None
        request_salt: bytes | None = None
        voucher: JobVoucher | None = None
        voucher_sig: bytes | None = None
        pinned_spki: bytes | None = None
        resumed_existing_voucher = False
        exec_profile: dict[str, Any] | None = None
        exec_settings_digest: bytes | None = None

        def settings_id(limit: int = STRICT_PROFILE_MAX_TOKENS) -> bytes:
            request: dict[str, Any] = {
                "model": model,
                "messages": messages,
                "max_tokens": max_tokens,
                "temperature": float(temperature),
            }
            if tools is not None:
                request["tools"] = tools
            if tool_choice is not None:
                request["tool_choice"] = tool_choice
            if parallel_tool_calls is not None:
                request["parallel_tool_calls"] = parallel_tool_calls
            settings = normalize_settings(request, max_token_limit=limit, tools=tools)
            return bytes.fromhex(settings.digest)

        def private_job(salt: bytes) -> bytes:
            return canonical_request_job_id(
                salt,
                model=model,
                messages=messages,
                max_tokens=max_tokens,
                temperature=float(temperature),
                cache_salt=cache_salt,
                tools=tools,
                tool_choice=tool_choice,
                parallel_tool_calls=parallel_tool_calls,
            )

        # 1. Check logical-request idempotency BEFORE any network call or new voucher.
        existing = self._wallet.take_up_job(idem_key)
        if existing is not None:
            resumed_existing_voucher = True
            channel = self._wallet.get_channel(existing.channel_id)
            resume_entry = (
                self._snapshot_provider_entry(
                    self._entry_for_url(channel.provider_url, model=model, channel=channel)
                )
                if self._registry is not None
                else cand_entry
            )
            resolved_entry = resume_entry
            current_fingerprint = self._fingerprint_for_entry(
                request_fingerprint, resume_entry, model, channel
            )
            if existing.request_fingerprint != current_fingerprint:
                raise IdempotencyConflictError(
                    "Idempotency-Key reused with different request or GPU policy"
                )
            if existing.status == "delivered" and existing.response_json is not None:
                cached_completion = json.loads(existing.response_json)
                res = self._build_chat_result(
                    cached_completion,
                    channel=channel,
                    job_id=existing.job_id,
                    charge=existing.actual_charge or 0,
                    recovered_from_chain=False,
                )
                self._record_last_proof(
                    job_id=res.job_id_hex,
                    channel_id=res.channel_id_hex,
                    model=res.model,
                    provider_url=res.provider_url,
                    actual_charge_micro_usdc=res.charge_micro_usdc,
                )
                return res
            recovered = self._try_recover_once(channel, existing.job_id)
            if recovered is not None:
                completion = _normalize_completion_payload(
                    _open_execution_package(
                        recovered.plaintext,
                        channel,
                        existing.job_id,
                        private_job=private_job(existing.request_salt),
                        settings_id=settings_id,
                    ),
                    model=model,
                    job_id=existing.job_id,
                )
                self._wallet.mark_settled(channel.channel_id, existing.job_id, recovered.amount)
                self._wallet.record_idempotent_delivery(idem_key, completion, recovered.amount)
                res = self._build_chat_result(
                    completion,
                    channel=channel,
                    job_id=existing.job_id,
                    charge=recovered.amount,
                    recovered_from_chain=True,
                )
                self._record_last_proof(
                    job_id=res.job_id_hex,
                    channel_id=res.channel_id_hex,
                    model=res.model,
                    provider_url=res.provider_url,
                    actual_charge_micro_usdc=res.charge_micro_usdc,
                )
                return res
            self._require_configured(channel, named_url, existing.job_id)
            request_salt = existing.request_salt
            voucher = existing.voucher
            voucher_sig = existing.voucher_sig

        # 2. Estimate worst-case ceiling, ensure funded channel, and reserve voucher.
        if voucher is None:
            if cand_entry is not None:
                self._verify_entry_allowlist(cand_entry)
            rates = self._rates_for_candidate(
                model, cand_url=cand_url, cand_entry=cand_entry
            )
            ceiling = compute_worst_case_ceiling(messages, max_tokens, rates, tools=tools)
            if cand_url is not None:
                # Before the deposit, so that a refusal here costs nothing.
                exec_profile = self._resolve_execution_profile(cand_url)
                if exec_profile is not None:
                    exec_settings_digest = settings_id(_MAX_OUTPUT_TOKENS)
            channel = self.ensure_channel(
                model, ceiling, provider_url=cand_url, entry=cand_entry
            )

            # Recompute against the selected channel's exact rates.
            ceiling = compute_worst_case_ceiling(messages, max_tokens, channel.rates, tools=tools)
            if self._wallet.channel_capacity(channel.channel_id) < ceiling:
                channel = self.ensure_channel(
                    model, ceiling, provider_url=cand_url, entry=cand_entry
                )

            resolved_entry = self._snapshot_provider_entry(
                self._entry_for_url(channel.provider_url, model=model, channel=channel) or cand_entry
                if self._registry is not None
                else cand_entry
            )

            # Enforce HTTPS + SPKI attestation pinning BEFORE reserving a voucher or sending prompts.
            try:
                pinned_spki = self._ensure_provider_transport_pinned(
                    channel, entry=resolved_entry, model=model
                )
            except ProviderRestartedError:
                self._leave_deposit(channel)
                raise

            valid_until = min(int(time.time()) + self.config.voucher_ttl_sec, channel.deadline)
            if valid_until <= int(time.time()):
                channel = self.ensure_channel(
                    model, ceiling, provider_url=cand_url, entry=cand_entry
                )
                resolved_entry = self._snapshot_provider_entry(
                    self._entry_for_url(channel.provider_url, model=model, channel=channel)
                    if self._registry is not None
                    else cand_entry
                )
                pinned_spki = self._ensure_provider_transport_pinned(
                    channel, entry=resolved_entry, model=model
                )
                valid_until = min(int(time.time()) + self.config.voucher_ttl_sec, channel.deadline)

            request_salt = secrets.token_bytes(32)
            req_job_id = private_job(request_salt)
            if cand_url is None:
                exec_profile = self._resolve_execution_profile(channel.provider_url)
            if exec_profile is not None:
                exec_settings_digest = settings_id(_MAX_OUTPUT_TOKENS)
                bound_job_id = create_job_commitment(
                    req_job_id,
                    model_id=exec_profile["model_id"],
                    runtime_id=exec_profile["runtime_id"],
                    settings_id=exec_settings_digest,
                    policy_id=exec_profile["policy_id"],
                ).job_id
            else:
                bound_job_id = req_job_id
            # Now another provider can still take the request. After the authorization, none can.
            self._refuse_blocked(channel.provider_url, channel.meter_addr)
            idem_rec, created = self._wallet.authorize_or_resume_job(
                idempotency_key=idem_key,
                request_fingerprint=self._fingerprint_for_entry(
                    request_fingerprint, resolved_entry, model, channel
                ),
                channel_id=channel.channel_id,
                ceiling=ceiling,
                valid_until=valid_until,
                request_salt=request_salt,
                job_id=bound_job_id,
            )
            if not created:
                resumed_existing_voucher = True
                channel = self._wallet.get_channel(idem_rec.channel_id)
                if idem_rec.status == "delivered" and idem_rec.response_json is not None:
                    cached_completion = json.loads(idem_rec.response_json)
                    res = self._build_chat_result(
                        cached_completion,
                        channel=channel,
                        job_id=idem_rec.job_id,
                        charge=idem_rec.actual_charge or 0,
                        recovered_from_chain=False,
                    )
                    self._record_last_proof(
                        job_id=res.job_id_hex,
                        channel_id=res.channel_id_hex,
                        model=res.model,
                        provider_url=res.provider_url,
                        actual_charge_micro_usdc=res.charge_micro_usdc,
                    )
                    return res
            request_salt = idem_rec.request_salt
            voucher = idem_rec.voucher
            voucher_sig = idem_rec.voucher_sig

        assert channel is not None and request_salt is not None and voucher is not None and voucher_sig is not None

        if pinned_spki is None:
            try:
                pinned_spki = self._ensure_provider_transport_pinned(
                    channel, entry=resolved_entry, model=model
                )
            except (TLSPinMismatchError, ValueError):
                raise
            except Exception as exc:
                if resumed_existing_voucher:
                    job_id_hex = "0x" + voucher.job.hex()
                    channel_id_hex = "0x" + channel.channel_id.hex()
                    raise ProviderInferenceError(
                        f"provider transport pinning failed while resuming job {job_id_hex} "
                        f"(channel {channel_id_hex}): {exc}",
                        job_id_hex=job_id_hex,
                        channel_id_hex=channel_id_hex,
                        ambiguous_commitment=True,
                    ) from exc
                raise

        eff_verifier = self._attestation_verifier_for_entry(
            resolved_entry, model=model, channel=channel
        )

        # 3. POST to provider /v1/infer over SPKI-pinned HTTPS.
        infer_payload: dict[str, Any] = {
            "channel": "0x" + channel.channel_id.hex(),
            "voucher": voucher_to_dict(voucher),
            "voucher_sig": "0x" + voucher_sig.hex(),
            "reader_pk": "0x" + self._wallet.reader_public_key.hex(),
            "request_salt": "0x" + request_salt.hex(),
            "model": model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": float(temperature),
        }
        if cache_salt is not None:
            infer_payload["cache_salt"] = cache_salt
        if tools is not None:
            infer_payload["tools"] = tools
        if tool_choice is not None:
            infer_payload["tool_choice"] = tool_choice
        if parallel_tool_calls is not None:
            infer_payload["parallel_tool_calls"] = parallel_tool_calls

        def send(pin: bytes | None, verifier: AttestationVerifier | None, allow_dev: bool) -> Any:
            options: dict[str, Any] = {
                "timeout": self.config.provider_timeout_sec,
                "expected_spki_sha256": pin,
                "expected_meter_addr": channel.meter_addr,
                "allow_insecure_http": self.config.allow_insecure_http,
                "attestation_verifier": verifier,
                "allow_unverified_dev_attestation": allow_dev,
            }
            options["timeout"] += _ANSWER_EXTRA_SEC
            if not live:
                return default_provider_infer(channel.provider_url, infer_payload, **options)
            # Not the caller's key: a header cannot hold every text, and it is not the provider's business.
            return default_provider_infer_stream(
                channel.provider_url, infer_payload, idempotency_key=voucher.job.hex(), read_ahead=True, **options
            )

        try:
            self._refuse_blocked(channel.provider_url, channel.meter_addr)
            try:
                provider_resp = send(pinned_spki, eff_verifier, self.config.allow_unverified_dev_attestation)
            except TLSPinMismatchError as pin_error:
                rot_verifier = self._attestation_verifier_for_entry(
                    resolved_entry, model=model, channel=channel
                )
                if self.config.attestation_verifier is None or rot_verifier is None:
                    raise
                try:
                    rotated_pin, _ = self._wallet.enroll_provider_tls_pin(
                        channel.provider_url,
                        expected_meter_addr=channel.meter_addr,
                        timeout=self.config.provider_timeout_sec,
                        attestation_verifier=rot_verifier,
                        allow_unverified_dev_attestation=False,
                    )
                except TLSPinMismatchError:
                    raise
                except Exception as exc:
                    self._quote_cache_at = 0.0  # Read the provider's keys again before the next request.
                    if isinstance(exc, ProviderRestartedError) and not resumed_existing_voucher:
                        # The connection was refused, so the voucher never left.
                        self._wallet.release_unsent_job(voucher.job)
                        self._leave_deposit(channel)
                        raise
                    # Keep the cause: a restarted market machine has new keys and is not at fault.
                    raise RuntimeError(str(exc)) from pin_error
                provider_resp = send(rotated_pin, rot_verifier, False)
            if live:
                provider_resp = yield from _live_chunks(provider_resp, shown, channel, voucher.job, model)
        except TLSPinMismatchError:
            raise
        except Exception as exc:
            if not resumed_existing_voucher and self._wallet.get_idempotency_record(idem_key) is None:
                raise  # Released above: nothing is pending.
            if is_busy(exc) and not shown and not (resumed_existing_voucher and _chain_unavailable(exc)):
                raise _busy_error(voucher, channel, exc) from exc
            # Ambiguous failure after voucher reservation: poll RecoveryReader. A buyer who has seen a part
            # of the answer learns at once that it is not complete.
            recovered = None if shown else self._poll_onchain_recovery(channel, voucher.job)
            if recovered is not None:
                completion = _normalize_completion_payload(
                    _open_execution_package(
                        recovered.plaintext,
                        channel,
                        voucher.job,
                        private_job=private_job(request_salt),
                        settings_id=settings_id,
                    ),
                    model=model,
                    job_id=voucher.job,
                )
                self._wallet.mark_settled(channel.channel_id, voucher.job, recovered.amount)
                self._wallet.record_idempotent_delivery(idem_key, completion, recovered.amount)
                res = self._build_chat_result(
                    completion,
                    channel=channel,
                    job_id=voucher.job,
                    charge=recovered.amount,
                    recovered_from_chain=True,
                )
                self._record_last_proof(
                    job_id=res.job_id_hex,
                    channel_id=res.channel_id_hex,
                    model=res.model,
                    provider_url=res.provider_url,
                    actual_charge_micro_usdc=res.charge_micro_usdc,
                )
                return res
            job_id_hex = "0x" + voucher.job.hex()
            channel_id_hex = "0x" + channel.channel_id.hex()
            # Voucher has already been persisted and POST /v1/infer attempted;
            # never mark post-voucher failures (including HTTP 500/502/503/504)
            # as failover-eligible, or a secondary provider could double-charge.
            if shown:
                raise ProviderInferenceError(
                    f"the answer of job {job_id_hex} is not complete: {exc}",
                    job_id_hex=job_id_hex,
                    channel_id_hex=channel_id_hex,
                    ambiguous_commitment=True,
                    # After the first word, no error code of the provider makes this the buyer's fault.
                ) from RuntimeError(str(exc))
            raise ProviderInferenceError(
                f"provider inference failed for job {job_id_hex} (channel {channel_id_hex}) "
                f"and no on-chain settlement was found within "
                f"{self.config.auto_recover_timeout_sec}s: {exc}",
                job_id_hex=job_id_hex,
                channel_id_hex=channel_id_hex,
                ambiguous_commitment=True,
            ) from exc

        # 4. Verify ClaimEnvelope off-chain (ZERO chain writes!) and decrypt.
        try:
            env_data = (
                provider_resp["envelope"]
                if isinstance(provider_resp.get("envelope"), dict)
                else provider_resp
            )
            envelope = envelope_from_dict(env_data)
            plaintext, charge = self._wallet.verify_and_decrypt(channel.channel_id, voucher, envelope)
            if exec_profile is not None and exec_settings_digest is not None:
                stmt = decode_execution_package(plaintext)
                verified_result = verify_execution_statement(
                    stmt,
                    expected_context={
                        "channel": channel.channel_id,
                        "job_id": voucher.job,
                        "generation": exec_profile["generation"],
                        "model_id": exec_profile["model_id"],
                        "runtime_id": exec_profile["runtime_id"],
                        "settings_id": exec_settings_digest,
                        "policy_id": exec_profile["policy_id"],
                        "attestation_ref": exec_profile["attestation_ref"],
                    },
                    approved_signer=channel.meter_addr,
                    receipt_usage=envelope.receipt.counters,
                )
                plaintext = json.dumps(verified_result).encode("utf-8")
            else:
                plaintext = _open_execution_package(
                    plaintext,
                    channel,
                    voucher.job,
                    private_job=private_job(request_salt),
                    settings_id=settings_id,
                    receipt_usage=envelope.receipt.counters,
                )
            completion = _normalize_completion_payload(plaintext, model=model, job_id=voucher.job)
            shown.require_same(completion)
        except Exception as exc:
            if not live or isinstance(exc, sqlite3.Error):
                raise
            raise ProviderInferenceError(
                f"do not use the text of job 0x{voucher.job.hex()}: the provider did not sign this answer ({exc})",
                job_id_hex="0x" + voucher.job.hex(),
                channel_id_hex="0x" + channel.channel_id.hex(),
                ambiguous_commitment=True,
            ) from exc
        self._wallet.record_idempotent_delivery(idem_key, completion, charge)

        res = self._build_chat_result(
            completion,
            channel=channel,
            job_id=voucher.job,
            charge=charge,
            recovered_from_chain=False,
        )
        self._record_last_proof(
            job_id=res.job_id_hex,
            channel_id=res.channel_id_hex,
            model=res.model,
            provider_url=res.provider_url,
            actual_charge_micro_usdc=res.charge_micro_usdc,
            receipt={
                "job": "0x" + envelope.receipt.job.hex(),
                "counters": {
                    "uncached": envelope.receipt.counters.uncached,
                    "cached": envelope.receipt.counters.cached,
                    "visible": envelope.receipt.counters.visible,
                    "reasoning": envelope.receipt.counters.reasoning,
                },
                "package_hash": "0x" + envelope.receipt.package_hash.hex(),
                "release_hash": "0x" + envelope.receipt.release_hash.hex(),
            },
            witness_sig="0x" + envelope.witness_sig.hex(),
        )
        return res

    def _resolve_execution_profile(self, provider_url: str) -> dict[str, Any] | None:
        """Return parsed execution_profile bytes from cached quote or TIMP_EXECUTION_* env."""
        raw_ep: Mapping[str, Any] | None = None
        norm_url = provider_url.rstrip("/")
        if not self._quote_cache:
            try:
                self.discover_providers()
            except Exception:
                pass
        for q in self._quote_cache:
            if q.provider_url.rstrip("/") == norm_url and isinstance(q.raw.get("execution_profile"), Mapping):
                raw_ep = q.raw["execution_profile"]
                break
        if raw_ep is None and self._registry is not None and not self.config.provider_urls:
            # Discovery only covers `provider_urls`, so ask this provider directly.
            raw_ep = self._fetch_provider_quote(provider_url).raw.get("execution_profile")
        if raw_ep is None:
            env_mid = os.environ.get("TIMP_EXECUTION_MODEL_ID", "").strip()
            env_rid = os.environ.get("TIMP_EXECUTION_RUNTIME_ID", "").strip()
            env_pid = os.environ.get("TIMP_EXECUTION_POLICY_ID", "").strip()
            env_aref = os.environ.get("TIMP_EXECUTION_ATTESTATION_REF", "").strip()
            if env_mid and env_rid and env_pid and env_aref:
                raw_ep = {
                    "model_id": env_mid,
                    "runtime_id": env_rid,
                    "policy_id": env_pid,
                    "attestation_ref": env_aref,
                    "generation": int(os.environ.get("TIMP_EXECUTION_GENERATION", "1").strip() or "1"),
                }
        if raw_ep is None:
            return None
        return {
            "model_id": _normalize_bytes32(raw_ep["model_id"], "execution_profile.model_id"),
            "runtime_id": _normalize_bytes32(raw_ep["runtime_id"], "execution_profile.runtime_id"),
            "policy_id": _normalize_bytes32(raw_ep["policy_id"], "execution_profile.policy_id"),
            "attestation_ref": _normalize_bytes32(raw_ep["attestation_ref"], "execution_profile.attestation_ref"),
            "generation": int(raw_ep.get("generation", 1)),
        }

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        temperature: float = 0.0,
        idempotency_key: str | None = None,
        cache_salt: str | None = None,
        provider_url: str | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: Any = None,
        parallel_tool_calls: bool | None = None,
        unlisted: bool = False,
    ) -> ChatResult:
        """Run a voucher-authorized, TEE-verified chat completion with transparent auto-recovery."""
        return _drain(
            self._answer(
                model,
                messages,
                max_tokens=max_tokens,
                temperature=temperature,
                idempotency_key=idempotency_key,
                cache_salt=cache_salt,
                provider_url=provider_url,
                tools=tools,
                tool_choice=tool_choice,
                parallel_tool_calls=parallel_tool_calls,
                unlisted=unlisted,
            )
        )

    def _require_unlisted_settings(self, provider_url: str | None) -> None:
        if not provider_url or not (self._registry is not None and self._registry.open_market):
            raise ValueError("--unlisted needs --provider URL and a market policy (--market-policy)")

    def _answer(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int,
        temperature: float,
        idempotency_key: str | None,
        cache_salt: str | None,
        provider_url: str | None,
        tools: Sequence[Mapping[str, Any]] | None,
        tool_choice: Any,
        parallel_tool_calls: bool | None,
        live: bool = False,
        unlisted: bool = False,
    ) -> Generator[dict[str, Any], None, ChatResult]:
        """Find a provider and ask it. With `live`, yield the text as chunks while it is written."""
        if not isinstance(model, str) or not model.strip():
            raise ValueError("model must be a non-empty string")
        if not isinstance(messages, list) or not messages or not all(isinstance(m, dict) for m in messages):
            raise ValueError("messages must be a non-empty list of message dicts")
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            raise ValueError("max_tokens must be a positive integer")
        if isinstance(temperature, bool) or not isinstance(temperature, (int, float)):
            raise ValueError("temperature must be a number")
        if cache_salt is not None and not isinstance(cache_salt, str):
            raise ValueError("cache_salt must be a string or None")
        normalized_tools: list[dict[str, Any]] | None = None
        if tools is not None:
            if (
                not isinstance(tools, Sequence)
                or isinstance(tools, (str, bytes))
                or not all(isinstance(t, Mapping) for t in tools)
            ):
                raise ValueError("tools must be a sequence of tool mappings")
            normalized_tools = [dict(t) for t in tools]
        if tool_choice is not None and not isinstance(tool_choice, (str, Mapping)):
            raise ValueError("tool_choice must be a string or mapping")
        if parallel_tool_calls is not None and not isinstance(parallel_tool_calls, bool):
            raise ValueError("parallel_tool_calls must be a boolean")
        # Broken text (a lone surrogate) cannot be sealed. Refuse it before any money moves.
        json.dumps([messages, normalized_tools, tool_choice, cache_salt], ensure_ascii=False).encode("utf-8")
        if unlisted:
            self._require_unlisted_settings(provider_url)

        caller_idem = (
            idempotency_key.strip()
            if isinstance(idempotency_key, str) and idempotency_key.strip()
            else None
        )
        request_fingerprint = compute_request_fingerprint(
            model=model,
            messages=messages,
            max_tokens=max_tokens,
            temperature=float(temperature),
            cache_salt=cache_salt,
            tools=normalized_tools,
            tool_choice=tool_choice,
            parallel_tool_calls=parallel_tool_calls,
        )

        if caller_idem is not None:
            self._refuse_lapsed_key(caller_idem, request_fingerprint, model)
        existing_caller_idem = (
            self._wallet.get_idempotency_record(caller_idem)
            if caller_idem is not None
            else None
        )
        resumed_existing_voucher = existing_caller_idem is not None
        if existing_caller_idem is not None:
            existing_ch = self._wallet.get_channel(existing_caller_idem.channel_id)
            candidates: list[tuple[str | None, ProviderEntry | None]] = [
                (
                    existing_ch.provider_url,
                    self._entry_for_url(
                        existing_ch.provider_url, model=model, channel=existing_ch
                    ),
                )
            ]
        else:
            candidates = self._resolve_candidates(model, provider_url=provider_url, unlisted=unlisted)
        rechecked = False
        crowded = 0
        restarted = 0
        idx = -1
        while (idx := idx + 1) < len(candidates):
            cand_url, cand_entry = candidates[idx]
            is_last = idx == len(candidates) - 1
            # Failover ONLY occurs before any voucher is persisted in BuyerWallet,
            # so pass the caller's exact idempotency_key to every candidate attempt.
            attempt_idem = (
                caller_idem if caller_idem is not None else f"timp-{uuid.uuid4().hex}"
            )
            left_before = len(self._left_behind)
            try:
                cand_entry = self._snapshot_provider_entry(cand_entry)
                self._require_gpu_candidate(cand_entry, cand_url, model)
                request: dict[str, Any] = dict(
                    model=model,
                    messages=messages,
                    max_tokens=max_tokens,
                    temperature=float(temperature),
                    idem_key=attempt_idem,
                    request_fingerprint=request_fingerprint,
                    cache_salt=cache_salt,
                    cand_url=cand_url,
                    cand_entry=cand_entry,
                    tools=normalized_tools,
                    tool_choice=tool_choice,
                    parallel_tool_calls=parallel_tool_calls,
                    named_url=provider_url,
                )
                result = (yield from self._attempt(**request, live=True)) if live else self._chat_single(**request)
            except Exception as exc:
                voucher_persisted = (
                    self._wallet.get_idempotency_record(attempt_idem) is not None
                )
                if isinstance(exc, InsufficientChannelCapacityError) and not voucher_persisted and crowded < 10:
                    # Parallel requests took the rest of this channel first. Look for another one, or open it.
                    crowded += 1
                    idx -= 1
                    continue
                if (
                    isinstance(exc, ProviderRestartedError)
                    and not (voucher_persisted or resumed_existing_voucher)
                    and len(self._left_behind) > left_before  # A market machine is checked again below.
                    and not (self._registry is not None and self._registry.open_market)
                    and restarted < 2
                ):
                    restarted += 1  # Nothing was sent: take a deposit for the new keys.
                    idx -= 1
                    continue
                provider_fault = (
                    _is_market_provider_fault(exc)
                    if self._registry is not None and self._registry.open_market
                    else _is_failover_error(exc)
                )
                if resumed_existing_voucher and getattr(exc.__cause__, "code", None) == "duplicate_job":
                    provider_fault = False  # The first try still runs, or it failed and was counted then.
                if unlisted:
                    raise  # An unlisted machine is not remembered, neither as good nor as bad.
                if (
                    voucher_persisted
                    and provider_fault
                    and not _is_unjudged(exc)
                    and cand_entry is not None
                    and self._registry is not None
                    and self._registry.open_market
                ):
                    # This request is committed to one provider, but the next one should avoid it.
                    self._registry.provider_failed(cand_entry, _has_new_keys(exc))
                if (
                    not resumed_existing_voucher
                    and not voucher_persisted
                    and cand_entry is not None
                    and self._registry is not None
                    and provider_fault
                ):
                    if not _is_unjudged(exc):
                        self._registry.provider_failed(cand_entry, _has_new_keys(exc))
                    self._clear_verified_entry(cand_entry.url)
                    if is_last and self._registry.open_market and _has_new_keys(exc) and not rechecked:
                        # It restarted. Check it again under its new keys instead of failing.
                        rechecked = True
                        candidates += self._resolve_candidates(model, provider_url=provider_url)
                        is_last = idx == len(candidates) - 1
                    if not is_last:
                        _LOG.warning(
                            "Registry provider %s failed before voucher creation (%s); failing over to next candidate",
                            cand_entry.url,
                            exc,
                        )
                        continue
                raise

            if cand_entry is not None and self._registry is not None and not unlisted:
                self._registry.mark_healthy(cand_entry.url)
            return result

        raise ProviderNotFoundError(f"no healthy provider available for model {model!r}")

    def _refuse_lapsed_key(self, key: str, request_fingerprint: str, model: str) -> None:
        """Say so when the job of this key expired unpaid.

        No new voucher is signed for the key: only the node says that the old one was not paid, and if
        that is false, one request would be paid twice. A new key is the caller's decision to pay again.
        """
        record = self._wallet.get_idempotency_record(key)
        if record is None or record.status != "pending" or record.voucher.valid_until > int(time.time()):
            return
        channel = self._wallet.get_channel(record.channel_id)
        if not (channel.chain_id == self.chain_id and channel.contract == self.config.contract_address):
            return
        entry = (
            self._entry_for_url(channel.provider_url, model=model, channel=channel)
            if self._registry is not None
            else None
        )
        if record.request_fingerprint != self._fingerprint_for_entry(request_fingerprint, entry, model, channel):
            return  # Another request: the normal path refuses the key.
        try:
            block = self._w3.eth.get_block("finalized")
            if int(block["timestamp"]) < record.voucher.valid_until:
                return
            paid = self._contract.functions.paidJob(channel.channel_id, record.job_id).call(
                block_identifier=int(block["number"])
            )
        except Exception as exc:
            _LOG.warning("Could not check whether job 0x%s was paid: %s", record.job_id.hex(), exc)
            return
        if not paid:
            raise ExpiredAuthorizationError(
                f"the earlier authorization for this Idempotency-Key (job 0x{record.job_id.hex()}) has expired "
                "unpaid according to the blockchain node. A new Idempotency-Key makes a new paid request."
            )

    def _live_answer(self, **request: Any) -> Iterator[dict[str, Any]]:
        """Stream from the open market. The last chunk comes only after the whole answer was verified.

        The first chunk names the job. Only the last one has a finish reason and the cost.
        """
        run = self._answer(**request, live=True)
        created: int | None = None
        try:
            while True:
                chunk = next(run)
                created = chunk["created"]
                yield chunk
        except StopIteration as done:
            result: ChatResult = done.value
        finally:
            run.close()
        chunks = _completion_to_sse_chunk_dicts(
            result.raw_response,
            channel_id=bytes.fromhex(result.channel_id_hex.removeprefix("0x")),
            job_id=bytes.fromhex(result.job_id_hex.removeprefix("0x")),
            actual_charge=result.charge_micro_usdc,
        )
        if created is None:  # Nothing was shown yet: this is a stored answer.
            chunks[0]["timp"] = chunks[-1]["timp"]
        else:
            chunks = chunks[-1:]
            chunks[0]["created"] = created
            chunks[0]["timp"].pop("replayed")
        yield from chunks

    def _must_buffer_stream(self, existing: Any, model: str, provider_url: str | None) -> bool:
        """The provider of a fixed address may be of a version that signs only whole replies.

        With no provider reachable, a pending job can only be answered by `chat()`'s chain recovery.
        """
        if not self.config.provider_urls:
            return False
        try:
            quotes = self.discover_providers()
        except Exception:
            return False  # the normal path reports the error
        if not quotes:
            return existing is not None and existing.status != "delivered"
        return any(
            isinstance(q.raw.get("execution_profile"), Mapping)
            for q in quotes
            if q.model == model
            and (provider_url is None or q.provider_url.rstrip("/") == provider_url.rstrip("/"))
        )

    def chat_stream(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        temperature: float = 0.0,
        idempotency_key: str | None = None,
        cache_salt: str | None = None,
        provider_url: str | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: Any = None,
        parallel_tool_calls: bool | None = None,
        unlisted: bool = False,
    ) -> Iterator[dict[str, Any]]:
        """Stream a TEE-verified chat completion as OpenAI SSE chunk dicts with auto-funding & failover."""
        if not isinstance(model, str) or not model.strip():
            raise ValueError("model must be a non-empty string")
        if not isinstance(messages, list) or not messages or not all(isinstance(m, dict) for m in messages):
            raise ValueError("messages must be a non-empty list of message dicts")
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            raise ValueError("max_tokens must be a positive integer")
        if isinstance(temperature, bool) or not isinstance(temperature, (int, float)):
            raise ValueError("temperature must be a number")
        if cache_salt is not None and not isinstance(cache_salt, str):
            raise ValueError("cache_salt must be a string or None")
        normalized_tools: list[dict[str, Any]] | None = None
        if tools is not None:
            if (
                not isinstance(tools, Sequence)
                or isinstance(tools, (str, bytes))
                or not all(isinstance(t, Mapping) for t in tools)
            ):
                raise ValueError("tools must be a sequence of tool mappings")
            normalized_tools = [dict(t) for t in tools]
        if tool_choice is not None and not isinstance(tool_choice, (str, Mapping)):
            raise ValueError("tool_choice must be a string or mapping")
        if parallel_tool_calls is not None and not isinstance(parallel_tool_calls, bool):
            raise ValueError("parallel_tool_calls must be a boolean")

        caller_idem = (
            idempotency_key.strip()
            if isinstance(idempotency_key, str) and idempotency_key.strip()
            else None
        )
        if caller_idem is not None:
            self._refuse_lapsed_key(
                caller_idem,
                compute_request_fingerprint(
                    model=model,
                    messages=messages,
                    max_tokens=max_tokens,
                    temperature=float(temperature),
                    cache_salt=cache_salt,
                    tools=normalized_tools,
                    tool_choice=tool_choice,
                    parallel_tool_calls=parallel_tool_calls,
                ),
                model,
            )
        existing_caller_idem = (
            self._wallet.get_idempotency_record(caller_idem)
            if caller_idem is not None
            else None
        )
        resumed_existing_voucher = existing_caller_idem is not None
        request: dict[str, Any] = dict(
            model=model,
            messages=messages,
            max_tokens=max_tokens,
            temperature=temperature,
            idempotency_key=idempotency_key,
            cache_salt=cache_salt,
            provider_url=provider_url,
            tools=normalized_tools,
            tool_choice=tool_choice,
            parallel_tool_calls=parallel_tool_calls,
        )
        open_market = self._registry is not None and self._registry.open_market
        if unlisted:
            self._require_unlisted_settings(provider_url)
            request["unlisted"] = True
        # Whoever pays for a sealed request cannot compare its sealed pieces with the signed answer.
        sealed = is_e2ee_messages(messages)
        # The loop below does not commit to a provider's execution profile, so it serves only fixed URLs,
        # whose profile `_must_buffer_stream` reads first.
        if (open_market or (self._registry is not None and not self.config.provider_urls)) and not sealed:
            yield from self._live_answer(**request)
            return
        # So every sealed request is answered in one piece, which the user's own client opens and checks.
        if open_market or sealed or self._must_buffer_stream(existing_caller_idem, model, provider_url):
            result = self.chat(**request)
            yield from _completion_to_sse_chunk_dicts(
                result.raw_response,
                channel_id=bytes.fromhex(result.channel_id_hex.removeprefix("0x")),
                job_id=bytes.fromhex(result.job_id_hex.removeprefix("0x")),
                actual_charge=result.charge_micro_usdc,
            )
            return
        if existing_caller_idem is not None:
            existing_ch = self._wallet.get_channel(existing_caller_idem.channel_id)
            candidates: list[tuple[str | None, ProviderEntry | None]] = [
                (
                    existing_ch.provider_url,
                    self._entry_for_url(
                        existing_ch.provider_url, model=model, channel=existing_ch
                    ),
                )
            ]
        else:
            candidates = self._resolve_candidates(model, provider_url=provider_url)

        restarted = 0
        for idx, (cand_url, cand_entry) in enumerate(candidates):
            is_last = idx == len(candidates) - 1
            yielded_any = False
            stream_started = False
            channel: ChannelRecord | None = None
            # Failover ONLY occurs before any voucher is persisted in BuyerWallet,
            # so pass the caller's exact idempotency_key to every candidate attempt.
            attempt_idem = (
                caller_idem
                if caller_idem is not None
                else f"timp-stream-{uuid.uuid4().hex}"
            )
            try:
                cand_entry = self._snapshot_provider_entry(cand_entry)
                self._require_gpu_candidate(cand_entry, cand_url, model)
                if existing_caller_idem is not None:
                    channel = self._wallet.get_channel(existing_caller_idem.channel_id)
                    if existing_caller_idem.status != "delivered":
                        self._require_configured(channel, provider_url, existing_caller_idem.job_id)
                    ceiling = int(existing_caller_idem.voucher.ceiling)
                    resolved_entry = (
                        self._entry_for_url(
                            channel.provider_url, model=model, channel=channel
                        )
                        if self._registry is not None
                        else cand_entry
                    )
                else:
                    if cand_entry is not None and not cand_entry.require_gpu_attestation:
                        self._verify_entry_allowlist(cand_entry)

                    rates = self._rates_for_candidate(
                        model, cand_url=cand_url, cand_entry=cand_entry
                    )
                    ceiling = compute_worst_case_ceiling(messages, max_tokens, rates, tools=normalized_tools)
                    channel = self.ensure_channel(
                        model, ceiling, provider_url=cand_url, entry=cand_entry
                    )

                    ceiling = compute_worst_case_ceiling(messages, max_tokens, channel.rates, tools=normalized_tools)
                    if self._wallet.channel_capacity(channel.channel_id) < ceiling:
                        channel = self.ensure_channel(
                            model, ceiling, provider_url=cand_url, entry=cand_entry
                        )

                    resolved_entry = (
                        self._entry_for_url(
                            channel.provider_url, model=model, channel=channel
                        )
                        if self._registry is not None
                        else cand_entry
                    )
                resolved_entry = self._snapshot_provider_entry(resolved_entry)
                eff_verifier = self._attestation_verifier_for_entry(
                    resolved_entry, model=model, channel=channel
                )
                strict_gpu = self._require_gpu_stream_verification(
                    resolved_entry, channel.provider_url, eff_verifier
                )
                if not strict_gpu and (
                    existing_caller_idem is None or existing_caller_idem.status != "delivered"
                ):
                    self._ensure_provider_transport_pinned(
                        channel, entry=resolved_entry, model=model
                    )

                stream_started = True
                stream_iter = self._wallet.chat_completions_stream(
                    model=model,
                    messages=messages,
                    max_tokens=max_tokens,
                    temperature=float(temperature),
                    cache_salt=cache_salt,
                    tools=normalized_tools,
                    tool_choice=tool_choice,
                    parallel_tool_calls=parallel_tool_calls,
                    channel_id=channel.channel_id,
                    idempotency_key=attempt_idem,
                    ceiling=ceiling,
                    voucher_ttl=self.config.voucher_ttl_sec,
                    timeout=self.config.provider_timeout_sec + _ANSWER_EXTRA_SEC,
                    allow_insecure_http=self.config.allow_insecure_http,
                    attestation_verifier=eff_verifier,
                    allow_unverified_dev_attestation=self.config.allow_unverified_dev_attestation,
                )
                try:
                    for chunk in stream_iter:
                        yielded_any = True
                        if isinstance(chunk, Mapping) and isinstance(chunk.get("timp"), Mapping):
                            timp_meta = chunk["timp"]
                            env_meta = (
                                timp_meta.get("envelope")
                                if isinstance(timp_meta.get("envelope"), Mapping)
                                else None
                            )
                            raw_receipt = (
                                timp_meta.get("receipt")
                                if timp_meta.get("receipt") is not None
                                else (env_meta.get("receipt") if env_meta is not None else None)
                            )
                            raw_witness_sig = (
                                timp_meta.get("witness_sig")
                                if timp_meta.get("witness_sig") is not None
                                else (env_meta.get("witness_sig") if env_meta is not None else None)
                            )
                            self._record_last_proof(
                                job_id=str(timp_meta.get("job_id") or ""),
                                channel_id=str(
                                    timp_meta.get("channel_id")
                                    or ("0x" + channel.channel_id.hex())
                                ),
                                model=str(chunk.get("model") or model),
                                provider_url=channel.provider_url,
                                actual_charge_micro_usdc=int(
                                    timp_meta.get("actual_charge") or 0
                                ),
                                receipt=self._extract_safe_receipt(raw_receipt),
                                witness_sig=(
                                    str(raw_witness_sig)
                                    if isinstance(raw_witness_sig, str) and raw_witness_sig
                                    else None
                                ),
                            )
                        yield chunk
                finally:
                    close_fn = getattr(stream_iter, "close", None)
                    if callable(close_fn):
                        close_fn()

                if cand_entry is not None and self._registry is not None:
                    self._registry.mark_healthy(cand_entry.url)
                return
            except Exception as exc:
                voucher_persisted = (
                    self._wallet.get_idempotency_record(attempt_idem) is not None
                )
                can_failover = (
                    not resumed_existing_voucher
                    and not stream_started
                    and not voucher_persisted
                    and not yielded_any
                    and _is_failover_error(exc)
                )
                if (
                    isinstance(exc, ProviderRestartedError)
                    and not (resumed_existing_voucher or voucher_persisted or yielded_any)
                    and channel is not None
                    and channel.channel_id not in self._left_behind
                    and restarted < 2
                ):
                    restarted += 1  # Nothing was sent: take a deposit for the new keys.
                    self._leave_deposit(channel)
                    candidates.insert(idx + 1, (cand_url, cand_entry))
                    continue
                if (
                    can_failover
                    and cand_entry is not None
                    and self._registry is not None
                ):
                    self._registry.mark_unhealthy(cand_entry.url)
                    self._clear_verified_entry(cand_entry.url)
                    if not is_last:
                        _LOG.warning(
                            "Registry provider %s stream failed before voucher creation (%s); failing over to next candidate",
                            cand_entry.url,
                            exc,
                        )
                        continue
                if isinstance(
                    exc,
                    (
                        TLSPinMismatchError,
                        ValueError,
                        IdempotencyConflictError,
                        InsufficientBudgetError,
                        InsufficientBalanceError,
                        InsufficientChannelCapacityError,
                        ProviderNotFoundError,
                        TimpClientError,
                    ),
                ):
                    raise
                if is_busy(exc) and not yielded_any and not (resumed_existing_voucher and _chain_unavailable(exc)):
                    held = self._wallet.get_idempotency_record(attempt_idem)
                    if held is not None:
                        raise _busy_error(held.voucher, self._wallet.get_channel(held.channel_id), exc) from exc
                job_id_hex: str | None = None
                channel_id_hex: str | None = (
                    "0x" + channel.channel_id.hex() if channel is not None else None
                )
                if stream_started or resumed_existing_voucher or voucher_persisted:
                    idem_rec = self._wallet.get_idempotency_record(attempt_idem)
                    if idem_rec is not None:
                        job_id_hex = "0x" + idem_rec.job_id.hex()
                        channel_id_hex = "0x" + idem_rec.channel_id.hex()
                job_suffix = f" for job {job_id_hex}" if job_id_hex else ""
                raise ProviderInferenceError(
                    f"provider streaming inference failed{job_suffix}: {exc}",
                    job_id_hex=job_id_hex,
                    channel_id_hex=channel_id_hex,
                    ambiguous_commitment=(
                        stream_started or resumed_existing_voucher or voucher_persisted
                    ),
                ) from exc

    # ------------------------------------------------------------------
    # Status & Reclamation
    # ------------------------------------------------------------------

    def status(self) -> BalanceStatus:
        """Return live ETH + USDC balances, active channels, remaining capacities, and voucher counts."""
        # A deposit that was sent and never recorded, for any payment contract, is found here. Nothing is sent.
        if self._unfinished_opens(all_contracts=True):
            try:
                self._wallet.resume_open_intents(
                    self._w3, expected_chain_id=self.chain_id, tx_timeout=self.config.tx_timeout_sec, track_only=True
                )
            except Exception as exc:
                _LOG.warning("Could not check earlier deposits: %s", error_text(exc))
        now = int(time.time())
        eth_balance_wei = int(self._w3.eth.get_balance(self.buyer_address))
        usdc_balance_micro = self._get_usdc_balance()

        channels = [
            ch
            for ch in self._wallet.list_channels(active_only=True, now=now)
            if ch.chain_id == self.chain_id and to_checksum_address(ch.contract) == self.config.contract_address
        ]
        active_summaries: list[dict[str, Any]] = []
        total_remaining = 0
        expiring_soon = 0

        for ch in channels:
            remaining = self._wallet.channel_capacity(ch.channel_id)
            seconds_remaining = max(0, ch.deadline - now)
            total_remaining += remaining
            if seconds_remaining <= _EXPIRING_SOON_SEC:
                expiring_soon += 1
            active_summaries.append(
                {
                    "channel_id": "0x" + ch.channel_id.hex(),
                    "model": ch.model,
                    "provider_url": ch.provider_url,
                    "provider_address": ch.provider_addr,
                    "meter_address": ch.meter_addr,
                    "deposit_micro_usdc": ch.deposit,
                    "remaining_micro_usdc": remaining,
                    "deadline": ch.deadline,
                    "seconds_remaining": seconds_remaining,
                    "rates": list(ch.rates),
                }
            )

        voucher_counts = self._wallet.voucher_counts_by_status()
        pending_vouchers = voucher_counts.get("pending", 0)
        expired = [
            self._unused_on_chain(self._contract, ch)
            for ch in self._wallet.list_channels(active_only=False)
            if not ch.closed
            and ch.deadline <= now
            and ch.chain_id == self.chain_id
            and to_checksum_address(ch.contract) == self.config.contract_address
        ]

        return BalanceStatus(
            buyer_address=self.buyer_address,
            chain_id=self.chain_id,
            eth_balance_wei=eth_balance_wei,
            usdc_balance_micro=usdc_balance_micro,
            active_channels=active_summaries,
            total_remaining_micro_usdc=total_remaining,
            expiring_soon_count=expiring_soon,
            pending_vouchers=pending_vouchers,
            expired_micro_usdc=sum(amount for amount, _ in expired),
            expired_is_upper_bound=not all(read for _, read in expired),
            credit_micro_usdc=int(self._contract.functions.credit(self.buyer_address).call()),
            other_contracts=self._money_in_other_contracts(),
        )

    def _other_contracts(self) -> list[str]:
        """Other payment contracts of this chain that the wallet file, and nothing else, names."""
        # A sent deposit may be all that names a contract, if the program stopped before recording it.
        sent = [i for i in self._wallet.list_open_intents() if i.open_tx_hash or i.open_tx_hashes]
        return sorted(
            {
                to_checksum_address(item.contract)
                for item in [*self._wallet.list_channels(active_only=False), *sent]
                if item.chain_id == self.chain_id
            }
            - {self.config.contract_address}
        )

    def _unused_on_chain(self, contract: Any, channel: ChannelRecord) -> tuple[int, bool]:
        """Return what the deposit still holds, and whether the chain said so."""
        try:
            return self._unused_deposit(contract.functions.state(channel.channel_id).call()), True
        except Exception as exc:  # Not known to be returned.
            _LOG.warning("Could not read channel 0x%s: %s", channel.channel_id.hex(), error_text(exc))
            return self._most_unused(channel), False

    def _money_in_other_contracts(self) -> list[dict[str, Any]]:
        found = []
        channels = self._wallet.list_channels(active_only=False)
        for address in self._other_contracts():
            contract = self._w3.eth.contract(address=address, abi=DELIVERY_CHANNEL_ABI)
            deposits = [
                self._unused_on_chain(contract, ch)
                for ch in channels
                if not ch.closed and ch.chain_id == self.chain_id and to_checksum_address(ch.contract) == address
            ]
            unused = sum(amount for amount, _ in deposits)
            try:
                credit = int(contract.functions.credit(self.buyer_address).call())
            except Exception as exc:
                _LOG.warning("Could not read the credit in %s: %s", address, error_text(exc))
                credit = None  # Unknown, which is not the same as none.
            if unused or credit != 0:
                item = {"contract_address": address, "unused_micro_usdc": unused, "credit_micro_usdc": credit}
                if not all(read for _, read in deposits):
                    item["unused_is_upper_bound"] = True
                found.append(item)
        return found

    def _channel_spend_breakdown(
        self,
        channel_id: bytes,
        deposit: int,
        remaining: int,
    ) -> tuple[int, int]:
        """Return `(spent_micro_usdc, reserved_micro_usdc)` for `channel_id`.

        - `spent_micro_usdc`: verified/settled actual charges for completed
          (`delivered` / `settled`) vouchers.
        - `reserved_micro_usdc`: pending voucher ceilings (and unreleased ceiling
          headroom on off-chain `delivered` vouchers awaiting on-chain settlement).
        """
        db = getattr(self._wallet, "_db", None)
        lock = getattr(self._wallet, "_lock", None)
        if db is None or lock is None:
            committed = max(0, deposit - remaining)
            outstanding_fn = getattr(self._wallet, "outstanding_ceiling", None)
            if callable(outstanding_fn):
                reserved = min(committed, int(outstanding_fn(channel_id)))
                return max(0, committed - reserved), reserved
            return committed, 0

        with lock:
            rows = db.execute(
                """
                SELECT status, ceiling, actual_charge
                FROM vouchers
                WHERE channel_id = ? AND status IN ('pending', 'delivered', 'settled_pending_amount', 'settled')
                """,
                (channel_id,),
            ).fetchall()

        spent = 0
        reserved = 0
        for row in rows:
            status = str(row["status"])
            ceiling = int(row["ceiling"])
            raw_charge = row["actual_charge"]
            if status in ("delivered", "settled") and raw_charge is not None:
                charge = int(raw_charge)
                spent += charge
                if status == "delivered":
                    reserved += max(0, ceiling - charge)
            elif status == "settled":
                spent += ceiling
            else:
                reserved += ceiling
        return spent, reserved

    def proof_snapshot(self) -> dict[str, Any]:
        """Return a secret-free JSON-serializable cryptographic proof snapshot.

        Combines active payment channels, attested/pinned TEE providers (merged
        with any matching `ProviderRegistry` measurement allowlists), and the
        latest verified inference receipt metadata. Never includes private keys,
        RPC URLs, bearer tokens, plaintext prompts, or plaintext responses.
        """
        now = int(time.time())
        active_channels = self._wallet.list_channels(active_only=True, now=now)
        channels_out: list[dict[str, Any]] = []
        total_deposit = 0
        total_reserved = 0
        total_spent = 0
        total_remaining = 0

        for ch in active_channels:
            remaining = int(self._wallet.channel_capacity(ch.channel_id))
            deposit = int(ch.deposit)
            spent, reserved = self._channel_spend_breakdown(ch.channel_id, deposit, remaining)
            total_deposit += deposit
            total_reserved += reserved
            total_spent += spent
            total_remaining += remaining
            channels_out.append(
                {
                    "channel_id": "0x" + ch.channel_id.hex(),
                    "provider": ch.provider_addr,
                    "meter": ch.meter_addr,
                    "provider_url": ch.provider_url,
                    "model": ch.model,
                    "deposit_micro_usdc": deposit,
                    "reserved_micro_usdc": reserved,
                    "spent_micro_usdc": spent,
                    "remaining_micro_usdc": remaining,
                    "deadline": int(ch.deadline),
                    "opened_block": ch.opened_block,
                }
            )

        registry_by_url: dict[str, ProviderEntry] = {}
        if self._registry is not None:
            for reg_entry in self._registry.entries:
                if (
                    reg_entry.chain_id == self.chain_id
                    and reg_entry.contract_address == self.config.contract_address
                ):
                    registry_by_url[reg_entry.url.rstrip("/")] = reg_entry

        pinned_out: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        list_pins_fn = getattr(self._wallet, "list_tls_pins", None)
        wallet_pins = list_pins_fn() if callable(list_pins_fn) else []
        for pin in wallet_pins:
            pin_url = str(pin["provider_url"]).rstrip("/")
            seen_urls.add(pin_url)
            reg_entry = registry_by_url.get(pin_url)
            trust_level = pin.get("appraisal_mode")
            policy_current = (
                self._wallet.verified_tls_pin(
                    pin_url, pin["meter_addr"], self._attestation_verifier_for_entry(reg_entry)
                )
                is not None
            )
            if trust_level == "verified_dcap_v4" and not policy_current:
                trust_level = "verification_stale"
            pinned_out.append(
                {
                    "url": pin_url,
                    "tls_pubkey_sha256": pin.get("tls_spki_sha256"),
                    "trust_level": trust_level,
                    "verified_at": pin.get("verified_at"),
                    "policy_current": policy_current,
                    "provider_id": reg_entry.provider_id if reg_entry is not None else None,
                    "expected_mrtd": reg_entry.expected_mrtd if reg_entry is not None else None,
                    "expected_rtmr3": reg_entry.expected_rtmr3 if reg_entry is not None else None,
                    "expected_meter_address": (
                        reg_entry.expected_meter_address if reg_entry is not None else None
                    ),
                    "region": reg_entry.region if reg_entry is not None else None,
                    "gpu_model": reg_entry.gpu_model if reg_entry is not None else None,
                }
            )

        for reg_url, reg_entry in registry_by_url.items():
            if reg_url in seen_urls:
                continue
            pinned_out.append(
                {
                    "url": reg_url,
                    "tls_pubkey_sha256": reg_entry.expected_tls_pubkey_sha256,
                    "trust_level": "registry_allowlist",
                    "verified_at": None,
                    "policy_current": False,
                    "provider_id": reg_entry.provider_id,
                    "expected_mrtd": reg_entry.expected_mrtd,
                    "expected_rtmr3": reg_entry.expected_rtmr3,
                    "expected_meter_address": reg_entry.expected_meter_address,
                    "region": reg_entry.region,
                    "gpu_model": reg_entry.gpu_model,
                }
            )

        with self._last_proof_lock:
            last_receipt = (
                json.loads(json.dumps(self._last_proof))
                if self._last_proof is not None
                else None
            )

        return {
            "buyer_address": self.buyer_address,
            "chain_id": self.chain_id,
            "contract_address": self.config.contract_address,
            "budget_micro_usdc": int(self.config.budget_micro_usdc),
            "deposit_micro_usdc": total_deposit,
            "reserved_micro_usdc": total_reserved,
            "spent_micro_usdc": total_spent,
            "remaining_micro_usdc": total_remaining,
            "channels": channels_out,
            "pinned_providers": pinned_out,
            "expected_measurements": getattr(
                self.config.attestation_verifier, "expected_measurements", None
            ),
            "last_receipt": last_receipt,
        }

    def locked_funds(self) -> tuple[int, int]:
        """Return (most that open deposits of this wallet file still hold, withdrawable credit)."""
        deposits = sum(
            self._most_unused(ch)
            for ch in self._wallet.list_channels(active_only=False)
            if not ch.closed
            and ch.chain_id == self.chain_id
            and to_checksum_address(ch.contract) == self.config.contract_address
        )
        return deposits, int(self._contract.functions.credit(self.buyer_address).call())

    def send_usdc(self, recipient: str, amount: int | None = None, *, dry_run: bool = False) -> tuple[int, str | None]:
        """Send `amount` micro-USDC (default: all) from this wallet. Return (amount, transaction hash)."""
        body = recipient[2:]
        if not (recipient.startswith("0x") and Web3.is_address(recipient)):
            raise ValueError("the recipient is not an address (0x and 40 hex characters)")
        if body not in (body.lower(), body.upper()) and not Web3.is_checksum_address(recipient):
            raise ValueError("the recipient address has a wrong checksum; copy it again")
        to = to_checksum_address(recipient)
        token = self._get_token_address()
        if int(to, 16) == 0 or to in (token, self.config.contract_address, self.buyer_address):
            raise ValueError("refusing to send to the zero address, USDC, the payment contract or this wallet")
        usdc = self._w3.eth.contract(address=token, abi=ERC20_ABI)
        with self._funding_lock:  # One transaction at a time per wallet, across processes.
            self._refuse_if_transaction_pending()
            balance = self._get_usdc_balance()
            amount = balance if amount is None else amount
            if amount <= 0 or amount > balance:
                raise ValueError(f"cannot send {amount / 1e6:.6f} USDC: the wallet holds {balance / 1e6:.6f} USDC")
            call = usdc.functions.transfer(to, amount)
            gas = call.estimate_gas({"from": self.buyer_address})
            fees = self._wallet._build_tx_fee_params(self._w3)
            price = fees.get("maxFeePerGas", fees.get("gasPrice", 0))
            have = int(self._w3.eth.get_balance(self.buyer_address))
            if have < gas * price or not have:
                raise ValueError(
                    f"not enough ETH for gas: this transfer needs up to {gas * price / 1e18:.8f} ETH, "
                    f"{self.buyer_address} holds {have / 1e18:.8f} ETH. Send it some ETH and run this again."
                )
            if dry_run:
                return amount, None
            sent: list[str] = []
            try:
                receipt, tx_hash = self._wallet._send_and_wait_tx(
                    self._w3,
                    call,
                    nonce=int(self._w3.eth.get_transaction_count(self.buyer_address, "pending")),
                    chain_id=self.chain_id,
                    tx_timeout=self.config.tx_timeout_sec,
                    on_signed=lambda _nonce, tx: sent.append(tx),
                    max_replacements=0,
                )
            except TimeExhausted:
                raise TimpClientError(
                    f"transaction {sent[-1]} is still pending. Do not send it again: check it on a block explorer, "
                    "or run `status` later."
                ) from None
            except Exception as exc:
                if not sent:
                    raise
                # Signed, and perhaps sent: an error of the node does not tell.
                raise TimpClientError(
                    f"transaction {sent[-1]} may have been sent ({type(exc).__name__}). Check it on a block explorer "
                    "before you send again."
                ) from exc
            if receipt["status"] != 1:
                raise TimpClientError(f"transaction {tx_hash} failed on the chain; no USDC was sent")
            return amount, tx_hash

    def reclaim(
        self,
        from_block: int | None = None,
        *,
        min_unused_micro_usdc: int = 0,
        min_withdraw_micro_usdc: int = 1,
        all_contracts: bool = False,
    ) -> ReclaimResult:
        """Close expired channels on-chain and withdraw any accrued buyer credit.

        `from_block` also searches the chain from that block for deposits of this key that the wallet
        file does not know, for example after the file was lost. The two minimums leave amounts that
        are not worth their gas. `all_contracts` also takes money back from the other payment contracts
        that the wallet file names; without it, the result only says what is there.
        """
        try:
            now = int(self._w3.eth.get_block("latest")["timestamp"])
        except Exception:
            now = int(time.time())
        closed_channels: list[str] = []
        errors: list[str] = []
        withdrawn_micro_usdc = 0
        withdraw_tx_hash: str | None = None

        try:
            with self._funding_lock:
                self._settle_earlier_opens(all_contracts=all_contracts)
        except Exception as exc:
            # A deposit still in flight must not stop refunds from other channels.
            errors.append(f"earlier opens: {error_text(exc)}")

        waiting: list[tuple[str, int, int]] = []

        def close(channel_id: bytes, address: str = self.config.contract_address) -> None:
            contract = (
                self._contract
                if address == self.config.contract_address
                else self._w3.eth.contract(address=address, abi=DELIVERY_CHANNEL_ABI)
            )
            ch_hex = "0x" + channel_id.hex()
            try:
                with self._funding_lock:  # One transaction at a time per wallet, across processes.
                    state = contract.functions.state(channel_id).call()
                    if state[4]:  # Anyone may close an expired channel.
                        self._wallet.mark_closed(channel_id)
                        return
                    if state[0][3] > now:
                        waiting.append((ch_hex, self._unused_deposit(state), int(state[0][3])))
                        return
                    if self._unused_deposit(state) < min_unused_micro_usdc:
                        return
                    self._refuse_if_transaction_pending()
                    self._wallet.close_channel(
                        self._w3,
                        address,
                        channel_id,
                        tx_timeout=self.config.tx_timeout_sec,
                        expected_chain_id=self.chain_id,
                    )
                closed_channels.append(ch_hex)
            except Exception as exc:
                errors.append(f"close {ch_hex}: {error_text(exc)}")

        addresses = [self.config.contract_address] + (self._other_contracts() if all_contracts else [])
        local = self._wallet.list_channels(active_only=False)
        for ch in local:
            if (
                not ch.closed
                and ch.deadline <= now
                and ch.chain_id == self.chain_id
                and to_checksum_address(ch.contract) in addresses
                and self._most_unused(ch) >= min_unused_micro_usdc
            ):
                close(ch.channel_id, to_checksum_address(ch.contract))
        if from_block is not None:
            # The file can be wrong about a closed one, after a reorganization or a false answer of a node.
            known = {(to_checksum_address(ch.contract), ch.channel_id) for ch in local if not ch.closed}
            for address in addresses:
                try:
                    contract = (
                        self._contract
                        if address == self.config.contract_address
                        else self._w3.eth.contract(address=address, abi=DELIVERY_CHANNEL_ABI)
                    )
                    logs = get_logs_chunked(
                        contract.events.Funded,
                        int(from_block),
                        int(self._w3.eth.block_number),
                        argument_filters={"buyer": self.buyer_address},
                    )
                except Exception as exc:
                    where = "" if address == self.config.contract_address else f" in {address}"
                    errors.append(f"search for deposits from block {from_block}{where}: {error_text(exc)}")
                    continue
                for channel_id in (bytes(log["args"]["channel"]) for log in logs):
                    if (address, channel_id) not in known:
                        close(channel_id, address)

        for address in addresses:
            try:
                with self._funding_lock:
                    contract = (
                        self._contract
                        if address == self.config.contract_address
                        else self._w3.eth.contract(address=address, abi=DELIVERY_CHANNEL_ABI)
                    )
                    credit = int(contract.functions.credit(self.buyer_address).call())
                    if credit >= max(1, min_withdraw_micro_usdc):
                        self._refuse_if_transaction_pending()
                        tx_hash, amount = self._wallet.withdraw(
                            self._w3,
                            address,
                            tx_timeout=self.config.tx_timeout_sec,
                            expected_chain_id=self.chain_id,
                        )
                        withdraw_tx_hash = withdraw_tx_hash or tx_hash
                        withdrawn_micro_usdc += amount
            except Exception as exc:
                where = "" if address == self.config.contract_address else f" from {address}"
                errors.append(f"withdraw{where}: {error_text(exc)}")

        other_contracts: list[dict[str, Any]] = []
        if not all_contracts:
            try:
                other_contracts = self._money_in_other_contracts()
            except Exception as exc:
                errors.append(f"other payment contracts: {error_text(exc)}")

        return ReclaimResult(
            closed_channels=closed_channels,
            withdrawn_micro_usdc=withdrawn_micro_usdc,
            withdraw_tx_hash=withdraw_tx_hash,
            errors=errors,
            waiting=waiting,
            other_contracts=other_contracts,
        )


__all__ = [
    "AttestationVerifier",
    "BalanceStatus",
    "ChannelRecord",
    "ChatResult",
    "DailyLimitError",
    "ExpiredAuthorizationError",
    "IdempotencyConflictError",
    "InsufficientBalanceError",
    "InsufficientBudgetError",
    "InsufficientChannelCapacityError",
    "ProviderEntry",
    "ProviderBusyError",
    "ProviderInferenceError",
    "ProviderNotFoundError",
    "ProviderQuote",
    "ProviderRegistry",
    "ReclaimResult",
    "TLSPinMismatchError",
    "TimpClient",
    "TimpClientError",
    "TimpConfig",
    "verify_dcap_tdx_attestation",
]
