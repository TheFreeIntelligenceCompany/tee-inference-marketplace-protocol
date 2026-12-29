"""Canonical on-chain delivery recovery from `DeliveryChannel` logs.

Scans finalized (or confirmation-depth anchored) `Delivered` and `RecoveryData`
events emitted by `DeliveryChannel`. Because recovery relies strictly on
contract-emitted logs rather than outer transaction calldata, it works equally
for direct `claim`, batched `settleMany`, and forwarded/relayed calls.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
import math
import os
from pathlib import Path
import random
import re
import sys
import time
from typing import Any

from eth_utils import keccak, to_checksum_address
from nacl.public import PrivateKey as X25519PrivateKey
from requests.exceptions import RequestException
from web3 import Web3

from timp.wire import MAX_PACKAGE, MIN_PACKAGE, decrypt_delivery, domain_separator

# ---------------------------------------------------------------------------
# Minimal Contract ABIs matching `BilateralChannel.sol` & `DeliveryChannel.sol`
# ---------------------------------------------------------------------------

_TERMS_TUPLE_COMPONENTS: list[dict[str, Any]] = [
    {"name": "provider", "type": "address"},
    {"name": "meter", "type": "address"},
    {"name": "reader", "type": "bytes32"},
    {"name": "deadline", "type": "uint64"},
    {"name": "rates", "type": "uint32[4]"},
    {"name": "authMode", "type": "uint8"},
]

_RECEIPT_TUPLE_COMPONENTS: list[dict[str, Any]] = [
    {"name": "job", "type": "bytes32"},
    {"name": "counters", "type": "uint32[4]"},
    {"name": "packageHash", "type": "bytes32"},
    {"name": "releaseHash", "type": "bytes32"},
]

_ENTRY_TUPLE_COMPONENTS: list[dict[str, Any]] = [
    {"name": "channel", "type": "bytes32"},
    {"name": "ceiling", "type": "uint128"},
    {"name": "validUntil", "type": "uint64"},
    {"name": "voucher", "type": "bytes"},
    {"name": "receipt", "type": "tuple", "components": _RECEIPT_TUPLE_COMPONENTS},
    {"name": "witness", "type": "bytes"},
    {"name": "encrypted", "type": "bytes"},
    {"name": "release", "type": "bytes32"},
]

DELIVERY_CHANNEL_ABI: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "token",
        "stateMutability": "view",
        "inputs": [],
        "outputs": [{"name": "", "type": "address"}],
    },
    {
        "type": "function",
        "name": "domainSeparator",
        "stateMutability": "view",
        "inputs": [],
        "outputs": [{"name": "", "type": "bytes32"}],
    },
    {
        "type": "function",
        "name": "channelFor",
        "stateMutability": "view",
        "inputs": [
            {"name": "buyer", "type": "address"},
            {"name": "salt", "type": "bytes32"},
            {"name": "terms", "type": "tuple", "components": _TERMS_TUPLE_COMPONENTS},
            {"name": "deposit", "type": "uint128"},
        ],
        "outputs": [{"name": "", "type": "bytes32"}],
    },
    {
        "type": "function",
        "name": "state",
        "stateMutability": "view",
        "inputs": [{"name": "channel", "type": "bytes32"}],
        "outputs": [
            {
                "name": "",
                "type": "tuple",
                "components": [
                    {"name": "terms", "type": "tuple", "components": _TERMS_TUPLE_COMPONENTS},
                    {"name": "buyer", "type": "address"},
                    {"name": "deposited", "type": "uint128"},
                    {"name": "spent", "type": "uint128"},
                    {"name": "closed", "type": "bool"},
                ],
            }
        ],
    },
    {
        "type": "function",
        "name": "paidJob",
        "stateMutability": "view",
        "inputs": [
            {"name": "", "type": "bytes32"},
            {"name": "", "type": "bytes32"},
        ],
        "outputs": [{"name": "", "type": "bool"}],
    },
    {
        "type": "function",
        "name": "credit",
        "stateMutability": "view",
        "inputs": [{"name": "", "type": "address"}],
        "outputs": [{"name": "", "type": "uint256"}],
    },
    {
        "type": "function",
        "name": "open",
        "stateMutability": "nonpayable",
        "inputs": [
            {"name": "salt", "type": "bytes32"},
            {"name": "terms", "type": "tuple", "components": _TERMS_TUPLE_COMPONENTS},
            {"name": "deposit", "type": "uint128"},
        ],
        "outputs": [{"name": "channel", "type": "bytes32"}],
    },
    {
        "type": "function",
        "name": "close",
        "stateMutability": "nonpayable",
        "inputs": [{"name": "channel", "type": "bytes32"}],
        "outputs": [],
    },
    {
        "type": "function",
        "name": "withdraw",
        "stateMutability": "nonpayable",
        "inputs": [],
        "outputs": [],
    },
    {
        "type": "function",
        "name": "withdrawTo",
        "stateMutability": "nonpayable",
        "inputs": [{"name": "recipient", "type": "address"}],
        "outputs": [],
    },
    {
        "type": "function",
        "name": "claim",
        "stateMutability": "nonpayable",
        "inputs": [
            {"name": "channel", "type": "bytes32"},
            {"name": "ceiling", "type": "uint128"},
            {"name": "validUntil", "type": "uint64"},
            {"name": "voucher", "type": "bytes"},
            {"name": "receipt", "type": "tuple", "components": _RECEIPT_TUPLE_COMPONENTS},
            {"name": "witness", "type": "bytes"},
            {"name": "encrypted", "type": "bytes"},
            {"name": "release", "type": "bytes32"},
        ],
        "outputs": [],
    },
    {
        "type": "function",
        "name": "settleMany",
        "stateMutability": "nonpayable",
        "inputs": [
            {"name": "entries", "type": "tuple[]", "components": _ENTRY_TUPLE_COMPONENTS},
        ],
        "outputs": [{"name": "accepted", "type": "uint256"}],
    },
    {
        "type": "event",
        "name": "Funded",
        "anonymous": False,
        "inputs": [
            {"name": "channel", "type": "bytes32", "indexed": True},
            {"name": "buyer", "type": "address", "indexed": True},
            {"name": "provider", "type": "address", "indexed": True},
            {"name": "deposited", "type": "uint128", "indexed": False},
        ],
    },
    {
        "type": "event",
        "name": "Delivered",
        "anonymous": False,
        "inputs": [
            {"name": "channel", "type": "bytes32", "indexed": True},
            {"name": "job", "type": "bytes32", "indexed": True},
            {"name": "packageHash", "type": "bytes32", "indexed": False},
            {"name": "amount", "type": "uint128", "indexed": False},
        ],
    },
    {
        "type": "event",
        "name": "RecoveryData",
        "anonymous": False,
        "inputs": [
            {"name": "channel", "type": "bytes32", "indexed": True},
            {"name": "job", "type": "bytes32", "indexed": True},
            {"name": "encrypted", "type": "bytes", "indexed": False},
            {"name": "release", "type": "bytes32", "indexed": False},
        ],
    },
    {
        "type": "event",
        "name": "Skipped",
        "anonymous": False,
        "inputs": [
            {"name": "index", "type": "uint256", "indexed": True},
            {"name": "channel", "type": "bytes32", "indexed": True},
            {"name": "job", "type": "bytes32", "indexed": True},
            {"name": "reason", "type": "bytes", "indexed": False},
        ],
    },
    {
        "type": "event",
        "name": "Closed",
        "anonymous": False,
        "inputs": [
            {"name": "channel", "type": "bytes32", "indexed": True},
            {"name": "returned", "type": "uint128", "indexed": False},
        ],
    },
    {
        "type": "event",
        "name": "Withdrawn",
        "anonymous": False,
        "inputs": [
            {"name": "account", "type": "address", "indexed": True},
            {"name": "amount", "type": "uint256", "indexed": False},
        ],
    },
    {
        "type": "event",
        "name": "WithdrawnTo",
        "anonymous": False,
        "inputs": [
            {"name": "account", "type": "address", "indexed": True},
            {"name": "recipient", "type": "address", "indexed": True},
            {"name": "amount", "type": "uint256", "indexed": False},
        ],
    },
]

ERC20_ABI: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "transfer",
        "stateMutability": "nonpayable",
        "inputs": [
            {"name": "to", "type": "address"},
            {"name": "amount", "type": "uint256"},
        ],
        "outputs": [{"name": "", "type": "bool"}],
    },
    {
        "type": "function",
        "name": "approve",
        "stateMutability": "nonpayable",
        "inputs": [
            {"name": "spender", "type": "address"},
            {"name": "amount", "type": "uint256"},
        ],
        "outputs": [{"name": "", "type": "bool"}],
    },
    {
        "type": "function",
        "name": "allowance",
        "stateMutability": "view",
        "inputs": [
            {"name": "owner", "type": "address"},
            {"name": "spender", "type": "address"},
        ],
        "outputs": [{"name": "", "type": "uint256"}],
    },
    {
        "type": "function",
        "name": "balanceOf",
        "stateMutability": "view",
        "inputs": [{"name": "account", "type": "address"}],
        "outputs": [{"name": "", "type": "uint256"}],
    },
]


class RecoveryError(ValueError):
    """Raised when a canonical on-chain delivery cannot be verified or decrypted."""


@dataclass(frozen=True)
class RecoveredDelivery:
    """Verified and decrypted delivery recovered from canonical chain logs."""

    channel: bytes
    job: bytes
    plaintext: bytes
    amount: int
    package_hash: bytes
    release_hash: bytes
    tx_hash: bytes
    block_number: int
    block_hash: bytes

    @property
    def assurance(self) -> str:
        """State the assurance of v1 recovery without implying private execution verification."""
        return "v1_delivery_only_execution_unverified"


# How nodes say that they do not have a block (yet): Base, geth, erigon, reth.
_PASSING = re.compile(
    r"block not found|header not found|unknown block|block is out of range|too many requests|rate limit", re.IGNORECASE
)
_LAG_SECONDS = 6.0


class _NodeConnection(Web3.HTTPProvider):
    """A connection to a blockchain node for programs that read at a block they were just told about.

    Keeps the address of the node, which often holds an API key, out of errors, logs and tracebacks.
    A public address such as mainnet.base.org has several nodes behind it. One of them may not have
    the newest block yet, so a read at that block is repeated for a few seconds. So is one that is refused
    because there were too many.
    """

    def make_request(self, method: Any, params: Any) -> Any:
        give_up = time.monotonic() + _LAG_SECONDS
        while True:
            try:
                response = super().make_request(method, params)
            except RequestException as exc:
                status = getattr(exc.response, "status_code", None)
                if status != 429 or time.monotonic() >= give_up:
                    detail = type(exc).__name__ + (f", HTTP {status}" if status else "")
                    exc.args = (f"the blockchain node failed ({detail})",)
                    raise exc from None
            else:
                error = response.get("error")
                text = str(error.get("message") if isinstance(error, dict) else error or "")
                missing = method == "eth_getBlockByNumber" and not error and response.get("result") is None
                if not (missing or _PASSING.search(text)) or time.monotonic() >= give_up:
                    return response
            time.sleep(0.5)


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


DEFAULT_LOG_CHUNK_SIZE = 2_000

_TRANSIENT_HTTP_STATUSES = frozenset({429, 503})
_RANGE_HTTP_STATUSES = frozenset({413, 414})
_FATAL_HTTP_STATUSES = frozenset({401, 403, 404, 405})

_RATE_LIMIT_STATUS_RE = re.compile(r"(?<![0-9])(429|503)(?![0-9])")
_RANGE_STATUS_RE = re.compile(r"(?<![0-9])(413|414)(?![0-9])")

_RATE_LIMIT_SUBSTRINGS = (
    "too many requests",
    "rate limit",
    "ratelimit",
    "throughput",
    "compute units per second",
    "service unavailable",
    "temporarily unavailable",
)

_LOG_RANGE_OR_SIZE_SUBSTRINGS = (
    "payload too large",
    "request entity too large",
    "content too large",
    "uri too long",
    "request-uri too large",
    "block range",
    "max block range",
    "maximum block range",
    "exceed maximum block range",
    "too many results",
    "more than",
    "query returned more than",
    "log response size exceeded",
    "response size",
    "response too big",
    "limit exceeded",
    "exceeds max",
    "max results",
    "too large",
    "too wide",
    "range is too large",
    "query timeout",
)

_LOG_RANGE_RPC_CODES = frozenset({-32005, -32602})


def _iter_exception_chain(exc: BaseException, *, max_depth: int = 4) -> list[BaseException]:
    chain: list[BaseException] = []
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and len(chain) < max_depth and id(cur) not in seen:
        seen.add(id(cur))
        chain.append(cur)
        cur = getattr(cur, "__cause__", None)
    return chain


def _extract_error_details(exc: Exception) -> tuple[int | None, int | None, str]:
    """Extract `(http_status, rpc_code, lowered_message)` from an RPC/HTTP exception."""
    http_status: int | None = None
    rpc_code: int | None = None
    parts: list[str] = []

    for current in _iter_exception_chain(exc):
        parts.append(str(current))

        resp = getattr(current, "response", None)
        if resp is not None:
            code = getattr(resp, "status_code", None)
            if isinstance(code, int) and http_status is None:
                http_status = code
            reason = getattr(resp, "reason", None)
            if isinstance(reason, str) and reason:
                parts.append(reason)
            text = getattr(resp, "text", None)
            if isinstance(text, str) and text:
                parts.append(text[:512])

        rpc_resp = getattr(current, "rpc_response", None)
        if isinstance(rpc_resp, dict):
            err = rpc_resp.get("error")
            if isinstance(err, dict):
                code = err.get("code")
                if isinstance(code, int) and rpc_code is None:
                    rpc_code = code
                msg = err.get("message")
                if isinstance(msg, str):
                    parts.append(msg)
                data = err.get("data")
                if data is not None:
                    parts.append(str(data))

        for arg in getattr(current, "args", ()):
            if isinstance(arg, dict):
                code = arg.get("code")
                if isinstance(code, int) and rpc_code is None:
                    rpc_code = code
                msg = arg.get("message")
                if isinstance(msg, str):
                    parts.append(msg)
                data = arg.get("data")
                if data is not None:
                    parts.append(str(data))

    return http_status, rpc_code, " ".join(parts).lower()


def _extract_retry_after_seconds(exc: Exception, *, max_delay: float = 10.0) -> float | None:
    """Parse a safely capped `Retry-After` delay (seconds or HTTP-date) from an HTTP exception."""
    headers: Any = None
    for current in _iter_exception_chain(exc):
        resp = getattr(current, "response", None)
        if resp is not None:
            headers = getattr(resp, "headers", None)
        if headers is None:
            headers = getattr(current, "headers", None)
        if headers is not None:
            break
    if headers is None:
        return None

    raw_val: Any = None
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if str(key).lower() == "retry-after":
                raw_val = value
                break
    else:
        getter = getattr(headers, "get", None)
        if callable(getter):
            raw_val = getter("Retry-After")
            if raw_val is None:
                raw_val = getter("retry-after")

    if raw_val is None:
        return None
    text = str(raw_val).strip()
    if not text:
        return None
    try:
        delay = float(text)
    except ValueError:
        try:
            dt = parsedate_to_datetime(text)
            delay = dt.timestamp() - time.time()
        except Exception:
            return None
    if not math.isfinite(delay):
        return None
    return max(0.0, min(delay, float(max_delay)))


def _is_rate_limit_error(exc: Exception) -> bool:
    http_status, rpc_code, msg = _extract_error_details(exc)
    if http_status in _FATAL_HTTP_STATUSES or http_status == 400 or http_status in _RANGE_HTTP_STATUSES:
        return False
    if http_status in _TRANSIENT_HTTP_STATUSES or rpc_code in _TRANSIENT_HTTP_STATUSES:
        return True
    if _RATE_LIMIT_STATUS_RE.search(msg):
        return True
    return any(tok in msg for tok in _RATE_LIMIT_SUBSTRINGS)


def _is_log_range_or_size_error(exc: Exception) -> bool:
    http_status, rpc_code, msg = _extract_error_details(exc)
    if http_status in _RANGE_HTTP_STATUSES:
        return True
    if http_status in _FATAL_HTTP_STATUSES:
        return False
    if http_status in _TRANSIENT_HTTP_STATUSES or rpc_code in _TRANSIENT_HTTP_STATUSES:
        return False
    if _RANGE_STATUS_RE.search(msg):
        return True
    if any(tok in msg for tok in _LOG_RANGE_OR_SIZE_SUBSTRINGS):
        return True
    if rpc_code in _LOG_RANGE_RPC_CODES and (
        "log" in msg or "block" in msg or "range" in msg or "limit" in msg or "result" in msg
    ):
        return True
    return False


def _get_logs_chunked(
    event_factory: Any,
    from_block: int,
    to_block: int,
    argument_filters: dict[str, Any] | None = None,
    chunk_size: int = DEFAULT_LOG_CHUNK_SIZE,
    *,
    max_429_retries: int = 5,
    retry_backoff_base: float = 0.25,
    max_429_delay: float = 10.0,
    restore_after_successes: int = 3,
) -> list[Any]:
    """Fetch logs in bounded block chunks with adaptive halving down to 1 block.

    - HTTP 429 / 503 / rate-limit errors back off with capped `Retry-After` +
      bounded jitter WITHOUT shrinking `current_chunk`, up to `max_429_retries`.
    - Confirmed block-range / result-size / HTTP 413 / 414 errors halve the
      attempted block span down to 1 block (raising immediately if a 1-block
      span still fails), and gradually restore `current_chunk` back toward
      `chunk_size` after consecutive successful chunks.
    """
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")
    if from_block < 0 or from_block > to_block:
        return []

    filters = argument_filters if argument_filters is not None else {}
    logs: list[Any] = []
    cursor = int(from_block)
    target = int(to_block)
    initial_chunk = int(chunk_size)
    current_chunk = initial_chunk
    rate_limit_retries = 0
    consecutive_successes = 0

    while cursor <= target:
        end = min(cursor + current_chunk - 1, target)
        actual_span = end - cursor + 1
        try:
            event_obj = event_factory() if callable(event_factory) else event_factory
            batch = event_obj.get_logs(
                from_block=cursor,
                to_block=end,
                argument_filters=filters,
            )
        except Exception as exc:
            http_status, _, _ = _extract_error_details(exc)
            if http_status in _RANGE_HTTP_STATUSES:
                if actual_span > 1:
                    current_chunk = max(1, actual_span // 2)
                    rate_limit_retries = 0
                    consecutive_successes = 0
                    continue
                raise
            if _is_rate_limit_error(exc):
                if rate_limit_retries < max_429_retries:
                    retry_after = _extract_retry_after_seconds(exc, max_delay=max_429_delay)
                    if retry_after is not None:
                        base_delay = retry_after
                    else:
                        base_delay = min(retry_backoff_base * (2**rate_limit_retries), min(4.0, max_429_delay))
                    jitter_cap = min(0.25, max(0.05, base_delay * 0.25))
                    delay = min(max_429_delay, base_delay + random.uniform(0.0, jitter_cap))
                    rate_limit_retries += 1
                    consecutive_successes = 0
                    time.sleep(delay)
                    continue
                raise
            if _is_log_range_or_size_error(exc) and actual_span > 1:
                current_chunk = max(1, actual_span // 2)
                rate_limit_retries = 0
                consecutive_successes = 0
                continue
            raise
        logs.extend(batch)
        rate_limit_retries = 0
        cursor = end + 1
        if current_chunk < initial_chunk:
            consecutive_successes += 1
            if consecutive_successes >= restore_after_successes:
                current_chunk = min(initial_chunk, current_chunk * 2)
                consecutive_successes = 0

    return logs


def get_logs_chunked(
    event_factory: Any,
    from_block: int,
    to_block: int,
    argument_filters: dict[str, Any] | None = None,
    chunk_size: int = DEFAULT_LOG_CHUNK_SIZE,
    *,
    max_429_retries: int = 5,
    retry_backoff_base: float = 0.25,
    max_429_delay: float = 10.0,
    restore_after_successes: int = 3,
) -> list[Any]:
    """Public helper to query `eth_getLogs` in adaptive chunks (default 2,000 blocks)."""
    return _get_logs_chunked(
        event_factory,
        from_block,
        to_block,
        argument_filters=argument_filters,
        chunk_size=chunk_size,
        max_429_retries=max_429_retries,
        retry_backoff_base=retry_backoff_base,
        max_429_delay=max_429_delay,
        restore_after_successes=restore_after_successes,
    )


class RecoveryReader:
    """Reorg-safe reader that recovers and decrypts deliveries from `DeliveryChannel` logs.

    Supports both finalized-tag reads (`confirmations=None`, default) and
    fixed confirmation-depth reads (`confirmations=N` where `N >= 0`).
    """

    def __init__(
        self,
        rpc_or_w3: Web3 | str,
        contract_address: str,
        *,
        expected_chain_id: int | None = None,
        confirmations: int | None = None,
        abi: Sequence[dict[str, Any]] | None = None,
        chunk_size: int = DEFAULT_LOG_CHUNK_SIZE,
        verify_domain: bool = True,
    ) -> None:
        if expected_chain_id is not None and (
            isinstance(expected_chain_id, bool) or not isinstance(expected_chain_id, int)
        ):
            raise ValueError("expected_chain_id must be an integer")
        if confirmations is not None and (isinstance(confirmations, bool) or confirmations < 0):
            raise ValueError("confirmations must be None or a non-negative integer")
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer")

        self.w3 = Web3(_NodeConnection(rpc_or_w3)) if isinstance(rpc_or_w3, str) else rpc_or_w3
        self.contract_address = to_checksum_address(contract_address)
        self.confirmations = confirmations
        self.chunk_size = chunk_size
        self.contract = self.w3.eth.contract(
            address=self.contract_address,
            abi=list(abi) if abi is not None else DELIVERY_CHANNEL_ABI,
        )
        self.chain_id = int(self.w3.eth.chain_id)
        if expected_chain_id is not None and self.chain_id != int(expected_chain_id):
            raise ValueError(
                f"rpc_chain_id_mismatch: expected {int(expected_chain_id)}, got {self.chain_id}"
            )
        self.separator = domain_separator(self.chain_id, self.contract_address)
        if verify_domain:
            onchain_sep = bytes(self.contract.functions.domainSeparator().call())
            if onchain_sep != self.separator:
                raise RecoveryError("contract EIP-712 domainSeparator mismatch")

    def anchor_block(self) -> Any:
        """Return the confirmed anchor block (finalized or `head - confirmations`)."""
        if self.confirmations is None:
            return self.w3.eth.get_block("finalized")
        head = int(self.w3.eth.block_number)
        if head < self.confirmations:
            raise RecoveryError(
                f"chain head {head} has fewer than {self.confirmations} confirmations"
            )
        return self.w3.eth.get_block(head - self.confirmations)

    def verify_canonical(self, block: Any) -> None:
        """Verify that `block` is still canonical at its block number (reorg detection)."""
        current = self.w3.eth.get_block(block.number)
        if bytes(current.hash) != bytes(block.hash):
            raise RecoveryError(
                f"reorg detected: block {block.number} hash changed during recovery read"
            )

    def _get_logs_range(
        self,
        event_factory: Any,
        *,
        from_block: int,
        to_block: int,
        argument_filters: dict[str, Any],
    ) -> list[Any]:
        return _get_logs_chunked(
            event_factory,
            from_block=from_block,
            to_block=to_block,
            argument_filters=argument_filters,
            chunk_size=self.chunk_size,
        )

    def _verify_and_open_pair(
        self,
        channel: bytes,
        job: bytes,
        delivered_log: Any,
        recovery_log: Any,
        buyer_x25519_sk: X25519PrivateKey | bytes,
        *,
        expected_release_hash: bytes | None = None,
    ) -> RecoveredDelivery:
        tx_hash = bytes(delivered_log.transactionHash)
        if tx_hash != bytes(recovery_log.transactionHash):
            raise RecoveryError("Delivered and RecoveryData transaction hash mismatch")

        tx_receipt = self.w3.eth.get_transaction_receipt(tx_hash)
        if int(tx_receipt.status) != 1:
            raise RecoveryError("delivery transaction did not succeed")

        block_hash = bytes(delivered_log.blockHash)
        if block_hash != bytes(recovery_log.blockHash) or block_hash != bytes(tx_receipt.blockHash):
            raise RecoveryError("Delivered, RecoveryData, and receipt block hash mismatch")

        canonical_block = self.w3.eth.get_block(tx_receipt.blockNumber)
        if bytes(canonical_block.hash) != block_hash:
            raise RecoveryError(
                f"delivery block {tx_receipt.blockNumber} is no longer canonical"
            )

        encrypted = bytes(recovery_log.args.encrypted)
        release = bytes(recovery_log.args.release)
        package_hash = bytes(delivered_log.args.packageHash)
        amount = int(delivered_log.args.amount)

        if not (MIN_PACKAGE <= len(encrypted) <= MAX_PACKAGE):
            raise RecoveryError(
                f"encrypted package length {len(encrypted)} outside [{MIN_PACKAGE}, {MAX_PACKAGE}]"
            )
        if len(release) != 32:
            raise RecoveryError(f"release key must be 32 bytes, got {len(release)}")

        if keccak(encrypted) != package_hash:
            raise RecoveryError("keccak256(encrypted) does not match Delivered.packageHash")

        release_hash = keccak(release)
        if expected_release_hash is not None and release_hash != expected_release_hash:
            raise RecoveryError("keccak256(release) does not match expected releaseHash")

        try:
            plaintext = decrypt_delivery(encrypted, release, channel, job, buyer_x25519_sk)
        except Exception as exc:
            raise RecoveryError(f"failed to decrypt recovered payload: {exc}") from exc

        return RecoveredDelivery(
            channel=channel,
            job=job,
            plaintext=plaintext,
            amount=amount,
            package_hash=package_hash,
            release_hash=release_hash,
            tx_hash=tx_hash,
            block_number=int(tx_receipt.blockNumber),
            block_hash=block_hash,
        )

    def recover(
        self,
        channel_id: bytes | str,
        job_id: bytes | str,
        buyer_x25519_sk: X25519PrivateKey | bytes,
        *,
        from_block: int | None = 0,
        to_block: int | None = None,
        expected_release_hash: bytes | str | None = None,
    ) -> RecoveredDelivery:
        """Recover and decrypt a single `(channel_id, job_id)` delivery from canonical logs."""
        channel = _normalize_bytes32(channel_id, "channel_id")
        job = _normalize_bytes32(job_id, "job_id")
        exp_rel = (
            _normalize_bytes32(expected_release_hash, "expected_release_hash")
            if expected_release_hash is not None
            else None
        )
        start_block = 0 if from_block is None else int(from_block)
        if start_block < 0:
            raise ValueError("from_block must be a non-negative integer")
        if to_block is not None and int(to_block) < 0:
            raise ValueError("to_block must be a non-negative integer")

        anchor = self.anchor_block()
        anchor_num = int(anchor.number)
        end_block = anchor_num if to_block is None else min(int(to_block), anchor_num)
        filters = {"channel": channel, "job": job}

        delivered_logs = self._get_logs_range(
            self.contract.events.Delivered,
            from_block=start_block,
            to_block=end_block,
            argument_filters=filters,
        )
        recovery_logs = self._get_logs_range(
            self.contract.events.RecoveryData,
            from_block=start_block,
            to_block=end_block,
            argument_filters=filters,
        )

        if len(delivered_logs) != 1 or len(recovery_logs) != 1:
            raise RecoveryError(
                f"canonical delivery/recovery logs missing or ambiguous "
                f"(delivered={len(delivered_logs)}, recovery={len(recovery_logs)})"
            )

        result = self._verify_and_open_pair(
            channel,
            job,
            delivered_logs[0],
            recovery_logs[0],
            buyer_x25519_sk,
            expected_release_hash=exp_rel,
        )
        self.verify_canonical(anchor)
        return result

    def get_delivered_amount(
        self,
        channel_id: bytes | str,
        job_id: bytes | str,
        *,
        from_block: int | None = 0,
        to_block: int | None = None,
    ) -> int | None:
        """Return the canonical `Delivered.amount` for `(channel_id, job_id)`, or None if not found."""
        channel = _normalize_bytes32(channel_id, "channel_id")
        job = _normalize_bytes32(job_id, "job_id")
        start_block = 0 if from_block is None else int(from_block)
        if start_block < 0:
            raise ValueError("from_block must be a non-negative integer")
        if to_block is not None and int(to_block) < 0:
            raise ValueError("to_block must be a non-negative integer")
        anchor = self.anchor_block()
        anchor_num = int(anchor.number)
        end_block = anchor_num if to_block is None else min(int(to_block), anchor_num)
        logs = self._get_logs_range(
            self.contract.events.Delivered,
            from_block=start_block,
            to_block=end_block,
            argument_filters={"channel": channel, "job": job},
        )
        self.verify_canonical(anchor)
        if not logs:
            return None
        return int(logs[0].args.amount)

    def recover_channel(
        self,
        channel_id: bytes | str,
        buyer_x25519_sk: X25519PrivateKey | bytes,
        *,
        from_block: int | None = 0,
        to_block: int | None = None,
    ) -> list[RecoveredDelivery]:
        """Recover and decrypt all canonical deliveries for `channel_id`."""
        channel = _normalize_bytes32(channel_id, "channel_id")
        start_block = 0 if from_block is None else int(from_block)
        if start_block < 0:
            raise ValueError("from_block must be a non-negative integer")
        if to_block is not None and int(to_block) < 0:
            raise ValueError("to_block must be a non-negative integer")
        anchor = self.anchor_block()
        anchor_num = int(anchor.number)
        end_block = anchor_num if to_block is None else min(int(to_block), anchor_num)
        filters = {"channel": channel}

        delivered_logs = self._get_logs_range(
            self.contract.events.Delivered,
            from_block=start_block,
            to_block=end_block,
            argument_filters=filters,
        )
        recovery_logs = self._get_logs_range(
            self.contract.events.RecoveryData,
            from_block=start_block,
            to_block=end_block,
            argument_filters=filters,
        )

        recovery_by_key: dict[tuple[bytes, bytes], list[Any]] = {}
        for rec in recovery_logs:
            key = (bytes(rec.args.job), bytes(rec.transactionHash))
            recovery_by_key.setdefault(key, []).append(rec)

        results: list[RecoveredDelivery] = []
        for deliv in delivered_logs:
            job = bytes(deliv.args.job)
            tx_hash = bytes(deliv.transactionHash)
            matches = recovery_by_key.get((job, tx_hash), [])
            if len(matches) != 1:
                raise RecoveryError(
                    f"missing or ambiguous RecoveryData for job 0x{job.hex()} in tx 0x{tx_hash.hex()}"
                )
            results.append(
                self._verify_and_open_pair(
                    channel,
                    job,
                    deliv,
                    matches[0],
                    buyer_x25519_sk,
                )
            )

        self.verify_canonical(anchor)
        return results


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m timp.recovery",
        description="Recover and decrypt a paid TIMP delivery from canonical on-chain RecoveryData logs.",
    )
    parser.add_argument("--rpc-url", required=True, help="JSON-RPC endpoint URL.")
    parser.add_argument(
        "--expected-chain-id",
        type=int,
        default=None,
        help="Expected EVM chain ID; refuses to run if RPC chain_id mismatches.",
    )
    parser.add_argument("--contract", required=True, help="DeliveryChannel contract address.")
    parser.add_argument("--channel", required=True, help="32-byte hex channel ID.")
    parser.add_argument("--job", required=True, help="32-byte hex job ID.")
    parser.add_argument(
        "--reader-key-file",
        default=None,
        help="Path to file containing 32-byte hex X25519 reader private key (falls back to TIMP_READER_PRIVATE_KEY env var).",
    )
    parser.add_argument(
        "--from-block",
        type=int,
        default=0,
        help="Starting block number for log scan (default: 0).",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_LOG_CHUNK_SIZE,
        help=f"Max block span per eth_getLogs chunk (default: {DEFAULT_LOG_CHUNK_SIZE}).",
    )
    parser.add_argument(
        "--confirmations",
        type=int,
        default=15,
        help="Required confirmation depth below chain head (default: 15).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    raw_reader_key: str | None = None
    if args.reader_key_file:
        try:
            raw_reader_key = Path(args.reader_key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            print(f"error: failed to read --reader-key-file: {exc}", file=sys.stderr)
            return 1
        if not raw_reader_key:
            print(f"error: reader key file is empty: {args.reader_key_file}", file=sys.stderr)
            return 1
    else:
        raw_reader_key = os.environ.get("TIMP_READER_PRIVATE_KEY")
        if raw_reader_key is not None:
            raw_reader_key = raw_reader_key.strip()
    if not raw_reader_key:
        parser.error("--reader-key-file or TIMP_READER_PRIVATE_KEY environment variable is required")

    try:
        reader_key_bytes = _normalize_bytes32(raw_reader_key, "reader_key")
        reader_sk = X25519PrivateKey(reader_key_bytes)
        reader = RecoveryReader(
            args.rpc_url,
            args.contract,
            expected_chain_id=args.expected_chain_id,
            confirmations=args.confirmations,
            chunk_size=args.chunk_size,
        )
        recovered = reader.recover(
            args.channel,
            args.job,
            reader_sk,
            from_block=args.from_block,
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    try:
        text = recovered.plaintext.decode("utf-8")
    except UnicodeDecodeError:
        sys.stdout.buffer.write(recovered.plaintext)
        sys.stdout.buffer.flush()
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
