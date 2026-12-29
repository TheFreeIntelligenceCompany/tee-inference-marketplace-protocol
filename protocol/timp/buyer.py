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

import argparse
import asyncio
import base64
from collections.abc import Callable, Generator, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
import functools
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import logging
import os
import queue
import re
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import ssl
import struct
import sys
import tempfile
import threading
import time
from typing import TYPE_CHECKING, Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_utils import keccak, to_checksum_address
from nacl.public import PrivateKey as X25519PrivateKey
from web3 import Web3
from web3.exceptions import ContractLogicError, TimeExhausted, TransactionNotFound

from timp.e2ee import is_e2ee_messages
from timp.enclave import REPORT_DATA_SCHEME, compute_report_data
from timp.execution_recovery import _settlement_entry
from timp.recovery import (
    _NodeConnection,
    DEFAULT_LOG_CHUNK_SIZE,
    DELIVERY_CHANNEL_ABI,
    ERC20_ABI,
    RecoveryReader,
    get_logs_chunked,
)
from timp.wire import (
    AUTH_EIP1271,
    AUTH_EOA_ONLY,
    RATE_DENOMINATOR,
    ChannelTerms,
    ClaimEnvelope,
    JobVoucher,
    address_from_privkey,
    canonical_request_job_id,
    channel_id as compute_channel_id,
    compute_charge,
    compute_worst_case_ceiling,
    decrypt_delivery,
    domain_separator,
    envelope_from_dict,
    estimate_prompt_tokens,
    sign_voucher,
    terms_from_dict,
    terms_to_dict,
    verify_receipt,
    verify_voucher,
    voucher_from_dict,
    voucher_to_dict,
)

_LOG = logging.getLogger(__name__)
_ZERO_BYTES32 = b"\x00" * 32
_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB
MAX_INFER_RESPONSE_BYTES = 262_144  # 256 KiB (covers max 32 KiB hex-encoded package + JSON envelope)
MAX_STREAM_RESPONSE_BYTES = 4_194_304  # 4 MiB: each of up to 4,000 tokens comes in an event of about 300 bytes
MAX_SSE_LINE_BYTES = 262_144  # 256 KiB per-line SSE cap (covers 32 KiB hex ciphertext + JSON framing)
MAX_ERROR_RESPONSE_BYTES = 8_192  # 8 KiB
_TDX_TEE_TYPE = 0x00000081
_ATTESTED_TDX_QUOTE_REGISTERS = frozenset({"mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"})
_ACCEPTABLE_DCAP_STATUSES = frozenset({"OK", "UpToDate"})
_SW_HARDENING_DCAP_STATUSES = frozenset({"SW_HARDENING_NEEDED", "SWHardeningNeeded"})

AttestationVerifier = Callable[[dict[str, Any], bytes, str, str], None]

if TYPE_CHECKING:
    from .execution_approval import SyntheticApproval
    from .execution_recovery import BuyerExecutionApproval, VerifiedExecutionRecovery
    from .recovery import RecoveredDelivery


class TLSPinMismatchError(RuntimeError):
    """Raised when a provider presents a TLS SPKI SHA-256 different from the pinned key."""


class TimpClientError(RuntimeError):
    """Base error raised by `TimpClient`."""


class InsufficientBudgetError(TimpClientError):
    """Raised when a job's worst-case ceiling exceeds the locked-money cap or the daily limit."""


class DailyLimitError(InsufficientBudgetError):
    """Raised when a job would take the last 24 hours of spending over the daily limit."""


class ProviderRestartedError(RuntimeError):
    """The machine attests another meter key than expected, as an open-market machine does after a restart."""


class CollateralError(ValueError):
    """Intel's or NVIDIA's verification could not run, so nothing is known about the machine."""


class BlockedSoftwareError(ValueError):
    """The machine runs what the policy approved, but the publisher of the policy has blocked it since."""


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


def _parse_hex_bytes(value: Any, *, name: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a hex string")
    raw_hex = value[2:] if value.startswith(("0x", "0X")) else value
    try:
        return bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise ValueError(f"{name} is not valid hex") from exc


def extract_cert_spki_sha256(cert_der: bytes) -> bytes:
    """Compute the SHA-256 digest of an X.509 certificate's SubjectPublicKeyInfo (DER)."""
    cert = x509.load_der_x509_certificate(cert_der)
    spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki_der).digest()


def _build_pinned_ssl_context(*, cafile: str | None = None) -> ssl.SSLContext:
    """Build a TLS >= 1.2 context for enclave connections authenticated via SPKI pinning."""
    if cafile is not None:
        ctx = ssl.create_default_context(cafile=cafile)
    else:
        # Enclave TLS certificates are ephemeral/self-signed and authenticated by
        # matching peer SPKI SHA-256 against the TEE attestation report.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _decode_quote_bytes(raw_quote: Any) -> bytes | None:
    """Decode a TDX quote payload from bytes, hex, or base64; return None if missing/invalid."""
    if isinstance(raw_quote, (bytes, bytearray)):
        return bytes(raw_quote) if raw_quote else None
    if not isinstance(raw_quote, str):
        return None
    cleaned = raw_quote.strip()
    if not cleaned:
        return None
    hex_body = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
    try:
        decoded = bytes.fromhex(hex_body)
        return decoded if decoded else None
    except ValueError:
        pass
    try:
        decoded = base64.b64decode(cleaned, validate=True)
        return decoded if decoded else None
    except Exception:
        return None


def _parse_tdx_quote_body(quote_bytes: bytes) -> dict[str, Any]:
    """Parse structural fields and measurements from an Intel TDX DCAP Quote (v4 or v5)."""
    if len(quote_bytes) < 48:
        raise ValueError(f"TDX quote too short for header ({len(quote_bytes)} bytes)")
    version, _att_key_type, tee_type = struct.unpack_from("<HHI", quote_bytes, 0)
    if version not in (4, 5):
        raise ValueError(f"unsupported TDX quote version {version}; expected 4 or 5")
    if tee_type != _TDX_TEE_TYPE:
        raise ValueError(
            f"unexpected quote TEE type 0x{tee_type:08x}; expected Intel TDX 0x{_TDX_TEE_TYPE:08x}"
        )

    if version == 4:
        body_offset = 48
        body_size = 584
    else:
        if len(quote_bytes) < 54:
            raise ValueError("TDX quote v5 too short for body descriptor")
        body_type, body_size = struct.unpack_from("<HI", quote_bytes, 48)
        if body_type not in (2, 3) or body_size < 584:
            raise ValueError(
                f"unsupported TDX quote v5 body_type={body_type} body_size={body_size}"
            )
        body_offset = 54

    sig_len_offset = body_offset + body_size
    if len(quote_bytes) < sig_len_offset + 4:
        raise ValueError(
            f"TDX quote truncated before signature length ({len(quote_bytes)} bytes)"
        )
    sig_len = struct.unpack_from("<I", quote_bytes, sig_len_offset)[0]
    if sig_len == 0 or len(quote_bytes) < sig_len_offset + 4 + sig_len:
        raise ValueError(
            f"TDX quote signature missing or truncated (sig_len={sig_len}, total={len(quote_bytes)})"
        )

    body = quote_bytes[body_offset : body_offset + body_size]
    return {
        "version": version,
        "tee_type": tee_type,
        "mrseam": body[16:64].hex(),
        "mrsignerseam": body[64:112].hex(),
        "mrtd": body[136:184].hex(),
        "mrconfigid": body[184:232].hex(),
        "mrowner": body[232:280].hex(),
        "mrownerconfig": body[280:328].hex(),
        "rtmr0": body[328:376].hex(),
        "rtmr1": body[376:424].hex(),
        "rtmr2": body[424:472].hex(),
        "rtmr3": body[472:520].hex(),
        "report_data": body[520:584],
    }


def _normalize_measurement_hex(value: str) -> str:
    cleaned = value.strip().lower()
    return cleaned[2:] if cleaned.startswith("0x") else cleaned


def _expected_report_data(report: Mapping[str, Any], meter: str, spki: bytes, nonce: bytes) -> bytes:
    """Recompute the `timp.attest.v2` binding. The quote body must carry it, or no key is trusted."""
    if report.get("report_data_scheme") != REPORT_DATA_SCHEME:
        raise ValueError(f"attestation report does not use {REPORT_DATA_SCHEME}")
    e2ee = _parse_hex_bytes(report.get("e2ee_x25519_pubkey"), name="attestation.e2ee_x25519_pubkey")
    return compute_report_data(meter, nonce, tls_pubkey_sha256=spki, e2ee_pubkey=e2ee)


def verify_dcap_tdx_attestation(
    report: dict[str, Any],
    nonce: bytes,
    expected_meter_address: str,
    peer_tls_pubkey_sha256: str,
    *,
    expected_measurements: (
        Mapping[str, Sequence[str] | set[str] | frozenset[str] | str]
        | Sequence[str]
        | set[str]
        | frozenset[str]
        | None
    ) = None,
    approved_measurements: Mapping[str, Sequence[str] | set[str] | frozenset[str] | str] | None = None,
    pccs_url: str | None = None,
    collateral_provider: Callable[[bytes], Any] | None = None,
    now: int | None = None,
    allow_sw_hardening: bool = False,
) -> Any:
    """Cryptographically appraise an Intel TDX DCAP attestation report.

    Verifies:
    1. A non-empty `expected_measurements` policy (`mrtd` / `rtmr0`..`rtmr3`
       mapping or flat set matched against `mrtd`/`rtmr3`) is ALWAYS required —
       measurement checks are never skipped and unauthenticated JSON fields
       such as `compose_hash` are never accepted.
    2. Report is hardware-mode (`mode != "dev-software"`) and carries non-empty quote bytes.
    3. `meter_address` and `tls_pubkey_sha256` match the values the caller expects.
    4. Raw Intel TDX DCAP quote (v4/v5) parses cleanly, carries the `timp.attest.v2`
       binding of the meter, TLS key, `e2ee_x25519_pubkey` and nonce, which is recomputed
       here (`report_data_32 || 0x00*32`), and matches the mandatory
       `expected_measurements` policy against the quote's attested measurement registers.
    5. Intel DCAP quote signature chain verifies via `dcap_qvl` against PCS/PCCS collateral
       with an acceptable TCB status (`OK` / `UpToDate`, plus `SW_HARDENING_NEEDED` only
       when `allow_sw_hardening=True`).

    Returns the verified `dcap_qvl` report. Raises `ValueError` on any verification failure,
    missing policy, or if `dcap_qvl` is unavailable.
    """
    policy = expected_measurements if expected_measurements is not None else approved_measurements
    if policy is None:
        raise ValueError("expected_measurements policy is required")

    normalized_mapping: dict[str, set[str]] | None = None
    normalized_flat: set[str] | None = None
    if isinstance(policy, Mapping):
        if not policy:
            raise ValueError(
                "expected_measurements must specify attested quote registers (mrtd/rtmr0..rtmr3)"
            )
        normalized_mapping = {}
        for field_name, allowed_values in policy.items():
            key = str(field_name).strip().lower()
            if key not in _ATTESTED_TDX_QUOTE_REGISTERS:
                raise ValueError(
                    "expected_measurements must specify attested quote registers (mrtd/rtmr0..rtmr3)"
                )
            if isinstance(allowed_values, str):
                raw_vals = [allowed_values]
            elif isinstance(allowed_values, (Sequence, set, frozenset)):
                raw_vals = list(allowed_values)
            else:
                raise ValueError(
                    f"expected_measurements[{field_name!r}] must be a hex string or collection of hex strings"
                )
            norm_set = {
                _normalize_measurement_hex(v)
                for v in raw_vals
                if isinstance(v, str) and v.strip()
            }
            if not norm_set:
                raise ValueError("expected_measurements policy is required")
            normalized_mapping[key] = norm_set
        if not normalized_mapping:
            raise ValueError(
                "expected_measurements must specify attested quote registers (mrtd/rtmr0..rtmr3)"
            )
    elif isinstance(policy, (set, frozenset, list, tuple)):
        normalized_flat = {
            _normalize_measurement_hex(v)
            for v in policy
            if isinstance(v, str) and v.strip()
        }
        if not normalized_flat:
            raise ValueError("expected_measurements policy is required")
    else:
        raise ValueError("expected_measurements policy is required")

    if not isinstance(report, Mapping):
        raise ValueError("attestation report must be a mapping")
    mode = str(report.get("mode", "")).strip()
    if mode == "dev-software":
        raise ValueError("dev-software attestation is not valid for DCAP TDX verification")

    quote_bytes = _decode_quote_bytes(report.get("tdx_quote") or report.get("quote"))
    if quote_bytes is None:
        raise ValueError("attestation report missing valid TDX quote bytes")

    meter_cs = to_checksum_address(expected_meter_address)
    spki_bytes = _normalize_bytes32(peer_tls_pubkey_sha256, "peer_tls_pubkey_sha256")
    nonce_b = bytes(nonce)
    if not (1 <= len(nonce_b) <= 64):
        raise ValueError("attestation nonce must be between 1 and 64 bytes")

    raw_meter = report.get("meter_address")
    if raw_meter is None or to_checksum_address(str(raw_meter)) != meter_cs:
        raise ValueError("attestation report meter_address mismatch")
    raw_spki = report.get("tls_pubkey_sha256")
    if raw_spki is None or not secrets.compare_digest(
        _normalize_bytes32(raw_spki, "attestation.tls_pubkey_sha256"), spki_bytes
    ):
        raise ValueError("attestation report tls_pubkey_sha256 mismatch")
    parsed_quote = _parse_tdx_quote_body(quote_bytes)
    expected_rd_64 = _expected_report_data(report, meter_cs, spki_bytes, nonce_b) + bytes(32)
    if not secrets.compare_digest(parsed_quote["report_data"], expected_rd_64):
        raise ValueError("TDX quote report_data does not match expected timp.attest.v2 binding")

    if normalized_mapping is not None:
        for key, normalized_allowed in normalized_mapping.items():
            actual_val = parsed_quote[key].lower()
            if actual_val not in normalized_allowed:
                raise ValueError(
                    f"TDX quote measurement {key}={actual_val} is not in expected_measurements"
                )
    else:
        assert normalized_flat is not None
        # MRTD alone is shared by every app on the same firmware, so both must be approved.
        if not {parsed_quote["mrtd"].lower(), parsed_quote["rtmr3"].lower()} <= normalized_flat:
            raise ValueError(
                "TDX quote measurements (mrtd/rtmr3) are not both in expected_measurements"
            )

    try:
        import dcap_qvl  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ValueError(
            "dcap_qvl is required for cryptographic Intel TDX DCAP quote verification "
            "(install dcap-qvl or provide a custom attestation_verifier)"
        ) from exc

    ts = int(time.time()) if now is None else int(now)
    try:
        if collateral_provider is not None:
            collateral = collateral_provider(quote_bytes)
            verified = dcap_qvl.verify(quote_bytes, collateral, ts)
        elif hasattr(dcap_qvl, "get_collateral_and_verify"):
            def _run_qvl(url: str | None) -> Any:
                res = (
                    dcap_qvl.get_collateral_and_verify(quote_bytes, url)
                    if url is not None
                    else dcap_qvl.get_collateral_and_verify(quote_bytes)
                )
                return asyncio.run(res) if asyncio.iscoroutine(res) else res

            if pccs_url is not None:
                verified = _run_qvl(pccs_url)
            else:
                try:
                    verified = _run_qvl(None)
                except Exception as first_exc:
                    if "Failed to get collateral" in str(first_exc):
                        verified = _run_qvl("https://api.trustedservices.intel.com/sgx/certification/v4/")
                    else:
                        raise
        else:
            raise ValueError(
                "dcap_qvl lacks get_collateral_and_verify and no collateral_provider was supplied"
            )
    except Exception as exc:
        # The library raises ValueError for both, and reports a malformed quote as missing collateral.
        if "Failed to get collateral" in str(exc) and "parse quote" not in str(exc):
            raise CollateralError(f"Intel's certificates are not available: {exc}") from exc
        if isinstance(exc, ValueError):
            raise
        raise ValueError(f"Intel TDX DCAP quote verification failed: {exc}") from exc

    status = getattr(verified, "status", None)
    if status is None and isinstance(verified, Mapping):
        status = verified.get("status")
    allowed_statuses = (
        _ACCEPTABLE_DCAP_STATUSES | _SW_HARDENING_DCAP_STATUSES
        if allow_sw_hardening
        else _ACCEPTABLE_DCAP_STATUSES
    )
    if status is None or str(status) not in allowed_statuses:
        raise ValueError(f"Intel TDX DCAP quote verification status rejected: {status!r}")
    return verified


def make_dcap_tdx_attestation_verifier(
    *,
    expected_measurements: Mapping[str, Any] | Sequence[str] | set[str],
    pccs_url: str | None = None,
    collateral_provider: Callable[[bytes], Any] | None = None,
    allow_sw_hardening: bool = False,
) -> AttestationVerifier:
    """Return an `AttestationVerifier` bound to `expected_measurements` for `BuyerWallet`/`TimpConfig`."""
    if not expected_measurements:
        raise ValueError("expected_measurements policy is required")

    def _verifier(
        report: Mapping[str, Any],
        nonce: bytes,
        expected_meter_addr: str,
        peer_tls_pubkey_sha256: str,
    ) -> None:
        verify_dcap_tdx_attestation(
            dict(report),
            nonce,
            expected_meter_addr,
            peer_tls_pubkey_sha256,
            expected_measurements=expected_measurements,
            pccs_url=pccs_url,
            collateral_provider=collateral_provider,
            allow_sw_hardening=allow_sw_hardening,
        )

    # Lets TimpClient refuse a partial policy on real-money chains.
    _verifier.pinned_registers = (  # type: ignore[attr-defined]
        frozenset(str(k).strip().lower() for k in expected_measurements)
        if isinstance(expected_measurements, Mapping)
        else frozenset({"mrtd", "rtmr3"})
    )
    # Reported by `TimpClient.proof_snapshot` so local UIs can show the enforced policy.
    _verifier.expected_measurements = (  # type: ignore[attr-defined]
        {
            str(k).strip().lower(): [v] if isinstance(v, str) else list(v)
            for k, v in expected_measurements.items()
        }
        if isinstance(expected_measurements, Mapping)
        else None
    )
    _verifier._timp_policy = (  # type: ignore[attr-defined]
        _verifier.expected_measurements or sorted(map(str, expected_measurements)),
        allow_sw_hardening,
    )
    return _verifier


class _NoGuard:
    def close(self) -> None:
        pass


class ProviderHTTPError(RuntimeError):
    """An error answer to `/v1/infer`, received after the connection's TLS key was checked."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"provider HTTP {status}: {detail}")
        self.status = status
        try:
            body = json.loads(detail)
        except (ValueError, RecursionError):
            body = None
        code = body.get("error") if isinstance(body, dict) else None
        self.code = code if isinstance(code, str) else None


DEFAULT_MAX_TOKENS = 1_024  # For a request that names no limit.
# A provider waits for 15 blocks of a new deposit. Repeat at least this long, whatever the answer's time limit.
_DEPOSIT_WAIT_SEC = 60.0


# The provider refused before it started the work, for a reason that passes. Sending the same voucher
# and job again is safe, and it is the only way to finish the job without paying for a second one.
_NOT_STARTED_CODES = frozenset(
    {
        "channel_busy",
        "server_busy",
        "stale_channel_snapshot",
        "reorg_detected",
        "anchor_mismatch",
        "insufficient_confirmations",
        "missing_anchor_hash",
        "chain_unavailable",
    }
)
# The connection ended without an answer. The provider does a job once and gives a repeat its stored answer.
_CONNECTION_LOST = (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError, ssl.SSLEOFError)
_LOST_TRIES = 3


def is_busy(exc: BaseException | None) -> bool:
    while exc is not None:
        if isinstance(exc, ProviderHTTPError):
            return exc.status in (409, 429, 503) and exc.code in _NOT_STARTED_CODES
        exc = exc.__cause__
    return False


def _resend_while_busy(send: Callable[..., Any]) -> Callable[..., Any]:
    """Send the same request again, with growing pauses, while the provider cannot start it."""

    @functools.wraps(send)
    def resend(*args: Any, timeout: float = 120.0, **kwargs: Any) -> Any:
        start = time.monotonic()
        waits_for_deposit = False
        pause = 0.25
        busy: ProviderHTTPError | None = None
        lost: RuntimeError | None = None
        tries = 0
        while True:
            try:
                return send(*args, timeout=timeout, **kwargs)
            except RuntimeError as exc:
                again = tries < _LOST_TRIES - 1 and time.monotonic() + pause < start + timeout
                if isinstance(exc.__cause__, _CONNECTION_LOST) and again:
                    lost = lost or exc
                    tries += 1
                elif lost is not None and not is_busy(exc):
                    # The job may have started at the first try, whatever the provider says now.
                    raise lost from lost.__cause__
                elif isinstance(exc, TLSPinMismatchError) and busy is not None:
                    # Restarted between two tries. The callers take a pin mismatch for "the voucher never left",
                    # but the machine that was busy has it.
                    raise busy from None
                elif not isinstance(exc, ProviderHTTPError) or not is_busy(exc):
                    raise
                else:
                    limit = timeout
                    if exc.code == "insufficient_confirmations":
                        limit = max(timeout, _DEPOSIT_WAIT_SEC)
                        if not waits_for_deposit:
                            waits_for_deposit = True
                            _LOG.warning("Waiting for the deposit to be confirmed on the blockchain.")
                    if time.monotonic() + pause >= start + limit:
                        if lost is not None:
                            raise lost from lost.__cause__
                        raise
                    busy = exc
            time.sleep(pause)
            pause = min(pause * 2, 5.0)

    return resend


class ChannelFundingError(RuntimeError):
    """The buyer's own wallet or blockchain connection could not complete a deposit."""


class GasFeeTooHighError(ChannelFundingError):
    """The node asks for more gas money than this wallet allows. Nothing was signed."""


# Base asks far under 0.1 gwei. The node names the price and the gas amount, so both need a limit.
DEFAULT_MAX_FEE_PER_GAS_WEI = 5 * 10**9
DEFAULT_MAX_TX_FEE_WEI = 2 * 10**15


def gas_limits_from_env() -> tuple[int, int]:
    """Return (most wei per gas, most wei for one transaction)."""

    def limit(name: str, unit: int, default: int) -> int:
        raw = os.environ.get(name, "").strip()
        value = round(float(raw) * unit) if raw else default
        if value <= 0:
            raise ValueError(f"{name} must be a positive number")
        return value

    return (
        limit("TIMP_MAX_FEE_PER_GAS_GWEI", 10**9, DEFAULT_MAX_FEE_PER_GAS_WEI),
        limit("TIMP_MAX_TX_FEE_ETH", 10**18, DEFAULT_MAX_TX_FEE_WEI),
    )


def check_tx_fee(tx: Mapping[str, Any], max_fee_per_gas_wei: int, max_tx_fee_wei: int) -> None:
    """Call before signing `tx`."""
    # A transaction without a price or a gas amount cannot be signed, so 0 is safe for a missing one.
    price = int(tx.get("maxFeePerGas", tx.get("gasPrice", 0)))
    total = price * int(tx.get("gas", 0))
    if price > max_fee_per_gas_wei:
        raise GasFeeTooHighError(
            f"refusing to sign: the fee is {price / 1e9:g} gwei per gas, above the limit of "
            f"{max_fee_per_gas_wei / 1e9:g} gwei (TIMP_MAX_FEE_PER_GAS_GWEI)"
        )
    if total > max_tx_fee_wei:
        raise GasFeeTooHighError(
            f"refusing to sign: this transaction could cost {total / 1e18:g} ETH in gas, above the limit of "
            f"{max_tx_fee_wei / 1e18:g} ETH (TIMP_MAX_TX_FEE_ETH)"
        )


def guard_connection(conn: http.client.HTTPConnection, verifier: Any, seconds: float) -> Any:
    """Cut the connection off after `seconds` in total; a socket timeout restarts with every byte.

    The open market's `verifier` also checks the address. A provider that the user configured may be
    on a private one. The caller must close the result when it has read the whole response.
    """
    dial = getattr(verifier, "dial", None)
    if dial is None:
        from timp.market import _GuardedDial

        def dial(limit: float) -> Any:
            return _GuardedDial(limit, True)

    guard = dial(seconds)
    conn._create_connection = guard  # type: ignore[attr-defined]
    return guard


def verify_provider_tls_attestation(
    provider_url: str,
    *,
    expected_meter_addr: str | None = None,
    timeout: float = 15.0,
    nonce: bytes | None = None,
    cafile: str | None = None,
    attestation_verifier: AttestationVerifier | None = None,
    allow_unverified_dev_attestation: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Fetch `/v1/attestation?nonce=...` over HTTPS, appraise attestation, and pin peer SPKI SHA-256.

    Verifies:
    1. When `allow_unverified_dev_attestation=False` (default): `attestation_verifier` MUST be
       supplied (fails closed with `ValueError` if None), `mode == "dev-software"` and missing
       quote bytes are rejected, and `attestation_verifier(report, nonce, expected_meter_address,
       peer_tls_pubkey_sha256)` MUST succeed before trusting or pinning the peer TLS key.
    2. Provider URL uses `https://`.
    3. Peer presents a TLS certificate whose SPKI SHA-256 matches `tls_pubkey_sha256`
       in the attestation report returned over that exact TLS connection.
    4. Echoed `nonce` matches the freshly generated request nonce.
    5. `meter_address` is present and matches `expected_meter_addr` when supplied.
    6. The quote body carries the `timp.attest.v2` binding of the meter, the peer TLS key,
       the E2EE key and the nonce. A dev-software report has no quote; its own
       `report_data` field is checked instead, which proves nothing.

    Returns `(peer_spki_sha256, attestation_report)`.
    """
    if not allow_unverified_dev_attestation and attestation_verifier is None:
        raise ValueError(
            "attestation_verifier is required when allow_unverified_dev_attestation=False; "
            "provide a cryptographic quote/measurement verifier or explicitly opt in with "
            "allow_unverified_dev_attestation=True for local dev/testing"
        )

    parsed = urlsplit(provider_url.rstrip("/"))
    if parsed.scheme.lower() != "https":
        raise ValueError(
            f"TLS attestation pinning requires an https:// provider URL, got {parsed.scheme!r}"
        )
    if not parsed.hostname:
        raise ValueError(f"invalid provider URL: {provider_url!r}")

    if nonce is None:
        # An open-market verifier supplies the challenge that all buyers share (timp/market.py).
        nonce = getattr(attestation_verifier, "shared_nonce", lambda: secrets.token_bytes(32))()
    nonce_b = bytes(nonce)
    if not (1 <= len(nonce_b) <= 64):
        raise ValueError("attestation nonce must be between 1 and 64 bytes")

    base_path = parsed.path.rstrip("/")
    attest_path = f"{base_path}/v1/attestation?nonce=0x{nonce_b.hex()}"
    ctx = _build_pinned_ssl_context(cafile=cafile)
    conn = http.client.HTTPSConnection(
        parsed.hostname,
        parsed.port or 443,
        timeout=timeout,
        context=ctx,
    )
    dial = guard_connection(conn, attestation_verifier, timeout)
    try:
        conn.connect()
        if conn.sock is None:
            raise RuntimeError("TLS connection failed to establish socket")
        peer_der = conn.sock.getpeercert(binary_form=True)
        if not peer_der:
            raise RuntimeError("provider TLS peer did not present a certificate")
        peer_spki_sha256 = extract_cert_spki_sha256(peer_der)

        conn.request("GET", attest_path, headers={"Accept": "application/json"})
        resp = conn.getresponse()
        if resp.status >= 400:
            detail = _read_bounded(resp, MAX_ERROR_RESPONSE_BYTES, label="attestation error").decode(
                "utf-8", errors="replace"
            )
            raise RuntimeError(f"provider attestation HTTP {resp.status}: {detail}")
        raw = _read_bounded(resp, MAX_INFER_RESPONSE_BYTES, label="attestation response")
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise RuntimeError(f"provider TLS attestation connection error: {exc}") from exc
    finally:
        conn.close()
        dial.close()

    try:
        report = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"provider attestation returned invalid JSON: {exc}") from exc
    if not isinstance(report, dict):
        raise RuntimeError("provider attestation response must be a JSON object")

    # 1. Verify nonce echo.
    raw_nonce = report.get("nonce")
    if raw_nonce is None:
        raise RuntimeError("provider attestation missing 'nonce'")
    attested_nonce = _parse_hex_bytes(raw_nonce, name="attestation.nonce")
    if not secrets.compare_digest(attested_nonce, nonce_b):
        raise RuntimeError("provider attestation nonce mismatch")

    # 2. Verify meter address is present and matches expected_meter_addr when supplied.
    raw_meter = report.get("meter_address")
    if raw_meter is None:
        raise RuntimeError("provider attestation missing 'meter_address'")
    meter_checksum = to_checksum_address(str(raw_meter))
    if expected_meter_addr is not None:
        expected_cs = to_checksum_address(expected_meter_addr)
        if meter_checksum != expected_cs:
            raise ProviderRestartedError(
                f"provider attestation meter_address mismatch: expected {expected_cs}, got {meter_checksum}"
            )

    # 3. Verify peer TLS certificate SPKI SHA-256 matches attested tls_pubkey_sha256.
    raw_spki = report.get("tls_pubkey_sha256")
    if raw_spki is None:
        raise RuntimeError("provider attestation missing 'tls_pubkey_sha256'")
    attested_spki = _normalize_bytes32(raw_spki, "attestation.tls_pubkey_sha256")
    if not secrets.compare_digest(attested_spki, peer_spki_sha256):
        raise RuntimeError(
            "provider TLS certificate SPKI SHA-256 does not match attested tls_pubkey_sha256"
        )

    # 4. Recompute the binding and compare it with the quote body, not with a field of the report.
    expected_rd = _expected_report_data(report, meter_checksum, peer_spki_sha256, nonce_b)
    quote_bytes = _decode_quote_bytes(report.get("tdx_quote") or report.get("quote"))
    if quote_bytes is not None and str(report.get("mode", "")).strip() != "dev-software":
        bound = _parse_tdx_quote_body(quote_bytes)["report_data"]
        expected_rd += bytes(32)
    else:
        bound = _parse_hex_bytes(report.get("report_data"), name="attestation.report_data")
    if not secrets.compare_digest(bound, expected_rd):
        raise RuntimeError(
            "provider attestation does not bind the meter, TLS key, E2EE key and nonce under timp.attest.v2"
        )

    # 5. Cryptographic attestation appraisal BEFORE trusting or pinning the peer TLS key.
    peer_spki_hex = "0x" + peer_spki_sha256.hex()
    if not allow_unverified_dev_attestation:
        if str(report.get("mode", "")).strip() == "dev-software":
            raise ValueError(
                "refusing unverified dev-software attestation when allow_unverified_dev_attestation=False"
            )
        if _decode_quote_bytes(report.get("tdx_quote") or report.get("quote")) is None:
            raise ValueError(
                "provider attestation missing hardware quote bytes when allow_unverified_dev_attestation=False"
            )
        assert attestation_verifier is not None
        attestation_verifier(report, nonce_b, meter_checksum, peer_spki_hex)
    elif attestation_verifier is not None:
        attestation_verifier(report, nonce_b, meter_checksum, peer_spki_hex)

    return peer_spki_sha256, report


def compute_request_fingerprint(
    *,
    model: str,
    messages: Sequence[Mapping[str, Any]],
    max_tokens: int,
    temperature: float | None = None,
    cache_salt: str | None = None,
    tools: Sequence[Mapping[str, Any]] | None = None,
    tool_choice: Any = None,
    parallel_tool_calls: bool | None = None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint of a normalized inference request."""
    fp_obj: dict[str, Any] = {
        "model": str(model),
        "messages": [dict(m) for m in messages],
        "max_tokens": int(max_tokens),
        "temperature": float(temperature) if temperature is not None else None,
        "cache_salt": cache_salt if cache_salt is not None else None,
    }
    if tools is not None:
        fp_obj["tools"] = [dict(t) for t in tools]
    if tool_choice is not None:
        fp_obj["tool_choice"] = tool_choice
    if parallel_tool_calls is not None:
        fp_obj["parallel_tool_calls"] = bool(parallel_tool_calls)
    canonical = json.dumps(
        fp_obj,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return "0x" + hashlib.sha256(canonical).hexdigest()


_GPU_POLICY_FINGERPRINT_PREFIX = "timp-gpu-policy-v1:"


def bind_request_fingerprint_to_gpu_policy(
    request_fingerprint: str, policy_hash: str
) -> str:
    """Bind a local request fingerprint to a buyer-computed GPU policy digest."""
    if not isinstance(request_fingerprint, str) or not re.fullmatch(
        r"0x[0-9a-f]{64}", request_fingerprint
    ):
        raise ValueError("invalid request fingerprint")
    if not isinstance(policy_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", policy_hash):
        raise ValueError("invalid GPU policy fingerprint")
    digest = hashlib.sha256(
        b"timp.idempotency.request-gpu-policy.v1\x00"
        + bytes.fromhex(request_fingerprint[2:])
        + bytes.fromhex(policy_hash)
    ).hexdigest()
    return f"{_GPU_POLICY_FINGERPRINT_PREFIX}{digest}"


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
    auth_mode: int = AUTH_EOA_ONLY
    tls_spki_sha256: bytes | None = None
    opened_block: int | None = None

    @property
    def terms(self) -> ChannelTerms:
        return ChannelTerms(
            provider=self.provider_addr,
            meter=self.meter_addr,
            reader=self.reader_pk,
            deadline=self.deadline,
            rates=self.rates,
            auth_mode=self.auth_mode,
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
    amount_verified: bool = True


@dataclass(frozen=True)
class IdempotencyRecord:
    """Persisted logical-request idempotency binding preventing duplicate payable vouchers."""

    idempotency_key: str
    request_fingerprint: str
    request_salt: bytes
    channel_id: bytes
    job_id: bytes
    voucher: JobVoucher
    voucher_sig: bytes
    status: str
    response_json: str | None
    actual_charge: int | None
    created_at: int


@dataclass(frozen=True)
class ChannelOpenIntent:
    """Durable journal record for an in-flight or completed on-chain channel open."""

    intent_id: str
    chain_id: int
    contract: str
    token_address: str
    provider_url: str
    model: str
    buyer: str
    salt: bytes
    terms: ChannelTerms
    deposit: int
    expected_channel_id: bytes
    approve_nonce: int | None
    approve_tx_hash: str | None
    open_nonce: int | None
    open_tx_hash: str | None
    tls_spki_sha256: bytes | None
    status: str
    created_at: int
    updated_at: int
    confirmations: int = 0
    opened_block: int | None = None
    approval_phase: str = "none"
    approve_tx_hashes: tuple[str, ...] = ()
    open_tx_hashes: tuple[str, ...] = ()


class InsufficientChannelCapacityError(ValueError):
    """Raised when a channel lacks enough uncommitted deposit for a requested job."""


class IdempotencyConflictError(ValueError):
    """Raised when an Idempotency-Key is reused with a different request fingerprint."""


# ---------------------------------------------------------------------------
# BuyerWallet (SQLite WAL Persistent Ledger)
# ---------------------------------------------------------------------------


PIN_MAX_AGE_SEC = 86_400  # Then a verified provider is verified again, so that new TCB findings reach it.


def attestation_policy_hash(verifier: Any) -> str:
    """Name the policy that `verifier` enforces. A verifier that does not say is re-checked only by age."""
    policy = getattr(verifier, "_timp_policy", None)
    return hashlib.sha256(json.dumps(policy, sort_keys=True, default=str).encode()).hexdigest()


def channel_is_configured(
    channel: ChannelRecord, chain_id: int | None, contract: str | None, provider_urls: Sequence[str]
) -> bool:
    """Whether a prompt and a voucher may go to this deposit's provider under these settings.

    One wallet file serves all chains and keeps deposits of providers that the user has removed.
    None or no URLs means any.
    """
    return (
        (chain_id is None or channel.chain_id == chain_id)
        and (contract is None or to_checksum_address(channel.contract) == to_checksum_address(contract))
        and (not provider_urls or channel.provider_url.rstrip("/") in {u.rstrip("/") for u in provider_urls})
    )


def _settled_word(row: sqlite3.Row) -> str:
    """`yes` only for a payment that can no longer change. `settled_final` is NULL in earlier wallet files."""
    if row["status"] not in ("settled", "settled_pending_amount"):
        return "no"
    final = row["status"] == "settled" and row["amount_verified"] and row["settled_final"] != 0
    return "yes" if final else "unconfirmed"


class BuyerWallet:
    """Persistent buyer wallet managing channels, voucher reservations, and fast-path verification."""

    def __init__(
        self,
        db_path: str | Path,
        evm_private_key: SigningKey | bytes | str,
        reader_private_key: X25519PrivateKey | bytes | None = None,
        *,
        allow_insecure_http: bool = False,
        attestation_verifier: AttestationVerifier | None = None,
        allow_unverified_dev_attestation: bool = False,
    ) -> None:
        self._evm_sk, self._evm_privkey_bytes = _parse_evm_privkey(evm_private_key)
        self.buyer_address: str = address_from_privkey(self._evm_sk)
        self.db_path = str(db_path)
        self.allow_insecure_http: bool = bool(allow_insecure_http)
        self.attestation_verifier: AttestationVerifier | None = attestation_verifier
        self.allow_unverified_dev_attestation: bool = bool(allow_unverified_dev_attestation)
        # Most that new vouchers may cost in any 24 hours; None for no limit.
        self.daily_micro_usdc: int | None = None
        self._pinned_spki: dict[tuple[str, str], bytes] = {}
        self._pinned_appraisal_mode: dict[tuple[str, str], str] = {}
        if reader_private_key is None and self.db_path != ":memory:":
            raise ValueError(
                "reader_private_key is required for persistent BuyerWallet to avoid stranding "
                "deliveries across restarts"
            )
        self.reader_sk: X25519PrivateKey = _parse_x25519_privkey(reader_private_key)
        self.reader_public_key: bytes = bytes(self.reader_sk.public_key)

        self._lock = threading.RLock()
        self._tx_lock = threading.Lock()
        self.max_fee_per_gas_wei, self.max_tx_fee_wei = gas_limits_from_env()
        if self.db_path != ":memory:":
            parent_dir = Path(self.db_path).parent
            if parent_dir and not parent_dir.exists():
                parent_dir.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(parent_dir, 0o700)
                except OSError:
                    pass
        self._db = sqlite3.connect(
            self.db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        if self.db_path != ":memory:":
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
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
                    f"loaded reader_private_key does not match persisted reader_pk for channel 0x{ch_hex}. "
                    f"{_READER_KEY_ADVICE}"
                )

    def _init_schema(self) -> None:
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS channels (
                    channel_id      BLOB PRIMARY KEY,
                    chain_id        INTEGER NOT NULL,
                    contract        TEXT NOT NULL,
                    provider_url    TEXT NOT NULL,
                    provider_addr   TEXT NOT NULL,
                    meter_addr      TEXT NOT NULL,
                    reader_pk       BLOB NOT NULL,
                    rate_uncached   INTEGER NOT NULL,
                    rate_cached     INTEGER NOT NULL,
                    rate_visible    INTEGER NOT NULL,
                    rate_reason     INTEGER NOT NULL,
                    deposit         TEXT NOT NULL,
                    deadline        INTEGER NOT NULL,
                    model           TEXT NOT NULL DEFAULT '',
                    salt            BLOB NOT NULL,
                    closed          INTEGER NOT NULL DEFAULT 0,
                    auth_mode       INTEGER NOT NULL DEFAULT 0,
                    tls_spki_sha256 BLOB,
                    opened_block    INTEGER
                )
                """
            )
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS provider_tls_pins (
                    provider_url    TEXT NOT NULL,
                    meter_addr      TEXT NOT NULL,
                    tls_spki_sha256 BLOB NOT NULL,
                    appraisal_mode  TEXT NOT NULL CHECK(
                        appraisal_mode IN ('verified_dcap_v4', 'verified_dcap_v3', 'verified_dcap_v2', 'verified_dcap', 'dev_unverified', 'legacy_unverified')
                    ),
                    updated_at      INTEGER NOT NULL,
                    PRIMARY KEY (provider_url, meter_addr)
                )
                """
            )
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS vouchers (
                    channel_id      BLOB NOT NULL,
                    job_id          BLOB NOT NULL UNIQUE,
                    ceiling         TEXT NOT NULL,
                    valid_until     INTEGER NOT NULL,
                    voucher_sig     BLOB NOT NULL,
                    status          TEXT NOT NULL CHECK(
                        status IN ('pending', 'delivered', 'settled_pending_amount', 'settled', 'expired')
                    ),
                    actual_charge   TEXT,
                    created_at      INTEGER NOT NULL,
                    amount_verified INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY (channel_id, job_id),
                    FOREIGN KEY (channel_id) REFERENCES channels(channel_id)
                )
                """
            )
            self._db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_vouchers_channel_status
                    ON vouchers(channel_id, status)
                """
            )
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS idempotency_records (
                    idempotency_key     TEXT PRIMARY KEY,
                    request_fingerprint TEXT NOT NULL,
                    request_salt        BLOB NOT NULL,
                    channel_id          BLOB NOT NULL,
                    job_id              BLOB NOT NULL,
                    voucher_json        TEXT NOT NULL,
                    voucher_sig         BLOB NOT NULL,
                    status              TEXT NOT NULL CHECK(status IN ('pending', 'delivered')),
                    response_json       TEXT,
                    actual_charge       TEXT,
                    created_at          INTEGER NOT NULL,
                    FOREIGN KEY (channel_id) REFERENCES channels(channel_id)
                )
                """
            )
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS channel_open_intents (
                    intent_id           TEXT PRIMARY KEY,
                    chain_id            INTEGER NOT NULL,
                    contract            TEXT NOT NULL,
                    token_address       TEXT NOT NULL,
                    provider_url        TEXT NOT NULL,
                    model               TEXT NOT NULL DEFAULT '',
                    buyer               TEXT NOT NULL,
                    salt                BLOB NOT NULL,
                    terms_json          TEXT NOT NULL,
                    deposit             TEXT NOT NULL,
                    expected_channel_id BLOB NOT NULL UNIQUE,
                    approve_nonce       INTEGER,
                    approve_tx_hash     TEXT,
                    approval_phase      TEXT NOT NULL DEFAULT 'none' CHECK(
                        approval_phase IN ('none', 'zero_reset', 'approve')
                    ),
                    approve_tx_hashes   TEXT NOT NULL DEFAULT '[]',
                    open_nonce          INTEGER,
                    open_tx_hash        TEXT,
                    open_tx_hashes      TEXT NOT NULL DEFAULT '[]',
                    tls_spki_sha256     BLOB,
                    confirmations       INTEGER NOT NULL DEFAULT 0,
                    opened_block        INTEGER,
                    status              TEXT NOT NULL CHECK(
                        status IN (
                            'pending', 'approve_sent', 'approved', 'open_sent',
                            'needs_rebroadcast', 'confirmed', 'failed', 'abandoned'
                        )
                    ),
                    created_at          INTEGER NOT NULL,
                    updated_at          INTEGER NOT NULL
                )
                """
            )
            self._db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_channel_open_intents_chain_status
                    ON channel_open_intents(chain_id, status)
                """
            )
            self._db.execute("COMMIT")
        except BaseException:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

        # Safe atomic additive migrations for pre-existing databases.
        now = int(time.time())
        self._db.execute("BEGIN IMMEDIATE")
        try:
            existing_cols = {
                str(row["name"])
                for row in self._db.execute("PRAGMA table_info(channels)").fetchall()
            }
            if "auth_mode" not in existing_cols:
                self._db.execute("ALTER TABLE channels ADD COLUMN auth_mode INTEGER NOT NULL DEFAULT 0")
            if "tls_spki_sha256" not in existing_cols:
                self._db.execute("ALTER TABLE channels ADD COLUMN tls_spki_sha256 BLOB")
            if "opened_block" not in existing_cols:
                self._db.execute("ALTER TABLE channels ADD COLUMN opened_block INTEGER")

            # Migrate pre-existing provider_tls_pins lacking appraisal_mode column.
            pin_cols = {
                str(row["name"])
                for row in self._db.execute("PRAGMA table_info(provider_tls_pins)").fetchall()
            }
            if "appraisal_mode" not in pin_cols:
                self._db.execute(
                    "ALTER TABLE provider_tls_pins ADD COLUMN appraisal_mode TEXT NOT NULL DEFAULT 'legacy_unverified'"
                )
            if "updated_at" not in pin_cols:
                self._db.execute(
                    f"ALTER TABLE provider_tls_pins ADD COLUMN updated_at INTEGER NOT NULL DEFAULT {now}"
                )

            # H-2 / H4: Rebuild pre-existing provider_tls_pins table if its CHECK constraint lacks
            # 'verified_dcap_v4'. Older 'verified_dcap*' rows are preserved
            # in place and automatically demoted because strict verification requires 'verified_dcap_v4'.
            pins_ddl_row = self._db.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'provider_tls_pins'"
            ).fetchone()
            if pins_ddl_row is not None and "verified_dcap_v4" not in str(pins_ddl_row["sql"]):
                self._db.execute("ALTER TABLE provider_tls_pins RENAME TO provider_tls_pins_old")
                self._db.execute(
                    """
                    CREATE TABLE provider_tls_pins (
                        provider_url    TEXT NOT NULL,
                        meter_addr      TEXT NOT NULL,
                        tls_spki_sha256 BLOB NOT NULL,
                        appraisal_mode  TEXT NOT NULL CHECK(
                            appraisal_mode IN ('verified_dcap_v4', 'verified_dcap_v3', 'verified_dcap_v2', 'verified_dcap', 'dev_unverified', 'legacy_unverified')
                        ),
                        updated_at      INTEGER NOT NULL,
                        PRIMARY KEY (provider_url, meter_addr)
                    )
                    """
                )
                self._db.execute(
                    """
                    INSERT INTO provider_tls_pins (
                        provider_url, meter_addr, tls_spki_sha256, appraisal_mode, updated_at
                    )
                    SELECT provider_url, meter_addr, tls_spki_sha256, appraisal_mode, updated_at
                    FROM provider_tls_pins_old
                    """
                )
                self._db.execute("DROP TABLE provider_tls_pins_old")

            # Backfill legacy channel TLS pins into provider_tls_pins as 'legacy_unverified'.
            self._db.execute(
                """
                INSERT OR IGNORE INTO provider_tls_pins (
                    provider_url, meter_addr, tls_spki_sha256, appraisal_mode, updated_at
                )
                SELECT provider_url, meter_addr, tls_spki_sha256, 'legacy_unverified', ?
                FROM channels
                WHERE tls_spki_sha256 IS NOT NULL
                """,
                (now,),
            )

            intent_cols = {
                str(row["name"])
                for row in self._db.execute("PRAGMA table_info(channel_open_intents)").fetchall()
            }
            if "confirmations" not in intent_cols:
                self._db.execute(
                    "ALTER TABLE channel_open_intents ADD COLUMN confirmations INTEGER NOT NULL DEFAULT 0"
                )
            if "opened_block" not in intent_cols:
                self._db.execute("ALTER TABLE channel_open_intents ADD COLUMN opened_block INTEGER")
            if "approval_phase" not in intent_cols:
                self._db.execute(
                    "ALTER TABLE channel_open_intents ADD COLUMN approval_phase TEXT NOT NULL DEFAULT 'none'"
                )
            if "approve_tx_hashes" not in intent_cols:
                self._db.execute(
                    "ALTER TABLE channel_open_intents ADD COLUMN approve_tx_hashes TEXT NOT NULL DEFAULT '[]'"
                )
            if "open_tx_hashes" not in intent_cols:
                self._db.execute(
                    "ALTER TABLE channel_open_intents ADD COLUMN open_tx_hashes TEXT NOT NULL DEFAULT '[]'"
                )
            self._db.execute("COMMIT")
        except BaseException:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

        # Atomic table rebuild for vouchers if pre-existing DB lacks 'settled_pending_amount',
        # or additive migration for amount_verified on upgraded DBs.
        vouchers_ddl_row = self._db.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'vouchers'"
        ).fetchone()
        voucher_cols = {
            str(row["name"])
            for row in self._db.execute("PRAGMA table_info(vouchers)").fetchall()
        }
        if vouchers_ddl_row is not None and "settled_pending_amount" not in str(vouchers_ddl_row["sql"]):
            has_amount_verified = "amount_verified" in voucher_cols
            amount_verified_expr = (
                "amount_verified"
                if has_amount_verified
                else "CASE WHEN status = 'settled' AND (actual_charge IS NULL OR actual_charge = ceiling) THEN 0 ELSE 1 END"
            )
            self._db.execute("PRAGMA foreign_keys=OFF")
            try:
                self._db.execute("BEGIN IMMEDIATE")
                try:
                    self._db.execute("ALTER TABLE vouchers RENAME TO vouchers_old")
                    self._db.execute(
                        """
                        CREATE TABLE vouchers (
                            channel_id      BLOB NOT NULL,
                            job_id          BLOB NOT NULL UNIQUE,
                            ceiling         TEXT NOT NULL,
                            valid_until     INTEGER NOT NULL,
                            voucher_sig     BLOB NOT NULL,
                            status          TEXT NOT NULL CHECK(
                                status IN ('pending', 'delivered', 'settled_pending_amount', 'settled', 'expired')
                            ),
                            actual_charge   TEXT,
                            created_at      INTEGER NOT NULL,
                            amount_verified INTEGER NOT NULL DEFAULT 1,
                            PRIMARY KEY (channel_id, job_id),
                            FOREIGN KEY (channel_id) REFERENCES channels(channel_id)
                        )
                        """
                    )
                    self._db.execute(
                        f"""
                        INSERT INTO vouchers (
                            channel_id, job_id, ceiling, valid_until, voucher_sig,
                            status, actual_charge, created_at, amount_verified
                        )
                        SELECT channel_id, job_id, ceiling, valid_until, voucher_sig,
                               status, actual_charge, created_at, {amount_verified_expr}
                        FROM vouchers_old
                        """
                    )
                    self._db.execute("DROP TABLE vouchers_old")
                    self._db.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_vouchers_channel_status
                            ON vouchers(channel_id, status)
                        """
                    )
                    self._db.execute("COMMIT")
                except BaseException:
                    if self._db.in_transaction:
                        self._db.execute("ROLLBACK")
                    raise
            finally:
                self._db.execute("PRAGMA foreign_keys=ON")
        elif "amount_verified" not in voucher_cols:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "ALTER TABLE vouchers ADD COLUMN amount_verified INTEGER NOT NULL DEFAULT 1"
                )
                self._db.execute(
                    """
                    UPDATE vouchers
                    SET amount_verified = 0
                    WHERE status = 'settled'
                      AND (actual_charge IS NULL OR actual_charge = ceiling)
                    """
                )
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

        # Atomic table rebuild for channel_open_intents if CHECK constraint lacks
        # 'abandoned' or 'needs_rebroadcast'.
        intents_ddl_row = self._db.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'channel_open_intents'"
        ).fetchone()
        intents_ddl = str(intents_ddl_row["sql"]) if intents_ddl_row is not None else ""
        if intents_ddl_row is not None and (
            "abandoned" not in intents_ddl or "needs_rebroadcast" not in intents_ddl
        ):
            self._db.execute("PRAGMA foreign_keys=OFF")
            try:
                self._db.execute("BEGIN IMMEDIATE")
                try:
                    self._db.execute(
                        "ALTER TABLE channel_open_intents RENAME TO channel_open_intents_old"
                    )
                    self._db.execute(
                        """
                        CREATE TABLE channel_open_intents (
                            intent_id           TEXT PRIMARY KEY,
                            chain_id            INTEGER NOT NULL,
                            contract            TEXT NOT NULL,
                            token_address       TEXT NOT NULL,
                            provider_url        TEXT NOT NULL,
                            model               TEXT NOT NULL DEFAULT '',
                            buyer               TEXT NOT NULL,
                            salt                BLOB NOT NULL,
                            terms_json          TEXT NOT NULL,
                            deposit             TEXT NOT NULL,
                            expected_channel_id BLOB NOT NULL UNIQUE,
                            approve_nonce       INTEGER,
                            approve_tx_hash     TEXT,
                            approval_phase      TEXT NOT NULL DEFAULT 'none' CHECK(
                                approval_phase IN ('none', 'zero_reset', 'approve')
                            ),
                            approve_tx_hashes   TEXT NOT NULL DEFAULT '[]',
                            open_nonce          INTEGER,
                            open_tx_hash        TEXT,
                            open_tx_hashes      TEXT NOT NULL DEFAULT '[]',
                            tls_spki_sha256     BLOB,
                            confirmations       INTEGER NOT NULL DEFAULT 0,
                            opened_block        INTEGER,
                            status              TEXT NOT NULL CHECK(
                                status IN (
                                    'pending', 'approve_sent', 'approved', 'open_sent',
                                    'needs_rebroadcast', 'confirmed', 'failed', 'abandoned'
                                )
                            ),
                            created_at          INTEGER NOT NULL,
                            updated_at          INTEGER NOT NULL
                        )
                        """
                    )
                    self._db.execute(
                        """
                        INSERT INTO channel_open_intents (
                            intent_id, chain_id, contract, token_address, provider_url, model,
                            buyer, salt, terms_json, deposit, expected_channel_id,
                            approve_nonce, approve_tx_hash, approval_phase, approve_tx_hashes,
                            open_nonce, open_tx_hash, open_tx_hashes,
                            tls_spki_sha256, confirmations, opened_block, status, created_at, updated_at
                        )
                        SELECT intent_id, chain_id, contract, token_address, provider_url, model,
                               buyer, salt, terms_json, deposit, expected_channel_id,
                               approve_nonce, approve_tx_hash, approval_phase, approve_tx_hashes,
                               open_nonce, open_tx_hash, open_tx_hashes,
                               tls_spki_sha256, confirmations, opened_block, status, created_at, updated_at
                        FROM channel_open_intents_old
                        """
                    )
                    self._db.execute("DROP TABLE channel_open_intents_old")
                    self._db.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_channel_open_intents_chain_status
                            ON channel_open_intents(chain_id, status)
                        """
                    )
                    self._db.execute("COMMIT")
                except BaseException:
                    if self._db.in_transaction:
                        self._db.execute("ROLLBACK")
                    raise
            finally:
                self._db.execute("PRAGMA foreign_keys=ON")

        # Added after the rebuilds above. Older rows have neither, so those providers are verified again.
        pin_cols = {str(r["name"]) for r in self._db.execute("PRAGMA table_info(provider_tls_pins)")}
        for column in ("policy_hash TEXT", "verified_at INTEGER"):
            if column.split()[0] not in pin_cols:
                self._db.execute(f"ALTER TABLE provider_tls_pins ADD COLUMN {column}")

        # `taken_up`: a second request has this authorization. `settled_final` 0: the payment can still be undone.
        # NULL in both for older rows, whose settled jobs count as final.
        for table, column in (("idempotency_records", "taken_up"), ("vouchers", "settled_final")):
            if column not in {str(r["name"]) for r in self._db.execute(f"PRAGMA table_info({table})")}:
                self._db.execute(f"ALTER TABLE {table} ADD COLUMN {column} INTEGER")

        # Warm in-memory pin cache from persisted provider_tls_pins table.
        pin_rows = self._db.execute(
            "SELECT provider_url, meter_addr, tls_spki_sha256, appraisal_mode FROM provider_tls_pins"
        ).fetchall()
        for prow in pin_rows:
            key = (str(prow["provider_url"]).rstrip("/"), to_checksum_address(str(prow["meter_addr"])))
            self._pinned_spki[key] = bytes(prow["tls_spki_sha256"])
            self._pinned_appraisal_mode[key] = str(prow["appraisal_mode"])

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
        raw_spki = row["tls_spki_sha256"]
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
            auth_mode=int(row["auth_mode"]),
            tls_spki_sha256=bytes(raw_spki) if raw_spki is not None else None,
            opened_block=(
                int(row["opened_block"])
                if "opened_block" in row.keys() and row["opened_block"] is not None
                else None
            ),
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
            amount_verified=(
                bool(int(row["amount_verified"]))
                if "amount_verified" in row.keys() and row["amount_verified"] is not None
                else True
            ),
        )

    @staticmethod
    def _row_to_idempotency(row: sqlite3.Row) -> IdempotencyRecord:
        return IdempotencyRecord(
            idempotency_key=str(row["idempotency_key"]),
            request_fingerprint=str(row["request_fingerprint"]),
            request_salt=bytes(row["request_salt"]),
            channel_id=bytes(row["channel_id"]),
            job_id=bytes(row["job_id"]),
            voucher=voucher_from_dict(json.loads(str(row["voucher_json"]))),
            voucher_sig=bytes(row["voucher_sig"]),
            status=str(row["status"]),
            response_json=str(row["response_json"]) if row["response_json"] is not None else None,
            actual_charge=int(row["actual_charge"]) if row["actual_charge"] is not None else None,
            created_at=int(row["created_at"]),
        )

    @staticmethod
    def _parse_tx_hashes(raw_json: Any, fallback_hash: str | None = None) -> tuple[str, ...]:
        items: list[str] = []
        if isinstance(raw_json, str) and raw_json.strip():
            try:
                decoded = json.loads(raw_json)
            except json.JSONDecodeError:
                decoded = []
            if isinstance(decoded, list):
                for entry in decoded:
                    if isinstance(entry, str) and entry and entry not in items:
                        items.append(entry)
        if fallback_hash is not None and fallback_hash and fallback_hash not in items:
            items.append(fallback_hash)
        return tuple(items)

    @staticmethod
    def _row_to_open_intent(row: sqlite3.Row) -> ChannelOpenIntent:
        raw_spki = row["tls_spki_sha256"]
        keys = set(row.keys())
        approve_tx_hash = str(row["approve_tx_hash"]) if row["approve_tx_hash"] is not None else None
        open_tx_hash = str(row["open_tx_hash"]) if row["open_tx_hash"] is not None else None
        raw_phase = str(row["approval_phase"]) if "approval_phase" in keys and row["approval_phase"] is not None else "none"
        if raw_phase not in ("none", "zero_reset", "approve"):
            raw_phase = "none"
        approve_tx_hashes = BuyerWallet._parse_tx_hashes(
            row["approve_tx_hashes"] if "approve_tx_hashes" in keys else None,
            approve_tx_hash,
        )
        open_tx_hashes = BuyerWallet._parse_tx_hashes(
            row["open_tx_hashes"] if "open_tx_hashes" in keys else None,
            open_tx_hash,
        )
        return ChannelOpenIntent(
            intent_id=str(row["intent_id"]),
            chain_id=int(row["chain_id"]),
            contract=str(row["contract"]),
            token_address=str(row["token_address"]),
            provider_url=str(row["provider_url"]),
            model=str(row["model"]),
            buyer=str(row["buyer"]),
            salt=bytes(row["salt"]),
            terms=terms_from_dict(json.loads(str(row["terms_json"]))),
            deposit=int(row["deposit"]),
            expected_channel_id=bytes(row["expected_channel_id"]),
            approve_nonce=int(row["approve_nonce"]) if row["approve_nonce"] is not None else None,
            approve_tx_hash=approve_tx_hash,
            open_nonce=int(row["open_nonce"]) if row["open_nonce"] is not None else None,
            open_tx_hash=open_tx_hash,
            tls_spki_sha256=bytes(raw_spki) if raw_spki is not None else None,
            status=str(row["status"]),
            created_at=int(row["created_at"]),
            updated_at=int(row["updated_at"]),
            confirmations=int(row["confirmations"]) if "confirmations" in keys and row["confirmations"] is not None else 0,
            opened_block=int(row["opened_block"]) if "opened_block" in keys and row["opened_block"] is not None else None,
            approval_phase=raw_phase,
            approve_tx_hashes=approve_tx_hashes,
            open_tx_hashes=open_tx_hashes,
        )

    def usable_tls_pin(
        self, channel: ChannelRecord, verifier: AttestationVerifier | None, allow_dev: bool
    ) -> bytes | None:
        """Return the TLS key to hold this channel's provider to, or None if it must be verified first.

        A verified key counts only under the same policy and for PIN_MAX_AGE_SEC. Unverified dev mode
        trusts a key on first use and keeps it.
        """
        if not allow_dev:
            return self.verified_tls_pin(channel.provider_url, channel.meter_addr, verifier)
        record = self.get_pinned_spki_record(channel.provider_url, channel.meter_addr)
        return record[0] if record is not None else channel.tls_spki_sha256

    def verified_tls_pin(
        self, provider_url: str, meter_addr: str, verifier: AttestationVerifier | None
    ) -> bytes | None:
        with self._lock:
            row = self._db.execute(
                "SELECT tls_spki_sha256, appraisal_mode, policy_hash, verified_at FROM provider_tls_pins "
                "WHERE provider_url = ? AND meter_addr = ?",
                (provider_url.rstrip("/"), to_checksum_address(meter_addr)),
            ).fetchone()
        if (
            row is None
            or row["appraisal_mode"] != "verified_dcap_v4"
            or row["policy_hash"] != attestation_policy_hash(verifier)
            or row["verified_at"] is None
            or not 0 <= int(time.time()) - int(row["verified_at"]) <= PIN_MAX_AGE_SEC  # Future: verify again.
        ):
            return None
        return bytes(row["tls_spki_sha256"])

    def enroll_provider_tls_pin(
        self,
        provider_url: str,
        *,
        expected_meter_addr: str | None = None,
        timeout: float = 15.0,
        nonce: bytes | None = None,
        cafile: str | None = None,
        attestation_verifier: AttestationVerifier | None = None,
        allow_unverified_dev_attestation: bool | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        """Verify HTTPS provider attestation and enroll (or cryptographically rotate) its TLS SPKI pin.

        - Enforces cryptographic attestation appraisal when `allow_unverified_dev_attestation=False`.
        - For M-22 authenticated pin rotation: if a pin already exists for `(provider_url, meter_addr)`
          and the provider presents a new TLS SPKI, updating the pin is ONLY permitted when an
          `attestation_verifier` is configured and cryptographically verifies a fresh hardware quote
          for the exact same `meter_address` and new TLS key.
        """
        verifier = attestation_verifier if attestation_verifier is not None else self.attestation_verifier
        allow_dev = (
            self.allow_unverified_dev_attestation
            if allow_unverified_dev_attestation is None
            else bool(allow_unverified_dev_attestation)
        )
        spki, report = verify_provider_tls_attestation(
            provider_url,
            expected_meter_addr=expected_meter_addr,
            timeout=timeout,
            nonce=nonce,
            cafile=cafile,
            attestation_verifier=verifier,
            allow_unverified_dev_attestation=allow_dev,
        )
        normalized_url = provider_url.rstrip("/")
        meter_key = (
            to_checksum_address(expected_meter_addr)
            if expected_meter_addr is not None
            else to_checksum_address(str(report["meter_address"]))
        )
        is_verified_dcap = (
            not allow_dev
            and verifier is not None
            and str(report.get("mode", "")).strip() != "dev-software"
            and _decode_quote_bytes(report.get("tdx_quote") or report.get("quote")) is not None
        )
        new_appraisal_mode = "verified_dcap_v4" if is_verified_dcap else "dev_unverified"
        if not allow_dev and new_appraisal_mode != "verified_dcap_v4":
            raise ValueError(
                "cryptographic attestation_verifier verification with hardware quote is required "
                "when allow_unverified_dev_attestation=False"
            )
        now = int(time.time())
        with self._lock:
            existing_pin: bytes | None = None
            existing_mode: str | None = None
            pin_row = self._db.execute(
                """
                SELECT tls_spki_sha256, appraisal_mode
                FROM provider_tls_pins
                WHERE provider_url = ? AND meter_addr = ?
                """,
                (normalized_url, meter_key),
            ).fetchone()
            if pin_row is not None and pin_row["tls_spki_sha256"] is not None:
                existing_pin = bytes(pin_row["tls_spki_sha256"])
                existing_mode = str(pin_row["appraisal_mode"])
            else:
                existing_pin = self._pinned_spki.get((normalized_url, meter_key))
                existing_mode = self._pinned_appraisal_mode.get((normalized_url, meter_key))
            if existing_pin is None:
                row = self._db.execute(
                    """
                    SELECT tls_spki_sha256
                    FROM channels
                    WHERE provider_url = ? AND meter_addr = ? AND closed = 0 AND tls_spki_sha256 IS NOT NULL
                    LIMIT 1
                    """,
                    (normalized_url, meter_key),
                ).fetchone()
                if row is not None and row["tls_spki_sha256"] is not None:
                    existing_pin = bytes(row["tls_spki_sha256"])
                    existing_mode = "legacy_unverified"

            pin_changed = existing_pin is not None and not secrets.compare_digest(existing_pin, spki)
            if pin_changed and new_appraisal_mode != "verified_dcap_v4":
                # M-22 / H-2: Authenticated pin rotation requires cryptographic quote verification
                # by a configured attestation_verifier for the exact same meter_address.
                raise ValueError(
                    "provider TLS SPKI changed; refusing pin rotation without cryptographic "
                    "attestation_verifier quote verification for the same meter_address"
                )

            effective_mode = new_appraisal_mode
            if not pin_changed and existing_mode == "verified_dcap_v4" and new_appraisal_mode != "verified_dcap_v4":
                effective_mode = "verified_dcap_v4"

            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """
                    INSERT INTO provider_tls_pins (
                        provider_url, meter_addr, tls_spki_sha256, appraisal_mode, updated_at,
                        policy_hash, verified_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(provider_url, meter_addr) DO UPDATE SET
                        tls_spki_sha256 = excluded.tls_spki_sha256,
                        appraisal_mode = excluded.appraisal_mode,
                        updated_at = excluded.updated_at,
                        policy_hash = COALESCE(excluded.policy_hash, policy_hash),
                        verified_at = COALESCE(excluded.verified_at, verified_at)
                    """,
                    (
                        normalized_url,
                        meter_key,
                        spki,
                        effective_mode,
                        now,
                        attestation_policy_hash(verifier) if is_verified_dcap else None,
                        now if is_verified_dcap else None,
                    ),
                )
                self._db.execute(
                    """
                    UPDATE channels
                    SET tls_spki_sha256 = ?
                    WHERE provider_url = ? AND meter_addr = ? AND closed = 0
                    """,
                    (spki, normalized_url, meter_key),
                )
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

            self._pinned_spki[(normalized_url, meter_key)] = spki
            self._pinned_appraisal_mode[(normalized_url, meter_key)] = effective_mode
        return spki, report

    def verify_provider_attestation(
        self,
        provider_url: str,
        *,
        expected_meter_addr: str | None = None,
        timeout: float = 15.0,
        nonce: bytes | None = None,
        cafile: str | None = None,
        attestation_verifier: AttestationVerifier | None = None,
        allow_unverified_dev_attestation: bool | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        """Alias for `enroll_provider_tls_pin`."""
        return self.enroll_provider_tls_pin(
            provider_url,
            expected_meter_addr=expected_meter_addr,
            timeout=timeout,
            nonce=nonce,
            cafile=cafile,
            attestation_verifier=attestation_verifier,
            allow_unverified_dev_attestation=allow_unverified_dev_attestation,
        )

    def get_pinned_spki_record(self, provider_url: str, meter_addr: str) -> tuple[bytes, str] | None:
        """Return `(tls_spki_sha256, appraisal_mode)` for `(provider_url, meter_addr)`, or None."""
        key = (provider_url.rstrip("/"), to_checksum_address(meter_addr))
        with self._lock:
            row = self._db.execute(
                """
                SELECT tls_spki_sha256, appraisal_mode
                FROM provider_tls_pins
                WHERE provider_url = ? AND meter_addr = ?
                """,
                key,
            ).fetchone()
            if row is not None and row["tls_spki_sha256"] is not None:
                spki = bytes(row["tls_spki_sha256"])
                mode = str(row["appraisal_mode"])
                self._pinned_spki[key] = spki
                self._pinned_appraisal_mode[key] = mode
                return spki, mode
            spki_mem = self._pinned_spki.get(key)
            if spki_mem is not None:
                return spki_mem, self._pinned_appraisal_mode.get(key, "legacy_unverified")
            return None

    def get_pin_appraisal_mode(self, provider_url: str, meter_addr: str) -> str | None:
        """Return persisted `appraisal_mode` for `(provider_url, meter_addr)`, or None."""
        rec = self.get_pinned_spki_record(provider_url, meter_addr)
        return rec[1] if rec is not None else None

    def get_pinned_spki(
        self,
        provider_url: str,
        meter_addr: str,
        *,
        require_verified: bool = False,
    ) -> bytes | None:
        rec = self.get_pinned_spki_record(provider_url, meter_addr)
        if rec is None:
            return None
        spki, mode = rec
        if require_verified and mode != "verified_dcap_v4":
            return None
        return spki

    def list_tls_pins(self) -> list[dict[str, Any]]:
        """Return all persisted provider TLS SPKI pins as non-secret dicts."""
        with self._lock:
            rows = self._db.execute(
                """
                SELECT provider_url, meter_addr, tls_spki_sha256, appraisal_mode, updated_at, verified_at
                FROM provider_tls_pins
                ORDER BY provider_url ASC, verified_at DESC, meter_addr ASC
                """
            ).fetchall()
            result: list[dict[str, Any]] = []
            seen: set[tuple[str, str]] = set()
            for row in rows:
                if row["tls_spki_sha256"] is None:
                    continue
                url = str(row["provider_url"]).rstrip("/")
                meter = to_checksum_address(str(row["meter_addr"]))
                seen.add((url, meter))
                result.append(
                    {
                        "provider_url": url,
                        "meter_addr": meter,
                        "tls_spki_sha256": "0x" + bytes(row["tls_spki_sha256"]).hex(),
                        "appraisal_mode": str(row["appraisal_mode"]),
                        "updated_at": int(row["updated_at"]),
                        "verified_at": None if row["verified_at"] is None else int(row["verified_at"]),
                    }
                )
            for (url, meter), spki in self._pinned_spki.items():
                key = (url.rstrip("/"), to_checksum_address(meter))
                if key in seen:
                    continue
                seen.add(key)
                result.append(
                    {
                        "provider_url": key[0],
                        "meter_addr": key[1],
                        "tls_spki_sha256": "0x" + spki.hex(),
                        "appraisal_mode": self._pinned_appraisal_mode.get(
                            (url, meter), "legacy_unverified"
                        ),
                        "updated_at": None,
                    }
                )
            return result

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
        auth_mode: int = AUTH_EOA_ONLY,
        tls_spki_sha256: bytes | str | None = None,
        opened_block: int | None = None,
    ) -> ChannelRecord:
        """Record an already-funded channel in the local SQLite ledger."""
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        salt_b = _normalize_bytes32(salt, "salt")
        reader_b = self.reader_public_key if reader_pk is None else _normalize_bytes32(reader_pk, "reader_pk")
        spki_b = (
            _normalize_bytes32(tls_spki_sha256, "tls_spki_sha256")
            if tls_spki_sha256 is not None
            else None
        )
        if opened_block is not None and (
            isinstance(opened_block, bool) or not isinstance(opened_block, int) or opened_block < 0
        ):
            raise ValueError("opened_block must be None or a non-negative integer")
        terms = ChannelTerms(
            provider=provider_addr,
            meter=meter_addr,
            reader=reader_b,
            deadline=deadline,
            rates=(int(rates[0]), int(rates[1]), int(rates[2]), int(rates[3])),
            auth_mode=auth_mode,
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
                        rate_reason, deposit, deadline, model, salt, closed, auth_mode,
                        tls_spki_sha256, opened_block
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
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
                        terms.auth_mode,
                        spki_b,
                        int(opened_block) if opened_block is not None else None,
                    ),
                )
                if spki_b is not None:
                    self._db.execute(
                        """
                        INSERT OR IGNORE INTO provider_tls_pins (
                            provider_url, meter_addr, tls_spki_sha256, appraisal_mode, updated_at
                        ) VALUES (?, ?, ?, 'legacy_unverified', ?)
                        """,
                        (provider_url.rstrip("/"), terms.meter, spki_b, int(time.time())),
                    )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            if spki_b is not None:
                key = (provider_url.rstrip("/"), terms.meter)
                if key not in self._pinned_spki:
                    self._pinned_spki[key] = spki_b
                    self._pinned_appraisal_mode[key] = "legacy_unverified"
        return self.get_channel(ch_id)

    @staticmethod
    def _bump_fee(value: int, bump_bps: int) -> int:
        if bump_bps <= 0:
            return value
        return (int(value) * (10_000 + int(bump_bps)) + 9_999) // 10_000

    def _build_tx_fee_params(
        self,
        w3: Web3,
        *,
        fee_bump_bps: int = 0,
        previous_tx_hash: str | None = None,
    ) -> dict[str, int]:
        """Build EIP-1559 fee parameters (`maxPriorityFeePerGas`, `maxFeePerGas`),
        falling back to legacy `gasPrice` only when `baseFeePerGas` is absent.

        When `fee_bump_bps > 0` (e.g. `2000` for +20% replacement), bumps both
        current network fees and any known previous transaction's fees by at least
        `fee_bump_bps` to prevent `replacement transaction underpriced`.
        """
        prev_tx: Any = None
        if previous_tx_hash is not None:
            get_tx = getattr(w3.eth, "get_transaction", None)
            if get_tx is not None:
                try:
                    prev_tx = get_tx(previous_tx_hash)
                except Exception:
                    prev_tx = None

        latest_block: Any = None
        try:
            latest_block = w3.eth.get_block("latest")
        except Exception:
            latest_block = None

        base_fee: Any = None
        if latest_block is not None:
            base_fee = (
                latest_block.get("baseFeePerGas")
                if isinstance(latest_block, Mapping)
                else getattr(latest_block, "baseFeePerGas", None)
            )

        if base_fee is not None:
            try:
                priority_fee = int(w3.eth.max_priority_fee)
            except Exception:
                priority_fee = 1_000_000_000  # 1 gwei fallback
            if priority_fee <= 0:
                priority_fee = 1_000_000_000
            max_fee = 2 * int(base_fee) + priority_fee

            if fee_bump_bps > 0:
                priority_fee = self._bump_fee(priority_fee, fee_bump_bps)
                max_fee = self._bump_fee(max_fee, fee_bump_bps)
                if prev_tx is not None:
                    prev_prio = (
                        prev_tx.get("maxPriorityFeePerGas")
                        if isinstance(prev_tx, Mapping)
                        else getattr(prev_tx, "maxPriorityFeePerGas", None)
                    )
                    prev_max = (
                        prev_tx.get("maxFeePerGas")
                        if isinstance(prev_tx, Mapping)
                        else getattr(prev_tx, "maxFeePerGas", None)
                    )
                    if prev_prio is not None:
                        priority_fee = max(priority_fee, self._bump_fee(int(prev_prio), fee_bump_bps))
                    if prev_max is not None:
                        max_fee = max(max_fee, self._bump_fee(int(prev_max), fee_bump_bps))

            max_fee = max(max_fee, priority_fee)
            return {
                "maxPriorityFeePerGas": priority_fee,
                "maxFeePerGas": max_fee,
            }

        # Legacy chain fallback (no baseFeePerGas).
        try:
            gas_price = int(w3.eth.gas_price)
        except Exception:
            return {}
        gas_price = max(1, self._bump_fee(gas_price, fee_bump_bps))
        if prev_tx is not None and fee_bump_bps > 0:
            prev_gp = (
                prev_tx.get("gasPrice")
                if isinstance(prev_tx, Mapping)
                else getattr(prev_tx, "gasPrice", None)
            )
            if prev_gp is not None:
                gas_price = max(gas_price, self._bump_fee(int(prev_gp), fee_bump_bps))
        return {"gasPrice": gas_price}

    def _build_and_sign_tx(
        self,
        w3: Web3,
        fn_call: Any,
        *,
        nonce: int,
        chain_id: int,
        fee_bump_bps: int = 0,
        previous_tx_hash: str | None = None,
    ) -> tuple[Any, str]:
        tx_params: dict[str, Any] = {
            "from": self.buyer_address,
            "nonce": nonce,
            "chainId": chain_id,
        }
        tx_params.update(
            self._build_tx_fee_params(
                w3,
                fee_bump_bps=fee_bump_bps,
                previous_tx_hash=previous_tx_hash,
            )
        )
        tx = fn_call.build_transaction(tx_params)
        check_tx_fee(tx, self.max_fee_per_gas_wei, self.max_tx_fee_wei)
        signed = w3.eth.account.sign_transaction(tx, private_key=self._evm_privkey_bytes)
        tx_hash_hex = "0x" + bytes(signed.hash).hex()
        return signed, tx_hash_hex

    def _send_and_wait_tx(
        self,
        w3: Web3,
        fn_call: Any,
        *,
        nonce: int,
        chain_id: int,
        tx_timeout: int,
        on_signed: Callable[[int, str], None] | None = None,
        initial_fee_bump_bps: int = 0,
        previous_tx_hash: str | None = None,
        max_replacements: int = 2,
    ) -> tuple[Any, str]:
        """Build, journal, send, and wait for a transaction with same-nonce +20% fee-bumped replacement."""
        bump_bps = int(initial_fee_bump_bps)
        prev_hash = previous_tx_hash
        candidate_hashes: list[str] = [previous_tx_hash] if previous_tx_hash is not None else []
        for attempt in range(max_replacements + 1):
            if attempt > 0:
                bump_bps = int(round(((10_000 + max(0, bump_bps)) * 1.20) - 10_000))
            signed, tx_hash_hex = self._build_and_sign_tx(
                w3,
                fn_call,
                nonce=nonce,
                chain_id=chain_id,
                fee_bump_bps=bump_bps,
                previous_tx_hash=prev_hash,
            )
            if tx_hash_hex not in candidate_hashes:
                candidate_hashes.append(tx_hash_hex)
            if on_signed is not None:
                on_signed(nonce, tx_hash_hex)
            try:
                tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
            except Exception as exc:
                msg = str(exc).lower()
                if "already known" in msg:
                    tx_hash = tx_hash_hex
                elif ("underpriced" in msg or "fee too low" in msg) and attempt < max_replacements:
                    prev_hash = tx_hash_hex
                    continue
                elif "nonce too low" in msg and candidate_hashes:
                    for cand_hash in reversed(candidate_hashes):
                        try:
                            existing_receipt = w3.eth.get_transaction_receipt(cand_hash)
                            return existing_receipt, cand_hash
                        except Exception:
                            continue
                    raise
                else:
                    raise

            try:
                receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=tx_timeout)
                return receipt, tx_hash_hex
            except TimeExhausted:
                if attempt < max_replacements:
                    prev_hash = tx_hash_hex
                    continue
                raise

        raise ChannelFundingError(f"failed to confirm transaction at nonce {nonce}")

    def _ensure_erc20_allowance(
        self,
        w3: Web3,
        token_contract: Any,
        *,
        spender: str,
        deposit: int,
        nonce: int,
        chain_id: int,
        tx_timeout: int,
        intent_id: str,
        initial_fee_bump_bps: int = 0,
        previous_tx_hash: str | None = None,
        resume_zero_reset: bool = False,
    ) -> tuple[int, bool, str | None]:
        """Ensure `allowance(buyer, spender) >= deposit`.

        Skips `approve` when existing allowance already covers `deposit`. If
        `0 < allowance < deposit` and a direct `approve(spender, deposit)`
        reverts (e.g. USDT-style tokens), resets allowance to `0` first
        (`approval_phase="zero_reset"`) and retries `approve(spender, deposit)`
        (`approval_phase="approve"`).

        Returns `(next_nonce, ok, last_tx_hash_hex)`.
        """
        current_allowance = int(
            token_contract.functions.allowance(self.buyer_address, spender).call()
        )
        if current_allowance >= int(deposit):
            self._update_open_intent(intent_id, status="approved")
            return nonce, True, None

        def _journal_approve_positive(used_nonce: int, tx_hex: str) -> None:
            self._update_open_intent(
                intent_id,
                status="approve_sent",
                approval_phase="approve",
                approve_nonce=used_nonce,
                approve_tx_hash=tx_hex,
            )

        def _journal_approve_zero_reset(used_nonce: int, tx_hex: str) -> None:
            self._update_open_intent(
                intent_id,
                status="approve_sent",
                approval_phase="zero_reset",
                approve_nonce=used_nonce,
                approve_tx_hash=tx_hex,
            )

        needs_zero_reset = bool(resume_zero_reset and current_allowance > 0)
        consumed_nonce = False
        last_tx_hex: str | None = None
        if not needs_zero_reset:
            try:
                approve_receipt, approve_tx_hex = self._send_and_wait_tx(
                    w3,
                    token_contract.functions.approve(spender, int(deposit)),
                    nonce=nonce,
                    chain_id=chain_id,
                    tx_timeout=tx_timeout,
                    on_signed=_journal_approve_positive,
                    initial_fee_bump_bps=initial_fee_bump_bps,
                    previous_tx_hash=previous_tx_hash,
                )
                consumed_nonce = True
                last_tx_hex = approve_tx_hex
                if int(approve_receipt.status) == 1:
                    # Re-read live allowance to guarantee a prior zero-reset tx did not
                    # satisfy nonce-too-low recovery without actually granting `deposit`.
                    post_allowance = int(
                        token_contract.functions.allowance(self.buyer_address, spender).call()
                    )
                    if post_allowance >= int(deposit):
                        self._update_open_intent(
                            intent_id, status="approved", approval_phase="approve"
                        )
                        return nonce + 1, True, approve_tx_hex
                    # Allowance is still insufficient (e.g. reset tx mined); retry positive approve.
                    retry_receipt, retry_tx_hex = self._send_and_wait_tx(
                        w3,
                        token_contract.functions.approve(spender, int(deposit)),
                        nonce=nonce + 1,
                        chain_id=chain_id,
                        tx_timeout=tx_timeout,
                        on_signed=_journal_approve_positive,
                    )
                    if int(retry_receipt.status) == 1:
                        final_allowance = int(
                            token_contract.functions.allowance(self.buyer_address, spender).call()
                        )
                        if final_allowance >= int(deposit):
                            self._update_open_intent(
                                intent_id, status="approved", approval_phase="approve"
                            )
                            return nonce + 2, True, retry_tx_hex
                    self._update_open_intent(intent_id, status="failed")
                    return nonce + 2, False, retry_tx_hex
                if current_allowance > 0:
                    needs_zero_reset = True
                else:
                    self._update_open_intent(intent_id, status="failed")
                    return nonce + 1, False, approve_tx_hex
            except Exception as exc:
                is_revert = isinstance(exc, ContractLogicError) or "revert" in str(exc).lower()
                if current_allowance > 0 and is_revert:
                    needs_zero_reset = True
                else:
                    raise

        if needs_zero_reset:
            reset_nonce = nonce + 1 if consumed_nonce else nonce
            reset_bump = initial_fee_bump_bps if (resume_zero_reset and not consumed_nonce) else 0
            reset_prev = previous_tx_hash if (resume_zero_reset and not consumed_nonce) else None
            reset_receipt, reset_tx_hex = self._send_and_wait_tx(
                w3,
                token_contract.functions.approve(spender, 0),
                nonce=reset_nonce,
                chain_id=chain_id,
                tx_timeout=tx_timeout,
                on_signed=_journal_approve_zero_reset,
                initial_fee_bump_bps=reset_bump,
                previous_tx_hash=reset_prev,
            )
            if int(reset_receipt.status) != 1:
                self._update_open_intent(intent_id, status="failed")
                return reset_nonce + 1, False, reset_tx_hex
            approve_receipt, approve_tx_hex = self._send_and_wait_tx(
                w3,
                token_contract.functions.approve(spender, int(deposit)),
                nonce=reset_nonce + 1,
                chain_id=chain_id,
                tx_timeout=tx_timeout,
                on_signed=_journal_approve_positive,
            )
            if int(approve_receipt.status) != 1:
                self._update_open_intent(intent_id, status="failed")
                return reset_nonce + 2, False, approve_tx_hex
            self._update_open_intent(intent_id, status="approved", approval_phase="approve")
            return reset_nonce + 2, True, approve_tx_hex

        return nonce, False, last_tx_hex

    def _update_open_intent(
        self,
        intent_id: str,
        *,
        status: str | None = None,
        approval_phase: str | None = None,
        approve_nonce: int | None = None,
        approve_tx_hash: str | None = None,
        open_nonce: int | None = None,
        open_tx_hash: str | None = None,
        opened_block: int | None = None,
    ) -> None:
        if approval_phase is not None and approval_phase not in ("none", "zero_reset", "approve"):
            raise ValueError(f"invalid approval_phase: {approval_phase!r}")
        now = int(time.time())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                sets = ["updated_at = ?"]
                params: list[Any] = [now]
                if status is not None:
                    sets.append("status = ?")
                    params.append(status)
                if approval_phase is not None:
                    sets.append("approval_phase = ?")
                    params.append(approval_phase)
                if approve_nonce is not None:
                    sets.append("approve_nonce = ?")
                    params.append(int(approve_nonce))
                if approve_tx_hash is not None or open_tx_hash is not None:
                    row = self._db.execute(
                        """
                        SELECT approve_tx_hash, approve_tx_hashes, open_tx_hash, open_tx_hashes
                        FROM channel_open_intents
                        WHERE intent_id = ?
                        """,
                        (intent_id,),
                    ).fetchone()
                    if approve_tx_hash is not None:
                        existing_approve = list(
                            self._parse_tx_hashes(
                                row["approve_tx_hashes"] if row is not None else None,
                                str(row["approve_tx_hash"])
                                if row is not None and row["approve_tx_hash"] is not None
                                else None,
                            )
                        )
                        if approve_tx_hash not in existing_approve:
                            existing_approve.append(approve_tx_hash)
                        sets.append("approve_tx_hash = ?")
                        params.append(approve_tx_hash)
                        sets.append("approve_tx_hashes = ?")
                        params.append(json.dumps(existing_approve, separators=(",", ":")))
                    if open_tx_hash is not None:
                        existing_open = list(
                            self._parse_tx_hashes(
                                row["open_tx_hashes"] if row is not None else None,
                                str(row["open_tx_hash"])
                                if row is not None and row["open_tx_hash"] is not None
                                else None,
                            )
                        )
                        if open_tx_hash not in existing_open:
                            existing_open.append(open_tx_hash)
                        sets.append("open_tx_hash = ?")
                        params.append(open_tx_hash)
                        sets.append("open_tx_hashes = ?")
                        params.append(json.dumps(existing_open, separators=(",", ":")))
                if open_nonce is not None:
                    sets.append("open_nonce = ?")
                    params.append(int(open_nonce))
                if opened_block is not None:
                    sets.append("opened_block = ?")
                    params.append(int(opened_block))
                params.append(intent_id)
                self._db.execute(
                    f"UPDATE channel_open_intents SET {', '.join(sets)} WHERE intent_id = ?",
                    params,
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def _check_onchain_channel_at_anchor(
        self,
        w3: Web3,
        intent: ChannelOpenIntent,
        *,
        anchor_num: int,
        anchor_hash: bytes,
    ) -> str:
        """Inspect `DeliveryChannel.state(expected_channel_id)` at `anchor_num` and verify anchor hash.

        Returns:
        - `"funded"`: active channel matching buyer, deposit, and immutable terms.
        - `"empty"`: `state.buyer == 0x0` (channel not funded at this confirmed anchor).
        - `"other"`: nonzero buyer but closed or mismatched buyer/deposit.
        """
        channel_contract = w3.eth.contract(address=intent.contract, abi=DELIVERY_CHANNEL_ABI)
        onchain = channel_contract.functions.state(intent.expected_channel_id).call(
            block_identifier=anchor_num
        )
        onchain_terms, buyer, deposited, _spent, closed = onchain
        recheck = w3.eth.get_block(anchor_num)
        if bytes(recheck["hash"]) != anchor_hash:
            raise RuntimeError(
                f"reorg detected: anchor block {anchor_num} hash changed during channel state check"
            )
        buyer_cs = to_checksum_address(buyer)
        if buyer_cs == "0x0000000000000000000000000000000000000000":
            return "empty"
        if buyer_cs != to_checksum_address(intent.buyer):
            return "other"
        if int(deposited) != intent.deposit or bool(closed):
            return "other"
        if (
            to_checksum_address(onchain_terms[0]) != intent.terms.provider
            or to_checksum_address(onchain_terms[1]) != intent.terms.meter
            or bytes(onchain_terms[2]) != intent.terms.reader
            or int(onchain_terms[3]) != intent.terms.deadline
            or tuple(int(r) for r in onchain_terms[4]) != intent.terms.rates
            or int(onchain_terms[5]) != intent.terms.auth_mode
        ):
            raise RuntimeError(
                f"on-chain terms mismatch for channel 0x{intent.expected_channel_id.hex()}"
            )
        return "funded"

    @staticmethod
    def _tx_in_mempool(w3: Web3, tx_hash: str) -> bool:
        """Return True if the node reports `tx_hash` as known/in-mempool, False otherwise."""
        get_tx = getattr(w3.eth, "get_transaction", None)
        if get_tx is None:
            return False
        try:
            return get_tx(tx_hash) is not None
        except TransactionNotFound:
            return False

    def _verify_onchain_channel_state(
        self,
        w3: Web3,
        intent: ChannelOpenIntent,
        *,
        confirmations: int = 0,
    ) -> bool:
        """Verify on-chain `state(channel)` at confirmed anchor depth and recheck anchor hash."""
        if confirmations < 0:
            raise ValueError("confirmations must be a non-negative integer")
        head = int(w3.eth.block_number)
        if head < confirmations:
            return False
        anchor_num = head - confirmations
        anchor = w3.eth.get_block(anchor_num)
        anchor_hash = bytes(anchor["hash"])
        return (
            self._check_onchain_channel_at_anchor(
                w3, intent, anchor_num=anchor_num, anchor_hash=anchor_hash
            )
            == "funded"
        )

    def _activate_open_intent(self, intent: ChannelOpenIntent) -> ChannelRecord:
        """Idempotently activate a verified channel from its durable open intent."""
        now = int(time.time())
        opened_block = int(intent.opened_block) if intent.opened_block is not None else None
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """
                    INSERT OR IGNORE INTO channels (
                        channel_id, chain_id, contract, provider_url, provider_addr,
                        meter_addr, reader_pk, rate_uncached, rate_cached, rate_visible,
                        rate_reason, deposit, deadline, model, salt, closed, auth_mode,
                        tls_spki_sha256, opened_block
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                    """,
                    (
                        intent.expected_channel_id,
                        intent.chain_id,
                        intent.contract,
                        intent.provider_url.rstrip("/"),
                        intent.terms.provider,
                        intent.terms.meter,
                        intent.terms.reader,
                        intent.terms.rates[0],
                        intent.terms.rates[1],
                        intent.terms.rates[2],
                        intent.terms.rates[3],
                        str(intent.deposit),
                        intent.terms.deadline,
                        intent.model,
                        intent.salt,
                        intent.terms.auth_mode,
                        intent.tls_spki_sha256,
                        opened_block,
                    ),
                )
                if opened_block is not None:
                    self._db.execute(
                        """
                        UPDATE channels
                        SET opened_block = ?
                        WHERE channel_id = ? AND opened_block IS NULL
                        """,
                        (opened_block, intent.expected_channel_id),
                    )
                self._db.execute(
                    """
                    UPDATE channel_open_intents
                    SET status = 'confirmed', updated_at = ?
                    WHERE intent_id = ?
                    """,
                    (now, intent.intent_id),
                )
                if intent.tls_spki_sha256 is not None:
                    self._db.execute(
                        """
                        INSERT OR IGNORE INTO provider_tls_pins (
                            provider_url, meter_addr, tls_spki_sha256, appraisal_mode, updated_at
                        ) VALUES (?, ?, ?, 'legacy_unverified', ?)
                        """,
                        (
                            intent.provider_url.rstrip("/"),
                            intent.terms.meter,
                            intent.tls_spki_sha256,
                            now,
                        ),
                    )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            if intent.tls_spki_sha256 is not None:
                key = (intent.provider_url.rstrip("/"), intent.terms.meter)
                if key not in self._pinned_spki:
                    self._pinned_spki[key] = intent.tls_spki_sha256
                    self._pinned_appraisal_mode[key] = "legacy_unverified"
        return self.get_channel(intent.expected_channel_id)

    def _wait_for_confirmations(
        self,
        w3: Web3,
        receipt_block: int,
        *,
        confirmations: int,
        timeout: int,
    ) -> bool:
        if confirmations <= 0:
            return True
        deadline = time.monotonic() + max(1, int(timeout))
        while True:
            if int(w3.eth.block_number) - receipt_block >= confirmations:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.25)

    def list_open_intents(self, *, status: str | None = None) -> list[ChannelOpenIntent]:
        """List persisted channel-open intents (optionally filtered by status)."""
        with self._lock:
            if status is None:
                rows = self._db.execute(
                    "SELECT * FROM channel_open_intents ORDER BY created_at ASC"
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM channel_open_intents WHERE status = ? ORDER BY created_at ASC",
                    (status,),
                ).fetchall()
        return [self._row_to_open_intent(row) for row in rows]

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
        auth_mode: int = AUTH_EOA_ONLY,
        confirmations: int = 0,
        tx_timeout: int = 120,
        intent_id: str | None = None,
        expected_chain_id: int | None = None,
        max_nonce: int | None = None,
    ) -> bytes:
        """Durably journal intent, pin provider TLS attestation, approve ERC-20 `deposit`,
        call `DeliveryChannel.open(...)`, verify confirmation depth + on-chain `state(channel)`,
        and activate the channel locally.

        Returns the 32-byte deterministic `channel_id`.
        """
        if len(rates) != 4:
            raise ValueError("rates must contain exactly 4 uint32 values")
        if deposit <= 0 or deposit >= (1 << 128):
            raise ValueError("deposit must be a positive uint128")
        if isinstance(confirmations, bool) or not isinstance(confirmations, int) or confirmations < 0:
            raise ValueError("confirmations must be a non-negative integer")
        if expected_chain_id is not None and (
            isinstance(expected_chain_id, bool) or not isinstance(expected_chain_id, int)
        ):
            raise ValueError("expected_chain_id must be an integer")

        parsed_url = urlsplit(provider_url.rstrip("/"))
        scheme = parsed_url.scheme.lower()
        tls_spki_sha256: bytes | None = None
        if scheme == "https":
            tls_spki_sha256, _ = self.enroll_provider_tls_pin(
                provider_url,
                expected_meter_addr=meter_addr,
                timeout=min(float(tx_timeout), 30.0),
            )
        elif scheme == "http":
            if not self.allow_insecure_http:
                raise ValueError(
                    "refusing to fund channel for plaintext HTTP provider URL; "
                    "use HTTPS with attestation pinning or set allow_insecure_http=True explicitly"
                )
        else:
            raise ValueError(f"unsupported provider URL scheme: {scheme!r}")

        w3 = Web3(_NodeConnection(rpc_or_w3)) if isinstance(rpc_or_w3, str) else rpc_or_w3
        contract_addr = to_checksum_address(contract_address)
        salt_b = secrets.token_bytes(32) if salt is None else _normalize_bytes32(salt, "salt")

        terms = ChannelTerms(
            provider=provider_addr,
            meter=meter_addr,
            reader=self.reader_public_key,
            deadline=int(deadline),
            rates=(int(rates[0]), int(rates[1]), int(rates[2]), int(rates[3])),
            auth_mode=auth_mode,
        )
        chain_id = int(w3.eth.chain_id)
        if expected_chain_id is not None and chain_id != int(expected_chain_id):
            raise ValueError(
                f"rpc_chain_id_mismatch: expected {int(expected_chain_id)}, got {chain_id}"
            )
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

        resolved_intent_id = intent_id or f"open-{ch_id.hex()[:16]}-{secrets.token_hex(6)}"
        now = int(time.time())
        terms_json = json.dumps(terms_to_dict(terms), sort_keys=True, separators=(",", ":"))

        # Persist durable channel-open intent BEFORE broadcasting any transaction.
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """
                    INSERT INTO channel_open_intents (
                        intent_id, chain_id, contract, token_address, provider_url, model,
                        buyer, salt, terms_json, deposit, expected_channel_id,
                        approve_nonce, approve_tx_hash, approval_phase, approve_tx_hashes,
                        open_nonce, open_tx_hash, open_tx_hashes,
                        tls_spki_sha256, confirmations, opened_block, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'none', '[]', NULL, NULL, '[]', ?, ?, NULL, 'pending', ?, ?)
                    """,
                    (
                        resolved_intent_id,
                        chain_id,
                        contract_addr,
                        resolved_token,
                        provider_url.rstrip("/"),
                        model,
                        self.buyer_address,
                        salt_b,
                        terms_json,
                        str(int(deposit)),
                        ch_id,
                        tls_spki_sha256,
                        int(confirmations),
                        now,
                        now,
                    ),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

        # Release self._lock during all network RPC / tx broadcast / receipt waits so
        # concurrent /v1/chat/completions requests never freeze while a channel tx mines.
        resume_in_flight = False
        open_block_num: int | None = None
        with self._tx_lock:
            # Re-read intent after acquiring _tx_lock in case background `resume_open_intents`
            # already completed or advanced it before we entered the critical section.
            with self._lock:
                cur_intent_row = self._db.execute(
                    "SELECT status, open_tx_hash, open_tx_hashes, opened_block "
                    "FROM channel_open_intents WHERE intent_id = ?",
                    (resolved_intent_id,),
                ).fetchone()
            if cur_intent_row is not None:
                cur_status = str(cur_intent_row["status"])
                cur_open_tx_hash = cur_intent_row["open_tx_hash"]
                cur_open_tx_hashes_raw = cur_intent_row["open_tx_hashes"]
                cur_open_tx_hashes = (
                    json.loads(cur_open_tx_hashes_raw)
                    if isinstance(cur_open_tx_hashes_raw, str) and cur_open_tx_hashes_raw
                    else []
                )
                if cur_status in ("confirmed", "active"):
                    return ch_id
                if cur_status in ("failed", "abandoned"):
                    raise RuntimeError(
                        f"channel open intent {resolved_intent_id} already {cur_status}"
                    )
                if (
                    cur_status == "open_sent"
                    or bool(cur_open_tx_hash)
                    or bool(cur_open_tx_hashes)
                ):
                    if cur_intent_row["opened_block"] is not None:
                        open_block_num = int(cur_intent_row["opened_block"])
                    else:
                        resume_in_flight = True

            if not resume_in_flight and open_block_num is None:
                nonce = int(w3.eth.get_transaction_count(self.buyer_address, "pending"))
                if max_nonce is not None and nonce > max_nonce:
                    # `max_nonce` belongs to an earlier open that looked unsent. It has been used
                    # since, possibly by that open, so opening now could deposit twice.
                    self._update_open_intent(resolved_intent_id, status="abandoned")
                    raise ChannelFundingError(
                        f"an earlier channel open at nonce {max_nonce} may have been mined; "
                        "retry to check it before depositing again"
                    )

                # 1. Check ERC-20 allowance; skip approve if already >= deposit.
                open_nonce, approve_ok, approve_tx_hex = self._ensure_erc20_allowance(
                    w3,
                    token_contract,
                    spender=contract_addr,
                    deposit=int(deposit),
                    nonce=nonce,
                    chain_id=chain_id,
                    tx_timeout=tx_timeout,
                    intent_id=resolved_intent_id,
                )
                if not approve_ok:
                    raise ChannelFundingError(f"on-chain approve transaction reverted: {approve_tx_hex}")

                # 2. Sign, journal BEFORE broadcast, send & wait for open tx (EIP-1559 + replacement).
                def _journal_open(used_nonce: int, tx_hex: str) -> None:
                    self._update_open_intent(
                        resolved_intent_id,
                        status="open_sent",
                        open_nonce=used_nonce,
                        open_tx_hash=tx_hex,
                    )

                open_receipt, open_tx_hex = self._send_and_wait_tx(
                    w3,
                    channel_contract.functions.open(salt_b, terms.as_tuple(), int(deposit)),
                    nonce=open_nonce,
                    chain_id=chain_id,
                    tx_timeout=tx_timeout,
                    on_signed=_journal_open,
                )
                if int(open_receipt.status) != 1:
                    self._update_open_intent(resolved_intent_id, status="failed")
                    raise ChannelFundingError(f"on-chain open transaction reverted: {open_tx_hex}")
                open_block_num = (
                    int(open_receipt["blockNumber"])
                    if isinstance(open_receipt, Mapping)
                    else int(open_receipt.blockNumber)
                )
                self._update_open_intent(resolved_intent_id, opened_block=open_block_num)

        if resume_in_flight:
            self.resume_open_intents(
                w3,
                expected_chain_id=chain_id,
                confirmations=confirmations,
                tx_timeout=tx_timeout,
                wait_for_confirmations=True,
            )
            intent = self._get_open_intent(resolved_intent_id)
            if intent.status in ("confirmed", "active"):
                return ch_id
            if intent.status == "open_sent" and intent.opened_block is None and intent.open_tx_hash:
                w3.eth.wait_for_transaction_receipt(intent.open_tx_hash, timeout=tx_timeout)
                self.resume_open_intents(
                    w3,
                    expected_chain_id=chain_id,
                    confirmations=confirmations,
                    tx_timeout=tx_timeout,
                    wait_for_confirmations=True,
                )
                intent = self._get_open_intent(resolved_intent_id)
                if intent.status in ("confirmed", "active"):
                    return ch_id
            if intent.status == "failed":
                raise ChannelFundingError(
                    f"on-chain open transaction failed for channel 0x{ch_id.hex()}"
                )
            if intent.status == "abandoned":
                raise ChannelFundingError(f"channel open intent {resolved_intent_id} was abandoned")
            raise ChannelFundingError(
                f"in-flight open intent {resolved_intent_id} for channel 0x{ch_id.hex()} "
                f"did not confirm (status={intent.status!r}); intent remains journaled for resume_open_intents()"
            )

        assert open_block_num is not None
        # 3. Activate channel ONLY after confirmation depth + on-chain state(channel) verification.
        if not self._wait_for_confirmations(
            w3,
            open_block_num,
            confirmations=confirmations,
            timeout=tx_timeout,
        ):
            raise ChannelFundingError(
                f"timed out waiting for {confirmations} confirmations for channel 0x{ch_id.hex()}; "
                "intent remains journaled for resume_open_intents()"
            )

        intent = self._get_open_intent(resolved_intent_id)
        if intent.status in ("confirmed", "active"):
            return ch_id
        if not self._verify_onchain_channel_state(w3, intent, confirmations=confirmations):
            raise ChannelFundingError(
                f"on-chain state verification failed for channel 0x{ch_id.hex()} at depth {confirmations}"
            )
        self._activate_open_intent(intent)
        return ch_id

    def _get_open_intent(self, intent_id: str) -> ChannelOpenIntent:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM channel_open_intents WHERE intent_id = ?", (intent_id,)
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown channel open intent {intent_id!r}")
        return self._row_to_open_intent(row)

    @staticmethod
    def _candidate_tx_hashes(
        tx_hashes: Sequence[str],
        fallback_hash: str | None,
    ) -> tuple[str, ...]:
        seen: list[str] = []
        for h in tx_hashes:
            if h and h not in seen:
                seen.append(h)
        if fallback_hash is not None and fallback_hash and fallback_hash not in seen:
            seen.append(fallback_hash)
        return tuple(seen)

    @staticmethod
    def _find_candidate_receipt(
        w3: Web3,
        tx_hashes: Sequence[str],
    ) -> tuple[Any | None, str | None]:
        """Search all candidate tx hashes for a mined receipt, preferring any succeeded receipt."""
        reverted: tuple[Any, str] | None = None
        for tx_hash in reversed(tx_hashes):
            try:
                receipt = w3.eth.get_transaction_receipt(tx_hash)
            except TransactionNotFound:
                continue
            if int(receipt.status) == 1:
                return receipt, tx_hash
            if reverted is None:
                reverted = (receipt, tx_hash)
        if reverted is not None:
            return reverted
        return None, None

    def resume_open_intents(
        self,
        rpc_or_w3: Web3 | str,
        *,
        expected_chain_id: int | None = None,
        confirmations: int | None = None,
        tx_timeout: int = 120,
        wait_for_confirmations: bool = False,
        rebroadcast_unseen: bool = False,
        track_only: bool = False,
    ) -> dict[str, int]:
        """Resume unfinished `channel_open_intents` for the RPC's chain ID.

        - Verifies `int(w3.eth.chain_id) == int(expected_chain_id)` when `expected_chain_id`
          is supplied, raising `ValueError("rpc_chain_id_mismatch")` on mismatch.
        - Uses each intent's persisted `confirmations` depth (or `max(intent.confirmations, confirmations)`
          when `confirmations` is explicitly supplied).
        - Acquires `self._tx_lock` per intent, then rereads the intent row from SQLite and
          checks anchored on-chain channel state before acting, skipping cleanly if another
          worker already completed, failed, or abandoned it.
        - Checks receipts and mempool presence across ALL candidate tx hashes
          (`open_tx_hashes` / `approve_tx_hashes`) rather than only the latest hash.
        - ALWAYS reads live on-chain `allowance(buyer, contract)` before deciding whether
          approval is complete or before abandoning an approval intent: never abandons when
          `allowance >= deposit`, and never treats `approve(0)` as sufficient when
          `allowance < deposit` (resumes positive approval instead).
        - Before abandoning any intent, ALWAYS inspects `DeliveryChannel.state(expected_channel_id)`
          at the confirmed anchor; if the channel is funded on-chain (e.g. via a same-nonce
          replacement tx), promotes it to active instead of abandoning.
        - Marks intents `'abandoned'` ONLY when `state(expected_channel_id).buyer == 0x0` at the
          confirmed anchor AND either `confirmed_nonce > tx_nonce` (read at confirmation depth, NOT
          `latest`) or `confirmed_timestamp >= deadline`.
        - If a crash occurred after journaling `open_tx_hash`/`approve_tx_hash` before broadcast
          (tx absent from node/mempool and `latest_nonce == recorded_nonce`), marks `'needs_rebroadcast'`
          (or cleanly re-broadcasts with the exact same salt/terms/deposit when `rebroadcast_unseen=True`).
        - Never mints a duplicate random salt when an intent is already journaled.
        - With `track_only=True`, never sends a transaction: only opens that were already
          broadcast are followed to completion, so an abandoned attempt cannot lock new funds.
        """
        if confirmations is not None and (
            isinstance(confirmations, bool) or not isinstance(confirmations, int) or confirmations < 0
        ):
            raise ValueError("confirmations must be None or a non-negative integer")
        w3 = Web3(_NodeConnection(rpc_or_w3)) if isinstance(rpc_or_w3, str) else rpc_or_w3
        rpc_chain_id = int(w3.eth.chain_id)
        if expected_chain_id is not None:
            if isinstance(expected_chain_id, bool) or not isinstance(expected_chain_id, int):
                raise ValueError("expected_chain_id must be an integer")
            if rpc_chain_id != int(expected_chain_id):
                raise ValueError(
                    f"rpc_chain_id_mismatch: expected {int(expected_chain_id)}, got {rpc_chain_id}"
                )

        with self._lock:
            rows = self._db.execute(
                """
                SELECT intent_id FROM channel_open_intents
                WHERE chain_id = ? AND status NOT IN ('confirmed', 'failed', 'abandoned')
                ORDER BY created_at ASC
                """,
                (rpc_chain_id,),
            ).fetchall()
        intent_ids = [str(r["intent_id"]) for r in rows]

        confirmed_count = 0
        pending_count = 0
        failed_count = 0
        abandoned_count = 0
        needs_rebroadcast_count = 0
        if not intent_ids:
            return {
                "confirmed": 0,
                "pending": 0,
                "failed": 0,
                "abandoned": 0,
                "needs_rebroadcast": 0,
            }

        for intent_id in intent_ids:
            wait_open_receipt_block: int | None = None
            wait_effective_confs: int = 0

            # Acquire self._tx_lock FIRST, then reread intent & anchored on-chain state
            # so concurrent open_channel / resume_open_intents workers never act on stale rows.
            with self._tx_lock:
                try:
                    intent = self._get_open_intent(intent_id)
                except KeyError:
                    continue
                if intent.status in ("confirmed", "failed", "abandoned"):
                    continue

                effective_confs = (
                    intent.confirmations
                    if confirmations is None
                    else max(intent.confirmations, confirmations)
                )
                head = int(w3.eth.block_number)
                if head < effective_confs:
                    pending_count += 1
                    continue
                anchor_num = head - effective_confs
                anchor = w3.eth.get_block(anchor_num)
                anchor_hash = bytes(anchor["hash"])
                confirmed_timestamp = min(int(anchor["timestamp"]), int(time.time()))  # Never the node's alone.
                confirmed_nonce = int(w3.eth.get_transaction_count(self.buyer_address, anchor_num))
                latest_nonce = int(w3.eth.get_transaction_count(self.buyer_address, "latest"))

                # 1. ALWAYS check on-chain DeliveryChannel.state(expected_channel_id) at confirmed anchor.
                #    If funded (e.g. via original tx or same-nonce replacement), activate immediately!
                anchor_state = self._check_onchain_channel_at_anchor(
                    w3, intent, anchor_num=anchor_num, anchor_hash=anchor_hash
                )
                if anchor_state == "funded":
                    self._activate_open_intent(intent)
                    confirmed_count += 1
                    continue
                if anchor_state == "other":
                    # Mined, then closed after its deadline before this wallet adopted it. No voucher
                    # was ever signed for it, and the full deposit is refundable through `credit`.
                    self._update_open_intent(intent.intent_id, status="abandoned")
                    abandoned_count += 1
                    continue

                if track_only and not self._candidate_tx_hashes(
                    intent.open_tx_hashes, intent.open_tx_hash
                ):
                    pending_count += 1
                    continue

                channel_contract = w3.eth.contract(address=intent.contract, abi=DELIVERY_CHANNEL_ABI)
                token_contract = w3.eth.contract(address=intent.token_address, abi=ERC20_ABI)
                rebroadcast_now = False
                rebroadcast_kind: str | None = None

                # 2. If `open` was journaled, check receipts across ALL candidate open tx hashes.
                open_candidates = self._candidate_tx_hashes(
                    intent.open_tx_hashes, intent.open_tx_hash
                )
                if open_candidates:
                    receipt, _ = self._find_candidate_receipt(w3, open_candidates)
                    if receipt is None:
                        can_abandon = anchor_state == "empty" and (
                            (intent.open_nonce is not None and confirmed_nonce > intent.open_nonce)
                            or confirmed_timestamp >= intent.terms.deadline
                        )
                        if can_abandon:
                            self._update_open_intent(intent.intent_id, status="abandoned")
                            abandoned_count += 1
                            continue
                        any_open_in_mempool = any(
                            self._tx_in_mempool(w3, h) for h in open_candidates
                        )
                        if (
                            not any_open_in_mempool
                            and intent.open_nonce is not None
                            and latest_nonce == intent.open_nonce
                        ):
                            if rebroadcast_unseen:
                                rebroadcast_now = True
                                rebroadcast_kind = "open"
                            else:
                                if intent.status != "needs_rebroadcast":
                                    self._update_open_intent(
                                        intent.intent_id, status="needs_rebroadcast"
                                    )
                                needs_rebroadcast_count += 1
                                continue
                        else:
                            if intent.status == "needs_rebroadcast":
                                self._update_open_intent(intent.intent_id, status="open_sent")
                            pending_count += 1
                            continue
                    if not rebroadcast_now:
                        assert receipt is not None
                        if int(receipt.status) != 1:
                            self._update_open_intent(intent.intent_id, status="failed")
                            failed_count += 1
                            continue
                        receipt_block = int(receipt["blockNumber"])
                        # Also clears `needs_rebroadcast`: this open is mined and its nonce is used.
                        self._update_open_intent(
                            intent.intent_id, status="open_sent", opened_block=receipt_block
                        )
                        wait_open_receipt_block = receipt_block
                        wait_effective_confs = effective_confs

                # 3. If `approve` was journaled (without open_tx_hash), check live allowance +
                #    receipts across ALL candidate approval tx hashes before marking approved or abandoning.
                if (
                    wait_open_receipt_block is None
                    and not rebroadcast_now
                    and not open_candidates
                    and intent.status in ("approve_sent", "needs_rebroadcast")
                ):
                    approve_candidates = self._candidate_tx_hashes(
                        intent.approve_tx_hashes, intent.approve_tx_hash
                    )
                    if approve_candidates:
                        live_allowance = int(
                            token_contract.functions.allowance(
                                self.buyer_address, intent.contract
                            ).call()
                        )
                        if live_allowance >= intent.deposit:
                            # Live on-chain allowance already covers deposit (e.g. an earlier
                            # candidate mined even if a replacement hash was never broadcast).
                            self._update_open_intent(
                                intent.intent_id,
                                status="approved",
                                approval_phase="approve",
                            )
                            intent = self._get_open_intent(intent.intent_id)
                        else:
                            approve_receipt, _ = self._find_candidate_receipt(w3, approve_candidates)
                            any_approve_in_mempool = any(
                                self._tx_in_mempool(w3, h) for h in approve_candidates
                            )
                            nonce_not_mined_yet = (
                                intent.approve_nonce is not None
                                and latest_nonce <= intent.approve_nonce
                            )
                            if nonce_not_mined_yet:
                                if (
                                    confirmed_timestamp >= intent.terms.deadline
                                    and anchor_state == "empty"
                                ):
                                    self._update_open_intent(intent.intent_id, status="abandoned")
                                    abandoned_count += 1
                                    continue
                                if (
                                    not any_approve_in_mempool
                                    and intent.approve_nonce is not None
                                    and latest_nonce == intent.approve_nonce
                                ):
                                    if rebroadcast_unseen:
                                        rebroadcast_now = True
                                        rebroadcast_kind = "approve"
                                    else:
                                        if intent.status != "needs_rebroadcast":
                                            self._update_open_intent(
                                                intent.intent_id, status="needs_rebroadcast"
                                            )
                                        needs_rebroadcast_count += 1
                                        continue
                                else:
                                    pending_count += 1
                                    continue
                            elif approve_receipt is not None:
                                if int(approve_receipt.status) == 1:
                                    # Receipt succeeded (e.g. approve(0) zero_reset) but live
                                    # allowance < deposit: NEVER treat as approved; fall through
                                    # to Step 4 to resume positive approve(spender, deposit).
                                    pass
                                else:
                                    if intent.approval_phase == "zero_reset" or live_allowance == 0:
                                        self._update_open_intent(intent.intent_id, status="failed")
                                        failed_count += 1
                                        continue
                                    # Direct approve reverted with live_allowance > 0 (USDT-style):
                                    # fall through to Step 4 so _ensure_erc20_allowance performs zero-reset.
                            else:
                                if (
                                    confirmed_timestamp >= intent.terms.deadline
                                    and anchor_state == "empty"
                                ):
                                    self._update_open_intent(intent.intent_id, status="abandoned")
                                    abandoned_count += 1
                                    continue
                                if (
                                    intent.approval_phase == "zero_reset"
                                    and live_allowance == 0
                                    and anchor_state == "empty"
                                    and intent.approve_nonce is not None
                                    and confirmed_nonce > intent.approve_nonce
                                ):
                                    # Zero-reset nonce was consumed and allowance is now 0:
                                    # fall through to Step 4 to submit positive approval.
                                    pass
                                else:
                                    can_abandon = anchor_state == "empty" and (
                                        (
                                            intent.approve_nonce is not None
                                            and confirmed_nonce > intent.approve_nonce
                                        )
                                        or confirmed_timestamp >= intent.terms.deadline
                                    )
                                    if can_abandon:
                                        self._update_open_intent(
                                            intent.intent_id, status="abandoned"
                                        )
                                        abandoned_count += 1
                                        continue
                                    pending_count += 1
                                    continue

                # 4. Pending, approved, resumed approval, or clean re-broadcast of unseen
                #    pre-broadcast crash: abandon if past confirmed deadline and unfunded,
                #    else complete with exact same salt/terms/deposit.
                if wait_open_receipt_block is None:
                    if confirmed_timestamp >= intent.terms.deadline and anchor_state == "empty":
                        self._update_open_intent(intent.intent_id, status="abandoned")
                        abandoned_count += 1
                        continue

                    if rebroadcast_kind == "open" and intent.open_nonce is not None:
                        nonce = int(intent.open_nonce)
                    elif rebroadcast_kind == "approve" and intent.approve_nonce is not None:
                        nonce = int(intent.approve_nonce)
                    else:
                        nonce = int(w3.eth.get_transaction_count(self.buyer_address, "pending"))

                    if rebroadcast_kind != "open":
                        approve_bump = 2000 if rebroadcast_kind == "approve" else 0
                        nonce, approve_ok, _ = self._ensure_erc20_allowance(
                            w3,
                            token_contract,
                            spender=intent.contract,
                            deposit=intent.deposit,
                            nonce=nonce,
                            chain_id=rpc_chain_id,
                            tx_timeout=tx_timeout,
                            intent_id=intent.intent_id,
                            initial_fee_bump_bps=approve_bump,
                            previous_tx_hash=(
                                intent.approve_tx_hash if rebroadcast_kind == "approve" else None
                            ),
                            resume_zero_reset=(intent.approval_phase == "zero_reset"),
                        )
                        if not approve_ok:
                            failed_count += 1
                            continue

                    open_bump = 2000 if rebroadcast_kind == "open" else 0

                    def _journal_resume_open(
                        used_nonce: int, tx_hex: str, _intent_id: str = intent.intent_id
                    ) -> None:
                        self._update_open_intent(
                            _intent_id,
                            status="open_sent",
                            open_nonce=used_nonce,
                            open_tx_hash=tx_hex,
                        )

                    open_receipt, _ = self._send_and_wait_tx(
                        w3,
                        channel_contract.functions.open(
                            intent.salt, intent.terms.as_tuple(), intent.deposit
                        ),
                        nonce=nonce,
                        chain_id=rpc_chain_id,
                        tx_timeout=tx_timeout,
                        on_signed=_journal_resume_open,
                        initial_fee_bump_bps=open_bump,
                        previous_tx_hash=(
                            intent.open_tx_hash if rebroadcast_kind == "open" else None
                        ),
                    )
                    if int(open_receipt.status) != 1:
                        self._update_open_intent(intent.intent_id, status="failed")
                        failed_count += 1
                        continue

                    wait_open_receipt_block = int(open_receipt["blockNumber"])
                    wait_effective_confs = effective_confs
                    self._update_open_intent(intent.intent_id, opened_block=wait_open_receipt_block)

            if wait_open_receipt_block is not None:
                if int(w3.eth.block_number) - wait_open_receipt_block < wait_effective_confs:
                    if not wait_for_confirmations or not self._wait_for_confirmations(
                        w3,
                        wait_open_receipt_block,
                        confirmations=wait_effective_confs,
                        timeout=tx_timeout,
                    ):
                        pending_count += 1
                        continue
                refreshed = self._get_open_intent(intent_id)
                if refreshed.status == "confirmed":
                    confirmed_count += 1
                    continue
                if self._verify_onchain_channel_state(
                    w3, refreshed, confirmations=wait_effective_confs
                ):
                    self._activate_open_intent(refreshed)
                    confirmed_count += 1
                else:
                    pending_count += 1

        return {
            "confirmed": confirmed_count,
            "pending": pending_count,
            "failed": failed_count,
            "abandoned": abandoned_count,
            "needs_rebroadcast": needs_rebroadcast_count,
        }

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
        # Keep the FULL ceiling reserved for 'pending', 'delivered', and 'settled_pending_amount'
        # vouchers until canonical on-chain settlement with confirmed Delivered amount ('settled')
        # or confirmed unpaid expiry ('expired').
        rows = self._db.execute(
            """
            SELECT status, ceiling, actual_charge
            FROM vouchers
            WHERE channel_id = ? AND status IN ('pending', 'delivered', 'settled_pending_amount', 'settled')
            """,
            (ch_id,),
        ).fetchall()
        total = 0
        for row in rows:
            if (
                row["status"] in ("pending", "delivered", "settled_pending_amount")
                or row["actual_charge"] is None
            ):
                total += int(row["ceiling"])
            else:
                total += int(row["actual_charge"])
        return total

    def outstanding_ceiling(self, channel_id: bytes | str) -> int:
        """Return total ceiling currently reserved by unsettled/pending-amount vouchers."""
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        with self._lock:
            rows = self._db.execute(
                """
                SELECT ceiling
                FROM vouchers
                WHERE channel_id = ? AND status IN ('pending', 'delivered', 'settled_pending_amount')
                """,
                (ch_id,),
            ).fetchall()
            return sum(int(row["ceiling"]) for row in rows)

    @staticmethod
    def _ensure_synthetic_approvals_table_unlocked(db: sqlite3.Connection) -> None:
        # The marker lives on the voucher, independent of the approval row.
        # NULL is legacy, an empty blob requires approval, and 32 bytes pin the
        # first accepted statement. Only the opt-in transaction adds this column.
        columns = {row["name"] for row in db.execute("PRAGMA table_info(vouchers)")}
        if "synthetic_statement_hash" not in columns:
            db.execute("ALTER TABLE vouchers ADD COLUMN synthetic_statement_hash BLOB")
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS synthetic_approvals (
                channel_id BLOB NOT NULL,
                job_id BLOB NOT NULL,
                approval BLOB NOT NULL,
                PRIMARY KEY (channel_id, job_id),
                FOREIGN KEY (channel_id) REFERENCES channels(channel_id)
            )
            """
        )

    @staticmethod
    def _synthetic_approvals_table_exists_unlocked(db: sqlite3.Connection) -> bool:
        row = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'synthetic_approvals'"
        ).fetchone()
        return row is not None

    def _approval_from_retained_rows(
        self,
        channel: ChannelRecord,
        voucher_row: sqlite3.Row,
        approval_blob: bytes,
    ) -> BuyerExecutionApproval:
        """Rebind persisted synthetic inputs to the wallet's retained signed voucher."""
        from .execution_approval import SyntheticApproval

        try:
            approval = SyntheticApproval.from_bytes(approval_blob)
            voucher = JobVoucher(
                channel=bytes(voucher_row["channel_id"]),
                job=bytes(voucher_row["job_id"]),
                ceiling=int(voucher_row["ceiling"]),
                valid_until=int(voucher_row["valid_until"]),
            )
            status = str(voucher_row["status"])
            if status not in {"pending", "delivered", "settled_pending_amount", "settled", "expired"}:
                raise ValueError("retained approval has an invalid voucher status")
            actual_charge = voucher_row["actual_charge"]
            if status == "settled" and (
                actual_charge is None
                or not bool(int(voucher_row["amount_verified"]))
                or int(actual_charge) > voucher.ceiling
            ):
                raise ValueError("settled voucher amount is not verified")
            marker = voucher_row["synthetic_statement_hash"]
            if not isinstance(marker, bytes) or len(marker) not in (0, 32):
                raise ValueError("invalid synthetic voucher marker")
            if status == "delivered" and not marker:
                raise ValueError("delivered synthetic voucher is missing its statement hash")
            verified = approval.as_approval(
                channel=channel,
                voucher=voucher,
                voucher_signature=bytes(voucher_row["voucher_sig"]),
                buyer_address=self.buyer_address,
                reader_private_key=self.reader_sk,
            )
            return replace(verified, first_statement_hash=marker or None)
        except Exception as exc:
            raise ValueError("retained synthetic approval is invalid") from exc

    def get_synthetic_approval(
        self, channel_id: bytes | str, job_id: bytes | str
    ) -> BuyerExecutionApproval:
        """Return a wallet-bound approval for a previously authorized synthetic job."""
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        jb_id = _normalize_bytes32(job_id, "job_id")
        with self._lock:
            if not self._synthetic_approvals_table_exists_unlocked(self._db):
                raise ValueError("no retained synthetic approval exists for this job")
            voucher_row = self._db.execute(
                "SELECT * FROM vouchers WHERE channel_id = ? AND job_id = ?",
                (ch_id, jb_id),
            ).fetchone()
            approval_row = self._db.execute(
                "SELECT approval FROM synthetic_approvals WHERE channel_id = ? AND job_id = ?",
                (ch_id, jb_id),
            ).fetchone()
            channel_row = self._db.execute(
                "SELECT * FROM channels WHERE channel_id = ?", (ch_id,)
            ).fetchone()
        if voucher_row is None or approval_row is None or channel_row is None:
            raise ValueError("retained synthetic approval state is incomplete")
        return self._approval_from_retained_rows(
            self._row_to_channel(channel_row), voucher_row, approval_row["approval"]
        )

    def list_synthetic_jobs(self, channel_id: bytes | str) -> list[bytes]:
        """List retained synthetic job IDs without creating the opt-in table."""
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        with self._lock:
            columns = {row["name"] for row in self._db.execute("PRAGMA table_info(vouchers)")}
            if "synthetic_statement_hash" not in columns:
                if self._synthetic_approvals_table_exists_unlocked(self._db):
                    raise ValueError("synthetic approval index has no voucher markers")
                return []
            rows = self._db.execute(
                "SELECT job_id FROM vouchers WHERE channel_id = ? "
                "AND synthetic_statement_hash IS NOT NULL ORDER BY job_id",
                (ch_id,),
            ).fetchall()
        jobs = [bytes(row["job_id"]) for row in rows]
        if any(len(job) != 32 or job == _ZERO_BYTES32 for job in jobs):
            raise ValueError("retained synthetic job index is corrupt")
        return jobs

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

    def voucher_counts_by_status(self, channel_id: bytes | str | None = None) -> dict[str, int]:
        """Return voucher counts grouped by status (optionally scoped to `channel_id`)."""
        with self._lock:
            if channel_id is not None:
                ch_id = _normalize_bytes32(channel_id, "channel_id")
                rows = self._db.execute(
                    "SELECT status, COUNT(*) AS cnt FROM vouchers WHERE channel_id = ? GROUP BY status",
                    (ch_id,),
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT status, COUNT(*) AS cnt FROM vouchers GROUP BY status"
                ).fetchall()
        return {str(row["status"]): int(row["cnt"]) for row in rows}

    def close_channel(
        self,
        rpc_or_w3: Web3 | str,
        contract_address: str,
        channel_id: bytes | str,
        *,
        tx_timeout: int = 120,
        expected_chain_id: int | None = None,
    ) -> str:
        """Submit `DeliveryChannel.close(channel)` on-chain and mark the channel closed locally."""
        if expected_chain_id is not None and (
            isinstance(expected_chain_id, bool) or not isinstance(expected_chain_id, int)
        ):
            raise ValueError("expected_chain_id must be an integer")
        w3 = Web3(_NodeConnection(rpc_or_w3)) if isinstance(rpc_or_w3, str) else rpc_or_w3
        contract_addr = to_checksum_address(contract_address)
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        channel_contract = w3.eth.contract(address=contract_addr, abi=DELIVERY_CHANNEL_ABI)

        with self._tx_lock:
            chain_id = int(w3.eth.chain_id)
            if expected_chain_id is not None and chain_id != int(expected_chain_id):
                raise ValueError(
                    f"rpc_chain_id_mismatch: expected {int(expected_chain_id)}, got {chain_id}"
                )
            nonce = int(w3.eth.get_transaction_count(self.buyer_address, "pending"))
            receipt, tx_hash_hex = self._send_and_wait_tx(
                w3,
                channel_contract.functions.close(ch_id),
                nonce=nonce,
                chain_id=chain_id,
                tx_timeout=tx_timeout,
            )
        if int(receipt.status) != 1:
            raise RuntimeError(f"on-chain close transaction reverted: {tx_hash_hex}")

        self.mark_closed(ch_id)
        return tx_hash_hex

    def withdraw(
        self,
        rpc_or_w3: Web3 | str,
        contract_address: str,
        *,
        to: str | None = None,
        tx_timeout: int = 120,
        expected_chain_id: int | None = None,
    ) -> tuple[str, int]:
        """Withdraw accrued on-chain credit via `withdraw()` or `withdrawTo(to)`.

        Returns `(tx_hash_hex, amount)`.
        """
        if expected_chain_id is not None and (
            isinstance(expected_chain_id, bool) or not isinstance(expected_chain_id, int)
        ):
            raise ValueError("expected_chain_id must be an integer")
        w3 = Web3(_NodeConnection(rpc_or_w3)) if isinstance(rpc_or_w3, str) else rpc_or_w3
        chain_id = int(w3.eth.chain_id)
        if expected_chain_id is not None and chain_id != int(expected_chain_id):
            raise ValueError(
                f"rpc_chain_id_mismatch: expected {int(expected_chain_id)}, got {chain_id}"
            )
        contract_addr = to_checksum_address(contract_address)
        channel_contract = w3.eth.contract(address=contract_addr, abi=DELIVERY_CHANNEL_ABI)

        credit_before = int(channel_contract.functions.credit(self.buyer_address).call())
        if credit_before <= 0:
            raise RuntimeError("nothing to withdraw (on-chain credit is 0)")

        fn_call = (
            channel_contract.functions.withdrawTo(to_checksum_address(to))
            if to is not None
            else channel_contract.functions.withdraw()
        )
        with self._tx_lock:
            nonce = int(w3.eth.get_transaction_count(self.buyer_address, "pending"))
            receipt, tx_hash_hex = self._send_and_wait_tx(
                w3,
                fn_call,
                nonce=nonce,
                chain_id=chain_id,
                tx_timeout=tx_timeout,
            )
        if int(receipt.status) != 1:
            raise RuntimeError(f"on-chain withdraw transaction reverted: {tx_hash_hex}")

        amount = credit_before
        try:
            events = channel_contract.events.Withdrawn().process_receipt(receipt)
            if events:
                amount = int(events[0]["args"]["amount"])
        except Exception:
            pass
        return tx_hash_hex, amount

    # ------------------------------------------------------------------
    # Atomic Voucher Authorization & Logical-Request Idempotency
    # ------------------------------------------------------------------

    def get_idempotency_record(self, idempotency_key: str) -> IdempotencyRecord | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM idempotency_records WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
        return self._row_to_idempotency(row) if row is not None else None

    def take_up_job(self, idempotency_key: str) -> IdempotencyRecord | None:
        """Read the record to send it again. From now on `release_unsent_job` keeps it."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "UPDATE idempotency_records SET taken_up = 1 WHERE idempotency_key = ?", (idempotency_key,)
                )
                record = self.get_idempotency_record(idempotency_key)
                self._db.execute("COMMIT")
                return record
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def _check_daily_unlocked(self, chain_id: int, ceiling: int, now: int) -> None:
        """Raise if `ceiling` more would exceed the daily limit. Call inside the voucher transaction."""
        limit = self.daily_micro_usdc
        if limit is None:
            return
        spent = [
            (int(row["created_at"]), int(row["ceiling"] if row["actual_charge"] is None else row["actual_charge"]))
            for row in self._db.execute(
                """
                SELECT v.created_at, v.ceiling, v.actual_charge
                FROM vouchers v JOIN channels c ON c.channel_id = v.channel_id
                WHERE c.chain_id = ? AND v.status != 'expired' AND v.created_at > ?
                ORDER BY v.created_at
                """,
                (chain_id, now - 86_400),
            )
        ]
        used = sum(amount for _, amount in spent)
        if used + ceiling <= limit:
            return
        when = "a request this large never fits; raise the daily limit or ask for fewer tokens"
        left = used
        for created_at, amount in spent:
            left -= amount
            if left + ceiling <= limit:
                free_at = time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(created_at + 86_400))
                when = f"enough frees up at {free_at}"
                break
        raise DailyLimitError(
            f"daily limit of {limit} micro-USDC reached: {used} used in the last 24 hours and "
            f"this request can cost {ceiling}; {when}"
        )

    def check_daily_limit(self, chain_id: int, ceiling: int) -> None:
        """Refuse before a deposit is made. The authorize functions enforce the limit atomically."""
        with self._lock:
            self._check_daily_unlocked(chain_id, ceiling, int(time.time()))

    def has_lapsed_jobs(self, chain_id: int) -> bool:
        """Return whether a job that counts as spending can no longer be paid, unless it already was."""
        with self._lock:
            return self._db.execute(
                """
                SELECT 1 FROM vouchers v JOIN channels c ON c.channel_id = v.channel_id
                WHERE c.chain_id = ? AND v.status IN ('pending', 'delivered', 'settled_pending_amount')
                  AND v.valid_until <= ? LIMIT 1
                """,
                (chain_id, int(time.time())),
            ).fetchone() is not None

    def export_jobs(self) -> list[tuple[Any, ...]]:
        """Return one row for each job, oldest first, in the column order of `timp export`."""
        with self._lock:
            rows = self._db.execute(
                """
                SELECT v.*, c.chain_id, c.contract, c.provider_addr, c.provider_url, c.model, i.idempotency_key
                FROM vouchers v JOIN channels c ON c.channel_id = v.channel_id
                LEFT JOIN idempotency_records i ON i.channel_id = v.channel_id AND i.job_id = v.job_id
                ORDER BY v.created_at, v.rowid
                """
            ).fetchall()
        return [
            (
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["created_at"])),
                "0x" + bytes(row["job_id"]).hex(),
                "0x" + bytes(row["channel_id"]).hex(),
                int(row["chain_id"]),
                row["contract"],
                row["provider_addr"],
                row["provider_url"],
                row["model"],
                int(row["ceiling"]),
                "" if row["actual_charge"] is None else int(row["actual_charge"]),
                row["status"],
                _settled_word(row),
                row["idempotency_key"] or "",
            )
            for row in rows
        ]

    def mark_closed(self, channel_id: bytes | str) -> None:
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("UPDATE channels SET closed = 1 WHERE channel_id = ?", (ch_id,))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def authorize_or_resume_job(
        self,
        *,
        idempotency_key: str,
        request_fingerprint: str,
        channel_id: bytes | str,
        ceiling: int,
        valid_until: int,
        request_salt: bytes,
        job_id: bytes,
    ) -> tuple[IdempotencyRecord, bool]:
        """Atomically look up or persist an idempotent voucher authorization BEFORE forwarding.

        Returns `(record, created)`:
        - If `idempotency_key` already exists with a different `request_fingerprint`,
          raises `IdempotencyConflictError`.
        - If `idempotency_key` already exists with the same `request_fingerprint`,
          returns `(existing_record, False)` without issuing a second voucher.
        - Otherwise atomically reserves `ceiling`, signs the voucher, inserts into both
          `vouchers` and `idempotency_records`, and returns `(new_record, True)`.
        """
        if not idempotency_key:
            raise ValueError("idempotency_key must be non-empty")
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        salt_b = _normalize_bytes32(request_salt, "request_salt")
        jb_id = _normalize_bytes32(job_id, "job_id")
        if jb_id == _ZERO_BYTES32:
            raise ValueError("job_id must be nonzero")
        if isinstance(ceiling, bool) or not isinstance(ceiling, int) or ceiling <= 0:
            raise ValueError("ceiling must be a positive integer")
        if isinstance(valid_until, bool) or not isinstance(valid_until, int) or valid_until <= 0:
            raise ValueError("valid_until must be a positive unix timestamp")

        now = int(time.time())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                existing = self._db.execute(
                    "SELECT * FROM idempotency_records WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if existing is not None:
                    self._db.execute(
                        "UPDATE idempotency_records SET taken_up = 1 WHERE idempotency_key = ?", (idempotency_key,)
                    )
                    self._db.execute("COMMIT")
                    rec = self._row_to_idempotency(existing)
                    if rec.request_fingerprint != request_fingerprint:
                        raise IdempotencyConflictError(
                            "Idempotency-Key reused with different request parameters"
                        )
                    return rec, False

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
                self._check_daily_unlocked(channel.chain_id, ceiling, now)

                voucher = JobVoucher(
                    channel=ch_id,
                    job=jb_id,
                    ceiling=ceiling,
                    valid_until=valid_until,
                )
                voucher_sig = sign_voucher(self._evm_sk, channel.separator, voucher)
                voucher_json = json.dumps(voucher_to_dict(voucher), sort_keys=True, separators=(",", ":"))

                self._db.execute(
                    """
                    INSERT INTO vouchers (
                        channel_id, job_id, ceiling, valid_until, voucher_sig,
                        status, actual_charge, created_at
                    ) VALUES (?, ?, ?, ?, ?, 'pending', NULL, ?)
                    """,
                    (ch_id, jb_id, str(ceiling), valid_until, voucher_sig, now),
                )
                self._db.execute(
                    """
                    INSERT INTO idempotency_records (
                        idempotency_key, request_fingerprint, request_salt, channel_id,
                        job_id, voucher_json, voucher_sig, status, response_json,
                        actual_charge, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, ?)
                    """,
                    (
                        idempotency_key,
                        request_fingerprint,
                        salt_b,
                        ch_id,
                        jb_id,
                        voucher_json,
                        voucher_sig,
                        now,
                    ),
                )
                self._db.execute("COMMIT")
                return (
                    IdempotencyRecord(
                        idempotency_key=idempotency_key,
                        request_fingerprint=request_fingerprint,
                        request_salt=salt_b,
                        channel_id=ch_id,
                        job_id=jb_id,
                        voucher=voucher,
                        voucher_sig=voucher_sig,
                        status="pending",
                        response_json=None,
                        actual_charge=None,
                        created_at=now,
                    ),
                    True,
                )
            except sqlite3.IntegrityError as exc:
                self._db.execute("ROLLBACK")
                raise ValueError("duplicate job_id authorization") from exc
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def release_unsent_job(self, job_id: bytes) -> None:
        """Forget a voucher that never left this machine. Nobody else has its signature.

        Another request, also of another process, may have taken it up and sent it. Then it stays.
        """
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                if self._db.execute(
                    "SELECT 1 FROM idempotency_records WHERE job_id = ? AND taken_up IS NOT NULL", (job_id,)
                ).fetchone():
                    self._db.execute("COMMIT")
                    return
                self._db.execute("DELETE FROM idempotency_records WHERE job_id = ? AND status = 'pending'", (job_id,))
                self._db.execute("UPDATE vouchers SET status = 'expired' WHERE job_id = ? AND status = 'pending'", (job_id,))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def record_idempotent_delivery(
        self,
        idempotency_key: str,
        response_payload: Mapping[str, Any],
        actual_charge: int,
    ) -> None:
        """Persist the verified response for an idempotent request so retries return cached output."""
        encoded = json.dumps(response_payload, separators=(",", ":"))
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """
                    UPDATE idempotency_records
                    SET status = 'delivered', response_json = ?, actual_charge = ?
                    WHERE idempotency_key = ?
                    """,
                    (encoded, str(int(actual_charge)), idempotency_key),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def _resume_synthetic_job_unlocked(
        self, channel: ChannelRecord, job_id: bytes, ceiling: int, valid_until: int,
        synthetic_approval: SyntheticApproval,
    ) -> tuple[JobVoucher, bytes] | None:
        """Return an exact pending retry inside the voucher reservation transaction."""
        if channel.chain_id != 31337 or channel.auth_mode != AUTH_EOA_ONLY:
            raise ValueError("synthetic approvals require an EOA channel on chain 31337")
        if valid_until <= int(time.time()):
            raise ValueError("synthetic authorization is already expired")
        self._ensure_synthetic_approvals_table_unlocked(self._db)
        key = (channel.channel_id, job_id)
        row = self._db.execute(
            "SELECT * FROM vouchers WHERE channel_id = ? AND job_id = ?", key
        ).fetchone()
        saved = self._db.execute(
            "SELECT approval FROM synthetic_approvals WHERE channel_id = ? AND job_id = ?", key
        ).fetchone()
        if row is None and saved is None:
            return None
        if row is None or saved is None:
            raise ValueError("synthetic retry state is incomplete")
        record = self._row_to_voucher(row)
        if (
            record.ceiling != ceiling or record.valid_until != valid_until
            or record.status != "pending" or record.actual_charge is not None
            or not record.amount_verified
        ):
            raise ValueError("synthetic retry does not match the pending authorization")
        if saved["approval"] != synthetic_approval.to_bytes():
            raise ValueError("synthetic retry approval differs from the retained approval")
        retained = self._approval_from_retained_rows(channel, row, saved["approval"])
        return retained.voucher, retained.voucher_signature

    def authorize_job(
        self,
        channel_id: bytes | str,
        ceiling: int,
        valid_until: int,
        *,
        job_id: bytes | None = None,
        synthetic_approval: SyntheticApproval | None = None,
    ) -> tuple[JobVoucher, bytes]:
        """Atomically reserve `ceiling` locally, generate a fresh nonzero 32-byte `job_id`,
        and sign the EIP-712 `JobVoucher`.

        An opt-in synthetic job saves its approval in the same transaction.
        Only an exact pending synthetic retry can reuse the original signature.

        Returns `(voucher, voucher_sig)`.
        """
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        if isinstance(ceiling, bool) or not isinstance(ceiling, int) or ceiling <= 0:
            raise ValueError("ceiling must be a positive integer")
        if isinstance(valid_until, bool) or not isinstance(valid_until, int) or valid_until <= 0:
            raise ValueError("valid_until must be a positive unix timestamp")

        if synthetic_approval is not None:
            from .execution_approval import SyntheticApproval

            if job_id is None:
                raise ValueError("synthetic authorization requires an explicit job_id")
            if not isinstance(synthetic_approval, SyntheticApproval):
                raise ValueError("invalid synthetic approval or job_id")
            if synthetic_approval.job_id != _normalize_bytes32(job_id, "job_id"):
                raise ValueError("synthetic approval does not match job_id")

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
                if synthetic_approval is not None:
                    retry = self._resume_synthetic_job_unlocked(
                        channel, jb_id, ceiling, valid_until, synthetic_approval
                    )
                    if retry is not None:
                        self._db.execute("COMMIT")
                        return retry
                committed = self._committed_unlocked(ch_id)
                if committed + ceiling > channel.deposit:
                    raise InsufficientChannelCapacityError(
                        f"ceiling {ceiling} exceeds remaining channel capacity "
                        f"{channel.deposit - committed} (deposit={channel.deposit}, committed={committed})"
                    )
                self._check_daily_unlocked(channel.chain_id, ceiling, now)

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
                if synthetic_approval is not None:
                    synthetic_approval.as_approval(
                        channel=channel, voucher=voucher, voucher_signature=voucher_sig,
                        buyer_address=self.buyer_address, reader_private_key=self.reader_sk,
                    )
                    self._db.execute(
                        "UPDATE vouchers SET synthetic_statement_hash = ? WHERE channel_id = ? AND job_id = ?",
                        (b"", ch_id, jb_id),
                    )
                    self._db.execute(
                        "INSERT INTO synthetic_approvals (channel_id, job_id, approval) VALUES (?, ?, ?)",
                        (ch_id, jb_id, synthetic_approval.to_bytes()),
                    )
                self._db.execute("COMMIT")
                return voucher, voucher_sig
            except sqlite3.IntegrityError as exc:
                self._db.execute("ROLLBACK")
                if synthetic_approval is not None and exc.sqlite_errorcode != sqlite3.SQLITE_CONSTRAINT_UNIQUE:
                    raise ValueError("synthetic authorization transaction failed") from exc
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
        7. For a retained synthetic approval, checks the inner execution statement.
        8. Marks the job `'delivered'` with `actual_charge` in SQLite (retaining full
           ceiling reservation until canonical on-chain settlement).

        Returns `(plaintext_bytes, actual_charge)`.
        """
        plaintext, amount, _ = self._verify_delivery(channel_id, voucher, envelope)
        return plaintext, amount

    def verify_synthetic_delivery(
        self,
        channel_id: bytes | str,
        job_id: bytes | str,
        envelope: ClaimEnvelope | Mapping[str, Any],
    ) -> tuple[dict[str, Any], int]:
        """Return only the signed result, using the buyer's retained job approval."""
        approval = self.get_synthetic_approval(channel_id, job_id)
        _, amount, result = self._verify_delivery(
            channel_id, approval.voucher, envelope, require_synthetic=True
        )
        if result is None:
            raise ValueError("missing verified synthetic execution")
        return result, amount

    def verify_synthetic_recovery(
        self,
        w3: Web3,
        channel_id: bytes | str,
        job_id: bytes | str,
        recovered: RecoveredDelivery,
    ) -> VerifiedExecutionRecovery:
        """Verify historical settlement and remember the result independently of payment state."""
        from .execution_recovery import verify_recovered_execution

        approval = self.get_synthetic_approval(channel_id, job_id)
        # Historical RPCs can take time. Keep the wallet unlocked until the
        # conditional write, which also handles a racing immediate delivery.
        verified = verify_recovered_execution(w3, recovered, approval)
        with self._lock:
            self._pin_synthetic_statement_unlocked(approval.voucher, recovered.plaintext)
        return verified

    def _pin_synthetic_statement_unlocked(self, voucher: JobVoucher, plaintext: bytes) -> None:
        from .execution_recovery import ExecutionRecoveryError

        digest = hashlib.sha256(plaintext).digest()
        cursor = self._db.execute(
            """
            UPDATE vouchers SET synthetic_statement_hash = ?
            WHERE channel_id = ? AND job_id = ?
              AND synthetic_statement_hash IN (?, ?)
              AND EXISTS (
                  SELECT 1 FROM synthetic_approvals AS a
                  WHERE a.channel_id = vouchers.channel_id AND a.job_id = vouchers.job_id
              )
            """,
            (digest, voucher.channel, voucher.job, b"", digest),
        )
        if cursor.rowcount != 1:
            raise ExecutionRecoveryError("execution statement conflicts with retained wallet state")

    def _verify_delivery(
        self,
        channel_id: bytes | str,
        voucher: JobVoucher,
        envelope: ClaimEnvelope | Mapping[str, Any],
        *,
        require_synthetic: bool = False,
    ) -> tuple[bytes, int, dict[str, Any] | None]:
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
                    SELECT *
                    FROM vouchers
                    WHERE channel_id = ? AND job_id = ?
                    """,
                    (ch_id, voucher.job),
                ).fetchone()
                if row is None:
                    raise ValueError("voucher was not issued by this wallet")
                if int(row["ceiling"]) != voucher.ceiling or int(row["valid_until"]) != voucher.valid_until:
                    raise ValueError("voucher parameters differ from persisted reservation")
                # The approval and voucher were reserved atomically. Recheck them
                # inside the transaction that records delivery, including through
                # the generic wallet API. No outer receipt can replace this proof.
                result = None
                if self._synthetic_approvals_table_exists_unlocked(self._db):
                    saved = self._db.execute(
                        "SELECT approval FROM synthetic_approvals WHERE channel_id = ? AND job_id = ?",
                        (ch_id, voucher.job),
                    ).fetchone()
                    if saved is not None:
                        approval = self._approval_from_retained_rows(channel, row, saved["approval"])
                        if approval.voucher_signature != env.voucher_sig:
                            raise ValueError("execution voucher signature differs from the retained authorization")
                        result = approval.verify_inner_result(plaintext, env.receipt)
                marked = "synthetic_statement_hash" in row.keys() and row["synthetic_statement_hash"] is not None
                if (require_synthetic or marked) and result is None:
                    raise ValueError("missing buyer execution approval")
                if result is not None and row["synthetic_statement_hash"] == b"":
                    self._pin_synthetic_statement_unlocked(voucher, plaintext)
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

        return plaintext, actual, result

    def mark_expired(
        self,
        channel_id: bytes | str,
        job_id: bytes | str,
        *,
        now: int | None = None,
        paid_onchain: bool = False,
    ) -> None:
        """Mark an unsettled ('pending', 'delivered', or 'settled_pending_amount') voucher expired strictly after `valid_until`."""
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
                if row is not None and row["status"] in ("pending", "delivered", "settled_pending_amount"):
                    if ts < int(row["valid_until"]):
                        raise ValueError(
                            f"voucher has not expired yet (now={ts} < valid_until={int(row['valid_until'])})"
                        )
                    self._db.execute(
                        """
                        UPDATE vouchers
                        SET status = 'expired'
                        WHERE channel_id = ? AND job_id = ?
                          AND status IN ('pending', 'delivered', 'settled_pending_amount')
                        """,
                        (ch_id, jb_id),
                    )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def signed_charge(
        self,
        w3: Web3,
        channel_id: bytes,
        job_id: bytes,
        tx_hash: bytes,
        *,
        package_hash: bytes | None = None,
    ) -> int:
        """Return what the settlement transaction charged, proven by the meter's signature in its calldata.

        A node can invent logs and `paidJob`, but not this signature. With `package_hash`, also require
        that the signed receipt commits to that package.
        """
        channel = self.get_channel(channel_id)
        voucher = self.get_voucher(channel_id, job_id)
        if voucher is None:
            raise ValueError("voucher was not issued by this wallet")
        contract = w3.eth.contract(address=channel.contract, abi=DELIVERY_CHANNEL_ABI)
        *_, witness, receipt, encrypted, release, _ = _settlement_entry(
            contract, w3.eth.get_transaction(tx_hash), channel.channel_id, voucher.job_id
        )
        if not verify_receipt(channel.separator, channel.channel_id, receipt, witness, channel.meter_addr):
            raise ValueError("invalid meter receipt signature")
        if keccak(encrypted) != receipt.package_hash or keccak(release) != receipt.release_hash:
            raise ValueError("settlement package differs from the signed receipt")
        if package_hash is not None and package_hash != receipt.package_hash:
            raise ValueError("recovered package differs from the signed receipt")
        charge = compute_charge(receipt.counters, channel.rates)
        if not 0 < charge <= voucher.ceiling:
            raise ValueError(f"computed charge {charge} outside (0, {voucher.ceiling}]")
        return charge

    def mark_settled(self, channel_id: bytes | str, job_id: bytes | str, actual_charge: int) -> None:
        """Record canonical on-chain settlement of a job (even if previously marked expired or unverified legacy settled).

        Only pass an amount taken from evidence that the meter signed (`signed_charge`, `verify_and_decrypt`).
        """
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        jb_id = _normalize_bytes32(job_id, "job_id")
        voucher = self.get_voucher(ch_id, jb_id)
        if voucher is not None and not 0 < int(actual_charge) <= voucher.ceiling:
            raise ValueError(f"settled amount {actual_charge} outside (0, {voucher.ceiling}]")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """
                    UPDATE vouchers
                    SET status = 'settled', actual_charge = ?, amount_verified = 1, settled_final = 0
                    WHERE channel_id = ? AND job_id = ?
                      AND (
                          status IN ('pending', 'delivered', 'settled_pending_amount', 'expired')
                          OR (status = 'settled' AND amount_verified = 0)
                      )
                    """,
                    (str(int(actual_charge)), ch_id, jb_id),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def mark_settled_pending_amount(self, channel_id: bytes | str, job_id: bytes | str) -> None:
        """Mark a job as paid on-chain while its exact amount is not yet verified.

        Keeps the full voucher ceiling reserved and retains the row in future reconciliation
        passes until the canonical `Delivered` event amount is fetched.
        """
        ch_id = _normalize_bytes32(channel_id, "channel_id")
        jb_id = _normalize_bytes32(job_id, "job_id")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """
                    UPDATE vouchers
                    SET status = 'settled_pending_amount', amount_verified = 0,
                        actual_charge = CASE WHEN status = 'settled' THEN NULL ELSE actual_charge END
                    WHERE channel_id = ? AND job_id = ?
                      AND (
                          status IN ('pending', 'delivered', 'expired')
                          OR (status = 'settled' AND amount_verified = 0)
                      )
                    """,
                    (ch_id, jb_id),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def has_unfinal_settlements(self, chain_id: int) -> bool:
        """Return whether a payment may still be undone by a reorganisation."""
        with self._lock:
            return self._db.execute(
                """
                SELECT 1 FROM vouchers v JOIN channels c ON c.channel_id = v.channel_id
                WHERE c.chain_id = ? AND v.status = 'settled' AND v.settled_final = 0 LIMIT 1
                """,
                (chain_id,),
            ).fetchone() is not None

    def _recheck_settled(self, w3: Any, contract: Any, channel_id: bytes, job_id: bytes) -> None:
        """Mark a payment final once it is deep enough, or the job delivered again if the payment is gone."""
        try:
            paid = contract.functions.paidJob(channel_id, job_id)
            try:
                final = bool(paid.call(block_identifier=int(w3.eth.get_block("finalized")["number"])))
            except Exception:  # The node has no `finalized` block, or not its state any more.
                final = bool(paid.call(block_identifier=max(0, int(w3.eth.block_number) - 100)))
            if final:
                change = "settled_final = NULL"
            elif not paid.call(block_identifier="latest"):
                change = "status = 'delivered', settled_final = NULL, amount_verified = 1"
            else:
                return
        except Exception as exc:  # This job waits for a later run; the others are not held up.
            _LOG.warning("Could not check again whether job 0x%s was paid (%s)", job_id.hex(), type(exc).__name__)
            return
        with self._lock:
            self._db.execute(
                f"UPDATE vouchers SET {change} WHERE channel_id = ? AND job_id = ? "
                "AND status IN ('settled', 'settled_pending_amount')",
                (channel_id, job_id),
            )

    def reconcile_expired(
        self,
        rpc_or_w3: Web3 | str,
        *,
        expected_chain_id: int | None = None,
        confirmations: int | None = None,
        from_block: int | None = None,
        chunk_size: int = DEFAULT_LOG_CHUNK_SIZE,
    ) -> dict[str, int]:
        """Chain-scoped reconciliation of unsettled and unverified legacy vouchers against canonical on-chain state.

        1. Queries `eth_chainId` from the supplied RPC, verifies `int(w3.eth.chain_id) == int(expected_chain_id)`
           when `expected_chain_id` is supplied (raising `ValueError("rpc_chain_id_mismatch")` on mismatch),
           and selects ONLY rows matching `c.chain_id = ?` with status in
           `('pending', 'delivered', 'settled_pending_amount')` OR `(status = 'settled' AND amount_verified = 0)`.
        2. Pins a confirmed anchor block `(number, hash, timestamp)`.
        3. For each selected voucher:
           - If `paidJob(channel, job)` is True at the anchor, queries `Delivered` event logs
             (widening from `opened_block` to `anchor_num`, and falling back to `0..anchor_num`
             if not found) and reads the meter-signed receipt from that transaction. If the signature
             verifies, stages `'settled'` with the signed charge and marks `amount_verified = 1`.
             Otherwise (RPC error, log range miss, forged data) stages `'settled_pending_amount'` so
             full ceiling remains reserved and the row is NOT excluded from future reconciliation passes.
           - Otherwise, if `valid_until` is past both on the anchor and on the local clock, stages `'expired'` (releasing
             unused reservation for unpaid expired vouchers, including reorged `settled_pending_amount` rows).
        4. Rechecks that the anchor block hash is still canonical BEFORE committing any updates.
        """
        w3 = Web3(_NodeConnection(rpc_or_w3)) if isinstance(rpc_or_w3, str) else rpc_or_w3
        rpc_chain_id = int(w3.eth.chain_id)
        if expected_chain_id is not None:
            if isinstance(expected_chain_id, bool) or not isinstance(expected_chain_id, int):
                raise ValueError("expected_chain_id must be an integer")
            if rpc_chain_id != int(expected_chain_id):
                raise ValueError(
                    f"rpc_chain_id_mismatch: expected {int(expected_chain_id)}, got {rpc_chain_id}"
                )
        if confirmations is None:
            try:
                anchor = w3.eth.get_block("finalized")
            except Exception:  # The node has no `finalized` block. The same depth as in `_recheck_settled`.
                anchor = w3.eth.get_block(max(0, int(w3.eth.block_number) - 100))
        else:
            if isinstance(confirmations, bool) or not isinstance(confirmations, int) or confirmations < 0:
                raise ValueError("confirmations must be None or a non-negative integer")
            head = int(w3.eth.block_number)
            if head < confirmations:
                return {"settled": 0, "settled_pending_amount": 0, "expired": 0}
            anchor = w3.eth.get_block(head - confirmations)
        anchor_num = int(anchor["number"])
        anchor_hash = bytes(anchor["hash"])
        # The node's clock alone must not free money: the local clock has to agree that a voucher expired.
        expiry_ts = min(int(anchor["timestamp"]), int(time.time()))

        with self._lock:
            rows = self._db.execute(
                """
                SELECT v.channel_id, v.job_id, v.ceiling, v.valid_until, v.status,
                       v.actual_charge, v.amount_verified, v.settled_final, c.contract, c.opened_block
                FROM vouchers v
                JOIN channels c ON c.channel_id = v.channel_id
                WHERE c.chain_id = ?
                  AND (
                      v.status IN ('pending', 'delivered', 'settled_pending_amount')
                      OR (v.status = 'settled' AND (v.amount_verified = 0 OR v.settled_final = 0))
                  )
                """,
                (rpc_chain_id,),
            ).fetchall()

        pending_updates: list[tuple[str, bytes, bytes, int | None]] = []
        contracts: dict[str, Any] = {}
        for row in rows:
            ch_id = bytes(row["channel_id"])
            jb_id = bytes(row["job_id"])
            valid_until = int(row["valid_until"])
            opened_block = int(row["opened_block"]) if row["opened_block"] is not None else None
            contract_addr = to_checksum_address(str(row["contract"]))
            contract = contracts.get(contract_addr)
            if contract is None:
                contract = w3.eth.contract(address=contract_addr, abi=DELIVERY_CHANNEL_ABI)
                contracts[contract_addr] = contract

            status = str(row["status"])
            if status == "settled" and row["amount_verified"]:
                self._recheck_settled(w3, contract, ch_id, jb_id)
                unpaid = self.get_voucher(ch_id, jb_id).status == "delivered"
                if unpaid and valid_until <= expiry_ts:
                    pending_updates.append(("expired", ch_id, jb_id, None))
                continue
            try:
                is_paid = bool(contract.functions.paidJob(ch_id, jb_id).call(block_identifier=anchor_num))
            except Exception as exc:  # Not known, so neither settled nor expired. The other jobs go on.
                _LOG.warning("Could not check whether job 0x%s was paid (%s)", jb_id.hex(), type(exc).__name__)
                continue
            if is_paid:
                delivered_amount: int | None = None
                if from_block is not None:
                    search_start = max(0, int(from_block))
                elif opened_block is not None and opened_block >= 0:
                    search_start = opened_block
                else:
                    search_start = 0
                try:
                    logs = get_logs_chunked(
                        contract.events.Delivered,
                        search_start,
                        anchor_num,
                        argument_filters={"channel": ch_id, "job": jb_id},
                        chunk_size=chunk_size,
                    )
                    if not logs and search_start > 0:
                        fallback_end = min(search_start - 1, anchor_num)
                        if fallback_end >= 0:
                            logs = get_logs_chunked(
                                contract.events.Delivered,
                                0,
                                fallback_end,
                                argument_filters={"channel": ch_id, "job": jb_id},
                                chunk_size=chunk_size,
                            )
                    if logs:
                        delivered_amount = self.signed_charge(w3, ch_id, jb_id, logs[0]["transactionHash"])
                except Exception as exc:
                    _LOG.warning(
                        "Failed to verify the Delivered amount of channel=0x%s job=0x%s: %s",
                        ch_id.hex(),
                        jb_id.hex(),
                        exc,
                    )
                    delivered_amount = None

                if delivered_amount is not None:
                    pending_updates.append(("settled", ch_id, jb_id, delivered_amount))
                else:
                    pending_updates.append(("settled_pending_amount", ch_id, jb_id, None))
            elif valid_until <= expiry_ts:
                pending_updates.append(("expired", ch_id, jb_id, None))
            elif status == "settled_pending_amount":
                self._recheck_settled(w3, contract, ch_id, jb_id)

        if not pending_updates:
            return {"settled": 0, "settled_pending_amount": 0, "expired": 0}

        # Recheck anchor block hash canonicality BEFORE committing any status changes.
        recheck = w3.eth.get_block(anchor_num)
        if bytes(recheck["hash"]) != anchor_hash:
            raise RuntimeError(
                f"reorg detected: anchor block {anchor_num} hash changed during reconciliation"
            )

        settled_count = 0
        pending_amount_count = 0
        expired_count = 0
        for action, ch_id, jb_id, amount in pending_updates:
            if action == "settled":
                assert amount is not None
                self.mark_settled(ch_id, jb_id, amount)
                settled_count += 1
            elif action == "settled_pending_amount":
                self.mark_settled_pending_amount(ch_id, jb_id)
                pending_amount_count += 1
            else:
                self.mark_expired(ch_id, jb_id, now=expiry_ts, paid_onchain=False)
                expired_count += 1

        return {
            "settled": settled_count,
            "settled_pending_amount": pending_amount_count,
            "expired": expired_count,
        }

    def reconcile_channels(
        self,
        rpc_or_w3: Web3 | str,
        *,
        expected_chain_id: int | None = None,
        confirmations: int | None = None,
        from_block: int | None = None,
        chunk_size: int = DEFAULT_LOG_CHUNK_SIZE,
    ) -> dict[str, int]:
        """Reconcile all unsettled and unverified legacy vouchers for the RPC's chain."""
        return self.reconcile_expired(
            rpc_or_w3,
            expected_chain_id=expected_chain_id,
            confirmations=confirmations,
            from_block=from_block,
            chunk_size=chunk_size,
        )

    def _ensure_transport_pinned_for_channel(
        self,
        channel: ChannelRecord,
        *,
        timeout: float = 15.0,
        allow_insecure_http: bool | None = None,
        attestation_verifier: AttestationVerifier | None = None,
        allow_unverified_dev_attestation: bool | None = None,
        cafile: str | None = None,
    ) -> bytes | None:
        scheme = urlsplit(channel.provider_url).scheme.lower()
        allow_http = self.allow_insecure_http if allow_insecure_http is None else bool(allow_insecure_http)
        if scheme == "http":
            if not allow_http:
                raise RuntimeError(
                    "refusing plaintext HTTP provider URL; use HTTPS with attestation pinning "
                    "or set allow_insecure_http=True explicitly"
                )
            return None
        if scheme == "https":
            eff_verifier = attestation_verifier if attestation_verifier is not None else self.attestation_verifier
            allow_dev = (
                self.allow_unverified_dev_attestation
                if allow_unverified_dev_attestation is None
                else bool(allow_unverified_dev_attestation)
            )
            force_fresh_gpu_attestation = bool(
                getattr(eff_verifier, "_timp_require_fresh_gpu_attestation", False)
            )
            if force_fresh_gpu_attestation:
                allow_dev = False
            pin = None if force_fresh_gpu_attestation else self.usable_tls_pin(channel, eff_verifier, allow_dev)
            if pin is None:
                pin, _ = self.enroll_provider_tls_pin(
                    channel.provider_url,
                    expected_meter_addr=channel.meter_addr,
                    timeout=timeout,
                    cafile=cafile,
                    attestation_verifier=eff_verifier,
                    allow_unverified_dev_attestation=allow_dev,
                )
            return pin
        raise RuntimeError(f"unsupported provider URL scheme: {scheme!r}")

    def chat_completions_stream(
        self,
        model: str,
        messages: Sequence[Mapping[str, Any]],
        *,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        temperature: float | None = None,
        cache_salt: str | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: Any = None,
        parallel_tool_calls: bool | None = None,
        channel_id: bytes | str,
        idempotency_key: str | None = None,
        ceiling: int | None = None,
        voucher_ttl: int = 7200,
        timeout: float = 120.0,
        prompt_estimator: Callable[[Sequence[Mapping[str, Any]]], int] | None = None,
        provider_stream_caller: Callable[..., Iterator[dict[str, Any]]] | None = None,
        allow_insecure_http: bool | None = None,
        attestation_verifier: AttestationVerifier | None = None,
        allow_unverified_dev_attestation: bool | None = None,
        cafile: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Stream a chat completion over SSE from a TIMP provider and verify its EIP-712 receipt.

        Yields parsed OpenAI `chat.completion.chunk` dicts as they arrive. On the final chunk,
        cryptographically verifies the provider's EIP-712 `FinalReceipt` and encrypted delivery
        payload via `verify_and_decrypt` (updating the local voucher ledger) and cross-checks
        the streamed text/tool_calls against the verified encrypted payload.

        Raises `RuntimeError` if the stream terminates without a valid TIMP delivery receipt
        (pointing the caller to on-chain recovery via `RecoveryReader.recover`).
        """
        if not isinstance(model, str) or not model.strip():
            raise ValueError("model must be a non-empty string")
        if not isinstance(messages, Sequence) or not messages or not all(isinstance(m, Mapping) for m in messages):
            raise ValueError("messages must be a non-empty sequence of message mappings")
        if is_e2ee_messages(messages):
            raise ValueError("a sealed request cannot be streamed: its pieces cannot be compared with the signed answer")
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            raise ValueError("max_tokens must be a positive integer")
        if temperature is not None and (isinstance(temperature, bool) or not isinstance(temperature, (int, float))):
            raise ValueError("temperature must be a number")
        if cache_salt is not None and not isinstance(cache_salt, str):
            raise ValueError("cache_salt must be a string")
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

        estimator = prompt_estimator if prompt_estimator is not None else estimate_prompt_tokens
        idem_key = idempotency_key.strip() if isinstance(idempotency_key, str) and idempotency_key.strip() else None
        normalized_messages = [dict(m) for m in messages]
        request_fingerprint = compute_request_fingerprint(
            model=model,
            messages=normalized_messages,
            max_tokens=max_tokens,
            temperature=float(temperature) if temperature is not None else None,
            cache_salt=cache_salt,
            tools=normalized_tools,
            tool_choice=tool_choice,
            parallel_tool_calls=parallel_tool_calls,
        )
        policy_hash = getattr(attestation_verifier, "_timp_gpu_policy_hash", None)
        if isinstance(policy_hash, str):
            request_fingerprint = bind_request_fingerprint_to_gpu_policy(
                request_fingerprint, policy_hash
            )

        selected: ChannelRecord | None = None
        request_salt: bytes | None = None
        voucher: JobVoucher | None = None
        voucher_sig: bytes | None = None
        pinned_spki: bytes | None = None

        if idem_key is not None:
            existing = self.take_up_job(idem_key)
            if existing is not None:
                if existing.request_fingerprint != request_fingerprint:
                    raise IdempotencyConflictError(
                        "Idempotency-Key reused with different request parameters"
                    )
                if existing.status == "delivered" and existing.response_json is not None:
                    cached_completion = json.loads(existing.response_json)
                    for chunk in _completion_to_sse_chunk_dicts(
                        cached_completion,
                        channel_id=existing.channel_id,
                        job_id=existing.job_id,
                        actual_charge=existing.actual_charge or 0,
                    ):
                        yield chunk
                    return
                selected = self.get_channel(existing.channel_id)
                request_salt = existing.request_salt
                voucher = existing.voucher
                voucher_sig = existing.voucher_sig

        newly_signed = False
        if voucher is None:
            newly_signed = True
            now = int(time.time())
            selected = self.get_channel(channel_id)
            if selected.closed or selected.deadline <= now:
                raise ValueError("specified channel is closed or expired")
            eff_ceiling = (
                int(ceiling)
                if ceiling is not None
                else compute_worst_case_ceiling(
                    normalized_messages,
                    max_tokens,
                    selected.rates,
                    prompt_estimator=estimator,
                    tools=normalized_tools,
                )
            )

            valid_until = min(now + voucher_ttl, selected.deadline)
            if valid_until <= now:
                raise ValueError("selected channel has expired")

            if provider_stream_caller is None:
                pinned_spki = self._ensure_transport_pinned_for_channel(
                    selected,
                    timeout=timeout,
                    allow_insecure_http=allow_insecure_http,
                    attestation_verifier=attestation_verifier,
                    allow_unverified_dev_attestation=allow_unverified_dev_attestation,
                    cafile=cafile,
                )

            request_salt = secrets.token_bytes(32)
            bound_job_id = canonical_request_job_id(
                request_salt,
                model=model,
                messages=normalized_messages,
                max_tokens=max_tokens,
                temperature=float(temperature) if temperature is not None else None,
                cache_salt=cache_salt,
                tools=normalized_tools,
                tool_choice=tool_choice,
                parallel_tool_calls=parallel_tool_calls,
            )

            if idem_key is not None:
                idem_rec, created = self.authorize_or_resume_job(
                    idempotency_key=idem_key,
                    request_fingerprint=request_fingerprint,
                    channel_id=selected.channel_id,
                    ceiling=eff_ceiling,
                    valid_until=valid_until,
                    request_salt=request_salt,
                    job_id=bound_job_id,
                )
                newly_signed = created
                if not created:
                    if idem_rec.status == "delivered" and idem_rec.response_json is not None:
                        cached_completion = json.loads(idem_rec.response_json)
                        for chunk in _completion_to_sse_chunk_dicts(
                            cached_completion,
                            channel_id=idem_rec.channel_id,
                            job_id=idem_rec.job_id,
                            actual_charge=idem_rec.actual_charge or 0,
                        ):
                            yield chunk
                        return
                    selected = self.get_channel(idem_rec.channel_id)
                request_salt = idem_rec.request_salt
                voucher = idem_rec.voucher
                voucher_sig = idem_rec.voucher_sig
            else:
                voucher, voucher_sig = self.authorize_job(
                    selected.channel_id, eff_ceiling, valid_until, job_id=bound_job_id
                )

        assert selected is not None and request_salt is not None and voucher is not None and voucher_sig is not None

        if provider_stream_caller is None and pinned_spki is None:
            pinned_spki = self._ensure_transport_pinned_for_channel(
                selected,
                timeout=timeout,
                allow_insecure_http=allow_insecure_http,
                attestation_verifier=attestation_verifier,
                allow_unverified_dev_attestation=allow_unverified_dev_attestation,
                cafile=cafile,
            )

        infer_payload: dict[str, Any] = {
            "channel": "0x" + selected.channel_id.hex(),
            "voucher": voucher_to_dict(voucher),
            "voucher_sig": "0x" + voucher_sig.hex(),
            "reader_pk": "0x" + self.reader_public_key.hex(),
            "request_salt": "0x" + request_salt.hex(),
            "model": model,
            "messages": normalized_messages,
            "max_tokens": max_tokens,
            "stream": True,
        }
        if temperature is not None:
            infer_payload["temperature"] = temperature
        if cache_salt is not None:
            infer_payload["cache_salt"] = cache_salt
        if normalized_tools is not None:
            infer_payload["tools"] = normalized_tools
        if tool_choice is not None:
            infer_payload["tool_choice"] = tool_choice
        if parallel_tool_calls is not None:
            infer_payload["parallel_tool_calls"] = parallel_tool_calls
        if idem_key is not None:
            infer_payload["idempotency_key"] = idem_key

        eff_allow_http = self.allow_insecure_http if allow_insecure_http is None else bool(allow_insecure_http)
        eff_verifier = attestation_verifier if attestation_verifier is not None else self.attestation_verifier
        eff_allow_dev = (
            self.allow_unverified_dev_attestation
            if allow_unverified_dev_attestation is None
            else bool(allow_unverified_dev_attestation)
        )

        if provider_stream_caller is not None:
            stream_iter = provider_stream_caller(
                selected.provider_url,
                infer_payload,
                timeout=timeout,
                idempotency_key=idem_key,
            )
        else:
            try:
                stream_iter = default_provider_infer_stream(
                    selected.provider_url,
                    infer_payload,
                    timeout=timeout,
                    expected_spki_sha256=pinned_spki,
                    expected_meter_addr=selected.meter_addr,
                    allow_insecure_http=eff_allow_http,
                    cafile=cafile,
                    attestation_verifier=eff_verifier,
                    allow_unverified_dev_attestation=eff_allow_dev,
                    idempotency_key=idem_key,
                )
            except TLSPinMismatchError:
                if eff_verifier is None:
                    raise
                try:
                    rotated_pin, _ = self.enroll_provider_tls_pin(
                        selected.provider_url,
                        expected_meter_addr=selected.meter_addr,
                        timeout=timeout,
                        cafile=cafile,
                        attestation_verifier=eff_verifier,
                        allow_unverified_dev_attestation=False,
                    )
                except ProviderRestartedError:
                    if newly_signed:  # The connection was refused, so the voucher never left.
                        self.release_unsent_job(voucher.job)
                    raise
                stream_iter = default_provider_infer_stream(
                    selected.provider_url,
                    infer_payload,
                    timeout=timeout,
                    expected_spki_sha256=rotated_pin,
                    expected_meter_addr=selected.meter_addr,
                    allow_insecure_http=eff_allow_http,
                    cafile=cafile,
                    attestation_verifier=eff_verifier,
                    allow_unverified_dev_attestation=False,
                    idempotency_key=idem_key,
                )

        content_parts: list[str] = []
        reasoning_parts: list[str] = []
        tool_calls_acc: dict[int, dict[str, Any]] = {}
        verified_receipt = False
        try:
            for chunk in stream_iter:
                if verified_receipt:
                    raise ValueError("unexpected SSE chunk received after verified TIMP delivery receipt")
                if isinstance(chunk.get("error"), Mapping):
                    err = chunk["error"]
                    raise RuntimeError(
                        f"provider stream error ({err.get('code', 'unknown')}): {err.get('message', '')}"
                    )
                choices = chunk.get("choices")
                if isinstance(choices, list) and choices:
                    if len(choices) > 1:
                        raise ValueError(
                            f"SSE chunk contains {len(choices)} choices; only single-choice streams are supported"
                        )
                    delta = choices[0].get("delta") if isinstance(choices[0], Mapping) else None
                    if isinstance(delta, Mapping):
                        d_content = delta.get("content")
                        if isinstance(d_content, str) and d_content:
                            content_parts.append(d_content)
                        d_reasoning = delta.get("reasoning_content")
                        if isinstance(d_reasoning, str) and d_reasoning:
                            reasoning_parts.append(d_reasoning)
                        d_tool_calls = delta.get("tool_calls")
                        if isinstance(d_tool_calls, list) and d_tool_calls:
                            _merge_tool_call_deltas(tool_calls_acc, d_tool_calls)

                if "timp" in chunk and isinstance(chunk["timp"], Mapping):
                    had_streamed_deltas = bool(content_parts or reasoning_parts or tool_calls_acc)
                    completion, actual_charge = _verify_timp_stream_chunk(
                        self,
                        selected.channel_id,
                        voucher,
                        chunk,
                        "".join(content_parts),
                        streamed_reasoning="".join(reasoning_parts),
                        streamed_tool_calls=_finalize_merged_tool_calls(tool_calls_acc),
                        model=model,
                    )
                    verified_receipt = True
                    if idem_key is not None:
                        self.record_idempotent_delivery(idem_key, completion, actual_charge)
                    if not had_streamed_deltas:
                        for replay_chunk in _synthesized_replay_delta_chunks(completion):
                            yield replay_chunk

                yield chunk
        finally:
            close_fn = getattr(stream_iter, "close", None)
            if callable(close_fn):
                close_fn()

        if not verified_receipt:
            raise RuntimeError(
                f"stream ended without a valid TIMP delivery receipt for channel "
                f"0x{selected.channel_id.hex()} job 0x{voucher.job.hex()}; if the provider "
                f"committed the job on-chain, recover the delivery via "
                f"RecoveryReader.recover(channel_id, job_id, wallet.reader_sk)"
            )


# ---------------------------------------------------------------------------
# Provider HTTP Client Helpers
# ---------------------------------------------------------------------------


@_resend_while_busy
def default_provider_infer(
    provider_url: str,
    payload: Mapping[str, Any],
    *,
    timeout: float = 120.0,
    expected_spki_sha256: bytes | None = None,
    expected_meter_addr: str | None = None,
    allow_insecure_http: bool = False,
    cafile: str | None = None,
    attestation_verifier: AttestationVerifier | None = None,
    allow_unverified_dev_attestation: bool = False,
) -> dict[str, Any]:
    """POST a voucher-authorized inference request to `<provider_url>/v1/infer`.

    Enforces HTTPS with TLS SPKI attestation pinning by default. Plaintext HTTP is
    refused unless `allow_insecure_http=True` is explicitly set.
    """
    base = provider_url.rstrip("/")
    parsed_url = urlsplit(base)
    scheme = parsed_url.scheme.lower()
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    if scheme == "http":
        if not allow_insecure_http:
            raise RuntimeError(
                "refusing plaintext HTTP provider URL; use HTTPS with attestation pinning "
                "or set allow_insecure_http=True explicitly"
            )
        url = base + "/v1/infer"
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
            raise ProviderHTTPError(int(exc.code), detail) from exc
        except URLError as exc:
            raise RuntimeError(f"provider connection error: {exc.reason}") from exc
    elif scheme == "https":
        if not parsed_url.hostname:
            raise ValueError(f"invalid provider URL: {provider_url!r}")
        pin = expected_spki_sha256
        if pin is None:
            pin, _ = verify_provider_tls_attestation(
                base,
                expected_meter_addr=expected_meter_addr,
                timeout=timeout,
                cafile=cafile,
                attestation_verifier=attestation_verifier,
                allow_unverified_dev_attestation=allow_unverified_dev_attestation,
            )
        else:
            pin = _normalize_bytes32(pin, "expected_spki_sha256")

        infer_path = parsed_url.path.rstrip("/") + "/v1/infer"
        ctx = _build_pinned_ssl_context(cafile=cafile)
        conn = http.client.HTTPSConnection(
            parsed_url.hostname,
            parsed_url.port or 443,
            timeout=timeout,
            context=ctx,
        )
        dial = guard_connection(conn, attestation_verifier, timeout)
        try:
            conn.connect()
            if conn.sock is None:
                raise RuntimeError("TLS connection failed to establish socket")
            peer_der = conn.sock.getpeercert(binary_form=True)
            if not peer_der:
                raise RuntimeError("provider TLS peer did not present a certificate")
            peer_spki = extract_cert_spki_sha256(peer_der)
            if not secrets.compare_digest(peer_spki, pin):
                raise TLSPinMismatchError(
                    "provider TLS certificate SPKI SHA-256 pin mismatch; aborting before sending prompt"
                )
            conn.request(
                "POST",
                infer_path,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            resp = conn.getresponse()
            if resp.status >= 400:
                detail = _read_bounded(resp, MAX_ERROR_RESPONSE_BYTES, label="error response").decode(
                    "utf-8", errors="replace"
                )
                raise ProviderHTTPError(resp.status, detail)
            raw = _read_bounded(resp, MAX_INFER_RESPONSE_BYTES, label="infer response")
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise RuntimeError(f"provider connection error: {exc}") from exc
        finally:
            conn.close()
            dial.close()
    else:
        raise ValueError(f"unsupported provider URL scheme: {scheme!r}")

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"provider returned invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("provider response must be a JSON object")
    return parsed


@_resend_while_busy
def default_provider_infer_stream(
    provider_url: str,
    payload: Mapping[str, Any],
    *,
    timeout: float = 120.0,
    expected_spki_sha256: bytes | None = None,
    expected_meter_addr: str | None = None,
    allow_insecure_http: bool = False,
    cafile: str | None = None,
    attestation_verifier: AttestationVerifier | None = None,
    allow_unverified_dev_attestation: bool = False,
    idempotency_key: str | None = None,
    max_stream_bytes: int = MAX_STREAM_RESPONSE_BYTES,
    read_ahead: bool = False,
) -> Iterator[dict[str, Any]]:
    """POST a streaming voucher-authorized request (`stream: true`) to `<provider_url>/v1/infer`.

    Connects, verifies TLS SPKI pin (for `https://`), validates HTTP status synchronously
    before returning, and returns a generator yielding parsed SSE JSON chunk dicts. With `read_ahead`,
    a thread reads for the caller, so that a slow caller does not use up the provider's time.
    """
    base = provider_url.rstrip("/")
    parsed_url = urlsplit(base)
    scheme = parsed_url.scheme.lower()
    stream_payload = dict(payload)
    stream_payload["stream"] = True
    body = json.dumps(stream_payload, separators=(",", ":")).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
    }
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key

    dial: Any = _NoGuard()
    handle: socket.socket | None = None  # A second one, because TLS cannot be closed from another thread.
    if scheme == "http":
        if not allow_insecure_http:
            raise RuntimeError(
                "refusing plaintext HTTP provider URL; use HTTPS with attestation pinning "
                "or set allow_insecure_http=True explicitly"
            )
        if not parsed_url.hostname:
            raise ValueError(f"invalid provider URL: {provider_url!r}")
        infer_path = parsed_url.path.rstrip("/") + "/v1/infer"
        conn: http.client.HTTPConnection = http.client.HTTPConnection(
            parsed_url.hostname,
            parsed_url.port or 80,
            timeout=timeout,
        )
        dial = guard_connection(conn, attestation_verifier, timeout)
        try:
            conn.request("POST", infer_path, body=body, headers=headers)
            resp = conn.getresponse()
            if resp.status >= 400:
                detail = _read_bounded(resp, MAX_ERROR_RESPONSE_BYTES, label="error response").decode(
                    "utf-8", errors="replace"
                )
                conn.close()
                raise ProviderHTTPError(resp.status, detail)
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            raise RuntimeError(f"provider connection error: {exc}") from exc
    elif scheme == "https":
        if not parsed_url.hostname:
            raise ValueError(f"invalid provider URL: {provider_url!r}")
        pin = expected_spki_sha256
        if pin is None:
            pin, _ = verify_provider_tls_attestation(
                base,
                expected_meter_addr=expected_meter_addr,
                timeout=timeout,
                cafile=cafile,
                attestation_verifier=attestation_verifier,
                allow_unverified_dev_attestation=allow_unverified_dev_attestation,
            )
        else:
            pin = _normalize_bytes32(pin, "expected_spki_sha256")

        infer_path = parsed_url.path.rstrip("/") + "/v1/infer"
        ctx = _build_pinned_ssl_context(cafile=cafile)
        conn = http.client.HTTPSConnection(
            parsed_url.hostname,
            parsed_url.port or 443,
            timeout=timeout,
            context=ctx,
        )
        dial = guard_connection(conn, attestation_verifier, timeout)
        try:
            conn.connect()
            if conn.sock is None:
                raise RuntimeError("TLS connection failed to establish socket")
            peer_der = conn.sock.getpeercert(binary_form=True)
            if not peer_der:
                raise RuntimeError("provider TLS peer did not present a certificate")
            peer_spki = extract_cert_spki_sha256(peer_der)
            if not secrets.compare_digest(peer_spki, pin):
                raise TLSPinMismatchError(
                    "provider TLS certificate SPKI SHA-256 pin mismatch; aborting before sending prompt"
                )
            if read_ahead:
                handle = socket.socket(fileno=os.dup(conn.sock.fileno()))
            conn.request("POST", infer_path, body=body, headers=headers)
            resp = conn.getresponse()
            if resp.status >= 400:
                detail = _read_bounded(resp, MAX_ERROR_RESPONSE_BYTES, label="error response").decode(
                    "utf-8", errors="replace"
                )
                raise ProviderHTTPError(resp.status, detail)
        except BaseException as exc:
            conn.close()
            dial.close()
            if handle is not None:
                handle.close()
            if isinstance(exc, (OSError, http.client.HTTPException)):
                raise RuntimeError(f"provider connection error: {exc}") from exc
            raise
    else:
        raise ValueError(f"unsupported provider URL scheme: {scheme!r}")

    def _iter_sse() -> Iterator[dict[str, Any]]:
        total_bytes = 0
        try:
            while True:
                raw_line = resp.readline(min(MAX_SSE_LINE_BYTES, max_stream_bytes + 1))
                if not raw_line:
                    break
                total_bytes += len(raw_line)
                if total_bytes > max_stream_bytes:
                    raise RuntimeError(
                        f"provider SSE stream exceeded maximum allowed size ({max_stream_bytes} bytes)"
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
                    parsed_chunk = json.loads(data_str)
                except json.JSONDecodeError as exc:
                    raise RuntimeError(f"provider SSE emitted invalid JSON: {exc}") from exc
                if not isinstance(parsed_chunk, dict):
                    raise RuntimeError("provider SSE chunk must be a JSON object")
                yield parsed_chunk
        finally:
            resp.close()  # It owns the socket. Closing it tells the provider to stop the model.
            conn.close()
            dial.close()

    return _iter_sse() if handle is None else _read_ahead(_iter_sse(), handle)


def _read_ahead(chunks: Iterator[dict[str, Any]], handle: socket.socket) -> Iterator[dict[str, Any]]:
    """Read `chunks` in a thread, which `max_stream_bytes` and the time limit bound. Closing cuts `handle`."""
    waiting: queue.Queue[Any] = queue.Queue()

    def pump() -> None:
        try:
            for chunk in chunks:
                waiting.put(chunk)
            waiting.put(None)
        except BaseException as exc:
            waiting.put(exc)

    def read() -> Iterator[dict[str, Any]]:
        try:
            while (item := waiting.get()) is not None:
                if isinstance(item, BaseException):
                    raise item
                yield item
        finally:
            try:
                handle.shutdown(socket.SHUT_RDWR)  # Tells the provider to stop the model.
            except OSError:
                pass
            handle.close()

    threading.Thread(target=pump, daemon=True, name="timp-live-answer").start()
    return read()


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


def _normalize_tool_calls_for_compare(
    tool_calls: Sequence[Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    if not tool_calls:
        return []
    result: list[dict[str, Any]] = []
    for tc in tool_calls:
        if not isinstance(tc, Mapping):
            continue
        fn = tc.get("function") if isinstance(tc.get("function"), Mapping) else {}
        result.append(
            {
                "id": str(tc.get("id") or ""),
                "type": str(tc.get("type") or "function"),
                "function": {
                    "name": str(fn.get("name") or ""),
                    "arguments": str(fn.get("arguments") or ""),
                },
            }
        )
    return result


def _require_same_text(
    completion: Mapping[str, Any],
    streamed_content: str,
    streamed_reasoning: str,
    streamed_tool_calls: Sequence[Mapping[str, Any]] | None,
) -> None:
    """Raise unless a stream that carried text carried exactly the text of the verified answer."""
    verified_content = ""
    verified_reasoning = ""
    verified_tool_calls: list[dict[str, Any]] | None = None
    choices = completion.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], Mapping):
        msg = choices[0].get("message")
        if isinstance(msg, Mapping):
            if isinstance(msg.get("content"), str):
                verified_content = msg["content"]
            if isinstance(msg.get("reasoning_content"), str):
                verified_reasoning = msg["reasoning_content"]
            raw_tc = msg.get("tool_calls")
            if isinstance(raw_tc, list):
                verified_tool_calls = raw_tc
    had_streamed_deltas = (
        bool(streamed_content) or bool(streamed_reasoning) or bool(streamed_tool_calls)
    )
    if had_streamed_deltas:
        if verified_content != streamed_content:
            raise ValueError("streamed content does not match cryptographically verified delivery payload")
        if verified_reasoning != streamed_reasoning:
            raise ValueError("streamed reasoning_content does not match cryptographically verified delivery payload")
        if _normalize_tool_calls_for_compare(verified_tool_calls) != _normalize_tool_calls_for_compare(
            streamed_tool_calls
        ):
            raise ValueError("streamed tool_calls does not match cryptographically verified delivery payload")


def _verify_timp_stream_chunk(
    wallet: BuyerWallet,
    channel_id: bytes,
    voucher: JobVoucher,
    chunk: Mapping[str, Any],
    streamed_content: str,
    *,
    streamed_reasoning: str = "",
    streamed_tool_calls: Sequence[Mapping[str, Any]] | None = None,
    model: str,
) -> tuple[dict[str, Any], int]:
    """Cryptographically verify the EIP-712 receipt & encrypted delivery attached to a final SSE chunk."""
    timp = chunk.get("timp")
    if not isinstance(timp, Mapping):
        raise ValueError("final SSE chunk missing 'timp' metadata object")

    expected_ch_hex = "0x" + channel_id.hex()
    expected_job_hex = "0x" + voucher.job.hex()
    if str(timp.get("channel_id", "")).lower() != expected_ch_hex.lower():
        raise ValueError("TIMP stream chunk channel_id mismatch")
    if str(timp.get("job_id", "")).lower() != expected_job_hex.lower():
        raise ValueError("TIMP stream chunk job_id mismatch")

    env_data = timp.get("envelope")
    if not isinstance(env_data, Mapping):
        raise ValueError("final SSE chunk missing 'timp.envelope' for cryptographic verification")

    if "receipt" in timp and timp["receipt"] != env_data.get("receipt"):
        raise ValueError("TIMP stream chunk receipt does not match envelope receipt")
    if "witness_sig" in timp and str(timp["witness_sig"]).lower() != str(env_data.get("witness_sig", "")).lower():
        raise ValueError("TIMP stream chunk witness_sig does not match envelope witness_sig")

    envelope = envelope_from_dict(env_data)
    plaintext, actual_charge = wallet.verify_and_decrypt(channel_id, voucher, envelope)
    reported_charge = timp.get("actual_charge")
    if isinstance(reported_charge, bool) or not isinstance(reported_charge, int) or reported_charge != actual_charge:
        raise ValueError(
            f"TIMP stream chunk actual_charge ({reported_charge!r}) does not match verified charge ({actual_charge})"
        )

    completion = _normalize_completion_payload(plaintext, model=model, job_id=voucher.job)
    _require_same_text(completion, streamed_content, streamed_reasoning, streamed_tool_calls)
    return completion, actual_charge


@dataclass
class ShownText:
    """What a live stream has shown to the buyer. The signed answer must hold exactly the same."""

    content: list[str] = field(default_factory=list)
    reasoning: list[str] = field(default_factory=list)
    tool_calls: dict[int, dict[str, Any]] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.content or self.reasoning or self.tool_calls)

    def require_same(self, completion: Mapping[str, Any]) -> None:
        _require_same_text(
            completion,
            "".join(self.content),
            "".join(self.reasoning),
            _finalize_merged_tool_calls(self.tool_calls),
        )


def _known_tool_call_fields(deltas: Sequence[Any]) -> list[dict[str, Any]]:
    """Keep what is compared with the signed answer later."""
    out: list[dict[str, Any]] = []
    for pos, raw in enumerate(deltas):
        if not isinstance(raw, Mapping):
            continue
        index = raw.get("index")
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            index = pos
        function = raw.get("function") if isinstance(raw.get("function"), Mapping) else {}
        out.append(
            {"index": index}
            | {k: raw[k] for k in ("id", "type") if isinstance(raw.get(k), str)}
            | {"function": {k: function[k] for k in ("name", "arguments") if isinstance(function.get(k), str)}}
        )
    return out


def read_live_answer(
    chunks: Iterator[Mapping[str, Any]], shown: ShownText
) -> Generator[dict[str, Any], None, Mapping[str, Any]]:
    """Yield the text of a provider's stream as deltas, and return its final `timp` object, unchecked.

    Only text that `shown` records gets through. A finish reason, for example, does not: nothing may
    look like the end of an answer before its signature is checked.
    """
    for chunk in chunks:
        error = chunk.get("error")
        if isinstance(error, Mapping):
            status = error.get("status")
            raise ProviderHTTPError(
                status if isinstance(status, int) else 502,
                json.dumps({"error": error.get("code"), "message": error.get("message")}),
            )
        choices = chunk.get("choices")
        choice = choices[0] if isinstance(choices, list) and choices else None
        raw = choice.get("delta") if isinstance(choice, Mapping) else None
        delta: dict[str, Any] = {}
        if isinstance(raw, Mapping):
            for name, parts in (("reasoning_content", shown.reasoning), ("content", shown.content)):
                text = raw.get(name)
                if isinstance(text, str) and text:
                    parts.append(text)
                    delta[name] = text
            if isinstance(raw.get("tool_calls"), list) and raw["tool_calls"]:
                if calls := _known_tool_call_fields(raw["tool_calls"]):
                    delta["tool_calls"] = calls
                    _merge_tool_call_deltas(shown.tool_calls, calls)
        if delta:
            yield delta
        if isinstance(chunk.get("timp"), Mapping):
            return chunk["timp"]
    raise RuntimeError("the connection ended before the provider signed the answer")


def _synthesized_replay_delta_chunks(completion: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Build SSE delta chunks for a cache-miss replay that arrived only via `timp.envelope`."""
    choices = completion.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], Mapping):
        return []
    msg = choices[0].get("message")
    if not isinstance(msg, Mapping):
        return []
    has_payload = (
        (isinstance(msg.get("content"), str) and bool(msg["content"]))
        or (isinstance(msg.get("reasoning_content"), str) and bool(msg["reasoning_content"]))
        or (isinstance(msg.get("tool_calls"), list) and bool(msg["tool_calls"]))
    )
    if not has_payload:
        return []
    chunks = _completion_to_sse_chunk_dicts(completion)
    return chunks[:-1] if len(chunks) > 1 else []


def _completion_to_sse_chunk_dicts(
    completion: Mapping[str, Any],
    *,
    channel_id: bytes | None = None,
    job_id: bytes | None = None,
    actual_charge: int | None = None,
) -> list[dict[str, Any]]:
    """Convert a verified OpenAI `chat.completion` dict into parsed SSE `chat.completion.chunk` dicts."""
    comp_id = str(completion.get("id", f"chatcmpl-{secrets.token_hex(12)}"))
    created = int(completion.get("created", int(time.time())))
    model = str(completion.get("model", ""))
    choices = completion.get("choices") or []
    usage = completion.get("usage")

    chunks: list[dict[str, Any]] = []
    for idx, choice in enumerate(choices):
        c_index = int(choice.get("index", idx))
        message = choice.get("message") or {}
        role = str(message.get("role", "assistant"))
        content = message.get("content") or ""
        raw_reasoning = message.get("reasoning_content")
        reasoning_content = raw_reasoning if isinstance(raw_reasoning, str) else ""
        finish_reason = choice.get("finish_reason") or "stop"

        chunks.append(
            {
                "id": comp_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": c_index, "delta": {"role": role, "content": ""}, "finish_reason": None}],
            }
        )
        if reasoning_content:
            chunks.append(
                {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [
                        {
                            "index": c_index,
                            "delta": {"reasoning_content": reasoning_content},
                            "finish_reason": None,
                        }
                    ],
                }
            )
        if content:
            chunks.append(
                {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{"index": c_index, "delta": {"content": content}, "finish_reason": None}],
                }
            )
        raw_tool_calls = message.get("tool_calls")
        if isinstance(raw_tool_calls, list) and raw_tool_calls:
            indexed_tc = [
                {"index": tc_idx, **dict(tc)}
                for tc_idx, tc in enumerate(raw_tool_calls)
                if isinstance(tc, Mapping)
            ]
            if indexed_tc:
                chunks.append(
                    {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{"index": c_index, "delta": {"tool_calls": indexed_tc}, "finish_reason": None}],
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
        if channel_id is not None and job_id is not None and idx == len(choices) - 1:
            final_chunk["timp"] = {
                "channel_id": "0x" + channel_id.hex(),
                "job_id": "0x" + job_id.hex(),
                "actual_charge": int(actual_charge or 0),
                "replayed": True,
            }
        chunks.append(final_chunk)
    return chunks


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
        if (
            ("content" in decoded and isinstance(decoded.get("content"), str))
            or ("reasoning_content" in decoded and isinstance(decoded.get("reasoning_content"), str))
            or ("tool_calls" in decoded and isinstance(decoded.get("tool_calls"), list))
        ):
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
            raw_tool_calls = decoded.get("tool_calls")
            has_tool_calls = isinstance(raw_tool_calls, list) and len(raw_tool_calls) > 0
            raw_content = decoded.get("content")
            if isinstance(raw_content, str):
                content_val: str | None = raw_content
            else:
                content_val = None if has_tool_calls else ""
            message_obj: dict[str, Any] = {"role": "assistant", "content": content_val}
            if isinstance(decoded.get("reasoning_content"), str):
                message_obj["reasoning_content"] = decoded["reasoning_content"]
            if has_tool_calls:
                message_obj["tool_calls"] = raw_tool_calls
            completion: dict[str, Any] = {
                "id": f"chatcmpl-{job_id.hex()}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": str(decoded.get("model") or model),
                "choices": [
                    {
                        "index": 0,
                        "message": message_obj,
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
        raw_reasoning = message.get("reasoning_content")
        reasoning_content = raw_reasoning if isinstance(raw_reasoning, str) else ""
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
        if reasoning_content:
            _emit(
                {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [
                        {
                            "index": c_index,
                            "delta": {"reasoning_content": reasoning_content},
                            "finish_reason": None,
                        }
                    ],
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
        raw_tool_calls = message.get("tool_calls")
        if isinstance(raw_tool_calls, list) and raw_tool_calls:
            indexed_tc = [
                {"index": tc_idx, **dict(tc)}
                for tc_idx, tc in enumerate(raw_tool_calls)
                if isinstance(tc, Mapping)
            ]
            if indexed_tc:
                _emit(
                    {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{"index": c_index, "delta": {"tool_calls": indexed_tc}, "finish_reason": None}],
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


class LocalHTTPHandler(BaseHTTPRequestHandler):
    def _send_json(
        self,
        status: int,
        payload: Mapping[str, Any],
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        """Send the answer in one piece: macOS can lose a second one if part of the request was not read."""
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        out, self.wfile = self.wfile, io.BytesIO()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        out.write(self.wfile.getvalue() + raw)
        self.wfile = out


class _BuyerProxyHandler(LocalHTTPHandler):
    server: BuyerProxyServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr spam; callers can override if desired.
        return

    def _check_auth(self) -> bool:
        expected = f"Bearer {self.server.api_key}"
        provided = self.headers.get("Authorization", "")
        return secrets.compare_digest(provided, expected)

    def _send_error_json(
        self,
        status: int,
        message: str,
        err_type: str = "invalid_request_error",
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        self._send_json(status, {"error": {"message": message, "type": err_type}}, extra_headers=extra_headers)

    def _send_inference_error(self, exc: Exception) -> None:
        if not is_busy(exc):
            self._send_error_json(502, f"provider inference failed: {exc}", "upstream_error")
            return
        # A retry is the same job only with the same key. Without one it would be a new, second job.
        retry = "true" if self.headers.get("Idempotency-Key", "").strip() else "false"
        self._send_error_json(429, f"the provider is busy: {exc}", "provider_busy", {"x-should-retry": retry})

    def _send_completion(
        self,
        completion: Mapping[str, Any],
        *,
        channel_id: bytes,
        job_id: bytes,
        charge: int,
        stream: bool,
    ) -> None:
        timp_headers = {
            "x-timp-channel": "0x" + channel_id.hex(),
            "x-timp-job": "0x" + job_id.hex(),
            "x-timp-charge": str(charge),
        }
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

    def _try_recover_settled(
        self,
        channel: ChannelRecord,
        job_id: bytes,
        *,
        model: str,
    ) -> tuple[dict[str, Any], int] | None:
        """Attempt canonical on-chain recovery for a pending idempotent job if already settled."""
        rpc = self.server._get_rpc_for_chain(channel.chain_id)
        if rpc is None:
            return None
        try:
            reader = RecoveryReader(
                rpc,
                channel.contract,
                expected_chain_id=channel.chain_id,
                confirmations=self.server.reconcile_confirmations,
                chunk_size=DEFAULT_LOG_CHUNK_SIZE,
            )
            if reader.chain_id != channel.chain_id:
                return None
            anchor = reader.anchor_block()
            is_paid = bool(
                reader.contract.functions.paidJob(channel.channel_id, job_id).call(
                    block_identifier=int(anchor["number"])
                )
            )
            if not is_paid:
                return None
            from_block = (
                channel.opened_block
                if channel.opened_block is not None and channel.opened_block > 0
                else self.server.reconcile_from_block
            )
            recovered = reader.recover(
                channel.channel_id,
                job_id,
                self.server.wallet.reader_sk,
                from_block=from_block,
            )
            amount = self.server.wallet.signed_charge(
                rpc, channel.channel_id, job_id, recovered.tx_hash, package_hash=recovered.package_hash
            )
            completion = _normalize_completion_payload(
                recovered.plaintext, model=model, job_id=job_id
            )
            self.server.wallet.mark_settled(channel.channel_id, job_id, amount)
            return completion, amount
        except Exception:
            return None

    def _effective_attestation_verifier(self) -> AttestationVerifier | None:
        return (
            self.server.attestation_verifier
            if self.server.attestation_verifier is not None
            else self.server.wallet.attestation_verifier
        )

    def _effective_allow_dev_attestation(self) -> bool:
        return bool(
            self.server.allow_unverified_dev_attestation
            or self.server.wallet.allow_unverified_dev_attestation
        )

    def _ensure_provider_transport_pinned(self, channel: ChannelRecord) -> bytes | None:
        """Enforce HTTPS + SPKI attestation pinning before forwarding prompts.

        When `allow_unverified_dev_attestation=False` (default), a pin is reused only if it was
        verified under the same policy within `PIN_MAX_AGE_SEC`; otherwise the provider is
        appraised again before any prompt is sent.
        """
        scheme = urlsplit(channel.provider_url).scheme.lower()
        allow_http = self.server.allow_insecure_http or self.server.wallet.allow_insecure_http
        if scheme == "http":
            if not allow_http:
                raise RuntimeError(
                    "refusing plaintext HTTP provider URL; use HTTPS with attestation pinning "
                    "or set allow_insecure_http=True explicitly"
                )
            return None
        if scheme == "https":
            allow_dev = self._effective_allow_dev_attestation()
            pin = self.server.wallet.usable_tls_pin(channel, self._effective_attestation_verifier(), allow_dev)
            if pin is None:
                pin, _ = self.server.wallet.enroll_provider_tls_pin(
                    channel.provider_url,
                    expected_meter_addr=channel.meter_addr,
                    timeout=self.server.provider_timeout,
                    attestation_verifier=self._effective_attestation_verifier(),
                    allow_unverified_dev_attestation=allow_dev,
                )
            return pin
        raise RuntimeError(f"unsupported provider URL scheme: {scheme!r}")

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/health", "/healthz"):
            last_err = getattr(self.server, "_last_reconcile_error", None)
            payload: dict[str, Any] = {
                "status": "ok" if last_err is None else "degraded",
                "reconcile_ok": last_err is None,
            }
            if self._check_auth():
                payload["last_reconcile_error"] = last_err
            self._send_json(200, payload)
            return
        if not self._check_auth():
            self._send_error_json(401, "invalid or missing bearer token", "authentication_error")
            return
        if path != "/v1/models":
            self._send_error_json(404, f"unknown endpoint: {path}")
            return

        channels = [c for c in self.server.wallet.list_channels(active_only=True) if self.server.is_configured(c)]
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

        raw_idem_header = self.headers.get("Idempotency-Key")
        idempotency_key = (
            raw_idem_header.strip()
            if isinstance(raw_idem_header, str) and raw_idem_header.strip()
            else None
        )
        if self.server.require_idempotency_key and idempotency_key is None:
            self._send_error_json(
                400,
                "missing required Idempotency-Key header",
                "idempotency_key_required",
            )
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

        raw_temp = body.get("temperature")
        if raw_temp is not None and (isinstance(raw_temp, bool) or not isinstance(raw_temp, (int, float))):
            self._send_error_json(400, "temperature must be a number")
            return
        raw_cache_salt = body.get("cache_salt")
        if raw_cache_salt is not None and not isinstance(raw_cache_salt, str):
            self._send_error_json(400, "cache_salt must be a string")
            return
        raw_tools = body.get("tools")
        if raw_tools is not None and (
            not isinstance(raw_tools, list) or not all(isinstance(t, Mapping) for t in raw_tools)
        ):
            self._send_error_json(400, "tools must be a list of tool objects")
            return
        raw_tool_choice = body.get("tool_choice")
        if raw_tool_choice is not None and not isinstance(raw_tool_choice, (str, Mapping)):
            self._send_error_json(400, "tool_choice must be a string or object")
            return
        raw_parallel_tool_calls = body.get("parallel_tool_calls")
        if raw_parallel_tool_calls is not None and not isinstance(raw_parallel_tool_calls, bool):
            self._send_error_json(400, "parallel_tool_calls must be a boolean")
            return

        request_fingerprint = compute_request_fingerprint(
            model=model,
            messages=messages,
            max_tokens=raw_max_tokens,
            temperature=float(raw_temp) if raw_temp is not None else None,
            cache_salt=raw_cache_salt,
            tools=raw_tools,
            tool_choice=raw_tool_choice,
            parallel_tool_calls=raw_parallel_tool_calls,
        )

        selected: ChannelRecord | None = None
        request_salt: bytes | None = None
        voucher: JobVoucher | None = None
        voucher_sig: bytes | None = None
        pinned_spki: bytes | None = None

        # 0. Check logical-request idempotency BEFORE issuing any new payable voucher.
        if idempotency_key is not None:
            existing = self.server.wallet.take_up_job(idempotency_key)
            if existing is not None:
                if existing.request_fingerprint != request_fingerprint:
                    self._send_error_json(
                        409,
                        "Idempotency-Key conflict: request payload differs from original request",
                        "idempotency_conflict",
                    )
                    return
                if existing.status == "delivered" and existing.response_json is not None:
                    cached_completion = json.loads(existing.response_json)
                    self._send_completion(
                        cached_completion,
                        channel_id=existing.channel_id,
                        job_id=existing.job_id,
                        charge=existing.actual_charge or 0,
                        stream=stream,
                    )
                    return
                # Still pending: attempt on-chain recovery if settled, else reuse exact voucher.
                selected = self.server.wallet.get_channel(existing.channel_id)
                recovered = self._try_recover_settled(selected, existing.job_id, model=model)
                if recovered is not None:
                    rec_completion, rec_charge = recovered
                    self.server.wallet.record_idempotent_delivery(
                        idempotency_key, rec_completion, rec_charge
                    )
                    self._send_completion(
                        rec_completion,
                        channel_id=selected.channel_id,
                        job_id=existing.job_id,
                        charge=rec_charge,
                        stream=stream,
                    )
                    return
                request_salt = existing.request_salt
                voucher = existing.voucher
                voucher_sig = existing.voucher_sig

        # 1. Select funded channel and authorize a fresh voucher if not resuming an idempotent job.
        newly_signed = False
        if voucher is None:
            newly_signed = True
            now = int(time.time())
            candidates = [
                c
                for c in self.server.wallet.list_channels(model=model, active_only=True, now=now)
                if self.server.is_configured(c)
            ]
            if not candidates:
                self._send_error_json(402, f"no active funded channel for model {model!r}", "insufficient_quota")
                return

            candidates.sort(
                key=lambda c: (0 if c.model == model else 1, -self.server.wallet.channel_capacity(c.channel_id))
            )
            ceiling = 0
            for ch in candidates:
                est = compute_worst_case_ceiling(
                    messages,
                    raw_max_tokens,
                    ch.rates,
                    prompt_estimator=self.server.prompt_estimator,
                    tools=raw_tools,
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

            # Enforce HTTPS + SPKI attestation pinning BEFORE reserving a voucher or sending prompts.
            try:
                pinned_spki = self._ensure_provider_transport_pinned(selected)
            except Exception as exc:
                self._send_error_json(502, f"provider TLS attestation pinning failed: {exc}", "upstream_error")
                return

            request_salt = secrets.token_bytes(32)
            bound_job_id = canonical_request_job_id(
                request_salt,
                model=model,
                messages=messages,
                max_tokens=raw_max_tokens,
                temperature=float(raw_temp) if raw_temp is not None else None,
                cache_salt=raw_cache_salt,
                tools=raw_tools,
                tool_choice=raw_tool_choice,
                parallel_tool_calls=raw_parallel_tool_calls,
            )

            if idempotency_key is not None:
                try:
                    idem_rec, created = self.server.wallet.authorize_or_resume_job(
                        idempotency_key=idempotency_key,
                        request_fingerprint=request_fingerprint,
                        channel_id=selected.channel_id,
                        ceiling=ceiling,
                        valid_until=valid_until,
                        request_salt=request_salt,
                        job_id=bound_job_id,
                    )
                except IdempotencyConflictError as exc:
                    self._send_error_json(409, str(exc), "idempotency_conflict")
                    return
                except InsufficientChannelCapacityError as exc:
                    self._send_error_json(402, str(exc), "insufficient_quota")
                    return
                except ValueError as exc:
                    self._send_error_json(400, str(exc))
                    return

                newly_signed = created
                if not created:
                    if idem_rec.status == "delivered" and idem_rec.response_json is not None:
                        cached_completion = json.loads(idem_rec.response_json)
                        self._send_completion(
                            cached_completion,
                            channel_id=idem_rec.channel_id,
                            job_id=idem_rec.job_id,
                            charge=idem_rec.actual_charge or 0,
                            stream=stream,
                        )
                        return
                    selected = self.server.wallet.get_channel(idem_rec.channel_id)
                request_salt = idem_rec.request_salt
                voucher = idem_rec.voucher
                voucher_sig = idem_rec.voucher_sig
            else:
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

        assert selected is not None and request_salt is not None and voucher is not None and voucher_sig is not None

        if not self.server.is_configured(selected):  # A retry of a job that was sent under other settings.
            self._send_error_json(
                502,
                f"this Idempotency-Key's job was sent to {selected.provider_url!r} on chain {selected.chain_id}, "
                "which is not configured now",
                "upstream_error",
            )
            return

        if pinned_spki is None:
            try:
                pinned_spki = self._ensure_provider_transport_pinned(selected)
            except Exception as exc:
                self._send_error_json(502, f"provider TLS attestation pinning failed: {exc}", "upstream_error")
                return

        # 3. Forward to provider POST /v1/infer (live SSE when stream=True, sealed JSON otherwise).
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
        if raw_tools is not None:
            infer_payload["tools"] = raw_tools
        if raw_tool_choice is not None:
            infer_payload["tool_choice"] = raw_tool_choice
        if raw_parallel_tool_calls is not None:
            infer_payload["parallel_tool_calls"] = raw_parallel_tool_calls

        allow_http = self.server.allow_insecure_http or self.server.wallet.allow_insecure_http
        verifier = self._effective_attestation_verifier()
        allow_dev_attest = self._effective_allow_dev_attestation()

        if stream and self.server.provider_caller is default_provider_infer:
            infer_payload["stream"] = True
            if idempotency_key is not None:
                infer_payload["idempotency_key"] = idempotency_key
            try:
                try:
                    stream_iter = default_provider_infer_stream(
                        selected.provider_url,
                        infer_payload,
                        timeout=self.server.provider_timeout,
                        expected_spki_sha256=pinned_spki,
                        expected_meter_addr=selected.meter_addr,
                        allow_insecure_http=allow_http,
                        attestation_verifier=verifier,
                        allow_unverified_dev_attestation=allow_dev_attest,
                        idempotency_key=idempotency_key,
                    )
                except TLSPinMismatchError:
                    if verifier is None:
                        raise
                    rotated_pin, _ = self.server.wallet.enroll_provider_tls_pin(
                        selected.provider_url,
                        expected_meter_addr=selected.meter_addr,
                        timeout=self.server.provider_timeout,
                        attestation_verifier=verifier,
                        allow_unverified_dev_attestation=False,
                    )
                    stream_iter = default_provider_infer_stream(
                        selected.provider_url,
                        infer_payload,
                        timeout=self.server.provider_timeout,
                        expected_spki_sha256=rotated_pin,
                        expected_meter_addr=selected.meter_addr,
                        allow_insecure_http=allow_http,
                        attestation_verifier=verifier,
                        allow_unverified_dev_attestation=False,
                        idempotency_key=idempotency_key,
                    )
            except Exception as exc:
                if newly_signed and isinstance(exc, ProviderRestartedError):
                    self.server.wallet.release_unsent_job(voucher.job)
                self._send_inference_error(exc)
                return

            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("x-timp-channel", "0x" + selected.channel_id.hex())
            self.send_header("x-timp-job", "0x" + voucher.job.hex())
            self.end_headers()

            content_parts: list[str] = []
            reasoning_parts: list[str] = []
            tool_calls_acc: dict[int, dict[str, Any]] = {}
            verified_receipt = False
            try:
                for chunk in stream_iter:
                    if verified_receipt:
                        raise ValueError("unexpected SSE chunk received after verified TIMP delivery receipt")
                    if isinstance(chunk.get("error"), Mapping):
                        err = chunk["error"]
                        err_frame = (
                            f"data: {json.dumps({'error': {'message': str(err.get('message', '')), 'type': 'upstream_error'}}, separators=(',', ':'))}\n\n"
                        ).encode("utf-8")
                        self.wfile.write(err_frame)
                        self.wfile.flush()
                        return
                    choices = chunk.get("choices")
                    if isinstance(choices, list) and choices:
                        if len(choices) > 1:
                            raise ValueError(
                                f"SSE chunk contains {len(choices)} choices; only single-choice streams are supported"
                            )
                        delta = choices[0].get("delta") if isinstance(choices[0], Mapping) else None
                        if isinstance(delta, Mapping):
                            d_content = delta.get("content")
                            if isinstance(d_content, str) and d_content:
                                content_parts.append(d_content)
                            d_reasoning = delta.get("reasoning_content")
                            if isinstance(d_reasoning, str) and d_reasoning:
                                reasoning_parts.append(d_reasoning)
                            d_tool_calls = delta.get("tool_calls")
                            if isinstance(d_tool_calls, list) and d_tool_calls:
                                _merge_tool_call_deltas(tool_calls_acc, d_tool_calls)

                    if "timp" in chunk and isinstance(chunk["timp"], Mapping):
                        had_streamed_deltas = bool(content_parts or reasoning_parts or tool_calls_acc)
                        completion, charge = _verify_timp_stream_chunk(
                            self.server.wallet,
                            selected.channel_id,
                            voucher,
                            chunk,
                            "".join(content_parts),
                            streamed_reasoning="".join(reasoning_parts),
                            streamed_tool_calls=_finalize_merged_tool_calls(tool_calls_acc),
                            model=model,
                        )
                        verified_receipt = True
                        if idempotency_key is not None:
                            self.server.wallet.record_idempotent_delivery(
                                idempotency_key, completion, charge
                            )
                        if not had_streamed_deltas:
                            for replay_chunk in _synthesized_replay_delta_chunks(completion):
                                replay_frame = (
                                    f"data: {json.dumps(replay_chunk, separators=(',', ':'))}\n\n"
                                ).encode("utf-8")
                                self.wfile.write(replay_frame)
                                self.wfile.flush()

                    frame = f"data: {json.dumps(chunk, separators=(',', ':'))}\n\n".encode("utf-8")
                    self.wfile.write(frame)
                    self.wfile.flush()

                if not verified_receipt:
                    err_frame = (
                        f"data: {json.dumps({'error': {'message': 'stream ended without a valid TIMP delivery receipt; recover via RecoveryReader if settled on-chain', 'type': 'verification_error'}}, separators=(',', ':'))}\n\n"
                    ).encode("utf-8")
                    self.wfile.write(err_frame)
                    self.wfile.flush()
                    return

                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except Exception as exc:
                try:
                    err_frame = (
                        f"data: {json.dumps({'error': {'message': f'provider delivery failed cryptographic verification: {exc}', 'type': 'verification_error'}}, separators=(',', ':'))}\n\n"
                    ).encode("utf-8")
                    self.wfile.write(err_frame)
                    self.wfile.flush()
                except OSError:
                    pass
            finally:
                close_fn = getattr(stream_iter, "close", None)
                if callable(close_fn):
                    close_fn()
            return

        try:
            if self.server.provider_caller is default_provider_infer:
                try:
                    provider_resp = default_provider_infer(
                        selected.provider_url,
                        infer_payload,
                        timeout=self.server.provider_timeout,
                        expected_spki_sha256=pinned_spki,
                        expected_meter_addr=selected.meter_addr,
                        allow_insecure_http=allow_http,
                        attestation_verifier=verifier,
                        allow_unverified_dev_attestation=allow_dev_attest,
                    )
                except TLSPinMismatchError:
                    # M-22: Only allow authenticated pin rotation if attestation_verifier is
                    # configured and cryptographically verifies a fresh hardware quote for the
                    # exact same meter_address and new TLS key.
                    if verifier is None:
                        raise
                    rotated_pin, _ = self.server.wallet.enroll_provider_tls_pin(
                        selected.provider_url,
                        expected_meter_addr=selected.meter_addr,
                        timeout=self.server.provider_timeout,
                        attestation_verifier=verifier,
                        allow_unverified_dev_attestation=False,
                    )
                    provider_resp = default_provider_infer(
                        selected.provider_url,
                        infer_payload,
                        timeout=self.server.provider_timeout,
                        expected_spki_sha256=rotated_pin,
                        expected_meter_addr=selected.meter_addr,
                        allow_insecure_http=allow_http,
                        attestation_verifier=verifier,
                        allow_unverified_dev_attestation=False,
                    )
            else:
                provider_resp = self.server.provider_caller(
                    selected.provider_url,
                    infer_payload,
                    timeout=self.server.provider_timeout,
                )
        except Exception as exc:
            if newly_signed and isinstance(exc, ProviderRestartedError):
                self.server.wallet.release_unsent_job(voucher.job)
            self._send_inference_error(exc)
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
        if idempotency_key is not None:
            self.server.wallet.record_idempotent_delivery(idempotency_key, completion, charge)

        # 5. Return standard OpenAI JSON or buffered SSE stream.
        self._send_completion(
            completion,
            channel_id=selected.channel_id,
            job_id=voucher.job,
            charge=charge,
            stream=stream,
        )


class LocalHTTPServer(ThreadingHTTPServer):
    """An HTTP server for programs on this computer, whose refusals always arrive."""

    def shutdown_request(self, request: Any) -> None:
        """Read what a refused request still sends, for a second at most.

        To close with unread data resets the connection. macOS can then lose the answer, and the caller waits.
        """
        deadline = time.monotonic() + 1.0
        try:
            request.shutdown(socket.SHUT_WR)
            while (left := deadline - time.monotonic()) > 0:
                request.settimeout(left)
                if not request.recv(65_536):
                    break
        except OSError:
            pass
        self.close_request(request)


class BuyerProxyServer(LocalHTTPServer):
    """Standalone OpenAI-compatible HTTP proxy backed by `BuyerWallet`."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128  # The default of 5 resets connections when requests arrive together.

    def is_configured(self, channel: ChannelRecord) -> bool:
        return channel_is_configured(channel, self.chain_id, self.contract, self.provider_urls)

    def __init__(
        self,
        server_address: tuple[str, int],
        wallet: BuyerWallet,
        api_key: str,
        *,
        default_max_tokens: int = DEFAULT_MAX_TOKENS,
        voucher_ttl: int = 7200,
        provider_timeout: float = 120.0,
        provider_caller: Callable[..., dict[str, Any]] = default_provider_infer,
        prompt_estimator: Callable[[Sequence[Mapping[str, Any]]], int] = estimate_prompt_tokens,
        allow_insecure_http: bool = False,
        require_idempotency_key: bool = True,
        attestation_verifier: AttestationVerifier | None = None,
        allow_unverified_dev_attestation: bool = False,
        reconcile_rpc: Web3 | str | None = None,
        reconcile_chain_id: int | None = None,
        rpc_by_chain: Mapping[int, Web3 | str] | None = None,
        reconcile_interval: float = 30.0,
        reconcile_confirmations: int | None = None,
        reconcile_from_block: int = 0,
        reconcile_on_startup: bool = True,
        chain_id: int | None = None,
        contract: str | None = None,
        provider_urls: Sequence[str] = (),
    ) -> None:
        if not api_key:
            raise ValueError("api_key must be non-empty")
        if default_max_tokens <= 0:
            raise ValueError("default_max_tokens must be positive")
        if voucher_ttl <= 0:
            raise ValueError("voucher_ttl must be positive")
        if reconcile_interval < 0:
            raise ValueError("reconcile_interval must be non-negative")
        if reconcile_chain_id is not None and (
            isinstance(reconcile_chain_id, bool) or not isinstance(reconcile_chain_id, int)
        ):
            raise ValueError("reconcile_chain_id must be an integer")
        rpc_by_chain_map: dict[int, Web3 | str] = (
            {int(chain_id): rpc for chain_id, rpc in rpc_by_chain.items()}
            if rpc_by_chain is not None
            else {}
        )
        if reconcile_rpc is not None and reconcile_chain_id is None:
            if not rpc_by_chain_map or all(
                existing is not reconcile_rpc and existing != reconcile_rpc
                for existing in rpc_by_chain_map.values()
            ):
                raise ValueError(
                    "reconcile_chain_id is required when reconcile_rpc is configured"
                )

        self.wallet = wallet
        self.chain_id = chain_id
        self.contract = contract
        self.provider_urls = tuple(provider_urls)
        self.api_key = api_key
        self.default_max_tokens = default_max_tokens
        self.voucher_ttl = voucher_ttl
        self.provider_timeout = provider_timeout
        self.provider_caller = provider_caller
        self.prompt_estimator = prompt_estimator
        self.allow_insecure_http = bool(allow_insecure_http)
        self.require_idempotency_key = bool(require_idempotency_key)
        self.attestation_verifier: AttestationVerifier | None = attestation_verifier
        self.allow_unverified_dev_attestation = bool(allow_unverified_dev_attestation)
        self.reconcile_rpc = reconcile_rpc
        self.reconcile_chain_id: int | None = (
            int(reconcile_chain_id) if reconcile_chain_id is not None else None
        )
        self._pinned_reconcile_rpc_chain_id: int | None = self.reconcile_chain_id
        self.rpc_by_chain: dict[int, Web3 | str] = rpc_by_chain_map
        self._web3_cache: dict[tuple[int, str], Web3] = {}
        self._web3_cache_lock = threading.Lock()
        self.reconcile_interval = float(reconcile_interval)
        self.reconcile_confirmations = reconcile_confirmations
        self.reconcile_from_block = int(reconcile_from_block)
        self.reconcile_on_startup = bool(reconcile_on_startup)
        self._thread: threading.Thread | None = None
        self._reconcile_stop = threading.Event()
        self._reconcile_thread: threading.Thread | None = None
        self._last_reconcile_error: str | None = None
        self._reconcile_error_count: int = 0
        super().__init__(server_address, _BuyerProxyHandler)

    def _get_or_create_web3(self, chain_id: int, rpc: Web3 | str) -> Web3:
        """Return a cached `Web3` instance per `(chain_id, rpc_url)` to avoid leaking HTTP sessions."""
        if not isinstance(rpc, str):
            return rpc
        key = (int(chain_id), rpc)
        with self._web3_cache_lock:
            cached = self._web3_cache.get(key)
            if cached is None:
                cached = Web3(_NodeConnection(rpc))
                self._web3_cache[key] = cached
            return cached

    def _get_rpc_for_chain(self, chain_id: int) -> Web3 | None:
        cid = int(chain_id)
        rpc = self.rpc_by_chain.get(cid)
        if rpc is not None:
            return self._get_or_create_web3(cid, rpc)
        if self.reconcile_rpc is not None and self.reconcile_chain_id == cid:
            return self._get_or_create_web3(cid, self.reconcile_rpc)
        return None

    def _get_reconcile_rpcs(self) -> list[tuple[int, Web3]]:
        """Return configured `(expected_chain_id, Web3)` pairs for strict chain-pinned reconciliation."""
        pairs: list[tuple[int, Web3]] = []
        raw_configured: list[Web3 | str] = []
        for chain_id, rpc in self.rpc_by_chain.items():
            cid = int(chain_id)
            w3 = self._get_or_create_web3(cid, rpc)
            pairs.append((cid, w3))
            raw_configured.append(rpc)
        if self.reconcile_rpc is not None and all(
            existing is not self.reconcile_rpc and existing != self.reconcile_rpc
            for existing in raw_configured
        ):
            if self._pinned_reconcile_rpc_chain_id is None:
                raise ValueError(
                    "reconcile_chain_id is required when reconcile_rpc is configured"
                )
            cid = int(self._pinned_reconcile_rpc_chain_id)
            w3 = self._get_or_create_web3(cid, self.reconcile_rpc)
            pairs.append((cid, w3))
        return pairs

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        display_host = "127.0.0.1" if host in ("0.0.0.0", "") else host
        return f"http://{display_host}:{port}"

    def reconcile_once(self) -> dict[str, int]:
        """Run one pass of unfinished channel-open resumption and voucher reconciliation across all configured chains."""
        rpcs = self._get_reconcile_rpcs()
        totals = {"settled": 0, "settled_pending_amount": 0, "expired": 0}
        if not rpcs:
            return totals
        for expected_chain_id, w3 in rpcs:
            try:
                self.wallet.resume_open_intents(
                    w3,
                    expected_chain_id=expected_chain_id,
                    confirmations=self.reconcile_confirmations,
                    wait_for_confirmations=False,
                    track_only=True,
                )
            except Exception as exc:
                self._reconcile_error_count += 1
                self._last_reconcile_error = f"chain {expected_chain_id} resume_open_intents: {exc}"
                _LOG.warning(
                    "BuyerProxyServer resume_open_intents failed on chain %s: %s",
                    expected_chain_id,
                    exc,
                    exc_info=True,
                )
            try:
                res = self.wallet.reconcile_expired(
                    w3,
                    expected_chain_id=expected_chain_id,
                    confirmations=self.reconcile_confirmations,
                    from_block=self.reconcile_from_block if self.reconcile_from_block > 0 else None,
                )
                totals["settled"] += int(res.get("settled", 0))
                totals["settled_pending_amount"] += int(res.get("settled_pending_amount", 0))
                totals["expired"] += int(res.get("expired", 0))
            except Exception as exc:
                self._reconcile_error_count += 1
                self._last_reconcile_error = f"chain {expected_chain_id} reconcile_expired: {exc}"
                _LOG.warning(
                    "BuyerProxyServer reconcile_expired failed on chain %s: %s",
                    expected_chain_id,
                    exc,
                    exc_info=True,
                )
                # Isolate transient per-chain RPC errors so other chains still reconcile.
                if len(rpcs) == 1:
                    raise
                continue
        return totals

    def _reconcile_loop(self) -> None:
        while not self._reconcile_stop.wait(self.reconcile_interval):
            try:
                self.reconcile_once()
            except Exception as exc:
                # Transient RPC errors must not kill the background reconciliation thread.
                self._reconcile_error_count += 1
                self._last_reconcile_error = f"reconcile_once: {exc}"
                _LOG.warning(
                    "BuyerProxyServer background reconcile_once failed: %s",
                    exc,
                    exc_info=True,
                )
                continue

    def start_background(self) -> threading.Thread:
        """Start serving requests (and optional startup/periodic reconciliation) in daemon threads."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        if self.rpc_by_chain or self.reconcile_rpc is not None:
            if self.reconcile_on_startup:
                try:
                    self.reconcile_once()
                except Exception as exc:
                    self._reconcile_error_count += 1
                    self._last_reconcile_error = f"startup reconcile_once: {exc}"
                    _LOG.warning(
                        "BuyerProxyServer startup reconcile_once failed: %s",
                        exc,
                        exc_info=True,
                    )
            if self.reconcile_interval > 0:
                self._reconcile_stop.clear()
                self._reconcile_thread = threading.Thread(
                    target=self._reconcile_loop,
                    name="timp-buyer-reconciler",
                    daemon=True,
                )
                self._reconcile_thread.start()
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        """Shut down the HTTP server and join its background threads if started."""
        self._reconcile_stop.set()
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        if self._reconcile_thread is not None:
            self._reconcile_thread.join(timeout=5.0)
            self._reconcile_thread = None


# ---------------------------------------------------------------------------
# CLI Entrypoint (`python -m timp.buyer <subcommand>`)
# ---------------------------------------------------------------------------


def _read_secret_file(path_str: str, label: str) -> str:
    content = Path(path_str).read_text(encoding="utf-8").strip()
    if not content:
        raise ValueError(f"{label} file is empty: {path_str}")
    return content


def _resolve_buyer_private_key(key_file: str | None) -> str:
    if key_file:
        return _read_secret_file(key_file, "private_key")
    raw = os.environ.get("TIMP_BUYER_PRIVATE_KEY")
    if not raw or not raw.strip():
        raise ValueError(
            "--private-key-file or TIMP_BUYER_PRIVATE_KEY environment variable is required"
        )
    return raw.strip()


def _resolve_bearer_token(token_file: str | None) -> str:
    if token_file:
        return _read_secret_file(token_file, "bearer_token")
    raw = os.environ.get("TIMP_PROXY_TOKEN")
    if not raw or not raw.strip():
        raise ValueError(
            "--bearer-token-file or TIMP_PROXY_TOKEN environment variable is required"
        )
    return raw.strip()


_READER_KEY_ADVICE = (
    "Restore the reader key file of this wallet file. If it is lost, use a new wallet file and get your deposits back "
    "with `timp reclaim --from-block N`, where N is a block before your first deposit."
)


def _has_open_channel(db_path: str | Path) -> bool:
    if str(db_path) == ":memory:" or not Path(db_path).exists():
        return False
    db = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        return db.execute("SELECT 1 FROM channels WHERE closed = 0 LIMIT 1").fetchone() is not None
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc):
            return False
        raise
    finally:
        db.close()


def _write_new_key_file(path: Path, content: str) -> None:
    """Write a secret file that is complete and on disk when its name appears. Never replaces a file."""
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")  # Mode 0600.
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)  # Raises FileExistsError if another process was first.
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.unlink(temporary)


def _resolve_reader_private_key(
    key_file: str | None,
    *,
    allow_none: bool = False,
    db_path: str | Path | None = None,
) -> X25519PrivateKey | None:
    if key_file:
        path = Path(key_file)
        if path.exists():
            try:
                content = path.read_text(encoding="utf-8").strip()
                return X25519PrivateKey(_normalize_bytes32(content, "reader_key_file"))
            except ValueError:  # `from None`: the cause can quote the content.
                raise ValueError(f"the reader key file {path} is empty or broken. {_READER_KEY_ADVICE}") from None
        # A new key cannot open the answers of channels that were funded with another one.
        if db_path is not None and _has_open_channel(db_path):
            raise ValueError(f"the reader key file {path} is missing. {_READER_KEY_ADVICE}")
        path.parent.mkdir(parents=True, exist_ok=True)
        sk = X25519PrivateKey.generate()
        _write_new_key_file(path, bytes(sk).hex() + "\n")
        return sk
    raw = os.environ.get("TIMP_READER_PRIVATE_KEY")
    if raw and raw.strip():
        return X25519PrivateKey(_normalize_bytes32(raw.strip(), "reader_key"))
    if allow_none:
        return None
    raise ValueError(
        "--reader-key-file or TIMP_READER_PRIVATE_KEY environment variable is required"
    )


def _parse_rates_arg(raw: str) -> tuple[int, int, int, int]:
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 4:
        raise ValueError("--rates must be 4 comma-separated integers")
    vals: list[int] = []
    for part in parts:
        try:
            v = int(part)
        except ValueError as exc:
            raise ValueError("--rates must contain valid integers") from exc
        if v < 0 or v >= (1 << 32):
            raise ValueError("--rates values must be uint32 (0 <= v < 2^32)")
        vals.append(v)
    return (vals[0], vals[1], vals[2], vals[3])


def _add_common_buyer_args(parser: argparse.ArgumentParser, *, suppress_defaults: bool = False) -> None:
    default_val: Any = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument(
        "--db",
        default=default_val,
        help="Path to the buyer SQLite wallet database.",
    )
    parser.add_argument(
        "--private-key-file",
        default=default_val,
        help="Path to file containing buyer EVM private key hex (falls back to TIMP_BUYER_PRIVATE_KEY env var).",
    )
    parser.add_argument(
        "--reader-key-file",
        default=default_val,
        help="Path to load or auto-generate (mode 0600) the 32-byte hex X25519 reader private key (falls back to TIMP_READER_PRIVATE_KEY env var).",
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m timp.buyer",
        description="TIMP buyer wallet, channel lifecycle, and OpenAI-compatible proxy CLI.",
    )
    _add_common_buyer_args(parser, suppress_defaults=False)

    common_parent = argparse.ArgumentParser(add_help=False)
    _add_common_buyer_args(common_parent, suppress_defaults=True)

    subparsers = parser.add_subparsers(dest="command", required=True)

    # open-channel
    p_open = subparsers.add_parser(
        "open-channel",
        parents=[common_parent],
        help="Fund and activate a new DeliveryChannel on-chain.",
    )
    p_open.add_argument("--rpc-url", required=True, help="JSON-RPC endpoint URL.")
    p_open.add_argument(
        "--expected-chain-id",
        type=int,
        default=None,
        help="Expected EVM chain ID; refuses to broadcast if RPC chain_id mismatches.",
    )
    p_open.add_argument("--contract", required=True, help="DeliveryChannel contract address.")
    p_open.add_argument("--provider-url", required=True, help="Provider base URL.")
    p_open.add_argument("--provider-addr", required=True, help="Provider payout address.")
    p_open.add_argument("--meter-addr", required=True, help="Enclave meter signer address.")
    p_open.add_argument("--model", default="", help="Model identifier served by the channel.")
    p_open.add_argument("--deposit", type=int, required=True, help="Channel deposit in micro-USDC.")
    p_open.add_argument(
        "--deadline-seconds",
        type=int,
        default=7200,
        help="Channel lifetime in seconds from now (default: 7200).",
    )
    p_open.add_argument(
        "--rates",
        default="300000,60000,1200000,1200000",
        help="4 comma-separated uint32 rates (default: 300000,60000,1200000,1200000).",
    )
    p_open.add_argument(
        "--confirmations",
        type=int,
        default=15,
        help="Confirmation depth required before channel activation (default: 15).",
    )
    p_open.add_argument(
        "--allow-unverified-dev-attestation",
        action="store_true",
        help="Allow unverified dev-software attestation reports (dev/testing only).",
    )
    p_open.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Allow plaintext http:// provider URLs (dev/testing only).",
    )

    # resume-intents
    p_resume = subparsers.add_parser(
        "resume-intents",
        parents=[common_parent],
        help="Inspect and safely resume unfinished channel_open_intents.",
    )
    p_resume.add_argument("--rpc-url", required=True, help="JSON-RPC endpoint URL.")
    p_resume.add_argument(
        "--expected-chain-id",
        type=int,
        default=None,
        help="Expected EVM chain ID; refuses to run if RPC chain_id mismatches.",
    )
    p_resume.add_argument(
        "--confirmations",
        type=int,
        default=None,
        help="Optional minimum confirmation depth override.",
    )
    p_resume.add_argument(
        "--wait",
        action="store_true",
        help="Wait for confirmations before returning.",
    )
    p_resume.add_argument(
        "--rebroadcast-unseen",
        action="store_true",
        help="Re-broadcast unseen pre-broadcast crash intents using the exact same salt/terms/deposit.",
    )

    # proxy
    p_proxy = subparsers.add_parser(
        "proxy",
        parents=[common_parent],
        help="Run the OpenAI-compatible BuyerProxyServer.",
    )
    p_proxy.add_argument("--chain-id", type=int, required=True, help="Chain of the deposits to use.")
    p_proxy.add_argument("--contract", required=True, help="DeliveryChannel contract of the deposits to use.")
    p_proxy.add_argument(
        "--provider-url",
        action="append",
        required=True,
        help="Provider whose deposits may be used. Repeat for several.",
    )
    p_proxy.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_proxy.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787).")
    p_proxy.add_argument(
        "--bearer-token-file",
        default=None,
        help="Path to file containing proxy bearer token (falls back to TIMP_PROXY_TOKEN env var).",
    )
    p_proxy.add_argument(
        "--reconcile-rpc",
        default=None,
        help="Optional JSON-RPC URL for background voucher reconciliation.",
    )
    p_proxy.add_argument(
        "--reconcile-chain-id",
        type=int,
        default=None,
        help="Expected chain ID for --reconcile-rpc.",
    )
    p_proxy.add_argument(
        "--allow-unverified-dev-attestation",
        action="store_true",
        help="Allow unverified dev-software attestation reports (dev/testing only).",
    )
    p_proxy.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Allow plaintext http:// provider URLs (dev/testing only).",
    )

    # status
    subparsers.add_parser(
        "status",
        parents=[common_parent],
        help="Print JSON summary of active channels, capacities, and voucher counts.",
    )

    # close
    p_close = subparsers.add_parser(
        "close",
        parents=[common_parent],
        help="Call DeliveryChannel.close(channel) after deadline.",
    )
    p_close.add_argument("--rpc-url", required=True, help="JSON-RPC endpoint URL.")
    p_close.add_argument(
        "--expected-chain-id",
        type=int,
        default=None,
        help="Expected EVM chain ID; refuses to broadcast if RPC chain_id mismatches.",
    )
    p_close.add_argument("--contract", required=True, help="DeliveryChannel contract address.")
    p_close.add_argument("--channel", required=True, help="32-byte hex channel ID to close.")

    # withdraw
    p_withdraw = subparsers.add_parser(
        "withdraw",
        parents=[common_parent],
        help="Withdraw accrued buyer USDC credit from DeliveryChannel.",
    )
    p_withdraw.add_argument("--rpc-url", required=True, help="JSON-RPC endpoint URL.")
    p_withdraw.add_argument(
        "--expected-chain-id",
        type=int,
        default=None,
        help="Expected EVM chain ID; refuses to broadcast if RPC chain_id mismatches.",
    )
    p_withdraw.add_argument("--contract", required=True, help="DeliveryChannel contract address.")
    p_withdraw.add_argument(
        "--to",
        default=None,
        help="Optional recipient address (uses withdrawTo if set, else withdraw).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "open-channel":
            if not args.db:
                raise ValueError("--db is required for open-channel")
            if args.deadline_seconds <= 0:
                raise ValueError("--deadline-seconds must be positive")
            privkey = _resolve_buyer_private_key(args.private_key_file)
            reader_sk = _resolve_reader_private_key(
                args.reader_key_file,
                allow_none=(args.db == ":memory:"),
                db_path=args.db,
            )
            rates = _parse_rates_arg(args.rates)
            deadline = int(time.time()) + int(args.deadline_seconds)

            with BuyerWallet(
                args.db,
                privkey,
                reader_sk,
                allow_insecure_http=bool(args.allow_insecure_http),
                allow_unverified_dev_attestation=bool(args.allow_unverified_dev_attestation),
            ) as wallet:
                ch_id = wallet.open_channel(
                    rpc_or_w3=args.rpc_url,
                    contract_address=args.contract,
                    provider_url=args.provider_url,
                    provider_addr=args.provider_addr,
                    meter_addr=args.meter_addr,
                    rates=rates,
                    deposit=int(args.deposit),
                    deadline=deadline,
                    model=args.model,
                    confirmations=int(args.confirmations),
                    expected_chain_id=args.expected_chain_id,
                )
            print(
                json.dumps(
                    {
                        "channel_id": "0x" + ch_id.hex(),
                        "deposit": int(args.deposit),
                        "deadline": deadline,
                    },
                    indent=2,
                ),
                flush=True,
            )
            return 0

        if args.command == "resume-intents":
            if not args.db:
                raise ValueError("--db is required for resume-intents")
            privkey = _resolve_buyer_private_key(args.private_key_file)
            reader_sk = _resolve_reader_private_key(
                args.reader_key_file,
                allow_none=(args.db == ":memory:"),
                db_path=args.db,
            )
            with BuyerWallet(args.db, privkey, reader_sk) as wallet:
                summary = wallet.resume_open_intents(
                    args.rpc_url,
                    expected_chain_id=args.expected_chain_id,
                    confirmations=args.confirmations,
                    wait_for_confirmations=bool(args.wait),
                    rebroadcast_unseen=bool(args.rebroadcast_unseen),
                    # Without the flag, only follow opens that were already sent.
                    track_only=not args.rebroadcast_unseen,
                )
                intents = [
                    {
                        "intent_id": intent.intent_id,
                        "channel_id": "0x" + intent.expected_channel_id.hex(),
                        "chain_id": intent.chain_id,
                        "contract": intent.contract,
                        "deposit": intent.deposit,
                        "status": intent.status,
                        "approve_tx_hash": intent.approve_tx_hash,
                        "open_tx_hash": intent.open_tx_hash,
                        "opened_block": intent.opened_block,
                        "confirmations": intent.confirmations,
                    }
                    for intent in wallet.list_open_intents()
                ]
            print(
                json.dumps(
                    {
                        "summary": summary,
                        "intents": intents,
                    },
                    indent=2,
                ),
                flush=True,
            )
            return 0

        if args.command == "proxy":
            if not args.db:
                raise ValueError("--db is required for proxy")
            bearer_token = _resolve_bearer_token(args.bearer_token_file)
            privkey = _resolve_buyer_private_key(args.private_key_file)
            reader_sk = _resolve_reader_private_key(
                args.reader_key_file,
                allow_none=(args.db == ":memory:"),
                db_path=args.db,
            )

            with BuyerWallet(
                args.db,
                privkey,
                reader_sk,
                allow_insecure_http=bool(args.allow_insecure_http),
                allow_unverified_dev_attestation=bool(args.allow_unverified_dev_attestation),
            ) as wallet:
                server = BuyerProxyServer(
                    (args.host, int(args.port)),
                    wallet,
                    api_key=bearer_token,
                    allow_insecure_http=bool(args.allow_insecure_http),
                    allow_unverified_dev_attestation=bool(args.allow_unverified_dev_attestation),
                    reconcile_rpc=args.reconcile_rpc,
                    reconcile_chain_id=args.reconcile_chain_id,
                    chain_id=args.chain_id,
                    contract=args.contract,
                    provider_urls=args.provider_url,
                )
                stop_event = threading.Event()

                def _handle_signal(_signum: int, _frame: Any) -> None:
                    stop_event.set()

                prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
                prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
                try:
                    server.start_background()
                    print(
                        f"[buyer-proxy] Listening on {server.base_url} (buyer={wallet.buyer_address})",
                        file=sys.stderr,
                        flush=True,
                    )
                    while not stop_event.is_set():
                        stop_event.wait(0.5)
                    print("[buyer-proxy] Shutting down...", file=sys.stderr, flush=True)
                finally:
                    signal.signal(signal.SIGINT, prev_sigint)
                    signal.signal(signal.SIGTERM, prev_sigterm)
                    server.stop()
            return 0

        if args.command == "status":
            if not args.db:
                raise ValueError("--db is required for status")
            privkey = _resolve_buyer_private_key(args.private_key_file)
            reader_sk = _resolve_reader_private_key(
                args.reader_key_file,
                allow_none=(args.db == ":memory:"),
                db_path=args.db,
            )
            with BuyerWallet(args.db, privkey, reader_sk) as wallet:
                channels = wallet.list_channels(active_only=True)
                channel_entries: list[dict[str, Any]] = []
                for ch in channels:
                    channel_entries.append(
                        {
                            "channel_id": "0x" + ch.channel_id.hex(),
                            "chain_id": ch.chain_id,
                            "contract": ch.contract,
                            "provider_url": ch.provider_url,
                            "provider_addr": ch.provider_addr,
                            "meter_addr": ch.meter_addr,
                            "model": ch.model,
                            "deposit": ch.deposit,
                            "remaining_capacity": wallet.channel_capacity(ch.channel_id),
                            "outstanding_ceiling": wallet.outstanding_ceiling(ch.channel_id),
                            "deadline": ch.deadline,
                            "rates": list(ch.rates),
                            "vouchers_by_status": wallet.voucher_counts_by_status(ch.channel_id),
                        }
                    )
                report = {
                    "buyer": wallet.buyer_address,
                    "reader_public_key": "0x" + wallet.reader_public_key.hex(),
                    "channels": channel_entries,
                    "voucher_counts": wallet.voucher_counts_by_status(),
                }
            print(json.dumps(report, indent=2), flush=True)
            return 0

        if args.command == "close":
            privkey = _resolve_buyer_private_key(args.private_key_file)
            ch_id = _normalize_bytes32(args.channel, "channel")
            reader_sk = _resolve_reader_private_key(
                args.reader_key_file,
                allow_none=True,
                db_path=args.db,
            )
            use_db = args.db if (args.db and (args.db == ":memory:" or reader_sk is not None)) else ":memory:"
            with BuyerWallet(use_db, privkey, reader_sk) as wallet:
                tx_hash = wallet.close_channel(
                    args.rpc_url,
                    args.contract,
                    ch_id,
                    expected_chain_id=args.expected_chain_id,
                )
            if args.db and args.db != ":memory:" and use_db == ":memory:" and Path(args.db).exists():
                conn = sqlite3.connect(args.db, timeout=30.0)
                try:
                    conn.execute("UPDATE channels SET closed = 1 WHERE channel_id = ?", (ch_id,))
                    conn.commit()
                finally:
                    conn.close()
            print(
                json.dumps(
                    {
                        "channel_id": "0x" + ch_id.hex(),
                        "tx_hash": tx_hash,
                    },
                    indent=2,
                ),
                flush=True,
            )
            return 0

        if args.command == "withdraw":
            privkey = _resolve_buyer_private_key(args.private_key_file)
            with BuyerWallet(":memory:", privkey) as wallet:
                tx_hash, amount = wallet.withdraw(
                    args.rpc_url,
                    args.contract,
                    to=args.to,
                    expected_chain_id=args.expected_chain_id,
                )
                recipient = to_checksum_address(args.to) if args.to else wallet.buyer_address
            print(
                json.dumps(
                    {
                        "tx_hash": tx_hash,
                        "amount": amount,
                        "to": recipient,
                    },
                    indent=2,
                ),
                flush=True,
            )
            return 0

        raise ValueError(f"unknown command: {args.command!r}")
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
