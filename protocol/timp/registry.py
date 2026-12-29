"""Provider discovery registry, EIP-191 manifest verification, and TEE measurement allowlists.

Provides zero-extra-dependency primitives (stdlib + `eth_account` / `eth_utils`) for:
- `ProviderEntry`: normalized metadata, pricing, GPU capability, and expected TEE
  measurements/pins for a TIMP inference provider.
- `RegistryManifest`: versioned manifest container with canonical JSON serialization
  and EIP-191 (`eth_account.messages.encode_defunct`) signing & verification.
- `ProviderRegistry`: thread-safe provider selection with model/chain/GPU filtering,
  priority + price sorting, TTL-based health failover, and measurement allowlist
  enforcement against provider attestation reports.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import struct
import threading
import time
from typing import Any, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

_STDLIB_URLOPEN = urlopen

from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import to_checksum_address

_MAX_MANIFEST_BYTES = 4 * 1024 * 1024  # 4 MiB
_TDX_TEE_TYPE = 0x00000081
# Real-money chains where an entry must pin the full boot chain, not only firmware + RTMR3.
FULL_MEASUREMENT_CHAIN_IDS = frozenset({8453})
TDX_REGISTERS = ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
_LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def lacks_required_registers(entry: "ProviderEntry") -> bool:
    """Return True when `entry` is on a real-money chain but does not pin every TDX register."""
    return entry.chain_id in FULL_MEASUREMENT_CHAIN_IDS and any(
        getattr(entry, f"expected_{r}") is None for r in TDX_REGISTERS
    )


def _validate_registry_url(url: str, *, allow_localhost_http: bool = True) -> tuple[str, bool]:
    """Validate that a registry URL uses HTTPS (or localhost HTTP if permitted).

    Returns `(cleaned_url, is_localhost_http)`.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url must be a non-empty string")
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        if not host:
            raise ValueError(f"invalid registry URL: {url!r}")
        return cleaned, False
    if allow_localhost_http and scheme == "http" and host in _LOCALHOST_HOSTS:
        return cleaned, True
    raise ValueError(
        "registry URL must use https:// "
        f"(plaintext http:// is only allowed for localhost/127.0.0.1), got {url!r}"
    )


class _SafeRegistryRedirectHandler(HTTPRedirectHandler):
    """Redirect handler that forbids HTTPS->HTTP downgrades and non-HTTPS targets."""

    def __init__(self, *, allow_localhost_http: bool) -> None:
        super().__init__()
        self._allow_localhost_http = allow_localhost_http

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        _validate_registry_url(newurl, allow_localhost_http=self._allow_localhost_http)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _normalize_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url must be a non-empty string")
    cleaned = url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"invalid provider URL: {url!r}")
    return cleaned


def _normalize_hex(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty hex string")
    cleaned = value.strip().lower()
    body = cleaned[2:] if cleaned.startswith("0x") else cleaned
    if not body:
        raise ValueError(f"{field_name} must be a non-empty hex string")
    try:
        bytes.fromhex(body)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not valid hex") from exc
    return body


def _validate_int(
    value: Any,
    *,
    field_name: str,
    min_value: Optional[int] = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    if min_value is not None and value < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}")
    return value


def _parse_iso8601_timestamp(value: Any, *, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC `datetime`."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty ISO-8601 timestamp string")
    cleaned = value.strip()
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not a valid ISO-8601 timestamp: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _read_bounded(stream: Any, max_bytes: int, label: str = "manifest") -> bytes:
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeded maximum allowed size ({max_bytes} bytes)")
    return bytes(data)


def _decode_quote_bytes(raw_quote: Any) -> Optional[bytes]:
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


def _extract_tdx_quote_measurements(quote_bytes: bytes) -> dict[str, str]:
    """Parse MRTD and RTMR0..3 from an Intel TDX DCAP Quote (v4 or v5)."""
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

    if len(quote_bytes) < body_offset + body_size:
        raise ValueError("TDX quote truncated before end of report body")
    body = quote_bytes[body_offset : body_offset + body_size]
    return {
        "mrtd": body[136:184].hex(),
        "rtmr0": body[328:376].hex(),
        "rtmr1": body[376:424].hex(),
        "rtmr2": body[424:472].hex(),
        "rtmr3": body[472:520].hex(),
    }


def _extract_report_measurement(
    report: Mapping[str, Any],
    field_name: str,
    quote_measurements: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Resolve a measurement register from a parsed TDX quote or report mapping."""
    reported_val: Optional[str] = None
    top_level = report.get(field_name)
    if isinstance(top_level, str) and top_level.strip():
        reported_val = _normalize_hex(top_level, field_name=f"report.{field_name}")
    else:
        nested = report.get("measurements")
        if isinstance(nested, Mapping):
            nested_val = nested.get(field_name)
            if isinstance(nested_val, str) and nested_val.strip():
                reported_val = _normalize_hex(
                    nested_val, field_name=f"report.measurements.{field_name}"
                )

    if quote_measurements is not None and field_name in quote_measurements:
        quote_val = quote_measurements[field_name]
        if reported_val is not None and not secrets.compare_digest(reported_val, quote_val):
            raise ValueError(
                f"attestation report {field_name} disagrees with embedded TDX quote {field_name}"
            )
        return quote_val

    return reported_val


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class ProviderEntry:
    """Registry entry describing a TIMP inference provider and its expected TEE pins."""

    provider_id: str
    url: str
    models: list[str]
    chain_id: int
    contract_address: str
    expected_mrtd: Optional[str] = None
    expected_rtmr3: Optional[str] = None
    expected_tls_pubkey_sha256: Optional[str] = None
    expected_meter_address: Optional[str] = None
    price_per_1m_input_micro_usdc: Optional[int] = None
    price_per_1m_output_micro_usdc: Optional[int] = None
    priority: int = 100
    gpu_model: Optional[str] = None
    require_gpu_attestation: bool = False
    region: Optional[str] = None
    gpu_policy: Optional[dict[str, str]] = None
    # RTMR0 = VM config, RTMR1 = kernel, RTMR2 = cmdline/initrd/rootfs. Without these a modified
    # guest kernel can extend RTMR3 to any value it likes.
    expected_rtmr0: Optional[str] = None
    expected_rtmr1: Optional[str] = None
    expected_rtmr2: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.provider_id, str) or not self.provider_id.strip():
            raise ValueError("provider_id must be a non-empty string")
        self.provider_id = self.provider_id.strip()
        self.url = _normalize_url(self.url)

        if isinstance(self.models, (str, bytes)) or not isinstance(self.models, Sequence):
            raise ValueError("models must be a list of model name strings")
        normalized_models: list[str] = []
        for m in self.models:
            if not isinstance(m, str) or not m.strip():
                raise ValueError("each model name must be a non-empty string")
            normalized_models.append(m.strip())
        self.models = normalized_models

        self.chain_id = _validate_int(self.chain_id, field_name="chain_id", min_value=1)
        self.contract_address = to_checksum_address(str(self.contract_address))

        for register in TDX_REGISTERS:
            name = f"expected_{register}"
            value = getattr(self, name)
            if value is not None:
                _normalize_hex(value, field_name=name)
                setattr(self, name, value.strip())
        if self.expected_tls_pubkey_sha256 is not None:
            _normalize_hex(
                self.expected_tls_pubkey_sha256,
                field_name="expected_tls_pubkey_sha256",
            )
            self.expected_tls_pubkey_sha256 = self.expected_tls_pubkey_sha256.strip()
        if self.expected_meter_address is not None:
            self.expected_meter_address = to_checksum_address(str(self.expected_meter_address))

        if self.price_per_1m_input_micro_usdc is not None:
            self.price_per_1m_input_micro_usdc = _validate_int(
                self.price_per_1m_input_micro_usdc,
                field_name="price_per_1m_input_micro_usdc",
                min_value=0,
            )
        if self.price_per_1m_output_micro_usdc is not None:
            self.price_per_1m_output_micro_usdc = _validate_int(
                self.price_per_1m_output_micro_usdc,
                field_name="price_per_1m_output_micro_usdc",
                min_value=0,
            )

        self.priority = _validate_int(self.priority, field_name="priority")

        if self.gpu_model is not None:
            if not isinstance(self.gpu_model, str):
                raise ValueError("gpu_model must be a string or None")
            cleaned_gpu = self.gpu_model.strip()
            self.gpu_model = cleaned_gpu if cleaned_gpu else None

        if not isinstance(self.require_gpu_attestation, bool):
            raise ValueError("require_gpu_attestation must be a boolean")

        if self.gpu_policy is not None:
            if not isinstance(self.gpu_policy, Mapping):
                raise ValueError("gpu_policy must be an object or None")
            required_gpu_fields = {"ueid", "hwmodel", "driver_version", "vbios_version"}
            if set(self.gpu_policy) != required_gpu_fields or any(
                not isinstance(value, str) or not value.strip()
                for value in self.gpu_policy.values()
            ):
                raise ValueError(
                    "gpu_policy must pin exactly ueid, hwmodel, driver_version and vbios_version"
                )
            self.gpu_policy = {
                key: self.gpu_policy[key].strip() for key in sorted(required_gpu_fields)
            }

        if self.region is not None:
            if not isinstance(self.region, str):
                raise ValueError("region must be a string or None")
            cleaned_region = self.region.strip()
            self.region = cleaned_region if cleaned_region else None

    @property
    def estimated_price(self) -> tuple[int, int]:
        """Sort key placing priced providers before unpriced ones by combined 1M-token cost."""
        if (
            self.price_per_1m_input_micro_usdc is None
            and self.price_per_1m_output_micro_usdc is None
        ):
            return (1, 0)
        return (
            0,
            (self.price_per_1m_input_micro_usdc or 0)
            + (self.price_per_1m_output_micro_usdc or 0),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this provider entry to a JSON-compatible dictionary."""
        out = {
            "provider_id": self.provider_id,
            "url": self.url,
            "models": list(self.models),
            "chain_id": self.chain_id,
            "contract_address": self.contract_address,
            "expected_mrtd": self.expected_mrtd,
            "expected_rtmr3": self.expected_rtmr3,
            "expected_tls_pubkey_sha256": self.expected_tls_pubkey_sha256,
            "expected_meter_address": self.expected_meter_address,
            "price_per_1m_input_micro_usdc": self.price_per_1m_input_micro_usdc,
            "price_per_1m_output_micro_usdc": self.price_per_1m_output_micro_usdc,
            "priority": self.priority,
            "gpu_model": self.gpu_model,
            "require_gpu_attestation": self.require_gpu_attestation,
            "region": self.region,
        }
        if self.gpu_policy is not None:
            out["gpu_policy"] = dict(self.gpu_policy)
        # Emitted only when set so manifests signed before these fields existed still verify.
        for name in ("expected_rtmr0", "expected_rtmr1", "expected_rtmr2"):
            if getattr(self, name) is not None:
                out[name] = getattr(self, name)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProviderEntry:
        """Deserialize a `ProviderEntry` from a mapping."""
        if not isinstance(data, Mapping):
            raise ValueError("provider entry must be a JSON object")
        required = ("provider_id", "url", "models", "chain_id", "contract_address")
        for key in required:
            if key not in data:
                raise ValueError(f"provider entry missing required field {key!r}")
        return cls(
            provider_id=data["provider_id"],
            url=data["url"],
            models=list(data["models"]) if isinstance(data["models"], Sequence) and not isinstance(data["models"], (str, bytes)) else data["models"],
            chain_id=data["chain_id"],
            contract_address=data["contract_address"],
            expected_mrtd=data.get("expected_mrtd"),
            expected_rtmr3=data.get("expected_rtmr3"),
            expected_tls_pubkey_sha256=data.get("expected_tls_pubkey_sha256"),
            expected_meter_address=data.get("expected_meter_address"),
            price_per_1m_input_micro_usdc=data.get("price_per_1m_input_micro_usdc"),
            price_per_1m_output_micro_usdc=data.get("price_per_1m_output_micro_usdc"),
            priority=data.get("priority", 100),
            gpu_model=data.get("gpu_model"),
            require_gpu_attestation=data.get("require_gpu_attestation", False),
            gpu_policy=data.get("gpu_policy"),
            region=data.get("region"),
            expected_rtmr0=data.get("expected_rtmr0"),
            expected_rtmr1=data.get("expected_rtmr1"),
            expected_rtmr2=data.get("expected_rtmr2"),
        )


@dataclass
class RegistryManifest:
    """Signed or unsigned provider registry manifest."""

    providers: list[ProviderEntry] = field(default_factory=list)
    version: int = 1
    updated_at: Optional[str] = None
    signature: Optional[str] = None
    signer: Optional[str] = None

    def __post_init__(self) -> None:
        self.version = _validate_int(self.version, field_name="version", min_value=1)
        if not isinstance(self.providers, list):
            self.providers = list(self.providers)
        if self.signer is not None:
            self.signer = to_checksum_address(str(self.signer))
        if self.signature is not None:
            if not isinstance(self.signature, str) or not self.signature.strip():
                raise ValueError("signature must be a non-empty hex string or None")
            self.signature = self.signature.strip()

    def to_dict(self, *, include_signature: bool = True) -> dict[str, Any]:
        """Serialize this manifest to a JSON-compatible dictionary."""
        out: dict[str, Any] = {
            "version": self.version,
            "providers": [p.to_dict() for p in self.providers],
        }
        if self.updated_at is not None:
            out["updated_at"] = self.updated_at
        if include_signature:
            if self.signer is not None:
                out["signer"] = self.signer
            if self.signature is not None:
                out["signature"] = self.signature
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RegistryManifest:
        """Deserialize a `RegistryManifest` from a JSON object mapping."""
        if not isinstance(data, Mapping):
            raise ValueError("registry manifest must be a JSON object")
        raw_providers = data.get("providers")
        if not isinstance(raw_providers, Sequence) or isinstance(raw_providers, (str, bytes)):
            raise ValueError("registry manifest missing 'providers' list")
        providers = [ProviderEntry.from_dict(item) for item in raw_providers]
        updated_at = data.get("updated_at")
        if updated_at is not None and not isinstance(updated_at, str):
            updated_at = str(updated_at)
        return cls(
            providers=providers,
            version=data.get("version", 1),
            updated_at=updated_at,
            signature=data.get("signature"),
            signer=data.get("signer"),
        )


# ---------------------------------------------------------------------------
# EIP-191 Manifest Signing & Verification
# ---------------------------------------------------------------------------


def canonical_manifest_payload(manifest_dict: Mapping[str, Any]) -> bytes:
    """Serialize a manifest dict deterministically, excluding envelope signature fields."""
    if not isinstance(manifest_dict, Mapping):
        raise ValueError("manifest_dict must be a mapping")
    body = {
        k: v
        for k, v in manifest_dict.items()
        if k not in ("signature", "signer")
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(manifest_dict: Mapping[str, Any], private_key: str | bytes) -> dict[str, Any]:
    """Return a copy of `manifest_dict` signed with an EIP-191 `personal_sign` signature."""
    payload_bytes = canonical_manifest_payload(manifest_dict)
    msg = encode_defunct(primitive=payload_bytes)
    account = Account.from_key(private_key)
    signed = Account.sign_message(msg, private_key=private_key)
    result = dict(manifest_dict)
    result["signer"] = to_checksum_address(account.address)
    result["signature"] = "0x" + bytes(signed.signature).hex()
    return result


def verify_manifest_signature(
    payload_bytes: bytes,
    signature_hex: str,
    expected_signer: str,
) -> bool:
    """Verify an EIP-191 signature over `payload_bytes` against `expected_signer`."""
    if not isinstance(payload_bytes, (bytes, bytearray)):
        return False
    if not isinstance(signature_hex, str) or not signature_hex.strip():
        return False
    if not isinstance(expected_signer, str) or not expected_signer.strip():
        return False
    try:
        expected_cs = to_checksum_address(expected_signer)
        sig_clean = signature_hex.strip()
        sig_hex = sig_clean[2:] if sig_clean.startswith(("0x", "0X")) else sig_clean
        sig_bytes = bytes.fromhex(sig_hex)
        if len(sig_bytes) != 65:
            return False
        msg = encode_defunct(primitive=bytes(payload_bytes))
        recovered = Account.recover_message(msg, signature=sig_bytes)
        return secrets.compare_digest(to_checksum_address(recovered), expected_cs)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Measurement Allowlist Verification
# ---------------------------------------------------------------------------


def _verify_measurement_allowlist(entry: ProviderEntry, report: Mapping[str, Any]) -> None:
    """Enforce `entry`'s expected TEE measurements and pins against an attestation `report`.

    Raises `ValueError` if any of `expected_mrtd`, `expected_rtmr0..3`,
    `expected_tls_pubkey_sha256`, or `expected_meter_address` is configured on
    `entry` and is missing from or does not match `report`.
    """
    if not isinstance(report, Mapping):
        raise ValueError("attestation report must be a mapping")

    quote_measurements: Optional[dict[str, str]] = None
    pinned = {r: getattr(entry, f"expected_{r}") for r in TDX_REGISTERS}
    missing = [r for r, value in pinned.items() if value is None]
    if lacks_required_registers(entry):
        raise ValueError(
            f"provider {entry.provider_id!r} on chain {entry.chain_id} must pin every TDX "
            f"register; missing {', '.join(missing)}"
        )
    if len(missing) < len(TDX_REGISTERS):
        raw_quote = report.get("tdx_quote") or report.get("quote")
        if raw_quote is not None:
            quote_bytes = _decode_quote_bytes(raw_quote)
            if quote_bytes is None:
                raise ValueError("attestation report contains invalid TDX quote bytes")
            quote_measurements = _extract_tdx_quote_measurements(quote_bytes)

    for register, raw_expected in pinned.items():
        if raw_expected is None:
            continue
        expected = _normalize_hex(raw_expected, field_name=f"expected_{register}")
        actual = _extract_report_measurement(report, register, quote_measurements)
        if actual is None:
            raise ValueError(
                f"attestation report missing {register} for provider {entry.provider_id!r}"
            )
        if not secrets.compare_digest(actual, expected):
            raise ValueError(
                f"{register} mismatch for provider {entry.provider_id!r}: "
                f"expected 0x{expected}, got 0x{actual}"
            )

    if entry.expected_tls_pubkey_sha256 is not None:
        expected_tls = _normalize_hex(
            entry.expected_tls_pubkey_sha256,
            field_name="expected_tls_pubkey_sha256",
        )
        raw_tls = report.get("tls_pubkey_sha256")
        if not isinstance(raw_tls, str) or not raw_tls.strip():
            raise ValueError(
                f"attestation report missing tls_pubkey_sha256 for provider {entry.provider_id!r}"
            )
        actual_tls = _normalize_hex(raw_tls, field_name="report.tls_pubkey_sha256")
        if not secrets.compare_digest(actual_tls, expected_tls):
            raise ValueError(
                f"tls_pubkey_sha256 mismatch for provider {entry.provider_id!r}: "
                f"expected 0x{expected_tls}, got 0x{actual_tls}"
            )

    if entry.expected_meter_address is not None:
        expected_meter = to_checksum_address(entry.expected_meter_address)
        raw_meter = report.get("meter_address")
        if not isinstance(raw_meter, str) or not raw_meter.strip():
            raise ValueError(
                f"attestation report missing meter_address for provider {entry.provider_id!r}"
            )
        try:
            actual_meter = to_checksum_address(raw_meter.strip())
        except Exception as exc:
            raise ValueError(
                f"attestation report has invalid meter_address for provider {entry.provider_id!r}"
            ) from exc
        if not secrets.compare_digest(actual_meter, expected_meter):
            raise ValueError(
                f"meter_address mismatch for provider {entry.provider_id!r}: "
                f"expected {expected_meter}, got {actual_meter}"
            )


def verify_measurement_allowlist(entry: ProviderEntry, report: Mapping[str, Any]) -> None:
    """Verify TDX measurement pins for entries without a GPU assurance requirement.

    GPU-required entries need the buyer's authenticated challenge flow and local
    NVIDIA appraisal through ``TimpClient``. This standalone helper cannot
    establish those conditions and therefore fails closed for them.
    """
    if entry.require_gpu_attestation:
        raise ValueError(
            "require_gpu_attestation requires buyer-side GPU verification with an authenticated fresh challenge"
        )
    _verify_measurement_allowlist(entry, report)


# ---------------------------------------------------------------------------
# ProviderRegistry
# ---------------------------------------------------------------------------


class ProviderRegistry:
    """Thread-safe provider discovery registry with health failover and allowlist checks."""

    # True when entries come from strangers, so any provider fault moves the buyer on.
    open_market = False

    def __init__(
        self,
        entries: Sequence[ProviderEntry] = (),
        *,
        manifest: Optional[RegistryManifest] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self._entries: list[ProviderEntry] = list(entries)
        self._manifest: Optional[RegistryManifest] = manifest
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._lock = threading.RLock()
        self._unhealthy_until: dict[str, float] = {}

    def check_url(self, model: str, url: str) -> ProviderEntry:
        """Check one address that the buyer chose. Only an open market can do this."""
        raise NotImplementedError

    @property
    def entries(self) -> list[ProviderEntry]:
        with self._lock:
            return list(self._entries)

    @property
    def manifest(self) -> Optional[RegistryManifest]:
        return self._manifest

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    @classmethod
    def from_entries(
        cls,
        entries: Sequence[ProviderEntry],
        *,
        clock: Optional[Callable[[], float]] = None,
    ) -> ProviderRegistry:
        """Create a registry directly from an iterable of `ProviderEntry` objects."""
        return cls(list(entries), clock=clock)

    @classmethod
    def from_json(
        cls,
        raw: str | bytes,
        expected_signer: Optional[str] = None,
        *,
        clock: Optional[Callable[[], float]] = None,
        min_updated_at: Optional[str] = None,
    ) -> ProviderRegistry:
        """Load a registry from JSON text/bytes, optionally verifying EIP-191 signature and freshness."""
        min_dt: Optional[datetime] = (
            _parse_iso8601_timestamp(min_updated_at, field_name="min_updated_at")
            if min_updated_at is not None
            else None
        )
        if isinstance(raw, (bytes, bytearray)):
            try:
                text = bytes(raw).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"registry JSON is not valid UTF-8: {exc}") from exc
        elif isinstance(raw, str):
            text = raw
        else:
            raise TypeError("raw must be str or bytes")

        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid registry JSON: {exc}") from exc

        if isinstance(data, list):
            if expected_signer is not None:
                raise ValueError(
                    "signed registry manifest must be a JSON object with a 'signature' field"
                )
            if min_dt is not None:
                raise ValueError(
                    "registry manifest missing required 'updated_at' timestamp for rollback check"
                )
            entries = [ProviderEntry.from_dict(item) for item in data]
            return cls(entries, clock=clock)

        if not isinstance(data, dict):
            raise ValueError("registry JSON must be a manifest object or list of providers")

        if expected_signer is not None:
            expected_cs = to_checksum_address(expected_signer)
            sig = data.get("signature")
            if not isinstance(sig, str) or not sig.strip():
                raise ValueError("registry manifest missing required 'signature' field")
            declared_signer = data.get("signer")
            if declared_signer is not None:
                try:
                    declared_cs = to_checksum_address(str(declared_signer))
                except Exception as exc:
                    raise ValueError("registry manifest has invalid 'signer' address") from exc
                if not secrets.compare_digest(declared_cs, expected_cs):
                    raise ValueError(
                        f"registry manifest signer mismatch: expected {expected_cs}, got {declared_cs}"
                    )
            payload_bytes = canonical_manifest_payload(data)
            if not verify_manifest_signature(payload_bytes, sig, expected_cs):
                raise ValueError(
                    f"registry manifest EIP-191 signature verification failed for signer {expected_cs}"
                )

        manifest = RegistryManifest.from_dict(data)
        if min_dt is not None:
            if not manifest.updated_at or not manifest.updated_at.strip():
                raise ValueError(
                    "registry manifest missing required 'updated_at' timestamp for rollback check"
                )
            manifest_dt = _parse_iso8601_timestamp(
                manifest.updated_at, field_name="manifest.updated_at"
            )
            if manifest_dt < min_dt:
                raise ValueError(
                    f"registry manifest rollback rejected: updated_at {manifest.updated_at!r} "
                    f"is older than min_updated_at {min_updated_at!r}"
                )
        return cls(manifest.providers, manifest=manifest, clock=clock)

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        expected_signer: Optional[str] = None,
        *,
        clock: Optional[Callable[[], float]] = None,
        min_updated_at: Optional[str] = None,
    ) -> ProviderRegistry:
        """Load a registry manifest from a local JSON file."""
        file_path = Path(path).expanduser()
        with file_path.open("rb") as fh:
            raw = _read_bounded(fh, _MAX_MANIFEST_BYTES, label=f"manifest file {file_path}")
        return cls.from_json(
            raw,
            expected_signer=expected_signer,
            clock=clock,
            min_updated_at=min_updated_at,
        )

    @classmethod
    def from_url(
        cls,
        url: str,
        expected_signer: Optional[str] = None,
        timeout_s: float = 10.0,
        *,
        clock: Optional[Callable[[], float]] = None,
        min_updated_at: Optional[str] = None,
    ) -> ProviderRegistry:
        """Fetch a registry manifest over HTTPS (HTTP permitted only for localhost/127.0.0.1)."""
        cleaned, is_localhost_http = _validate_registry_url(url, allow_localhost_http=True)
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")

        req = Request(cleaned, headers={"Accept": "application/json"}, method="GET")
        try:
            if urlopen is not _STDLIB_URLOPEN:
                ctx_mgr = urlopen(req, timeout=timeout_s)
            else:
                opener = build_opener(
                    _SafeRegistryRedirectHandler(allow_localhost_http=is_localhost_http)
                )
                ctx_mgr = opener.open(req, timeout=timeout_s)
            with ctx_mgr as resp:
                final_url = resp.geturl() if hasattr(resp, "geturl") and callable(resp.geturl) else None
                if isinstance(final_url, str) and final_url:
                    _validate_registry_url(final_url, allow_localhost_http=is_localhost_http)
                raw = _read_bounded(resp, _MAX_MANIFEST_BYTES, label="registry manifest")
        except HTTPError as exc:
            raise RuntimeError(f"registry manifest HTTP {exc.code} from {cleaned}") from exc
        except URLError as exc:
            raise RuntimeError(
                f"registry manifest connection error for {cleaned}: {exc.reason}"
            ) from exc

        return cls.from_json(
            raw,
            expected_signer=expected_signer,
            clock=clock,
            min_updated_at=min_updated_at,
        )

    def select_providers(
        self,
        model: Optional[str] = None,
        chain_id: Optional[int] = None,
        require_gpu: bool = False,
    ) -> list[ProviderEntry]:
        """Select matching providers sorted by `(priority, estimated_price, provider_id)`.

        Temporarily unhealthy providers are excluded unless every matching provider is
        currently marked unhealthy, in which case all matching providers are returned as
        a fallback.
        """
        with self._lock:
            matched: list[ProviderEntry] = []
            for entry in self._entries:
                if model is not None and model not in entry.models:
                    continue
                if chain_id is not None and entry.chain_id != chain_id:
                    continue
                if require_gpu and not (entry.gpu_model or entry.require_gpu_attestation):
                    continue
                matched.append(entry)

            matched.sort(key=lambda e: (e.priority, e.estimated_price, e.provider_id))
            healthy = [entry for entry in matched if self.is_healthy(entry.url)]
            return healthy if healthy else matched

    def all_models(self, chain_id: Optional[int] = None) -> list[str]:
        """Return sorted unique model identifiers advertised across matching providers."""
        with self._lock:
            models: set[str] = set()
            for entry in self._entries:
                if chain_id is not None and entry.chain_id != chain_id:
                    continue
                models.update(entry.models)
            return sorted(models)

    def mark_unhealthy(self, url: str, ttl_s: float = 60.0) -> None:
        """Mark a provider URL temporarily unhealthy for `ttl_s` seconds."""
        key = _normalize_url(url)
        if ttl_s < 0:
            raise ValueError("ttl_s must be non-negative")
        with self._lock:
            if ttl_s == 0:
                self._unhealthy_until.pop(key, None)
            else:
                self._unhealthy_until[key] = self._clock() + float(ttl_s)

    def provider_failed(self, entry: ProviderEntry, new_keys: bool = False) -> None:
        """Record a fault during a request. `new_keys` means that the machine has other keys than `entry`."""
        self.mark_unhealthy(entry.url)

    def close(self) -> None:
        """Release what the registry holds open."""

    def mark_healthy(self, url: str) -> None:
        """Clear any unhealthy mark for a provider URL immediately."""
        key = _normalize_url(url)
        with self._lock:
            self._unhealthy_until.pop(key, None)

    def is_healthy(self, url: str) -> bool:
        """Return True unless `url` has an active (non-expired) unhealthy mark."""
        key = _normalize_url(url)
        with self._lock:
            deadline = self._unhealthy_until.get(key)
            if deadline is None:
                return True
            if self._clock() >= deadline:
                self._unhealthy_until.pop(key, None)
                return True
            return False

    @staticmethod
    def verify_measurement_allowlist(entry: ProviderEntry, report: Mapping[str, Any]) -> None:
        """Enforce `entry`'s expected TEE measurements and pins against an attestation `report`."""
        verify_measurement_allowlist(entry, report)


__all__ = [
    "ProviderEntry",
    "ProviderRegistry",
    "RegistryManifest",
    "canonical_manifest_payload",
    "sign_manifest",
    "verify_manifest_signature",
    "verify_measurement_allowlist",
]
