"""TEE meter signers and hardware attestation adapters for TIMP v1.

Provides:
- `MeterSigner`: abstract interface for secp256k1 digest signing and attestation.
- `LocalDevSigner`: software secp256k1 signer for local development and CI tests,
  emitting clearly tagged `mode: "dev-software"` attestation fixtures.
- `DstackTdxSigner`: production Phala dstack Intel TDX CVM adapter that derives a
  deterministic secp256k1 key in CVM process memory from the TDX root via
  `/var/run/dstack.sock` (or `DSTACK_SOCKET`) and fetches a live TDX quote plus
  optional `nvattest` GPU evidence bound to `report_data`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
from collections.abc import Sequence
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
from typing import Any

from coincurve import PrivateKey as SigningKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from eth_utils import keccak, to_checksum_address

from timp.wire import HALF_ORDER, address_from_privkey, sign_digest

DEFAULT_DSTACK_SOCKET = "/var/run/dstack.sock"
DEFAULT_ATTESTATION_TTL_SECONDS = 300
DEFAULT_DSTACK_TLS_KEY_PATH = "timp/v1/tls-key"
REPORT_DATA_SCHEME = "timp.attest.v2"
_REPORT_DATA_PREFIX = b"timp.attest.v2\x00"
_SECP256R1_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_GPU_POLICY_FIELDS = ("ueid", "hwmodel", "driver_version", "vbios_version")


def _load_gpu_policy(raw_policy: str | None) -> dict[str, str] | None:
    """Load the exact public GPU profile required by the local pinned verifier."""
    if raw_policy is None:
        return None
    try:
        parsed = json.loads(raw_policy)
    except (TypeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, dict) or set(parsed) != set(_GPU_POLICY_FIELDS):
        return None
    if any(
        not isinstance(parsed[field], str) or not parsed[field].strip()
        for field in _GPU_POLICY_FIELDS
    ):
        return None
    return parsed


def _require_nonce(nonce: bytes) -> bytes:
    if not isinstance(nonce, (bytes, bytearray)) or not (1 <= len(nonce) <= 64):
        raise ValueError("nonce must be between 1 and 64 bytes")
    return bytes(nonce)


def _key_32(value: bytes | None, name: str) -> bytes:
    """A 32-byte key or key hash. `None` is 32 zero bytes, which only local development uses."""
    if value is None:
        return bytes(32)
    if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
        raise ValueError(f"{name} must be exactly 32 bytes")
    return bytes(value)


def _address_bytes(address: str) -> bytes:
    checksummed = to_checksum_address(address)
    return bytes.fromhex(checksummed[2:])


def compute_report_data(
    address: str,
    nonce: bytes,
    *,
    tls_pubkey_sha256: bytes | None = None,
    e2ee_pubkey: bytes | None = None,
) -> bytes:
    """Compute the 32-byte `timp.attest.v2` binding that the hardware quote carries.

    `sha256(b"timp.attest.v2\\x00" || meter || tls_spki_sha256 || e2ee_x25519_pubkey || nonce)`.
    """
    return hashlib.sha256(
        _REPORT_DATA_PREFIX
        + _address_bytes(address)
        + _key_32(tls_pubkey_sha256, "tls_pubkey_sha256")
        + _key_32(e2ee_pubkey, "e2ee_pubkey")
        + _require_nonce(nonce)
    ).digest()


def _parse_quote_payload(raw_quote: Any) -> bytes | None:
    """Parse a non-empty TDX quote payload (hex or base64); return None if missing/invalid."""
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


def _is_nras_appraisal_verified(cmd: Sequence[str], parsed: Any) -> bool:
    """Return True iff nvattest ran `attest` with `--verifier remote` AND returned an explicit passing NRAS verdict."""
    has_attest = "attest" in cmd
    used_remote_verifier = False
    for idx, arg in enumerate(cmd):
        if arg == "--verifier" and idx + 1 < len(cmd) and str(cmd[idx + 1]).strip().lower() == "remote":
            used_remote_verifier = True
            break
        if arg.startswith("--verifier=") and arg.split("=", 1)[1].strip().lower() == "remote":
            used_remote_verifier = True
            break
    if not (has_attest and used_remote_verifier):
        return False
    if not isinstance(parsed, dict):
        return False
    if parsed.get("overall_result") is True:
        return True
    if parsed.get("result") is True:
        return True
    if parsed.get("verified") is True:
        return True
    status = parsed.get("status")
    if isinstance(status, str) and status.strip().upper() == "PASS":
        return True
    return False


class MeterSigner(ABC):
    """Abstract TEE meter signer responsible for signing `FinalReceipt` digests."""

    @property
    @abstractmethod
    def address(self) -> str:
        """Checksummed Ethereum address of the enrolled meter key."""

    @abstractmethod
    def sign_digest(self, digest: bytes) -> bytes:
        """Sign a 32-byte digest with low-s secp256k1 and return 65-byte `r || s || v`."""

    @abstractmethod
    def attestation_report(
        self,
        nonce: bytes,
        *,
        tls_pubkey_sha256: bytes | None = None,
        e2ee_pubkey: bytes | None = None,
    ) -> dict[str, Any]:
        """Produce an attestation report binding `self.address`, the TLS and E2EE keys, and `nonce`."""


class LocalDevSigner(MeterSigner):
    """Software secp256k1 signer for local development and CI tests.

    WARNING: No object produced by `LocalDevSigner` is hardware evidence.
    Every attestation report is explicitly tagged with `"mode": "dev-software"`
    and `"hardware_attested": False`.
    """

    def __init__(
        self,
        private_key: SigningKey | bytes | None = None,
        *,
        model_id: str = "dev-deterministic-v1",
        measurement: str | None = None,
        ttl_seconds: int = DEFAULT_ATTESTATION_TTL_SECONDS,
    ) -> None:
        if private_key is None:
            self._key = SigningKey(secrets.token_bytes(32))
        elif isinstance(private_key, SigningKey):
            self._key = private_key
        else:
            if not isinstance(private_key, (bytes, bytearray)) or len(private_key) != 32:
                raise ValueError("private_key must be 32 bytes or coincurve.PrivateKey")
            self._key = SigningKey(bytes(private_key))
        self._address = address_from_privkey(self._key)
        self.model_id = model_id
        self.measurement = measurement or hashlib.sha256(
            f"dev-software:{model_id}".encode("utf-8")
        ).hexdigest()
        self.ttl_seconds = ttl_seconds

    @property
    def address(self) -> str:
        return self._address

    def sign_digest(self, digest: bytes) -> bytes:
        return sign_digest(self._key, digest)

    def attestation_report(
        self,
        nonce: bytes,
        *,
        tls_pubkey_sha256: bytes | None = None,
        e2ee_pubkey: bytes | None = None,
    ) -> dict[str, Any]:
        nonce_b = _require_nonce(nonce)
        report_data = compute_report_data(
            self._address, nonce_b, tls_pubkey_sha256=tls_pubkey_sha256, e2ee_pubkey=e2ee_pubkey
        )
        now = int(time.time())
        body = {
            "mode": "dev-software",
            "hardware_attested": False,
            "quote_collected": False,
            "appraisal": "dev_software_unverified",
            "verification_status": "dev_software_unverified",
            "meter_address": self._address,
            "model_id": self.model_id,
            "measurement": self.measurement,
            "nonce": "0x" + nonce_b.hex(),
            "report_data_scheme": REPORT_DATA_SCHEME,
            "tls_pubkey_sha256": ("0x" + bytes(tls_pubkey_sha256).hex()) if tls_pubkey_sha256 is not None else None,
            "e2ee_x25519_pubkey": "0x" + _key_32(e2ee_pubkey, "e2ee_pubkey").hex(),
            "report_data": "0x" + report_data.hex(),
            "issued_at": now,
            "expires_at": now + self.ttl_seconds,
            "warning": "Software fixture only; do not accept in production confidential mode.",
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        binding_digest = keccak(b"TIMPDevAttestationV1/" + canonical)
        signature = self.sign_digest(binding_digest)
        return {
            **body,
            "binding_digest": "0x" + binding_digest.hex(),
            "signature": "0x" + signature.hex(),
        }


class _UnixSocketHTTPConnection(http.client.HTTPConnection):
    """Minimal stdlib HTTP/1.1 client over a Unix domain socket (for dstack.sock)."""

    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _derive_secp256k1_from_seed(seed: bytes, context: bytes) -> SigningKey:
    """Deterministically derive a valid secp256k1 private key from enclave root seed."""
    counter = 0
    while True:
        candidate = hashlib.sha256(
            b"TIMP/DstackMeterKey/v1/" + context + counter.to_bytes(4, "big") + seed
        ).digest()
        scalar = int.from_bytes(candidate, "big")
        if 0 < scalar < HALF_ORDER * 2:
            try:
                return SigningKey(candidate)
            except Exception:
                pass
        counter += 1
        if counter > 64:
            raise RuntimeError("failed to derive valid secp256k1 key from dstack seed")


def _derive_p256_pem_from_seed(seed: bytes, context: bytes) -> bytes:
    """Deterministically derive a valid ECDSA P-256 private key PEM from enclave root seed."""
    counter = 0
    while True:
        candidate = hashlib.sha256(
            b"TIMP/DstackTlsKey/v1/" + context + counter.to_bytes(4, "big") + seed
        ).digest()
        scalar = int.from_bytes(candidate, "big")
        if 0 < scalar < _SECP256R1_ORDER:
            try:
                priv_key = ec.derive_private_key(scalar, ec.SECP256R1())
                return priv_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            except Exception:
                pass
        counter += 1
        if counter > 64:
            raise RuntimeError("failed to derive valid P-256 TLS key from dstack seed")


def _extract_dstack_seed(resp: dict[str, Any]) -> bytes:
    """Extract raw key derivation seed bytes from a dstack GetKey / DeriveKey response."""
    raw_key = resp.get("key") or resp.get("derived_key") or resp.get("asUint8Array")
    if isinstance(raw_key, str):
        raw_clean = raw_key[2:] if raw_key.startswith(("0x", "0X")) else raw_key
        try:
            seed = bytes.fromhex(raw_clean)
        except ValueError:
            seed = base64.b64decode(raw_key)
    elif isinstance(raw_key, list):
        seed = bytes(raw_key)
    else:
        raise RuntimeError("dstack key derivation response missing key material")
    if len(seed) < 32:
        raise RuntimeError(f"dstack derived key too short ({len(seed)} bytes)")
    return seed


class DstackTdxSigner(MeterSigner):
    """Production Intel TDX CVM signer adapter for Phala dstack.

    Connects to the dstack guest agent Unix socket (`/var/run/dstack.sock` or
    `DSTACK_SOCKET`) to:
    1. Derive a deterministic secp256k1 meter key held in CVM process memory
       from the TDX CVM root key (`/GetKey` with fallback to `/prpc/Tappd.DeriveKey`).
    2. Fetch a live Intel TDX quote (`/GetQuote` with fallback to `/prpc/Tappd.TdxQuote`)
       with 64-byte `report_data = report_data_32 || 0x00*32`.
    3. Optionally collect NVIDIA Confidential Computing GPU attestation evidence
       via `nvattest` bound to the same nonce/report_data.

    Buyers still need to appraise the TDX quote and GPU evidence independently;
    the optional local pinned GPU check only gates seller startup and does not
    replace buyer verification.
    """

    def __init__(
        self,
        *,
        socket_path: str | None = None,
        key_path: str = "timp/v1/meter",
        key_subject: str = "timp-meter-secp256k1",
        model_id: str = "",
        enable_gpu_attestation: bool = True,
        nvattest_bin: str = "nvattest",
        gpu_verifier: str | None = None,
        timeout: float = 15.0,
        ephemeral_keys: bool = False,
    ) -> None:
        self.ephemeral_keys = ephemeral_keys
        self._app_compose: str | None = None
        self.socket_path = socket_path or os.environ.get("DSTACK_SOCKET", DEFAULT_DSTACK_SOCKET)
        self.key_path = key_path
        self.key_subject = key_subject
        self.model_id = model_id
        self.enable_gpu_attestation = enable_gpu_attestation
        self.nvattest_bin = nvattest_bin
        self.gpu_verifier = (
            gpu_verifier
            if gpu_verifier is not None
            else (os.environ.get("TIMP_NVATTEST_VERIFIER", "").strip() or None)
        )
        self._gpu_policy = (
            _load_gpu_policy(os.environ.get("TIMP_GPU_POLICY_JSON"))
            if (self.gpu_verifier or "").strip().lower() == "local-pinned"
            else None
        )
        self.timeout = timeout
        self._key: SigningKey | None = None
        self._address: str | None = None
        self._key_chain: list[str] = []
        self._key_lock = threading.Lock()

    def _dstack_post(self, endpoints: tuple[str, ...], payload: dict[str, Any]) -> dict[str, Any]:
        if not os.path.exists(self.socket_path):
            raise RuntimeError(
                f"dstack socket not found at {self.socket_path}; "
                "ensure the container runs inside a dstack TDX CVM with dstack.sock mounted"
            )
        body = json.dumps(payload).encode("utf-8")
        last_error: Exception | None = None
        for endpoint in endpoints:
            conn = _UnixSocketHTTPConnection(self.socket_path, timeout=self.timeout)
            try:
                conn.request(
                    "POST",
                    endpoint,
                    body=body,
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
                resp = conn.getresponse()
                raw = resp.read()
                if resp.status in (400, 404, 422):
                    last_error = RuntimeError(
                        f"dstack endpoint {endpoint} returned HTTP {resp.status}: "
                        f"{raw.decode('utf-8', 'replace')}"
                    )
                    continue
                if resp.status >= 400:
                    raise RuntimeError(
                        f"dstack {endpoint} failed with HTTP {resp.status}: {raw.decode('utf-8', 'replace')}"
                    )
                return json.loads(raw.decode("utf-8"))
            except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
                last_error = exc
            finally:
                conn.close()
        raise RuntimeError(f"dstack request failed on {endpoints}: {last_error}")

    def _ensure_key(self) -> SigningKey:
        if self._key is not None:
            return self._key
        with self._key_lock:
            if self._key is not None:
                return self._key
            if self.ephemeral_keys:
                # dstack derives keys from the app, whose owner can later run other software under it.
                # A random key exists only in this process, so only the measured software holds it.
                key = SigningKey()
                self._address = address_from_privkey(key)
                self._key = key
                return key
            resp = self._dstack_post(
                ("/GetKey", "/prpc/Dstack.GetKey", "/prpc/Tappd.DeriveKey"),
                {"path": self.key_path, "purpose": self.key_subject, "subject": self.key_subject},
            )
            seed = _extract_dstack_seed(resp)

            context = f"{self.key_path}:{self.key_subject}".encode("utf-8")
            key = _derive_secp256k1_from_seed(seed, context)
            address = address_from_privkey(key)
            chain = resp.get("signature_chain") or resp.get("certificate_chain") or []
            if isinstance(chain, list):
                self._key_chain = [str(item) for item in chain]
            self._address = address
            self._key = key
            return key

    def derive_tls_key_pem(
        self,
        *,
        key_path: str = DEFAULT_DSTACK_TLS_KEY_PATH,
        key_subject: str = "timp-tls-p256",
    ) -> bytes:
        """Deterministically derive an ECDSA P-256 TLS private key PEM via dstack GetKey.

        Using a stable dstack root-derived key ensures the enclave's TLS SPKI pin
        survives container restarts without invalidating buyer-pinned channels.
        With `ephemeral_keys` the key is random, for the reason given in `_ensure_key`.
        """
        if self.ephemeral_keys:
            return _derive_p256_pem_from_seed(secrets.token_bytes(32), b"timp-ephemeral-tls")
        resp = self._dstack_post(
            ("/GetKey", "/prpc/Dstack.GetKey", "/prpc/Tappd.DeriveKey"),
            {"path": key_path, "purpose": key_subject, "subject": key_subject},
        )
        seed = _extract_dstack_seed(resp)
        context = f"{key_path}:{key_subject}".encode("utf-8")
        return _derive_p256_pem_from_seed(seed, context)

    @property
    def address(self) -> str:
        self._ensure_key()
        assert self._address is not None
        return self._address

    def sign_digest(self, digest: bytes) -> bytes:
        key = self._ensure_key()
        return sign_digest(key, digest)

    def app_compose(self) -> str | None:
        """Return the deployed configuration document. Buyers compare it with the hash in RTMR3."""
        if self._app_compose is None:
            try:
                info = self._dstack_post(("/Info", "/prpc/Dstack.Info", "/prpc/Tappd.Info"), {})
                tcb = info.get("tcb_info")
                tcb = json.loads(tcb) if isinstance(tcb, str) and tcb else tcb or {}
                self._app_compose = info.get("app_compose") or tcb.get("app_compose")
            except (RuntimeError, ValueError, AttributeError):
                return None
        return self._app_compose

    def _collect_gpu_evidence(self, report_data_hex: str) -> dict[str, Any] | None:
        if not self.enable_gpu_attestation:
            return None
        binary = shutil.which(self.nvattest_bin)
        if binary is None:
            return {
                "available": False,
                "collected": False,
                "verified": False,
                "tool": self.nvattest_bin,
                "reason": "nvattest binary not installed in container",
            }
        verifier_mode = (self.gpu_verifier or "").strip().lower()
        if verifier_mode == "remote":
            cmd = [
                binary,
                "attest",
                "--device",
                "gpu",
                "--verifier",
                "remote",
                "--nonce",
                report_data_hex,
                "--format",
                "json",
            ]
        else:
            cmd = [
                binary,
                "--format",
                "json",
                "collect-evidence",
                "--device",
                "gpu",
                "--nonce",
                report_data_hex,
            ]
            if verifier_mode and verifier_mode != "local-pinned":
                cmd.extend(["--verifier", verifier_mode])
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            if verifier_mode == "local-pinned":
                return {
                    "available": False,
                    "collected": False,
                    "verified": False,
                    "tool": self.nvattest_bin,
                    "reason": "nvattest collection failed",
                }
            return {
                "available": False,
                "collected": False,
                "verified": False,
                "tool": self.nvattest_bin,
                "reason": f"nvattest invocation error: {exc}",
            }
        if proc.returncode != 0:
            if verifier_mode == "local-pinned":
                return {
                    "available": False,
                    "collected": False,
                    "verified": False,
                    "tool": self.nvattest_bin,
                    "reason": "nvattest collection failed",
                }
            return {
                "available": False,
                "collected": False,
                "verified": False,
                "tool": self.nvattest_bin,
                "returncode": proc.returncode,
                "stderr": proc.stderr.strip(),
            }
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {
                "available": False,
                "collected": False,
                "verified": False,
                "tool": self.nvattest_bin,
                "reason": "nvattest returned malformed non-JSON output",
            }
        if not isinstance(parsed, (dict, list)) or not parsed:
            return {
                "available": False,
                "collected": False,
                "verified": False,
                "tool": self.nvattest_bin,
                "reason": "nvattest returned empty or invalid JSON evidence structure",
            }
        verified = False
        if verifier_mode == "remote":
            verified = _is_nras_appraisal_verified(cmd, parsed)
        elif verifier_mode == "local-pinned" and self._gpu_policy is not None:
            try:
                report_data = bytes.fromhex(report_data_hex.removeprefix("0x"))
                if len(report_data) != 32:
                    raise ValueError("invalid report data length")
                from timp.gpu_verification import verify_collected_gpu_evidence

                verification_result = verify_collected_gpu_evidence(
                    parsed,
                    report_data,
                    self._gpu_policy,
                    nvattest_bin=self.nvattest_bin,
                )
                verified = verification_result is None
            except Exception:
                # Verification failures are deliberately not exposed in buyer-visible reports.
                verified = False
        return {
            "available": True,
            "collected": True,
            "verified": verified,
            "tool": self.nvattest_bin,
            "nonce": "0x" + report_data_hex,
            "evidence": parsed,
        }

    def attestation_report(
        self,
        nonce: bytes,
        *,
        tls_pubkey_sha256: bytes | None = None,
        e2ee_pubkey: bytes | None = None,
    ) -> dict[str, Any]:
        self._ensure_key()
        assert self._address is not None
        nonce_b = _require_nonce(nonce)
        report_data_32 = compute_report_data(
            self._address, nonce_b, tls_pubkey_sha256=tls_pubkey_sha256, e2ee_pubkey=e2ee_pubkey
        )
        # Intel TDX report_data is 64 bytes: place SHA-256 binding in the first 32 bytes.
        report_data_64 = report_data_32 + b"\x00" * 32
        quote_resp = self._dstack_post(
            ("/GetQuote", "/prpc/Dstack.GetQuote", "/prpc/Tappd.TdxQuote"),
            {
                "report_data": report_data_64.hex(),
                "hash_algorithm": "raw",
            },
        )
        raw_quote = quote_resp.get("quote")
        parsed_quote = _parse_quote_payload(raw_quote)
        quote_collected = parsed_quote is not None
        gpu_evidence = self._collect_gpu_evidence(report_data_32.hex())
        return {
            "mode": "dstack-tdx",
            "hardware_attested": False,
            "quote_collected": quote_collected,
            "tdx_quote_collected": quote_collected,
            "appraisal": "unverified_by_enclave",
            "verification_status": (
                "evidence_collected_unverified" if quote_collected else "missing_or_invalid_quote"
            ),
            "meter_address": self._address,
            "model_id": self.model_id,
            "key_path": self.key_path,
            "nonce": "0x" + nonce_b.hex(),
            "report_data_scheme": REPORT_DATA_SCHEME,
            "tls_pubkey_sha256": ("0x" + bytes(tls_pubkey_sha256).hex()) if tls_pubkey_sha256 is not None else None,
            "e2ee_x25519_pubkey": "0x" + _key_32(e2ee_pubkey, "e2ee_pubkey").hex(),
            "report_data": "0x" + report_data_32.hex(),
            "report_data_64": "0x" + report_data_64.hex(),
            "issued_at": int(time.time()),
            "tdx_quote": raw_quote if quote_collected else None,
            "tdx_quote_bytes": len(parsed_quote) if parsed_quote is not None else 0,
            "event_log": quote_resp.get("event_log"),
            "app_compose": self.app_compose(),
            "key_certificate_chain": list(self._key_chain),
            "gpu_evidence": gpu_evidence,
        }


__all__ = [
    "DEFAULT_ATTESTATION_TTL_SECONDS",
    "DEFAULT_DSTACK_SOCKET",
    "DEFAULT_DSTACK_TLS_KEY_PATH",
    "DstackTdxSigner",
    "LocalDevSigner",
    "MeterSigner",
    "REPORT_DATA_SCHEME",
    "compute_report_data",
]
