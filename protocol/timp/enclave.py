"""TEE meter signers and hardware attestation adapters for TIMP v1.

Provides:
- `MeterSigner`: abstract interface for secp256k1 digest signing and attestation.
- `LocalDevSigner`: software secp256k1 signer for local development and CI tests,
  emitting clearly tagged `mode: "dev-software"` attestation fixtures.
- `DstackTdxSigner`: production Phala dstack Intel TDX CVM adapter that derives a
  deterministic non-exportable secp256k1 key from the TDX root via `/var/run/dstack.sock`
  (or `DSTACK_SOCKET`) and fetches a live TDX quote plus optional `nvattest` GPU evidence
  bound to `report_data = sha256(address_bytes || nonce)`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from typing import Any

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak, to_checksum_address

from timp.wire import HALF_ORDER, address_from_privkey, sign_digest

DEFAULT_DSTACK_SOCKET = "/var/run/dstack.sock"
DEFAULT_ATTESTATION_TTL_SECONDS = 300


def _require_nonce(nonce: bytes) -> bytes:
    if not isinstance(nonce, (bytes, bytearray)) or not (1 <= len(nonce) <= 64):
        raise ValueError("nonce must be between 1 and 64 bytes")
    return bytes(nonce)


def _address_bytes(address: str) -> bytes:
    checksummed = to_checksum_address(address)
    return bytes.fromhex(checksummed[2:])


def compute_report_data(address: str, nonce: bytes) -> bytes:
    """Compute the 32-byte attestation binding `sha256(address_bytes || nonce)`."""
    return hashlib.sha256(_address_bytes(address) + _require_nonce(nonce)).digest()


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
    def attestation_report(self, nonce: bytes) -> dict[str, Any]:
        """Produce an attestation report binding `self.address` and `nonce`."""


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

    def attestation_report(self, nonce: bytes) -> dict[str, Any]:
        nonce_b = _require_nonce(nonce)
        report_data = compute_report_data(self._address, nonce_b)
        now = int(time.time())
        body = {
            "mode": "dev-software",
            "hardware_attested": False,
            "meter_address": self._address,
            "model_id": self.model_id,
            "measurement": self.measurement,
            "nonce": "0x" + nonce_b.hex(),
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


class DstackTdxSigner(MeterSigner):
    """Production Intel TDX CVM signer adapter for Phala dstack.

    Connects to the dstack guest agent Unix socket (`/var/run/dstack.sock` or
    `DSTACK_SOCKET`) to:
    1. Derive a deterministic, non-exportable secp256k1 meter key in CVM memory
       from the TDX CVM root key (`/GetKey` with fallback to `/prpc/Tappd.DeriveKey`).
    2. Fetch a live Intel TDX quote (`/GetQuote` with fallback to `/prpc/Tappd.TdxQuote`)
       with 64-byte `report_data = sha256(address_bytes || nonce) || 0x00*32`.
    3. Optionally collect NVIDIA Confidential Computing GPU attestation evidence
       via `nvattest` bound to the same nonce/report_data.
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
        timeout: float = 15.0,
    ) -> None:
        self.socket_path = socket_path or os.environ.get("DSTACK_SOCKET", DEFAULT_DSTACK_SOCKET)
        self.key_path = key_path
        self.key_subject = key_subject
        self.model_id = model_id
        self.enable_gpu_attestation = enable_gpu_attestation
        self.nvattest_bin = nvattest_bin
        self.timeout = timeout
        self._key: SigningKey | None = None
        self._address: str | None = None
        self._key_chain: list[str] = []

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
                if resp.status == 404:
                    last_error = RuntimeError(f"dstack endpoint {endpoint} returned 404")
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
        resp = self._dstack_post(
            ("/GetKey", "/prpc/Dstack.GetKey", "/prpc/Tappd.DeriveKey"),
            {"path": self.key_path, "purpose": self.key_subject, "subject": self.key_subject},
        )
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

        context = f"{self.key_path}:{self.key_subject}".encode("utf-8")
        self._key = _derive_secp256k1_from_seed(seed, context)
        self._address = address_from_privkey(self._key)
        chain = resp.get("signature_chain") or resp.get("certificate_chain") or []
        if isinstance(chain, list):
            self._key_chain = [str(item) for item in chain]
        return self._key

    @property
    def address(self) -> str:
        self._ensure_key()
        assert self._address is not None
        return self._address

    def sign_digest(self, digest: bytes) -> bytes:
        key = self._ensure_key()
        return sign_digest(key, digest)

    def _collect_gpu_evidence(self, report_data_hex: str) -> dict[str, Any] | None:
        if not self.enable_gpu_attestation:
            return None
        binary = shutil.which(self.nvattest_bin)
        if binary is None:
            return {
                "available": False,
                "tool": self.nvattest_bin,
                "reason": "nvattest binary not installed in container",
            }
        try:
            proc = subprocess.run(
                [binary, "collect-evidence", "--nonce", report_data_hex, "--format", "json"],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "available": False,
                "tool": self.nvattest_bin,
                "reason": f"nvattest invocation error: {exc}",
            }
        if proc.returncode != 0:
            return {
                "available": False,
                "tool": self.nvattest_bin,
                "returncode": proc.returncode,
                "stderr": proc.stderr.strip(),
            }
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            parsed = {"raw_output": proc.stdout.strip()}
        return {
            "available": True,
            "tool": self.nvattest_bin,
            "nonce": "0x" + report_data_hex,
            "evidence": parsed,
        }

    def attestation_report(self, nonce: bytes) -> dict[str, Any]:
        self._ensure_key()
        assert self._address is not None
        nonce_b = _require_nonce(nonce)
        report_data_32 = compute_report_data(self._address, nonce_b)
        # Intel TDX report_data is 64 bytes: place SHA-256 binding in the first 32 bytes.
        report_data_64 = report_data_32 + b"\x00" * 32
        quote_resp = self._dstack_post(
            ("/GetQuote", "/prpc/Dstack.GetQuote", "/prpc/Tappd.TdxQuote"),
            {
                "report_data": report_data_64.hex(),
                "hash_algorithm": "raw",
            },
        )
        gpu_evidence = self._collect_gpu_evidence(report_data_32.hex())
        return {
            "mode": "dstack-tdx",
            "hardware_attested": True,
            "meter_address": self._address,
            "model_id": self.model_id,
            "key_path": self.key_path,
            "nonce": "0x" + nonce_b.hex(),
            "report_data": "0x" + report_data_32.hex(),
            "report_data_64": "0x" + report_data_64.hex(),
            "issued_at": int(time.time()),
            "tdx_quote": quote_resp.get("quote"),
            "event_log": quote_resp.get("event_log"),
            "key_certificate_chain": list(self._key_chain),
            "gpu_evidence": gpu_evidence,
        }


__all__ = [
    "DEFAULT_ATTESTATION_TTL_SECONDS",
    "DEFAULT_DSTACK_SOCKET",
    "DstackTdxSigner",
    "LocalDevSigner",
    "MeterSigner",
    "compute_report_data",
]
