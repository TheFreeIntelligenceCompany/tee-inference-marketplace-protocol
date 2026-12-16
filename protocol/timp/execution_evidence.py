"""Provisional versioned job commitments and offline execution evidence.

The synthetic provider and the single-use Confidential Space Qwen experiment
issue these records. Hardware appraisal is a separate buyer responsibility.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from typing import Any

from eth_utils import keccak, to_checksum_address

from .wire import (
    DELIVERY_FRAME,
    MAX_PACKAGE,
    MeterCounts,
    address_from_privkey,
    recover_signer,
    sign_digest,
)

JOB_COMMITMENT_DOMAIN = b"TIMP/JobCommitment/v1\x00"
EXECUTION_STATEMENT_DOMAIN = b"TIMP/ExecutionStatement/v1\x00"
EXECUTION_PACKAGE_FORMAT = "TIMPExecutionEvidenceV1"
FIXED_EXECUTION_PACKAGE_V2_MAGIC = b"TIMP\x02"
FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES = 16_384
_IDENTITY_FIELDS = ("model_id", "runtime_id", "settings_id", "policy_id")
_CONTEXT_FIELDS = (
    "channel",
    "job_id",
    "generation",
    "model_id",
    "runtime_id",
    "settings_id",
    "policy_id",
    "attestation_ref",
)
_USAGE_FIELDS = ("uncached", "cached", "visible", "reasoning")
_RESULT_FIELDS = {
    "status",
    "model",
    "content",
    "finish_reason",
    "usage",
    "reasoning_content",
    "tool_calls",
}
_REQUIRED_RESULT_FIELDS = {"status", "model", "content", "finish_reason", "usage"}
_RESULT_STATUSES = {"complete", "partial", "cancelled"}
_UINT32_MAX = (1 << 32) - 1
_UINT64_MAX = (1 << 64) - 1
# wire.encrypt_delivery adds the AAD to the sealed plaintext, 48 bytes for
# SealedBox, a 16-byte XChaCha20-Poly1305 tag, and a 24-byte nonce.
_DELIVERY_ENCRYPTION_OVERHEAD = len(DELIVERY_FRAME) + (3 * 32) + 48 + 16 + 24


def _bytes32(value: Any, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
        raise ValueError(f"{name} must be exactly 32 bytes")
    return bytes(value)


def _generation(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _UINT64_MAX:
        raise ValueError("generation must be a uint64")
    return value


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("value must be canonical JSON data") from exc


def _copy_json_mapping(value: Mapping[str, Any], name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{name} must be a string-keyed object")
    encoded = _canonical_json(dict(value))
    try:
        copied = json.loads(encoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:  # pragma: no cover - defensive
        raise ValueError(f"{name} must be JSON serializable") from exc
    if not isinstance(copied, dict):
        raise ValueError(f"{name} must be an object")
    return copied


def _validate_result(value: Mapping[str, Any]) -> dict[str, Any]:
    result = _copy_json_mapping(value, "result")
    status = result.get("status")
    usage = result.get("usage")
    if set(result) - _RESULT_FIELDS or not _REQUIRED_RESULT_FIELDS.issubset(result):
        raise ValueError("result must contain provider response fields plus status")
    if not isinstance(status, str) or status not in _RESULT_STATUSES:
        raise ValueError("result status must be complete, partial, or cancelled")
    for field in ("model", "content", "finish_reason"):
        if not isinstance(result[field], str):
            raise ValueError(f"result {field} must be a string")
    if "reasoning_content" in result and not isinstance(result["reasoning_content"], str):
        raise ValueError("result reasoning_content must be a string")
    if "tool_calls" in result and not isinstance(result["tool_calls"], list):
        raise ValueError("result tool_calls must be an array")
    if not isinstance(usage, dict) or set(usage) != set(_USAGE_FIELDS):
        raise ValueError("result usage must contain uncached, cached, visible, reasoning")
    for field in _USAGE_FIELDS:
        count = usage[field]
        if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= _UINT32_MAX:
            raise ValueError(f"result usage {field} must be a uint32")
    return result


def _hex(value: bytes) -> str:
    return "0x" + value.hex()


def _parse_hex(value: Any, name: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError(f"{name} must be 0x-prefixed hex")
    try:
        raw = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError(f"{name} is invalid hex") from exc
    return _bytes32(raw, name)


@dataclass(frozen=True)
class JobCommitmentV1:
    """Commit an existing private request job and approved inference identities."""

    private_job: bytes
    model_id: bytes
    runtime_id: bytes
    settings_id: bytes
    policy_id: bytes

    def __post_init__(self) -> None:
        for field in ("private_job", *_IDENTITY_FIELDS):
            object.__setattr__(self, field, _bytes32(getattr(self, field), field))

    @property
    def version(self) -> int:
        return 1

    @property
    def job_id(self) -> bytes:
        return keccak(
            JOB_COMMITMENT_DOMAIN
            + self.private_job
            + self.model_id
            + self.runtime_id
            + self.settings_id
            + self.policy_id
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "private_job": _hex(self.private_job),
            "model_id": _hex(self.model_id),
            "runtime_id": _hex(self.runtime_id),
            "settings_id": _hex(self.settings_id),
            "policy_id": _hex(self.policy_id),
            "job_id": _hex(self.job_id),
        }


def create_job_commitment(
    private_job: bytes,
    *,
    model_id: bytes,
    runtime_id: bytes,
    settings_id: bytes,
    policy_id: bytes,
) -> JobCommitmentV1:
    """Return a v1 commitment suitable as the proposed protocol job identifier."""
    return JobCommitmentV1(private_job, model_id, runtime_id, settings_id, policy_id)


@dataclass(frozen=True)
class SignedExecutionStatement:
    """Canonical signed execution context and the exact result returned to the buyer."""

    channel: bytes
    job_id: bytes
    generation: int
    model_id: bytes
    runtime_id: bytes
    settings_id: bytes
    policy_id: bytes
    attestation_ref: bytes
    result: Mapping[str, Any]
    signer: str
    signature: bytes

    def __post_init__(self) -> None:
        for field in _CONTEXT_FIELDS:
            if field == "generation":
                object.__setattr__(self, field, _generation(getattr(self, field)))
            else:
                object.__setattr__(self, field, _bytes32(getattr(self, field), field))
        object.__setattr__(self, "result", _validate_result(self.result))
        try:
            object.__setattr__(self, "signer", to_checksum_address(self.signer))
        except (TypeError, ValueError) as exc:
            raise ValueError("signer must be an EVM address") from exc
        if not isinstance(self.signature, (bytes, bytearray)) or len(self.signature) != 65:
            raise ValueError("signature must be 65 bytes")
        object.__setattr__(self, "signature", bytes(self.signature))

    @property
    def version(self) -> int:
        return 1

    def _unsigned_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "channel": _hex(self.channel),
            "job_id": _hex(self.job_id),
            "generation": self.generation,
            "model_id": _hex(self.model_id),
            "runtime_id": _hex(self.runtime_id),
            "settings_id": _hex(self.settings_id),
            "policy_id": _hex(self.policy_id),
            "attestation_ref": _hex(self.attestation_ref),
            "result": dict(self.result),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self._unsigned_dict(),
            "signer": self.signer,
            "signature": _hex(self.signature),
        }


def _statement_digest(fields: Mapping[str, Any]) -> bytes:
    return keccak(EXECUTION_STATEMENT_DOMAIN + _canonical_json(dict(fields)))


def sign_execution_statement(
    private_key: Any,
    *,
    channel: bytes,
    job_id: bytes,
    generation: int,
    model_id: bytes,
    runtime_id: bytes,
    settings_id: bytes,
    policy_id: bytes,
    attestation_ref: bytes,
    result: Mapping[str, Any],
) -> SignedExecutionStatement:
    """Sign a domain-separated v1 statement using the existing low-s wire primitive."""
    unsigned = {
        "version": 1,
        "channel": _hex(_bytes32(channel, "channel")),
        "job_id": _hex(_bytes32(job_id, "job_id")),
        "generation": _generation(generation),
        "model_id": _hex(_bytes32(model_id, "model_id")),
        "runtime_id": _hex(_bytes32(runtime_id, "runtime_id")),
        "settings_id": _hex(_bytes32(settings_id, "settings_id")),
        "policy_id": _hex(_bytes32(policy_id, "policy_id")),
        "attestation_ref": _hex(_bytes32(attestation_ref, "attestation_ref")),
        "result": _validate_result(result),
    }
    digest = _statement_digest(unsigned)
    if hasattr(private_key, "sign_digest") and hasattr(private_key, "address"):
        signature = private_key.sign_digest(digest)
        signer_address = private_key.address
    else:
        signature = sign_digest(private_key, digest)
        signer_address = address_from_privkey(private_key)
    return SignedExecutionStatement(
        channel=channel,
        job_id=job_id,
        generation=generation,
        model_id=model_id,
        runtime_id=runtime_id,
        settings_id=settings_id,
        policy_id=policy_id,
        attestation_ref=attestation_ref,
        result=unsigned["result"],
        signer=signer_address,
        signature=signature,
    )


def _serialize_execution_package(statement: SignedExecutionStatement) -> bytes:
    if not isinstance(statement, SignedExecutionStatement):
        raise ValueError("statement must be SignedExecutionStatement")
    return _canonical_json({"format": EXECUTION_PACKAGE_FORMAT, "statement": statement.to_dict()})


def encrypted_execution_package_size(statement: SignedExecutionStatement) -> int:
    """Return exact encrypted delivery size using the canonical inner record serializer."""
    return len(_serialize_execution_package(statement)) + _DELIVERY_ENCRYPTION_OVERHEAD


def encode_execution_package(statement: SignedExecutionStatement) -> bytes:
    """Encode the single signed inner statement for buyer-encrypted delivery."""
    encoded = _serialize_execution_package(statement)
    if len(encoded) + _DELIVERY_ENCRYPTION_OVERHEAD > MAX_PACKAGE:
        raise ValueError("execution package exceeds the on-chain encrypted package limit")
    return encoded


def encrypted_fixed_execution_package_v2_size(
    statement: SignedExecutionStatement,
) -> int:
    """Validate that a canonical v1 statement fits the fixed v2 encrypted size."""
    encoded = _serialize_execution_package(statement)
    framed_size = len(FIXED_EXECUTION_PACKAGE_V2_MAGIC) + 4 + len(encoded)
    plaintext_size = FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES - _DELIVERY_ENCRYPTION_OVERHEAD
    if framed_size > plaintext_size:
        raise ValueError("execution package exceeds fixed v2 delivery limit")
    return FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES


def encode_fixed_execution_package_v2(statement: SignedExecutionStatement) -> bytes:
    """Frame a signed statement and zero-pad it to the fixed v2 ciphertext size."""
    encrypted_fixed_execution_package_v2_size(statement)
    encoded = _serialize_execution_package(statement)
    framed = FIXED_EXECUTION_PACKAGE_V2_MAGIC + len(encoded).to_bytes(4, "big") + encoded
    plaintext_size = FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES - _DELIVERY_ENCRYPTION_OVERHEAD
    return framed + bytes(plaintext_size - len(framed))


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("execution package contains duplicate JSON keys")
        result[key] = value
    return result


def decode_execution_package(data: bytes) -> SignedExecutionStatement:
    """Parse the recovered package bytes, requiring the exact v1 package envelope."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("execution package must be bytes")
    raw = bytes(data)
    if len(raw) + _DELIVERY_ENCRYPTION_OVERHEAD > MAX_PACKAGE:
        raise ValueError("execution package exceeds encrypted package limit")
    try:
        package = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("execution package is not valid UTF-8 JSON") from exc
    if not isinstance(package, dict) or package.get("format") != EXECUTION_PACKAGE_FORMAT:
        raise ValueError("execution package format is unsupported")
    if raw != _canonical_json(package):
        raise ValueError("execution package JSON encoding is not canonical")
    if set(package) != {"format", "statement"} or not isinstance(package["statement"], dict):
        raise ValueError("execution package has an invalid format envelope")
    data_obj = package["statement"]
    required = {
        "version",
        "channel",
        "job_id",
        "generation",
        "model_id",
        "runtime_id",
        "settings_id",
        "policy_id",
        "attestation_ref",
        "result",
        "signer",
        "signature",
    }
    version = data_obj.get("version")
    if (
        set(data_obj) != required
        or isinstance(version, bool)
        or not isinstance(version, int)
        or version != 1
    ):
        raise ValueError("execution statement version or fields are unsupported")
    statement = SignedExecutionStatement(
        channel=_parse_hex(data_obj["channel"], "channel"),
        job_id=_parse_hex(data_obj["job_id"], "job_id"),
        generation=data_obj["generation"],
        model_id=_parse_hex(data_obj["model_id"], "model_id"),
        runtime_id=_parse_hex(data_obj["runtime_id"], "runtime_id"),
        settings_id=_parse_hex(data_obj["settings_id"], "settings_id"),
        policy_id=_parse_hex(data_obj["policy_id"], "policy_id"),
        attestation_ref=_parse_hex(data_obj["attestation_ref"], "attestation_ref"),
        result=data_obj["result"],
        signer=data_obj["signer"],
        signature=_parse_signature(data_obj["signature"]),
    )
    if encode_execution_package(statement) != raw:
        raise ValueError("execution package does not use canonical encodings")
    return statement


def decode_fixed_execution_package_v2(data: bytes) -> SignedExecutionStatement:
    """Decode only the exact, fixed-size v2 frame; never fall back to v1."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("fixed v2 execution package must be bytes")
    raw = bytes(data)
    plaintext_size = FIXED_EXECUTION_PACKAGE_V2_ENCRYPTED_BYTES - _DELIVERY_ENCRYPTION_OVERHEAD
    header_size = len(FIXED_EXECUTION_PACKAGE_V2_MAGIC) + 4
    if len(raw) != plaintext_size or not raw.startswith(FIXED_EXECUTION_PACKAGE_V2_MAGIC):
        raise ValueError("fixed v2 execution package frame or length is invalid")
    statement_size = int.from_bytes(raw[len(FIXED_EXECUTION_PACKAGE_V2_MAGIC):header_size], "big")
    statement_end = header_size + statement_size
    if statement_size == 0 or statement_end > len(raw):
        raise ValueError("fixed v2 execution package statement length is invalid")
    if any(raw[statement_end:]):
        raise ValueError("fixed v2 execution package padding is invalid")
    statement_bytes = raw[header_size:statement_end]
    statement = decode_execution_package(statement_bytes)
    if encode_fixed_execution_package_v2(statement) != raw:
        raise ValueError("fixed v2 execution package is not canonical")
    return statement


def _parse_signature(value: Any) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("signature must be 0x-prefixed hex")
    try:
        signature = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError("signature is invalid hex") from exc
    if len(signature) != 65:
        raise ValueError("signature must be 65 bytes")
    return signature


def verify_execution_statement(
    statement: SignedExecutionStatement,
    *,
    approved_signer: str,
    expected_context: Mapping[str, Any],
    receipt_usage: MeterCounts | Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Verify prior-approved context, signer, signature, and optional outer receipt usage."""
    if not isinstance(statement, SignedExecutionStatement):
        raise ValueError("statement must be SignedExecutionStatement")
    if not isinstance(expected_context, Mapping) or set(expected_context) != set(_CONTEXT_FIELDS):
        raise ValueError("expected context must contain the full approved context")
    actual = {field: getattr(statement, field) for field in _CONTEXT_FIELDS}
    expected: dict[str, Any] = {}
    for field in _CONTEXT_FIELDS:
        expected[field] = _generation(expected_context[field]) if field == "generation" else _bytes32(expected_context[field], field)
    if actual != expected:
        raise ValueError("execution statement does not match approved context")
    try:
        approved = to_checksum_address(approved_signer)
    except (TypeError, ValueError) as exc:
        raise ValueError("approved signer must be an EVM address") from exc
    if statement.signer != approved:
        raise ValueError("execution statement signer is not the previously approved signer")
    if recover_signer(_statement_digest(statement._unsigned_dict()), statement.signature) != approved:
        raise ValueError("execution statement signature verification failed")
    if receipt_usage is not None:
        if isinstance(receipt_usage, MeterCounts):
            outer = dict(zip(_USAGE_FIELDS, receipt_usage.as_tuple(), strict=True))
        elif isinstance(receipt_usage, Mapping):
            outer = dict(receipt_usage)
            if set(outer) != set(_USAGE_FIELDS) or any(
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= _UINT32_MAX
                for value in outer.values()
            ):
                raise ValueError("receipt usage mapping must contain uint32 counters")
        else:
            raise ValueError("receipt usage must be MeterCounts or a mapping")
        if outer != statement.result["usage"]:
            raise ValueError("signed result usage does not match outer receipt usage")
    return dict(statement.result)


@dataclass(frozen=True, init=False)
class ConfidentialExecutionProfile:
    """Measured confidential workload execution identity bound to an enclave signer."""

    model_id: bytes
    runtime_id: bytes
    policy_id: bytes
    generation: int
    attestation_ref: bytes
    _signer: Any

    def __init__(
        self,
        *,
        model_id: bytes,
        runtime_id: bytes,
        policy_id: bytes,
        generation: int,
        attestation_ref: bytes,
        signer: Any,
    ) -> None:
        for name, value in (
            ("model_id", model_id),
            ("runtime_id", runtime_id),
            ("policy_id", policy_id),
            ("attestation_ref", attestation_ref),
        ):
            object.__setattr__(self, name, _bytes32(value, name))
        object.__setattr__(self, "generation", _generation(generation))
        if not (hasattr(signer, "sign_digest") and hasattr(signer, "address")):
            raise ValueError("signer must provide sign_digest() and address")
        object.__setattr__(self, "_signer", signer)

    @property
    def execution_signer(self) -> str:
        return to_checksum_address(self._signer.address)

    @property
    def bound_policy_id(self) -> bytes:
        return self.policy_id

    def encode_result(
        self,
        *,
        channel: bytes,
        job_id: bytes,
        settings_id: bytes,
        result: Mapping[str, Any],
    ) -> bytes:
        """Sign and encode a completed result with the enclave-resident signer."""
        statement = sign_execution_statement(
            self._signer,
            channel=channel,
            job_id=job_id,
            generation=self.generation,
            model_id=self.model_id,
            runtime_id=self.runtime_id,
            settings_id=settings_id,
            policy_id=self.bound_policy_id,
            attestation_ref=self.attestation_ref,
            result=result,
        )
        return encode_execution_package(statement)
