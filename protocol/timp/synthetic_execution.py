"""Explicit synthetic-only execution evidence profile for local protocol tests.

This profile requires opt-in at ``ProviderService`` construction and is
restricted there to the local deterministic backend, LocalDevSigner, strict
settings, and chain 31337. It is not hardware evidence or a production mode.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from coincurve import PrivateKey as SigningKey

from .execution_evidence import encode_execution_package, sign_execution_statement


def _bytes32(value: bytes, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
        raise ValueError(f"{name} must be exactly 32 bytes")
    return bytes(value)


@dataclass(frozen=True, init=False)
class SyntheticExecutionProfile:
    """Public synthetic identities plus an ephemeral provider-side signing key."""

    model_id: bytes
    runtime_id: bytes
    policy_id: bytes
    generation: int
    attestation_ref: bytes
    _execution_key: SigningKey = field(repr=False, compare=False)

    def __init__(
        self,
        *,
        model_id: bytes,
        runtime_id: bytes,
        policy_id: bytes,
        generation: int,
        attestation_ref: bytes,
        execution_key: SigningKey | bytes,
    ) -> None:
        for name, value in (
            ("model_id", model_id),
            ("runtime_id", runtime_id),
            ("policy_id", policy_id),
            ("attestation_ref", attestation_ref),
        ):
            object.__setattr__(self, name, _bytes32(value, name))
        if isinstance(generation, bool) or not isinstance(generation, int) or not 0 <= generation < (1 << 64):
            raise ValueError("generation must be a uint64")
        object.__setattr__(self, "generation", generation)
        if isinstance(execution_key, SigningKey):
            key = execution_key
        elif isinstance(execution_key, (bytes, bytearray)) and len(execution_key) == 32:
            key = SigningKey(bytes(execution_key))
        else:
            raise ValueError("execution_key must be a secp256k1 key or 32 bytes")
        object.__setattr__(self, "_execution_key", key)

    def encode_result(
        self,
        *,
        channel: bytes,
        job_id: bytes,
        settings_id: bytes,
        result: dict[str, Any],
    ) -> bytes:
        """Sign and encode a synthetic completed result for encrypted test delivery."""
        statement = sign_execution_statement(
            self._execution_key,
            channel=channel,
            job_id=job_id,
            generation=self.generation,
            model_id=self.model_id,
            runtime_id=self.runtime_id,
            settings_id=settings_id,
            policy_id=self.policy_id,
            attestation_ref=self.attestation_ref,
            result=result,
        )
        return encode_execution_package(statement)


__all__ = ["SyntheticExecutionProfile"]
