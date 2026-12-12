"""Wallet-local approval for synthetic execution on the development chain.

Only public identifiers and the salted request commitment belong in this record.
The wallet supplies the buyer's keys separately. This is not a network format,
a hardware policy or a copy of the attestation evidence itself.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from struct import Struct
from typing import TYPE_CHECKING, Any

from eth_utils import to_checksum_address
from nacl.public import PrivateKey as ReaderKey

from .execution_evidence import create_job_commitment
from .execution_recovery import BuyerExecutionApproval
from .settings import normalize_settings
from .synthetic_execution import synthetic_policy_id
from .wire import (
    AUTH_EOA_ONLY,
    JobVoucher,
    canonical_request_job_id,
    channel_id as derive_channel_id,
    verify_voucher,
)

if TYPE_CHECKING:
    from .buyer import ChannelRecord


# Version, salted request, four identities, generation, evidence reference, signer.
_RECORD = Struct(">B32s32s32s32s32sQ32s20s")
_VERSION = 1


@dataclass(frozen=True)
class SyntheticApproval:
    """The buyer's independently chosen inputs to one synthetic job commitment."""

    private_job: bytes
    model_id: bytes
    runtime_id: bytes
    settings_id: bytes
    policy_id: bytes
    generation: int
    attestation_ref: bytes
    execution_signer: str

    def __post_init__(self) -> None:
        # Struct's fixed-width byte fields would otherwise pad or truncate input.
        for name in ("private_job", "model_id", "runtime_id", "settings_id", "policy_id", "attestation_ref"):
            value = getattr(self, name)
            if not isinstance(value, bytes) or len(value) != 32:
                raise ValueError(f"{name} must be exactly 32 bytes")
        if type(self.generation) is not int or not 0 <= self.generation < 2**64:
            raise ValueError("generation must be a uint64")
        if not isinstance(self.execution_signer, str):
            raise ValueError("execution signer must be an address")
        signer = to_checksum_address(self.execution_signer)
        if not int(signer, 16):
            raise ValueError("execution signer must be nonzero")
        object.__setattr__(self, "execution_signer", signer)

    @classmethod
    def from_request(
        cls, request: Mapping[str, Any], *, salt: bytes, model_id: bytes, runtime_id: bytes,
        policy_id: bytes, generation: int, attestation_ref: bytes, execution_signer: str,
    ) -> SyntheticApproval:
        """Construct the private commitment before a voucher or envelope exists."""
        allowed = {
            "model", "messages", "max_tokens", "temperature", "cache_salt",
            "tools", "tool_choice", "parallel_tool_calls", "stream",
        }
        if not isinstance(request, Mapping) or set(request) - allowed:
            raise ValueError("unsupported synthetic request field")
        if "stream" in request and request["stream"] is not False:
            raise ValueError("synthetic execution requires stream to be false or omitted")
        request_fields = dict(request)
        request_fields.pop("stream", None)
        model, messages = request_fields.get("model"), request_fields.get("messages")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("a model name is required")
        if not isinstance(messages, list) or not messages or not all(isinstance(m, dict) for m in messages):
            raise ValueError("messages must be a non-empty list of objects")
        if request_fields.get("cache_salt") is not None and not isinstance(request_fields["cache_salt"], str):
            raise ValueError("cache_salt must be a string")
        if request_fields.get("tools") is not None and not isinstance(request_fields["tools"], list):
            raise ValueError("tools must be a list")
        settings = normalize_settings(request_fields)
        if settings.tool_choice not in ("none", "auto"):
            raise ValueError("synthetic execution cannot guarantee a tool call")
        # Preserve omission on the private request, while committing the explicit
        # engine defaults separately in the settings identity.
        fields = dict(request_fields)
        fields["max_tokens"] = settings.max_tokens
        return cls(
            private_job=canonical_request_job_id(salt, **fields), model_id=model_id,
            runtime_id=runtime_id, settings_id=bytes.fromhex(settings.digest),
            policy_id=policy_id, generation=generation, attestation_ref=attestation_ref,
            execution_signer=execution_signer,
        )

    @property
    def bound_policy_id(self) -> bytes:
        return synthetic_policy_id(
            self.policy_id, self.generation, self.attestation_ref, self.execution_signer
        )

    @property
    def job_id(self) -> bytes:
        return create_job_commitment(
            self.private_job, model_id=self.model_id, runtime_id=self.runtime_id,
            settings_id=self.settings_id, policy_id=self.bound_policy_id,
        ).job_id

    def to_bytes(self) -> bytes:
        return _RECORD.pack(
            _VERSION, self.private_job, self.model_id, self.runtime_id,
            self.settings_id, self.policy_id, self.generation, self.attestation_ref,
            bytes.fromhex(self.execution_signer[2:]),
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> SyntheticApproval:
        if not isinstance(data, bytes) or len(data) != _RECORD.size or data[0] != _VERSION:
            raise ValueError("invalid or unsupported synthetic approval record")
        _, request, model, runtime, settings, policy, generation, reference, signer = _RECORD.unpack(data)
        return cls(request, model, runtime, settings, policy, generation, reference, "0x" + signer.hex())

    def as_approval(
        self, *, channel: ChannelRecord, voucher: JobVoucher, voucher_signature: bytes,
        buyer_address: str, reader_private_key: ReaderKey,
    ) -> BuyerExecutionApproval:
        """Rebind the stored record to the signed voucher and the reopened wallet."""
        if channel.chain_id != 31337 or channel.auth_mode != AUTH_EOA_ONLY:
            raise ValueError("synthetic approvals require an EOA channel on chain 31337")
        if voucher.channel != channel.channel_id or voucher.job != self.job_id:
            raise ValueError("synthetic approval does not match the authorized channel and job")
        if voucher.valid_until > channel.deadline or voucher.ceiling > channel.deposit:
            raise ValueError("voucher exceeds the funded channel terms")
        if not verify_voucher(channel.separator, voucher, voucher_signature, buyer_address):
            raise ValueError("invalid retained voucher signature for this buyer")
        if bytes(reader_private_key.public_key) != channel.reader_pk:
            raise ValueError("reader key does not match the funded channel")
        expected_channel_id = derive_channel_id(
            channel.chain_id,
            channel.contract,
            buyer_address,
            channel.salt,
            channel.terms,
            channel.deposit,
        )
        if expected_channel_id != channel.channel_id:
            raise ValueError("channel ID does not match funded terms")
        return BuyerExecutionApproval(
            expected_context={
                "channel": channel.channel_id, "job_id": self.job_id,
                "generation": self.generation, "attestation_ref": self.attestation_ref,
                "model_id": self.model_id, "runtime_id": self.runtime_id,
                "settings_id": self.settings_id, "policy_id": self.bound_policy_id,
            },
            buyer_address=buyer_address, voucher=voucher, voucher_signature=voucher_signature,
            channel_terms=channel.terms, historical_meter_address=channel.meter_addr,
            execution_signer=self.execution_signer, expected_chain_id=channel.chain_id,
            expected_contract_address=channel.contract, rates=channel.rates,
            reader_private_key=reader_private_key,
        )
