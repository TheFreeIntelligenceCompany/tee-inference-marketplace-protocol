"""OpenAI-compatible Python product SDK wrapping `TimpClient`.

Provides a zero-duplication, drop-in OpenAI-shaped interface over `timp.client.TimpClient`:
- `client.chat.completions.create(...) -> ChatCompletion`
- `client.models.list() -> ModelList`
- `client.status() -> BalanceStatus`
- `client.reclaim() -> ReclaimResult`
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import asdict, dataclass, field
import math
import os
from pathlib import Path
import time
from typing import Any

from timp.client import (
    AttestationVerifier,
    BalanceStatus,
    ChatResult,
    ReclaimResult,
    TimpClient,
    TimpConfig,
)


# ---------------------------------------------------------------------------
# OpenAI-Shaped Response Dataclasses
# ---------------------------------------------------------------------------


class _DictSerializable:
    """Mixin providing OpenAI/Pydantic-style `.model_dump()` and `.to_dict()`."""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)  # type: ignore[arg-type]

    def model_dump(self) -> dict[str, Any]:
        return self.to_dict()


@dataclass(frozen=True)
class Usage(_DictSerializable):
    """Token usage statistics for a chat completion."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


@dataclass(frozen=True)
class ChatMessage(_DictSerializable):
    """Assistant message returned in a chat completion choice."""

    role: str = "assistant"
    content: str = ""
    reasoning_content: str | None = None


@dataclass(frozen=True)
class Choice(_DictSerializable):
    """Single completion choice."""

    index: int
    message: ChatMessage
    finish_reason: str = "stop"


@dataclass(frozen=True)
class ChatCompletion(_DictSerializable):
    """OpenAI-compatible chat completion response with TIMP settlement metadata."""

    id: str
    object: str = "chat.completion"
    created: int = 0
    model: str = ""
    choices: list[Choice] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    timp: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_chat_result(cls, result: ChatResult) -> ChatCompletion:
        raw_created = result.raw_response.get("created")
        created = (
            raw_created
            if isinstance(raw_created, int) and not isinstance(raw_created, bool)
            else int(time.time())
        )

        prompt_tokens = int(result.usage.get("prompt_tokens", 0) or 0)
        completion_tokens = int(result.usage.get("completion_tokens", 0) or 0)
        total_tokens = int(
            result.usage.get("total_tokens", prompt_tokens + completion_tokens) or 0
        )

        return cls(
            id=result.id,
            object="chat.completion",
            created=created,
            model=result.model,
            choices=[
                Choice(
                    index=0,
                    message=ChatMessage(
                        role="assistant",
                        content=result.content,
                        reasoning_content=result.reasoning_content,
                    ),
                    finish_reason=result.finish_reason,
                )
            ],
            usage=Usage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
            ),
            timp={
                "channel_id": result.channel_id_hex,
                "job_id": result.job_id_hex,
                "charge_micro_usdc": result.charge_micro_usdc,
                "provider_url": result.provider_url,
                "recovered_from_chain": result.recovered_from_chain,
            },
        )


@dataclass(frozen=True)
class ModelInfo(_DictSerializable):
    """OpenAI-compatible model descriptor enriched with TIMP provider metadata."""

    id: str
    object: str = "model"
    owned_by: str = "timp-provider"
    rates: list[int] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    has_active_channel: bool = False


@dataclass(frozen=True)
class ModelList(_DictSerializable):
    """OpenAI-compatible list of available models."""

    object: str = "list"
    data: list[ModelInfo] = field(default_factory=list)

    def __iter__(self) -> Iterator[ModelInfo]:
        return iter(self.data)

    def __len__(self) -> int:
        return len(self.data)


# ---------------------------------------------------------------------------
# OpenAI Resource Namespaces
# ---------------------------------------------------------------------------


class _Completions:
    """Implements `client.chat.completions`."""

    def __init__(self, client: TimpClient) -> None:
        self._client = client

    def create(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int = 256,
        temperature: float = 0.0,
        idempotency_key: str | None = None,
        cache_salt: str | None = None,
    ) -> ChatCompletion:
        """Create a TEE-verified, voucher-authorized chat completion."""
        result = self._client.chat(
            model=model,
            messages=messages,
            max_tokens=max_tokens,
            temperature=temperature,
            idempotency_key=idempotency_key,
            cache_salt=cache_salt,
        )
        return ChatCompletion.from_chat_result(result)


class _Chat:
    """Implements `client.chat`."""

    def __init__(self, client: TimpClient) -> None:
        self.completions = _Completions(client)


class _Models:
    """Implements `client.models`."""

    def __init__(self, client: TimpClient) -> None:
        self._client = client

    def list(self) -> ModelList:
        """List models advertised by configured TIMP providers and active channels."""
        entries = self._client.list_models()
        models = [
            ModelInfo(
                id=str(entry["id"]),
                object=str(entry.get("object", "model")),
                owned_by=str(entry.get("owned_by", "timp-provider")),
                rates=[int(r) for r in entry.get("rates", [])],
                providers=[str(p) for p in entry.get("providers", [])],
                has_active_channel=bool(entry.get("has_active_channel", False)),
            )
            for entry in entries
        ]
        return ModelList(object="list", data=models)


# ---------------------------------------------------------------------------
# Drop-In OpenAI Client
# ---------------------------------------------------------------------------


class OpenAI:
    """Drop-in OpenAI-compatible SDK backed by `TimpClient`.

    Pass an existing `TimpClient` via `client=...`, or pass connection/wallet
    keyword arguments (`rpc_url`, `contract`, `providers`, etc.) to construct
    and manage one automatically.
    """

    def __init__(
        self,
        *,
        client: TimpClient | None = None,
        rpc_url: str | None = None,
        contract: str | None = None,
        providers: Sequence[str] | str | None = None,
        budget_usd: float = 1.0,
        private_key: str | None = None,
        db_path: str | Path | None = None,
        reader_key_path: str | Path | None = None,
        expected_chain_id: int | None = None,
        attestation_verifier: AttestationVerifier | None = None,
        allow_unverified_dev_attestation: bool = False,
        allow_insecure_http: bool = False,
        confirmations: int = 2,
    ) -> None:
        if client is not None:
            if not isinstance(client, TimpClient):
                raise TypeError("client must be a TimpClient instance")
            self._client = client
            self._owns_client = False
        else:
            if not rpc_url:
                raise ValueError("rpc_url is required when client is not provided")
            if not contract:
                raise ValueError("contract is required when client is not provided")
            if not providers:
                raise ValueError("providers is required when client is not provided")

            resolved_key = (
                private_key
                if private_key is not None
                else os.environ.get("TIMP_BUYER_PRIVATE_KEY")
            )
            if not resolved_key or not resolved_key.strip():
                raise ValueError(
                    "private_key is required (pass private_key=... or set TIMP_BUYER_PRIVATE_KEY)"
                )

            if (
                isinstance(budget_usd, bool)
                or not isinstance(budget_usd, (int, float))
                or not math.isfinite(budget_usd)
                or budget_usd <= 0
            ):
                raise ValueError("budget_usd must be a positive finite number")
            budget_micro_usdc = int(round(budget_usd * 1_000_000))
            if budget_micro_usdc <= 0:
                raise ValueError("budget_usd must be at least 1e-6 USD (1 micro-USDC)")

            provider_urls = (
                (providers,) if isinstance(providers, str) else tuple(providers)
            )

            config_kwargs: dict[str, Any] = {
                "rpc_url": rpc_url,
                "contract_address": contract,
                "provider_urls": provider_urls,
                "private_key": resolved_key,
                "budget_micro_usdc": budget_micro_usdc,
                "reader_key_path": reader_key_path,
                "expected_chain_id": expected_chain_id,
                "attestation_verifier": attestation_verifier,
                "allow_unverified_dev_attestation": allow_unverified_dev_attestation,
                "allow_insecure_http": allow_insecure_http,
                "confirmations": confirmations,
            }
            if db_path is not None:
                config_kwargs["db_path"] = db_path

            self._client = TimpClient(TimpConfig(**config_kwargs))
            self._owns_client = True

        self.chat = _Chat(self._client)
        self.models = _Models(self._client)

    @property
    def client(self) -> TimpClient:
        """Underlying `TimpClient` instance."""
        return self._client

    def status(self) -> BalanceStatus:
        """Return live ETH/USDC balances, active channels, and voucher counts."""
        return self._client.status()

    def reclaim(self) -> ReclaimResult:
        """Close expired channels on-chain and withdraw any accrued buyer credit."""
        return self._client.reclaim()

    def close(self) -> None:
        """Close the underlying `TimpClient` if owned by this SDK instance."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> OpenAI:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


__all__ = [
    "BalanceStatus",
    "ChatCompletion",
    "ChatMessage",
    "Choice",
    "ModelInfo",
    "ModelList",
    "OpenAI",
    "ReclaimResult",
    "Usage",
]
