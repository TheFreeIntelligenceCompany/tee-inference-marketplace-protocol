"""OpenAI-compatible Python product SDK wrapping `TimpClient`.

Provides a zero-duplication, drop-in OpenAI-shaped interface over `timp.client.TimpClient`:
- `client.chat.completions.create(...) -> ChatCompletion`
- `client.models.list() -> ModelList`
- `client.status() -> BalanceStatus`
- `client.reclaim() -> ReclaimResult`
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
import logging
import math
import os
from pathlib import Path
import time
from typing import Any, Literal, overload

from timp.cli import build_config_from_args
from timp.client import (
    DEFAULT_MAX_TOKENS,
    AttestationVerifier,
    BalanceStatus,
    ChatResult,
    ProviderRegistry,
    ReclaimResult,
    TimpClient,
    TimpConfig,
    unsupported_field,
)

_LOG = logging.getLogger(__name__)
_IGNORED_ARGUMENTS: set[str] = set()  # Already named in the log.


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
class Function(_DictSerializable):
    """Name and arguments of a tool call."""

    name: str = ""
    arguments: str = ""


@dataclass(frozen=True)
class ToolCall(_DictSerializable):
    """A tool that the model asks the program to run. In a stream it comes in pieces, with `index`."""

    id: str | None = None
    type: str = "function"
    function: Function = field(default_factory=Function)
    index: int = 0


def _tool_calls(raw: Any) -> list[ToolCall] | None:
    if not isinstance(raw, list) or not raw:
        return None
    calls = []
    for position, item in enumerate(c for c in raw if isinstance(c, Mapping)):
        function = item.get("function") if isinstance(item.get("function"), Mapping) else {}
        calls.append(
            ToolCall(
                id=item.get("id"),
                type=str(item.get("type") or "function"),
                function=Function(str(function.get("name") or ""), str(function.get("arguments") or "")),
                index=int(item.get("index", position)),
            )
        )
    return calls


@dataclass(frozen=True)
class ChatMessage(_DictSerializable):
    """Assistant message returned in a chat completion choice."""

    role: str = "assistant"
    content: str = ""
    reasoning_content: str | None = None
    tool_calls: list[ToolCall] | None = None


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
                        tool_calls=_tool_calls(result.tool_calls),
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
class ChoiceDelta(_DictSerializable):
    """Incremental delta emitted in a streaming chat completion chunk."""

    role: str | None = None
    content: str | None = None
    reasoning_content: str | None = None
    tool_calls: list[ToolCall] | None = None


@dataclass(frozen=True)
class ChunkChoice(_DictSerializable):
    """Single choice in a streaming chat completion chunk."""

    index: int
    delta: ChoiceDelta = field(default_factory=ChoiceDelta)
    finish_reason: str | None = None


@dataclass(frozen=True)
class ChatCompletionChunk(_DictSerializable):
    """OpenAI-compatible streaming chat completion chunk."""

    id: str
    object: str = "chat.completion.chunk"
    created: int = 0
    model: str = ""
    choices: list[ChunkChoice] = field(default_factory=list)
    usage: Usage | None = None
    timp: dict[str, Any] | None = None

    @classmethod
    def from_chunk_dict(cls, raw: Mapping[str, Any]) -> ChatCompletionChunk:
        raw_created = raw.get("created")
        created = (
            raw_created
            if isinstance(raw_created, int) and not isinstance(raw_created, bool)
            else int(time.time())
        )
        choices_list: list[ChunkChoice] = []
        raw_choices = raw.get("choices")
        if isinstance(raw_choices, Sequence) and not isinstance(raw_choices, (str, bytes)):
            for idx, item in enumerate(raw_choices):
                if not isinstance(item, Mapping):
                    continue
                delta_raw = item.get("delta") if isinstance(item.get("delta"), Mapping) else {}
                delta = ChoiceDelta(
                    role=delta_raw.get("role") if isinstance(delta_raw.get("role"), str) else None,
                    content=(
                        delta_raw.get("content")
                        if isinstance(delta_raw.get("content"), str)
                        else None
                    ),
                    reasoning_content=(
                        delta_raw.get("reasoning_content")
                        if isinstance(delta_raw.get("reasoning_content"), str)
                        else None
                    ),
                    tool_calls=_tool_calls(delta_raw.get("tool_calls")),
                )
                finish_raw = item.get("finish_reason")
                finish_reason = str(finish_raw) if finish_raw is not None else None
                choices_list.append(
                    ChunkChoice(
                        index=int(item.get("index", idx)),
                        delta=delta,
                        finish_reason=finish_reason,
                    )
                )

        usage_obj: Usage | None = None
        raw_usage = raw.get("usage")
        if isinstance(raw_usage, Mapping):
            pt = int(raw_usage.get("prompt_tokens", 0) or 0)
            ct = int(raw_usage.get("completion_tokens", 0) or 0)
            tt = int(raw_usage.get("total_tokens", pt + ct) or 0)
            usage_obj = Usage(prompt_tokens=pt, completion_tokens=ct, total_tokens=tt)

        timp_meta: dict[str, Any] | None = None
        raw_timp = raw.get("timp")
        if isinstance(raw_timp, Mapping):
            timp_meta = dict(raw_timp)

        return cls(
            id=str(raw.get("id") or ""),
            object=str(raw.get("object") or "chat.completion.chunk"),
            created=created,
            model=str(raw.get("model") or ""),
            choices=choices_list,
            usage=usage_obj,
            timp=timp_meta,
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

    def _stream_chunks(self, request: dict[str, Any]) -> Iterator[ChatCompletionChunk]:
        stream_iter = self._client.chat_stream(**request)
        try:
            for raw_chunk in stream_iter:
                yield ChatCompletionChunk.from_chunk_dict(raw_chunk)
        finally:
            close_fn = getattr(stream_iter, "close", None)
            if callable(close_fn):
                close_fn()

    @overload
    def create(
        self, model: str, messages: list[dict[str, Any]], *, stream: Literal[False] = False, **options: Any
    ) -> ChatCompletion: ...

    @overload
    def create(
        self, model: str, messages: list[dict[str, Any]], *, stream: Literal[True], **options: Any
    ) -> Iterator[ChatCompletionChunk]: ...

    def create(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int | None = None,
        max_completion_tokens: int | None = None,
        temperature: float | None = None,
        idempotency_key: str | None = None,
        cache_salt: str | None = None,
        stream: bool = False,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: Any = None,
        parallel_tool_calls: bool | None = None,
        provider: str | None = None,
        **others: Any,
    ) -> ChatCompletion | Iterator[ChatCompletionChunk]:
        """Create a TEE-verified, voucher-authorized chat completion (or stream of chunks).

        `provider` is the URL of the one provider to ask. An argument that would change the answer and
        that TIMP cannot honour raises `ValueError`, before any payment.
        """
        name = unsupported_field(others | {"temperature": temperature})
        if name is not None:
            raise ValueError(f"`{name}` is not supported; leave it out")
        for ignored in sorted(set(others) - _IGNORED_ARGUMENTS):
            _IGNORED_ARGUMENTS.add(ignored)
            _LOG.warning("chat.completions.create: argument %r has no effect", ignored)
        limit = max_completion_tokens if max_completion_tokens is not None else max_tokens
        request: dict[str, Any] = dict(
            model=model,
            messages=messages,
            max_tokens=DEFAULT_MAX_TOKENS if limit is None else limit,
            temperature=0.0 if temperature is None else temperature,
            idempotency_key=idempotency_key,
            cache_salt=cache_salt,
        )
        given = {
            "tools": tools,
            "tool_choice": tool_choice,
            "parallel_tool_calls": parallel_tool_calls,
            "provider_url": provider,
        }
        request.update((key, value) for key, value in given.items() if value is not None)
        if stream:
            return self._stream_chunks(request)
        return ChatCompletion.from_chat_result(self._client.chat(**request))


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

    Pass an existing `TimpClient` via `client=...`, or connection and wallet keyword
    arguments. What is not passed comes from the same `TIMP_*` variables as for `timp`,
    so `OpenAI()` works where `timp chat` does.
    """

    def __init__(
        self,
        *,
        client: TimpClient | None = None,
        rpc_url: str | None = None,
        contract: str | None = None,
        providers: Sequence[str] | str | None = None,
        budget_usd: float | None = None,
        private_key: str | None = None,
        db_path: str | Path | None = None,
        reader_key_path: str | Path | None = None,
        expected_chain_id: int | None = None,
        attestation_verifier: AttestationVerifier | None = None,
        allow_unverified_dev_attestation: bool = False,
        allow_insecure_http: bool = False,
        confirmations: int | None = None,
        registry: ProviderRegistry | None = None,
        registry_path: str | Path | None = None,
        registry_url: str | None = None,
        registry_signer: str | None = None,
        require_gpu_attestation: bool = False,
        market_address: str | None = None,
        market_policy: Any = None,
    ) -> None:
        if not isinstance(require_gpu_attestation, bool):
            raise ValueError("require_gpu_attestation must be a boolean")
        if client is not None:
            if not isinstance(client, TimpClient):
                raise TypeError("client must be a TimpClient instance")
            if require_gpu_attestation and not client.config.require_gpu_attestation:
                raise ValueError(
                    "require_gpu_attestation must be enabled on the supplied TimpClient"
                )
            self._client = client
            self._owns_client = False
        else:
            if budget_usd is not None and (
                isinstance(budget_usd, bool)
                or not isinstance(budget_usd, (int, float))
                or not math.isfinite(budget_usd)
                or budget_usd <= 0
            ):
                raise ValueError("budget_usd must be a positive finite number")
            if isinstance(providers, str):
                providers = [providers]
            args = argparse.Namespace(
                rpc_url=rpc_url,
                contract=contract,
                providers=",".join(providers) if providers else None,
                registry=str(registry_path) if registry_path is not None else registry_url,
                registry_signer=registry_signer,
                db=str(db_path) if db_path is not None else None,
                budget_usd=budget_usd,
                expected_chain_id=expected_chain_id,
                confirmations=confirmations,
                allow_unverified_dev_attestation=allow_unverified_dev_attestation,
                allow_insecure_http=allow_insecure_http,
                market=market_address,
                market_policy=market_policy,
            )
            overrides: dict[str, Any] = {
                key: value
                for key, value in (
                    ("private_key", private_key),
                    ("attestation_verifier", attestation_verifier),
                    ("registry", registry),
                    ("require_gpu_attestation", require_gpu_attestation or None),
                )
                if value is not None
            }
            # The default wallet has the reader key of `timp`; another wallet file has it next to it.
            if reader_key_path is not None or not os.environ.get("TIMP_READER_PRIVATE_KEY", "").strip():
                overrides["reader_key_path"] = reader_key_path
                overrides["reader_private_key"] = None
            self._client = TimpClient(build_config_from_args(args, require_provider=True, **overrides))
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
    "ChatCompletionChunk",
    "ChatMessage",
    "Choice",
    "ChoiceDelta",
    "ChunkChoice",
    "Function",
    "ModelInfo",
    "ModelList",
    "OpenAI",
    "ReclaimResult",
    "ToolCall",
    "Usage",
]
