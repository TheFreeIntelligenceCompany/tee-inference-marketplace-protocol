"""OpenAI-compatible Python product SDK wrapping `TimpClient`.

Provides a zero-duplication, drop-in OpenAI-shaped interface over `timp.client.TimpClient`:
- `client.chat.completions.create(...) -> ChatCompletion`
- `client.models.list() -> ModelList`
- `client.status() -> BalanceStatus`
- `client.reclaim() -> ReclaimResult`
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
import json
import math
import os
from pathlib import Path
import time
from typing import Any, Literal, overload

from timp.client import (
    AttestationVerifier,
    BalanceStatus,
    ChatResult,
    ProviderRegistry,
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
class ChoiceDelta(_DictSerializable):
    """Incremental delta emitted in a streaming chat completion chunk."""

    role: str | None = None
    content: str | None = None
    reasoning_content: str | None = None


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

    def _stream_chunks(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        max_tokens: int,
        temperature: float,
        idempotency_key: str | None,
        cache_salt: str | None,
    ) -> Iterator[ChatCompletionChunk]:
        stream_iter = self._client.chat_stream(
            model=model,
            messages=messages,
            max_tokens=max_tokens,
            temperature=temperature,
            idempotency_key=idempotency_key,
            cache_salt=cache_salt,
        )
        try:
            for raw_chunk in stream_iter:
                yield ChatCompletionChunk.from_chunk_dict(raw_chunk)
        finally:
            close_fn = getattr(stream_iter, "close", None)
            if callable(close_fn):
                close_fn()

    @overload
    def create(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int = 256,
        temperature: float = 0.0,
        idempotency_key: str | None = None,
        cache_salt: str | None = None,
        stream: Literal[False] = False,
    ) -> ChatCompletion: ...

    @overload
    def create(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int = 256,
        temperature: float = 0.0,
        idempotency_key: str | None = None,
        cache_salt: str | None = None,
        stream: Literal[True],
    ) -> Iterator[ChatCompletionChunk]: ...

    def create(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int = 256,
        temperature: float = 0.0,
        idempotency_key: str | None = None,
        cache_salt: str | None = None,
        stream: bool = False,
    ) -> ChatCompletion | Iterator[ChatCompletionChunk]:
        """Create a TEE-verified, voucher-authorized chat completion (or stream of chunks)."""
        if stream:
            return self._stream_chunks(
                model=model,
                messages=messages,
                max_tokens=max_tokens,
                temperature=temperature,
                idempotency_key=idempotency_key,
                cache_salt=cache_salt,
            )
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
            if not rpc_url:
                raise ValueError("rpc_url is required when client is not provided")
            if not contract:
                raise ValueError("contract is required when client is not provided")
            market_address = market_address or os.environ.get("TIMP_MARKET_ADDRESS", "").strip() or None
            market_policy = market_policy or os.environ.get("TIMP_MARKET_POLICY", "").strip() or None
            has_registry = (
                registry is not None
                or market_address is not None
                or registry_path is not None
                or registry_url is not None
                or bool(os.environ.get("TIMP_REGISTRY_PATH", "").strip())
                or bool(os.environ.get("TIMP_REGISTRY_URL", "").strip())
            )
            if not providers and not has_registry:
                raise ValueError(
                    "providers or a provider registry is required when client is not provided"
                )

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

            if providers is None:
                provider_urls: tuple[str, ...] = ()
            elif isinstance(providers, str):
                provider_urls = (providers,)
            else:
                provider_urls = tuple(providers)

            config_kwargs: dict[str, Any] = {
                "rpc_url": rpc_url,
                "contract_address": contract,
                "provider_urls": provider_urls,
                "private_key": resolved_key,
                "budget_micro_usdc": budget_micro_usdc,
                "reader_key_path": reader_key_path,
                "expected_chain_id": expected_chain_id,
                "attestation_verifier": attestation_verifier,
                "require_gpu_attestation": require_gpu_attestation,
                "allow_unverified_dev_attestation": allow_unverified_dev_attestation,
                "allow_insecure_http": allow_insecure_http,
                "confirmations": confirmations,
                "registry": registry,
                "registry_path": str(registry_path) if registry_path is not None else None,
                "registry_url": registry_url,
                "registry_signer": registry_signer,
                "market_address": market_address,
                "market_policy": market_policy,
            }
            if db_path is not None:
                config_kwargs["db_path"] = db_path

            self._client = TimpClient(TimpConfig(**config_kwargs))
            self._owns_client = True

        self.chat = _Chat(self._client)
        self.models = _Models(self._client)

    @classmethod
    def connect(
        cls,
        *,
        provider_url: str | None = None,
        private_key: str | None = None,
        private_key_file: str | Path | None = None,
        rpc_url: str | None = None,
        contract: str | None = None,
        budget_usd: float = 0.25,
        expected_chain_id: int | None = 8453,
        confirmations: int = 16,
        db_path: str | Path | None = None,
        attestation_verifier: AttestationVerifier | None = None,
    ) -> OpenAI:
        """One-line frictionless constructor targeting the live verified TIMP H200 endpoint.

        Defaults to Base Mainnet (chain ID 8453) and the
        live Phala TDX + NVIDIA H200 CVM, loading the buyer key from `private_key`,
        `private_key_file`, `TIMP_BUYER_PRIVATE_KEY`, or `~/.typo/timp/wallet.key`.
        """
        resolved_key = private_key or os.environ.get("TIMP_BUYER_PRIVATE_KEY", "").strip()
        if not resolved_key:
            key_path = Path(private_key_file).expanduser() if private_key_file else (Path.home() / ".typo" / "timp" / "wallet.key")
            if key_path.is_file():
                resolved_key = key_path.read_text(encoding="utf-8").strip()
        if not resolved_key:
            raise ValueError(
                "No buyer key found (pass private_key=..., set TIMP_BUYER_PRIVATE_KEY, or run `typo timp setup`)"
            )
        resolved_provider = (
            provider_url
            or os.environ.get("TIMP_PROVIDERS", "").split(",")[0].strip()
            or "https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network"
        )
        resolved_rpc = rpc_url or os.environ.get("TIMP_RPC_URL", "").strip() or "https://mainnet.base.org"
        resolved_contract = (
            contract
            or os.environ.get("TIMP_CONTRACT_ADDRESS", "").strip()
            or "0x6da15Ff27118f7504641DaB20c2100C32E529963"
        )
        resolved_verifier = attestation_verifier
        if resolved_verifier is None:
            from timp.buyer import make_dcap_tdx_attestation_verifier

            raw_m = os.environ.get("TIMP_EXPECTED_MEASUREMENTS", "").strip()
            measurements = (
                json.loads(raw_m)
                if raw_m
                else {
                    "mrtd": [
                        "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97"
                    ],
                    "rtmr0": [
                        ""
                    ],
                    "rtmr1": [
                        ""
                    ],
                    "rtmr2": [
                        ""
                    ],
                    "rtmr3": [
                        ""
                    ],
                }
            )
            resolved_verifier = make_dcap_tdx_attestation_verifier(
                expected_measurements=measurements
            )
        return cls(
            rpc_url=resolved_rpc,
            contract=resolved_contract,
            providers=resolved_provider,
            private_key=resolved_key,
            budget_usd=budget_usd,
            reader_key_path=(Path.home() / ".timp" / "reader.key") if db_path is None else None,
            expected_chain_id=expected_chain_id,
            confirmations=confirmations,
            db_path=db_path,
            attestation_verifier=resolved_verifier,
        )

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
    "ModelInfo",
    "ModelList",
    "OpenAI",
    "ReclaimResult",
    "Usage",
]
