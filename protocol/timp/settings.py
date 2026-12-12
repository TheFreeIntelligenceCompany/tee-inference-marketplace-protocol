"""Local opt-in prototype for canonical inference settings.

This profile normalizes the subset of OpenAI-compatible settings TIMP currently
passes to an inference backend. It does not prove that a backend or accelerator
used the values it received. Strict deployments need a verified engine-boundary
implementation before making that claim.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from typing import Any


STRICT_PROFILE_MAX_TOKENS = 4096
_SETTING_KEYS = frozenset({"max_tokens", "temperature", "tool_choice", "parallel_tool_calls"})
_REQUEST_KEYS = frozenset(
    {
        "channel",
        "voucher",
        "voucher_sig",
        "reader_pk",
        "model",
        "messages",
        "cache_salt",
        "tools",
        "request_salt",
        "idempotency_key",
        "stream",
        *_SETTING_KEYS,
    }
)


class SettingsValidationError(ValueError):
    """A strict-profile request is unsupported, malformed, or inconsistent."""


@dataclass(frozen=True)
class NormalizedSettings:
    """Immutable settings value with deterministic canonical JSON and SHA-256."""

    max_tokens: int
    temperature: float
    _tool_choice_json: str
    parallel_tool_calls: bool
    _tools_json: str

    @property
    def tool_choice(self) -> str | dict[str, Any]:
        return json.loads(self._tool_choice_json)

    @property
    def tools(self) -> list[dict[str, Any]] | None:
        value = json.loads(self._tools_json)
        return value

    def as_dict(self) -> dict[str, Any]:
        return {
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "tool_choice": self.tool_choice,
            "parallel_tool_calls": self.parallel_tool_calls,
            "tools": self.tools,
        }

    @property
    def canonical_json(self) -> str:
        return json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.canonical_json.encode("utf-8")).hexdigest()


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise SettingsValidationError("settings must contain JSON-compatible values") from exc


def _tool_names(tools: Sequence[Mapping[str, Any]] | None) -> set[str]:
    if tools is None:
        return set()
    if not isinstance(tools, (list, tuple)):
        raise SettingsValidationError("tools must be a list of function tools")
    names: set[str] = set()
    for tool in tools:
        if not isinstance(tool, Mapping) or tool.get("type") != "function":
            raise SettingsValidationError("only function tools are supported by the strict profile")
        function = tool.get("function")
        name = function.get("name") if isinstance(function, Mapping) else None
        if not isinstance(name, str) or not name or name in names:
            raise SettingsValidationError("each function tool must have a unique non-empty name")
        names.add(name)
    return names


def normalize_settings(
    payload: Mapping[str, Any],
    *,
    max_token_limit: int = STRICT_PROFILE_MAX_TOKENS,
    tools: Sequence[Mapping[str, Any]] | None = None,
) -> NormalizedSettings:
    """Validate a request envelope and normalize the strict profile's setting subset.

    Defaults match current TIMP client/CLI sampling behavior and the OpenAI-compatible
    tool defaults. Unsupported and unknown top-level fields reject instead of being
    forwarded without authorization.
    """
    if not isinstance(payload, Mapping):
        raise SettingsValidationError("request must be an object")
    unknown = sorted(set(payload) - _REQUEST_KEYS)
    if unknown:
        key = unknown[0]
        raise SettingsValidationError(f"unsupported or unknown request parameter: {key}")
    if isinstance(max_token_limit, bool) or not isinstance(max_token_limit, int) or max_token_limit <= 0:
        raise SettingsValidationError("max_token_limit must be a positive integer")

    raw_tokens = payload.get("max_tokens", 256)
    if isinstance(raw_tokens, bool) or not isinstance(raw_tokens, int) or raw_tokens <= 0:
        raise SettingsValidationError("max_tokens must be a positive integer")
    if raw_tokens > max_token_limit:
        raise SettingsValidationError(f"max_tokens exceeds strict profile limit {max_token_limit}")

    raw_temperature = payload.get("temperature", 0.0)
    if isinstance(raw_temperature, bool) or not isinstance(raw_temperature, (int, float)):
        raise SettingsValidationError("temperature must be a finite number in [0, 2]")
    try:
        temperature = float(raw_temperature)
    except OverflowError as exc:
        raise SettingsValidationError("temperature must be a finite number in [0, 2]") from exc
    if not math.isfinite(temperature) or not 0.0 <= temperature <= 2.0:
        raise SettingsValidationError("temperature must be a finite number in [0, 2]")

    raw_tools = payload.get("tools") if tools is None else tools
    tool_names = _tool_names(raw_tools)
    has_tools = bool(tool_names)
    raw_choice = payload.get("tool_choice", "auto" if has_tools else "none")
    if not has_tools:
        if raw_choice != "none":
            raise SettingsValidationError("tool_choice must be 'none' when no tools are supplied")
    elif isinstance(raw_choice, str):
        if raw_choice not in {"auto", "none", "required"}:
            raise SettingsValidationError("tool_choice must be 'auto', 'none', 'required', or a named function")
    elif isinstance(raw_choice, Mapping):
        function = raw_choice.get("function")
        function_name = function.get("name") if isinstance(function, Mapping) else None
        if (
            set(raw_choice) != {"type", "function"}
            or raw_choice.get("type") != "function"
            or not isinstance(function, Mapping)
            or set(function) != {"name"}
            or not isinstance(function_name, str)
            or function_name not in tool_names
        ):
            raise SettingsValidationError("tool_choice must name one of the supplied functions")
        raw_choice = {"type": "function", "function": {"name": function_name}}
    else:
        raise SettingsValidationError("tool_choice must be a supported string or named function")

    raw_parallel = payload.get("parallel_tool_calls", has_tools)
    if not isinstance(raw_parallel, bool):
        raise SettingsValidationError("parallel_tool_calls must be a boolean")
    if raw_parallel and not has_tools:
        raise SettingsValidationError("parallel_tool_calls cannot be enabled without tools")

    return NormalizedSettings(
        max_tokens=raw_tokens,
        temperature=temperature,
        _tool_choice_json=_canonical(raw_choice),
        parallel_tool_calls=raw_parallel,
        _tools_json=_canonical(list(raw_tools) if raw_tools is not None else None),
    )


def compare_settings(authorized: NormalizedSettings, realized: Mapping[str, Any]) -> None:
    """Raise when backend-bound realized settings differ from the authorized values."""
    if not isinstance(authorized, NormalizedSettings):
        raise SettingsValidationError("authorized settings are not normalized")
    if not isinstance(realized, Mapping) or set(realized) != _SETTING_KEYS | {"tools"}:
        raise SettingsValidationError("realized settings must contain exactly the normalized setting fields and tools")
    candidate = normalize_settings(realized, tools=realized["tools"])
    expected = authorized.as_dict()
    actual = candidate.as_dict()
    for key in sorted(_SETTING_KEYS | {"tools"}):
        if _canonical(expected[key]) != _canonical(actual[key]):
            raise SettingsValidationError(f"realized setting differs from authorized setting: {key}")


__all__ = [
    "NormalizedSettings",
    "SettingsValidationError",
    "STRICT_PROFILE_MAX_TOKENS",
    "compare_settings",
    "normalize_settings",
]
