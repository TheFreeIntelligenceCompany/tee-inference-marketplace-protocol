"""Unified TIMP CLI (`timp` / `python -m timp`) and Auto-Pilot OpenAI HTTP Proxy.

Thin CLI & HTTP layer delegating all discovery, channel funding, voucher signing,
TEE attestation pinning, off-chain verification, on-chain recovery, and fund
reclamation directly to `timp.client.TimpClient`.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import csv
from dataclasses import asdict
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import sys
import threading
import time
from typing import Any
import uuid

from eth_account import Account
from web3 import Web3
from web3.exceptions import Web3Exception

from timp.alerts import Alerts, setting
from timp.buyer import (
    DEFAULT_MAX_TOKENS,
    BuyerWallet,
    CollateralError,
    _completion_to_sse_chunks,
    _normalize_bytes32,
    _read_secret_file,
)
from timp.client import (
    _MAX_OUTPUT_TOKENS,
    ExpiredAuthorizationError,
    ProviderBusyError,
    IdempotencyConflictError,
    InsufficientBalanceError,
    InsufficientBudgetError,
    InsufficientChannelCapacityError,
    ProviderNotFoundError,
    TLSPinMismatchError,
    TimpClient,
    TimpClientError,
    TimpConfig,
    WORTH_RECLAIMING_MICRO_USDC,
    _load_or_create_reader_key,
    default_wallet_reader_key,
    error_text,
    format_usdc,
    format_utc,
    unsupported_field,
)
from timp.e2ee import is_e2ee_messages
from timp.keeper import _NodeConnection

_DEFAULT_DB_PATH = Path.home() / ".timp" / "wallet.db"
_DEFAULT_READER_KEY_PATH = Path.home() / ".timp" / "reader.key"
_MAX_PROXY_REQUEST_BYTES = 4 * 1024 * 1024  # 4 MiB
_NETWORK_NAMES = {8453: "Base Mainnet", 84532: "Base Sepolia"}


# ---------------------------------------------------------------------------
# Helpers: Host Binding, Secret & Config Resolution
# ---------------------------------------------------------------------------


def is_loopback_host(host: str) -> bool:
    """Return True if `host` refers strictly to a loopback address."""
    cleaned = host.strip()
    if not cleaned:
        return False
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _host_of(netloc: str) -> str:
    """Return `host` of a Host header, or "" if it is malformed."""
    match = re.fullmatch(r"(\[[^\[\]]*\]|[^:\[\]]*)(?::\d*)?", netloc.strip())
    return match[1] if match else ""


def _parse_origins(values: Sequence[str]) -> frozenset[str]:
    """Return exact web origins as browsers send them: scheme, host and port, without a path."""
    origins = set()
    for raw in values:
        value = raw.strip().rstrip("/").lower()
        if not re.fullmatch(r"[a-z][a-z0-9+.-]*://[^/?#@*\s]+", value):
            raise ValueError(f"--allow-origin needs an exact origin like https://example.com, not {raw!r}")
        # Browsers leave out the default port.
        default = {"https": ":443", "http": ":80"}.get(value.split(":")[0], "")
        origins.add(value.removesuffix(default))
    return frozenset(origins)


def _env_flag(name: str) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def _resolve_private_key(key_file: str | None) -> str:
    """Load buyer private key strictly from `--private-key-file` or `TIMP_BUYER_PRIVATE_KEY`."""
    if key_file:
        return _read_secret_file(str(Path(key_file).expanduser()), "private_key")
    raw = os.environ.get("TIMP_BUYER_PRIVATE_KEY")
    if raw and raw.strip():
        return raw.strip()
    raise ValueError(
        "--private-key-file or TIMP_BUYER_PRIVATE_KEY environment variable is required"
    )


def _resolve_reader_key_config(
    reader_key_file: str | None,
    *,
    db_path: str,
) -> tuple[Path | None, bytes | None]:
    """Resolve reader key path or raw bytes without accepting secrets on argv."""
    if reader_key_file:
        return Path(reader_key_file).expanduser(), None
    raw_env = os.environ.get("TIMP_READER_PRIVATE_KEY")
    if raw_env and raw_env.strip():
        return None, _normalize_bytes32(raw_env.strip(), "TIMP_READER_PRIVATE_KEY")
    if db_path == ":memory:":
        return None, None
    return default_wallet_reader_key(db_path) or _DEFAULT_READER_KEY_PATH, None


def _resolve_proxy_token(
    token_file: str | None,
    *,
    allow_ephemeral: bool,
) -> tuple[str, bool]:
    """Load proxy bearer token strictly from `--bearer-token-file` or `TIMP_PROXY_TOKEN`.

    Returns `(token, is_ephemeral)`. When `allow_ephemeral=True` (loopback only)
    and no token is configured, generates a fresh random token for the session.
    """
    if token_file:
        return _read_secret_file(str(Path(token_file).expanduser()), "bearer_token"), False
    raw = os.environ.get("TIMP_PROXY_TOKEN")
    if raw and raw.strip():
        return raw.strip(), False
    if allow_ephemeral:
        return f"timp-{secrets.token_urlsafe(24)}", True
    raise ValueError(
        "--bearer-token-file or TIMP_PROXY_TOKEN environment variable is required "
        "when binding to a non-loopback host"
    )


def _parse_providers(raw: str | None) -> tuple[str, ...]:
    source = raw if raw is not None else os.environ.get("TIMP_PROVIDERS", "")
    if not source or not source.strip():
        return ()
    return tuple(p.strip().rstrip("/") for p in source.split(",") if p.strip())


def _db_path(args: argparse.Namespace) -> str:
    return getattr(args, "db", None) or os.environ.get("TIMP_DB_PATH") or str(_DEFAULT_DB_PATH)


def _confirmations(args: argparse.Namespace) -> int:
    given = getattr(args, "confirmations", None)
    return int(given if given is not None else os.environ.get("TIMP_CONFIRMATIONS", "").strip() or 2)


def _usd_setting(args: argparse.Namespace, name: str) -> int | None:
    """Return a dollar amount as micro-USDC, from `--<name>` or `TIMP_<NAME>`."""
    raw = getattr(args, name, None)
    if raw is None:
        raw = os.environ.get(f"TIMP_{name.upper()}", "").strip() or None
    if raw is None:
        return None
    flag = "--" + name.replace("_", "-")
    usd = float(raw)
    if not math.isfinite(usd) or usd <= 0:
        raise ValueError(f"{flag} must be a positive finite number")
    if round(usd * 1_000_000) <= 0:
        raise ValueError(f"{flag} must be at least 0.000001 USD (1 micro-USDC)")
    return round(usd * 1_000_000)


def build_config_from_args(
    args: argparse.Namespace, *, require_provider: bool = False, **overrides: Any
) -> TimpConfig:
    """Build a `TimpConfig` from parsed CLI arguments and environment variables.

    `overrides` are `TimpConfig` fields that a program passes itself; they win.
    """
    rpc_url = getattr(args, "rpc_url", None) or os.environ.get("TIMP_RPC_URL", "").strip()
    contract = getattr(args, "contract", None) or os.environ.get("TIMP_CONTRACT_ADDRESS", "").strip()
    providers = _parse_providers(getattr(args, "providers", None))
    key_file = getattr(args, "private_key_file", None)

    registry_raw = getattr(args, "registry", None)
    registry_path: str | None = None
    registry_url: str | None = None
    if isinstance(registry_raw, str) and registry_raw.strip():
        cleaned_reg = registry_raw.strip()
        if cleaned_reg.lower().startswith(("http://", "https://")):
            registry_url = cleaned_reg
        else:
            registry_path = cleaned_reg
    else:
        env_reg_path = os.environ.get("TIMP_REGISTRY_PATH", "").strip()
        env_reg_url = os.environ.get("TIMP_REGISTRY_URL", "").strip()
        if env_reg_path:
            registry_path = env_reg_path
        elif env_reg_url:
            registry_url = env_reg_url

    registry_signer = getattr(args, "registry_signer", None) or os.environ.get("TIMP_REGISTRY_SIGNER")
    if isinstance(registry_signer, str):
        registry_signer = registry_signer.strip() or None

    db_raw = _db_path(args)
    reader_key_path, reader_private_key = _resolve_reader_key_config(
        getattr(args, "reader_key_file", None),
        db_path=str(db_raw),
    )

    budget_micro_usdc = _usd_setting(args, "budget_usd") or 1_000_000

    expected_chain_id = getattr(args, "expected_chain_id", None)
    if expected_chain_id is None:
        env_chain = os.environ.get("TIMP_EXPECTED_CHAIN_ID")
        if env_chain and env_chain.strip():
            expected_chain_id = int(env_chain.strip())

    env_max_price = os.environ.get("TIMP_MAX_PRICE_PER_1M_USD", "").strip()
    price_cap = (
        {"max_price_per_1m_micro_usdc": round(float(env_max_price) * 1_000_000)}
        if env_max_price
        else {}
    )

    allow_dev_attestation = bool(getattr(args, "allow_unverified_dev_attestation", False)) or _env_flag(
        "TIMP_ALLOW_UNVERIFIED_DEV_ATTESTATION"
    )
    allow_insecure_http = bool(getattr(args, "allow_insecure_http", False)) or _env_flag(
        "TIMP_ALLOW_INSECURE_HTTP"
    )

    attestation_verifier = None
    raw_measurements = os.environ.get("TIMP_EXPECTED_MEASUREMENTS", "").strip()
    if raw_measurements:
        from timp.buyer import make_dcap_tdx_attestation_verifier

        parsed_measurements = json.loads(raw_measurements)
        attestation_verifier = make_dcap_tdx_attestation_verifier(
            expected_measurements=parsed_measurements
        )
    elif not allow_dev_attestation and (registry_path or registry_url):
        try:
            import dcap_qvl  # noqa: F401
        except ImportError:
            pass
        else:
            from timp.buyer import make_dcap_tdx_attestation_verifier
            from timp.registry import ProviderRegistry, lacks_required_registers

            reg = (
                ProviderRegistry.from_file(registry_path, expected_signer=registry_signer)
                if registry_path
                else ProviderRegistry.from_url(str(registry_url), expected_signer=registry_signer)
            )
            # Verification refuses under-pinned mainnet entries, so they must not weaken the policy
            # or stop the client (and `reclaim`) from starting.
            reg_entries = [
                p
                for p in reg.select_providers(chain_id=expected_chain_id)
                if p.contract_address.lower() == str(contract or "").strip().lower()
                and not lacks_required_registers(p)
            ]
            mrtds = sorted({p.expected_mrtd for p in reg_entries if p.expected_mrtd})
            rtmr3s = sorted({p.expected_rtmr3 for p in reg_entries if p.expected_rtmr3})
            reg_measurements: dict[str, list[str]] = {}
            if mrtds:
                reg_measurements["mrtd"] = mrtds
            if rtmr3s:
                reg_measurements["rtmr3"] = rtmr3s
            for register in ("rtmr0", "rtmr1", "rtmr2"):
                pins = [getattr(p, f"expected_{register}") for p in reg_entries]
                if pins and all(pins):
                    reg_measurements[register] = sorted(set(pins))
            if reg_measurements:
                attestation_verifier = make_dcap_tdx_attestation_verifier(
                    expected_measurements=reg_measurements
                )

    # Settings for a provider's own listing often stay in the environment. They must not get in the
    # way of a buyer command that names its provider.
    named = getattr(args, "providers", None) or registry_raw or overrides.get("registry")
    market_address = getattr(args, "market", None) or (None if named else os.environ.get("TIMP_MARKET_ADDRESS"))
    market_policy = getattr(args, "market_policy", None) or (None if named else os.environ.get("TIMP_MARKET_POLICY"))

    missing = []  # All of them at once, so that one run tells everything.
    if not str(rpc_url or "").strip():
        missing.append("--rpc-url (TIMP_RPC_URL)")
    if not (overrides.get("private_key") or key_file or os.environ.get("TIMP_BUYER_PRIVATE_KEY", "").strip()):
        missing.append("--private-key-file (TIMP_BUYER_PRIVATE_KEY)")
    if not (str(contract or "").strip() or market_policy):
        missing.append("--contract (TIMP_CONTRACT_ADDRESS) or --market-policy (TIMP_MARKET_POLICY)")
    if require_provider and not (
        providers or market_address or market_policy or registry_path or registry_url or overrides.get("registry")
    ):
        missing.append("--providers (TIMP_PROVIDERS) or --market-policy (TIMP_MARKET_POLICY)")
    if missing:
        raise ValueError(f"missing settings: {'; '.join(missing)}")

    options: dict[str, Any] = dict(
        rpc_url=str(rpc_url).strip(),
        contract_address=str(contract or "").strip(),
        provider_urls=providers,
        private_key=overrides.get("private_key") or _resolve_private_key(key_file),
        db_path=db_raw,
        reader_key_path=reader_key_path,
        reader_private_key=reader_private_key,
        expected_chain_id=expected_chain_id,
        budget_micro_usdc=budget_micro_usdc,
        daily_micro_usdc=_usd_setting(args, "daily_usd"),
        confirmations=_confirmations(args),
        attestation_verifier=attestation_verifier,
        allow_unverified_dev_attestation=allow_dev_attestation,
        allow_insecure_http=allow_insecure_http,
        registry_path=registry_path,
        registry_url=registry_url,
        registry_signer=registry_signer,
        market_address=market_address or None,
        market_policy=market_policy or None,
        **price_cap,
    )
    return TimpConfig(**(options | overrides))


# ---------------------------------------------------------------------------
# Auto-Pilot OpenAI HTTP Proxy (`timp up`)
# ---------------------------------------------------------------------------


# Request fields that the proxy reads or that change nothing. Others are accepted and named once.
_SHARED_FIELDS = frozenset(
    "model temperature tools tool_choice parallel_tool_calls stream user metadata store stream_options service_tier "
    "stop n top_p response_format seed presence_penalty frequency_penalty logit_bias logprobs top_logprobs "
    "modalities functions function_call max_tokens".split()
)
_KNOWN_FIELDS = {
    "chat": _SHARED_FIELDS | {"messages", "max_completion_tokens", "cache_salt"},
    "responses": _SHARED_FIELDS
    | {"input", "instructions", "max_output_tokens", "text", "previous_response_id", "background", "conversation"},
}


def _is_function_tool(tool: Any, *, flat: bool = False) -> bool:
    """A function tool as Chat Completions writes it, or with `flat` also as the Responses API does."""
    if not isinstance(tool, Mapping) or tool.get("type") != "function":
        return False
    function = tool.get("function", tool if flat else None)
    return (
        isinstance(function, Mapping)
        and isinstance(function.get("name"), str)
        and bool(function["name"])
        and isinstance(function.get("parameters"), (Mapping, type(None)))
    )


def _is_temperature(value: Any) -> bool:
    return value is None or (type(value) in (int, float) and 0 <= value <= 2)


def _is_chat_text(content: Any) -> bool:
    """What a provider accepts. It is checked here too, because a deposit comes before the provider is asked."""
    return content is None or isinstance(content, str) or (
        isinstance(content, list)
        and all(
            isinstance(p, dict) and set(p) == {"type", "text"} and p["type"] == "text" and isinstance(p["text"], str)
            for p in content
        )
    )


def _responses_text(content: Any) -> str:
    """Join the text parts of a Responses API message. Anything else would be paid for and never read."""
    if content is None or isinstance(content, str):
        return content or ""
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict):
                kind = part.get("type", "text")
                part = part.get("refusal" if kind == "refusal" else "text") if kind in _TEXT_PARTS else None
            if not isinstance(part, str):
                break
            parts.append(part)
        else:
            return "\n".join(parts)
    raise ValueError("`input`: only text content is supported")


def _responses_messages(raw_input: Any) -> list[dict[str, Any]]:
    """Convert Responses API `input` to chat messages. Raises ValueError for what would be left out."""
    if isinstance(raw_input, str):
        return [{"role": "user", "content": raw_input}]
    if not isinstance(raw_input, list):
        return []
    messages: list[dict[str, Any]] = []
    for item in raw_input:
        if not isinstance(item, dict):
            raise ValueError("`input`: every item must be an object")
        itype = item.get("type")
        if itype == "reasoning":  # The model's own earlier thoughts, which a client sends back.
            continue
        if itype == "function_call":
            messages.append({
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": str(item.get("call_id") or item.get("id") or "call_0"),
                    "type": "function",
                    "function": {
                        "name": str(item.get("name") or ""),
                        "arguments": str(item.get("arguments") or "{}"),
                    },
                }],
            })
        elif itype == "function_call_output":
            out = item.get("output")
            if isinstance(out, list) and any(
                isinstance(p, dict) and p.get("type") in ("input_image", "input_file", "input_audio") for p in out
            ):
                raise ValueError("`input`: only text content is supported")
            messages.append({
                "role": "tool",
                "tool_call_id": str(item.get("call_id") or ""),
                "content": out if isinstance(out, str) else json.dumps(out),
            })
        elif itype in (None, "message"):
            role = str(item.get("role") or "user")
            if role == "developer":
                role = "system"
            messages.append({"role": role, "content": _responses_text(item.get("content"))})
        else:
            raise ValueError(f"`input`: an item of type {str(itype)[:40]!r} is not supported")
    return messages


_TEXT_PARTS = ("input_text", "output_text", "text", "refusal")


class _AutoPilotProxyHandler(BaseHTTPRequestHandler):
    server: AutoPilotProxyServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _check_auth(self) -> bool:
        expected = f"Bearer {self.server.api_key}"
        provided = self.headers.get("Authorization", "")
        return secrets.compare_digest(provided.encode("utf-8", "replace"), expected.encode("utf-8"))

    def parse_request(self) -> bool:
        """Refuse web pages before anything else, whatever the method or path.

        Any page that the user opens can send requests here. Programs send no Origin. A foreign Host
        means that a page's own name was pointed at this computer (DNS rebinding).
        """
        if not super().parse_request():
            return False
        if not all(is_loopback_host(_host_of(host)) for host in self.headers.get_all("Host", [])):
            refusal = "this proxy only answers to a loopback Host"
        elif not all(origin in self.server.allow_origins for origin in self.headers.get_all("Origin", [])):
            refusal = "web pages may not use this proxy; start it with --allow-origin to permit this origin"
        else:
            return True
        self.close_connection = True
        self._send_error_json(403, refusal, "forbidden")
        return False

    def end_headers(self) -> None:
        origin = self.headers.get("Origin") if hasattr(self, "headers") else None
        if origin in self.server.allow_origins:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, Authorization, Idempotency-Key, x-timp-provider",
            )
            self.send_header(
                "Access-Control-Expose-Headers",
                "x-timp-channel, x-timp-job, x-timp-charge, x-timp-recovered",
            )
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "86400")
        super().end_headers()

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_json(
        self,
        status: int,
        payload: Mapping[str, Any],
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def _send_error_json(
        self,
        status: int,
        message: str,
        err_type: str = "invalid_request_error",
        extra_headers: Mapping[str, str] | None = None,
        code: str | None = None,
    ) -> None:
        error = {"message": message, "type": err_type} | ({"code": code} if code else {})
        self._send_json(status, {"error": error}, extra_headers=extra_headers)

    def _refuse_unsupported(self, body: Mapping[str, Any], responses: bool) -> bool:
        """Answer 400 before any payment if the request asks for something that would be ignored."""
        name = unsupported_field(body, responses=responses)
        if responses and name is None:
            tools = body.get("tools")
            if isinstance(tools, list) and any(not isinstance(t, dict) or t.get("type") != "function" for t in tools):
                name = "tools"
            choice = body.get("tool_choice")
            if isinstance(choice, Mapping) and choice.get("type") != "function":
                name = "tool_choice"
        if name is None:
            known = _KNOWN_FIELDS["responses" if responses else "chat"]
            logged = self.server.logged_fields
            for field_name in body.keys() - known:
                if field_name not in logged and len(logged) < 100:
                    logged.add(field_name)
                    print(f"proxy: request field {field_name[:80]!r} has no effect", file=sys.stderr, flush=True)
            return False
        what = "only function tools are supported" if name in ("tools", "tool_choice") else "it is not supported"
        self._send_error_json(400, f"`{name}`: {what}; leave it out", code="unsupported_parameter")
        return True

    def _note_failure(self, exc: Exception, model: str) -> None:
        """Let the watcher look whether this model still has a provider."""
        if isinstance(exc, (RuntimeError, CollateralError)) and not isinstance(
            exc, (InsufficientBudgetError, InsufficientBalanceError)
        ):
            # Only a name from the policy goes into an alert, never text of a request.
            known = self._open_market() and model in self.server.client.registry.policy.models
            self.server.failed_models.add(model if known else "")

    def _send_client_error(self, exc: Exception, model: str = "") -> None:
        self._note_failure(exc, model)
        text = error_text(exc)
        if isinstance(exc, IdempotencyConflictError):
            self._send_error_json(409, text, "idempotency_conflict")
        elif isinstance(exc, ExpiredAuthorizationError):
            # OpenAI's libraries repeat a 409 by themselves.
            self._send_error_json(409, text, "authorization_expired", {"x-should-retry": "false"})
        elif isinstance(exc, ProviderBusyError):
            # A retry is the same job only with the same key. Without one it would be a new, second job.
            retry = "true" if self._idempotency_key() else "false"
            self._send_error_json(429, text, "provider_busy", {"x-should-retry": retry})
        elif isinstance(exc, ProviderNotFoundError):
            self._send_error_json(404, text, "model_not_found")
        elif isinstance(exc, InsufficientBudgetError):
            self._send_error_json(402, text, "insufficient_budget")
        elif isinstance(exc, (InsufficientBalanceError, InsufficientChannelCapacityError)):
            self._send_error_json(402, text, "insufficient_balance")
        elif isinstance(exc, TLSPinMismatchError):
            self._send_error_json(502, text, "tls_pin_mismatch")
        elif isinstance(exc, ValueError):
            self._send_error_json(400, text, "invalid_request_error")
        elif isinstance(exc, RuntimeError):  # Such as a provider that was named and does not answer.
            headers = {}
            if getattr(exc, "ambiguous_commitment", False):
                # The provider may still be paid for this job. OpenAI's libraries repeat a 502 by themselves,
                # and each repetition without an Idempotency-Key would be a new job.
                headers = {"x-should-retry": "false", "x-timp-job": str(getattr(exc, "job_id_hex", None) or "")}
            self._send_error_json(502, text, "upstream_error", headers)
        else:
            self._send_error_json(500, f"internal proxy error: {text}", "internal_error")

    def _open_market(self) -> bool:
        return getattr(getattr(self.server.client, "registry", None), "open_market", False)

    def _idempotency_key(self) -> str | None:
        return self.headers.get("Idempotency-Key", "").strip() or None

    def _provider_choice(self) -> dict[str, str]:
        """Return the `provider_url` option that the x-timp-provider header asks for."""
        url = self.headers.get("x-timp-provider", "").strip()
        if not url:
            return {}
        if not self._open_market():
            raise ValueError("x-timp-provider needs a proxy that uses the open market (--market)")
        return {"provider_url": url}

    def _is_delivered(self, idempotency_key: str | None) -> bool:
        if idempotency_key is None:
            return False
        record = self.server.client.wallet.get_idempotency_record(idempotency_key)
        return record is not None and record.status == "delivered"

    def _send_completion(
        self,
        completion: Mapping[str, Any],
        *,
        channel_id_hex: str,
        job_id_hex: str,
        charge_micro_usdc: int,
        recovered_from_chain: bool,
        stream: bool,
    ) -> None:
        timp_headers = {
            "x-timp-channel": channel_id_hex,
            "x-timp-job": job_id_hex,
            "x-timp-charge": str(charge_micro_usdc),
        }
        if recovered_from_chain:
            timp_headers["x-timp-recovered"] = "true"

        if not stream:
            self._send_json(200, completion, extra_headers=timp_headers)
            return

        body_bytes = b"".join(_completion_to_sse_chunks(completion))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body_bytes)))
        for key, value in timp_headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body_bytes)
        self.wfile.flush()

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/healthz", "/health"):
            payload: dict[str, Any] = {
                "status": "ok",
                "service": "timp-autopilot-proxy",
            }
            if self._check_auth():
                try:
                    bal = self.server.client.status()
                    payload["wallet"] = asdict(bal)
                except Exception as exc:
                    payload["status"] = "degraded"
                    payload["error"] = error_text(exc)
            self._send_json(200, payload)
            return

        if not self._check_auth():
            self._send_error_json(401, "invalid or missing bearer token", "authentication_error")
            return

        if path == "/timp/proof":
            try:
                proof = self.server.client.proof_snapshot()
            except Exception as exc:
                self._send_error_json(500, f"failed to build proof snapshot: {error_text(exc)}", "internal_error")
                return
            self._send_json(200, proof)
            return

        if path != "/v1/models":
            self._send_error_json(404, f"unknown endpoint: {path}")
            return

        try:
            raw_models = self.server.client.list_models()
        except Exception as exc:
            self._send_error_json(502, f"failed to list models: {error_text(exc)}", "upstream_error")
            return

        now = int(time.time())
        data: list[dict[str, Any]] = []
        for item in raw_models:
            entry = dict(item)
            entry.setdefault("object", "model")
            entry.setdefault("created", now)
            entry.setdefault("owned_by", "timp-provider")
            data.append(entry)
        self._send_json(200, {"object": "list", "data": data})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if not self._check_auth():
            self._send_error_json(401, "invalid or missing bearer token", "authentication_error")
            return

        if path not in ("/v1/chat/completions", "/v1/responses"):
            self._send_error_json(404, f"unknown endpoint: {path}")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_error_json(400, "invalid Content-Length header")
            return
        if not (0 < length <= _MAX_PROXY_REQUEST_BYTES):
            self._send_error_json(400, "request body empty or exceeds size limit")
            return

        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_error_json(400, f"malformed JSON body: {exc}")
            return

        if not isinstance(body, dict):
            self._send_error_json(400, "request body must be a JSON object")
            return

        if self._refuse_unsupported(body, path == "/v1/responses"):
            return

        if path == "/v1/responses":
            self._handle_responses_post(body)
            return

        model = body.get("model")
        messages = body.get("messages")
        if not isinstance(model, str) or not model.strip():
            self._send_error_json(400, "missing or invalid 'model'")
            return
        if not isinstance(messages, list) or not messages or not all(isinstance(m, dict) for m in messages):
            self._send_error_json(400, "missing or invalid 'messages'")
            return
        if not all(_is_chat_text(m.get("content")) for m in messages):
            self._send_error_json(400, "`messages`: only text content is supported", code="unsupported_content")
            return

        stream = bool(body.get("stream", False))
        raw_max_tokens = body.get("max_completion_tokens")
        if raw_max_tokens is None:
            raw_max_tokens = body.get("max_tokens", self.server.default_max_tokens)
        if isinstance(raw_max_tokens, bool) or not isinstance(raw_max_tokens, int) or raw_max_tokens <= 0:
            self._send_error_json(400, "max_tokens / max_completion_tokens must be a positive integer")
            return

        raw_temp = body.get("temperature")
        if not _is_temperature(raw_temp):
            self._send_error_json(400, "temperature must be a number from 0 to 2")
            return
        raw_temp = raw_temp or 0.0

        raw_cache_salt = body.get("cache_salt")
        if raw_cache_salt is not None and not isinstance(raw_cache_salt, str):
            self._send_error_json(400, "cache_salt must be a string")
            return

        raw_tools = body.get("tools")
        if raw_tools is not None and (
            not isinstance(raw_tools, list) or not all(_is_function_tool(t) for t in raw_tools)
        ):
            self._send_error_json(400, "tools must be a list of function tools, each with a name")
            return

        raw_tool_choice = body.get("tool_choice")
        if raw_tool_choice is not None and not isinstance(raw_tool_choice, (str, Mapping)):
            self._send_error_json(400, "tool_choice must be a string or object")
            return

        raw_parallel_tool_calls = body.get("parallel_tool_calls")
        if raw_parallel_tool_calls is not None and not isinstance(raw_parallel_tool_calls, bool):
            self._send_error_json(400, "parallel_tool_calls must be a boolean")
            return

        # Agents ask for more than one answer can hold. It ends with finish_reason "length" if it is cut.
        max_tokens = min(raw_max_tokens, _MAX_OUTPUT_TOKENS)

        idempotency_key = self._idempotency_key()
        try:
            provider_choice = self._provider_choice()
        except ValueError as exc:
            self._send_client_error(exc)
            return

        use_buffered_stream = False
        if stream:
            # Confidential execution_profile binds SignedExecutionStatement over the
            # complete response; buffer + verify before emitting standard SSE chunks.
            try:
                quotes = self.server.client.discover_providers()
                if any(isinstance(q.raw.get("execution_profile"), Mapping) for q in quotes):
                    use_buffered_stream = True
            except Exception:
                pass
            if os.environ.get("TIMP_EXECUTION_MODEL_ID", "").strip():
                use_buffered_stream = True

        if stream and not use_buffered_stream:
            stream_iter: Any = None
            result_meta: Mapping[str, Any] = {}
            try:
                stream_iter = self.server.client.chat_stream(
                    model=model.strip(),
                    messages=messages,
                    max_tokens=max_tokens,
                    temperature=float(raw_temp),
                    idempotency_key=idempotency_key,
                    cache_salt=raw_cache_salt,
                    tools=raw_tools,
                    tool_choice=raw_tool_choice,
                    parallel_tool_calls=raw_parallel_tool_calls,
                    **provider_choice,
                )
                if self._is_delivered(idempotency_key) or (self._open_market() and is_e2ee_messages(messages)):
                    # The whole answer exists before its first byte, so its cost is known too.
                    chunks = list(stream_iter)
                    result_meta = chunks[-1].get("timp") or {}
                    stream_iter = iter(chunks)
                first_chunk = next(stream_iter, None)
                if not result_meta and first_chunk is not None:
                    result_meta = first_chunk.get("timp") or {}
            except BaseException as exc:
                close_fn = getattr(stream_iter, "close", None)
                if callable(close_fn):
                    close_fn()
                if not isinstance(exc, Exception):
                    raise
                self._send_client_error(exc, model.strip())
                return

            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            # A live answer has no price yet. Its last event names it.
            for name, key in (("channel", "channel_id"), ("job", "job_id"), ("charge", "actual_charge")):
                if key in result_meta:
                    self.send_header(f"x-timp-{name}", str(result_meta[key]))
            self.end_headers()

            try:
                if first_chunk is not None:
                    frame = f"data: {json.dumps(first_chunk, separators=(',', ':'))}\n\n".encode("utf-8")
                    self.wfile.write(frame)
                    self.wfile.flush()
                for chunk in stream_iter:
                    frame = f"data: {json.dumps(chunk, separators=(',', ':'))}\n\n".encode("utf-8")
                    self.wfile.write(frame)
                    self.wfile.flush()
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception as exc:
                self._note_failure(exc, model.strip())
                err_frame = (
                    f"data: {json.dumps({'error': {'message': error_text(exc), 'type': 'upstream_error'}}, separators=(',', ':'))}\n\n"
                ).encode("utf-8")
                try:
                    self.wfile.write(err_frame)
                    self.wfile.flush()
                except Exception:
                    pass
            finally:
                close_fn = getattr(stream_iter, "close", None)
                if callable(close_fn):
                    close_fn()
            return

        try:
            result = self.server.client.chat(
                model=model.strip(),
                messages=messages,
                max_tokens=max_tokens,
                temperature=float(raw_temp),
                idempotency_key=idempotency_key,
                cache_salt=raw_cache_salt,
                tools=raw_tools,
                tool_choice=raw_tool_choice,
                parallel_tool_calls=raw_parallel_tool_calls,
                **provider_choice,
            )
        except Exception as exc:
            self._send_client_error(exc, model.strip())
            return

        self._send_completion(
            result.raw_response,
            channel_id_hex=result.channel_id_hex,
            job_id_hex=result.job_id_hex,
            charge_micro_usdc=result.charge_micro_usdc,
            recovered_from_chain=result.recovered_from_chain,
            stream=stream,
        )

    def _handle_responses_post(self, body: dict[str, Any]) -> None:
        """OpenAI Responses API (`/v1/responses`) bridge over verified TIMP `chat()`."""
        model = body.get("model")
        if not isinstance(model, str) or not model.strip():
            self._send_error_json(400, "missing or invalid 'model'")
            return
        model_id = model.strip()
        if model_id.startswith("timp/"):
            model_id = model_id[len("timp/"):]

        instructions = body.get("instructions")
        if not isinstance(instructions, (str, type(None))):
            self._send_error_json(400, "instructions must be a string")
            return
        try:
            messages = _responses_messages(body.get("input"))
        except ValueError as exc:
            self._send_error_json(400, str(exc), code="unsupported_content")
            return
        if not messages:
            self._send_error_json(400, "missing or invalid 'input'")
            return
        if instructions and instructions.strip():
            messages.insert(0, {"role": "system", "content": instructions})

        stream = bool(body.get("stream", False))
        raw_max = body.get("max_output_tokens")
        if raw_max is None:
            raw_max = body.get("max_tokens")
        if raw_max is None:
            raw_max = self.server.default_max_tokens
        if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max <= 0:
            self._send_error_json(400, "max_output_tokens must be a positive integer")
            return
        raw_temp = body.get("temperature")
        if not _is_temperature(raw_temp):
            self._send_error_json(400, "temperature must be a number from 0 to 2")
            return
        raw_temp = raw_temp or 0.0

        # Convert Responses API function tools into Chat Completions function tools
        chat_tools: list[dict[str, Any]] | None = None
        raw_tools = body.get("tools")
        if raw_tools is not None:
            if not isinstance(raw_tools, list) or not all(_is_function_tool(t, flat=True) for t in raw_tools):
                self._send_error_json(400, "tools must be a list of function tools, each with a name")
                return
            chat_tools = [
                t
                if "function" in t
                else {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description", ""),
                        "parameters": t.get("parameters") or {"type": "object", "properties": {}},
                    },
                }
                for t in raw_tools
            ] or None

        # Without tools they mean nothing, and a provider refuses them.
        tool_choice = body.get("tool_choice") if chat_tools else None
        if isinstance(tool_choice, Mapping) and "function" not in tool_choice:
            tool_choice = {"type": "function", "function": {"name": tool_choice.get("name")}}
        parallel = body.get("parallel_tool_calls") if chat_tools else None
        if tool_choice is not None and not isinstance(tool_choice, (str, Mapping)):
            self._send_error_json(400, "tool_choice must be a string or object")
            return
        if parallel is not None and not isinstance(parallel, bool):
            self._send_error_json(400, "parallel_tool_calls must be a boolean")
            return

        try:
            result = self.server.client.chat(
                model=model_id,
                messages=messages,
                max_tokens=min(int(raw_max), _MAX_OUTPUT_TOKENS),
                temperature=float(raw_temp),
                idempotency_key=self._idempotency_key(),
                tools=chat_tools,
                tool_choice=tool_choice,
                parallel_tool_calls=parallel,
                **self._provider_choice(),
            )
        except Exception as exc:
            self._send_client_error(exc, model_id)
            return

        resp_id = f"resp_{result.job_id_hex[2:18]}"
        msg_id = f"msg_{result.job_id_hex[2:18]}"
        created_at = int(time.time())
        output_items: list[dict[str, Any]] = []

        choice_msg: dict[str, Any] = {}
        choices = result.raw_response.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            m = choices[0].get("message")
            if isinstance(m, dict):
                choice_msg = m

        text_content = choice_msg.get("content")
        if isinstance(text_content, str) and text_content:
            output_items.append({
                "id": msg_id,
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text_content, "annotations": []}],
            })

        raw_tcs = choice_msg.get("tool_calls")
        if isinstance(raw_tcs, list):
            for idx, tc in enumerate(raw_tcs):
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                call_id = str(tc.get("id") or f"call_{idx}")
                output_items.append({
                    "id": f"fc_{idx}_{result.job_id_hex[2:10]}",
                    "type": "function_call",
                    "status": "completed",
                    "call_id": call_id,
                    "name": str(fn.get("name") or ""),
                    "arguments": str(fn.get("arguments") or "{}"),
                })

        if not output_items:
            output_items.append({
                "id": msg_id,
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "", "annotations": []}],
            })

        usage_raw = result.raw_response.get("usage") if isinstance(result.raw_response.get("usage"), dict) else {}
        in_tok = int(usage_raw.get("prompt_tokens", 0) or 0)
        out_tok = int(usage_raw.get("completion_tokens", 0) or 0)
        cut = result.finish_reason == "length"
        response_obj: dict[str, Any] = {
            "id": resp_id,
            "object": "response",
            "created_at": created_at,
            "status": "incomplete" if cut else "completed",
            "incomplete_details": {"reason": "max_output_tokens"} if cut else None,
            "model": result.model,
            "output": output_items,
            "output_text": text_content if isinstance(text_content, str) else "",
            "usage": {
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "total_tokens": in_tok + out_tok,
            },
        }
        timp_headers = {
            "x-timp-channel": result.channel_id_hex,
            "x-timp-job": result.job_id_hex,
            "x-timp-charge": str(result.charge_micro_usdc),
        }
        if not stream:
            self._send_json(200, response_obj, extra_headers=timp_headers)
            return

        events: list[tuple[str, dict[str, Any]]] = [
            ("response.created", {"type": "response.created", "response": {**response_obj, "status": "in_progress", "incomplete_details": None, "output": []}}),
        ]
        for idx, item in enumerate(output_items):
            events.append(("response.output_item.added", {"type": "response.output_item.added", "output_index": idx, "item": item}))
            if item["type"] == "message" and isinstance(text_content, str) and text_content:
                events.append(("response.output_text.delta", {
                    "type": "response.output_text.delta",
                    "item_id": item["id"],
                    "output_index": idx,
                    "content_index": 0,
                    "delta": text_content,
                }))
                events.append(("response.output_text.done", {
                    "type": "response.output_text.done",
                    "item_id": item["id"],
                    "output_index": idx,
                    "content_index": 0,
                    "text": text_content,
                }))
            events.append(("response.output_item.done", {"type": "response.output_item.done", "output_index": idx, "item": item}))
        final = f"response.{response_obj['status']}"
        events.append((final, {"type": final, "response": response_obj}))

        body_bytes = b"".join(
            f"event: {ev}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n".encode("utf-8")
            for ev, payload in events
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body_bytes)))
        for k, v in timp_headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body_bytes)
        self.wfile.flush()


class AutoPilotProxyServer(ThreadingHTTPServer):
    """Lightweight OpenAI-compatible HTTP proxy backed by `TimpClient`."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128  # The default of 5 resets connections when requests arrive together.

    def __init__(
        self,
        server_address: tuple[str, int],
        client: TimpClient,
        *,
        api_key: str,
        default_max_tokens: int = DEFAULT_MAX_TOKENS,
        allow_origins: Sequence[str] = (),
    ) -> None:
        host, _port = server_address
        if not is_loopback_host(host):
            raise ValueError(
                f"refusing to bind plaintext HTTP proxy to non-loopback host {host!r}; "
                "bind to 127.0.0.1/localhost/::1 and use SSH, or a TLS front end that sends Host: 127.0.0.1, for remote access"
            )
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("api_key must be a non-empty string")
        if isinstance(default_max_tokens, bool) or not isinstance(default_max_tokens, int) or default_max_tokens <= 0:
            raise ValueError("default_max_tokens must be a positive integer")

        self.client = client
        self.api_key = api_key
        self.default_max_tokens = default_max_tokens
        self.allow_origins = _parse_origins(allow_origins)
        self.failed_models: set[str] = set()  # "" stands for a model that no policy names.
        self.logged_fields: set[str] = set()
        self._thread: threading.Thread | None = None
        super().__init__(server_address, _AutoPilotProxyHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        display_host = "127.0.0.1" if host in ("0.0.0.0", "") else host
        if ":" in display_host and not display_host.startswith("["):
            display_host = f"[{display_host}]"
        return f"http://{display_host}:{port}"

    def start_background(self) -> threading.Thread:
        """Start serving HTTP requests in a daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._thread = threading.Thread(
            target=self.serve_forever,
            name="timp-autopilot-proxy",
            daemon=True,
        )
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        """Shut down the HTTP server and join its background thread."""
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------


def _format_usdc(micro: int) -> str:
    return f"${micro / 1_000_000:.6f}"


def _auto_reclaim(client: TimpClient, stop: threading.Event, interval: float = 600.0) -> None:
    """Take expired deposits back until `stop` is set. Never raises, and prints a repeated failure once."""
    reported: set[str] = set()
    while not stop.is_set():
        try:
            errors = client.reclaim(
                min_unused_micro_usdc=WORTH_RECLAIMING_MICRO_USDC,
                min_withdraw_micro_usdc=WORTH_RECLAIMING_MICRO_USDC,
                all_contracts=True,
            ).errors
        except Exception as exc:
            errors = [error_text(exc) or type(exc).__name__]
        # Hashes, blocks and times differ each time, but the failure is the same.
        failures = {re.sub(r"0x[0-9a-fA-F]+|\d+", "#", error): error for error in errors}
        if not stop.is_set():
            for failure in failures.keys() - reported:
                print(f"automatic reclaim: {failures[failure]}", file=sys.stderr, flush=True)
        reported = set(failures)
        stop.wait(interval)


def _finds_provider(client: TimpClient, model: str) -> bool:
    """Look for a provider now, without the memory of earlier searches."""
    registry = client.registry
    if model and registry is not None and registry.open_market:
        known = registry.history.known_listings()
        return bool((known and registry.search(model, known)) or registry.search(model))
    try:
        return not client.config.provider_urls or bool(client.discover_providers(force_refresh=True))
    except TLSPinMismatchError:
        return False


def _watch_wallet(
    client: TimpClient, alerts: Alerts, failed_models: set[str], stop: threading.Event, *,
    low_usdc: float, low_eth_wei: float, down_seconds: float, interval: float = 60.0,
) -> None:  # fmt: skip
    """Tell the owner about low money and missing providers until `stop` is set. Never raises."""
    low: dict[str, str] = {}
    missing: dict[str, float] = {}
    node_down: float | None = None
    judged = False
    for key in alerts.open():  # From before a restart. Look again whether the provider is still missing.
        kind, _, model = key.partition(" ")
        if kind == "no_provider" and (not model or model in getattr(getattr(client.registry, "policy", None), "models", ())):
            failed_models.add(model)
    while not stop.is_set():
        now = time.monotonic()
        try:
            status = client.status()
            usdc = (status.usdc_balance_micro + status.total_remaining_micro_usdc) / 1_000_000
            low, node_down, judged = {}, None, True
            if usdc < low_usdc:
                low["low_usdc"] = (
                    f"The wallet {status.buyer_address} has only {usdc:.2f} USDC left for answers, open deposits included."
                )
            if status.eth_balance_wei < low_eth_wei:
                low["low_eth"] = (
                    f"The wallet {status.buyer_address} holds only {status.eth_balance_wei / 1e18:.6f} ETH for gas. "
                    "Without gas it can neither make deposits nor take them back."
                )
        except Exception:
            node_down = now if node_down is None else node_down
        for model in list(failed_models):
            try:
                if _finds_provider(client, model):
                    failed_models.discard(model)
                    missing.pop(model, None)
                else:
                    missing.setdefault(model, now)
            except Exception:  # Such as a blockchain node that is down. This says nothing about providers.
                continue
        problems = dict(low)
        now = time.monotonic()
        for model, since in missing.items():
            if now - since >= down_seconds:
                problems[f"no_provider {model}"] = f"No provider was found{f' for model {model}' if model else ''}."
        if node_down is not None and now - node_down >= down_seconds:
            problems["node"] = "The blockchain node does not answer, so there are no new deposits and no answers."
        unknown = [f"no_provider {model}" for model in list(failed_models)]
        unknown += ["node"] if node_down is not None else []
        unknown += [] if judged else ["low_usdc", "low_eth"]
        alerts.update(problems, [key for key in unknown if key not in problems])
        stop.wait(interval)


def _cmd_up(client: TimpClient, args: argparse.Namespace) -> int:
    host = str(args.host)
    port = int(args.port)
    if not is_loopback_host(host):
        raise ValueError(
            f"refusing to bind plaintext HTTP proxy to non-loopback host {host!r}; "
            "bind to 127.0.0.1/localhost/::1 and use SSH, or a TLS front end that sends Host: 127.0.0.1, for remote access"
        )

    token, is_ephemeral = _resolve_proxy_token(
        args.bearer_token_file,
        allow_ephemeral=True,
    )

    limits = {
        "low_usdc": setting("TIMP_ALERT_LOW_USDC", 1.0),
        "low_eth_wei": setting("TIMP_LOW_GAS_THRESHOLD_WEI", 1e15),  # 0.001 ETH
        "down_seconds": setting("TIMP_ALERT_PROVIDER_DOWN_SECONDS", 300.0),
    }
    alerts = Alerts.from_env("timp up", Path(f"{client.config.db_path}.alerts.json").expanduser())
    server = AutoPilotProxyServer(
        (host, port),
        client,
        api_key=token,
        default_max_tokens=int(args.default_max_tokens),
        allow_origins=args.allow_origin
        or [o for o in os.environ.get("TIMP_PROXY_ALLOW_ORIGIN", "").split(",") if o.strip()],
    )

    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    server.start_background()
    reclaimer = threading.Thread(target=_auto_reclaim, args=(client, stop_event), daemon=True)
    if not args.no_auto_reclaim:
        reclaimer.start()
    if alerts is not None:
        threading.Thread(
            target=_watch_wallet, args=(client, alerts, server.failed_models, stop_event), kwargs=limits, daemon=True
        ).start()
    api_key_hint = token if is_ephemeral else "<your TIMP_PROXY_TOKEN>"
    print(
        f"TIMP Auto-Pilot Proxy ready ({client.buyer_address}, chain {client.chain_id})\n"
        f"export OPENAI_BASE_URL={server.base_url}/v1\n"
        f"export OPENAI_API_KEY={api_key_hint}",
        flush=True,
    )

    try:
        while not stop_event.wait(0.25):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)
        stop_event.set()
        server.stop()
        if reclaimer.is_alive():
            reclaimer.join(timeout=5.0)
        if alerts is not None:
            alerts.close()

    return 0


def _cmd_chat(client: TimpClient, args: argparse.Namespace) -> int:
    prompt = args.prompt
    if prompt is None or prompt == "-":
        if sys.stdin.isatty() and prompt is None:
            raise ValueError("prompt argument is required (or pipe text via stdin)")
        prompt = sys.stdin.read().strip()
    if not prompt:
        raise ValueError("prompt must be non-empty")

    messages: list[dict[str, Any]] = []
    if args.system:
        messages.append({"role": "system", "content": args.system})
    messages.append({"role": "user", "content": prompt})

    if args.unlisted and not args.provider:
        raise ValueError("--unlisted needs --provider URL: name the machine to ask")

    def notice(kind: str, text: str) -> None:
        if kind != "deposit" or not args.quiet:
            print(text, file=sys.stderr, flush=True)

    client.on_notice = notice
    # A key of our own, so that a second run can get the same answer without a second payment.
    key = args.idempotency_key or f"timp-cli-{uuid.uuid4().hex}"
    request: dict[str, Any] = dict(
        model=args.model,
        messages=messages,
        max_tokens=int(args.max_tokens),
        temperature=float(args.temperature),
        idempotency_key=key,
        cache_salt=args.cache_salt,
        provider_url=args.provider,
    )
    if args.unlisted:
        request["unlisted"] = True
    try:
        charge, job, finish = _print_answer(client, args, request)
    except (ExpiredAuthorizationError, IdempotencyConflictError):
        raise  # This key cannot give an answer.
    except BaseException:
        if client.wallet.get_idempotency_record(key) is not None:
            print(
                "A payment for this request may exist. To get the answer without paying twice, run the same "
                f"command again with: --idempotency-key {shlex.quote(key)} --max-tokens {int(args.max_tokens)}",
                file=sys.stderr,
            )
        raise
    if not args.quiet and charge is not None:
        print(f"cost {format_usdc(charge)}, job {job}", file=sys.stderr)
    if finish == "length":
        print(f"the answer was cut: raise --max-tokens (at most {_MAX_OUTPUT_TOKENS:,} tokens)", file=sys.stderr)
    return 0


def _print_answer(
    client: TimpClient, args: argparse.Namespace, request: dict[str, Any]
) -> tuple[int | None, str, str | None]:
    """Print the answer to stdout. Return its cost, job and finish reason."""
    if not args.stream:
        result = client.chat(**request)
        print(json.dumps(asdict(result), indent=2) if args.json else result.content, flush=True)
        return result.charge_micro_usdc, result.job_id_hex, result.finish_reason

    charge, job, finish, emitted_text = None, "", None, False
    stream_iter = client.chat_stream(**request)
    try:
        for chunk in stream_iter:
            timp = chunk.get("timp")
            if isinstance(timp, Mapping) and "actual_charge" in timp:
                charge, job = timp["actual_charge"], str(timp.get("job_id") or "")
            choices = chunk.get("choices")
            first = choices[0] if isinstance(choices, list) and choices else None
            if not isinstance(first, Mapping):
                first = {}
            finish = first.get("finish_reason") or finish
            if args.json:
                print(json.dumps(chunk), flush=True)
                continue
            delta = first.get("delta")
            content = delta.get("content") if isinstance(delta, Mapping) else None
            if isinstance(content, str) and content:
                sys.stdout.write(content)
                sys.stdout.flush()
                emitted_text = True
    finally:
        close_fn = getattr(stream_iter, "close", None)
        if callable(close_fn):
            close_fn()
    if emitted_text:
        sys.stdout.write("\n")
        sys.stdout.flush()
    return charge, job, finish


def _cmd_models(client: TimpClient, args: argparse.Namespace) -> int:
    models = client.list_models()
    if args.json:
        print(json.dumps(models, indent=2))
        return 0

    if not models:
        print("No models discovered.")
        return 0

    for item in models:
        rates = item.get("rates") or []
        rates_str = ",".join(str(r) for r in rates)
        active = "active-channel" if item.get("has_active_channel") else "on-demand"
        providers = ", ".join(item.get("providers") or [])
        print(
            f"{item.get('id')}  rates=[{rates_str}] micro-USDC  ({active})  providers=[{providers}]"
        )
    return 0


def _cmd_status(client: TimpClient, args: argparse.Namespace) -> int:
    st = client.status()
    if args.json:
        print(json.dumps(asdict(st), indent=2))
        return 0

    eth_str = f"{st.eth_balance_wei / 1e18:.6f} ETH"
    print(f"Buyer:            {st.buyer_address}")
    print(f"Network:          {_NETWORK_NAMES.get(st.chain_id, 'unknown network')}")
    print(f"Chain ID:         {st.chain_id}")
    print(f"USDC Contract:    {client._get_token_address()}")
    print(f"ETH Balance:      {eth_str}")
    print(f"USDC Balance:     {_format_usdc(st.usdc_balance_micro)} ({st.usdc_balance_micro} micro-USDC)")
    print(
        f"Channel Capacity: {_format_usdc(st.total_remaining_micro_usdc)} "
        f"across {len(st.active_channels)} active channel(s)"
    )
    if st.expired_micro_usdc:
        bound = "up to " if st.expired_is_upper_bound else ""
        print(f"Expired Deposits: {bound}{format_usdc(st.expired_micro_usdc)} can come back now. Run `timp reclaim`.")
    if st.credit_micro_usdc:
        print(f"Credit:           {format_usdc(st.credit_micro_usdc)} in the payment contract. Run `timp reclaim`.")
    _print_other_contracts(st.other_contracts)
    print(f"Pending Vouchers: {st.pending_vouchers}")
    if st.expiring_soon_count:
        print(f"Expiring Soon:    {st.expiring_soon_count} channel(s) <= 10m")

    for ch in st.active_channels:
        print(
            f"  - {ch['channel_id'][:14]}...  model={ch['model']}  "
            f"remaining={_format_usdc(int(ch['remaining_micro_usdc']))}/"
            f"{_format_usdc(int(ch['deposit_micro_usdc']))}  "
            f"ttl={int(ch['seconds_remaining'])}s  provider={ch['provider_url']}"
        )
    return 0


def _print_other_contracts(found: Sequence[Mapping[str, Any]]) -> None:
    for item in found:
        bound = "up to " if item.get("unused_is_upper_bound") else ""
        credit = item["credit_micro_usdc"]
        print(
            f"Other payment contract {item['contract_address']}: {bound}{format_usdc(item['unused_micro_usdc'])} in "
            f"deposits not returned, {'unknown' if credit is None else format_usdc(credit)} credit. "
            "Run `timp reclaim --all-contracts`."
        )


def _cmd_withdraw(client: TimpClient, args: argparse.Namespace) -> int:
    if client.config.expected_chain_id is None:
        raise ValueError("--expected-chain-id (or TIMP_EXPECTED_CHAIN_ID) is required to move money")
    amount = None
    if args.amount is not None:
        try:
            micro = Decimal(args.amount) * 1_000_000
            if micro != int(micro) or micro <= 0:
                raise ValueError
        except (InvalidOperation, ValueError, OverflowError):
            raise ValueError("--amount must be a positive USDC amount with at most 6 decimals") from None
        amount = int(micro)
    network = _NETWORK_NAMES.get(client.chain_id, f"chain {client.chain_id}")
    try:
        sent, tx_hash = client.send_usdc(args.to, amount, dry_run=args.dry_run)
        # Say so before anything else can fail: without the hash a user might send twice.
        if tx_hash is None:
            print(f"Dry run: would send {_format_usdc(sent)} to {args.to} on {network}. Nothing was sent.", flush=True)
        else:
            print(f"Sent {_format_usdc(sent)} to {args.to} on {network}.\nTransaction: {tx_hash}", flush=True)
    finally:
        _print_locked_funds(client)
    return 0


def _print_locked_funds(client: TimpClient) -> None:
    try:
        deposits, credit = client.locked_funds()
    except Exception as exc:  # Only a hint: it must not hide the result of the transfer.
        print(f"Could not check for open deposits ({type(exc).__name__}). See `status`.", file=sys.stderr)
        return
    if deposits or credit:
        print(
            f"Not included: {_format_usdc(deposits)} in open deposits and {_format_usdc(credit)} of "
            "withdrawable credit. Run `reclaim` (deposits only after their deadline), then withdraw again.",
            file=sys.stderr,
        )


def _cmd_reclaim(client: TimpClient, args: argparse.Namespace) -> int:
    from_block = args.from_block
    if from_block is None and os.environ.get("TIMP_FROM_BLOCK", "").strip():
        from_block = int(os.environ["TIMP_FROM_BLOCK"])
    if from_block is not None and from_block < 0:
        raise ValueError("--from-block must not be negative")
    res = client.reclaim(from_block, all_contracts=args.all_contracts)
    if args.json:
        print(json.dumps(asdict(res), indent=2))
        return 1 if res.errors else 0

    print(f"Closed Channels: {len(res.closed_channels)}")
    for ch_id in res.closed_channels:
        print(f"  - {ch_id}")
    print(
        f"Withdrawn USDC:  {_format_usdc(res.withdrawn_micro_usdc)} "
        f"({res.withdrawn_micro_usdc} micro-USDC)"
    )
    if res.withdraw_tx_hash:
        print(f"Withdraw Tx:     {res.withdraw_tx_hash}")
    for ch_id, amount, deadline in res.waiting:
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(deadline))
        print(f"Found {ch_id} with {_format_usdc(amount)}. Run this again after {when} to take it back.")
    _print_other_contracts(res.other_contracts)
    if from_block is None and not res.closed_channels and not res.errors:
        print(
            "No expired deposit found in this wallet file. If the file was lost or replaced, find its deposits "
            "on the chain with --from-block N, where N is a block before your first deposit."
        )
    if res.errors:
        print("Errors:", file=sys.stderr)
        for err in res.errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    return 0


def _cmd_key(args: argparse.Namespace) -> int:
    """Make a key file, or show its address. Needs no blockchain node, and never prints the key."""
    path = Path(args.file).expanduser()
    if args.action == "address":
        secret = _read_secret_file(str(path), "private_key")
        try:
            address = Account.from_key(secret).address
        except Exception:  # The error can quote the file's content.
            raise ValueError(f"{path} does not hold a private key") from None
        print(address)
        return 0
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    account = Account.create()
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ValueError(f"{path} exists and is not overwritten; name a new file") from None
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        os.fchmod(out.fileno(), 0o600)
        out.write("0x" + bytes(account.key).hex() + "\n")
    print(account.address)
    print(
        "This address needs USDC to pay for answers and a little ETH for gas, on the chain of your market policy. "
        f"If you lose {path}, you lose the money.",
        file=sys.stderr,
    )
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    """Print every job as CSV. Works without a blockchain connection, so it does not need a `TimpClient`."""
    db_path = Path(_db_path(args)).expanduser()
    if not db_path.is_file():
        raise ValueError(f"no wallet file at {db_path}")
    reader_path, reader_key = _resolve_reader_key_config(args.reader_key_file, db_path=str(db_path))
    reader = _load_or_create_reader_key(db_path, reader_path, reader_key)
    with BuyerWallet(db_path, _resolve_private_key(args.private_key_file), reader) as wallet:
        try:
            rpc_url = args.rpc_url or os.environ.get("TIMP_RPC_URL")
            if not rpc_url:
                raise ValueError("--rpc-url or TIMP_RPC_URL is not set")
            wallet.reconcile_expired(
                Web3(_NodeConnection(rpc_url)),
                expected_chain_id=args.expected_chain_id,
                confirmations=_confirmations(args),
            )
        except Exception as exc:
            print(f"warning: could not compare with the chain, so states may be old: {error_text(exc)}", file=sys.stderr)
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(
            "time job channel chain_id contract provider provider_url model ceiling charge status settled "
            "idempotency_key".split()
        )
        for row in wallet.export_jobs():
            writer.writerow([_plain_cell(value) for value in row])
    return 0


def _plain_cell(value: Any) -> Any:
    """Keep a spreadsheet from running text as a formula: providers and callers choose some of it."""
    return "'" + value if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")) else value


def _cmd_mcp(client: TimpClient, _args: argparse.Namespace) -> int:
    from timp.mcp_server import serve_stdio

    serve_stdio(client)
    return 0


# ---------------------------------------------------------------------------
# Argument Parser & Main Entrypoint
# ---------------------------------------------------------------------------


def _add_common_args(
    parser: argparse.ArgumentParser,
    *,
    suppress_defaults: bool = False,
) -> None:
    def _kw(default: Any) -> dict[str, Any]:
        return {"default": argparse.SUPPRESS} if suppress_defaults else {"default": default}

    parser.add_argument(
        "--rpc-url",
        help="Ethereum JSON-RPC URL (or TIMP_RPC_URL env var).",
        **_kw(None),
    )
    parser.add_argument(
        "--contract",
        help="DeliveryChannel contract address (or TIMP_CONTRACT_ADDRESS env var).",
        **_kw(None),
    )
    parser.add_argument(
        "--providers",
        help="Comma-separated provider base URLs (or TIMP_PROVIDERS env var).",
        **_kw(None),
    )
    parser.add_argument(
        "--registry",
        help="Provider registry JSON file path or HTTPS URL (or TIMP_REGISTRY_PATH / TIMP_REGISTRY_URL).",
        **_kw(None),
    )
    parser.add_argument(
        "--registry-signer",
        help="Expected EIP-191 signer address for signed provider registry manifests (or TIMP_REGISTRY_SIGNER).",
        **_kw(None),
    )
    parser.add_argument(
        "--market",
        help="Find providers in this ProviderMarket contract (or TIMP_MARKET_ADDRESS). Needs --market-policy.",
        **_kw(None),
    )
    parser.add_argument(
        "--market-policy",
        help="JSON file with the software and hardware you accept (or TIMP_MARKET_POLICY).",
        **_kw(None),
    )
    parser.add_argument(
        "--private-key-file",
        help="Path to file containing buyer private key (fallback: TIMP_BUYER_PRIVATE_KEY env var).",
        **_kw(None),
    )
    parser.add_argument(
        "--db",
        help=f"Path to buyer wallet SQLite DB (default: {_DEFAULT_DB_PATH}).",
        **_kw(None),
    )
    parser.add_argument(
        "--reader-key-file",
        help=(
            f"Path to X25519 reader private key file (default: {_DEFAULT_READER_KEY_PATH}; "
            "fallback: TIMP_READER_PRIVATE_KEY env var)."
        ),
        **_kw(None),
    )
    parser.add_argument(
        "--budget-usd",
        type=float,
        help=(
            "Most money locked in deposits at one time, in USD (default: 1.0, or TIMP_BUDGET_USD). "
            "What you do not use comes back after each deposit's deadline."
        ),
        **_kw(None),
    )
    parser.add_argument(
        "--expected-chain-id",
        type=int,
        help="Expected EVM chain ID (or TIMP_EXPECTED_CHAIN_ID env var).",
        **_kw(None),
    )
    parser.add_argument(
        "--confirmations",
        type=int,
        help="Required block confirmations for chain reads/opens (default: 2).",
        **_kw(None),
    )
    parser.add_argument(
        "--allow-unverified-dev-attestation",
        action="store_true",
        help="Allow unverified dev attestation (local/devnet ONLY).",
        **_kw(False),
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Allow plaintext http:// provider URLs (local/devnet ONLY).",
        **_kw(False),
    )


def _add_daily_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--daily-usd",
        type=float,
        default=None,
        help=(
            "Most money spent on answers in any 24 hours, in USD (default: same as --budget-usd, or "
            "TIMP_DAILY_USD). Requests above it are refused until earlier spending is 24 hours old."
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level `timp` argument parser."""
    parser = argparse.ArgumentParser(
        prog="timp",
        description="TIMP — TEE Inference Marketplace Protocol buyer CLI & Auto-Pilot proxy.",
    )
    _add_common_args(parser, suppress_defaults=False)

    subparsers = parser.add_subparsers(dest="command", required=True)

    from timp.market import add_cli

    add_cli(subparsers)

    p_key = subparsers.add_parser("key", help="Make a new key file, or show the address of one.")
    key_actions = p_key.add_subparsers(dest="action", required=True)
    key_actions.add_parser("new", help="Create a random key in a new file.").add_argument("file")
    key_actions.add_parser("address", help="Print the address of a key file.").add_argument("file")

    # timp up
    p_up = subparsers.add_parser(
        "up",
        help="Start the Auto-Pilot OpenAI-compatible HTTP proxy.",
    )
    _add_common_args(p_up, suppress_defaults=True)
    _add_daily_arg(p_up)
    p_up.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1).")
    p_up.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787).")
    p_up.add_argument(
        "--bearer-token-file",
        default=None,
        help="Path to file containing proxy bearer token (fallback: TIMP_PROXY_TOKEN env var).",
    )
    p_up.add_argument(
        "--default-max-tokens",
        type=int,
        default=DEFAULT_MAX_TOKENS,
        help=f"Default max_tokens when omitted in OpenAI requests (default: {DEFAULT_MAX_TOKENS}).",
    )
    p_up.add_argument(
        "--allow-origin",
        action="append",
        metavar="URL",
        help=(
            "Let web pages of this exact origin, such as https://example.com, use the proxy and spend from "
            "the wallet. Repeatable (or comma-separated in TIMP_PROXY_ALLOW_ORIGIN). Default: no web page."
        ),
    )
    p_up.add_argument(
        "--no-auto-reclaim",
        action="store_true",
        help=(
            "Do not take unused deposits back automatically. Otherwise the proxy does so at start and every "
            "10 minutes, for amounts of at least 0.01 USD. A request that needs the money of an expired deposit "
            "to stay within --budget-usd still takes it back."
        ),
    )
    p_up.set_defaults(_handler=_cmd_up)

    # timp chat
    p_chat = subparsers.add_parser(
        "chat",
        help="Run a single TEE-verified chat completion.",
    )
    _add_common_args(p_chat, suppress_defaults=True)
    _add_daily_arg(p_chat)
    p_chat.add_argument("prompt", nargs="?", default=None, help="User prompt text (or '-' for stdin).")
    p_chat.add_argument("--model", required=True, help="Target model ID.")
    p_chat.add_argument("--system", default=None, help="Optional system prompt.")
    p_chat.add_argument(
        "--max-tokens",
        type=int,
        default=DEFAULT_MAX_TOKENS,
        help=f"Max output tokens (default: {DEFAULT_MAX_TOKENS}).",
    )
    p_chat.add_argument("--temperature", type=float, default=0.0, help="Sampling temperature (default: 0.0).")
    p_chat.add_argument("--provider", default=None, help="Use only this provider URL, for example your own.")
    p_chat.add_argument(
        "--unlisted",
        action="store_true",
        help="Ask the --provider machine although it has no market listing. Needs a market policy.",
    )
    p_chat.add_argument(
        "--idempotency-key",
        default=None,
        help="Name this request, to get the same answer again without a second payment. Default: a new name.",
    )
    p_chat.add_argument("--quiet", action="store_true", help="Do not print the cost and the deposit.")
    p_chat.add_argument("--cache-salt", default=None, help="Optional cache salt.")
    p_chat.add_argument("--stream", action="store_true", help="Stream tokens to stdout as they arrive.")
    p_chat.add_argument("--json", action="store_true", help="Output structured JSON result.")
    p_chat.set_defaults(_handler=_cmd_chat)

    # timp models
    p_models = subparsers.add_parser(
        "models",
        help="List discovered models and micro-USDC pricing.",
    )
    _add_common_args(p_models, suppress_defaults=True)
    p_models.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_models.set_defaults(_handler=_cmd_models)

    # timp status
    p_status = subparsers.add_parser(
        "status",
        help="Show ETH/USDC balances, active channels, and remaining capacity.",
    )
    _add_common_args(p_status, suppress_defaults=True)
    p_status.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_status.set_defaults(_handler=_cmd_status)

    # timp withdraw
    p_withdraw = subparsers.add_parser("withdraw", help="Send this wallet's USDC to another address.")
    _add_common_args(p_withdraw, suppress_defaults=True)
    p_withdraw.add_argument("to", help="Recipient address (0x...).")
    p_withdraw.add_argument("--amount", metavar="USDC", help="How much to send (default: all).")
    p_withdraw.add_argument("--dry-run", action="store_true", help="Check everything, send nothing.")
    p_withdraw.set_defaults(_handler=_cmd_withdraw)

    # timp reclaim
    p_reclaim = subparsers.add_parser(
        "reclaim",
        help="Close expired channels and withdraw accrued USDC credit.",
    )
    _add_common_args(p_reclaim, suppress_defaults=True)
    p_reclaim.add_argument(
        "--from-block",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Also search the chain from block N for deposits of this key that the wallet file does not know "
            "(or TIMP_FROM_BLOCK). Use it after losing the file."
        ),
    )
    p_reclaim.add_argument(
        "--all-contracts",
        action="store_true",
        help="Also take money back from the other payment contracts that the wallet file names.",
    )
    p_reclaim.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_reclaim.set_defaults(_handler=_cmd_reclaim)

    # timp export
    p_export = subparsers.add_parser(
        "export",
        help="Print every job as CSV: time, cost, channel and whether it was settled on the chain.",
        description=(
            "Print every job of the wallet file as CSV. Amounts are in micro-USDC. The provider was paid the "
            "charge of the jobs with settled = yes. settled = unconfirmed means that the chain shows a payment "
            "that can still change, or whose amount is not verified yet. Jobs with status expired were not paid."
        ),
    )
    _add_common_args(p_export, suppress_defaults=True)

    # timp mcp
    p_mcp = subparsers.add_parser(
        "mcp",
        help="Run the TIMP Model Context Protocol (MCP) server over stdio.",
    )
    _add_common_args(p_mcp, suppress_defaults=True)
    p_mcp.set_defaults(_handler=_cmd_mcp)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `timp` and `python -m timp`."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "market":
            from timp.market import explain_error, run_cli

            try:
                return run_cli(args)
            except (RuntimeError, OSError, Web3Exception) as exc:
                text = error_text(exc)  # Not the node's address.
                raise ValueError(explain_error(exc) if text == str(exc) else text) from None
        if args.command == "key":
            return _cmd_key(args)
        if args.command == "export":
            return _cmd_export(args)
        config = build_config_from_args(args)
        with TimpClient(config) as client:
            return int(args._handler(client, args))
    except (ValueError, TimpClientError, TLSPinMismatchError, IdempotencyConflictError, InsufficientChannelCapacityError, RuntimeError, OSError, Web3Exception) as exc:
        print(f"error: {error_text(exc)}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


__all__ = [
    "AutoPilotProxyServer",
    "build_config_from_args",
    "build_parser",
    "is_loopback_host",
    "main",
]

if __name__ == "__main__":
    raise SystemExit(main())
