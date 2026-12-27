"""Zero-dependency MCP JSON-RPC 2.0 stdio server wrapping `TimpClient`.

Speaks newline-delimited JSON-RPC 2.0 over stdin/stdout (MCP protocol version
``2024-11-05``) while routing all logging strictly to stderr so stdout stays
pure JSON-RPC.

Exposed tools (each a thin wrapper over ``TimpClient``):
- ``timp_chat``: Run a TEE-verified, voucher-authorized chat completion.
- ``timp_models``: List available models, pricing rates, and active channel status.
- ``timp_status``: Inspect wallet ETH/USDC balances, active channels, and pending vouchers.
- ``timp_reclaim``: Close expired channels on-chain and withdraw accrued USDC credit.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict
import json
import logging
import os
import re
import sys
from typing import Any, TextIO

from timp.buyer import DEFAULT_MAX_TOKENS
from timp.client import TimpClient, TimpConfig, error_text

_LOG = logging.getLogger(__name__)

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "timp-mcp"
SERVER_VERSION = "0.1.0"

# JSON-RPC 2.0 standard error codes
_ERR_PARSE = -32700
_ERR_INVALID_REQUEST = -32600
_ERR_METHOD_NOT_FOUND = -32601
_ERR_INVALID_PARAMS = -32602
_ERR_INTERNAL = -32603

_MAX_ERROR_CHARS = 2000

_KEY_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(private[_-]?key|reader[_-]?private[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?(?:0x)?[0-9a-fA-F]{16,}['\"]?"
)


TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "timp_chat",
        "description": (
            "Run a TEE-verified, voucher-authorized LLM chat completion via TIMP. "
            "Automatically discovers providers, opens or reuses a funded USDC payment "
            "channel within budget, verifies the enclave claim off-chain, and "
            "auto-recovers on-chain if needed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "model": {
                    "type": "string",
                    "description": "Model identifier advertised by a configured TIMP provider.",
                },
                "messages": {
                    "type": "array",
                    "description": "OpenAI-style chat messages list.",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "properties": {
                            "role": {"type": "string"},
                            "content": {"type": "string"},
                        },
                        "required": ["role", "content"],
                    },
                },
                "max_tokens": {
                    "type": "integer",
                    "minimum": 1,
                    "default": DEFAULT_MAX_TOKENS,
                    "description": f"Maximum completion tokens to generate (default: {DEFAULT_MAX_TOKENS}).",
                },
                "temperature": {
                    "type": "number",
                    "default": 0.0,
                    "description": "Sampling temperature (default: 0.0).",
                },
                "idempotency_key": {
                    "type": "string",
                    "description": "Optional caller-supplied idempotency key for safe retries.",
                },
            },
            "required": ["model", "messages"],
            "additionalProperties": False,
        },
    },
    {
        "name": "timp_models",
        "description": (
            "List available LLM models, per-token pricing rates, provider URLs, "
            "and active channel status across configured TIMP providers."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "timp_status",
        "description": (
            "Inspect buyer wallet ETH and USDC balances, active payment channels, "
            "remaining capacities, expiring-soon channels, and pending voucher counts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "timp_reclaim",
        "description": (
            "Close expired TIMP payment channels on-chain and withdraw any accrued "
            "USDC credit back to the buyer wallet."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
)


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": err,
    }


def _collect_secret_literals(client: TimpClient) -> list[str]:
    """Collect configured private key literals (hex with/without 0x) for redaction."""
    candidates: list[str] = []
    cfg = getattr(client, "config", None)
    if cfg is not None:
        pk = getattr(cfg, "private_key", None)
        if isinstance(pk, str) and pk.strip():
            raw = pk.strip()
            candidates.append(raw)
            bare = raw[2:] if raw.lower().startswith("0x") else raw
            if len(bare) >= 16:
                candidates.append(bare)
                candidates.append("0x" + bare)
        rpk = getattr(cfg, "reader_private_key", None)
        if isinstance(rpk, (bytes, bytearray)) and len(rpk) >= 16:
            rhex = bytes(rpk).hex()
            candidates.append(rhex)
            candidates.append("0x" + rhex)

    for env_key in ("TIMP_BUYER_PRIVATE_KEY", "TIMP_PRIVATE_KEY"):
        val = os.environ.get(env_key, "").strip()
        if len(val) >= 16:
            candidates.append(val)
            bare = val[2:] if val.lower().startswith("0x") else val
            if len(bare) >= 16:
                candidates.append(bare)
                candidates.append("0x" + bare)

    # Deduplicate longest-first so 0x-prefixed forms are redacted before bare forms.
    unique = sorted(set(candidates), key=len, reverse=True)
    return unique


def _sanitize_text(text: str, secrets_to_redact: list[str]) -> str:
    """Redact configured private keys and key-assignment patterns from text."""
    out = text
    for secret in secrets_to_redact:
        if not secret:
            continue
        out = re.sub(re.escape(secret), "[REDACTED]", out, flags=re.IGNORECASE)
    out = _KEY_ASSIGNMENT_RE.sub(r"\1=[REDACTED]", out)
    if len(out) > _MAX_ERROR_CHARS:
        out = out[:_MAX_ERROR_CHARS] + "...(truncated)"
    return out


class MCPServer:
    """Stateless MCP JSON-RPC 2.0 request dispatcher backed by a `TimpClient`."""

    def __init__(self, client: TimpClient) -> None:
        self._client = client
        self._secrets = _collect_secret_literals(client)

    @property
    def client(self) -> TimpClient:
        return self._client

    def _safe_error_text(self, exc: BaseException) -> str:
        raw = error_text(exc).strip() or type(exc).__name__
        return _sanitize_text(raw, self._secrets)

    def _tool_result(self, payload: Any, *, is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(payload, ensure_ascii=False),
                }
            ],
            "isError": is_error,
        }

    def _handle_timp_chat(self, arguments: dict[str, Any]) -> dict[str, Any]:
        if "model" not in arguments or not isinstance(arguments["model"], str) or not arguments["model"].strip():
            raise ValueError("argument 'model' must be a non-empty string")
        model = arguments["model"]

        messages = arguments.get("messages")
        if (
            not isinstance(messages, list)
            or not messages
            or not all(
                isinstance(m, dict)
                and isinstance(m.get("role"), str)
                and "content" in m
                for m in messages
            )
        ):
            raise ValueError("argument 'messages' must be a non-empty list of {role, content} objects")

        max_tokens = arguments.get("max_tokens", DEFAULT_MAX_TOKENS)
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            raise ValueError("argument 'max_tokens' must be a positive integer")

        temperature = arguments.get("temperature", 0.0)
        if isinstance(temperature, bool) or not isinstance(temperature, (int, float)):
            raise ValueError("argument 'temperature' must be a number")

        idempotency_key = arguments.get("idempotency_key")
        if idempotency_key is not None and not isinstance(idempotency_key, str):
            raise ValueError("argument 'idempotency_key' must be a string when provided")

        res = self._client.chat(
            model=model,
            messages=messages,
            max_tokens=max_tokens,
            temperature=float(temperature),
            idempotency_key=idempotency_key,
        )
        return {
            "content": res.content,
            "reasoning_content": res.reasoning_content,
            "model": res.model,
            "usage": res.usage,
            "charge_micro_usdc": res.charge_micro_usdc,
            "channel_id": res.channel_id_hex,
            "job_id": res.job_id_hex,
            "recovered_from_chain": res.recovered_from_chain,
        }

    def _handle_timp_models(self, arguments: dict[str, Any]) -> dict[str, Any]:
        if arguments:
            raise ValueError("timp_models accepts no arguments")
        return {"models": self._client.list_models()}

    def _handle_timp_status(self, arguments: dict[str, Any]) -> dict[str, Any]:
        if arguments:
            raise ValueError("timp_status accepts no arguments")
        return asdict(self._client.status())

    def _handle_timp_reclaim(self, arguments: dict[str, Any]) -> dict[str, Any]:
        if arguments:
            raise ValueError("timp_reclaim accepts no arguments")
        return asdict(self._client.reclaim())

    def _dispatch_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
        handlers = {
            "timp_chat": self._handle_timp_chat,
            "timp_models": self._handle_timp_models,
            "timp_status": self._handle_timp_status,
            "timp_reclaim": self._handle_timp_reclaim,
        }
        handler = handlers.get(name)
        if handler is None:
            return None
        try:
            payload = handler(arguments)
        except Exception as exc:
            safe_msg = self._safe_error_text(exc)
            _LOG.warning("Tool %s failed (%s): %s", name, type(exc).__name__, safe_msg)
            return self._tool_result(
                {"error": safe_msg, "error_type": type(exc).__name__},
                is_error=True,
            )
        return self._tool_result(payload, is_error=False)

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single parsed JSON-RPC 2.0 message.

        Returns a JSON-RPC 2.0 response dict, or ``None`` for notifications
        that must not produce a response.
        """
        if not isinstance(msg, dict):
            return _jsonrpc_error(None, _ERR_INVALID_REQUEST, "Request must be a JSON object")

        has_id = "id" in msg
        req_id = msg.get("id")

        if "jsonrpc" in msg and msg["jsonrpc"] != "2.0":
            return (
                _jsonrpc_error(req_id, _ERR_INVALID_REQUEST, "Unsupported jsonrpc version")
                if has_id
                else None
            )

        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return (
                _jsonrpc_error(req_id, _ERR_INVALID_REQUEST, "Missing or invalid 'method'")
                if has_id
                else None
            )

        # Notifications produce no response.
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        if not has_id:
            return None

        if method == "initialize":
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": list(TOOLS)})

        if method == "tools/call":
            params = msg.get("params")
            if not isinstance(params, dict):
                return _jsonrpc_error(
                    req_id,
                    _ERR_INVALID_PARAMS,
                    "params must be a JSON object for tools/call",
                )
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return _jsonrpc_error(
                    req_id,
                    _ERR_INVALID_PARAMS,
                    "params.name must be a non-empty string",
                )
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            elif not isinstance(arguments, dict):
                return _jsonrpc_error(
                    req_id,
                    _ERR_INVALID_PARAMS,
                    "params.arguments must be a JSON object",
                )

            tool_resp = self._dispatch_tool(tool_name, arguments)
            if tool_resp is None:
                return _jsonrpc_error(
                    req_id,
                    _ERR_INVALID_PARAMS,
                    f"Unknown tool: {tool_name}",
                )
            return _jsonrpc_result(req_id, tool_resp)

        return _jsonrpc_error(req_id, _ERR_METHOD_NOT_FOUND, f"Method not found: {method}")


def serve_stdio(
    client: TimpClient,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run the MCP JSON-RPC 2.0 stdio loop until EOF.

    Reads newline-delimited JSON-RPC 2.0 messages from ``stdin`` and writes
    newline-delimited JSON-RPC 2.0 responses to ``stdout``.
    """
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    server = MCPServer(client)

    try:
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                err_resp = _jsonrpc_error(None, _ERR_PARSE, "Parse error: invalid JSON")
                out_stream.write(json.dumps(err_resp, separators=(",", ":")) + "\n")
                out_stream.flush()
                continue

            try:
                response = server.handle_message(parsed)
            except Exception as exc:
                safe_msg = server._safe_error_text(exc)
                _LOG.error("Unhandled MCP server error (%s): %s", type(exc).__name__, safe_msg)
                req_id = parsed.get("id") if isinstance(parsed, dict) else None
                response = (
                    _jsonrpc_error(req_id, _ERR_INTERNAL, f"Internal error: {safe_msg}")
                    if isinstance(parsed, dict) and "id" in parsed
                    else None
                )

            if response is not None:
                out_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
                out_stream.flush()
    except (KeyboardInterrupt, BrokenPipeError):
        return 0

    return 0


def _env_bool(env: Mapping[str, str], name: str, default: bool = False) -> bool:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(env: Mapping[str, str], name: str, default: int | None = None) -> int | None:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    return int(raw.strip())


def _env_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    return float(raw.strip())


def config_from_env(env: Mapping[str, str] | None = None) -> TimpConfig:
    """Build a `TimpConfig` from standard ``TIMP_*`` environment variables."""
    source = env if env is not None else os.environ

    rpc_url = source.get("TIMP_RPC_URL", "").strip()
    contract_address = source.get("TIMP_CONTRACT_ADDRESS", "").strip()
    providers_raw = (
        source.get("TIMP_PROVIDERS") or source.get("TIMP_PROVIDER_URL") or ""
    ).strip()
    registry_path = source.get("TIMP_REGISTRY_PATH", "").strip() or None
    registry_url = source.get("TIMP_REGISTRY_URL", "").strip() or None
    registry_signer = source.get("TIMP_REGISTRY_SIGNER", "").strip() or None
    private_key = (
        source.get("TIMP_BUYER_PRIVATE_KEY") or source.get("TIMP_PRIVATE_KEY") or ""
    ).strip()

    market_address = source.get("TIMP_MARKET_ADDRESS", "").strip() or None
    market_policy = source.get("TIMP_MARKET_POLICY", "").strip() or None
    missing: list[str] = []  # Each with the flag of `timp mcp` that does the same.
    if not rpc_url:
        missing.append("TIMP_RPC_URL (--rpc-url)")
    if not contract_address and not market_policy:
        missing.append("TIMP_CONTRACT_ADDRESS (--contract) or TIMP_MARKET_POLICY (--market-policy)")
    if not providers_raw and not registry_path and not registry_url and not market_address and not market_policy:
        missing.append("TIMP_PROVIDERS (--providers) or TIMP_MARKET_POLICY (--market-policy)")
    if not private_key:
        missing.append("TIMP_BUYER_PRIVATE_KEY (--private-key-file)")
    if missing:
        raise ValueError(f"Missing required environment variable(s): {', '.join(missing)}")

    provider_urls = tuple(
        u.strip().rstrip("/") for u in providers_raw.split(",") if u.strip()
    )
    if not provider_urls and not registry_path and not registry_url and not market_address and not market_policy:
        raise ValueError("TIMP_PROVIDERS must contain at least one provider URL")

    kwargs: dict[str, Any] = {
        "rpc_url": rpc_url,
        "contract_address": contract_address,
        "provider_urls": provider_urls,
        "private_key": private_key,
        "expected_chain_id": _env_int(source, "TIMP_EXPECTED_CHAIN_ID", None),
        "budget_micro_usdc": _env_int(source, "TIMP_BUDGET_MICRO_USDC", 1_000_000),
        "channel_deadline_sec": _env_int(source, "TIMP_CHANNEL_DEADLINE_SEC", 7200),
        "confirmations": _env_int(source, "TIMP_CONFIRMATIONS", 2),
        "allow_unverified_dev_attestation": _env_bool(
            source, "TIMP_ALLOW_UNVERIFIED_DEV_ATTESTATION", False
        ),
        "allow_insecure_http": _env_bool(source, "TIMP_ALLOW_INSECURE_HTTP", False),
        "auto_recover_timeout_sec": _env_float(source, "TIMP_AUTO_RECOVER_TIMEOUT_SEC", 15.0),
        "auto_recover_poll_sec": _env_float(source, "TIMP_AUTO_RECOVER_POLL_SEC", 1.0),
        "voucher_ttl_sec": _env_int(source, "TIMP_VOUCHER_TTL_SEC", 7200),
        "provider_timeout_sec": _env_float(source, "TIMP_PROVIDER_TIMEOUT_SEC", 120.0),
        "quote_cache_ttl_sec": _env_float(source, "TIMP_QUOTE_CACHE_TTL_SEC", 30.0),
        "tx_timeout_sec": _env_int(source, "TIMP_TX_TIMEOUT_SEC", 120),
        "registry_path": registry_path,
        "registry_url": registry_url,
        "registry_signer": registry_signer,
        "market_address": market_address,
        "market_policy": market_policy,
    }

    max_price = source.get("TIMP_MAX_PRICE_PER_1M_USD", "").strip()
    if max_price:
        kwargs["max_price_per_1m_micro_usdc"] = round(float(max_price) * 1_000_000)

    daily = source.get("TIMP_DAILY_USD", "").strip()
    if daily:
        kwargs["daily_micro_usdc"] = round(float(daily) * 1_000_000)

    db_path = source.get("TIMP_DB_PATH", "").strip()
    if db_path:
        kwargs["db_path"] = db_path

    reader_key_path = source.get("TIMP_READER_KEY_PATH", "").strip()
    if reader_key_path:
        kwargs["reader_key_path"] = reader_key_path

    raw_measurements = source.get("TIMP_EXPECTED_MEASUREMENTS", "").strip()
    if raw_measurements:
        from timp.buyer import make_dcap_tdx_attestation_verifier

        kwargs["attestation_verifier"] = make_dcap_tdx_attestation_verifier(
            expected_measurements=json.loads(raw_measurements)
        )

    return TimpConfig(**kwargs)


def main() -> int:
    """CLI entrypoint for running the TIMP MCP server over stdio."""
    level_name = os.environ.get("TIMP_LOG_LEVEL", "WARNING").strip().upper()
    level = getattr(logging, level_name, logging.WARNING)
    logging.basicConfig(
        stream=sys.stderr,
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        config = config_from_env()
    except Exception as exc:
        print(f"timp-mcp configuration error: {exc}", file=sys.stderr)
        return 1

    try:
        with TimpClient(config) as client:
            return serve_stdio(client)
    except Exception as exc:
        secrets_list: list[str] = []
        if config.private_key:
            pk = config.private_key.strip()
            secrets_list.append(pk)
            if pk.lower().startswith("0x"):
                secrets_list.append(pk[2:])
        safe_msg = _sanitize_text(error_text(exc).strip() or type(exc).__name__, secrets_list)
        print(f"timp-mcp fatal error ({type(exc).__name__}): {safe_msg}", file=sys.stderr)
        return 1


__all__ = [
    "MCPServer",
    "PROTOCOL_VERSION",
    "SERVER_NAME",
    "SERVER_VERSION",
    "TOOLS",
    "config_from_env",
    "main",
    "serve_stdio",
]


if __name__ == "__main__":
    raise SystemExit(main())
