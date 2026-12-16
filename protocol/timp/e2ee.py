"""TIMP-E2EE-v1: Blind-Proxy End-to-End Encryption over Standard OpenAI /v1/chat/completions.

Allows any standard OpenAI-compatible aggregator or proxy (OpenRouter, LiteLLM,
Cloudflare AI Gateway, corporate proxies) to route, meter, and bill confidential
TIMP inference without ever seeing plaintext prompts, tool calls, or completions.

Wire format (100% valid OpenAI JSON / SSE):
- Request:  messages = [{"role": "user", "content": "TIMP-E2EE-v1:<b64url>"}]
- Response: choices[0].message.content = "TIMP-E2EE-v1:<b64url>"
- Stream:   choices[0].delta.content   = "TIMP-E2EE-CHUNK-v1:<b64url>\n"

Cryptography:
- Authenticated public-key encryption via NaCl Box (X25519 ECDH + XSalsa20-Poly1305)
  using a fresh 24-byte random nonce per envelope/chunk.
- Enclave X25519 public key is attested in `/v1/attestation` (`e2ee_x25519_pubkey`).
- Each end-user's X25519 public key also namespaces `cache_salt` inside the enclave,
  preserving per-user KV prefix-cache isolation even behind a shared aggregator channel.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from nacl.public import Box, PrivateKey as X25519PrivateKey, PublicKey as X25519PublicKey
from nacl.utils import random as nacl_random

E2EE_PREFIX = "TIMP-E2EE-v1:"
E2EE_CHUNK_PREFIX = "TIMP-E2EE-CHUNK-v1:"
E2EE_VERSION = 1


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.urlsafe_b64decode(text + pad)


def parse_x25519_pubkey(raw: str | bytes) -> X25519PublicKey:
    if isinstance(raw, bytes):
        if len(raw) != 32:
            raise ValueError(f"expected 32-byte X25519 public key, got {len(raw)}")
        return X25519PublicKey(raw)
    cleaned = raw.strip().removeprefix("0x").removeprefix("0X")
    data = bytes.fromhex(cleaned)
    if len(data) != 32:
        raise ValueError(f"expected 32-byte hex X25519 public key, got {len(data)}")
    return X25519PublicKey(data)


def format_x25519_pubkey(pubkey: X25519PublicKey | bytes) -> str:
    raw = bytes(pubkey)
    return "0x" + raw.hex()


@dataclass(frozen=True)
class UnsealedE2EERequest:
    client_pubkey_hex: str
    messages: tuple[dict[str, Any], ...]
    tools: tuple[dict[str, Any], ...] | None = None
    tool_choice: Any = None
    parallel_tool_calls: bool | None = None
    temperature: float | None = None
    max_tokens: int | None = None
    cache_salt: str | None = None


def is_e2ee_messages(messages: Sequence[Mapping[str, Any]] | None) -> bool:
    if not messages or len(messages) != 1:
        return False
    msg = messages[0]
    content = msg.get("content")
    return isinstance(content, str) and content.startswith(E2EE_PREFIX)


def seal_e2ee_request(
    *,
    enclave_pubkey: str | bytes | X25519PublicKey,
    client_privkey: X25519PrivateKey,
    messages: Sequence[Mapping[str, Any]],
    tools: Sequence[Mapping[str, Any]] | None = None,
    tool_choice: Any = None,
    parallel_tool_calls: bool | None = None,
    temperature: float | None = None,
    max_tokens: int | None = None,
    cache_salt: str | None = None,
) -> list[dict[str, str]]:
    """Encrypt an OpenAI chat payload into a single standard OpenAI user message."""
    enc_pub = enclave_pubkey if isinstance(enclave_pubkey, X25519PublicKey) else parse_x25519_pubkey(enclave_pubkey)
    inner: dict[str, Any] = {
        "v": E2EE_VERSION,
        "messages": [dict(m) for m in messages],
    }
    if tools is not None:
        inner["tools"] = [dict(t) for t in tools]
    if tool_choice is not None:
        inner["tool_choice"] = tool_choice
    if parallel_tool_calls is not None:
        inner["parallel_tool_calls"] = bool(parallel_tool_calls)
    if temperature is not None:
        inner["temperature"] = float(temperature)
    if max_tokens is not None:
        inner["max_tokens"] = int(max_tokens)
    if cache_salt is not None:
        inner["cache_salt"] = str(cache_salt)

    plaintext = json.dumps(inner, separators=(",", ":"), sort_keys=True).encode("utf-8")
    box = Box(client_privkey, enc_pub)
    sealed = bytes(box.encrypt(plaintext, nonce=nacl_random(Box.NONCE_SIZE)))
    envelope = {
        "v": E2EE_VERSION,
        "cpk": format_x25519_pubkey(client_privkey.public_key),
        "ct": _b64u_encode(sealed),
    }
    token = E2EE_PREFIX + _b64u_encode(json.dumps(envelope, separators=(",", ":")).encode("utf-8"))
    return [{"role": "user", "content": token}]


def open_e2ee_request(
    *,
    enclave_privkey: X25519PrivateKey,
    messages: Sequence[Mapping[str, Any]],
) -> UnsealedE2EERequest:
    """Decrypt a TIMP-E2EE-v1 request envelope inside the enclave."""
    if not is_e2ee_messages(messages):
        raise ValueError("messages do not contain a TIMP-E2EE-v1 envelope")
    raw_content = str(messages[0]["content"])
    encoded = raw_content[len(E2EE_PREFIX):].strip()
    envelope = json.loads(_b64u_decode(encoded).decode("utf-8"))
    if envelope.get("v") != E2EE_VERSION:
        raise ValueError(f"unsupported TIMP-E2EE version: {envelope.get('v')}")
    client_pub = parse_x25519_pubkey(envelope["cpk"])
    sealed = _b64u_decode(str(envelope["ct"]))
    box = Box(enclave_privkey, client_pub)
    plaintext = box.decrypt(sealed)
    inner = json.loads(plaintext.decode("utf-8"))
    inner_msgs = inner.get("messages")
    if not isinstance(inner_msgs, list) or not inner_msgs:
        raise ValueError("decrypted TIMP-E2EE payload missing messages")
    tools = inner.get("tools")
    return UnsealedE2EERequest(
        client_pubkey_hex=format_x25519_pubkey(client_pub),
        messages=tuple(dict(m) for m in inner_msgs),
        tools=tuple(dict(t) for t in tools) if isinstance(tools, list) else None,
        tool_choice=inner.get("tool_choice"),
        parallel_tool_calls=inner.get("parallel_tool_calls"),
        temperature=float(inner["temperature"]) if inner.get("temperature") is not None else None,
        max_tokens=int(inner["max_tokens"]) if inner.get("max_tokens") is not None else None,
        cache_salt=str(inner["cache_salt"]) if inner.get("cache_salt") is not None else None,
    )


def seal_e2ee_payload(
    *,
    enclave_privkey: X25519PrivateKey,
    client_pubkey: str | bytes | X25519PublicKey,
    payload: Mapping[str, Any],
    chunk: bool = False,
) -> str:
    """Seal a completion payload (or streaming delta) from the enclave to the end user."""
    cli_pub = client_pubkey if isinstance(client_pubkey, X25519PublicKey) else parse_x25519_pubkey(client_pubkey)
    plaintext = json.dumps(dict(payload), separators=(",", ":"), sort_keys=True).encode("utf-8")
    box = Box(enclave_privkey, cli_pub)
    sealed = bytes(box.encrypt(plaintext, nonce=nacl_random(Box.NONCE_SIZE)))
    envelope = {
        "v": E2EE_VERSION,
        "epk": format_x25519_pubkey(enclave_privkey.public_key),
        "ct": _b64u_encode(sealed),
    }
    prefix = E2EE_CHUNK_PREFIX if chunk else E2EE_PREFIX
    body = prefix + _b64u_encode(json.dumps(envelope, separators=(",", ":")).encode("utf-8"))
    return body + "\n" if chunk else body


def open_e2ee_payload(
    *,
    client_privkey: X25519PrivateKey,
    expected_enclave_pubkey: str | bytes | X25519PublicKey,
    wire_text: str,
) -> dict[str, Any]:
    """Decrypt a TIMP-E2EE-v1 response or chunk on the end-user client, pinning enclave_pubkey."""
    expected_pub = (
        expected_enclave_pubkey
        if isinstance(expected_enclave_pubkey, X25519PublicKey)
        else parse_x25519_pubkey(expected_enclave_pubkey)
    )
    trimmed = wire_text.strip()
    if trimmed.startswith(E2EE_CHUNK_PREFIX):
        encoded = trimmed[len(E2EE_CHUNK_PREFIX):]
    elif trimmed.startswith(E2EE_PREFIX):
        encoded = trimmed[len(E2EE_PREFIX):]
    else:
        raise ValueError("wire_text is not a TIMP-E2EE-v1 envelope")
    envelope = json.loads(_b64u_decode(encoded).decode("utf-8"))
    if envelope.get("v") != E2EE_VERSION:
        raise ValueError(f"unsupported TIMP-E2EE version: {envelope.get('v')}")
    sender_pub = parse_x25519_pubkey(envelope["epk"])
    if bytes(sender_pub) != bytes(expected_pub):
        raise ValueError("TIMP-E2EE enclave public key mismatch")
    sealed = _b64u_decode(str(envelope["ct"]))
    box = Box(client_privkey, expected_pub)
    plaintext = box.decrypt(sealed)
    return json.loads(plaintext.decode("utf-8"))
