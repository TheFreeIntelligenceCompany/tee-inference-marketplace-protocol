"""TIMP-E2EE-v2: Blind-Proxy End-to-End Encryption over Standard OpenAI /v1/chat/completions.

Allows any standard OpenAI-compatible aggregator or proxy (OpenRouter, LiteLLM,
Cloudflare AI Gateway, corporate proxies) to route, meter, and bill confidential
TIMP inference without ever seeing plaintext prompts, tool calls, or completions.

Wire format (100% valid OpenAI JSON / SSE):
- Request:  messages = [{"role": "user", "content": "TIMP-E2EE-v2:<b64url>"}]
- Response: choices[0].message.content = "TIMP-E2EE-v2:<b64url>"
- Stream:   choices[0].delta.content   = "TIMP-E2EE-CHUNK-v2:<b64url>\n"

Cryptography:
- Authenticated public-key encryption via NaCl Box (X25519 ECDH + XSalsa20-Poly1305)
  using a fresh 24-byte random nonce per envelope/chunk.
- The enclave X25519 public key changes on every restart and is bound into the TDX quote
  (`timp.attest.v2`). Trust it only after recomputing that binding.
- NaCl Box uses one key for both directions, so every sealed object names its `type`: `request`,
  `response` or `chunk`. The opener refuses any other type.
- Every answer repeats the request's `rid`. A stream ends with a sealed chunk that says
  `"final": true`, the finish reason and the number of chunks, so a cut stream is detected.
- All chunks of one answer have the same random `aid`, so chunks of two answers cannot be mixed.
- Each end-user's X25519 public key also namespaces `cache_salt` inside the enclave,
  preserving per-user KV prefix-cache isolation even behind a shared aggregator channel.
"""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from nacl.public import Box, PrivateKey as X25519PrivateKey, PublicKey as X25519PublicKey
from nacl.utils import random as nacl_random

E2EE_PREFIX = "TIMP-E2EE-v2:"
E2EE_CHUNK_PREFIX = "TIMP-E2EE-CHUNK-v2:"
E2EE_VERSION = 2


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
    request_id: str
    tools: tuple[dict[str, Any], ...] | None = None
    tool_choice: Any = None
    parallel_tool_calls: bool | None = None
    temperature: float | None = None
    max_tokens: int | None = None
    cache_salt: str | None = None


MAX_REQUEST_ID_CHARS = 256  # The answer repeats it, and has to fit into one delivery.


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
    request_id: str | None = None,
    tools: Sequence[Mapping[str, Any]] | None = None,
    tool_choice: Any = None,
    parallel_tool_calls: bool | None = None,
    temperature: float | None = None,
    max_tokens: int | None = None,
    cache_salt: str | None = None,
) -> list[dict[str, str]]:
    """Encrypt an OpenAI chat payload into a single standard OpenAI user message."""
    enc_pub = enclave_pubkey if isinstance(enclave_pubkey, X25519PublicKey) else parse_x25519_pubkey(enclave_pubkey)
    rid = str(request_id) if request_id is not None else secrets.token_hex(16)
    inner: dict[str, Any] = {
        "v": E2EE_VERSION,
        "type": "request",
        "rid": rid,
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
    """Decrypt a TIMP-E2EE-v2 request envelope inside the enclave."""
    if not is_e2ee_messages(messages):
        raise ValueError("messages do not contain a TIMP-E2EE-v2 envelope")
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
    if not isinstance(inner, dict) or inner.get("type") != "request":
        raise ValueError("TIMP-E2EE message is not a request")
    inner_msgs = inner.get("messages")
    if not isinstance(inner_msgs, list) or not inner_msgs:
        raise ValueError("decrypted TIMP-E2EE payload missing messages")
    rid = inner.get("rid")
    if not isinstance(rid, str) or not rid:
        raise ValueError("TIMP-E2EE request has no request id")
    if len(rid) > MAX_REQUEST_ID_CHARS:
        raise ValueError(f"TIMP-E2EE request id is longer than {MAX_REQUEST_ID_CHARS} characters")
    tools = inner.get("tools")
    return UnsealedE2EERequest(
        client_pubkey_hex=format_x25519_pubkey(client_pub),
        messages=tuple(dict(m) for m in inner_msgs),
        request_id=rid,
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
    payload = {**payload, "type": "chunk" if chunk else "response"}
    cli_pub = client_pubkey if isinstance(client_pubkey, X25519PublicKey) else parse_x25519_pubkey(client_pubkey)
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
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
    expected_request_id: str,
    expected_type: str = "response",
    expected_seq: int | None = None,
) -> dict[str, Any]:
    """Decrypt a TIMP-E2EE-v2 response or chunk on the end-user client, pinning enclave_pubkey.

    `expected_type` is `"response"` or `"chunk"`. The prefix of `wire_text` is not authenticated.
    """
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
        raise ValueError("wire_text is not a TIMP-E2EE-v2 envelope")
    envelope = json.loads(_b64u_decode(encoded).decode("utf-8"))
    if envelope.get("v") != E2EE_VERSION:
        raise ValueError(f"unsupported TIMP-E2EE version: {envelope.get('v')}")
    sender_pub = parse_x25519_pubkey(envelope["epk"])
    if bytes(sender_pub) != bytes(expected_pub):
        raise ValueError("TIMP-E2EE enclave public key mismatch")
    sealed = _b64u_decode(str(envelope["ct"]))
    box = Box(client_privkey, expected_pub)
    plaintext = box.decrypt(sealed)
    opened = json.loads(plaintext.decode("utf-8"))
    if not isinstance(opened, dict) or opened.get("type") != expected_type:
        raise ValueError(f"TIMP-E2EE message is not a {expected_type}")
    if opened.get("rid") != expected_request_id:
        raise ValueError(
            f"TIMP-E2EE request_id mismatch: expected {expected_request_id!r}, got {opened.get('rid')!r}"
        )
    if expected_seq is not None and opened.get("seq") != expected_seq:
        raise ValueError(
            f"TIMP-E2EE chunk sequence mismatch: expected {expected_seq}, got {opened.get('seq')!r}"
        )
    return opened


class E2EEStreamDecryptor:
    """Stateful verifier for TIMP-E2EE-v2 SSE chunks (detects cut/drop/reorder/replay/splice).

    Call `finish()` after the last chunk. Until it returns, the answer may be incomplete, and a
    `finish_reason` from outside the sealed chunks must not be believed.
    """

    def __init__(
        self,
        *,
        client_privkey: X25519PrivateKey,
        expected_enclave_pubkey: str | bytes | X25519PublicKey,
        expected_request_id: str,
    ) -> None:
        self._client_privkey = client_privkey
        self._expected_pub = (
            expected_enclave_pubkey
            if isinstance(expected_enclave_pubkey, X25519PublicKey)
            else parse_x25519_pubkey(expected_enclave_pubkey)
        )
        self._expected_rid = expected_request_id
        self._next_seq = 0
        self._answer_id: str | None = None
        self._finish_reason: str | None = None

    def open_chunk(self, wire_text: str) -> dict[str, Any]:
        if self._finish_reason is not None:
            raise ValueError("TIMP-E2EE chunk after the final chunk")
        opened = open_e2ee_payload(
            client_privkey=self._client_privkey,
            expected_enclave_pubkey=self._expected_pub,
            wire_text=wire_text,
            expected_request_id=self._expected_rid,
            expected_type="chunk",
            expected_seq=self._next_seq,
        )
        aid = opened.get("aid")
        if not isinstance(aid, str) or not aid or (self._answer_id is not None and aid != self._answer_id):
            raise ValueError("TIMP-E2EE chunk belongs to another answer")
        self._answer_id = aid
        if opened.get("final") is True:
            reason = opened.get("finish_reason")
            if opened.get("chunks") != self._next_seq + 1 or not isinstance(reason, str):
                raise ValueError("TIMP-E2EE final chunk is invalid")
            self._finish_reason = reason
        self._next_seq += 1
        return opened

    def finish(self) -> str:
        """Return the sealed finish reason. Raise if the stream ended before its final chunk."""
        if self._finish_reason is None:
            raise ValueError("TIMP-E2EE stream was cut: the final chunk is missing")
        return self._finish_reason
