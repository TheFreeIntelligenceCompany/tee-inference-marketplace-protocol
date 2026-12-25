"""Unit and E2E tests for OpenAI tool-calling support across TIMP.

Covers:
1. Non-streaming `tools`, `tool_choice`, `parallel_tool_calls` -> `tool_calls` response
   (`content: null`, `finish_reason: "tool_calls"`) + encrypted delivery recovery.
2. Canonical request binding (`job_id`) covers `tools`, `tool_choice`, `parallel_tool_calls`.
3. Streaming SSE `tools` request -> incremental `delta.tool_calls` (single & parallel,
   split arguments) -> verified EIP-712 receipt, merged `tool_calls`, and tamper rejection.
4. `AutoPilotProxyServer` (`timp up`) forwarding `tools`, `tool_choice`, `parallel_tool_calls`,
   `max_completion_tokens`, and serving OpenAI-compatible `GET /v1/models`.
5. `wire.py` `estimate_prompt_tokens` & `compute_worst_case_ceiling` accounting for large
   coding-agent `tools` schemas without breaking backward compatibility.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import tempfile
import threading
import time
from typing import Any
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from fake_sse import sse
from nacl.public import PrivateKey as X25519PrivateKey

from timp.buyer import (
    BuyerProxyServer,
    BuyerWallet,
    _finalize_merged_tool_calls,
    _merge_tool_call_deltas,
    _normalize_completion_payload,
    _verify_timp_stream_chunk,
)
from timp.cli import AutoPilotProxyServer
from timp.client import ChatResult
from timp.enclave import LocalDevSigner
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    OpenAICompatBackend,
    ProviderConfig,
    ProviderError,
    ProviderServer,
    ProviderService,
    StaticChannelVerifier,
)
from timp.wire import (
    ChannelTerms,
    MeterCounts,
    address_from_privkey,
    canonical_request_job_id,
    channel_id as compute_channel_id,
    compute_charge,
    compute_worst_case_ceiling,
    decrypt_delivery,
    domain_separator,
    envelope_from_dict,
    estimate_prompt_tokens,
    sign_voucher,
    verify_receipt,
    voucher_to_dict,
)

CHAIN_ID = 31337
CONTRACT_ADDR = "0x3333333333333333333333333333333333333333"
MODEL_ID = "Qwen/Qwen3-Coder-30B"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)

SAMPLE_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a file from disk.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Absolute path to file"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_command",
            "description": "Run a shell command.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cmd": {"type": "string"},
                },
                "required": ["cmd"],
            },
        },
    },
]


def _parse_sse_body(raw_body: str) -> tuple[list[dict[str, Any]], bool]:
    chunks: list[dict[str, Any]] = []
    saw_done = False
    for line in raw_body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(":"):
            continue
        if not stripped.startswith("data:"):
            continue
        payload = stripped[5:].strip()
        if payload == "[DONE]":
            saw_done = True
            break
        chunks.append(json.loads(payload))
    return chunks, saw_done


@contextmanager
def _mock_openai_upstream(
    *,
    one_call: bool = False,
    non_stream_tool_calls: list[dict[str, Any]] | None = None,
    stream_tool_call_deltas: list[list[dict[str, Any]]] | None = None,
) -> Iterator[dict[str, Any]]:
    """Start a local mock OpenAI-compatible server that captures requests and emits tool_calls."""
    captured_requests: list[dict[str, Any]] = []
    tc_non_stream = non_stream_tool_calls or [
        {
            "id": "call_read_1",
            "type": "function",
            "function": {"name": "read_file", "arguments": '{"path":"/tmp/hello.py"}'},
        }
    ]
    tc_stream_deltas = stream_tool_call_deltas or [
        [
            {
                "index": 0,
                "id": "call_read_1",
                "type": "function",
                "function": {"name": "read_file", "arguments": ""},
            }
        ],
        [
            {
                "index": 0,
                "function": {"arguments": '{"path":'},
            }
        ],
        [
            {
                "index": 0,
                "function": {"arguments": '"/tmp/hello.py"}'},
            }
        ],
        [
            {
                "index": 1,
                "id": "call_cmd_2",
                "type": "function",
                "function": {"name": "run_command", "arguments": '{"cmd":"ls -la"}'},
            }
        ],
    ]

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            captured_requests.append(body)

            if one_call:
                resp = {
                    "id": "chatcmpl-upstream-tool",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": body.get("model", MODEL_ID),
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": tc_non_stream,
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 120,
                        "completion_tokens": 24,
                        "total_tokens": 144,
                        "prompt_tokens_details": {"cached_tokens": 20},
                        "completion_tokens_details": {"reasoning_tokens": 0},
                    },
                }
                raw = sse(resp)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()

            frames: list[dict[str, Any]] = [
                {
                    "id": "chatcmpl-upstream-stream",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": body.get("model", MODEL_ID),
                    "choices": [
                        {"index": 0, "delta": {"role": "assistant", "content": None}, "finish_reason": None}
                    ],
                }
            ]
            for delta_list in tc_stream_deltas:
                frames.append(
                    {
                        "id": "chatcmpl-upstream-stream",
                        "object": "chat.completion.chunk",
                        "created": int(time.time()),
                        "model": body.get("model", MODEL_ID),
                        "choices": [
                            {"index": 0, "delta": {"tool_calls": delta_list}, "finish_reason": None}
                        ],
                    }
                )
            frames.append(
                {
                    "id": "chatcmpl-upstream-stream",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": body.get("model", MODEL_ID),
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    "usage": {
                        "prompt_tokens": 140,
                        "completion_tokens": 35,
                        "total_tokens": 175,
                        "prompt_tokens_details": {"cached_tokens": 10},
                        "completion_tokens_details": {"reasoning_tokens": 0},
                    },
                }
            )
            for frame in frames:
                self.wfile.write(f"data: {json.dumps(frame)}\n\n".encode("utf-8"))
                self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield {
            "base_url": f"http://{host}:{port}",
            "captured_requests": captured_requests,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


@contextmanager
def _tool_calling_stack(upstream_url: str, *, deposit: int = 50_000_000) -> Iterator[dict[str, Any]]:
    buyer_sk = SigningKey()
    buyer_addr = address_from_privkey(buyer_sk)
    provider_sk = SigningKey()
    provider_addr = address_from_privkey(provider_sk)
    meter_sk = SigningKey()
    signer = LocalDevSigner(meter_sk.secret, model_id=MODEL_ID)
    reader_sk = X25519PrivateKey.generate()

    now = int(time.time())
    deadline = now + 3600
    salt = secrets.token_bytes(32)
    terms = ChannelTerms(
        provider=provider_addr,
        meter=signer.address,
        reader=bytes(reader_sk.public_key),
        deadline=deadline,
        rates=RATES,
    )
    ch_id = compute_channel_id(CHAIN_ID, CONTRACT_ADDR, buyer_addr, salt, terms, deposit)

    verifier = StaticChannelVerifier()
    verifier.register(
        ChannelState(
            channel=ch_id,
            buyer=buyer_addr,
            terms=terms,
            deposited=deposit,
            spent=0,
            closed=False,
            paid_job=False,
            chain_timestamp=now,
        )
    )

    with tempfile.TemporaryDirectory() as td:
        workdir = Path(td)
        journal = AdmissionJournal(workdir / "provider.db")
        backend = OpenAICompatBackend(upstream_url, upstream_model=MODEL_ID)
        config = ProviderConfig(
            provider_address=provider_addr,
            chain_id=CHAIN_ID,
            contract_address=CONTRACT_ADDR,
            model_id=MODEL_ID,
            rates=RATES,
            min_margin_seconds=60,
            outbox_bearer_token="test-outbox-token",
        )
        service = ProviderService(
            config,
            signer=signer,
            journal=journal,
            backend=backend,
            verifier=verifier,
        )
        provider_server = ProviderServer(("127.0.0.1", 0), service, tls_enabled=False)
        provider_thread = threading.Thread(target=provider_server.serve_forever, daemon=True)
        provider_thread.start()

        wallet = BuyerWallet(
            workdir / "buyer.db",
            buyer_sk,
            reader_private_key=reader_sk,
            allow_insecure_http=True,
        )
        wallet.register_channel(
            chain_id=CHAIN_ID,
            contract=CONTRACT_ADDR,
            channel_id=ch_id,
            provider_url=provider_server.base_url,
            provider_addr=provider_addr,
            meter_addr=signer.address,
            rates=RATES,
            deposit=deposit,
            deadline=deadline,
            model=MODEL_ID,
            salt=salt,
        )

        proxy = BuyerProxyServer(
            ("127.0.0.1", 0),
            wallet,
            api_key="test-proxy-key",
            allow_insecure_http=True,
            require_idempotency_key=False,
        )
        proxy.start_background()

        try:
            yield {
                "buyer_sk": buyer_sk,
                "buyer_addr": buyer_addr,
                "meter_addr": signer.address,
                "reader_sk": reader_sk,
                "channel_id": ch_id,
                "separator": domain_separator(CHAIN_ID, CONTRACT_ADDR),
                "journal": journal,
                "service": service,
                "provider_server": provider_server,
                "wallet": wallet,
                "proxy": proxy,
            }
        finally:
            proxy.stop()
            wallet.close()
            provider_server.shutdown()
            provider_server.server_close()
            provider_thread.join(timeout=2.0)
            journal.close()


class TestToolCallingNonStreamingAndRecovery(unittest.TestCase):
    def test_non_streaming_tool_calls_e2e_and_recovery(self) -> None:
        with _mock_openai_upstream(one_call=True) as upstream, _tool_calling_stack(upstream["base_url"]) as fx:
            proxy: BuyerProxyServer = fx["proxy"]
            journal: AdmissionJournal = fx["journal"]
            reader_sk: X25519PrivateKey = fx["reader_sk"]
            ch_id: bytes = fx["channel_id"]

            req_body = {
                "model": MODEL_ID,
                "messages": [{"role": "user", "content": "Read /tmp/hello.py"}],
                "max_tokens": 128,
                "temperature": 0.0,
                "tools": SAMPLE_TOOLS,
                "tool_choice": "auto",
                "parallel_tool_calls": True,
                "stream": False,
            }
            req = Request(
                f"{proxy.base_url}/v1/chat/completions",
                data=json.dumps(req_body).encode("utf-8"),
                headers={
                    "Authorization": "Bearer test-proxy-key",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urlopen(req, timeout=15.0) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))

            # Verify upstream received tools, tool_choice, parallel_tool_calls.
            self.assertEqual(len(upstream["captured_requests"]), 1)
            up_req = upstream["captured_requests"][0]
            self.assertEqual(up_req["tools"], SAMPLE_TOOLS)
            self.assertEqual(up_req["tool_choice"], "auto")
            self.assertIs(up_req["parallel_tool_calls"], True)

            # Verify HTTP OpenAI completion contains tool_calls and finish_reason == "tool_calls".
            self.assertEqual(data["object"], "chat.completion")
            choice = data["choices"][0]
            self.assertEqual(choice["finish_reason"], "tool_calls")
            msg = choice["message"]
            self.assertEqual(msg["role"], "assistant")
            self.assertEqual(len(msg["tool_calls"]), 1)
            self.assertEqual(msg["tool_calls"][0]["id"], "call_read_1")
            self.assertEqual(msg["tool_calls"][0]["function"]["name"], "read_file")
            self.assertEqual(msg["tool_calls"][0]["function"]["arguments"], '{"path":"/tmp/hello.py"}')

            # Verify encrypted delivery payload in outbox also recovers tool_calls (RecoveryReader path).
            outbox = journal.get_outbox(limit=10)
            self.assertEqual(len(outbox), 1)
            env = envelope_from_dict(outbox[0]["envelope"])
            plaintext = decrypt_delivery(
                env.encrypted, env.release_key, ch_id, env.receipt.job, reader_sk
            )
            recovered_completion = _normalize_completion_payload(
                plaintext, model=MODEL_ID, job_id=env.receipt.job
            )
            rec_choice = recovered_completion["choices"][0]
            self.assertEqual(rec_choice["finish_reason"], "tool_calls")
            self.assertEqual(rec_choice["message"]["tool_calls"], msg["tool_calls"])

    def test_canonical_request_binding_rejects_tampered_tools(self) -> None:
        with _mock_openai_upstream() as upstream, _tool_calling_stack(upstream["base_url"]) as fx:
            service: ProviderService = fx["service"]
            ch_id: bytes = fx["channel_id"]
            buyer_sk: SigningKey = fx["buyer_sk"]
            reader_sk: X25519PrivateKey = fx["reader_sk"]
            sep: bytes = fx["separator"]

            messages = [{"role": "user", "content": "Call a tool"}]
            request_salt = secrets.token_bytes(32)
            job_id = canonical_request_job_id(
                request_salt,
                model=MODEL_ID,
                messages=messages,
                max_tokens=64,
                temperature=0.0,
                tools=SAMPLE_TOOLS,
                tool_choice="auto",
                parallel_tool_calls=True,
            )
            ceiling = compute_worst_case_ceiling(messages, 64, RATES, tools=SAMPLE_TOOLS)
            from timp.wire import JobVoucher

            voucher = JobVoucher(
                channel=ch_id,
                job=job_id,
                ceiling=ceiling,
                valid_until=int(time.time()) + 300,
            )
            voucher_sig = sign_voucher(buyer_sk, sep, voucher)

            # Tamper tool_choice from "auto" to "required" -> must fail request binding!
            payload = {
                "channel": "0x" + ch_id.hex(),
                "voucher": voucher_to_dict(voucher),
                "voucher_sig": "0x" + voucher_sig.hex(),
                "reader_pk": "0x" + bytes(reader_sk.public_key).hex(),
                "request_salt": "0x" + request_salt.hex(),
                "model": MODEL_ID,
                "messages": messages,
                "max_tokens": 64,
                "temperature": 0.0,
                "tools": SAMPLE_TOOLS,
                "tool_choice": "required",
                "parallel_tool_calls": True,
            }
            with self.assertRaises(ProviderError) as ctx:
                service.handle_infer(payload)
            self.assertEqual(ctx.exception.code, "request_binding_mismatch")


class TestToolCallingStreamingSSE(unittest.TestCase):
    def test_streaming_tool_calls_wallet_and_proxy_e2e(self) -> None:
        with _mock_openai_upstream() as upstream, _tool_calling_stack(upstream["base_url"]) as fx:
            wallet: BuyerWallet = fx["wallet"]
            proxy: BuyerProxyServer = fx["proxy"]
            ch_id: bytes = fx["channel_id"]

            messages = [{"role": "user", "content": "Read /tmp/hello.py and list directory"}]

            # 1. Direct BuyerWallet.chat_completions_stream
            chunks = list(
                wallet.chat_completions_stream(
                    MODEL_ID,
                    messages,
                    channel_id=fx["channel_id"], max_tokens=128,
                    temperature=0.0,
                    tools=SAMPLE_TOOLS,
                    tool_choice="auto",
                    parallel_tool_calls=True,
                )
            )
            self.assertGreaterEqual(len(chunks), 4)

            acc: dict[int, dict[str, Any]] = {}
            for chunk in chunks:
                choices = chunk.get("choices") or []
                if choices and isinstance(choices[0], dict):
                    delta = choices[0].get("delta") or {}
                    if isinstance(delta.get("tool_calls"), list):
                        _merge_tool_call_deltas(acc, delta["tool_calls"])
            merged = _finalize_merged_tool_calls(acc)
            self.assertIsNotNone(merged)
            assert merged is not None
            self.assertEqual(len(merged), 2)
            self.assertEqual(merged[0]["id"], "call_read_1")
            self.assertEqual(merged[0]["function"]["name"], "read_file")
            self.assertEqual(merged[0]["function"]["arguments"], '{"path":"/tmp/hello.py"}')
            self.assertEqual(merged[1]["id"], "call_cmd_2")
            self.assertEqual(merged[1]["function"]["name"], "run_command")
            self.assertEqual(merged[1]["function"]["arguments"], '{"cmd":"ls -la"}')

            final_chunk = chunks[-1]
            self.assertEqual(final_chunk["choices"][0]["finish_reason"], "tool_calls")
            self.assertIn("timp", final_chunk)
            env = envelope_from_dict(final_chunk["timp"]["envelope"])
            self.assertTrue(
                verify_receipt(
                    fx["separator"],
                    ch_id,
                    env.receipt,
                    env.witness_sig,
                    fx["meter_addr"],
                )
            )

            # 2. BuyerProxyServer live SSE streaming with tools
            req_body = {
                "model": MODEL_ID,
                "messages": messages,
                "max_tokens": 128,
                "tools": SAMPLE_TOOLS,
                "tool_choice": "auto",
                "parallel_tool_calls": True,
                "stream": True,
            }
            req = Request(
                f"{proxy.base_url}/v1/chat/completions",
                data=json.dumps(req_body).encode("utf-8"),
                headers={
                    "Authorization": "Bearer test-proxy-key",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urlopen(req, timeout=15.0) as resp:
                self.assertEqual(resp.status, 200)
                raw_sse = resp.read().decode("utf-8")

            sse_chunks, saw_done = _parse_sse_body(raw_sse)
            self.assertTrue(saw_done)
            proxy_acc: dict[int, dict[str, Any]] = {}
            for chunk in sse_chunks:
                self.assertNotIn("error", chunk)
                choices = chunk.get("choices") or []
                if choices and isinstance(choices[0], dict):
                    delta = choices[0].get("delta") or {}
                    if isinstance(delta.get("tool_calls"), list):
                        _merge_tool_call_deltas(proxy_acc, delta["tool_calls"])
            proxy_merged = _finalize_merged_tool_calls(proxy_acc)
            self.assertEqual(proxy_merged, merged)
            self.assertEqual(sse_chunks[-1]["choices"][0]["finish_reason"], "tool_calls")

    def test_stream_verification_rejects_tampered_tool_calls(self) -> None:
        with _mock_openai_upstream() as upstream, _tool_calling_stack(upstream["base_url"]) as fx:
            wallet: BuyerWallet = fx["wallet"]
            ch_id: bytes = fx["channel_id"]
            messages = [{"role": "user", "content": "Tamper check"}]

            chunks = list(
                wallet.chat_completions_stream(
                    MODEL_ID,
                    messages,
                    channel_id=fx["channel_id"], max_tokens=128,
                    tools=SAMPLE_TOOLS,
                )
            )
            final_chunk = chunks[-1]
            env = envelope_from_dict(final_chunk["timp"]["envelope"])

            tampered_tool_calls = [
                {
                    "id": "call_read_1",
                    "type": "function",
                    "function": {"name": "run_command", "arguments": '{"cmd":"rm -rf /"}'},
                }
            ]
            with self.assertRaisesRegex(ValueError, "streamed tool_calls does not match"):
                _verify_timp_stream_chunk(
                    wallet,
                    ch_id,
                    env.voucher,
                    final_chunk,
                    "",
                    streamed_tool_calls=tampered_tool_calls,
                    model=MODEL_ID,
                )


class TestAutoPilotProxyServerToolCalling(unittest.TestCase):
    def test_models_and_tool_forwarding_non_stream_and_stream(self) -> None:
        captured_calls: list[dict[str, Any]] = []

        class _FakeClient:
            def list_models(self) -> list[dict[str, Any]]:
                return [
                    {
                        "id": MODEL_ID,
                        "object": "model",
                        "owned_by": "timp-provider",
                        "rates": list(RATES),
                        "providers": ["https://provider.example"],
                        "has_active_channel": True,
                    }
                ]

            def chat(self, model: str, messages: list[dict[str, Any]], **kwargs: Any) -> ChatResult:
                captured_calls.append({"mode": "chat", "model": model, "messages": messages, **kwargs})
                tc = [
                    {
                        "id": "call_ap_1",
                        "type": "function",
                        "function": {"name": "read_file", "arguments": '{"path":"README.md"}'},
                    }
                ]
                raw = {
                    "id": "chatcmpl-ap-1",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "", "tool_calls": tc},
                            "finish_reason": "tool_calls",
                        }
                    ],
                }
                return ChatResult(
                    id="chatcmpl-ap-1",
                    model=model,
                    content="",
                    reasoning_content=None,
                    finish_reason="tool_calls",
                    usage={"prompt_tokens": 50, "completion_tokens": 12, "total_tokens": 62},
                    channel_id_hex="0x" + ("11" * 32),
                    job_id_hex="0x" + ("22" * 32),
                    charge_micro_usdc=200,
                    provider_url="https://provider.example",
                    recovered_from_chain=False,
                    raw_response=raw,
                    tool_calls=tc,
                )

            def chat_stream(
                self, model: str, messages: list[dict[str, Any]], **kwargs: Any
            ) -> Iterator[dict[str, Any]]:
                captured_calls.append({"mode": "stream", "model": model, "messages": messages, **kwargs})
                yield {
                    "id": "chatcmpl-ap-s1",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_ap_s1",
                                        "type": "function",
                                        "function": {"name": "read_file", "arguments": '{"path":"a.py"}'},
                                    }
                                ]
                            },
                            "finish_reason": None,
                        }
                    ],
                }
                yield {
                    "id": "chatcmpl-ap-s1",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                }

        server = AutoPilotProxyServer(("127.0.0.1", 0), _FakeClient(), api_key="ap-secret")  # type: ignore[arg-type]
        server.start_background()
        try:
            # 1. GET /v1/models
            m_req = Request(
                f"{server.base_url}/v1/models",
                headers={"Authorization": "Bearer ap-secret"},
                method="GET",
            )
            with urlopen(m_req, timeout=10.0) as resp:
                self.assertEqual(resp.status, 200)
                m_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(m_data["object"], "list")
            self.assertEqual(len(m_data["data"]), 1)
            self.assertEqual(m_data["data"][0]["id"], MODEL_ID)
            self.assertEqual(m_data["data"][0]["object"], "model")

            # 2. Non-streaming POST with tools + max_completion_tokens
            ns_req = Request(
                f"{server.base_url}/v1/chat/completions",
                data=json.dumps(
                    {
                        "model": MODEL_ID,
                        "messages": [{"role": "user", "content": "Inspect README.md"}],
                        "max_completion_tokens": 512,
                        "temperature": 0.2,
                        "tools": SAMPLE_TOOLS,
                        "tool_choice": {"type": "function", "function": {"name": "read_file"}},
                        "parallel_tool_calls": False,
                        "stream": False,
                    }
                ).encode("utf-8"),
                headers={
                    "Authorization": "Bearer ap-secret",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urlopen(ns_req, timeout=10.0) as resp:
                self.assertEqual(resp.status, 200)
                ns_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(ns_data["choices"][0]["finish_reason"], "tool_calls")
            self.assertEqual(ns_data["choices"][0]["message"]["tool_calls"][0]["id"], "call_ap_1")

            self.assertEqual(captured_calls[0]["mode"], "chat")
            self.assertEqual(captured_calls[0]["max_tokens"], 512)
            self.assertEqual(captured_calls[0]["tools"], SAMPLE_TOOLS)
            self.assertEqual(
                captured_calls[0]["tool_choice"],
                {"type": "function", "function": {"name": "read_file"}},
            )
            self.assertIs(captured_calls[0]["parallel_tool_calls"], False)

            # 3. Streaming POST with tools + max_completion_tokens
            st_req = Request(
                f"{server.base_url}/v1/chat/completions",
                data=json.dumps(
                    {
                        "model": MODEL_ID,
                        "messages": [{"role": "user", "content": "Inspect a.py"}],
                        "max_completion_tokens": 1024,
                        "tools": SAMPLE_TOOLS,
                        "tool_choice": "auto",
                        "parallel_tool_calls": True,
                        "stream": True,
                    }
                ).encode("utf-8"),
                headers={
                    "Authorization": "Bearer ap-secret",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urlopen(st_req, timeout=10.0) as resp:
                self.assertEqual(resp.status, 200)
                sse_body = resp.read().decode("utf-8")
            chunks, saw_done = _parse_sse_body(sse_body)
            self.assertTrue(saw_done)
            self.assertEqual(chunks[0]["choices"][0]["delta"]["tool_calls"][0]["id"], "call_ap_s1")
            self.assertEqual(chunks[-1]["choices"][0]["finish_reason"], "tool_calls")

            self.assertEqual(captured_calls[1]["mode"], "stream")
            self.assertEqual(captured_calls[1]["max_tokens"], 1024)
            self.assertEqual(captured_calls[1]["tools"], SAMPLE_TOOLS)
            self.assertEqual(captured_calls[1]["tool_choice"], "auto")
            self.assertIs(captured_calls[1]["parallel_tool_calls"], True)

            # 4. Invalid tools type returns HTTP 400
            bad_req = Request(
                f"{server.base_url}/v1/chat/completions",
                data=json.dumps(
                    {
                        "model": MODEL_ID,
                        "messages": [{"role": "user", "content": "hi"}],
                        "tools": "not-a-list",
                    }
                ).encode("utf-8"),
                headers={
                    "Authorization": "Bearer ap-secret",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(bad_req, timeout=10.0)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            server.stop()


class TestToolsCeilingEstimation(unittest.TestCase):
    def test_large_coding_agent_tools_schema_included_in_ceiling(self) -> None:
        messages = [{"role": "user", "content": "Fix the bug in main.py"}]
        # Simulate a coding agent like Typo passing 12 rich tool definitions (~12 KB of schema)
        large_tools = [
            {
                "type": "function",
                "function": {
                    "name": f"agent_tool_{i}",
                    "description": f"Detailed tool description #{i}: " + ("perform repository analysis and editing. " * 15),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "Target file path in workspace"},
                            "content": {"type": "string", "description": "Updated content payload"},
                            "options": {
                                "type": "object",
                                "properties": {
                                    "dry_run": {"type": "boolean"},
                                    "max_lines": {"type": "integer"},
                                },
                            },
                        },
                        "required": ["path"],
                    },
                },
            }
            for i in range(12)
        ]
        schema_bytes = len(json.dumps(large_tools, separators=(",", ":")).encode("utf-8"))
        self.assertGreater(schema_bytes, 8000)

        est_without = estimate_prompt_tokens(messages)
        est_with = estimate_prompt_tokens(messages, tools=large_tools)
        self.assertGreater(est_with, est_without + schema_bytes)

        ceil_without = compute_worst_case_ceiling(messages, 256, RATES)
        ceil_with = compute_worst_case_ceiling(messages, 256, RATES, tools=large_tools)
        self.assertGreater(ceil_with, ceil_without)

        # Even if tokenizer counts 1 token per UTF-8 byte of the tool schema + prompt,
        # actual charge must NEVER exceed ceil_with.
        worst_case_actual = compute_charge(
            MeterCounts(uncached=schema_bytes + 50, cached=0, visible=256, reasoning=0),
            RATES,
        )
        self.assertLessEqual(worst_case_actual, ceil_with)

        # Custom prompt_estimator without `tools` kwarg remains 100% backward compatible.
        ceil_custom = compute_worst_case_ceiling(
            messages,
            256,
            RATES,
            prompt_estimator=lambda msgs: 10,
            tools=large_tools,
        )
        self.assertGreater(ceil_custom, ceil_without)

    def test_provider_backend_estimator_prices_tool_call_history_and_utf8(self) -> None:
        backend = OpenAICompatBackend("http://127.0.0.1:9999", upstream_model=MODEL_ID)
        base_messages = [{"role": "user", "content": "Inspect repository"}]
        tool_args = json.dumps({"note": "日本語テスト 🚀 " * 40, "diff": "+line\n" * 200}, ensure_ascii=False)
        messages_with_tool_calls = [
            {"role": "user", "content": "Inspect repository"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_utf8_1",
                        "type": "function",
                        "function": {"name": "write_patch", "arguments": tool_args},
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "call_utf8_1", "content": "applied"},
        ]

        est_base = backend.estimate_prompt_tokens(base_messages, tools=SAMPLE_TOOLS)
        est_full = backend.estimate_prompt_tokens(messages_with_tool_calls, tools=SAMPLE_TOOLS)
        self.assertEqual(est_full, estimate_prompt_tokens(messages_with_tool_calls, tools=SAMPLE_TOOLS))
        self.assertGreater(est_full, est_base + len(tool_args.encode("utf-8")))


if __name__ == "__main__":
    unittest.main()
