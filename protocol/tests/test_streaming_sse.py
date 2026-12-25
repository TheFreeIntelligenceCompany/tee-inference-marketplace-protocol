"""E2E unit tests for SSE streaming (`stream: true`) across ProviderServer, BuyerWallet, and BuyerProxyServer."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from timp.buyer import (
    BuyerProxyServer,
    BuyerWallet,
    default_provider_infer_stream,
)
from timp.enclave import DstackTdxSigner, LocalDevSigner
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    DeterministicDevBackend,
    InferenceRequest,
    InferenceStreamChunk,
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
    decrypt_delivery,
    domain_separator,
    envelope_from_dict,
    estimate_prompt_tokens,
    verify_receipt,
    verify_voucher,
    voucher_to_dict,
)

CHAIN_ID = 31337
CONTRACT_ADDR = "0x3333333333333333333333333333333333333333"
MODEL_ID = "dev-deterministic-v1"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)


@contextmanager
def _streaming_stack(
    *,
    deposit: int = 5_000_000,
    min_margin_seconds: int = 60,
) -> Iterator[dict[str, Any]]:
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
        backend = DeterministicDevBackend(model_id=MODEL_ID)
        config = ProviderConfig(
            provider_address=provider_addr,
            chain_id=CHAIN_ID,
            contract_address=CONTRACT_ADDR,
            model_id=MODEL_ID,
            rates=RATES,
            min_margin_seconds=min_margin_seconds,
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

        try:
            yield {
                "workdir": workdir,
                "buyer_sk": buyer_sk,
                "buyer_addr": buyer_addr,
                "provider_addr": provider_addr,
                "meter_addr": signer.address,
                "reader_sk": reader_sk,
                "terms": terms,
                "channel_id": ch_id,
                "separator": domain_separator(CHAIN_ID, CONTRACT_ADDR),
                "journal": journal,
                "service": service,
                "provider_server": provider_server,
                "wallet": wallet,
            }
        finally:
            wallet.close()
            provider_server.shutdown()
            provider_server.server_close()
            provider_thread.join(timeout=2.0)
            journal.close()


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


class TestStreamingSSE(unittest.TestCase):
    def test_provider_and_buyer_wallet_streaming_e2e(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            ch_id: bytes = fx["channel_id"]
            messages = [{"role": "user", "content": "Hello streaming world from TIMP"}]

            chunks = list(
                wallet.chat_completions_stream(
                    MODEL_ID,
                    messages,
                    channel_id=fx["channel_id"], max_tokens=32,
                    temperature=0.0,
                )
            )
            self.assertGreaterEqual(len(chunks), 3, "expected incremental SSE chunks plus final chunk")

            content_deltas = [
                c["choices"][0]["delta"]["content"]
                for c in chunks
                if c.get("choices") and c["choices"][0].get("delta", {}).get("content")
            ]
            self.assertGreater(len(content_deltas), 1, "expected multiple streamed content deltas")
            assembled = "".join(content_deltas)
            self.assertIn("Deterministic response for:", assembled)

            final_chunk = chunks[-1]
            self.assertEqual(final_chunk["object"], "chat.completion.chunk")
            self.assertEqual(final_chunk["choices"][0]["finish_reason"], "stop")
            self.assertIn("usage", final_chunk)
            self.assertIn("timp", final_chunk)

            timp_meta = final_chunk["timp"]
            self.assertEqual(timp_meta["channel_id"], "0x" + ch_id.hex())
            job_id = bytes.fromhex(timp_meta["job_id"][2:])
            actual_charge = int(timp_meta["actual_charge"])
            self.assertGreater(actual_charge, 0)

            # Verify EIP-712 receipt independently against enrolled meter address.
            env = envelope_from_dict(timp_meta["envelope"])
            self.assertTrue(
                verify_receipt(
                    fx["separator"],
                    ch_id,
                    env.receipt,
                    env.witness_sig,
                    fx["meter_addr"],
                )
            )

            # Local wallet ledger must record the voucher as delivered with exact charge.
            v_rec = wallet.get_voucher(ch_id, job_id)
            self.assertIsNotNone(v_rec)
            assert v_rec is not None
            self.assertEqual(v_rec.status, "delivered")
            self.assertEqual(v_rec.actual_charge, actual_charge)

    def test_idempotent_retry_stream_no_double_charge(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            journal: AdmissionJournal = fx["journal"]
            provider_server: ProviderServer = fx["provider_server"]
            ch_id: bytes = fx["channel_id"]
            messages = [{"role": "user", "content": "Idempotent streaming request test"}]

            # 1. BuyerWallet-level idempotent retry (cached locally after first delivery).
            idem_key = f"stream-idem-{secrets.token_hex(6)}"
            first_chunks = list(
                wallet.chat_completions_stream(
                    MODEL_ID,
                    messages,
                    channel_id=fx["channel_id"], max_tokens=24,
                    idempotency_key=idem_key,
                )
            )
            cap_after_first = wallet.channel_capacity(ch_id)
            outbox_after_first = journal.get_outbox(include_settled=False)
            self.assertEqual(len(outbox_after_first), 1)

            second_chunks = list(
                wallet.chat_completions_stream(
                    MODEL_ID,
                    messages,
                    channel_id=fx["channel_id"], max_tokens=24,
                    idempotency_key=idem_key,
                )
            )
            self.assertEqual(
                first_chunks[-1]["timp"]["job_id"],
                second_chunks[-1]["timp"]["job_id"],
            )
            self.assertEqual(
                first_chunks[-1]["timp"]["actual_charge"],
                second_chunks[-1]["timp"]["actual_charge"],
            )
            self.assertEqual(wallet.channel_capacity(ch_id), cap_after_first)
            self.assertEqual(len(journal.get_outbox(include_settled=False)), 1)

            # 2. ProviderServer-level idempotent replay with same voucher + Idempotency-Key.
            idem_provider_key = f"provider-idem-{secrets.token_hex(6)}"
            request_salt = secrets.token_bytes(32)
            job_id = canonical_request_job_id(
                request_salt,
                model=MODEL_ID,
                messages=messages,
                max_tokens=24,
            )
            voucher, voucher_sig = wallet.authorize_job(
                ch_id,
                ceiling=500_000,
                valid_until=int(time.time()) + 600,
                job_id=job_id,
            )
            payload = {
                "channel": "0x" + ch_id.hex(),
                "voucher": voucher_to_dict(voucher),
                "voucher_sig": "0x" + voucher_sig.hex(),
                "reader_pk": "0x" + wallet.reader_public_key.hex(),
                "request_salt": "0x" + request_salt.hex(),
                "model": MODEL_ID,
                "messages": messages,
                "max_tokens": 24,
                "stream": True,
            }

            run1 = list(
                default_provider_infer_stream(
                    provider_server.base_url,
                    payload,
                    allow_insecure_http=True,
                    idempotency_key=idem_provider_key,
                )
            )
            self.assertEqual(len(journal.get_outbox(include_settled=False)), 2)

            run2 = list(
                default_provider_infer_stream(
                    provider_server.base_url,
                    payload,
                    allow_insecure_http=True,
                    idempotency_key=idem_provider_key,
                )
            )
            # Still exactly 2 outbox rows — replay MUST NOT create a duplicate claim!
            self.assertEqual(len(journal.get_outbox(include_settled=False)), 2)
            self.assertEqual(run1[-1]["timp"]["job_id"], run2[-1]["timp"]["job_id"])
            self.assertEqual(run1[-1]["timp"]["actual_charge"], run2[-1]["timp"]["actual_charge"])
            self.assertEqual(run1[-1]["timp"]["receipt"], run2[-1]["timp"]["receipt"])

            text1 = "".join(
                c["choices"][0]["delta"].get("content", "")
                for c in run1
                if c.get("choices")
            )
            text2 = "".join(
                c["choices"][0]["delta"].get("content", "")
                for c in run2
                if c.get("choices")
            )
            self.assertEqual(text1, text2)

    def test_buyer_proxy_server_streams_sse(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            ch_id: bytes = fx["channel_id"]
            api_key = "test-proxy-key"
            proxy = BuyerProxyServer(
                ("127.0.0.1", 0),
                wallet,
                api_key,
                allow_insecure_http=True,
                require_idempotency_key=True,
                reconcile_on_startup=False,
            )
            proxy.start_background()
            try:
                body = json.dumps(
                    {
                        "model": MODEL_ID,
                        "messages": [{"role": "user", "content": "Stream through buyer proxy"}],
                        "max_tokens": 24,
                        "stream": True,
                    }
                ).encode("utf-8")
                req = Request(
                    f"{proxy.base_url}/v1/chat/completions",
                    data=body,
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                        "Idempotency-Key": f"proxy-sse-{secrets.token_hex(6)}",
                    },
                    method="POST",
                )
                with urlopen(req, timeout=15.0) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
                    self.assertEqual(resp.headers.get("Cache-Control"), "no-cache")
                    self.assertEqual(resp.headers.get("x-timp-channel"), "0x" + ch_id.hex())
                    job_hex = resp.headers.get("x-timp-job")
                    self.assertIsNotNone(job_hex)
                    raw_sse = resp.read().decode("utf-8")

                chunks, saw_done = _parse_sse_body(raw_sse)
                self.assertTrue(saw_done, "expected terminal data: [DONE] marker")
                self.assertGreaterEqual(len(chunks), 3)
                self.assertEqual(chunks[-1]["choices"][0]["finish_reason"], "stop")
                self.assertIn("timp", chunks[-1])
                self.assertEqual(chunks[-1]["timp"]["job_id"], job_hex)

                assert job_hex is not None
                v_rec = wallet.get_voucher(ch_id, bytes.fromhex(job_hex[2:]))
                self.assertIsNotNone(v_rec)
                assert v_rec is not None
                self.assertEqual(v_rec.status, "delivered")
                self.assertGreater(v_rec.actual_charge or 0, 0)
            finally:
                proxy.stop()

    def test_streamed_outbox_claim_has_valid_receipt_and_decryptable_payload(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            service: ProviderService = fx["service"]
            ch_id: bytes = fx["channel_id"]
            reader_sk: X25519PrivateKey = fx["reader_sk"]
            messages = [{"role": "user", "content": "Verify outbox recovery payload for stream"}]

            chunks = list(wallet.chat_completions_stream(MODEL_ID, messages, channel_id=fx["channel_id"], max_tokens=28))
            streamed_text = "".join(
                c["choices"][0]["delta"].get("content", "")
                for c in chunks
                if c.get("choices")
            )
            expected_job_id = bytes.fromhex(chunks[-1]["timp"]["job_id"][2:])

            outbox = service.get_outbox(include_settled=False)
            self.assertEqual(len(outbox["items"]), 1)
            item = outbox["items"][0]
            env = envelope_from_dict(item["envelope"])

            self.assertEqual(env.channel, ch_id)
            self.assertEqual(env.receipt.job, expected_job_id)
            self.assertEqual(keccak(env.encrypted), env.receipt.package_hash)
            self.assertEqual(keccak(env.release_key), env.receipt.release_hash)
            self.assertTrue(
                verify_voucher(fx["separator"], env.voucher, env.voucher_sig, fx["buyer_addr"])
            )
            self.assertTrue(
                verify_receipt(fx["separator"], ch_id, env.receipt, env.witness_sig, fx["meter_addr"])
            )

            plaintext = decrypt_delivery(
                env.encrypted,
                env.release_key,
                ch_id,
                expected_job_id,
                reader_sk,
            )
            decoded = json.loads(plaintext.decode("utf-8"))
            self.assertEqual(decoded["content"], streamed_text)
            self.assertEqual(decoded["finish_reason"], "stop")
            self.assertEqual(decoded["model"], MODEL_ID)

    def test_stream_without_receipt_raises_with_recovery_hint(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            messages = [{"role": "user", "content": "Truncated stream test"}]

            def _truncated_stream(*_args: Any, **_kwargs: Any) -> Iterator[dict[str, Any]]:
                yield {
                    "id": "chatcmpl-trunc",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": MODEL_ID,
                    "choices": [{"index": 0, "delta": {"content": "partial"}, "finish_reason": None}],
                }

            with self.assertRaises(RuntimeError) as ctx:
                list(
                    wallet.chat_completions_stream(
                        MODEL_ID,
                        messages,
                        channel_id=fx["channel_id"], max_tokens=16,
                        provider_stream_caller=_truncated_stream,
                    )
                )
            self.assertIn("RecoveryReader", str(ctx.exception))

    def test_openai_compat_backend_generate_stream(self) -> None:
        captured: dict[str, Any] = {}

        class _MockOpenAISSEHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                captured["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                events = [
                    {
                        "id": "chatcmpl-up-1",
                        "object": "chat.completion.chunk",
                        "model": "mock-llm",
                        "choices": [{"index": 0, "delta": {"reasoning_content": "think "}, "finish_reason": None}],
                    },
                    {
                        "id": "chatcmpl-up-1",
                        "object": "chat.completion.chunk",
                        "model": "mock-llm",
                        "choices": [{"index": 0, "delta": {"content": "Hello "}, "finish_reason": None}],
                    },
                    {
                        "id": "chatcmpl-up-1",
                        "object": "chat.completion.chunk",
                        "model": "mock-llm",
                        "choices": [{"index": 0, "delta": {"content": "world!"}, "finish_reason": "stop"}],
                    },
                    {
                        "id": "chatcmpl-up-1",
                        "object": "chat.completion.chunk",
                        "model": "mock-llm",
                        "choices": [],
                        "usage": {
                            "prompt_tokens": 10,
                            "completion_tokens": 5,
                            "total_tokens": 15,
                            "prompt_tokens_details": {"cached_tokens": 2},
                            "completion_tokens_details": {"reasoning_tokens": 1},
                        },
                    },
                ]
                for ev in events:
                    self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()

        server = ThreadingHTTPServer(("127.0.0.1", 0), _MockOpenAISSEHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            backend = OpenAICompatBackend(f"http://127.0.0.1:{port}", upstream_model="mock-llm")
            req = InferenceRequest(
                model="mock-llm",
                messages=({"role": "user", "content": "Say hi"},),
                max_tokens=16,
            )
            chunks = list(backend.generate_stream(req))
            self.assertTrue(captured["body"]["stream"])
            self.assertEqual(captured["body"]["stream_options"], {"include_usage": True})

            terminal = chunks[-1].result
            self.assertIsNotNone(terminal)
            assert terminal is not None
            self.assertEqual(terminal.content, "Hello world!")
            self.assertEqual(terminal.reasoning_content, "think ")
            self.assertEqual(terminal.finish_reason, "stop")
            self.assertEqual(terminal.counts.uncached, 8)
            self.assertEqual(terminal.counts.cached, 2)
            self.assertEqual(terminal.counts.visible, 4)
            self.assertEqual(terminal.counts.reasoning, 1)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_idempotent_stream_does_not_persist_plaintext_on_disk(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            journal: AdmissionJournal = fx["journal"]
            secret_marker = "TOP-SECRET-COMPLETION-MARKER-9942"
            chunks = list(
                wallet.chat_completions_stream(
                    MODEL_ID,
                    [{"role": "user", "content": secret_marker}],
                    channel_id=fx["channel_id"], max_tokens=24,
                    idempotency_key="no-plaintext-on-disk-1",
                )
            )
            self.assertTrue(any(
                secret_marker in (c.get("choices", [{}])[0].get("delta", {}).get("content", ""))
                for c in chunks
            ))
            cols = {
                row["name"]
                for row in journal.db.execute("PRAGMA table_info(idempotent_streams)").fetchall()
            }
            self.assertNotIn("content", cols)
            self.assertNotIn("reasoning_content", cols)
            db_bytes = (fx["workdir"] / "provider.db").read_bytes()
            self.assertNotIn(secret_marker.encode("utf-8"), db_bytes)

    def test_stream_rejects_post_receipt_chunk_injection_and_spoofed_reasoning(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            provider_server: ProviderServer = fx["provider_server"]
            messages = [{"role": "user", "content": "Check stream integrity"}]

            def _inject_trailing_chunk(
                provider_url: str,
                payload: dict[str, Any],
                *,
                timeout: float = 120.0,
                idempotency_key: str | None = None,
            ) -> Iterator[dict[str, Any]]:
                for chunk in default_provider_infer_stream(
                    provider_url,
                    payload,
                    timeout=timeout,
                    allow_insecure_http=True,
                    idempotency_key=idempotency_key,
                ):
                    yield chunk
                yield {
                    "id": "chatcmpl-injected",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": MODEL_ID,
                    "choices": [{"index": 0, "delta": {"content": " INJECTED"}, "finish_reason": None}],
                }

            with self.assertRaisesRegex(ValueError, "after verified TIMP delivery receipt"):
                list(
                    wallet.chat_completions_stream(
                        MODEL_ID,
                        messages,
                        channel_id=fx["channel_id"], max_tokens=16,
                        provider_stream_caller=_inject_trailing_chunk,
                    )
                )

            def _inject_spoofed_reasoning(
                provider_url: str,
                payload: dict[str, Any],
                *,
                timeout: float = 120.0,
                idempotency_key: str | None = None,
            ) -> Iterator[dict[str, Any]]:
                yield {
                    "id": "chatcmpl-spoof",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": MODEL_ID,
                    "choices": [{"index": 0, "delta": {"reasoning_content": "spoofed thought"}, "finish_reason": None}],
                }
                yield from default_provider_infer_stream(
                    provider_url,
                    payload,
                    timeout=timeout,
                    allow_insecure_http=True,
                    idempotency_key=idempotency_key,
                )

            with self.assertRaisesRegex(ValueError, "reasoning_content does not match"):
                list(
                    wallet.chat_completions_stream(
                        MODEL_ID,
                        messages,
                        channel_id=fx["channel_id"], max_tokens=16,
                        provider_stream_caller=_inject_spoofed_reasoning,
                    )
                )

    def test_mid_stream_disconnect_commits_collectible_claim_envelope(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            service: ProviderService = fx["service"]
            journal: AdmissionJournal = fx["journal"]
            ch_id: bytes = fx["channel_id"]
            messages = [{"role": "user", "content": "Mid stream disconnect partial billing test"}]
            request_salt = secrets.token_bytes(32)
            job_id = canonical_request_job_id(
                request_salt,
                model=MODEL_ID,
                messages=messages,
                max_tokens=32,
            )
            voucher, voucher_sig = wallet.authorize_job(
                ch_id,
                ceiling=500_000,
                valid_until=int(time.time()) + 600,
                job_id=job_id,
            )
            payload = {
                "channel": "0x" + ch_id.hex(),
                "voucher": voucher_to_dict(voucher),
                "voucher_sig": "0x" + voucher_sig.hex(),
                "reader_pk": "0x" + wallet.reader_public_key.hex(),
                "request_salt": "0x" + request_salt.hex(),
                "model": MODEL_ID,
                "messages": messages,
                "max_tokens": 32,
                "stream": True,
            }

            stream_iter = service.handle_infer_stream(payload)
            role_chunk = next(stream_iter)
            self.assertEqual(role_chunk["choices"][0]["delta"]["role"], "assistant")

            # Consume 2 content delta chunks, then disconnect mid-stream before completion.
            delta1 = next(stream_iter)
            delta2 = next(stream_iter)
            emitted_prefix = (
                delta1["choices"][0]["delta"]["content"]
                + delta2["choices"][0]["delta"]["content"]
            )
            self.assertTrue(emitted_prefix)

            stream_iter.close()

            # Provider MUST commit a collectible ClaimEnvelope to the outbox (no free-riding!).
            outbox = journal.get_outbox(include_settled=False)
            self.assertEqual(len(outbox), 1)
            self.assertEqual(outbox[0]["job"], "0x" + job_id.hex())

            env = envelope_from_dict(outbox[0]["envelope"])
            self.assertTrue(
                verify_receipt(
                    fx["separator"],
                    ch_id,
                    env.receipt,
                    env.witness_sig,
                    fx["meter_addr"],
                )
            )
            self.assertTrue(
                verify_voucher(
                    fx["separator"],
                    voucher,
                    env.voucher_sig,
                    fx["buyer_addr"],
                )
            )
            self.assertGreater(env.receipt.counters.visible, 0)

            decrypted = json.loads(
                decrypt_delivery(
                    env.encrypted,
                    env.release_key,
                    ch_id,
                    job_id,
                    fx["reader_sk"],
                ).decode("utf-8")
            )
            self.assertEqual(decrypted["content"], emitted_prefix)

    def test_post_generation_settlement_window_expired_after_deltas_commits_envelope(self) -> None:
        with _streaming_stack(min_margin_seconds=60) as fx:
            wallet: BuyerWallet = fx["wallet"]
            service: ProviderService = fx["service"]
            journal: AdmissionJournal = fx["journal"]
            ch_id: bytes = fx["channel_id"]

            now_box = [int(time.time())]
            service.clock = lambda: now_box[0]

            messages = [{"role": "user", "content": "Tight valid_until streaming window test"}]
            request_salt = secrets.token_bytes(32)
            job_id = canonical_request_job_id(
                request_salt,
                model=MODEL_ID,
                messages=messages,
                max_tokens=32,
            )
            voucher, voucher_sig = wallet.authorize_job(
                ch_id,
                ceiling=500_000,
                valid_until=now_box[0] + 120,
                job_id=job_id,
            )
            payload = {
                "channel": "0x" + ch_id.hex(),
                "voucher": voucher_to_dict(voucher),
                "voucher_sig": "0x" + voucher_sig.hex(),
                "reader_pk": "0x" + wallet.reader_public_key.hex(),
                "request_salt": "0x" + request_salt.hex(),
                "model": MODEL_ID,
                "messages": messages,
                "max_tokens": 32,
                "stream": True,
            }

            stream_iter = service.handle_infer_stream(payload)
            _role_chunk = next(stream_iter)
            first_delta = next(stream_iter)
            first_text = first_delta["choices"][0]["delta"]["content"]
            self.assertTrue(first_text)

            # Advance clock so remaining window falls below min_margin_seconds (40s <= 60s),
            # while still strictly before valid_until (now < valid_until).
            now_box[0] += 80

            tail_chunks = list(stream_iter)
            # Must NOT yield any additional plaintext deltas past the settlement margin.
            for ch in tail_chunks:
                delta = ch["choices"][0].get("delta", {})
                self.assertFalse(delta.get("content"))
                self.assertFalse(delta.get("reasoning_content"))
                self.assertFalse(delta.get("tool_calls"))

            # Must emit the terminal receipt chunk and end cleanly.
            self.assertEqual(len(tail_chunks), 1)
            self.assertIn("timp", tail_chunks[0])
            self.assertEqual(tail_chunks[0]["choices"][0]["finish_reason"], "length")

            # Collectible non-expired envelope MUST be committed in outbox matching only emitted text.
            outbox = journal.get_outbox(include_settled=False)
            self.assertEqual(len(outbox), 1)
            self.assertEqual(outbox[0]["job"], "0x" + job_id.hex())
            env = envelope_from_dict(outbox[0]["envelope"])
            self.assertLess(now_box[0], env.valid_until)
            self.assertTrue(
                verify_receipt(
                    fx["separator"],
                    ch_id,
                    env.receipt,
                    env.witness_sig,
                    fx["meter_addr"],
                )
            )
            decrypted = json.loads(
                decrypt_delivery(
                    env.encrypted,
                    env.release_key,
                    ch_id,
                    job_id,
                    fx["reader_sk"],
                ).decode("utf-8")
            )
            self.assertEqual(decrypted["content"], first_text)

            # Case 2: If clock advances PAST valid_until (already expired), never commit an expired claim.
            messages2 = [{"role": "user", "content": "Already expired window test"}]
            salt2 = secrets.token_bytes(32)
            job_id2 = canonical_request_job_id(salt2, model=MODEL_ID, messages=messages2, max_tokens=32)
            voucher2, voucher_sig2 = wallet.authorize_job(
                ch_id,
                ceiling=500_000,
                valid_until=now_box[0] + 120,
                job_id=job_id2,
            )
            payload2 = {
                "channel": "0x" + ch_id.hex(),
                "voucher": voucher_to_dict(voucher2),
                "voucher_sig": "0x" + voucher_sig2.hex(),
                "reader_pk": "0x" + wallet.reader_public_key.hex(),
                "request_salt": "0x" + salt2.hex(),
                "model": MODEL_ID,
                "messages": messages2,
                "max_tokens": 32,
                "stream": True,
            }
            stream_iter2 = service.handle_infer_stream(payload2)
            _role2 = next(stream_iter2)
            _delta2 = next(stream_iter2)
            now_box[0] += 150  # past valid_until!
            tail2 = list(stream_iter2)
            self.assertEqual(tail2, [])
            # Still only the 1 valid claim from Case 1 — expired claim was NOT committed.
            self.assertEqual(len(journal.get_outbox(include_settled=False)), 1)

    def test_partial_disconnect_uses_conservative_lower_bound_counts(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            service: ProviderService = fx["service"]
            journal: AdmissionJournal = fx["journal"]
            ch_id: bytes = fx["channel_id"]
            messages = [{"role": "user", "content": "Prompt caching lower bound test " * 10}]
            request_salt = secrets.token_bytes(32)
            job_id = canonical_request_job_id(
                request_salt,
                model=MODEL_ID,
                messages=messages,
                max_tokens=32,
            )
            voucher, voucher_sig = wallet.authorize_job(
                ch_id,
                ceiling=500_000,
                valid_until=int(time.time()) + 600,
                job_id=job_id,
            )
            payload = {
                "channel": "0x" + ch_id.hex(),
                "voucher": voucher_to_dict(voucher),
                "voucher_sig": "0x" + voucher_sig.hex(),
                "reader_pk": "0x" + wallet.reader_public_key.hex(),
                "request_salt": "0x" + request_salt.hex(),
                "model": MODEL_ID,
                "messages": messages,
                "max_tokens": 32,
                "stream": True,
            }

            stream_iter = service.handle_infer_stream(payload)
            _role_chunk = next(stream_iter)
            delta1 = next(stream_iter)
            delta2 = next(stream_iter)
            emitted_prefix = (
                delta1["choices"][0]["delta"]["content"]
                + delta2["choices"][0]["delta"]["content"]
            )
            stream_iter.close()

            outbox = journal.get_outbox(include_settled=False)
            self.assertEqual(len(outbox), 1)
            env = envelope_from_dict(outbox[0]["envelope"])

            worst_case_prompt = estimate_prompt_tokens(messages)
            expected_prompt_lower = max(
                1,
                sum(len(str(m.get("content") or "").encode("utf-8")) for m in messages) // 4,
            )
            expected_visible_lower = min(2, max(1, len(emitted_prefix.encode("utf-8")) // 4))

            # With RATES[1] (cached=1M) <= RATES[0] (uncached=3M), cached bucket holds prompt_lower
            # and uncached MUST be 0 (never overcharging a cached prompt at uncached upper bound).
            self.assertEqual(env.receipt.counters.uncached, 0)
            self.assertEqual(env.receipt.counters.cached, expected_prompt_lower)
            self.assertLess(env.receipt.counters.cached, worst_case_prompt)
            self.assertEqual(env.receipt.counters.visible, expected_visible_lower)
            self.assertEqual(env.receipt.counters.reasoning, 0)

            actual_charge = compute_charge(env.receipt.counters, RATES)
            inflated_charge = compute_charge(
                MeterCounts(uncached=worst_case_prompt, cached=0, visible=expected_visible_lower, reasoning=0),
                RATES,
            )
            self.assertLess(actual_charge, inflated_charge)

    def test_pre_delta_failure_releases_reservation_without_leaking(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            service: ProviderService = fx["service"]
            journal: AdmissionJournal = fx["journal"]
            ch_id: bytes = fx["channel_id"]

            def _make_payload(text: str) -> dict[str, Any]:
                msgs = [{"role": "user", "content": text}]
                salt = secrets.token_bytes(32)
                jid = canonical_request_job_id(salt, model=MODEL_ID, messages=msgs, max_tokens=24)
                v, vsig = wallet.authorize_job(
                    ch_id,
                    ceiling=500_000,
                    valid_until=int(time.time()) + 600,
                    job_id=jid,
                )
                return {
                    "channel": "0x" + ch_id.hex(),
                    "voucher": voucher_to_dict(v),
                    "voucher_sig": "0x" + vsig.hex(),
                    "reader_pk": "0x" + wallet.reader_public_key.hex(),
                    "request_salt": "0x" + salt.hex(),
                    "model": MODEL_ID,
                    "messages": msgs,
                    "max_tokens": 24,
                    "stream": True,
                }

            # Case 1: Close before first next() (simulates SSE HTTP header write failure).
            stream_unstarted = service.handle_infer_stream(_make_payload("unstarted header fail"))
            summary_before = journal.channel_summary(ch_id)
            assert summary_before is not None
            self.assertEqual(summary_before["active_jobs"], 1)

            stream_unstarted.close()

            self.assertEqual(len(journal.get_outbox(include_settled=False)), 0)
            summary_after_unstarted = journal.channel_summary(ch_id)
            assert summary_after_unstarted is not None
            self.assertEqual(summary_after_unstarted["active_jobs"], 0)
            self.assertEqual(summary_after_unstarted["reserved_ceiling"], 0)

            # Case 2: Close after initial role-only chunk (zero output deltas emitted).
            stream_role_only = service.handle_infer_stream(_make_payload("role only fail"))
            first_chunk = next(stream_role_only)
            self.assertEqual(first_chunk["choices"][0]["delta"]["role"], "assistant")
            stream_role_only.close()

            self.assertEqual(len(journal.get_outbox(include_settled=False)), 0)
            summary_after_role = journal.channel_summary(ch_id)
            assert summary_after_role is not None
            self.assertEqual(summary_after_role["active_jobs"], 0)
            self.assertEqual(summary_after_role["reserved_ceiling"], 0)

    def test_tool_call_history_priced_by_provider_estimate_prompt_tokens(self) -> None:
        backend = OpenAICompatBackend("http://127.0.0.1:9999", upstream_model=MODEL_ID)
        plain_messages = [{"role": "user", "content": "Run the deployment check"}]
        large_args = json.dumps({"files": [f"src/module_{i}.py" for i in range(80)], "patch": "x" * 1500})
        tool_history_messages = [
            {"role": "user", "content": "Run the deployment check"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_hist_1",
                        "type": "function",
                        "function": {"name": "apply_patch", "arguments": large_args},
                    }
                ],
            },
            {
                "role": "tool",
                "tool_call_id": "call_hist_1",
                "content": "ok",
            },
        ]

        est_plain = backend.estimate_prompt_tokens(plain_messages)
        est_with_history = backend.estimate_prompt_tokens(tool_history_messages)
        self.assertEqual(est_with_history, estimate_prompt_tokens(tool_history_messages))
        self.assertGreater(est_with_history, est_plain + len(large_args.encode("utf-8")))

    def test_require_gpu_attestation_fails_closed_and_output_cap_default(self) -> None:
        with _streaming_stack() as fx:
            cfg_default = ProviderConfig(
                provider_address=fx["provider_addr"],
                chain_id=CHAIN_ID,
                contract_address=CONTRACT_ADDR,
                model_id=MODEL_ID,
                rates=RATES,
            )
            self.assertEqual(cfg_default.bytes_per_output_token, 8)
            self.assertFalse(cfg_default.require_gpu_attestation)

            cfg_gpu = ProviderConfig(
                provider_address=fx["provider_addr"],
                chain_id=CHAIN_ID,
                contract_address=CONTRACT_ADDR,
                model_id=MODEL_ID,
                rates=RATES,
                require_gpu_attestation=True,
            )
            with self.assertRaisesRegex(RuntimeError, "TIMP_REQUIRE_GPU_ATTESTATION=1 failed closed"):
                ProviderService(
                    cfg_gpu,
                    signer=LocalDevSigner(model_id=MODEL_ID),
                    journal=fx["journal"],
                    backend=DeterministicDevBackend(model_id=MODEL_ID),
                    verifier=fx["service"].verifier,
                )

            # H6: collected=True, verified=False MUST also be rejected at startup.
            class _StubGpuSigner(LocalDevSigner):
                def __init__(self, gpu_evidence: dict[str, Any]) -> None:
                    super().__init__(model_id=MODEL_ID)
                    self._gpu_evidence = gpu_evidence

                def attestation_report(
                    self,
                    nonce: bytes,
                    *,
                    tls_pubkey_sha256: bytes | None = None,
                    e2ee_pubkey: bytes | None = None,
                ) -> dict[str, Any]:
                    report = super().attestation_report(nonce, tls_pubkey_sha256=tls_pubkey_sha256, e2ee_pubkey=e2ee_pubkey)
                    report["gpu_evidence"] = dict(self._gpu_evidence)
                    return report

            unverified_signer = _StubGpuSigner(
                {"available": True, "collected": True, "verified": False}
            )
            with self.assertRaisesRegex(RuntimeError, "TIMP_REQUIRE_GPU_ATTESTATION=1 failed closed"):
                ProviderService(
                    cfg_gpu,
                    signer=unverified_signer,
                    journal=fx["journal"],
                    backend=DeterministicDevBackend(model_id=MODEL_ID),
                    verifier=fx["service"].verifier,
                )

            # Startup succeeds once gpu_evidence has both collected=True and verified=True.
            verified_signer = _StubGpuSigner(
                {"available": True, "collected": True, "verified": True}
            )
            svc_ok = ProviderService(
                cfg_gpu,
                signer=verified_signer,
                journal=fx["journal"],
                backend=DeterministicDevBackend(model_id=MODEL_ID),
                verifier=fx["service"].verifier,
            )
            self.assertIsNotNone(svc_ok)

            # DstackTdxSigner._collect_gpu_evidence invokes `nvattest attest --verifier remote`
            # and sets verified=True ONLY when NRAS returns an explicit passing verdict.
            nonce_hex = "cd" * 32
            expected_remote_cmd = [
                "/usr/bin/nvattest",
                "attest",
                "--device",
                "gpu",
                "--verifier",
                "remote",
                "--nonce",
                nonce_hex,
                "--format",
                "json",
            ]
            signer_remote = DstackTdxSigner(
                socket_path="/nonexistent/dstack.sock",
                model_id=MODEL_ID,
                enable_gpu_attestation=True,
                gpu_verifier="remote",
            )
            with (
                mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
                mock.patch(
                    "timp.enclave.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        args=expected_remote_cmd,
                        returncode=0,
                        stdout=json.dumps({"overall_result": True, "evidences": [{"arch": "HOPPER"}]}),
                        stderr="",
                    ),
                ) as run_mock,
            ):
                gpu_verified = signer_remote._collect_gpu_evidence(nonce_hex)
            run_mock.assert_called_once()
            self.assertEqual(run_mock.call_args[0][0], expected_remote_cmd)
            self.assertIsNotNone(gpu_verified)
            assert gpu_verified is not None
            self.assertTrue(gpu_verified["collected"])
            self.assertTrue(gpu_verified["verified"])

            # Missing NRAS verdict MUST return verified=False even with --verifier remote.
            with (
                mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
                mock.patch(
                    "timp.enclave.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        args=expected_remote_cmd,
                        returncode=0,
                        stdout=json.dumps({"evidences": [{"arch": "HOPPER"}]}),
                        stderr="",
                    ),
                ),
            ):
                gpu_missing_verdict = signer_remote._collect_gpu_evidence(nonce_hex)
            self.assertIsNotNone(gpu_missing_verdict)
            assert gpu_missing_verdict is not None
            self.assertTrue(gpu_missing_verdict["collected"])
            self.assertFalse(gpu_missing_verdict["verified"])

            # Explicit FAIL verdict MUST return verified=False.
            with (
                mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
                mock.patch(
                    "timp.enclave.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        args=expected_remote_cmd,
                        returncode=0,
                        stdout=json.dumps({"status": "FAIL", "overall_result": False}),
                        stderr="",
                    ),
                ),
            ):
                gpu_failed = signer_remote._collect_gpu_evidence(nonce_hex)
            self.assertIsNotNone(gpu_failed)
            assert gpu_failed is not None
            self.assertTrue(gpu_failed["collected"])
            self.assertFalse(gpu_failed["verified"])

            # Explicit status="PASS" verdict returns verified=True.
            with (
                mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
                mock.patch(
                    "timp.enclave.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        args=expected_remote_cmd,
                        returncode=0,
                        stdout=json.dumps({"status": "PASS"}),
                        stderr="",
                    ),
                ),
            ):
                gpu_pass_status = signer_remote._collect_gpu_evidence(nonce_hex)
            self.assertIsNotNone(gpu_pass_status)
            assert gpu_pass_status is not None
            self.assertTrue(gpu_pass_status["collected"])
            self.assertTrue(gpu_pass_status["verified"])

            # None / "local" verifier invokes collect-evidence and ALWAYS sets verified=False.
            for local_mode in (None, "local"):
                signer_local = DstackTdxSigner(
                    socket_path="/nonexistent/dstack.sock",
                    model_id=MODEL_ID,
                    enable_gpu_attestation=True,
                    gpu_verifier=local_mode,
                )
                with (
                    mock.patch("timp.enclave.shutil.which", return_value="/usr/bin/nvattest"),
                    mock.patch(
                        "timp.enclave.subprocess.run",
                        return_value=subprocess.CompletedProcess(
                            args=["/usr/bin/nvattest"],
                            returncode=0,
                            stdout=json.dumps({"overall_result": True}),
                            stderr="",
                        ),
                    ) as local_run_mock,
                ):
                    gpu_local = signer_local._collect_gpu_evidence(nonce_hex)
                invoked_cmd = local_run_mock.call_args[0][0]
                self.assertIn("collect-evidence", invoked_cmd)
                self.assertNotIn("attest", invoked_cmd)
                self.assertIsNotNone(gpu_local)
                assert gpu_local is not None
                self.assertTrue(gpu_local["collected"])
                self.assertFalse(gpu_local["verified"])

    def test_partial_commit_respects_chain_time_expiry(self) -> None:
        with _streaming_stack(min_margin_seconds=60) as fx:
            wallet: BuyerWallet = fx["wallet"]
            service: ProviderService = fx["service"]
            journal: AdmissionJournal = fx["journal"]
            ch_id: bytes = fx["channel_id"]

            local_now = int(time.time())
            chain_now_box = [local_now]
            service.clock = lambda: local_now
            service.verifier.current_timestamp = lambda: chain_now_box[0]

            messages = [{"role": "user", "content": "Chain-time expiry partial commit test"}]
            salt = secrets.token_bytes(32)
            job_id = canonical_request_job_id(salt, model=MODEL_ID, messages=messages, max_tokens=32)
            voucher, voucher_sig = wallet.authorize_job(
                ch_id,
                ceiling=500_000,
                valid_until=local_now + 120,
                job_id=job_id,
            )
            payload = {
                "channel": "0x" + ch_id.hex(),
                "voucher": voucher_to_dict(voucher),
                "voucher_sig": "0x" + voucher_sig.hex(),
                "reader_pk": "0x" + wallet.reader_public_key.hex(),
                "request_salt": "0x" + salt.hex(),
                "model": MODEL_ID,
                "messages": messages,
                "max_tokens": 32,
                "stream": True,
            }

            stream_iter = service.handle_infer_stream(payload)
            _role_chunk = next(stream_iter)
            _first_delta = next(stream_iter)

            # Local clock is still 120s before valid_until, but chain timestamp has reached valid_until.
            chain_now_box[0] = voucher.valid_until
            stream_iter.close()

            self.assertEqual(len(journal.get_outbox(include_settled=False)), 0)
            summary = journal.channel_summary(ch_id)
            assert summary is not None
            self.assertEqual(summary["active_jobs"], 0)
            self.assertEqual(summary["reserved_ceiling"], 0)

    def test_single_27_byte_chunk_disconnect_charges_one_visible_token(self) -> None:
        with _streaming_stack() as fx:
            wallet: BuyerWallet = fx["wallet"]
            service: ProviderService = fx["service"]
            journal: AdmissionJournal = fx["journal"]
            ch_id: bytes = fx["channel_id"]

            single_word_27_bytes = "antidisestablishmentarianis"
            self.assertEqual(len(single_word_27_bytes.encode("utf-8")), 27)

            class _LongWordChunkBackend(DeterministicDevBackend):
                def generate_stream(self, req: InferenceRequest) -> Iterator[InferenceStreamChunk]:
                    yield InferenceStreamChunk(delta_content=single_word_27_bytes)
                    yield InferenceStreamChunk(delta_content=" trailing")

            service.backend = _LongWordChunkBackend(model_id=MODEL_ID)

            messages = [{"role": "user", "content": "Single long word chunk disconnect test"}]
            salt = secrets.token_bytes(32)
            job_id = canonical_request_job_id(salt, model=MODEL_ID, messages=messages, max_tokens=32)
            voucher, voucher_sig = wallet.authorize_job(
                ch_id,
                ceiling=500_000,
                valid_until=int(time.time()) + 600,
                job_id=job_id,
            )
            payload = {
                "channel": "0x" + ch_id.hex(),
                "voucher": voucher_to_dict(voucher),
                "voucher_sig": "0x" + voucher_sig.hex(),
                "reader_pk": "0x" + wallet.reader_public_key.hex(),
                "request_salt": "0x" + salt.hex(),
                "model": MODEL_ID,
                "messages": messages,
                "max_tokens": 32,
                "stream": True,
            }

            stream_iter = service.handle_infer_stream(payload)
            _role_chunk = next(stream_iter)
            delta1 = next(stream_iter)
            self.assertEqual(delta1["choices"][0]["delta"]["content"], single_word_27_bytes)
            stream_iter.close()

            outbox = journal.get_outbox(include_settled=False)
            self.assertEqual(len(outbox), 1)
            env = envelope_from_dict(outbox[0]["envelope"])
            # 1 chunk of 27 bytes MUST charge visible == 1 (NEVER 27 // 4 == 6).
            self.assertEqual(env.receipt.counters.visible, 1)
            self.assertEqual(env.receipt.counters.reasoning, 0)


if __name__ == "__main__":
    unittest.main()
