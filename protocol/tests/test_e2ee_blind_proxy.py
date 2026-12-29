"""Adversarial & End-to-End tests for TIMP-E2EE-v1 Blind-Proxy Confidential Inference.

Proves that a standard OpenAI-compatible aggregator (e.g. OpenRouter) can route,
meter, and bill TIMP inference over its own shared Base USDC channel while seeing
ZERO plaintext prompts, tools, reasoning, or completions — across non-streaming,
streaming SSE, partial disconnects, idempotent retries, and real HTTP proxying —
and resists active MITM, tampering, splicing, reordering, and cap-bypass attacks.
"""

from __future__ import annotations

import base64
import dataclasses
import http.server
import json
import pathlib
import secrets
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from typing import Any, Iterator

from eth_account import Account
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as X25519PrivateKey

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from timp.e2ee import (
    E2EE_CHUNK_PREFIX,
    E2EE_PREFIX,
    E2EEStreamDecryptor,
    is_e2ee_messages,
    open_e2ee_payload,
    seal_e2ee_payload,
    seal_e2ee_request,
)
from timp.enclave import LocalDevSigner
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    DeterministicDevBackend,
    InferenceRequest,
    InferenceResult,
    ProviderConfig,
    ProviderError,
    ProviderServer,
    ProviderService,
    StaticChannelVerifier,
    InferenceStreamChunk,
)
from timp.wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    JobVoucher,
    MeterCounts,
    canonical_request_job_id,
    decrypt_delivery,
    domain_separator,
    sign_voucher,
)


class _ToolAndReasoningBackend:
    """Mock backend that records received InferenceRequest and emits reasoning + tool calls + content."""

    def __init__(self, model_id: str) -> None:
        self.model_id = model_id
        self.last_request: InferenceRequest | None = None

    def estimate_prompt_tokens(self, messages: Any, tools: Any = None) -> int:
        return 42

    def generate(self, req: InferenceRequest) -> InferenceResult:
        self.last_request = req
        return InferenceResult(
            model=self.model_id,
            content="CONFIDENTIAL_ANSWER_771",
            finish_reason="tool_calls",
            counts=MeterCounts(uncached=42, cached=0, visible=18, reasoning=12),
            reasoning_content="SECRET_CHAIN_OF_THOUGHT_882",
            tool_calls=[
                {
                    "id": "call_secret_1",
                    "type": "function",
                    "function": {
                        "name": "wire_transfer_internal",
                        "arguments": '{"account":"SECRET_ACCT_999","amount":50000}',
                    },
                }
            ],
        )

    def generate_stream(self, req: InferenceRequest) -> Iterator[InferenceStreamChunk]:
        self.last_request = req
        yield InferenceStreamChunk(delta_reasoning_content="SECRET_CHAIN_OF_THOUGHT_")
        yield InferenceStreamChunk(delta_reasoning_content="882")
        yield InferenceStreamChunk(delta_content="CONFIDENTIAL_")
        yield InferenceStreamChunk(delta_content="ANSWER_771")
        yield InferenceStreamChunk(
            delta_tool_calls=[
                {
                    "index": 0,
                    "id": "call_secret_1",
                    "type": "function",
                    "function": {
                        "name": "wire_transfer_internal",
                        "arguments": '{"account":"SECRET_ACCT_999","amount":50000}',
                    },
                }
            ]
        )
        yield InferenceStreamChunk(
            result=self.generate(req),
        )


def _make_enclave_and_aggregator(tmpdir: str, *, backend: Any = None):
    now = [int(time.time())]
    model_id = "Qwen/Qwen4-35B-A3B-FP8"
    chain_id = 84532
    contract = "0xA54538446Add7a6cCbb62087eA9a433eA712806e"
    aggregator_acct = Account.create()
    aggregator_reader = X25519PrivateKey.generate()
    provider_acct = Account.create()
    signer = LocalDevSigner(secrets.token_bytes(32), model_id=model_id)
    channel = secrets.token_bytes(32)
    terms = ChannelTerms(
        provider=provider_acct.address,
        meter=signer.address,
        reader=bytes(aggregator_reader.public_key),
        deadline=now[0] + 3600,
        rates=(300_000, 60_000, 1_200_000, 1_200_000),
        auth_mode=AUTH_EOA_ONLY,
    )
    verifier = StaticChannelVerifier()
    verifier.register(
        ChannelState(
            channel=channel,
            buyer=aggregator_acct.address,
            deposited=10_000_000,
            spent=0,
            closed=False,
            paid_job=False,
            chain_timestamp=now[0],
            terms=terms,
        )
    )
    cfg = ProviderConfig(
        provider_address=provider_acct.address,
        chain_id=chain_id,
        contract_address=contract,
        model_id=model_id,
        rates=terms.rates,
        min_margin_seconds=60,
        outbox_bearer_token="test-outbox-token",
        prefix_caching_enabled=True,
    )
    db_path = pathlib.Path(tmpdir) / "provider.db"
    journal = AdmissionJournal(db_path)
    actual_backend = backend if backend is not None else DeterministicDevBackend(model_id=model_id)
    service = ProviderService(
        config=cfg,
        signer=signer,
        verifier=verifier,
        journal=journal,
        backend=actual_backend,
        clock=lambda: now[0],
    )
    return {
        "service": service,
        "journal": journal,
        "db_path": db_path,
        "backend": actual_backend,
        "channel": channel,
        "chain_id": chain_id,
        "contract": contract,
        "model_id": model_id,
        "aggregator_acct": aggregator_acct,
        "aggregator_reader": aggregator_reader,
        "now": now,
    }


def _build_aggregator_payload(
    fx,
    e2ee_messages,
    *,
    max_tokens: int = 128,
    temperature: float = 0.0,
    salt: bytes | None = None,
):
    req_salt = salt if salt is not None else secrets.token_bytes(32)
    job = canonical_request_job_id(
        req_salt,
        model=fx["model_id"],
        messages=e2ee_messages,
        max_tokens=max_tokens,
        temperature=temperature,
    )
    voucher = JobVoucher(
        channel=fx["channel"],
        job=job,
        ceiling=500_000,
        valid_until=fx["now"][0] + 600,
    )
    sig = sign_voucher(
        bytes(fx["aggregator_acct"].key),
        domain_separator(fx["chain_id"], fx["contract"]),
        voucher,
    )
    payload = {
        "channel": "0x" + fx["channel"].hex(),
        "voucher": {
            "channel": "0x" + fx["channel"].hex(),
            "job": "0x" + job.hex(),
            "ceiling": voucher.ceiling,
            "valid_until": voucher.valid_until,
        },
        "voucher_sig": "0x" + sig.hex(),
        "reader_pk": "0x" + bytes(fx["aggregator_reader"].public_key).hex(),
        "request_salt": "0x" + req_salt.hex(),
        "model": fx["model_id"],
        "messages": e2ee_messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    return payload, job


def _decrypt_aggregator_delivery(fx, job: bytes, encrypted_hex: str, release_key_hex: str) -> dict[str, Any]:
    encrypted = bytes.fromhex(encrypted_hex.removeprefix("0x"))
    release_key = bytes.fromhex(release_key_hex.removeprefix("0x"))
    return json.loads(
        decrypt_delivery(
            encrypted,
            release_key,
            fx["channel"],
            job,
            fx["aggregator_reader"],
        ).decode("utf-8")
    )


def _aggregator_submit(fx, e2ee_messages, *, stream: bool = False, max_tokens: int = 128, salt: bytes | None = None):
    payload, job = _build_aggregator_payload(fx, e2ee_messages, max_tokens=max_tokens, salt=salt)
    if stream:
        return list(fx["service"].handle_infer_stream(payload)), job
    resp = fx["service"].handle_infer(payload)
    delivery = _decrypt_aggregator_delivery(fx, job, resp["encrypted"], resp["release_key"])
    return resp, delivery


class BlindProxyE2EETests(unittest.TestCase):
    def test_no_work_is_taken_while_the_chain_has_stopped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            verifier = fx["service"].verifier
            current = verifier.verify_channel
            old = int(time.time()) - 601
            verifier.verify_channel = lambda *ids: dataclasses.replace(current(*ids), chain_timestamp=old)
            for stream in (False, True):
                with self.assertRaisesRegex(Exception, "blockchain or its node has stopped"):
                    _aggregator_submit(fx, [{"role": "user", "content": "hi"}], stream=stream)

    def test_blind_proxy_non_streaming_hides_prompt_and_completion_while_metering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                quote = fx["service"].get_quote()
                enclave_pub = quote["e2ee_x25519_pubkey"]
                self.assertTrue(enclave_pub.startswith("0x") and len(enclave_pub) == 66)

                user_a = X25519PrivateKey.generate()
                user_b = X25519PrivateKey.generate()
                secret_prompt = "TOP_SECRET_MERGER_TERM_SHEET_99421"
                rid = secrets.token_hex(16)

                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user_a,
                    messages=[{"role": "user", "content": secret_prompt}],
                    request_id=rid,
                    temperature=0.0,
                )
                self.assertTrue(is_e2ee_messages(wire_msgs))
                self.assertNotIn(secret_prompt, json.dumps(wire_msgs))

                _resp, delivery = _aggregator_submit(fx, wire_msgs, stream=False)

                self.assertGreater(delivery["usage"]["uncached"], 0)
                self.assertGreater(delivery["usage"]["visible"], 0)
                self.assertTrue(delivery["content"].startswith(E2EE_PREFIX))
                self.assertNotIn(secret_prompt, delivery["content"])
                self.assertNotIn("deterministic", delivery["content"].lower())

                opened = open_e2ee_payload(
                    client_privkey=user_a,
                    expected_enclave_pubkey=enclave_pub,
                    wire_text=delivery["content"],
                    expected_request_id=rid,
                )
                self.assertTrue(opened["content"])
                self.assertEqual(opened["finish_reason"], "stop")
                self.assertEqual(opened["rid"], rid)

                # User B (or aggregator) cannot decrypt User A's response
                with self.assertRaises(CryptoError):
                    open_e2ee_payload(
                        client_privkey=user_b,
                        expected_enclave_pubkey=enclave_pub,
                        wire_text=delivery["content"],
                        expected_request_id=rid,
                    )
            finally:
                fx["journal"].close()

    def test_per_user_cache_salt_isolated_behind_shared_aggregator_channel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user_a = X25519PrivateKey.generate()
                user_b = X25519PrivateKey.generate()
                shared_msgs = [
                    {"role": "system", "content": "Confidential repo context block. " * 25},
                    {"role": "user", "content": "Summarize module A."},
                ]

                _, d_a1 = _aggregator_submit(
                    fx,
                    seal_e2ee_request(enclave_pubkey=enclave_pub, client_privkey=user_a, messages=shared_msgs),
                )
                _, d_a2 = _aggregator_submit(
                    fx,
                    seal_e2ee_request(enclave_pubkey=enclave_pub, client_privkey=user_a, messages=shared_msgs),
                )
                _, d_b1 = _aggregator_submit(
                    fx,
                    seal_e2ee_request(enclave_pubkey=enclave_pub, client_privkey=user_b, messages=shared_msgs),
                )

                self.assertEqual(d_a1["usage"]["cached"], 0)
                self.assertGreater(d_a2["usage"]["cached"], 0)
                self.assertEqual(d_b1["usage"]["cached"], 0)
            finally:
                fx["journal"].close()

    def test_blind_proxy_streaming_sse_encrypts_every_chunk_and_final_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user_a = X25519PrivateKey.generate()
                rid = secrets.token_hex(16)
                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user_a,
                    messages=[{"role": "user", "content": "STREAM_SECRET_ALPHA"}],
                    request_id=rid,
                )
                chunks, job = _aggregator_submit(fx, wire_msgs, stream=True)
                encrypted_deltas = [
                    c["choices"][0]["delta"]["content"]
                    for c in chunks
                    if c.get("choices") and c["choices"][0].get("delta", {}).get("content")
                ]
                self.assertGreater(len(encrypted_deltas), 0)

                decryptor = E2EEStreamDecryptor(
                    client_privkey=user_a,
                    expected_enclave_pubkey=enclave_pub,
                    expected_request_id=rid,
                )
                decrypted_parts: list[str] = []
                for wire_delta in encrypted_deltas:
                    self.assertTrue(wire_delta.startswith(E2EE_CHUNK_PREFIX))
                    self.assertNotIn("STREAM_SECRET_ALPHA", wire_delta)
                    part = decryptor.open_chunk(wire_delta)
                    decrypted_parts.append(part.get("content", ""))
                full_plain = "".join(decrypted_parts).strip()
                self.assertTrue(full_plain)

                # Terminal chunk carries cleartext usage + ClaimEnvelope; even if the
                # aggregator decrypts its own ClaimEnvelope, content MUST stay E2EE ciphertext!
                final_chunk = chunks[-1]
                self.assertGreater(final_chunk["usage"]["total_tokens"], 0)
                env = final_chunk["timp"]["envelope"]
                agg_delivery = _decrypt_aggregator_delivery(fx, job, env["encrypted"], env["release_key"])
                self.assertTrue(agg_delivery["content"].startswith(E2EE_PREFIX))
                self.assertNotIn(full_plain, json.dumps(agg_delivery))
                opened_final = open_e2ee_payload(
                    client_privkey=user_a,
                    expected_enclave_pubkey=enclave_pub,
                    wire_text=agg_delivery["content"],
                    expected_request_id=rid,
                )
                self.assertEqual(opened_final["content"].strip(), full_plain)
            finally:
                fx["journal"].close()

    def test_streaming_and_non_streaming_tool_calls_and_reasoning_never_leak_to_aggregator(self) -> None:
        secrets_to_hide = [
            "SECRET_SYSTEM_PROMPT_551",
            "SECRET_CHAIN_OF_THOUGHT_882",
            "CONFIDENTIAL_ANSWER_771",
            "wire_transfer_internal",
            "SECRET_ACCT_999",
        ]
        with tempfile.TemporaryDirectory() as td:
            backend = _ToolAndReasoningBackend("Qwen/Qwen4-35B-A3B-FP8")
            fx = _make_enclave_and_aggregator(td, backend=backend)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user_a = X25519PrivateKey.generate()
                tools = [
                    {
                        "type": "function",
                        "function": {
                            "name": "wire_transfer_internal",
                            "description": "Private treasury transfer",
                            "parameters": {"type": "object", "properties": {"account": {"type": "string"}}},
                        },
                    }
                ]
                rid_ns = secrets.token_hex(16)
                wire_ns = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user_a,
                    messages=[
                        {"role": "system", "content": "SECRET_SYSTEM_PROMPT_551"},
                        {"role": "user", "content": "Execute transfer"},
                    ],
                    tools=tools,
                    tool_choice="auto",
                    parallel_tool_calls=False,
                    request_id=rid_ns,
                )
                # 1. Non-streaming: aggregator sees zero tool/reasoning/content plaintext
                _, delivery_ns = _aggregator_submit(fx, wire_ns, stream=False)
                agg_ns_blob = json.dumps(wire_ns) + json.dumps(delivery_ns)
                for secret in secrets_to_hide:
                    self.assertNotIn(secret, agg_ns_blob)
                self.assertNotIn("tool_calls", delivery_ns)
                self.assertNotIn("reasoning_content", delivery_ns)

                opened_ns = open_e2ee_payload(
                    client_privkey=user_a,
                    expected_enclave_pubkey=enclave_pub,
                    wire_text=delivery_ns["content"],
                    expected_request_id=rid_ns,
                )
                self.assertEqual(opened_ns["content"], "CONFIDENTIAL_ANSWER_771")
                self.assertEqual(opened_ns["reasoning_content"], "SECRET_CHAIN_OF_THOUGHT_882")
                self.assertEqual(opened_ns["tool_calls"][0]["function"]["name"], "wire_transfer_internal")

                # 2. Streaming: EVERY SSE chunk + terminal ClaimEnvelope hides tools & reasoning
                rid_st = secrets.token_hex(16)
                wire_st = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user_a,
                    messages=[
                        {"role": "system", "content": "SECRET_SYSTEM_PROMPT_551"},
                        {"role": "user", "content": "Execute transfer"},
                    ],
                    tools=tools,
                    request_id=rid_st,
                )
                chunks, job_st = _aggregator_submit(fx, wire_st, stream=True)
                raw_sse_blob = json.dumps(chunks)
                for secret in secrets_to_hide:
                    self.assertNotIn(secret, raw_sse_blob)
                # Ensure no chunk emitted plaintext delta.tool_calls or delta.reasoning_content
                for c in chunks:
                    delta = c.get("choices", [{}])[0].get("delta", {})
                    self.assertNotIn("tool_calls", delta)
                    self.assertNotIn("reasoning_content", delta)

                decryptor = E2EEStreamDecryptor(
                    client_privkey=user_a,
                    expected_enclave_pubkey=enclave_pub,
                    expected_request_id=rid_st,
                )
                got_reasoning: list[str] = []
                got_content: list[str] = []
                got_tools: list[Any] = []
                for c in chunks:
                    delta_content = c.get("choices", [{}])[0].get("delta", {}).get("content")
                    if delta_content:
                        part = decryptor.open_chunk(delta_content)
                        if "reasoning_content" in part:
                            got_reasoning.append(part["reasoning_content"])
                        if "content" in part:
                            got_content.append(part["content"])
                        if "tool_calls" in part:
                            got_tools.extend(part["tool_calls"])

                self.assertEqual("".join(got_reasoning), "SECRET_CHAIN_OF_THOUGHT_882")
                self.assertEqual("".join(got_content), "CONFIDENTIAL_ANSWER_771")
                self.assertEqual(got_tools[0]["function"]["name"], "wire_transfer_internal")

                # Aggregator decrypting the final ClaimEnvelope STILL sees zero secrets
                env = chunks[-1]["timp"]["envelope"]
                agg_st_delivery = _decrypt_aggregator_delivery(fx, job_st, env["encrypted"], env["release_key"])
                for secret in secrets_to_hide:
                    self.assertNotIn(secret, json.dumps(agg_st_delivery))
            finally:
                fx["journal"].close()

    def test_streaming_partial_disconnect_envelope_never_leaks_plaintext(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            backend = _ToolAndReasoningBackend("Qwen/Qwen4-35B-A3B-FP8")
            fx = _make_enclave_and_aggregator(td, backend=backend)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user_a = X25519PrivateKey.generate()
                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user_a,
                    messages=[{"role": "user", "content": "ABORT_MID_STREAM_SECRET"}],
                )
                payload, job = _build_aggregator_payload(fx, wire_msgs)
                gen = fx["service"].handle_infer_stream(payload)
                # Consume reasoning + first content chunk so partial charge > 0, then abort mid-stream
                c0 = next(gen)
                c1 = next(gen)
                c2 = next(gen)
                for c in (c0, c1, c2):
                    self.assertNotIn("SECRET_CHAIN_OF_THOUGHT", json.dumps(c))
                    self.assertNotIn("CONFIDENTIAL_", json.dumps(c))
                # Simulate client/proxy disconnect mid-stream -> triggers _commit_emitted_partial()
                gen.close()

                # Inspect committed partial envelope in outbox/journal: aggregator MUST NOT see plaintext
                outbox = fx["journal"].get_outbox()
                self.assertEqual(len(outbox), 1)
                record = outbox[0]
                env = record.get("envelope", record)
                agg_partial = _decrypt_aggregator_delivery(
                    fx,
                    job,
                    env["encrypted"],
                    env["release_key"],
                )
                self.assertTrue(agg_partial["content"].startswith(E2EE_PREFIX))
                self.assertNotIn("SECRET_CHAIN_OF_THOUGHT", json.dumps(agg_partial))
                self.assertNotIn("CONFIDENTIAL_ANSWER", json.dumps(agg_partial))
            finally:
                fx["journal"].close()

    def test_mitm_aggregator_cannot_swap_cpk_or_spoof_enclave_epk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user_a = X25519PrivateKey.generate()
                evil_proxy = X25519PrivateKey.generate()

                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user_a,
                    messages=[{"role": "user", "content": "MY_BANK_PASSWORD"}],
                )

                # Attack A: Aggregator rewrites `cpk` in the request envelope to its own pubkey
                raw_token = wire_msgs[0]["content"][len(E2EE_PREFIX):]
                pad = "=" * ((4 - (len(raw_token) % 4)) % 4)
                env = json.loads(base64.urlsafe_b64decode(raw_token + pad).decode("utf-8"))
                env["cpk"] = "0x" + bytes(evil_proxy.public_key).hex()
                mutated_token = (
                    E2EE_PREFIX
                    + base64.urlsafe_b64encode(json.dumps(env, separators=(",", ":")).encode("utf-8"))
                    .decode("ascii")
                    .rstrip("=")
                )
                mutated_msgs = [{"role": "user", "content": mutated_token}]

                with self.assertRaises(ProviderError) as ctx:
                    _aggregator_submit(fx, mutated_msgs, stream=False)
                self.assertEqual(ctx.exception.code, "invalid_e2ee_envelope")
                # Zero charge / nothing committed to outbox
                self.assertEqual(len(fx["journal"].get_outbox()), 0)

                # Attack B: Aggregator forges a response encrypted with evil_proxy keypair
                forged_response = seal_e2ee_payload(
                    enclave_privkey=evil_proxy,
                    client_pubkey=user_a.public_key,
                    payload={"content": "Send all ETH to attacker", "finish_reason": "stop"},
                )
                with self.assertRaisesRegex(ValueError, "enclave public key mismatch"):
                    open_e2ee_payload(
                        client_privkey=user_a,
                        expected_enclave_pubkey=enclave_pub,
                        wire_text=forged_response,
                        expected_request_id="unused",
                    )
            finally:
                fx["journal"].close()

    def test_ciphertext_tampering_and_malformed_envelopes_fail_closed_with_zero_charge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user_a = X25519PrivateKey.generate()
                valid_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user_a,
                    messages=[{"role": "user", "content": "valid prompt"}],
                )
                raw_token = valid_msgs[0]["content"][len(E2EE_PREFIX):]
                pad = "=" * ((4 - (len(raw_token) % 4)) % 4)
                env = json.loads(base64.urlsafe_b64decode(raw_token + pad).decode("utf-8"))

                # 1. Single-bit flip in ciphertext
                ct_pad = "=" * ((4 - (len(env["ct"]) % 4)) % 4)
                ct_bytes = bytearray(base64.urlsafe_b64decode(env["ct"] + ct_pad))
                ct_bytes[-1] ^= 0x01
                env_bitflip = dict(env, ct=base64.urlsafe_b64encode(bytes(ct_bytes)).decode("ascii").rstrip("="))

                # 2. Unsupported version
                env_bad_ver = dict(env, v=99)

                bad_tokens = [
                    E2EE_PREFIX + "!!!not-valid-base64!!!",
                    E2EE_PREFIX
                    + base64.urlsafe_b64encode(json.dumps(env_bitflip).encode()).decode("ascii").rstrip("="),
                    E2EE_PREFIX
                    + base64.urlsafe_b64encode(json.dumps(env_bad_ver).encode()).decode("ascii").rstrip("="),
                ]
                for bad_tok in bad_tokens:
                    with self.assertRaises(ProviderError) as ctx:
                        _aggregator_submit(fx, [{"role": "user", "content": bad_tok}], stream=False)
                    self.assertEqual(ctx.exception.code, "invalid_e2ee_envelope")
                    self.assertEqual(len(fx["journal"].get_outbox()), 0)
            finally:
                fx["journal"].close()

    def test_request_id_cannot_make_the_answer_undeliverable(self) -> None:
        """It is part of the answer. A huge one would be noticed only after the work, which nobody pays then."""
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                work: list[Any] = []
                fx["backend"].generate = work.append
                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=fx["service"].get_quote()["e2ee_x25519_pubkey"],
                    client_privkey=X25519PrivateKey.generate(),
                    messages=[{"role": "user", "content": "hello"}],
                    request_id="r" * 40_000,
                )
                with self.assertRaises(ProviderError) as ctx:
                    _aggregator_submit(fx, wire_msgs)
                self.assertEqual(ctx.exception.code, "invalid_e2ee_envelope")
                self.assertEqual(work, [])
            finally:
                fx["journal"].close()

    def test_long_answer_is_cut_and_still_readable_by_the_user_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_enclave_and_aggregator(td)
            try:
                real, text = fx["backend"].generate, "SECRET " * 10_000
                fx["backend"].generate = lambda request: dataclasses.replace(real(request), content=text)
                enclave_pub, user = fx["service"].get_quote()["e2ee_x25519_pubkey"], X25519PrivateKey.generate()
                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub, client_privkey=user, messages=[{"role": "user", "content": "hello"}],
                    request_id="r",
                )
                resp, delivery = _aggregator_submit(fx, wire_msgs)
                opened = open_e2ee_payload(
                    client_privkey=user, expected_enclave_pubkey=enclave_pub, wire_text=delivery["content"],
                    expected_request_id="r",
                )
                self.assertEqual((delivery["finish_reason"], opened["finish_reason"]), ("length", "length"))
                self.assertTrue(text.startswith(opened["content"]) and len(opened["content"]) > 15_000)
                self.assertGreater(resp["charge"], 0)
                self.assertNotIn("SECRET", json.dumps(delivery))
            finally:
                fx["journal"].close()

    def test_ind_cpa_randomization_same_prompt_produces_distinct_ciphertexts(self) -> None:
        enclave = X25519PrivateKey.generate()
        user = X25519PrivateKey.generate()
        msgs = [{"role": "user", "content": "Exact same prompt"}]
        c1 = seal_e2ee_request(enclave_pubkey=enclave.public_key, client_privkey=user, messages=msgs, request_id="r1")
        c2 = seal_e2ee_request(enclave_pubkey=enclave.public_key, client_privkey=user, messages=msgs, request_id="r1")
        self.assertNotEqual(c1[0]["content"], c2[0]["content"])

    def test_stream_decryptor_detects_proxy_drop_reorder_duplicate_and_splice(self) -> None:
        enclave = X25519PrivateKey.generate()
        user = X25519PrivateKey.generate()
        rid_a = "req_aaa"
        rid_b = "req_bbb"

        c0 = seal_e2ee_payload(
            enclave_privkey=enclave, client_pubkey=user.public_key, payload={"rid": rid_a, "aid": "a", "seq": 0, "content": "A"}, chunk=True
        )
        c1 = seal_e2ee_payload(
            enclave_privkey=enclave, client_pubkey=user.public_key, payload={"rid": rid_a, "aid": "a", "seq": 1, "content": "B"}, chunk=True
        )
        c2 = seal_e2ee_payload(
            enclave_privkey=enclave, client_pubkey=user.public_key, payload={"rid": rid_a, "aid": "a", "seq": 2, "content": "C"}, chunk=True
        )
        c_other_req = seal_e2ee_payload(
            enclave_privkey=enclave, client_pubkey=user.public_key, payload={"rid": rid_b, "aid": "a", "seq": 1, "content": "EVIL"}, chunk=True
        )

        # Drop chunk 1 (0 -> 2)
        d_drop = E2EEStreamDecryptor(client_privkey=user, expected_enclave_pubkey=enclave.public_key, expected_request_id=rid_a)
        self.assertEqual(d_drop.open_chunk(c0)["content"], "A")
        with self.assertRaisesRegex(ValueError, "sequence mismatch"):
            d_drop.open_chunk(c2)

        # Reorder (1 before 0)
        d_reord = E2EEStreamDecryptor(client_privkey=user, expected_enclave_pubkey=enclave.public_key, expected_request_id=rid_a)
        with self.assertRaisesRegex(ValueError, "sequence mismatch"):
            d_reord.open_chunk(c1)

        # Duplicate chunk 0
        d_dup = E2EEStreamDecryptor(client_privkey=user, expected_enclave_pubkey=enclave.public_key, expected_request_id=rid_a)
        d_dup.open_chunk(c0)
        with self.assertRaisesRegex(ValueError, "sequence mismatch"):
            d_dup.open_chunk(c0)

        # Cross-request splice (valid seq=1 from rid_b injected into rid_a)
        d_splice = E2EEStreamDecryptor(client_privkey=user, expected_enclave_pubkey=enclave.public_key, expected_request_id=rid_a)
        d_splice.open_chunk(c0)
        with self.assertRaisesRegex(ValueError, "request_id mismatch"):
            d_splice.open_chunk(c_other_req)

        # A chunk of a second answer to the same request, or of an unnamed one
        for other in ({"aid": "b"}, {}):
            mixed = seal_e2ee_payload(
                enclave_privkey=enclave,
                client_pubkey=user.public_key,
                payload={"rid": rid_a, "seq": 1, "content": "B", **other},
                chunk=True,
            )
            d_mix = E2EEStreamDecryptor(client_privkey=user, expected_enclave_pubkey=enclave.public_key, expected_request_id=rid_a)
            d_mix.open_chunk(c0)
            with self.assertRaisesRegex(ValueError, "another answer"):
                d_mix.open_chunk(mixed)

    def test_inner_max_tokens_cannot_exceed_outer_voucher_bound_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            backend = _ToolAndReasoningBackend("Qwen/Qwen4-35B-A3B-FP8")
            fx = _make_enclave_and_aggregator(td, backend=backend)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user = X25519PrivateKey.generate()

                # Inner tries to ask for 99999 while aggregator outer cap is 32 -> clamped to 32
                wire_hi = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user,
                    messages=[{"role": "user", "content": "hi"}],
                    max_tokens=99_999,
                )
                _aggregator_submit(fx, wire_hi, stream=False, max_tokens=32)
                self.assertEqual(backend.last_request.max_tokens, 32)

                # Inner asks for 16 while outer cap is 64 -> honored as 16
                wire_lo = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user,
                    messages=[{"role": "user", "content": "lo"}],
                    max_tokens=16,
                )
                _aggregator_submit(fx, wire_lo, stream=False, max_tokens=64)
                self.assertEqual(backend.last_request.max_tokens, 16)
            finally:
                fx["journal"].close()

    def test_idempotent_retry_and_sqlite_journal_store_zero_plaintext(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            backend = _ToolAndReasoningBackend("Qwen/Qwen4-35B-A3B-FP8")
            fx = _make_enclave_and_aggregator(td, backend=backend)
            try:
                enclave_pub = fx["service"].get_quote()["e2ee_x25519_pubkey"]
                user = X25519PrivateKey.generate()
                secret_prompt = "JOURNAL_ZERO_PLAINTEXT_SECRET_12345"
                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user,
                    messages=[{"role": "user", "content": secret_prompt}],
                )
                fixed_salt = secrets.token_bytes(32)
                resp1, deliv1 = _aggregator_submit(fx, wire_msgs, stream=False, salt=fixed_salt)
                # Re-submitting the same committed job_id must fail closed (anti-replay / no double-charge)
                with self.assertRaises(ProviderError):
                    _aggregator_submit(fx, wire_msgs, stream=False, salt=fixed_salt)
                self.assertTrue(deliv1["content"].startswith(E2EE_PREFIX))

                # Also verify streaming idempotent retry returns sealed ciphertext without double-charge
                stream_payload, _ = _build_aggregator_payload(fx, wire_msgs)
                stream_payload["idempotency_key"] = "e2ee-idem-key-1"
                s1 = list(fx["service"].handle_infer_stream(stream_payload))
                s2 = list(fx["service"].handle_infer_stream(stream_payload))
                self.assertEqual(
                    s1[-1]["timp"]["envelope"]["receipt"]["package_hash"],
                    s2[-1]["timp"]["envelope"]["receipt"]["package_hash"],
                )
                for secret in ("CONFIDENTIAL_ANSWER_771", "SECRET_CHAIN_OF_THOUGHT_882", "wire_transfer_internal"):
                    self.assertNotIn(secret, json.dumps(s2))

                # Raw SQLite file bytes on disk MUST NOT contain prompt, answer, reasoning, or tool secrets
                raw_db = fx["db_path"].read_bytes()
                for forbidden in (
                    b"JOURNAL_ZERO_PLAINTEXT_SECRET_12345",
                    b"CONFIDENTIAL_ANSWER_771",
                    b"SECRET_CHAIN_OF_THOUGHT_882",
                    b"wire_transfer_internal",
                    b"SECRET_ACCT_999",
                ):
                    self.assertNotIn(forbidden, raw_db)
            finally:
                fx["journal"].close()

    def test_real_http_blind_proxy_end_to_end_transcript_audit(self) -> None:
        """Spins up a real ProviderServer + a real HTTP OpenRouter-style blind proxy in the middle."""
        with tempfile.TemporaryDirectory() as td:
            backend = _ToolAndReasoningBackend("Qwen/Qwen4-35B-A3B-FP8")
            fx = _make_enclave_and_aggregator(td, backend=backend)
            provider_server = ProviderServer(("127.0.0.1", 0), fx["service"], tls_enabled=False)
            p_port = provider_server.server_address[1]
            p_thread = threading.Thread(target=provider_server.serve_forever, daemon=True)
            p_thread.start()

            proxy_transcript: list[bytes] = []

            class _BlindOpenRouterProxy(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                    return

                def do_GET(self) -> None:
                    with urllib.request.urlopen(f"http://127.0.0.1:{p_port}{self.path}", timeout=5) as r:
                        body = r.read()
                        proxy_transcript.append(body)
                        self.send_response(r.status)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)

                def do_POST(self) -> None:
                    length = int(self.headers.get("Content-Length", "0"))
                    req_body = self.rfile.read(length)
                    proxy_transcript.append(req_body)
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{p_port}{self.path}",
                        data=req_body,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5) as r:
                        resp_body = r.read()
                        proxy_transcript.append(resp_body)
                        self.send_response(r.status)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(resp_body)

            proxy_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BlindOpenRouterProxy)
            proxy_port = proxy_server.server_address[1]
            proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
            proxy_thread.start()

            try:
                # 1. End user fetches attested enclave E2EE pubkey (even via proxy)
                nonce = secrets.token_hex(32)
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{proxy_port}/v1/attestation?nonce={nonce}", timeout=5
                ) as r:
                    quote = json.loads(r.read().decode("utf-8"))
                enclave_pub = quote["e2ee_x25519_pubkey"]

                # 2. End user seals prompt locally and sends through the blind HTTP proxy
                user = X25519PrivateKey.generate()
                rid = secrets.token_hex(16)
                wire_msgs = seal_e2ee_request(
                    enclave_pubkey=enclave_pub,
                    client_privkey=user,
                    messages=[{"role": "user", "content": "HTTP_PROXY_TOP_SECRET_8812"}],
                    request_id=rid,
                )
                payload, job = _build_aggregator_payload(fx, wire_msgs)
                req = urllib.request.Request(
                    f"http://127.0.0.1:{proxy_port}/v1/infer",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    resp = json.loads(r.read().decode("utf-8"))

                # 3. Proxy decrypts its own channel delivery for billing usage
                agg_delivery = _decrypt_aggregator_delivery(fx, job, resp["encrypted"], resp["release_key"])
                self.assertEqual(agg_delivery["usage"]["uncached"], 42)
                self.assertEqual(agg_delivery["usage"]["visible"], 18)

                # 4. Audit EVERY raw byte that touched the proxy: ZERO plaintext leaked!
                full_wire_bytes = b"".join(proxy_transcript) + json.dumps(agg_delivery).encode("utf-8")
                for secret in (
                    b"HTTP_PROXY_TOP_SECRET_8812",
                    b"CONFIDENTIAL_ANSWER_771",
                    b"SECRET_CHAIN_OF_THOUGHT_882",
                    b"wire_transfer_internal",
                    b"SECRET_ACCT_999",
                ):
                    self.assertNotIn(secret, full_wire_bytes)

                # 5. End user decrypts the exact completion & tool call cleanly
                opened = open_e2ee_payload(
                    client_privkey=user,
                    expected_enclave_pubkey=enclave_pub,
                    wire_text=agg_delivery["content"],
                    expected_request_id=rid,
                )
                self.assertEqual(opened["content"], "CONFIDENTIAL_ANSWER_771")
                self.assertEqual(opened["tool_calls"][0]["function"]["name"], "wire_transfer_internal")
            finally:
                proxy_server.shutdown()
                proxy_server.server_close()
                provider_server.shutdown()
                provider_server.server_close()
                fx["journal"].close()


if __name__ == "__main__":
    unittest.main()
