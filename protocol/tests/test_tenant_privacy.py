"""Tenant isolation and encrypted persistence checks using synthetic markers only."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import secrets
import tempfile
import time
from typing import Any
import unittest

from coincurve import PrivateKey as SigningKey
from eth_utils import to_checksum_address
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as X25519PrivateKey

from timp.enclave import LocalDevSigner
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    DeterministicDevBackend,
    InferenceRequest,
    InferenceResult,
    InferenceStreamChunk,
    ProviderConfig,
    ProviderError,
    ProviderService,
    StaticChannelVerifier,
)
from timp.wire import (
    ChannelTerms,
    JobVoucher,
    address_from_privkey,
    canonical_request_job_id,
    channel_id,
    decrypt_delivery,
    domain_separator,
    envelope_from_dict,
    sign_voucher,
    voucher_to_dict,
)


CHAIN_ID = 31337
CONTRACT = "0x3333333333333333333333333333333333333333"
MODEL = "synthetic-tenant-isolation-v1"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)
SHARED_CACHE_SALT = "synthetic-shared-cache-salt"
SHARED_IDEMPOTENCY_KEY = "synthetic-shared-idempotency-key"


class _PrivacyBackend(DeterministicDevBackend):
    """Deterministic backend that emits per-tenant synthetic content markers."""

    def __init__(self, markers: Mapping[str, Mapping[str, str]]) -> None:
        super().__init__(model_id=MODEL)
        self.markers = dict(markers)
        self.requests: list[InferenceRequest] = []
        self.results: list[InferenceResult] = []

    def generate(self, request: InferenceRequest) -> InferenceResult:
        self.requests.append(request)
        if any("synthetic-failure-input" in str(message) for message in request.messages):
            raise ProviderError(503, "synthetic_backend_failure", "synthetic backend failure")

        # Exercise the deterministic prefix cache, then substitute unique synthetic
        # output fields so persistence and delivery can be checked independently.
        base_result = super().generate(request)
        marker_set = self.markers[request.tenant or ""]
        result = InferenceResult(
            content=marker_set["content"],
            counts=base_result.counts,
            finish_reason="tool_calls",
            model=MODEL,
            raw_usage=base_result.raw_usage,
            reasoning_content=marker_set["reasoning"],
            tool_calls=[
                {
                    "id": f"call-{request.tenant}",
                    "type": "function",
                    "function": {
                        "name": "synthetic_lookup",
                        "arguments": json.dumps({"marker": marker_set["tool"]}),
                    },
                }
            ],
        )
        self.results.append(result)
        return result

    def generate_stream(self, request: InferenceRequest) -> Iterator[InferenceStreamChunk]:
        result = self.generate(request)
        yield InferenceStreamChunk(delta_reasoning_content=result.reasoning_content)
        yield InferenceStreamChunk(delta_content=result.content)
        if result.tool_calls:
            yield InferenceStreamChunk(
                delta_tool_calls=[{"index": index, **call} for index, call in enumerate(result.tool_calls)]
            )
        yield InferenceStreamChunk(finish_reason=result.finish_reason, result=result)


@contextmanager
def _privacy_service(workdir: Path) -> Iterator[dict[str, Any]]:
    provider_sk = SigningKey()
    provider_address = address_from_privkey(provider_sk)
    meter_sk = SigningKey()
    signer = LocalDevSigner(meter_sk.secret, model_id=MODEL)
    now = int(time.time())
    deadline = now + 3600
    deposit = 5_000_000
    verifier = StaticChannelVerifier()
    buyers: dict[str, dict[str, Any]] = {}
    marker_sets = {
        "A": {
            "content": "synthetic-tenant-A-output",
            "reasoning": "synthetic-tenant-A-reasoning",
            "tool": "synthetic-tenant-A-tool-argument",
        },
        "B": {
            "content": "synthetic-tenant-B-output",
            "reasoning": "synthetic-tenant-B-reasoning",
            "tool": "synthetic-tenant-B-tool-argument",
        },
    }

    for name in ("A", "B"):
        buyer_sk = SigningKey()
        reader_sk = X25519PrivateKey.generate()
        buyer_address = address_from_privkey(buyer_sk)
        terms = ChannelTerms(
            provider=provider_address,
            meter=signer.address,
            reader=bytes(reader_sk.public_key),
            deadline=deadline,
            rates=RATES,
        )
        ch_id = channel_id(
            CHAIN_ID,
            CONTRACT,
            buyer_address,
            secrets.token_bytes(32),
            terms,
            deposit,
        )
        verifier.register(
            ChannelState(
                channel=ch_id,
                terms=terms,
                buyer=buyer_address,
                deposited=deposit,
                spent=0,
                closed=False,
                paid_job=False,
                chain_timestamp=now,
            )
        )
        buyers[name] = {
            "key": buyer_sk,
            "address": to_checksum_address(buyer_address),
            "reader": reader_sk,
            "channel": ch_id,
        }

    backend = _PrivacyBackend({buyer["address"]: marker_sets[name] for name, buyer in buyers.items()})
    config = ProviderConfig(
        provider_address=provider_address,
        chain_id=CHAIN_ID,
        contract_address=CONTRACT,
        model_id=MODEL,
        rates=RATES,
        min_margin_seconds=30,
        outbox_bearer_token="synthetic-outbox-token",
        cache_salt_secret=b"synthetic-cache-isolation-secret",
        prefix_caching_enabled=True,
    )
    journal_path = workdir / "provider.db"
    journal = AdmissionJournal(journal_path)
    service = ProviderService(
        config,
        signer=signer,
        journal=journal,
        backend=backend,
        verifier=verifier,
    )
    try:
        yield {
            "backend": backend,
            "buyers": buyers,
            "config": config,
            "journal_path": journal_path,
            "journal": journal,
            "marker_sets": marker_sets,
            "service": service,
            "separator": domain_separator(CHAIN_ID, CONTRACT),
            "verifier": verifier,
            "workdir": workdir,
        }
    finally:
        journal.close()


def _make_payload(fx: Mapping[str, Any], buyer_name: str, prompt_marker: str) -> dict[str, Any]:
    buyer = fx["buyers"][buyer_name]
    messages = [
        {"role": "system", "content": "synthetic-overlapping-prefix"},
        {"role": "user", "content": prompt_marker},
    ]
    tools = [
        {
            "type": "function",
            "function": {
                "name": "synthetic_lookup",
                "parameters": {"type": "object", "properties": {"marker": {"type": "string"}}},
            },
        }
    ]
    request_salt = secrets.token_bytes(32)
    job = canonical_request_job_id(
        request_salt,
        model=MODEL,
        messages=messages,
        max_tokens=64,
        cache_salt=SHARED_CACHE_SALT,
        tools=tools,
        tool_choice="auto",
        parallel_tool_calls=True,
    )
    voucher = JobVoucher(
        channel=buyer["channel"],
        job=job,
        ceiling=500_000,
        valid_until=int(time.time()) + 600,
    )
    signature = sign_voucher(buyer["key"], fx["separator"], voucher)
    return {
        "channel": "0x" + buyer["channel"].hex(),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": "0x" + signature.hex(),
        "reader_pk": "0x" + bytes(buyer["reader"].public_key).hex(),
        "request_salt": "0x" + request_salt.hex(),
        "model": MODEL,
        "messages": messages,
        "max_tokens": 64,
        "cache_salt": SHARED_CACHE_SALT,
        "tools": tools,
        "tool_choice": "auto",
        "parallel_tool_calls": True,
    }


def _stream_markers(chunks: list[dict[str, Any]]) -> str:
    return json.dumps(chunks, sort_keys=True)


class TenantPrivacyTests(unittest.TestCase):
    def test_shared_cache_and_idempotency_inputs_do_not_cross_tenant_or_persist_plaintext(self) -> None:
        diagnostic_outputs: list[str] = []
        marker_strings = [
            "synthetic-overlapping-prefix",
            SHARED_CACHE_SALT,
            "synthetic-tenant-A-input",
            "synthetic-tenant-A-followup-input",
            "synthetic-tenant-B-input",
            "synthetic-tenant-A-output",
            "synthetic-tenant-B-output",
            "synthetic-tenant-A-reasoning",
            "synthetic-tenant-B-reasoning",
            "synthetic-tenant-A-tool-argument",
            "synthetic-tenant-B-tool-argument",
            "synthetic-failure-input",
        ]

        with tempfile.TemporaryDirectory(prefix="timp-tenant-privacy-") as temp_dir:
            workdir = Path(temp_dir)
            with _privacy_service(workdir) as fx:
                service = fx["service"]
                backend = fx["backend"]
                buyer_a = fx["buyers"]["A"]
                buyer_b = fx["buyers"]["B"]
                payload_a = _make_payload(fx, "A", "synthetic-tenant-A-input")
                payload_b = _make_payload(fx, "B", "synthetic-tenant-B-input")

                chunks_a = list(
                    service.handle_infer_stream(payload_a, idempotency_key=SHARED_IDEMPOTENCY_KEY)
                )
                chunks_b = list(
                    service.handle_infer_stream(payload_b, idempotency_key=SHARED_IDEMPOTENCY_KEY)
                )
                followup_a = _make_payload(fx, "A", "synthetic-tenant-A-followup-input")
                list(service.handle_infer_stream(followup_a, idempotency_key="synthetic-tenant-A-followup"))
                self.assertEqual(len(backend.requests), 3)
                self.assertEqual(backend.requests[0].model, backend.requests[1].model)
                self.assertEqual(payload_a["cache_salt"], payload_b["cache_salt"])
                self.assertTrue(backend.requests[0].cache_salt)
                self.assertNotEqual(backend.requests[0].cache_salt, backend.requests[1].cache_salt)
                self.assertNotEqual(backend.requests[0].tenant, backend.requests[1].tenant)
                self.assertEqual(backend.requests[0].messages[0], backend.requests[1].messages[0])
                self.assertEqual(backend.results[1].counts.cached, 0)
                self.assertGreater(backend.results[2].counts.cached, 0)

                output_a = _stream_markers(chunks_a)
                output_b = _stream_markers(chunks_b)
                self.assertIn("synthetic-tenant-A-output", output_a)
                self.assertIn("synthetic-tenant-A-reasoning", output_a)
                self.assertIn("synthetic-tenant-A-tool-argument", output_a)
                self.assertNotIn("synthetic-tenant-B-output", output_a)
                self.assertNotIn("synthetic-tenant-B-reasoning", output_a)
                self.assertNotIn("synthetic-tenant-B-tool-argument", output_a)
                self.assertIn("synthetic-tenant-B-output", output_b)
                self.assertIn("synthetic-tenant-B-reasoning", output_b)
                self.assertIn("synthetic-tenant-B-tool-argument", output_b)
                self.assertNotIn("synthetic-tenant-A-output", output_b)
                self.assertNotIn("synthetic-tenant-A-reasoning", output_b)
                self.assertNotIn("synthetic-tenant-A-tool-argument", output_b)

                replay_a = list(
                    service.handle_infer_stream(payload_a, idempotency_key=SHARED_IDEMPOTENCY_KEY)
                )
                replay_b = list(
                    service.handle_infer_stream(payload_b, idempotency_key=SHARED_IDEMPOTENCY_KEY)
                )
                self.assertIn("synthetic-tenant-A-output", _stream_markers(replay_a))
                self.assertNotIn("synthetic-tenant-B-output", _stream_markers(replay_a))
                self.assertIn("synthetic-tenant-B-output", _stream_markers(replay_b))
                self.assertNotIn("synthetic-tenant-A-output", _stream_markers(replay_b))
                self.assertEqual(len(backend.requests), 3)

                failure_payload = _make_payload(fx, "A", "synthetic-failure-input")
                captured_stdout = io.StringIO()
                captured_stderr = io.StringIO()
                with redirect_stdout(captured_stdout), redirect_stderr(captured_stderr):
                    with self.assertRaises(ProviderError) as failed:
                        service.handle_infer(failure_payload)
                diagnostic_outputs.extend(
                    [str(failed.exception), captured_stdout.getvalue(), captured_stderr.getvalue()]
                )
                self.assertEqual(failed.exception.code, "synthetic_backend_failure")

                outbox_before_reopen = fx["journal"].get_outbox(limit=10)
                self.assertEqual(len(outbox_before_reopen), 3)
                for row in outbox_before_reopen:
                    keeper_visible = json.dumps(row, sort_keys=True)
                    for marker in marker_strings:
                        self.assertNotIn(marker, keeper_visible)

                disk_bytes_before_reopen = b"".join(
                    path.read_bytes()
                    for path in workdir.rglob("*")
                    if path.is_file()
                )
                for marker in marker_strings:
                    self.assertNotIn(marker.encode("utf-8"), disk_bytes_before_reopen)

                fx["journal"].close()
                reopened = AdmissionJournal(fx["journal_path"])
                try:
                    recovered_rows = reopened.get_outbox(limit=10)
                    self.assertEqual(len(recovered_rows), 3)
                    by_job = {row["job"]: row for row in recovered_rows}
                    recovered_a = envelope_from_dict(by_job[payload_a["voucher"]["job"]]["envelope"])
                    recovered_b = envelope_from_dict(by_job[payload_b["voucher"]["job"]]["envelope"])

                    plaintext_a = decrypt_delivery(
                        recovered_a.encrypted,
                        recovered_a.release_key,
                        buyer_a["channel"],
                        recovered_a.receipt.job,
                        buyer_a["reader"],
                    )
                    plaintext_b = decrypt_delivery(
                        recovered_b.encrypted,
                        recovered_b.release_key,
                        buyer_b["channel"],
                        recovered_b.receipt.job,
                        buyer_b["reader"],
                    )
                    decoded_a = json.loads(plaintext_a)
                    decoded_b = json.loads(plaintext_b)
                    self.assertIn("synthetic-tenant-A-output", decoded_a["content"])
                    self.assertIn("synthetic-tenant-A-reasoning", decoded_a["reasoning_content"])
                    self.assertIn("synthetic-tenant-A-tool-argument", decoded_a["tool_calls"][0]["function"]["arguments"])
                    self.assertIn("synthetic-tenant-B-output", decoded_b["content"])
                    self.assertIn("synthetic-tenant-B-reasoning", decoded_b["reasoning_content"])
                    self.assertIn("synthetic-tenant-B-tool-argument", decoded_b["tool_calls"][0]["function"]["arguments"])

                    with self.assertRaises(CryptoError):
                        decrypt_delivery(
                            recovered_b.encrypted,
                            recovered_b.release_key,
                            buyer_b["channel"],
                            recovered_b.receipt.job,
                            buyer_a["reader"],
                        )
                    with self.assertRaises(CryptoError):
                        decrypt_delivery(
                            recovered_a.encrypted,
                            recovered_a.release_key,
                            buyer_a["channel"],
                            recovered_a.receipt.job,
                            buyer_b["reader"],
                        )

                    disk_bytes_after_reopen = b"".join(
                        path.read_bytes()
                        for path in workdir.rglob("*")
                        if path.is_file()
                    )
                    for marker in marker_strings:
                        self.assertNotIn(marker.encode("utf-8"), disk_bytes_after_reopen)
                finally:
                    reopened.close()

        diagnostic_text = "\n".join(diagnostic_outputs)
        for marker in marker_strings:
            self.assertNotIn(marker, diagnostic_text)


if __name__ == "__main__":
    unittest.main()
