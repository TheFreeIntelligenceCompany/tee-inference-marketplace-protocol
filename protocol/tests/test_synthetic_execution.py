"""Opt-in synthetic execution evidence through real provider admission and recovery."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import secrets
import time
from typing import Any, Iterator

import pytest
from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from timp.buyer import BuyerWallet
from timp.enclave import LocalDevSigner
from timp.execution_evidence import (
    SignedExecutionStatement,
    create_job_commitment,
    decode_execution_package,
    encrypted_execution_package_size,
    verify_execution_statement,
)
from timp.model_manifest import derive_model_identity
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    DeterministicDevBackend,
    InferenceRequest,
    ProviderConfig,
    ProviderError,
    ProviderService,
    StaticChannelVerifier,
)
from timp.settings import normalize_settings
from timp.synthetic_execution import SyntheticExecutionProfile, synthetic_policy_id
from timp.wire import (
    ChannelTerms,
    MAX_PACKAGE,
    address_from_privkey,
    canonical_request_job_id,
    channel_id,
    decrypt_delivery,
    domain_separator,
    envelope_from_dict,
    verify_receipt,
    verify_voucher,
    voucher_to_dict,
)


CHAIN_ID = 31337
CONTRACT = "0x3333333333333333333333333333333333333333"
MODEL_LABEL = "dev-deterministic-v1"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)
_ROOT = Path(__file__).resolve().parents[2]
_MODEL_FILES = [
    {"path": "architecture.json", "role": "architecture"},
    {"path": "template.txt", "role": "chat-template"},
    {"path": "tokenizer.json", "role": "tokenizer"},
    {"path": "weights.dat", "role": "weights"},
]


def _model_id() -> bytes:
    manifest = derive_model_identity(
        _ROOT / "D" / "fixtures" / "model",
        revision="a" * 40,
        quantization="synthetic-int8",
        synthetic_files=_MODEL_FILES,
        synthetic=True,
    )
    return bytes.fromhex(manifest["model_id"].removeprefix("sha256:"))


@contextmanager
def _synthetic_stack(tmp_path: Path, *, max_output_tokens: int = 128) -> Iterator[dict[str, Any]]:
    buyer_sk = SigningKey()
    buyer_addr = address_from_privkey(buyer_sk)
    provider_sk = SigningKey()
    provider_addr = address_from_privkey(provider_sk)
    meter_sk = SigningKey()
    signer = LocalDevSigner(meter_sk, model_id=MODEL_LABEL)
    reader_sk = X25519PrivateKey.generate()
    execution_sk = SigningKey()
    profile = SyntheticExecutionProfile(
        model_id=_model_id(),
        runtime_id=keccak(text="synthetic-runtime-manifest-v1"),
        policy_id=keccak(text="synthetic-policy-v1"),
        generation=1,
        attestation_ref=keccak(text="synthetic-attestation-reference-v1"),
        execution_key=execution_sk,
    )

    now = int(time.time())
    deadline = now + 3600
    channel_salt = secrets.token_bytes(32)
    terms = ChannelTerms(
        provider=provider_addr,
        meter=signer.address,
        reader=bytes(reader_sk.public_key),
        deadline=deadline,
        rates=RATES,
    )
    channel = channel_id(CHAIN_ID, CONTRACT, buyer_addr, channel_salt, terms, 5_000_000)
    verifier = StaticChannelVerifier(
        {
            channel: ChannelState(
                channel=channel,
                buyer=buyer_addr,
                terms=terms,
                deposited=5_000_000,
                spent=0,
                closed=False,
                paid_job=False,
                chain_timestamp=now,
            )
        }
    )
    journal = AdmissionJournal(tmp_path / "provider.db")
    backend = DeterministicDevBackend(model_id=MODEL_LABEL, reasoning_ratio=0.2)
    config = ProviderConfig(
        provider_address=provider_addr,
        chain_id=CHAIN_ID,
        contract_address=CONTRACT,
        model_id=MODEL_LABEL,
        rates=RATES,
        min_margin_seconds=30,
        max_output_tokens=max_output_tokens,
        outbox_bearer_token="synthetic-test-token",
    )
    service = ProviderService(
        config,
        signer=signer,
        journal=journal,
        backend=backend,
        verifier=verifier,
        strict_settings=True,
        synthetic_execution=profile,
    )
    wallet = BuyerWallet(
        tmp_path / "buyer.db",
        buyer_sk,
        reader_private_key=reader_sk,
        allow_insecure_http=True,
    )
    wallet.register_channel(
        chain_id=CHAIN_ID,
        contract=CONTRACT,
        channel_id=channel,
        provider_url="http://127.0.0.1:1",
        provider_addr=provider_addr,
        meter_addr=signer.address,
        rates=RATES,
        deposit=5_000_000,
        deadline=deadline,
        model=MODEL_LABEL,
        salt=channel_salt,
    )
    try:
        yield {
            "buyer_addr": buyer_addr,
            "channel": channel,
            "deadline": deadline,
            "execution_sk": execution_sk,
            "journal": journal,
            "profile": profile,
            "reader_sk": reader_sk,
            "service": service,
            "signer": signer,
            "wallet": wallet,
        }
    finally:
        wallet.close()
        journal.close()


def _authorized_payload(
    fx: dict[str, Any],
    *,
    messages: list[dict[str, Any]] | None = None,
    max_tokens: int = 24,
    model_id: bytes | None = None,
    runtime_id: bytes | None = None,
    settings_id: bytes | None = None,
    generation: int | None = None,
    attestation_ref: bytes | None = None,
    execution_signer: str | None = None,
    tools: list[dict[str, Any]] | None = None,
    tool_choice: str | dict[str, Any] | None = None,
) -> dict[str, Any]:
    model = MODEL_LABEL
    messages = messages or [{"role": "user", "content": "Synthetic evidence integration prompt"}]
    request_salt = secrets.token_bytes(32)
    settings_payload = {"max_tokens": max_tokens, "temperature": 0.25}
    if tools is not None:
        settings_payload["tools"] = tools
    if tool_choice is not None:
        settings_payload["tool_choice"] = tool_choice
    settings = normalize_settings(settings_payload, tools=tools)
    private_job = canonical_request_job_id(
        request_salt,
        model=model,
        messages=messages,
        max_tokens=max_tokens,
        temperature=0.25,
        tools=tools,
        tool_choice=tool_choice,
    )
    profile: SyntheticExecutionProfile = fx["profile"]
    bound_policy = synthetic_policy_id(
        profile.policy_id,
        profile.generation if generation is None else generation,
        profile.attestation_ref if attestation_ref is None else attestation_ref,
        execution_signer or address_from_privkey(fx["execution_sk"]),
    )
    commitment = create_job_commitment(
        private_job,
        model_id=model_id or profile.model_id,
        runtime_id=runtime_id or profile.runtime_id,
        settings_id=settings_id or bytes.fromhex(settings.digest),
        policy_id=bound_policy,
    )
    voucher, signature = fx["wallet"].authorize_job(
        fx["channel"],
        ceiling=100_000,
        valid_until=fx["deadline"] - 10,
        job_id=commitment.job_id,
    )
    return {
        "channel": "0x" + fx["channel"].hex(),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": "0x" + signature.hex(),
        "reader_pk": "0x" + bytes(fx["reader_sk"].public_key).hex(),
        "request_salt": "0x" + request_salt.hex(),
        "model": model,
        "messages": messages,
        **settings_payload,
    }


def test_bound_synthetic_policy_changes_with_signer_generation_and_attestation_reference(tmp_path: Path) -> None:
    with _synthetic_stack(tmp_path) as fx:
        profile: SyntheticExecutionProfile = fx["profile"]
        signer = address_from_privkey(fx["execution_sk"])
        baseline = synthetic_policy_id(
            profile.policy_id,
            profile.generation,
            profile.attestation_ref,
            signer,
        )
        assert synthetic_policy_id(
            profile.policy_id,
            profile.generation,
            profile.attestation_ref,
            address_from_privkey(SigningKey()),
        ) != baseline
        assert synthetic_policy_id(
            profile.policy_id,
            profile.generation + 1,
            profile.attestation_ref,
            signer,
        ) != baseline
        assert synthetic_policy_id(
            profile.policy_id,
            profile.generation,
            keccak(text="rotated synthetic attestation reference"),
            signer,
        ) != baseline


def test_synthetic_execution_binds_before_generation_and_recovers_signed_outbox(tmp_path: Path) -> None:
    with _synthetic_stack(tmp_path) as fx:
        service: ProviderService = fx["service"]
        backend: DeterministicDevBackend = service.backend
        original_generate = backend.generate
        generation_calls: list[Any] = []

        def capture(request: Any) -> Any:
            result = original_generate(request)
            generation_calls.append(result)
            return result

        backend.generate = capture
        payload = _authorized_payload(fx)
        response = service.handle_infer(payload)
        assert len(generation_calls) == 1

        envelope = envelope_from_dict(response["envelope"])
        assert envelope.receipt.job == bytes.fromhex(payload["voucher"]["job"][2:])
        assert verify_voucher(
            service.separator,
            envelope.voucher,
            envelope.voucher_sig,
            fx["buyer_addr"],
        )
        assert verify_receipt(
            service.separator,
            envelope.channel,
            envelope.receipt,
            envelope.witness_sig,
            fx["signer"].address,
        )

        recovered = decrypt_delivery(
            envelope.encrypted,
            envelope.release_key,
            envelope.channel,
            envelope.receipt.job,
            fx["reader_sk"],
        )
        statement = decode_execution_package(recovered)
        result = verify_execution_statement(
            statement,
            approved_signer=address_from_privkey(fx["execution_sk"]),
            expected_context={
                "channel": fx["channel"],
                "job_id": envelope.receipt.job,
                "generation": fx["profile"].generation,
                "model_id": fx["profile"].model_id,
                "runtime_id": fx["profile"].runtime_id,
                "settings_id": bytes.fromhex(normalize_settings(payload).digest),
                "policy_id": fx["profile"].bound_policy_id,
                "attestation_ref": fx["profile"].attestation_ref,
            },
            receipt_usage=envelope.receipt.counters,
        )
        generated = generation_calls[0]
        assert result["status"] == "complete"
        assert result["model"] == generated.model
        assert result["content"] == generated.content
        assert result["finish_reason"] == generated.finish_reason
        assert result["usage"] == dict(
            zip(
                ("uncached", "cached", "visible", "reasoning"),
                generated.counts.as_tuple(),
                strict=True,
            )
        )
        if generated.reasoning_content is None:
            assert "reasoning_content" not in result
        else:
            assert result["reasoning_content"] == generated.reasoning_content
        if generated.tool_calls is None:
            assert "tool_calls" not in result
        else:
            assert result["tool_calls"] == generated.tool_calls

        outbox = fx["journal"].get_outbox(include_settled=False)
        assert len(outbox) == 1
        stored = envelope_from_dict(outbox[0]["envelope"])
        assert stored.receipt.package_hash == envelope.receipt.package_hash
        assert stored.encrypted == envelope.encrypted

        wrong_commits = (
            {"model_id": keccak(text="wrong synthetic model")},
            {"runtime_id": keccak(text="wrong synthetic runtime")},
            {"settings_id": keccak(text="wrong normalized settings")},
            {"execution_signer": address_from_privkey(SigningKey())},
            {"generation": fx["profile"].generation + 1},
            {"attestation_ref": keccak(text="wrong synthetic attestation reference")},
        )
        before_rejections = fx["journal"].channel_summary(fx["channel"])
        for wrong in wrong_commits:
            with pytest.raises(ProviderError) as raised:
                service.handle_infer(_authorized_payload(fx, **wrong))
            assert raised.value.code == "request_binding_mismatch"
        assert len(generation_calls) == 1
        after_rejections = fx["journal"].channel_summary(fx["channel"])
        assert before_rejections is not None and after_rejections is not None
        assert after_rejections["active_jobs"] == before_rejections["active_jobs"]
        assert after_rejections["reserved_ceiling"] == before_rejections["reserved_ceiling"]
        assert len(fx["journal"].get_outbox(include_settled=False)) == 1

        tool = [{"type": "function", "function": {"name": "lookup"}}]
        for tool_choice in (
            {"type": "function", "function": {"name": "lookup"}},
            "required",
        ):
            with pytest.raises(ProviderError) as tool_error:
                service.handle_infer(
                    _authorized_payload(fx, tools=tool, tool_choice=tool_choice)
                )
            assert tool_error.value.code == "synthetic_execution_tool_choice_unsupported"
        assert len(generation_calls) == 1
        final_summary = fx["journal"].channel_summary(fx["channel"])
        assert final_summary is not None
        assert final_summary["active_jobs"] == before_rejections["active_jobs"]
        assert final_summary["reserved_ceiling"] == before_rejections["reserved_ceiling"]
        assert len(fx["journal"].get_outbox(include_settled=False)) == 1

        with pytest.raises(ProviderError) as stream_error:
            list(service.handle_infer_stream({}))
        assert stream_error.value.code == "synthetic_execution_stream_unsupported"
        assert len(generation_calls) == 1


def test_oversized_synthetic_answer_rejects_before_generation_reservation_or_outbox(tmp_path: Path) -> None:
    with _synthetic_stack(tmp_path) as fx:
        service: ProviderService = fx["service"]
        backend: DeterministicDevBackend = service.backend
        generation_calls: list[Any] = []
        original_generate = backend.generate

        def capture(request: Any) -> Any:
            generation_calls.append(request)
            return original_generate(request)

        backend.generate = capture
        payload = _authorized_payload(
            fx,
            messages=[{"role": "user", "content": "x" * (MAX_PACKAGE * 2)}],
        )
        with pytest.raises(ProviderError) as raised:
            service.handle_infer(payload)
        assert raised.value.code == "package_size_out_of_bounds"
        assert generation_calls == []
        assert fx["journal"].channel_summary(fx["channel"]) is None
        assert fx["journal"].get_outbox(include_settled=False) == []


def test_synthetic_profile_accepts_affordable_configured_4096_token_limit(tmp_path: Path) -> None:
    with _synthetic_stack(tmp_path, max_output_tokens=4096) as fx:
        backend: DeterministicDevBackend = fx["service"].backend
        original_generate = backend.generate
        generated_limits: list[int] = []

        def capture(request: Any) -> Any:
            generated_limits.append(request.max_tokens)
            return original_generate(request)

        backend.generate = capture
        response = fx["service"].handle_infer(_authorized_payload(fx, max_tokens=4096))
        assert generated_limits == [4096]
        assert len(fx["journal"].get_outbox(include_settled=False)) == 1
        assert response["envelope"]["receipt"]["counters"]["visible"] > 0


def test_near_limit_escaped_utf8_synthetic_answer_is_accepted(tmp_path: Path) -> None:
    with _synthetic_stack(tmp_path) as fx:
        service: ProviderService = fx["service"]
        backend: DeterministicDevBackend = service.backend
        profile: SyntheticExecutionProfile = fx["profile"]
        settings_id = bytes.fromhex(normalize_settings({"max_tokens": 24, "temperature": 0.25}).digest)

        def estimate_package(repetitions: int) -> tuple[int, str]:
            content = '"\\é' * repetitions
            request = InferenceRequest(
                model=MODEL_LABEL,
                messages=({"role": "user", "content": content},),
                max_tokens=24,
            )
            rendered, finish_reason, _reasoning, _visible = backend.preview_output(request)
            placeholder = SignedExecutionStatement(
                channel=fx["channel"],
                job_id=bytes(32),
                generation=profile.generation,
                model_id=profile.model_id,
                runtime_id=profile.runtime_id,
                settings_id=settings_id,
                policy_id=profile.bound_policy_id,
                attestation_ref=profile.attestation_ref,
                result={
                    "status": "complete",
                    "model": MODEL_LABEL,
                    "content": rendered,
                    "finish_reason": finish_reason,
                    "usage": {key: (1 << 32) - 1 for key in ("uncached", "cached", "visible", "reasoning")},
                },
                signer=profile.execution_signer,
                signature=bytes(65),
            )
            return encrypted_execution_package_size(placeholder), rendered

        low, high = 0, MAX_PACKAGE
        while low < high:
            middle = (low + high + 1) // 2
            if estimate_package(middle)[0] <= MAX_PACKAGE:
                low = middle
            else:
                high = middle - 1
        estimated_size, rendered = estimate_package(low)
        assert MAX_PACKAGE - estimated_size < len('"\\é'.encode("utf-8")) * 2
        assert '"' in rendered and "\\" in rendered and "é" in rendered

        payload = _authorized_payload(
            fx,
            messages=[{"role": "user", "content": '"\\é' * low}],
        )
        response = service.handle_infer(payload)
        envelope = envelope_from_dict(response["envelope"])
        assert len(envelope.encrypted) <= MAX_PACKAGE
        assert len(envelope.encrypted) >= MAX_PACKAGE - 128
        assert len(fx["journal"].get_outbox(include_settled=False)) == 1
