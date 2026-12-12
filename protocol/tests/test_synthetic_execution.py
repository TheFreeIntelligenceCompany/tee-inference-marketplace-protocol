"""Opt-in synthetic execution evidence through real provider admission and recovery."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import secrets
import time
from typing import Any, Iterator
from unittest import mock

import pytest
from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from timp.buyer import BuyerWallet
from timp.enclave import LocalDevSigner
from timp.execution_evidence import create_job_commitment, decode_execution_package, verify_execution_statement
from timp.model_manifest import derive_model_identity
from timp.provider import (
    AdmissionJournal,
    ChannelState,
    DeterministicDevBackend,
    ProviderConfig,
    ProviderError,
    ProviderService,
    StaticChannelVerifier,
)
from timp.settings import normalize_settings
from timp.synthetic_execution import SyntheticExecutionProfile
from timp.wire import (
    ChannelTerms,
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
def _synthetic_stack(tmp_path: Path) -> Iterator[dict[str, Any]]:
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
        max_output_tokens=128,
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
    model_id: bytes | None = None,
    runtime_id: bytes | None = None,
    settings_id: bytes | None = None,
) -> dict[str, Any]:
    model = MODEL_LABEL
    messages = [{"role": "user", "content": "Synthetic evidence integration prompt"}]
    request_salt = secrets.token_bytes(32)
    settings_payload = {"max_tokens": 24, "temperature": 0.25}
    settings = normalize_settings(settings_payload)
    private_job = canonical_request_job_id(
        request_salt,
        model=model,
        messages=messages,
        max_tokens=24,
        temperature=0.25,
    )
    profile: SyntheticExecutionProfile = fx["profile"]
    commitment = create_job_commitment(
        private_job,
        model_id=model_id or profile.model_id,
        runtime_id=runtime_id or profile.runtime_id,
        settings_id=settings_id or bytes.fromhex(settings.digest),
        policy_id=profile.policy_id,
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
                "policy_id": fx["profile"].policy_id,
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

        profile: SyntheticExecutionProfile = fx["profile"]
        wrong_commits = (
            {"model_id": keccak(text="wrong synthetic model")},
            {"runtime_id": keccak(text="wrong synthetic runtime")},
            {"settings_id": keccak(text="wrong normalized settings")},
        )
        for wrong in wrong_commits:
            with pytest.raises(ProviderError) as raised:
                service.handle_infer(_authorized_payload(fx, **wrong))
            assert raised.value.code == "request_binding_mismatch"
        assert len(generation_calls) == 1

        with pytest.raises(ProviderError) as stream_error:
            list(service.handle_infer_stream({}))
        assert stream_error.value.code == "synthetic_execution_stream_unsupported"
        assert len(generation_calls) == 1
