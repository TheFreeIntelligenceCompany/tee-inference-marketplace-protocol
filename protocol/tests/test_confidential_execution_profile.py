"""Focused tests for ConfidentialExecutionProfile with MeterSigner and ProviderService."""

from __future__ import annotations

import pytest
from coincurve import PrivateKey

from timp.enclave import LocalDevSigner
from timp.execution_evidence import (
    ConfidentialExecutionProfile,
    decode_execution_package,
    verify_execution_statement,
)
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
from timp.wire import (
    AUTH_EOA_ONLY,
    ChannelTerms,
    MeterCounts,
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
from timp.execution_evidence import create_job_commitment
from nacl.public import PrivateKey as X25519PrivateKey


def test_confidential_execution_profile_signs_and_verifies_with_meter_signer() -> None:
    signer = LocalDevSigner(bytes.fromhex("11" * 32), model_id="Qwen/Qwen2.5-7B-Instruct")
    model_id = bytes.fromhex("4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7")
    runtime_id = bytes.fromhex("22" * 32)
    policy_id = bytes.fromhex("33" * 32)
    attestation_ref = bytes.fromhex("44" * 32)
    channel = bytes.fromhex("55" * 32)
    job_id = bytes.fromhex("66" * 32)
    settings_id = bytes.fromhex("77" * 32)

    profile = ConfidentialExecutionProfile(
        model_id=model_id,
        runtime_id=runtime_id,
        policy_id=policy_id,
        generation=1,
        attestation_ref=attestation_ref,
        signer=signer,
    )
    assert profile.execution_signer == signer.address

    result = {
        "status": "complete",
        "model": "Qwen/Qwen2.5-7B-Instruct",
        "content": "hello confidential world",
        "finish_reason": "stop",
        "usage": {"uncached": 10, "cached": 0, "visible": 5, "reasoning": 0},
    }
    encoded = profile.encode_result(
        channel=channel,
        job_id=job_id,
        settings_id=settings_id,
        result=result,
    )
    statement = decode_execution_package(encoded)
    verified = verify_execution_statement(
        statement,
        expected_context={
            "channel": channel,
            "job_id": job_id,
            "generation": 1,
            "model_id": model_id,
            "runtime_id": runtime_id,
            "settings_id": settings_id,
            "policy_id": policy_id,
            "attestation_ref": attestation_ref,
        },
        approved_signer=signer.address,
        receipt_usage=MeterCounts(10, 0, 5, 0),
    )
    assert verified["content"] == "hello confidential world"


def test_provider_service_with_confidential_execution_profile_on_base_sepolia(tmp_path) -> None:
    buyer_key = PrivateKey(bytes.fromhex("aa" * 32))
    buyer_addr = address_from_privkey(buyer_key)
    reader_sk = X25519PrivateKey.generate()
    reader_pk = bytes(reader_sk.public_key)
    signer = LocalDevSigner(bytes.fromhex("bb" * 32), model_id="Qwen/Qwen2.5-7B-Instruct")
    provider_addr = signer.address
    contract_addr = "0xA54538446Add7a6cCbb62087eA9a433eA712806e"
    chain_id = 84532

    model_id = bytes.fromhex("4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7")
    runtime_id = bytes.fromhex("cc" * 32)
    policy_id = bytes.fromhex("dd" * 32)
    attestation_ref = bytes.fromhex("ee" * 32)
    profile = ConfidentialExecutionProfile(
        model_id=model_id,
        runtime_id=runtime_id,
        policy_id=policy_id,
        generation=1,
        attestation_ref=attestation_ref,
        signer=signer,
    )

    config = ProviderConfig(
        provider_address=provider_addr,
        chain_id=chain_id,
        contract_address=contract_addr,
        model_id="Qwen/Qwen2.5-7B-Instruct",
        rates=(300_000, 60_000, 1_200_000, 1_200_000),
    )
    terms = ChannelTerms(
        provider=provider_addr,
        meter=signer.address,
        reader=reader_pk,
        deadline=2_000_000_000,
        rates=config.rates,
        auth_mode=AUTH_EOA_ONLY,
    )
    salt = bytes.fromhex("99" * 32)
    cid = channel_id(chain_id, contract_addr, buyer_addr, salt, terms, 10_000_000)
    verifier = StaticChannelVerifier()
    verifier.register(
        ChannelState(
            channel=cid,
            terms=terms,
            buyer=buyer_addr,
            deposited=10_000_000,
            spent=0,
            closed=False,
            paid_job=False,
            chain_timestamp=1_900_000_000,
        )
    )

    service = ProviderService(
        config,
        signer=signer,
        journal=AdmissionJournal(str(tmp_path / "provider.db")),
        backend=DeterministicDevBackend(model_id="Qwen/Qwen2.5-7B-Instruct"),
        verifier=verifier,
        clock=lambda: 1_900_000_000,
        strict_settings=True,
        execution_profile=profile,
    )

    messages = [{"role": "user", "content": "ping"}]
    request_salt = bytes.fromhex("12" * 32)
    norm = normalize_settings(
        {"model": "Qwen/Qwen2.5-7B-Instruct", "messages": messages, "max_tokens": 64, "temperature": 0.0}
    )
    req_job = canonical_request_job_id(
        request_salt,
        model="Qwen/Qwen2.5-7B-Instruct",
        messages=messages,
        max_tokens=norm.max_tokens,
        temperature=norm.temperature,
    )
    commitment = create_job_commitment(
        req_job,
        model_id=model_id,
        runtime_id=runtime_id,
        settings_id=bytes.fromhex(norm.digest),
        policy_id=policy_id,
    )
    voucher = JobVoucher(channel=cid, job=commitment.job_id, ceiling=1_000_000, valid_until=1_900_000_600)
    sep = domain_separator(chain_id, contract_addr)
    voucher_sig = sign_voucher(buyer_key, sep, voucher)

    payload = {
        "channel": "0x" + cid.hex(),
        "voucher": voucher_to_dict(voucher),
        "voucher_sig": "0x" + voucher_sig.hex(),
        "reader_pk": "0x" + reader_pk.hex(),
        "request_salt": "0x" + request_salt.hex(),
        "model": "Qwen/Qwen2.5-7B-Instruct",
        "messages": messages,
        "max_tokens": 64,
        "temperature": 0.0,
    }
    resp = service.handle_infer(payload)
    envelope = envelope_from_dict(resp["envelope"])
    plaintext = decrypt_delivery(
        envelope.encrypted,
        envelope.release_key,
        envelope.channel,
        envelope.receipt.job,
        reader_sk,
    )
    statement = decode_execution_package(plaintext)
    verified = verify_execution_statement(
        statement,
        expected_context={
            "channel": cid,
            "job_id": commitment.job_id,
            "generation": 1,
            "model_id": model_id,
            "runtime_id": runtime_id,
            "settings_id": bytes.fromhex(norm.digest),
            "policy_id": policy_id,
            "attestation_ref": attestation_ref,
        },
        approved_signer=signer.address,
        receipt_usage=envelope.receipt.counters,
    )
    assert verified["model"] == "Qwen/Qwen2.5-7B-Instruct"

    # A stream signs the same evidence, so it accepts this job ID, but the job is done already.
    with pytest.raises(ProviderError, match="already recorded"):
        service.handle_infer_stream(payload)
