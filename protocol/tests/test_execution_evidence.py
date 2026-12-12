"""Provisional offline execution evidence and encrypted recovery package tests."""

from __future__ import annotations

import json
import secrets

import pytest
from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from timp.execution_evidence import (
    create_job_commitment,
    decode_execution_package,
    encode_execution_package,
    sign_execution_statement,
    verify_execution_statement,
)
from timp.wire import (
    FinalReceipt,
    MAX_PACKAGE,
    MeterCounts,
    address_from_privkey,
    decrypt_delivery,
    domain_separator,
    encrypt_delivery,
    sign_receipt,
    verify_receipt,
)


def _identity(label: str) -> bytes:
    return keccak(text=f"synthetic:{label}")


def test_committed_job_and_signed_statement_survive_encrypted_receipt_recovery() -> None:
    execution_sk = SigningKey()
    meter_sk = SigningKey()
    reader_sk = X25519PrivateKey.generate()
    channel = secrets.token_bytes(32)
    model_id, runtime_id = _identity("model"), _identity("runtime")
    settings_id, policy_id = _identity("settings"), _identity("policy")
    private_job = secrets.token_bytes(32)
    commitment = create_job_commitment(
        private_job,
        model_id=model_id,
        runtime_id=runtime_id,
        settings_id=settings_id,
        policy_id=policy_id,
    )
    assert commitment.version == 1
    assert commitment.job_id != private_job

    result = {
        "status": "complete",
        "model": "synthetic-model",
        "content": "synthetic private answer",
        "finish_reason": "stop",
        "usage": {"uncached": 19, "cached": 0, "visible": 7, "reasoning": 0},
    }
    statement = sign_execution_statement(
        execution_sk,
        channel=channel,
        job_id=commitment.job_id,
        generation=4,
        model_id=model_id,
        runtime_id=runtime_id,
        settings_id=settings_id,
        policy_id=policy_id,
        attestation_ref=_identity("attestation-reference"),
        result=result,
    )

    package = encode_execution_package(statement)
    encrypted, release = encrypt_delivery(channel, commitment.job_id, reader_sk.public_key, package)
    package_object = json.loads(package)
    package_object["statement"]["channel"] = "0x" + " ".join([channel.hex()[i:i + 2] for i in range(0, 64, 2)])
    spaced_hex_package = json.dumps(
        package_object, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    with pytest.raises(ValueError, match="canonical"):
        decode_execution_package(spaced_hex_package)

    separator = domain_separator(31337, "0x1111111111111111111111111111111111111111")
    counts = MeterCounts(uncached=19, cached=0, visible=7, reasoning=0)
    receipt = FinalReceipt(
        job=commitment.job_id,
        counters=counts,
        package_hash=keccak(encrypted),
        release_hash=keccak(release),
    )
    meter_address = address_from_privkey(meter_sk)
    receipt_signature = sign_receipt(meter_sk, separator, channel, receipt)
    assert verify_receipt(separator, channel, receipt, receipt_signature, meter_address)

    recovered_bytes = decrypt_delivery(
        encrypted, release, channel, commitment.job_id, reader_sk
    )
    recovered = decode_execution_package(recovered_bytes)
    verified_result = verify_execution_statement(
        recovered,
        approved_signer=address_from_privkey(execution_sk),
        expected_context={
            "channel": channel,
            "job_id": commitment.job_id,
            "generation": 4,
            "model_id": model_id,
            "runtime_id": runtime_id,
            "settings_id": settings_id,
            "policy_id": policy_id,
            "attestation_ref": _identity("attestation-reference"),
        },
        receipt_usage=counts,
    )
    assert verified_result == result


def test_execution_evidence_rejects_changed_approved_context_signer_and_outer_usage() -> None:
    execution_sk = SigningKey()
    channel = secrets.token_bytes(32)
    identities = {
        f"{name}_id": _identity(name) for name in ("model", "runtime", "settings", "policy")
    }
    commitment = create_job_commitment(
        secrets.token_bytes(32),
        model_id=identities["model_id"],
        runtime_id=identities["runtime_id"],
        settings_id=identities["settings_id"],
        policy_id=identities["policy_id"],
    )
    result = {
        "status": "complete",
        "model": "synthetic-model",
        "content": "synthetic result",
        "finish_reason": "stop",
        "usage": {"uncached": 3, "cached": 1, "visible": 2, "reasoning": 0},
    }
    statement = sign_execution_statement(
        execution_sk,
        channel=channel,
        job_id=commitment.job_id,
        generation=2,
        **identities,
        attestation_ref=_identity("attestation"),
        result=result,
    )
    recovered = decode_execution_package(encode_execution_package(statement))
    context = {
        "channel": channel,
        "job_id": commitment.job_id,
        "generation": 2,
        **identities,
        "attestation_ref": _identity("attestation"),
    }
    counts = MeterCounts(uncached=3, cached=1, visible=2, reasoning=0)
    assert verify_execution_statement(
        recovered,
        approved_signer=address_from_privkey(execution_sk),
        expected_context=context,
        receipt_usage=counts,
    ) == result

    bad_context = {**context, "runtime_id": _identity("other-runtime")}
    with pytest.raises(ValueError, match="approved context"):
        verify_execution_statement(
            recovered,
            approved_signer=address_from_privkey(execution_sk),
            expected_context=bad_context,
            receipt_usage=counts,
        )
    with pytest.raises(ValueError, match="signer"):
        verify_execution_statement(
            recovered,
            approved_signer=address_from_privkey(SigningKey()),
            expected_context=context,
            receipt_usage=counts,
        )
    with pytest.raises(ValueError, match="usage"):
        verify_execution_statement(
            recovered,
            approved_signer=address_from_privkey(execution_sk),
            expected_context=context,
            receipt_usage=MeterCounts(uncached=3, cached=1, visible=1, reasoning=0),
        )
    with pytest.raises(ValueError, match="uint32"):
        verify_execution_statement(
            recovered,
            approved_signer=address_from_privkey(execution_sk),
            expected_context=context,
            receipt_usage={"uncached": True, "cached": 1, "visible": 2, "reasoning": 0},
        )

    tampered_package = json.loads(encode_execution_package(statement))
    tampered_package["statement"]["result"]["content"] = "changed after signing"
    tampered_bytes = json.dumps(
        tampered_package, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    tampered_statement = decode_execution_package(tampered_bytes)
    with pytest.raises(ValueError, match="signature verification failed"):
        verify_execution_statement(
            tampered_statement,
            approved_signer=address_from_privkey(execution_sk),
            expected_context=context,
            receipt_usage=counts,
        )


def test_execution_package_exact_encrypted_size_limit_and_one_byte_over() -> None:
    execution_sk = SigningKey()
    reader_sk = X25519PrivateKey.generate()
    channel = secrets.token_bytes(32)
    job = secrets.token_bytes(32)
    identities = {f"{name}_id": _identity(name) for name in ("model", "runtime", "settings", "policy")}
    common = {
        "channel": channel,
        "job_id": job,
        "generation": 1,
        **identities,
        "attestation_ref": _identity("attestation"),
    }
    base_result = {
        "status": "complete",
        "model": "synthetic-model",
        "content": "",
        "finish_reason": "stop",
        "usage": {"uncached": 1, "cached": 0, "visible": 1, "reasoning": 0},
    }
    base_statement = sign_execution_statement(execution_sk, **common, result=base_result)
    base_package = encode_execution_package(base_statement)

    probe_encrypted, _ = encrypt_delivery(channel, job, reader_sk.public_key, b"")
    exact_plaintext_limit = MAX_PACKAGE - len(probe_encrypted)
    exact_result = {**base_result, "content": "a" * (exact_plaintext_limit - len(base_package))}
    exact_statement = sign_execution_statement(execution_sk, **common, result=exact_result)
    exact_package = encode_execution_package(exact_statement)
    assert len(exact_package) == exact_plaintext_limit
    encrypted, _ = encrypt_delivery(channel, job, reader_sk.public_key, exact_package)
    assert len(encrypted) == MAX_PACKAGE

    over_result = {**exact_result, "content": exact_result["content"] + "a"}
    over_statement = sign_execution_statement(execution_sk, **common, result=over_result)
    with pytest.raises(ValueError, match="on-chain encrypted package limit"):
        encode_execution_package(over_statement)


def test_execution_package_requires_versioned_signed_inner_statement() -> None:
    with pytest.raises(ValueError, match="format"):
        decode_execution_package(json.dumps({"result": {"content": "untrusted"}}).encode())
    with pytest.raises(ValueError, match="canonical"):
        decode_execution_package(b'{ "format":"TIMPExecutionEvidenceV1", "statement": {} }')
    reader_sk = X25519PrivateKey.generate()
    probe, _ = encrypt_delivery(bytes(32), bytes(32), reader_sk.public_key, b"")
    max_plaintext = MAX_PACKAGE - len(probe)
    with pytest.raises(ValueError, match="encrypted package limit"):
        decode_execution_package(b" " * (max_plaintext + 1))
