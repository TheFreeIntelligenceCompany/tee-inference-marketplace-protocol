"""Immediate delivery must satisfy the same approval as historical recovery."""

from dataclasses import replace
import secrets

from coincurve import PrivateKey
from eth_utils import keccak
import pytest

from test_synthetic_execution import _synthetic_stack, MODEL_LABEL
from timp.execution_approval import SyntheticApproval
from timp.execution_evidence import (
    decode_execution_package, encode_execution_package, sign_execution_statement,
)
from timp.settings import normalize_settings
from timp.wire import (
    address_from_privkey, canonical_request_job_id, decrypt_delivery, encrypt_delivery,
    envelope_from_dict, receipt_digest, voucher_to_dict,
)


def _approved_job(fx):
    wallet, profile = fx["wallet"], fx["profile"]
    salt = secrets.token_bytes(32)
    request = dict(model=MODEL_LABEL, messages=[{"role": "user", "content": "sample input"}],
                   max_tokens=32, temperature=0.0)
    approval = SyntheticApproval.from_request(
        request, salt=salt, model_id=profile.model_id, runtime_id=profile.runtime_id,
        policy_id=profile.policy_id, generation=profile.generation,
        attestation_ref=profile.attestation_ref,
        execution_signer=address_from_privkey(fx["execution_sk"]),
    )
    voucher, signature = wallet.authorize_job(
        fx["channel"], 100_000, fx["deadline"] - 10,
        job_id=approval.job_id, synthetic_approval=approval,
    )
    response = fx["service"].handle_infer({
        **request, "channel": "0x" + fx["channel"].hex(), "voucher": voucher_to_dict(voucher),
        "voucher_sig": "0x" + signature.hex(), "reader_pk": "0x" + wallet.reader_public_key.hex(),
        "request_salt": "0x" + salt.hex(),
    })
    return approval, envelope_from_dict(response["envelope"])


def test_buyer_compiles_private_job_and_normalizes_before_authorization():
    request = {"model": MODEL_LABEL, "messages": [{"role": "user", "content": "synthetic message"}]}
    pins = dict(
        salt=secrets.token_bytes(32), model_id=secrets.token_bytes(32),
        runtime_id=secrets.token_bytes(32), policy_id=secrets.token_bytes(32),
        generation=1, attestation_ref=secrets.token_bytes(32),
        execution_signer=address_from_privkey(PrivateKey()),
    )
    approval = SyntheticApproval.from_request(request, **pins)
    assert approval.private_job == canonical_request_job_id(pins["salt"], **request, max_tokens=256)
    assert approval.settings_id == bytes.fromhex(normalize_settings(request).digest)
    assert pins["salt"] not in approval.to_bytes()
    assert b"synthetic message" not in approval.to_bytes()
    for override in (
        {"stream": True}, {"top_p": 0.5}, {"temperature": 3}, {"model": ""},
        {"messages": []}, {"cache_salt": 3}, {"voucher": {}},
        {"tools": [{"type": "function", "function": {"name": "f"}}], "tool_choice": "required"},
    ):
        with pytest.raises(ValueError):
            SyntheticApproval.from_request({**request, **override}, **pins)


def test_approval_record_checks_version_size_identity_and_exact_job():
    approval = SyntheticApproval(
        *(secrets.token_bytes(32) for _ in range(5)), 2**64 - 1,
        secrets.token_bytes(32), address_from_privkey(PrivateKey()),
    )
    data = approval.to_bytes()
    assert SyntheticApproval.from_bytes(data) == approval
    for bad in (b"", data[:-1], data + b"extra", b"\x02" + data[1:]):
        with pytest.raises(ValueError):
            SyntheticApproval.from_bytes(bad)
    for key in ("private_job", "model_id", "runtime_id", "settings_id", "policy_id", "attestation_ref"):
        with pytest.raises(ValueError):
            replace(approval, **{key: b"x" * 33})
        assert replace(approval, **{key: secrets.token_bytes(32)}).job_id != approval.job_id
    for bad in (True, -1, 2**64):
        with pytest.raises(ValueError):
            replace(approval, generation=bad)
    with pytest.raises(ValueError):
        replace(approval, execution_signer="0x" + "00" * 20)


def test_offline_delivery_requires_approved_complete_statement_before_wallet_update(tmp_path):
    with _synthetic_stack(tmp_path) as fx:
        wallet = fx["wallet"]
        approval, env = _approved_job(fx)
        channel, job = env.channel, approval.job_id
        original = decrypt_delivery(env.encrypted, env.release_key, channel, job, wallet.reader_sk)
        statement = decode_execution_package(original)
        saved = wallet.get_synthetic_approval(channel, job)
        for change in ("partial", "cancelled", "signer", "settings", "usage", "missing"):
            result = dict(statement.result)
            context = dict(saved.expected_context)
            signer = fx["execution_sk"]
            if change in ("partial", "cancelled"):
                result["status"] = change
            if change == "signer":
                signer = PrivateKey()
            if change == "settings":
                context["settings_id"] = secrets.token_bytes(32)
            if change == "usage":
                result["usage"] = {**result["usage"], "visible": result["usage"]["visible"] + 1}
            payload = encode_execution_package(sign_execution_statement(signer, **context, result=result))
            if change == "missing":
                payload = b'{"content":"unsigned"}'
            encrypted, release = encrypt_delivery(channel, job, wallet.reader_public_key, payload)
            receipt = replace(env.receipt, package_hash=keccak(encrypted), release_hash=keccak(release))
            signature = fx["signer"].sign_digest(receipt_digest(fx["service"].separator, channel, receipt))
            other = replace(env, receipt=receipt, witness_sig=signature, encrypted=encrypted, release_key=release)
            with pytest.raises(ValueError, match="execution"):
                wallet.verify_and_decrypt(channel, env.voucher, other)
            assert wallet.get_voucher(channel, job).status == "pending"
            assert wallet.get_voucher(channel, job).actual_charge is None
        result, amount = wallet.verify_synthetic_delivery(channel, job, env)
        assert result == statement.result
        assert wallet.get_voucher(channel, job).status == "delivered"
        assert wallet.get_voucher(channel, job).actual_charge == amount


def test_generic_delivery_cannot_downgrade_a_missing_approval(tmp_path):
    with _synthetic_stack(tmp_path) as fx:
        wallet = fx["wallet"]
        approval, env = _approved_job(fx)
        channel, job = env.channel, approval.job_id
        # Emulate a lost wallet row in this disposable synthetic database.
        wallet._db.execute("DELETE FROM synthetic_approvals WHERE job_id = ?", (job,))
        with pytest.raises(ValueError, match="approval"):
            wallet.verify_and_decrypt(channel, env.voucher, env)
        assert wallet.list_synthetic_jobs(channel) == [job]
        assert wallet.get_voucher(channel, job).status == "pending"


def test_wallet_remembers_first_signed_result_across_restart(tmp_path):
    from timp.buyer import BuyerWallet

    with _synthetic_stack(tmp_path) as fx:
        wallet = fx["wallet"]
        approval, env = _approved_job(fx)
        channel, job = env.channel, approval.job_id
        result, amount = wallet.verify_synthetic_delivery(channel, job, env)
        buyer_key, reader_key = wallet._evm_sk, wallet.reader_sk
        db_path = wallet.db_path
        original = decrypt_delivery(env.encrypted, env.release_key, channel, job, reader_key)
        context = wallet.get_synthetic_approval(channel, job).expected_context
        other = encode_execution_package(sign_execution_statement(
            fx["execution_sk"], **context, result={**result, "content": "different answer"},
        ))
        signer = fx["signer"]
        separator = fx["service"].separator

    with BuyerWallet(db_path, buyer_key, reader_key, allow_insecure_http=True) as reopened:
        assert reopened.verify_synthetic_delivery(channel, job, env) == (result, amount)
        encrypted, release = encrypt_delivery(channel, job, reopened.reader_public_key, other)
        receipt = replace(env.receipt, package_hash=keccak(encrypted), release_hash=keccak(release))
        changed = replace(
            env, receipt=receipt, encrypted=encrypted, release_key=release,
            witness_sig=signer.sign_digest(receipt_digest(separator, channel, receipt)),
        )
        with pytest.raises(ValueError, match="conflict"):
            reopened.verify_synthetic_delivery(channel, job, changed)
        saved = reopened.get_synthetic_approval(channel, job)
        with pytest.raises(ValueError, match="conflict"):
            saved.verify_inner_result(other, receipt)
        assert saved.verify_inner_result(original, env.receipt) == result
        assert reopened.get_voucher(channel, job).actual_charge == amount
