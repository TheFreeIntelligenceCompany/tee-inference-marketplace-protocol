"""Offline buyer verification controls for an already settled private claim.

This helper exercises the existing private execution verifier on in-memory
copies. It does not connect to a chain, alter a claim, or change settlement.
"""

from copy import deepcopy
from dataclasses import replace
from typing import Any

from timp.execution_evidence import decode_execution_package, verify_execution_statement
from timp.wire import decrypt_delivery

import private_receipt


def run_paid_private_delivery_controls(
    execution: private_receipt.Session,
    payload: dict[str, Any],
    envelope: Any,
    reader_key: Any,
    *,
    settled_amount: int,
) -> dict[str, Any]:
    """Prove S08/S09 buyer rejection while leaving a verified payment untouched.

    ``settled_amount`` must come from the caller's prior canonical chain check.
    This offline helper checks that amount against the signed outer claim, then
    tests modified execution evidence in memory only. It never claims to
    establish chain payment itself.
    """
    if type(settled_amount) is not int or settled_amount <= 0:
        raise ValueError("settled amount must be a positive verified integer")
    outer_amount = execution.check(payload, envelope, allow_expired=True)
    if outer_amount != settled_amount:
        raise ValueError("settled amount does not match the verified outer claim")

    # Establish that the unmodified package is valid for the saved approval.
    execution.recover(payload, envelope, reader_key)
    _, _, _, _, voucher, _, _ = private_receipt._payload(payload, allow_expired=True)
    plaintext = decrypt_delivery(
        envelope.encrypted,
        envelope.release_key,
        voucher.channel,
        voucher.job,
        reader_key,
    )
    statement = decode_execution_package(plaintext)
    approved_context = {
        "channel": voucher.channel,
        "job_id": voucher.job,
        "generation": execution._generation,
        "model_id": execution.model_id,
        "runtime_id": execution.runtime_id,
        "settings_id": execution._settings_id,
        "policy_id": execution._policy_id,
        "attestation_ref": execution.attestation_ref,
    }

    # Change the result only after decrypting the authentic package. The stale
    # inner signature must fail. The ciphertext, release key, receipt, and
    # meter signature remain untouched, so this tests result authentication,
    # not rejection caused by a corrupted ciphertext hash.
    changed_result = deepcopy(dict(statement.result))
    changed_result["content"] += " [altered]"
    changed_statement = replace(statement, result=changed_result)
    try:
        verify_execution_statement(
            changed_statement,
            approved_signer=execution.signer,
            expected_context=dict(approved_context),
            receipt_usage=envelope.receipt.counters,
        )
    except ValueError as exc:
        if "signature verification failed" not in str(exc):
            raise
    else:
        raise ValueError("buyer accepted a changed completion")

    # Keep the authentic statement and signatures, but evaluate it under a
    # copied approval binding for a different runtime.
    wrong_context = dict(approved_context)
    runtime_id = wrong_context["runtime_id"]
    wrong_context["runtime_id"] = bytes([runtime_id[0] ^ 1]) + runtime_id[1:]
    try:
        verify_execution_statement(
            statement,
            approved_signer=execution.signer,
            expected_context=wrong_context,
            receipt_usage=envelope.receipt.counters,
        )
    except ValueError as exc:
        if "does not match approved context" not in str(exc):
            raise
    else:
        raise ValueError("buyer accepted execution evidence for another runtime")

    # Recheck the original objects to show the adversarial copies did not alter
    # the paid claim or buyer recovery state.
    if execution.check(payload, envelope, allow_expired=True) != settled_amount:
        raise ValueError("original settled claim changed during local controls")
    execution.recover(payload, envelope, reader_key)
    return {
        "outer_claim_amount": settled_amount,
        "execution_rejections": ["S08", "S09"],
        "original_claim_unchanged": True,
    }
