"""Synthetic offline execution evidence round trip through DeliveryChannel."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import replace

import pytest
from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from test_e2e_anvil import _deploy, _local_anvil
from timp.execution_recovery import (
    BuyerExecutionApproval,
    ExecutionRecoveryError,
    verify_recovered_execution,
)
from timp.execution_evidence import (
    create_job_commitment,
    encode_execution_package,
    sign_execution_statement,
)
from timp.keeper import KeeperService
from timp.model_manifest import derive_model_identity
from timp.recovery import RecoveryReader
from timp.settings import SettingsValidationError, compare_settings, normalize_settings
from timp.wire import (
    ClaimEnvelope,
    ChannelTerms,
    FinalReceipt,
    MeterCounts,
    address_from_privkey,
    compute_charge,
    domain_separator,
    encrypt_delivery,
    sign_receipt,
)
from timp.buyer import BuyerWallet


RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)


@pytest.mark.parametrize(
    "use_single_claim,same_cost_counter_mismatch,reader_key_mismatch,status",
    [
        pytest.param(single, wrong_usage, wrong_reader, "complete", id="-".join((
            "other-reader" if wrong_reader else "funded-reader",
            "same-cost-mismatch" if wrong_usage else "matching-usage",
            "claim" if single else "batch",
        )))
        for single in (True, False)
        for wrong_usage in (False, True)
        for wrong_reader in (False, True)
    ] + [
        pytest.param(True, False, False, "partial", id="unauthorized-partial-claim"),
        pytest.param(False, False, False, "cancelled", id="unauthorized-cancelled-batch"),
    ],
)
def test_execution_evidence_recovers_from_chain_events_after_response_is_discarded(
    tmp_path, use_single_claim: bool, same_cost_counter_mismatch: bool, reader_key_mismatch: bool,
    status: str,
) -> None:
    """Exercise one committed synthetic job through direct and batch keeper settlement."""
    with _local_anvil() as (w3, _rpc_url):
        deployer, provider, keeper_sender = w3.eth.accounts[:3]
        usdc, _ = _deploy(w3, deployer, "MockUSDC")
        channel, delivery_abi = _deploy(w3, deployer, "DeliveryChannel", usdc.address)

        buyer_key = SigningKey()
        buyer_address = address_from_privkey(buyer_key)
        reader_key = X25519PrivateKey.generate()
        other_reader_key = X25519PrivateKey.generate()
        delivery_reader_key = other_reader_key if reader_key_mismatch else reader_key
        meter_key = SigningKey()
        meter_address = address_from_privkey(meter_key)
        execution_key = SigningKey()
        execution_address = address_from_privkey(execution_key)

        w3.eth.send_transaction({"from": deployer, "to": buyer_address, "value": 10**18})
        usdc.functions.mint(buyer_address, 10_000).transact({"from": deployer})

        buyer = BuyerWallet(
            tmp_path / "buyer.sqlite",
            buyer_key,
            reader_key,
            allow_insecure_http=True,
        )
        deadline = max(int(time.time()), int(w3.eth.get_block("latest")["timestamp"])) + 3600
        channel_id = buyer.open_channel(
            w3,
            channel.address,
            "http://127.0.0.1:1",
            provider,
            meter_address,
            RATES,
            10_000,
            deadline,
            token_address=usdc.address,
        )
        channel_terms = ChannelTerms(
            provider=provider,
            meter=meter_address,
            reader=buyer.reader_public_key,
            deadline=deadline,
            rates=RATES,
        )

        # Build a fully synthetic snapshot. It establishes byte identity only;
        # this test does not exercise model inference, a GPU, or hardware evidence.
        model_dir = tmp_path / "synthetic-model"
        files = {
            "architecture.json": ("architecture", b'{"model":"synthetic"}'),
            "template.txt": ("chat-template", b"{{ messages }}"),
            "tokenizer.json": ("tokenizer", b'{"vocab":"synthetic"}'),
            "weights.dat": ("weights", b"synthetic fixture weights"),
        }
        for name, (_, contents) in files.items():
            path = model_dir / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        manifest = derive_model_identity(
            model_dir,
            revision="a" * 40,
            quantization="synthetic-int8",
            synthetic_files=[{"path": name, "role": role} for name, (role, _) in files.items()],
            synthetic=True,
        )
        model_id = bytes.fromhex(manifest["model_id"].removeprefix("sha256:"))
        runtime_id = hashlib.sha256(b"synthetic runtime v1").digest()
        policy_id = hashlib.sha256(b"synthetic policy v1").digest()
        attestation_ref = hashlib.sha256(b"synthetic attestation reference v1").digest()

        authorized_settings = normalize_settings({"max_tokens": 24, "temperature": 0.25})
        settings_id = bytes.fromhex(authorized_settings.digest)
        private_request = b"Return the synthetic fixture greeting."
        request_salt = hashlib.sha256(b"buyer retained private salt").digest()
        private_job = keccak(request_salt + private_request)
        commitment = create_job_commitment(
            private_job,
            model_id=model_id,
            runtime_id=runtime_id,
            settings_id=settings_id,
            policy_id=policy_id,
        )
        job_id = commitment.job_id
        ceiling = 5_000
        valid_until = deadline - 60
        voucher, voucher_sig = buyer.authorize_job(
            channel_id, ceiling, valid_until, job_id=job_id
        )

        original_content = "synthetic model fixture response"
        # With these rates, (uncached=1, cached=3) and (uncached=2, cached=0)
        # have the same input charge, which makes counter substitution detectable.
        usage = {"uncached": 1, "cached": 3, "visible": 11, "reasoning": 3}
        result = {
            "status": status,
            "model": manifest["model_id"],
            "content": original_content,
            "finish_reason": "stop",
            "usage": usage,
        }
        approved_context = {
            "channel": channel_id,
            "job_id": job_id,
            "generation": 1,
            "model_id": model_id,
            "runtime_id": runtime_id,
            "settings_id": settings_id,
            "policy_id": policy_id,
            "attestation_ref": attestation_ref,
        }
        statement = sign_execution_statement(
            execution_key,
            **approved_context,
            result=result,
        )
        seller_response = {"content": result["content"], "usage": result["usage"]}
        package = encode_execution_package(statement)
        encrypted, release_key = encrypt_delivery(
            channel_id, job_id, bytes(delivery_reader_key.public_key), package
        )
        inner_counts = MeterCounts(**usage)
        outer_counts = (
            MeterCounts(uncached=2, cached=0, visible=11, reasoning=3)
            if same_cost_counter_mismatch
            else inner_counts
        )
        charge = compute_charge(outer_counts, RATES)
        assert compute_charge(inner_counts, RATES) == charge
        receipt = FinalReceipt(
            job=job_id,
            counters=outer_counts,
            package_hash=keccak(encrypted),
            release_hash=keccak(release_key),
        )
        separator = domain_separator(w3.eth.chain_id, channel.address)
        witness_sig = sign_receipt(meter_key, separator, channel_id, receipt)
        envelope = ClaimEnvelope(
            channel=channel_id,
            ceiling=voucher.ceiling,
            valid_until=voucher.valid_until,
            voucher_sig=voucher_sig,
            receipt=receipt,
            witness_sig=witness_sig,
            encrypted=encrypted,
            release_key=release_key,
        )

        envelopes = [envelope]
        unrelated_charge = 0
        if not use_single_claim:
            unrelated_job = keccak(b"unrelated synthetic job" + secrets.token_bytes(32))
            unrelated_voucher, unrelated_voucher_sig = buyer.authorize_job(
                channel_id, ceiling, valid_until, job_id=unrelated_job
            )
            unrelated_counts = MeterCounts(uncached=1, cached=0, visible=1, reasoning=0)
            unrelated_charge = compute_charge(unrelated_counts, RATES)
            unrelated_package = json.dumps(
                {"kind": "unrelated synthetic claim", "padding": "x" * 96},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            unrelated_encrypted, unrelated_release = encrypt_delivery(
                channel_id, unrelated_job, buyer.reader_public_key, unrelated_package
            )
            unrelated_receipt = FinalReceipt(
                job=unrelated_job,
                counters=unrelated_counts,
                package_hash=keccak(unrelated_encrypted),
                release_hash=keccak(unrelated_release),
            )
            unrelated_envelope = ClaimEnvelope(
                channel=channel_id,
                ceiling=unrelated_voucher.ceiling,
                valid_until=unrelated_voucher.valid_until,
                voucher_sig=unrelated_voucher_sig,
                receipt=unrelated_receipt,
                witness_sig=sign_receipt(meter_key, separator, channel_id, unrelated_receipt),
                encrypted=unrelated_encrypted,
                release_key=unrelated_release,
            )
            # Put an unrelated valid job first so recovery has to find the buyer's
            # exact channel/job entry within a mixed settleMany transaction.
            envelopes.insert(0, unrelated_envelope)

        keeper = KeeperService(
            w3,
            channel,
            sender=keeper_sender,
            max_batch=2,
            deadline_margin_sec=0,
            confirmations=0,
        )
        report = keeper.settle_envelopes(envelopes, use_single_claim=use_single_claim)
        assert report.settled_count == len(envelopes)
        assert report.total_amount == charge + unrelated_charge
        assert channel.functions.paidJob(channel_id, job_id).call()

        # Keep only the buyer's approval and decryption key. The next step reads
        # the package and payment amount from canonical DeliveryChannel events.
        buyer_context = {
            "channel": channel_id,
            "job_id": job_id,
            "reader_key": delivery_reader_key,
            "approved_context": approved_context,
            "settings": authorized_settings,
            "rates": RATES,
            "expected_content": original_content,
            "expected_usage": dict(usage),
        }
        approval = BuyerExecutionApproval(
            expected_context=approved_context,
            buyer_address=buyer.buyer_address,
            voucher=voucher,
            voucher_signature=voucher_sig,
            channel_terms=channel_terms,
            historical_meter_address=meter_address,
            execution_signer=execution_address,
            expected_chain_id=int(w3.eth.chain_id),
            expected_contract_address=channel.address,
            rates=RATES,
            reader_private_key=delivery_reader_key,
        )
        del (
            seller_response,
            result,
            usage,
            original_content,
            statement,
            package,
            encrypted,
            release_key,
            receipt,
            envelope,
            envelopes,
            outer_counts,
            inner_counts,
        )

        recovery = RecoveryReader(
            w3,
            channel.address,
            confirmations=0,
            abi=delivery_abi,
        ).recover(buyer_context["channel"], buyer_context["job_id"], buyer_context["reader_key"])
        if reader_key_mismatch:
            with pytest.raises(ExecutionRecoveryError, match="reader key"):
                verify_recovered_execution(w3, recovery, approval)
        elif status != "complete":
            # Payment can succeed even though the buyer never authorized partial work.
            with pytest.raises(ExecutionRecoveryError, match="incomplete execution"):
                verify_recovered_execution(w3, recovery, approval)
        elif same_cost_counter_mismatch:
            with pytest.raises(ExecutionRecoveryError, match="invalid") as mismatch_error:
                verify_recovered_execution(w3, recovery, approval)
            assert "outer receipt usage" in str(mismatch_error.value.__cause__)
        else:
            verified = verify_recovered_execution(w3, recovery, approval)
            assert verified.result["content"] == buyer_context["expected_content"]
            assert verified.result["usage"] == buyer_context["expected_usage"]
            assert verified.amount == recovery.amount == charge
            assert MeterCounts(**verified.result["usage"]) == verified.receipt.counters

            wrong_meter = address_from_privkey(SigningKey())
            with pytest.raises(ExecutionRecoveryError, match="historical meter"):
                verify_recovered_execution(
                    w3,
                    recovery,
                    replace(approval, historical_meter_address=wrong_meter),
                )

            substituted_statement = sign_execution_statement(
                execution_key,
                **approved_context,
                result={
                    "status": "complete",
                    "model": manifest["model_id"],
                    "content": "different but valid signed output",
                    "finish_reason": "stop",
                    "usage": buyer_context["expected_usage"],
                },
            )
            with pytest.raises(ExecutionRecoveryError, match="plaintext differs"):
                verify_recovered_execution(
                    w3,
                    replace(recovery, plaintext=encode_execution_package(substituted_statement)),
                    approval,
                )

            wrong_chain = replace(approval, expected_chain_id=approval.expected_chain_id + 1)
            with pytest.raises(ExecutionRecoveryError, match="chain"):
                verify_recovered_execution(w3, recovery, wrong_chain)

            wrong_contract = replace(approval, expected_contract_address=provider)
            with pytest.raises(ExecutionRecoveryError, match="channel terms"):
                verify_recovered_execution(w3, recovery, wrong_contract)

            changed_settings = normalize_settings({"max_tokens": 23, "temperature": 0.25})
            changed_context = {
                **buyer_context["approved_context"],
                "settings_id": bytes.fromhex(changed_settings.digest),
            }
            with pytest.raises(ExecutionRecoveryError, match="invalid"):
                verify_recovered_execution(
                    w3,
                    recovery,
                    replace(approval, expected_context=changed_context),
                )
        with pytest.raises(SettingsValidationError, match="max_tokens"):
            compare_settings(
                buyer_context["settings"],
                {**buyer_context["settings"].as_dict(), "max_tokens": 23},
            )
