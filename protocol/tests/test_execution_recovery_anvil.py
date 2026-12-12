"""Synthetic offline execution evidence round trip through DeliveryChannel."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Mapping
from typing import Any

import pytest
from coincurve import PrivateKey as SigningKey
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from test_e2e_anvil import _deploy, _local_anvil
from timp.execution_evidence import (
    create_job_commitment,
    decode_execution_package,
    encode_execution_package,
    sign_execution_statement,
    verify_execution_statement,
)
from timp.keeper import KeeperService
from timp.model_manifest import derive_model_identity
from timp.recovery import RecoveryReader
from timp.settings import SettingsValidationError, compare_settings, normalize_settings
from timp.wire import (
    ClaimEnvelope,
    FinalReceipt,
    MeterCounts,
    address_from_privkey,
    compute_charge,
    domain_separator,
    encrypt_delivery,
    sign_receipt,
    verify_receipt,
)
from timp.buyer import BuyerWallet


RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)


def _field(value: Any, name: str, position: int) -> Any:
    if isinstance(value, Mapping):
        return value[name]
    return value[position]


def _outer_receipt_from_settlement_transaction(
    w3: Any,
    contract: Any,
    tx_hash: bytes,
    expected_channel: bytes,
    expected_job: bytes,
) -> tuple[FinalReceipt, bytes]:
    """Read the signed outer receipt from the canonical transaction named by Delivered.

    Delivered and RecoveryData expose the paid amount and encrypted package, but
    not the receipt counters. Recovering the exact signed counters therefore
    requires decoding the settlement transaction input associated with Delivered.
    """
    tx = w3.eth.get_transaction(tx_hash)
    assert tx["to"].lower() == contract.address.lower()
    function, decoded = contract.decode_function_input(tx["input"])
    if function.fn_name == "claim":
        entries = [decoded]
    elif function.fn_name == "settleMany":
        entries = decoded["entries"]
    else:
        raise AssertionError(f"unexpected settlement function {function.fn_name}")

    matches = []
    for entry in entries:
        channel_id = bytes(_field(entry, "channel", 0))
        receipt_value = _field(entry, "receipt", 4)
        job_id = bytes(_field(receipt_value, "job", 0))
        if (channel_id, job_id) == (expected_channel, expected_job):
            counters = MeterCounts(
                *(int(value) for value in _field(receipt_value, "counters", 1))
            )
            receipt = FinalReceipt(
                job=job_id,
                counters=counters,
                package_hash=bytes(_field(receipt_value, "packageHash", 2)),
                release_hash=bytes(_field(receipt_value, "releaseHash", 3)),
            )
            witness = bytes(_field(entry, "witness", 5))
            matches.append((receipt, witness))

    assert len(matches) == 1, "settlement transaction must contain exactly one matching channel/job"
    return matches[0]


@pytest.mark.parametrize("use_single_claim", [True, False], ids=["claim", "batch"])
def test_execution_evidence_recovers_from_chain_events_after_response_is_discarded(
    tmp_path, use_single_claim: bool
) -> None:
    """Exercise one committed synthetic job through direct and batch keeper settlement."""
    with _local_anvil() as (w3, _rpc_url):
        deployer, provider, keeper_sender = w3.eth.accounts[:3]
        usdc, _ = _deploy(w3, deployer, "MockUSDC")
        channel, delivery_abi = _deploy(w3, deployer, "DeliveryChannel", usdc.address)

        buyer_key = SigningKey()
        buyer_address = address_from_privkey(buyer_key)
        reader_key = X25519PrivateKey.generate()
        meter_key = SigningKey()
        meter_address = address_from_privkey(meter_key)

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
            "status": "complete",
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
            meter_key,
            **approved_context,
            result=result,
        )
        seller_response = {"content": result["content"], "usage": result["usage"]}
        package = encode_execution_package(statement)
        encrypted, release_key = encrypt_delivery(
            channel_id, job_id, buyer.reader_public_key, package
        )
        counts = MeterCounts(**usage)
        charge = compute_charge(counts, RATES)
        receipt = FinalReceipt(
            job=job_id,
            counters=counts,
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

        keeper = KeeperService(
            w3,
            channel,
            sender=keeper_sender,
            max_batch=1,
            deadline_margin_sec=0,
            confirmations=0,
        )
        report = keeper.settle_envelopes([envelope], use_single_claim=use_single_claim)
        assert report.settled_count == 1
        assert report.total_amount == charge
        assert channel.functions.paidJob(channel_id, job_id).call()

        # Keep only the buyer's approval and decryption key. The next step reads
        # the package and payment amount from canonical DeliveryChannel events.
        buyer_context = {
            "channel": channel_id,
            "job_id": job_id,
            "reader_key": reader_key,
            "approved_context": approved_context,
            "approved_signer": meter_address,
            "settings": authorized_settings,
            "rates": RATES,
            "expected_content": original_content,
            "expected_usage": dict(usage),
        }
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
        )

        recovery = RecoveryReader(
            w3,
            channel.address,
            confirmations=0,
            abi=delivery_abi,
        ).recover(buyer_context["channel"], buyer_context["job_id"], buyer_context["reader_key"])
        outer_receipt, outer_signature = _outer_receipt_from_settlement_transaction(
            w3,
            channel,
            recovery.tx_hash,
            buyer_context["channel"],
            buyer_context["job_id"],
        )
        assert outer_receipt.package_hash == recovery.package_hash
        assert outer_receipt.release_hash == recovery.release_hash
        assert verify_receipt(
            separator,
            buyer_context["channel"],
            outer_receipt,
            outer_signature,
            meter_address,
        )
        recovered_statement = decode_execution_package(recovery.plaintext)
        recovered_result = verify_execution_statement(
            recovered_statement,
            approved_signer=buyer_context["approved_signer"],
            expected_context=buyer_context["approved_context"],
            receipt_usage=outer_receipt.counters,
        )
        assert recovered_result["content"] == buyer_context["expected_content"]
        assert recovered_result["usage"] == buyer_context["expected_usage"]
        assert compute_charge(MeterCounts(**recovered_result["usage"]), buyer_context["rates"]) == recovery.amount
        assert recovery.amount == charge

        swapped_usage = dict(buyer_context["expected_usage"])
        swapped_usage.update(uncached=2, cached=0)
        swapped_counts = MeterCounts(**swapped_usage)
        assert compute_charge(swapped_counts, buyer_context["rates"]) == recovery.amount
        with pytest.raises(ValueError, match="result usage does not match outer receipt usage"):
            verify_execution_statement(
                recovered_statement,
                approved_signer=buyer_context["approved_signer"],
                expected_context=buyer_context["approved_context"],
                receipt_usage=swapped_counts,
            )

        changed_settings = normalize_settings({"max_tokens": 23, "temperature": 0.25})
        changed_context = {
            **buyer_context["approved_context"],
            "settings_id": bytes.fromhex(changed_settings.digest),
        }
        with pytest.raises(ValueError, match="approved context"):
            verify_execution_statement(
                recovered_statement,
                approved_signer=buyer_context["approved_signer"],
                expected_context=changed_context,
            )
        with pytest.raises(SettingsValidationError, match="max_tokens"):
            compare_settings(
                buyer_context["settings"],
                {**buyer_context["settings"].as_dict(), "max_tokens": 23},
            )
