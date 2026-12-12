"""A test-only provider produces both signed results for a real local settlement.

No production attestation or inference is claimed. Only the named synthetic
backend operates in this profile. A separate buyer approves the D1 fixture ID
and holds the delivery key, independently of the seller's signing keys.
"""

from contextlib import closing
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import secrets
import time

from coincurve import PrivateKey
from nacl.public import PrivateKey as ReaderKey
import pytest

from test_e2e_anvil import _deploy, _local_anvil
from timp.buyer import BuyerWallet
from timp.enclave import LocalDevSigner
from timp.execution_approval import SyntheticApproval
from timp.execution_recovery import ExecutionRecoveryError, verify_recovered_execution
from timp.keeper import KeeperService
from timp.model_manifest import derive_model_identity
from timp.provider import (
    AdmissionJournal, DeterministicDevBackend, ProviderConfig, ProviderError, ProviderService, Web3ChannelVerifier,
)
from timp.recovery import RecoveryError, RecoveryReader
from timp.synthetic_execution import SyntheticExecutionProfile
from timp.wire import (
    AUTH_EIP1271, address_from_privkey, envelope_from_dict, voucher_to_dict,
)

MODEL = "synthetic-d1"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)


def _fixture_identity():
    inventory = derive_model_identity(
        Path(__file__).resolve().parents[2] / "D" / "fixtures" / "model",
        revision="c" * 40,
        quantization="synthetic-int8",
        synthetic_files=[
            {"path": "architecture.json", "role": "architecture"},
            {"path": "template.txt", "role": "chat-template"},
            {"path": "tokenizer.json", "role": "tokenizer"},
            {"path": "weights.dat", "role": "weights"},
        ],
        synthetic=True,
    )
    return bytes.fromhex(inventory["model_id"].removeprefix("sha256:"))


def test_buyer_checks_two_provider_signed_deliveries_after_restart_and_key_rotation(tmp_path):
    with _local_anvil() as (w3, _):
        deployer, seller, relayer = w3.eth.accounts[:3]
        token, _ = _deploy(w3, deployer, "MockUSDC")
        contract, abi = _deploy(w3, deployer, "DeliveryChannel", token.address)
        buyer_key, reader_key = PrivateKey(), ReaderKey.generate()
        buyer_address = address_from_privkey(buyer_key)
        w3.eth.send_transaction({"from": deployer, "to": buyer_address, "value": 10**18})
        token.functions.mint(buyer_address, 10_000).transact({"from": deployer})
        meter = LocalDevSigner(model_id=MODEL)
        deadline = max(int(time.time()), w3.eth.get_block("latest")["timestamp"]) + 3600
        model_id = _fixture_identity()
        runtime_id = hashlib.sha256(b"synthetic backend").digest()
        policy_id = hashlib.sha256(b"synthetic test policy").digest()
        config = ProviderConfig(
            provider_address=seller, chain_id=w3.eth.chain_id, contract_address=contract.address,
            model_id=MODEL, rates=RATES, min_margin_seconds=30,
        )
        with closing(BuyerWallet(tmp_path / "buyer.db", buyer_key, reader_key,
                                 allow_insecure_http=True)) as buyer:
            channel = buyer.open_channel(
                w3, contract.address, "http://127.0.0.1:1", seller, meter.address,
                RATES, 10_000, deadline, model=MODEL, token_address=token.address,
            )
            w3.provider.make_request("evm_mine", [])
            for generation in (1, 2):
                # Independent per-generation execution key. The channel meter stays fixed.
                signing_key = PrivateKey()
                attestation_ref = secrets.token_bytes(32)
                settings = {"max_tokens": 32, "temperature": 0.25}
                marker = f"synthetic-generation-{generation}"
                messages = [{"role": "user", "content": marker}]
                salt = secrets.token_bytes(32)
                approved_signer = address_from_privkey(signing_key)
                authorization = SyntheticApproval.from_request(
                    {"model": MODEL, "messages": messages, **settings}, salt=salt,
                    model_id=model_id, runtime_id=runtime_id,
                    policy_id=policy_id, generation=generation,
                    attestation_ref=attestation_ref, execution_signer=approved_signer,
                )
                voucher, signature = buyer.authorize_job(
                    channel, 3000, deadline - 60, job_id=authorization.job_id,
                    synthetic_approval=authorization,
                )
                profile = SyntheticExecutionProfile(
                    model_id=model_id, execution_key=signing_key, runtime_id=runtime_id,
                    policy_id=policy_id, generation=generation, attestation_ref=attestation_ref,
                )
                with closing(AdmissionJournal(tmp_path / "provider.db")) as journal:
                    def make_service(active_profile):
                        return ProviderService(
                            config, signer=meter, journal=journal, backend=DeterministicDevBackend(model_id=MODEL),
                            verifier=Web3ChannelVerifier(w3, contract.address, confirmations=1),
                            strict_settings=True, synthetic_execution=active_profile,
                        )

                    payload = {
                        "model": MODEL, "messages": messages, **settings,
                        "channel": "0x" + channel.hex(), "voucher": voucher_to_dict(voucher),
                        "voucher_sig": "0x" + signature.hex(), "request_salt": "0x" + salt.hex(),
                        "reader_pk": "0x" + buyer.reader_public_key.hex(),
                    }
                    # The first attempted submission lands on an unapproved generation.
                    # No claim should be created, and the approved worker can still serve it.
                    rotated = SyntheticExecutionProfile(
                        model_id=model_id, execution_key=PrivateKey(), runtime_id=runtime_id,
                        policy_id=policy_id, generation=generation + 1,
                        attestation_ref=secrets.token_bytes(32),
                    )
                    before = journal.get_outbox()
                    with pytest.raises(ProviderError) as error:
                        make_service(rotated).handle_infer(payload)
                    assert error.value.code == "request_binding_mismatch"
                    assert journal.get_outbox() == before
                    service = make_service(profile)
                    # Simulate the HTTP reply being lost. Only the durable outbox survives.
                    service.handle_infer(payload)
                del service, profile, signing_key, rotated

        with closing(AdmissionJournal(tmp_path / "provider.db")) as restarted:
            outbox = restarted.get_outbox()
        assert len(outbox) == 2
        assert "synthetic-generation-" not in json.dumps(outbox)
        envelopes = [envelope_from_dict(row["envelope"]) for row in outbox]
        keeper = KeeperService(w3, contract, sender=relayer, max_batch=2,
                               deadline_margin_sec=0, confirmations=0)
        before_claims = w3.provider.make_request("evm_snapshot", [])["result"]
        report = keeper.settle_envelopes(envelopes, use_single_claim=False)
        assert report.settled_count == 2
        reader = RecoveryReader(w3, contract.address, confirmations=0, abi=abi)
        # Reopen the buyer wallet after settlement. Derive every expected value
        # from local state, without consulting the provider or the claim payload.
        with closing(BuyerWallet(tmp_path / "buyer.db", buyer_key, reader_key,
                                 allow_insecure_http=True)) as restored:
            jobs = restored.list_synthetic_jobs(channel)
            approvals = [restored.get_synthetic_approval(channel, job) for job in jobs]
        approvals.sort(key=lambda a: a.expected_context["generation"])
        assert [a.expected_context["generation"] for a in approvals] == [1, 2]
        paid = 0
        tx_hashes = set()
        original_deliveries = []
        for i, saved in enumerate(approvals):
            job = saved.voucher.job
            with pytest.raises(RecoveryError):
                reader.recover(channel, job, ReaderKey.generate())
            recovered = reader.recover(channel, job, reader_key)
            original_deliveries.append(recovered)
            with closing(BuyerWallet(tmp_path / "buyer.db", buyer_key, reader_key,
                                     allow_insecure_http=True)) as restored:
                verified = restored.verify_synthetic_recovery(w3, channel, job, recovered)
                saved = restored.get_synthetic_approval(channel, job)
                assert saved.first_statement_hash == hashlib.sha256(recovered.plaintext).digest()
                approvals[i] = saved
            with pytest.raises(ExecutionRecoveryError, match="conflict"):
                verify_recovered_execution(w3, recovered, replace(saved, first_statement_hash=b"x" * 32))
            assert f"synthetic-generation-{i + 1}" in verified.result["content"]
            with pytest.raises(ValueError, match="contract-based buyer signatures"):
                verify_recovered_execution(w3, recovered, replace(
                    saved, channel_terms=replace(saved.channel_terms, auth_mode=AUTH_EIP1271),
                ))
            paid += verified.amount
            tx_hashes.add(verified.transaction_hash)
            with pytest.raises(ValueError):
                verify_recovered_execution(
                    w3, recovered, replace(saved, execution_signer=approvals[1 - i].execution_signer)
                )
            assert contract.functions.paidJob(channel, job).call()
        assert len(tx_hashes) == 1
        assert paid == report.total_amount

        # Replace the settlement block on this disposable Anvil chain. The
        # signed statements remain authentic, but their old payments are gone.
        assert w3.provider.make_request("evm_revert", [before_claims])["result"]
        w3.provider.make_request("evm_mine", [])
        for saved, orphan in zip(approvals, original_deliveries, strict=True):
            assert not contract.functions.paidJob(channel, saved.voucher.job).call()
            with pytest.raises(ExecutionRecoveryError):
                verify_recovered_execution(w3, orphan, saved)
            with pytest.raises(RecoveryError):
                reader.recover(channel, saved.voucher.job, reader_key)

        # The restarted keeper sees a repeated outbox row. Settle each unique
        # job once, then simulate another restart after losing the RPC reply.
        restarted_keeper = KeeperService(w3, contract, sender=relayer, max_batch=2,
                                         deadline_margin_sec=0, confirmations=0)
        replacement = restarted_keeper.settle_envelopes(
            [envelopes[0], *envelopes], use_single_claim=False,
        )
        assert replacement.settled_count == 2 and replacement.total_amount == paid
        after_loss = KeeperService(w3, contract, sender=relayer, max_batch=2,
                                    deadline_margin_sec=0, confirmations=0)
        duplicate = after_loss.settle_envelopes(envelopes, use_single_claim=False)
        assert not duplicate.tx_hashes and duplicate.total_amount == 0
        assert set(duplicate.already_paid) == {(channel, a.voucher.job) for a in approvals}
        for saved, orphan in zip(approvals, original_deliveries, strict=True):
            recovered = reader.recover(channel, saved.voucher.job, reader_key)
            assert recovered.block_hash != orphan.block_hash
            assert recovered.plaintext == orphan.plaintext
            assert verify_recovered_execution(w3, recovered, saved).amount == orphan.amount
            with pytest.raises(ExecutionRecoveryError):
                verify_recovered_execution(w3, orphan, saved)
