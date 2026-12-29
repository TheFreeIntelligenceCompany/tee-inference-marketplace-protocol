"""GPU policy continuity across real BuyerWallet SQLite restarts."""

from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import patch

from coincurve import PrivateKey
from eth_utils import to_checksum_address
import pytest
from nacl.public import PrivateKey as X25519PrivateKey

from timp.buyer import (
    BuyerWallet,
    bind_request_fingerprint_to_gpu_policy,
    compute_request_fingerprint,
)
from timp.client import IdempotencyConflictError, ProviderInferenceError, TimpClient
from timp.registry import ProviderEntry, ProviderRegistry


CONTRACT = to_checksum_address("0x1111111111111111111111111111111111111111")
PROVIDER = to_checksum_address("0x2222222222222222222222222222222222222222")
METER = to_checksum_address("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
GPU_POLICY = {
    "ueid": "GPU-0123456789abcdef",
    "hwmodel": "NVIDIA H100 80GB HBM3",
    "driver_version": "550.90.07",
    "vbios_version": "96.00.9F.00.01",
}
PROVIDER_URL = "https://gpu.example.test"


def _gpu_entry(
    policy: dict[str, str] = GPU_POLICY,
    *,
    expected_tls: str | None = "0x" + "33" * 32,
) -> ProviderEntry:
    return ProviderEntry(
        provider_id="gpu-provider",
        url=PROVIDER_URL,
        models=["model-b"],
        chain_id=8453,
        contract_address=CONTRACT,
        require_gpu_attestation=True,
        gpu_policy=policy,
        expected_mrtd="0x" + "11" * 48,
        expected_rtmr3="0x" + "22" * 48,
        expected_tls_pubkey_sha256=expected_tls,
        expected_meter_address=METER,
    )


def _request_fingerprint() -> str:
    return compute_request_fingerprint(
        model="model-b",
        messages=[{"role": "user", "content": "synthetic resume marker"}],
        max_tokens=8,
        temperature=0.0,
    )


def test_initial_pin_enrollment_does_not_change_gpu_policy_fingerprint(tmp_path) -> None:
    database = tmp_path / "buyer.sqlite"
    evm_key = PrivateKey(b"\x36" * 32)
    reader_key = X25519PrivateKey.generate()
    channel_id = b"\x46" * 32
    base_fingerprint = _request_fingerprint()
    entry = _gpu_entry(expected_tls=None)
    client = object.__new__(TimpClient)

    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        wallet.register_channel(
            chain_id=8453,
            contract=CONTRACT,
            channel_id=channel_id,
            provider_url=PROVIDER_URL,
            provider_addr=PROVIDER,
            meter_addr=METER,
            rates=(100, 50, 200, 200),
            deposit=100_000,
            deadline=int(time.time()) + 3600,
            model="model-b",
        )
        before_enrollment = wallet.get_channel(channel_id)
        before = client._fingerprint_for_entry(
            base_fingerprint, entry, "model-b", before_enrollment
        )
        enrolled_spki = b"\x77" * 32
        with patch(
            "timp.buyer.verify_provider_tls_attestation",
            return_value=(enrolled_spki, {"meter_address": METER, "mode": "dev-software"}),
        ):
            wallet.enroll_provider_tls_pin(
                PROVIDER_URL,
                expected_meter_addr=METER,
                allow_unverified_dev_attestation=True,
            )
        after_enrollment = wallet.get_channel(channel_id)
        assert after_enrollment.tls_spki_sha256 == enrolled_spki
        after = client._fingerprint_for_entry(
            base_fingerprint, entry, "model-b", after_enrollment
        )
        assert after == before

        changed_tls_policy = _gpu_entry(expected_tls="0x" + "44" * 32)
        assert client._fingerprint_for_entry(
            base_fingerprint, changed_tls_policy, "model-b", after_enrollment
        ) != after


def test_existing_gpu_voucher_rejects_legacy_fingerprint_after_wallet_reopen(tmp_path) -> None:
    database = tmp_path / "buyer.sqlite"
    evm_key = PrivateKey(b"\x31" * 32)
    reader_key = X25519PrivateKey.generate()
    channel_id = b"\x41" * 32
    request_salt = b"\x51" * 32
    job_id = b"\x61" * 32
    idempotency_key = "gpu-policy-resume"
    base_fingerprint = _request_fingerprint()

    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        wallet.register_channel(
            chain_id=8453,
            contract=CONTRACT,
            channel_id=channel_id,
            provider_url=PROVIDER_URL,
            provider_addr=PROVIDER,
            meter_addr=METER,
            rates=(100, 50, 200, 200),
            deposit=100_000,
            deadline=int(time.time()) + 3600,
            model="model-b",
        )
        wallet.authorize_or_resume_job(
            idempotency_key=idempotency_key,
            request_fingerprint=base_fingerprint,
            channel_id=channel_id,
            ceiling=1_000,
            valid_until=int(time.time()) + 300,
            request_salt=request_salt,
            job_id=job_id,
        )

    forwarded = []
    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        client = object.__new__(TimpClient)
        client._wallet = wallet
        client._registry = ProviderRegistry.from_entries([_gpu_entry()])
        client.chain_id = 8453
        client.config = SimpleNamespace(
            contract_address=CONTRACT,
            provider_urls=(),
            attestation_verifier=None,
            allow_unverified_dev_attestation=False,
            allow_insecure_http=False,
            provider_timeout_sec=1,
            auto_recover_timeout_sec=0,
        )
        client._try_recover_once = lambda *_args: None
        client._poll_onchain_recovery = lambda *_args, **_kwargs: None
        client._ensure_provider_transport_pinned = lambda *_args, **_kwargs: b"\x71" * 32

        class PromptForwarded(RuntimeError):
            pass

        def fake_infer(*_args, **_kwargs):
            forwarded.append(True)
            raise PromptForwarded()

        with patch("timp.client.default_provider_infer", side_effect=fake_infer):
            with pytest.raises(IdempotencyConflictError):
                client._chat_single(
                    model="model-b",
                    messages=[{"role": "user", "content": "synthetic resume marker"}],
                    max_tokens=8,
                    temperature=0.0,
                    idem_key=idempotency_key,
                    request_fingerprint=base_fingerprint,
                    cache_salt=None,
                    cand_url=PROVIDER_URL,
                    cand_entry=_gpu_entry(),
                )

    assert forwarded == []


@pytest.mark.parametrize(
    "replacement_entry",
    [
        _gpu_entry({**GPU_POLICY, "vbios_version": "96.00.9F.00.02"}),
        None,
    ],
    ids=["changed-policy", "removed-policy"],
)
def test_changed_or_removed_gpu_policy_rejects_pending_voucher_after_wallet_reopen(
    tmp_path, replacement_entry
) -> None:
    database = tmp_path / "buyer.sqlite"
    evm_key = PrivateKey(b"\x32" * 32)
    reader_key = X25519PrivateKey.generate()
    channel_id = b"\x42" * 32
    request_salt = b"\x52" * 32
    job_id = b"\x62" * 32
    idempotency_key = "changed-gpu-policy"
    base_fingerprint = _request_fingerprint()
    original_policy = _gpu_entry()

    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        wallet.register_channel(
            chain_id=8453,
            contract=CONTRACT,
            channel_id=channel_id,
            provider_url=PROVIDER_URL,
            provider_addr=PROVIDER,
            meter_addr=METER,
            rates=(100, 50, 200, 200),
            deposit=100_000,
            deadline=int(time.time()) + 3600,
            model="model-b",
        )
        seed_client = object.__new__(TimpClient)
        seed_fingerprint = seed_client._fingerprint_for_entry(
            base_fingerprint,
            original_policy,
            "model-b",
            wallet.get_channel(channel_id),
        )
        wallet.authorize_or_resume_job(
            idempotency_key=idempotency_key,
            request_fingerprint=seed_fingerprint,
            channel_id=channel_id,
            ceiling=1_000,
            valid_until=int(time.time()) + 300,
            request_salt=request_salt,
            job_id=job_id,
        )

    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        client = object.__new__(TimpClient)
        client._wallet = wallet
        client._registry = ProviderRegistry.from_entries(
            [replacement_entry] if replacement_entry is not None else []
        )
        client.chain_id = 8453
        client.config = SimpleNamespace(
            contract_address=CONTRACT,
            provider_urls=(),
            attestation_verifier=None,
            allow_unverified_dev_attestation=False,
            allow_insecure_http=False,
            provider_timeout_sec=1,
            auto_recover_timeout_sec=0,
        )
        client._try_recover_once = lambda *_args: None
        client._poll_onchain_recovery = lambda *_args, **_kwargs: None

        with pytest.raises(IdempotencyConflictError):
            client._chat_single(
                model="model-b",
                messages=[{"role": "user", "content": "synthetic resume marker"}],
                max_tokens=8,
                temperature=0.0,
                idem_key=idempotency_key,
                request_fingerprint=base_fingerprint,
                cache_salt=None,
                cand_url=PROVIDER_URL,
                cand_entry=original_policy,
            )


def test_unchanged_gpu_policy_resumes_pending_voucher_after_wallet_reopen(tmp_path) -> None:
    database = tmp_path / "buyer.sqlite"
    evm_key = PrivateKey(b"\x34" * 32)
    reader_key = X25519PrivateKey.generate()
    channel_id = b"\x44" * 32
    request_salt = b"\x54" * 32
    job_id = b"\x64" * 32
    idempotency_key = "unchanged-gpu-policy"
    base_fingerprint = _request_fingerprint()
    entry = _gpu_entry()

    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        wallet.register_channel(
            chain_id=8453,
            contract=CONTRACT,
            channel_id=channel_id,
            provider_url=PROVIDER_URL,
            provider_addr=PROVIDER,
            meter_addr=METER,
            rates=(100, 50, 200, 200),
            deposit=100_000,
            deadline=int(time.time()) + 3600,
            model="model-b",
        )
        channel = wallet.get_channel(channel_id)
        fingerprint_client = object.__new__(TimpClient)
        strict_fingerprint = fingerprint_client._fingerprint_for_entry(
            base_fingerprint, entry, "model-b", channel
        )
        wallet.authorize_or_resume_job(
            idempotency_key=idempotency_key,
            request_fingerprint=strict_fingerprint,
            channel_id=channel_id,
            ceiling=1_000,
            valid_until=int(time.time()) + 300,
            request_salt=request_salt,
            job_id=job_id,
        )

    forwarded = []
    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        client = object.__new__(TimpClient)
        client._wallet = wallet
        client._registry = ProviderRegistry.from_entries([entry])
        client.chain_id = 8453
        client.config = SimpleNamespace(
            contract_address=CONTRACT,
            provider_urls=(),
            attestation_verifier=None,
            allow_unverified_dev_attestation=False,
            allow_insecure_http=False,
            provider_timeout_sec=1,
            auto_recover_timeout_sec=0,
        )
        client._try_recover_once = lambda *_args: None
        client._poll_onchain_recovery = lambda *_args, **_kwargs: None
        client._ensure_provider_transport_pinned = lambda *_args, **_kwargs: b"\x74" * 32

        def fake_infer(*_args, **_kwargs):
            forwarded.append(True)
            raise RuntimeError("synthetic provider failure after resume")

        with patch("timp.client.default_provider_infer", side_effect=fake_infer):
            with pytest.raises(ProviderInferenceError):
                client._chat_single(
                    model="model-b",
                    messages=[{"role": "user", "content": "synthetic resume marker"}],
                    max_tokens=8,
                    temperature=0.0,
                    idem_key=idempotency_key,
                    request_fingerprint=base_fingerprint,
                    cache_salt=None,
                    cand_url=PROVIDER_URL,
                    cand_entry=entry,
                )

    assert forwarded == [True]


@pytest.mark.parametrize("seed_legacy", [True, False], ids=["legacy-to-strict", "changed-strict"])
def test_changed_policy_does_not_return_delivered_cached_result(tmp_path, seed_legacy) -> None:
    database = tmp_path / "buyer.sqlite"
    evm_key = PrivateKey(b"\x35" * 32)
    reader_key = X25519PrivateKey.generate()
    channel_id = b"\x45" * 32
    idempotency_key = "changed-policy-delivered"
    base_fingerprint = _request_fingerprint()
    original_entry = _gpu_entry()

    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        wallet.register_channel(
            chain_id=8453,
            contract=CONTRACT,
            channel_id=channel_id,
            provider_url=PROVIDER_URL,
            provider_addr=PROVIDER,
            meter_addr=METER,
            rates=(100, 50, 200, 200),
            deposit=100_000,
            deadline=int(time.time()) + 3600,
            model="model-b",
        )
        fp_client = object.__new__(TimpClient)
        strict_fingerprint = fp_client._fingerprint_for_entry(
            base_fingerprint, original_entry, "model-b", wallet.get_channel(channel_id)
        )
        stored_fingerprint = base_fingerprint if seed_legacy else strict_fingerprint
        wallet.authorize_or_resume_job(
            idempotency_key=idempotency_key,
            request_fingerprint=stored_fingerprint,
            channel_id=channel_id,
            ceiling=1_000,
            valid_until=int(time.time()) + 300,
            request_salt=b"\x55" * 32,
            job_id=b"\x65" * 32,
        )
        wallet.record_idempotent_delivery(
            idempotency_key,
            {"id": "cached", "model": "model-b", "choices": []},
            1,
        )

    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        client = object.__new__(TimpClient)
        client._wallet = wallet
        client._registry = ProviderRegistry.from_entries(
            [_gpu_entry({**GPU_POLICY, "vbios_version": "96.00.9F.00.02"})]
        )
        client.chain_id = 8453
        client.config = SimpleNamespace(contract_address=CONTRACT)
        with pytest.raises(IdempotencyConflictError):
            client._chat_single(
                model="model-b",
                messages=[{"role": "user", "content": "synthetic resume marker"}],
                max_tokens=8,
                temperature=0.0,
                idem_key=idempotency_key,
                request_fingerprint=base_fingerprint,
                cache_salt=None,
                cand_url=PROVIDER_URL,
                cand_entry=original_entry,
            )


def test_direct_wallet_stream_cannot_resume_gpu_bound_voucher(tmp_path) -> None:
    database = tmp_path / "buyer.sqlite"
    evm_key = PrivateKey(b"\x33" * 32)
    reader_key = X25519PrivateKey.generate()
    channel_id = b"\x43" * 32
    base_fingerprint = _request_fingerprint()
    strict_fingerprint = bind_request_fingerprint_to_gpu_policy(
        base_fingerprint, "ab" * 32
    )

    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        wallet.register_channel(
            chain_id=8453,
            contract=CONTRACT,
            channel_id=channel_id,
            provider_url=PROVIDER_URL,
            provider_addr=PROVIDER,
            meter_addr=METER,
            rates=(100, 50, 200, 200),
            deposit=100_000,
            deadline=int(time.time()) + 3600,
            model="model-b",
        )
        wallet.authorize_or_resume_job(
            idempotency_key="direct-wallet-gpu-resume",
            request_fingerprint=strict_fingerprint,
            channel_id=channel_id,
            ceiling=1_000,
            valid_until=int(time.time()) + 300,
            request_salt=b"\x53" * 32,
            job_id=b"\x63" * 32,
        )

    with BuyerWallet(database, evm_key, reader_key, allow_insecure_http=True) as wallet:
        with pytest.raises(IdempotencyConflictError):
            list(
                wallet.chat_completions_stream(
                    model="model-b",
                    messages=[{"role": "user", "content": "synthetic resume marker"}],
                    max_tokens=8,
                    temperature=0.0,
                    channel_id=channel_id,
                    idempotency_key="direct-wallet-gpu-resume",
                    provider_stream_caller=lambda *_args, **_kwargs: iter(()),
                )
            )
