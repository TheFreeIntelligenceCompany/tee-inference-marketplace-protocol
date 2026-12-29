from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace

import pytest
from eth_utils import keccak
from nacl.public import PrivateKey as X25519PrivateKey

from timp.recovery import RecoveredDelivery, RecoveryReader
from timp.wire import encrypt_delivery


def _recover_legacy_delivery():
    """Exercise the real v1 event-pair and decryption path with synthetic chain data."""
    reader_key = X25519PrivateKey.generate()
    channel = keccak(b"legacy v1 channel")
    job = keccak(b"legacy v1 job")
    legacy_plaintext = b"legacy v1 plaintext without an execution statement".ljust(128, b" ")
    encrypted, release = encrypt_delivery(
        channel, job, bytes(reader_key.public_key), legacy_plaintext
    )
    tx_hash = keccak(b"synthetic canonical transaction")
    block_hash = keccak(b"synthetic canonical block")
    delivered = SimpleNamespace(
        transactionHash=tx_hash,
        blockHash=block_hash,
        args=SimpleNamespace(
            packageHash=keccak(encrypted),
            amount=17,
        ),
    )
    recovery = SimpleNamespace(
        transactionHash=tx_hash,
        blockHash=block_hash,
        args=SimpleNamespace(encrypted=encrypted, release=release),
    )

    reader = RecoveryReader.__new__(RecoveryReader)
    reader.contract = SimpleNamespace(
        events=SimpleNamespace(Delivered="Delivered", RecoveryData="RecoveryData")
    )
    reader.w3 = SimpleNamespace(
        eth=SimpleNamespace(
            get_transaction_receipt=lambda _tx_hash: SimpleNamespace(
                status=1, blockNumber=12, blockHash=block_hash
            ),
            get_block=lambda _block: SimpleNamespace(hash=block_hash),
        )
    )
    anchor = SimpleNamespace(number=12, hash=block_hash)
    reader.anchor_block = lambda: anchor
    reader._get_logs_range = lambda event, **_kwargs: (
        [delivered] if event == "Delivered" else [recovery]
    )
    reader.verify_canonical = lambda _anchor: None
    result = reader.recover(channel, job, reader_key)
    return result, legacy_plaintext


def test_legacy_v1_recovery_is_explicitly_labeled_without_execution_verification():
    result, expected_plaintext = _recover_legacy_delivery()

    assert isinstance(result, RecoveredDelivery)
    assert result.plaintext == expected_plaintext
    assert result.amount == 17
    assert result.assurance == "v1_delivery_only_execution_unverified"


def test_legacy_recovery_assurance_cannot_be_supplied_or_upgraded_by_caller():
    result, _ = _recover_legacy_delivery()

    with pytest.raises((FrozenInstanceError, AttributeError)):
        result.assurance = "execution_verified"
    with pytest.raises(TypeError):
        replace(result, assurance="execution_verified")
    with pytest.raises(TypeError):
        RecoveredDelivery(
            channel=result.channel,
            job=result.job,
            plaintext=result.plaintext,
            amount=result.amount,
            package_hash=result.package_hash,
            release_hash=result.release_hash,
            tx_hash=result.tx_hash,
            block_number=result.block_number,
            block_hash=result.block_hash,
            assurance="execution_verified",
        )
