"""Buyer-wallet storage for opt-in synthetic execution approvals."""

from pathlib import Path
import time

from coincurve import PrivateKey
from eth_utils import keccak
from nacl.public import PrivateKey as ReaderKey
import pytest

from timp.buyer import BuyerWallet, InsufficientChannelCapacityError
from timp.execution_approval import SyntheticApproval
from timp.wire import AUTH_EIP1271, address_from_privkey


CHAIN_ID = 31337
CONTRACT = "0x3333333333333333333333333333333333333333"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)
CHANNEL = b"\x11" * 32


def _approval(seed: bytes = b"synthetic-job") -> SyntheticApproval:
    return SyntheticApproval(
        private_job=keccak(seed),
        model_id=keccak(b"model"),
        runtime_id=keccak(b"runtime"),
        settings_id=keccak(b"normalized-settings"),
        policy_id=keccak(b"policy"),
        generation=1,
        attestation_ref=keccak(b"attestation-reference"),
        execution_signer=address_from_privkey(PrivateKey(b"\x01" * 32)),
    )


def _register(wallet: BuyerWallet, channel_id: bytes = CHANNEL, *, chain_id: int = CHAIN_ID, auth_mode: int = 0, reader_pk: bytes | None = None, deposit: int = 10_000) -> int:
    now = int(time.time())
    wallet.register_channel(
        chain_id=chain_id,
        contract=CONTRACT,
        channel_id=channel_id,
        provider_url="http://127.0.0.1:1",
        provider_addr=address_from_privkey(PrivateKey()),
        meter_addr=address_from_privkey(PrivateKey()),
        rates=RATES,
        deposit=deposit,
        deadline=now + 3600,
        auth_mode=auth_mode,
        reader_pk=reader_pk,
    )
    return now


def _create(wallet: BuyerWallet, approval: SyntheticApproval, *, ceiling: int = 2_000, valid_until: int | None = None):
    return wallet.authorize_job(
        CHANNEL,
        ceiling=ceiling,
        valid_until=valid_until or int(time.time()) + 120,
        job_id=approval.job_id,
        synthetic_approval=approval,
    )


def test_synthetic_approval_survives_restart_and_exact_retry(tmp_path: Path) -> None:
    buyer_sk = PrivateKey()
    reader_sk = ReaderKey.generate()
    approval = _approval()
    db_path = tmp_path / "buyer.db"
    with BuyerWallet(db_path, buyer_sk, reader_sk) as wallet:
        _register(wallet, reader_pk=bytes(reader_sk.public_key), deposit=5_000)
        voucher, signature = _create(wallet, approval)
        assert wallet.channel_capacity(CHANNEL) == 3_000
        assert wallet.list_synthetic_jobs(CHANNEL) == [approval.job_id]
        record = wallet._db.execute(
            "SELECT approval FROM synthetic_approvals WHERE channel_id = ? AND job_id = ?",
            (CHANNEL, approval.job_id),
        ).fetchone()
        assert bytes(record["approval"]) == approval.to_bytes()
        assert b"prompt" not in bytes(record["approval"])

    with BuyerWallet(db_path, buyer_sk, reader_sk) as reopened:
        retained = reopened.get_synthetic_approval(CHANNEL, approval.job_id)
        assert retained.expected_context["job_id"] == approval.job_id
        assert retained.voucher == voucher
        assert retained.voucher_signature == signature
        retry_voucher, retry_signature = _create(
            reopened, approval, valid_until=voucher.valid_until
        )
        assert (retry_voucher, retry_signature) == (voucher, signature)
        assert reopened.channel_capacity(CHANNEL) == 3_000


def test_synthetic_retry_rejects_changed_amount_window_or_approval(tmp_path: Path) -> None:
    reader_sk = ReaderKey.generate()
    with BuyerWallet(tmp_path / "buyer.db", PrivateKey(), reader_sk) as wallet:
        now = _register(wallet, reader_pk=bytes(reader_sk.public_key), deposit=5_000)
        approval = _approval()
        _create(wallet, approval, ceiling=2_000, valid_until=now + 120)
        with pytest.raises(ValueError, match="retry"):
            _create(wallet, approval, ceiling=2_001, valid_until=now + 120)
        with pytest.raises(ValueError, match="retry"):
            _create(wallet, approval, ceiling=2_000, valid_until=now + 121)
        with pytest.raises(ValueError, match="job_id"):
            wallet.authorize_job(
                CHANNEL,
                ceiling=2_000,
                valid_until=now + 120,
                job_id=approval.job_id,
                synthetic_approval=_approval(b"different approved inputs"),
            )


def test_synthetic_approval_atomic_rollback_and_capacity(tmp_path: Path) -> None:
    reader_sk = ReaderKey.generate()
    with BuyerWallet(tmp_path / "buyer.db", PrivateKey(), reader_sk) as wallet:
        _register(wallet, reader_pk=bytes(reader_sk.public_key), deposit=4_000)
        first = _approval(b"first committed synthetic job")
        _create(wallet, first, ceiling=1_000)
        wallet._db.execute(
            """
            CREATE TRIGGER fail_synthetic_insert BEFORE INSERT ON synthetic_approvals
            BEGIN SELECT RAISE(ABORT, 'forced approval insert failure'); END
            """
        )
        approval = _approval(b"transaction rollback synthetic job")
        with pytest.raises(ValueError, match="synthetic authorization transaction failed"):
            _create(wallet, approval, ceiling=1_500)
        assert wallet.get_voucher(CHANNEL, approval.job_id) is None
        assert wallet.channel_capacity(CHANNEL) == 3_000
        wallet._db.execute("DROP TRIGGER fail_synthetic_insert")

        _create(wallet, approval, ceiling=1_500)
        with pytest.raises(InsufficientChannelCapacityError):
            _create(wallet, _approval(b"overclaim"), ceiling=1_501)
        assert wallet.channel_capacity(CHANNEL) == 1_500


def test_synthetic_table_creation_rolls_back_with_failed_voucher_write(tmp_path: Path) -> None:
    reader_sk = ReaderKey.generate()
    with BuyerWallet(tmp_path / "buyer.db", PrivateKey(), reader_sk) as wallet:
        _register(wallet, reader_pk=bytes(reader_sk.public_key))
        assert not wallet._synthetic_approvals_table_exists_unlocked(wallet._db)
        wallet._db.execute(
            """
            CREATE TRIGGER fail_voucher_insert BEFORE INSERT ON vouchers
            BEGIN SELECT RAISE(ABORT, 'forced voucher insert failure'); END
            """
        )
        with pytest.raises(ValueError, match="synthetic authorization transaction failed"):
            _create(wallet, _approval())
        assert not wallet._synthetic_approvals_table_exists_unlocked(wallet._db)
        assert wallet.channel_capacity(CHANNEL) == 10_000


def test_legacy_authorization_coexists_without_eager_synthetic_schema(tmp_path: Path) -> None:
    reader_sk = ReaderKey.generate()
    with BuyerWallet(tmp_path / "buyer.db", PrivateKey(), reader_sk) as wallet:
        now = _register(wallet, reader_pk=bytes(reader_sk.public_key), deposit=5_000)
        assert wallet.list_synthetic_jobs(CHANNEL) == []
        assert not wallet._synthetic_approvals_table_exists_unlocked(wallet._db)
        legacy_voucher, _ = wallet.authorize_job(CHANNEL, 1_000, now + 100)
        assert wallet.get_voucher(CHANNEL, legacy_voucher.job) is not None
        assert wallet.list_synthetic_jobs(CHANNEL) == []
        assert not wallet._synthetic_approvals_table_exists_unlocked(wallet._db)
        synthetic, _ = _create(wallet, _approval(), ceiling=1_000)
        assert wallet.channel_capacity(CHANNEL) == 3_000
        assert wallet.list_synthetic_jobs(CHANNEL) == [synthetic.job]


def test_synthetic_approval_rejects_corruption_and_wrong_channel_mode(tmp_path: Path) -> None:
    reader_sk = ReaderKey.generate()
    with BuyerWallet(tmp_path / "buyer.db", PrivateKey(), reader_sk) as wallet:
        _register(wallet, reader_pk=bytes(reader_sk.public_key))
        approval = _approval()
        _create(wallet, approval)
        wallet._db.execute(
            "UPDATE synthetic_approvals SET approval = ? WHERE channel_id = ? AND job_id = ?",
            (b"corrupt", CHANNEL, approval.job_id),
        )
        with pytest.raises(ValueError, match="retained synthetic approval is invalid"):
            wallet.get_synthetic_approval(CHANNEL, approval.job_id)

        other = b"\x33" * 32
        _register(wallet, other, chain_id=1, reader_pk=bytes(reader_sk.public_key))
        with pytest.raises(ValueError, match="chain 31337"):
            wallet.authorize_job(
                other,
                ceiling=1_000,
                valid_until=int(time.time()) + 120,
                job_id=_approval(b"wrong-chain").job_id,
                synthetic_approval=_approval(b"wrong-chain"),
            )
        eip1271 = b"\x44" * 32
        _register(wallet, eip1271, auth_mode=AUTH_EIP1271, reader_pk=bytes(reader_sk.public_key))
        with pytest.raises(ValueError, match="EOA channel"):
            wallet.authorize_job(
                eip1271,
                ceiling=1_000,
                valid_until=int(time.time()) + 120,
                job_id=_approval(b"wrong-auth").job_id,
                synthetic_approval=_approval(b"wrong-auth"),
            )
        wrong_reader = ReaderKey.generate()
        wrong_reader_channel = b"\x55" * 32
        _register(
            wallet,
            wrong_reader_channel,
            reader_pk=bytes(wrong_reader.public_key),
        )
        wrong_reader_approval = _approval(b"wrong-reader")
        with pytest.raises(ValueError, match="reader key does not match"):
            wallet.authorize_job(
                wrong_reader_channel,
                ceiling=1_000,
                valid_until=int(time.time()) + 120,
                job_id=wrong_reader_approval.job_id,
                synthetic_approval=wrong_reader_approval,
            )
        assert wallet.get_voucher(wrong_reader_channel, wrong_reader_approval.job_id) is None


def test_expired_pending_approval_remains_retrievable_but_cannot_be_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reader_sk = ReaderKey.generate()
    clock = [int(time.time())]
    monkeypatch.setattr("timp.buyer.time.time", lambda: clock[0])
    with BuyerWallet(tmp_path / "buyer.db", PrivateKey(), reader_sk) as wallet:
        _register(wallet, reader_pk=bytes(reader_sk.public_key), deposit=5_000)
        approval = _approval()
        voucher, signature = _create(wallet, approval, ceiling=2_000, valid_until=clock[0] + 10)
        clock[0] += 20
        retained = wallet.get_synthetic_approval(CHANNEL, approval.job_id)
        assert retained.voucher == voucher
        assert retained.voucher_signature == signature
        with pytest.raises(ValueError, match="already expired"):
            _create(wallet, approval, ceiling=2_000, valid_until=voucher.valid_until)
