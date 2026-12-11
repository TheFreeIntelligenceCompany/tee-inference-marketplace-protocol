"""Property-based fuzzing (Hypothesis) and fault-injection chaos tests for TIMP v1.

Covers:
1. Hypothesis property tests on `timp.wire`:
   - `test_fuzz_compute_charge_monotonic_and_exact`
   - `test_fuzz_delivery_encryption_roundtrip_and_tamper`
   - `test_fuzz_eip712_voucher_and_receipt_roundtrip`
   - `test_fuzz_canonical_request_job_id_collision_resistance`
2. Hypothesis randomized stateful chaos test on `AdmissionJournal` & `BuyerWallet`:
   - Concurrent `reserve`, `commit`, `settle`, `retire_expired`, duplicate-job
     attempts, and SQLite WAL restarts asserting capacity invariant
     `0 <= reserved_total <= deposit - confirmed_spent` and zero duplicate commits.
3. End-to-end fault-injection chaos test against local Cancun Anvil:
   - TLS-enabled `ProviderServer` + `BuyerProxyServer` + SPKI-pinned `KeeperService`
   - Simulated dropped HTTP response after provider commit
   - Buyer retry with the same `Idempotency-Key` without double-charging
   - `KeeperService` batch settlement (`settleMany`) alongside a corrupted row
   - `RecoveryReader` recovery of exact plaintext from canonical `RecoveryData` logs
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any, Iterator
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from coincurve import PrivateKey as SigningKey
from eth_utils import keccak, to_checksum_address
from hypothesis import given, settings, strategies as st
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as X25519PrivateKey
from web3 import Web3

from timp.buyer import (
    BuyerProxyServer,
    BuyerWallet,
    InsufficientChannelCapacityError,
    default_provider_infer,
)
from timp.enclave import LocalDevSigner
from timp.keeper import KeeperService
from timp.provider import (
    AdmissionJournal,
    DeterministicDevBackend,
    ProviderConfig,
    ProviderError,
    ProviderServer,
    ProviderService,
    Web3ChannelVerifier,
)
from timp.recovery import RecoveryError, RecoveryReader
from timp.wire import (
    HALF_ORDER,
    RATE_DENOMINATOR,
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    canonical_request_job_id,
    compute_charge,
    decrypt_delivery,
    domain_separator,
    encrypt_delivery,
    envelope_from_dict,
    receipt_digest,
    recover_signer,
    sign_receipt,
    sign_voucher,
    verify_receipt,
    verify_voucher,
    voucher_digest,
)

PROTOCOL_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_OUT = PROTOCOL_ROOT / "contracts" / "out"
MODEL_ID = "timp-chaos-dev-v1"
RATES = (3_000_000, 1_000_000, 2_000_000, 4_000_000)

_UINT32_MAX = (1 << 32) - 1
_UINT64_MAX = (1 << 64) - 1
_UINT128_MAX = (1 << 128) - 1
_ZERO_BYTES32 = b"\x00" * 32

_ST_UINT32 = st.integers(min_value=0, max_value=_UINT32_MAX)
_ST_BYTES32 = st.binary(min_size=32, max_size=32)
_ST_NONZERO_BYTES32 = _ST_BYTES32.filter(lambda b: b != _ZERO_BYTES32)


def _flip_bit(data: bytes, bit_index: int) -> bytes:
    """Return a copy of `data` with a single bit flipped at `bit_index % (len(data) * 8)`."""
    if not data:
        raise ValueError("cannot flip bit in empty bytes")
    total_bits = len(data) * 8
    byte_idx, bit_offset = divmod(bit_index % total_bits, 8)
    mut = bytearray(data)
    mut[byte_idx] ^= 1 << bit_offset
    return bytes(mut)


# ===========================================================================
# 1. Hypothesis Property Tests on timp.wire
# ===========================================================================


@settings(max_examples=100, deadline=None)
@given(
    uncached=_ST_UINT32,
    cached=_ST_UINT32,
    visible=_ST_UINT32,
    reasoning=_ST_UINT32,
    rates=st.tuples(_ST_UINT32, _ST_UINT32, _ST_UINT32, _ST_UINT32),
    delta=st.integers(min_value=1, max_value=10_000_000),
)
def test_fuzz_compute_charge_monotonic_and_exact(
    uncached: int,
    cached: int,
    visible: int,
    reasoning: int,
    rates: tuple[int, int, int, int],
    delta: int,
) -> None:
    counts = MeterCounts(
        uncached=uncached,
        cached=cached,
        visible=visible,
        reasoning=reasoning,
    )
    expected = (
        uncached * rates[0]
        + cached * rates[1]
        + visible * rates[2]
        + reasoning * rates[3]
    ) // RATE_DENOMINATOR

    actual = compute_charge(counts, rates)
    assert actual == expected
    assert actual >= 0
    assert compute_charge(counts.as_tuple(), rates) == actual

    # Monotonicity: incrementing any counter within uint32 bounds must never reduce charge.
    base_values = list(counts.as_tuple())
    for idx in range(4):
        if base_values[idx] < _UINT32_MAX:
            inc = list(base_values)
            inc[idx] = min(_UINT32_MAX, base_values[idx] + delta)
            inc_charge = compute_charge(MeterCounts(*inc), rates)
            assert inc_charge >= actual


@settings(max_examples=50, deadline=None)
@given(
    plaintext=st.binary(min_size=1, max_size=4096),
    channel=_ST_BYTES32,
    job=_ST_NONZERO_BYTES32,
    ct_bit=st.integers(min_value=0, max_value=100_000),
    rk_bit=st.integers(min_value=0, max_value=255),
    ch_bit=st.integers(min_value=0, max_value=255),
    job_bit=st.integers(min_value=0, max_value=255),
    # Restrict reader key bit flip to unclamped bytes 1..30 (bits 8..247) so
    # X25519 scalar clamping never masks the bit flip.
    sk_bit=st.integers(min_value=8, max_value=247),
)
def test_fuzz_delivery_encryption_roundtrip_and_tamper(
    plaintext: bytes,
    channel: bytes,
    job: bytes,
    ct_bit: int,
    rk_bit: int,
    ch_bit: int,
    job_bit: int,
    sk_bit: int,
) -> None:
    reader_sk = X25519PrivateKey.generate()
    encrypted, release_key = encrypt_delivery(channel, job, reader_sk.public_key, plaintext)

    # Exact roundtrip
    recovered = decrypt_delivery(encrypted, release_key, channel, job, reader_sk)
    assert recovered == plaintext

    # Tampering with ciphertext (including nonce or auth tag) must always fail
    bad_ct = _flip_bit(encrypted, ct_bit)
    try:
        decrypt_delivery(bad_ct, release_key, channel, job, reader_sk)
    except (CryptoError, ValueError):
        pass
    else:
        raise AssertionError("decrypt_delivery unexpectedly succeeded on tampered ciphertext")

    # Tampering with release_key must always fail
    bad_rk = _flip_bit(release_key, rk_bit)
    try:
        decrypt_delivery(encrypted, bad_rk, channel, job, reader_sk)
    except (CryptoError, ValueError):
        pass
    else:
        raise AssertionError("decrypt_delivery unexpectedly succeeded on tampered release_key")

    # Tampering with channel AAD binding must always fail
    bad_channel = _flip_bit(channel, ch_bit)
    try:
        decrypt_delivery(encrypted, release_key, bad_channel, job, reader_sk)
    except (CryptoError, ValueError):
        pass
    else:
        raise AssertionError("decrypt_delivery unexpectedly succeeded on tampered channel")

    # Tampering with job AAD binding must always fail
    bad_job = _flip_bit(job, job_bit)
    try:
        decrypt_delivery(encrypted, release_key, channel, bad_job, reader_sk)
    except (CryptoError, ValueError):
        pass
    else:
        raise AssertionError("decrypt_delivery unexpectedly succeeded on tampered job")

    # Tampering with reader private key must always fail
    bad_sk = X25519PrivateKey(_flip_bit(bytes(reader_sk), sk_bit))
    try:
        decrypt_delivery(encrypted, release_key, channel, job, bad_sk)
    except (CryptoError, ValueError):
        pass
    else:
        raise AssertionError("decrypt_delivery unexpectedly succeeded on tampered reader key")


_FUZZ_BUYER_SK = SigningKey()
_FUZZ_BUYER_ADDR = address_from_privkey(_FUZZ_BUYER_SK)
_FUZZ_METER_SK = SigningKey()
_FUZZ_METER_ADDR = address_from_privkey(_FUZZ_METER_SK)


@settings(max_examples=50, deadline=None)
@given(
    chain_id=st.integers(min_value=1, max_value=_UINT64_MAX),
    contract_raw=st.binary(min_size=20, max_size=20),
    channel=_ST_BYTES32,
    job=_ST_NONZERO_BYTES32,
    ceiling=st.integers(min_value=0, max_value=_UINT128_MAX),
    valid_until=st.integers(min_value=0, max_value=_UINT64_MAX),
    uncached=_ST_UINT32,
    cached=_ST_UINT32,
    visible=_ST_UINT32,
    reasoning=_ST_UINT32,
    package_hash=_ST_BYTES32,
    release_hash=_ST_BYTES32,
    sig_bit=st.integers(min_value=0, max_value=65 * 8 - 1),
    field_bit=st.integers(min_value=0, max_value=255),
)
def test_fuzz_eip712_voucher_and_receipt_roundtrip(
    chain_id: int,
    contract_raw: bytes,
    channel: bytes,
    job: bytes,
    ceiling: int,
    valid_until: int,
    uncached: int,
    cached: int,
    visible: int,
    reasoning: int,
    package_hash: bytes,
    release_hash: bytes,
    sig_bit: int,
    field_bit: int,
) -> None:
    contract = to_checksum_address(contract_raw)
    sep = domain_separator(chain_id, contract)

    # --- JobVoucher ---
    voucher = JobVoucher(channel=channel, job=job, ceiling=ceiling, valid_until=valid_until)
    vsig = sign_voucher(_FUZZ_BUYER_SK, sep, voucher)
    assert len(vsig) == 65
    vs_val = int.from_bytes(vsig[32:64], "big")
    assert 0 < vs_val <= HALF_ORDER
    assert vsig[64] in (27, 28)

    v_digest = voucher_digest(sep, voucher)
    assert recover_signer(v_digest, vsig) == _FUZZ_BUYER_ADDR
    assert verify_voucher(sep, voucher, vsig, _FUZZ_BUYER_ADDR)

    # 1-bit tamper in voucher signature must be rejected
    tampered_vsig = _flip_bit(vsig, sig_bit)
    assert not verify_voucher(sep, voucher, tampered_vsig, _FUZZ_BUYER_ADDR)

    # 1-bit tamper in signed voucher payload (channel) must be rejected
    tampered_voucher = JobVoucher(
        channel=_flip_bit(channel, field_bit),
        job=job,
        ceiling=ceiling,
        valid_until=valid_until,
    )
    assert not verify_voucher(sep, tampered_voucher, vsig, _FUZZ_BUYER_ADDR)

    # --- FinalReceipt ---
    counters = MeterCounts(
        uncached=uncached,
        cached=cached,
        visible=visible,
        reasoning=reasoning,
    )
    receipt = FinalReceipt(
        job=job,
        counters=counters,
        package_hash=package_hash,
        release_hash=release_hash,
    )
    rsig = sign_receipt(_FUZZ_METER_SK, sep, channel, receipt)
    assert len(rsig) == 65
    rs_val = int.from_bytes(rsig[32:64], "big")
    assert 0 < rs_val <= HALF_ORDER
    assert rsig[64] in (27, 28)

    r_digest = receipt_digest(sep, channel, receipt)
    assert recover_signer(r_digest, rsig) == _FUZZ_METER_ADDR
    assert verify_receipt(sep, channel, receipt, rsig, _FUZZ_METER_ADDR)

    # 1-bit tamper in receipt signature must be rejected
    tampered_rsig = _flip_bit(rsig, sig_bit)
    assert not verify_receipt(sep, channel, receipt, tampered_rsig, _FUZZ_METER_ADDR)

    # 1-bit tamper in signed receipt payload (package_hash) must be rejected
    tampered_receipt = FinalReceipt(
        job=job,
        counters=counters,
        package_hash=_flip_bit(package_hash, field_bit),
        release_hash=release_hash,
    )
    assert not verify_receipt(sep, channel, tampered_receipt, rsig, _FUZZ_METER_ADDR)


@settings(max_examples=50, deadline=None)
@given(
    salt=_ST_BYTES32,
    salt_bit=st.integers(min_value=0, max_value=255),
    model=st.text(min_size=1, max_size=64),
    content=st.text(min_size=0, max_size=256),
    max_tokens=st.integers(min_value=1, max_value=1_000_000),
    temperature=st.floats(min_value=0.0, max_value=2.0, allow_nan=False, allow_infinity=False),
)
def test_fuzz_canonical_request_job_id_collision_resistance(
    salt: bytes,
    salt_bit: int,
    model: str,
    content: str,
    max_tokens: int,
    temperature: float,
) -> None:
    messages = [{"role": "user", "content": content}]

    base = canonical_request_job_id(
        salt,
        model=model,
        messages=messages,
        max_tokens=max_tokens,
        temperature=temperature,
    )
    again = canonical_request_job_id(
        salt,
        model=model,
        messages=messages,
        max_tokens=max_tokens,
        temperature=temperature,
    )
    assert len(base) == 32
    assert base == again

    # Changing salt must change digest
    diff_salt = canonical_request_job_id(
        _flip_bit(salt, salt_bit),
        model=model,
        messages=messages,
        max_tokens=max_tokens,
        temperature=temperature,
    )
    assert diff_salt != base

    # Changing model must change digest
    diff_model = canonical_request_job_id(
        salt,
        model=model + "-alt",
        messages=messages,
        max_tokens=max_tokens,
        temperature=temperature,
    )
    assert diff_model != base

    # Changing messages must change digest
    diff_messages = canonical_request_job_id(
        salt,
        model=model,
        messages=[{"role": "user", "content": content + "!"}],
        max_tokens=max_tokens,
        temperature=temperature,
    )
    assert diff_messages != base

    # Changing max_tokens must change digest
    diff_max_tokens = canonical_request_job_id(
        salt,
        model=model,
        messages=messages,
        max_tokens=max_tokens + 1,
        temperature=temperature,
    )
    assert diff_max_tokens != base

    # Changing temperature must change digest (both to a distinct float and to None)
    alt_temp = 0.5 if temperature == 0.0 else 0.0
    diff_temp_float = canonical_request_job_id(
        salt,
        model=model,
        messages=messages,
        max_tokens=max_tokens,
        temperature=alt_temp,
    )
    assert diff_temp_float != base

    diff_temp_none = canonical_request_job_id(
        salt,
        model=model,
        messages=messages,
        max_tokens=max_tokens,
        temperature=None,
    )
    assert diff_temp_none != base


# ===========================================================================
# 2. Hypothesis Stateful / Randomized Chaos Test on AdmissionJournal & BuyerWallet
# ===========================================================================


def _build_chaos_envelope(
    *,
    channel: bytes,
    job: bytes,
    ceiling: int,
    valid_until: int,
    actual_charge: int,
    buyer_sk: SigningKey,
    meter_sk: SigningKey,
    reader_sk: X25519PrivateKey,
    sep: bytes,
) -> tuple[JobVoucher, ClaimEnvelope]:
    plaintext = json.dumps({"job": job.hex(), "charge": actual_charge}).encode("utf-8")
    encrypted, release_key = encrypt_delivery(channel, job, reader_sk.public_key, plaintext)
    # With rates=(1_000_000, 1_000_000, 1_000_000, 1_000_000), uncached=actual_charge => charge==actual_charge.
    receipt = FinalReceipt(
        job=job,
        counters=MeterCounts(uncached=actual_charge, cached=0, visible=0, reasoning=0),
        package_hash=keccak(encrypted),
        release_hash=keccak(release_key),
    )
    voucher = JobVoucher(channel=channel, job=job, ceiling=ceiling, valid_until=valid_until)
    env = ClaimEnvelope(
        channel=channel,
        ceiling=ceiling,
        valid_until=valid_until,
        voucher_sig=sign_voucher(buyer_sk, sep, voucher),
        receipt=receipt,
        witness_sig=sign_receipt(meter_sk, sep, channel, receipt),
        encrypted=encrypted,
        release_key=release_key,
    )
    return voucher, env


@settings(max_examples=20, deadline=None)
@given(
    deposit=st.integers(min_value=500, max_value=20_000),
    ops=st.lists(
        st.tuples(
            st.sampled_from(
                [
                    "concurrent_reserve",
                    "commit",
                    "settle",
                    "retire_expired",
                    "duplicate",
                    "restart",
                ]
            ),
            st.integers(min_value=1, max_value=400),
            st.integers(min_value=1, max_value=60),
        ),
        min_size=12,
        max_size=30,
    ),
)
def test_chaos_admission_journal_and_buyer_wallet_invariants(
    deposit: int,
    ops: list[tuple[str, int, int]],
) -> None:
    buyer_sk = SigningKey()
    provider_sk = SigningKey()
    meter_sk = SigningKey()
    reader_sk = X25519PrivateKey.generate()
    buyer_addr = address_from_privkey(buyer_sk)
    provider_addr = address_from_privkey(provider_sk)
    meter_addr = address_from_privkey(meter_sk)
    chain_id = 31337
    contract_addr = "0x3333333333333333333333333333333333333333"
    sep = domain_separator(chain_id, contract_addr)
    unit_rates = (1_000_000, 1_000_000, 1_000_000, 1_000_000)

    base_now = 1_750_000_000
    now = base_now
    deadline = base_now + 100_000
    channel = secrets.token_bytes(32)
    terms = ChannelTerms(
        provider=provider_addr,
        meter=meter_addr,
        reader=bytes(reader_sk.public_key),
        deadline=deadline,
        rates=unit_rates,
    )

    confirmed_spent = 0
    block_seq = 10
    reserved_jobs: dict[bytes, tuple[int, int]] = {}
    committed_jobs: dict[bytes, tuple[int, int, int]] = {}
    all_seen_jobs: list[bytes] = []
    commit_counts: dict[bytes, int] = {}

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        journal_db = tmp / "journal.db"
        wallet_db = tmp / "wallet.db"

        journal = AdmissionJournal(journal_db)
        wallet = BuyerWallet(wallet_db, buyer_sk, reader_sk, allow_insecure_http=True)
        try:
            wallet.register_channel(
                chain_id=chain_id,
                contract=contract_addr,
                channel_id=channel,
                provider_url="http://127.0.0.1:1",
                provider_addr=provider_addr,
                meter_addr=meter_addr,
                rates=unit_rates,
                deposit=deposit,
                deadline=deadline,
                model=MODEL_ID,
            )

            def _assert_invariants() -> None:
                expected_reserved = sum(c for c, _ in reserved_jobs.values()) + sum(
                    c for c, _, _ in committed_jobs.values()
                )
                assert 0 <= expected_reserved <= deposit - confirmed_spent

                summary = journal.channel_summary(channel)
                if summary is not None:
                    j_reserved = int(summary["reserved_ceiling"])
                    assert 0 <= j_reserved <= deposit - confirmed_spent
                    assert j_reserved == expected_reserved

                w_reserved = wallet.outstanding_ceiling(channel)
                assert 0 <= w_reserved <= deposit - confirmed_spent
                assert w_reserved == expected_reserved
                assert wallet.channel_capacity(channel) == deposit - confirmed_spent - w_reserved

                # Zero duplicate job commits in outbox
                outbox_rows = journal.get_outbox(include_settled=True)
                outbox_jobs = [row["job"] for row in outbox_rows]
                assert len(outbox_jobs) == len(set(outbox_jobs))

            for op, amount, ttl_step in ops:
                if op == "concurrent_reserve":
                    # 4 concurrent threads racing to reserve fresh jobs (plus 1 duplicate if available)
                    batch_specs: list[tuple[bytes, int, int, bool]] = []
                    for idx in range(4):
                        if idx == 3 and all_seen_jobs:
                            dup_job = all_seen_jobs[amount % len(all_seen_jobs)]
                            batch_specs.append((dup_job, max(1, amount), min(now + 10 + ttl_step, deadline), True))
                        else:
                            fresh_job = secrets.token_bytes(32)
                            c_val = max(1, (amount + idx * 17) % 400 + 1)
                            v_until = min(now + 10 + ttl_step + idx, deadline)
                            batch_specs.append((fresh_job, c_val, v_until, False))

                    barrier = threading.Barrier(len(batch_specs))

                    def _reserve_worker(
                        spec: tuple[bytes, int, int, bool],
                    ) -> tuple[str, bytes, int, int, bool]:
                        jb, ceil, v_u, is_dup = spec
                        barrier.wait()
                        try:
                            journal.reserve(
                                channel=channel,
                                job=jb,
                                buyer=buyer_addr,
                                terms=terms,
                                confirmed_deposit=deposit,
                                confirmed_spent=confirmed_spent,
                                ceiling=ceil,
                                valid_until=v_u,
                                now=now,
                            )
                            return ("ok", jb, ceil, v_u, is_dup)
                        except ProviderError as exc:
                            return (exc.code, jb, ceil, v_u, is_dup)

                    with ThreadPoolExecutor(max_workers=len(batch_specs)) as pool:
                        results = list(pool.map(_reserve_worker, batch_specs))

                    for status, jb, ceil, v_u, is_dup in results:
                        if is_dup:
                            assert status in ("duplicate_job", "insufficient_channel_balance"), (
                                f"duplicate job unexpectedly returned {status!r}"
                            )
                            continue
                        if status == "ok":
                            # Synchronize winning reservation into BuyerWallet
                            wallet.authorize_job(channel, ceil, v_u, job_id=jb)
                            reserved_jobs[jb] = (ceil, v_u)
                            all_seen_jobs.append(jb)
                        else:
                            assert status in ("capacity_exceeded", "insufficient_channel_balance")

                elif op == "commit":
                    if reserved_jobs:
                        job = next(iter(reserved_jobs))
                        ceil, v_u = reserved_jobs.pop(job)
                        actual_charge = min(ceil, max(1, amount % (ceil + 1)))
                        voucher, env = _build_chaos_envelope(
                            channel=channel,
                            job=job,
                            ceiling=ceil,
                            valid_until=v_u,
                            actual_charge=actual_charge,
                            buyer_sk=buyer_sk,
                            meter_sk=meter_sk,
                            reader_sk=reader_sk,
                            sep=sep,
                        )
                        journal.commit_envelope(
                            envelope=env,
                            buyer=buyer_addr,
                            actual_charge=actual_charge,
                            now=now,
                        )
                        _, verified_charge = wallet.verify_and_decrypt(channel, voucher, env)
                        assert verified_charge == actual_charge

                        commit_counts[job] = commit_counts.get(job, 0) + 1
                        assert commit_counts[job] == 1
                        committed_jobs[job] = (ceil, v_u, actual_charge)

                        # Attempting a second commit of the same job must fail cleanly
                        try:
                            journal.commit_envelope(
                                envelope=env,
                                buyer=buyer_addr,
                                actual_charge=actual_charge,
                                now=now,
                            )
                        except ProviderError as exc:
                            assert exc.code == "missing_reservation"
                        else:
                            raise AssertionError("duplicate commit_envelope unexpectedly succeeded")

                elif op == "settle":
                    if committed_jobs:
                        job = next(iter(committed_jobs))
                        _, _, actual_charge = committed_jobs.pop(job)
                        confirmed_spent += actual_charge
                        block_seq += 1
                        tx_hex = "0x" + secrets.token_hex(32)
                        blk_hex = "0x" + secrets.token_hex(32)
                        acked = journal.ack_settled(
                            channel,
                            job,
                            tx_hash=tx_hex,
                            block_number=block_seq,
                            block_hash=blk_hex,
                            confirmed_spent=confirmed_spent,
                            now=now,
                        )
                        assert acked is True
                        wallet.mark_settled(channel, job, actual_charge)

                elif op == "retire_expired":
                    now += max(1, ttl_step)
                    journal.retire_expired(
                        now=now,
                        confirmed_spent=confirmed_spent,
                        channels=[channel],
                    )
                    expired_reserved = [j for j, (_, v_u) in reserved_jobs.items() if v_u <= now]
                    for j in expired_reserved:
                        reserved_jobs.pop(j)
                        wallet.mark_expired(channel, j, now=now)
                    expired_committed = [j for j, (_, v_u, _) in committed_jobs.items() if v_u <= now]
                    for j in expired_committed:
                        committed_jobs.pop(j)
                        wallet.mark_expired(channel, j, now=now)

                elif op == "duplicate":
                    if all_seen_jobs:
                        dup_job = all_seen_jobs[amount % len(all_seen_jobs)]
                        try:
                            journal.reserve(
                                channel=channel,
                                job=dup_job,
                                buyer=buyer_addr,
                                terms=terms,
                                confirmed_deposit=deposit,
                                confirmed_spent=confirmed_spent,
                                ceiling=1,
                                valid_until=min(now + 20, deadline),
                                now=now,
                            )
                        except ProviderError as exc:
                            assert exc.code == "duplicate_job"
                        else:
                            raise AssertionError("duplicate job reservation unexpectedly succeeded")

                        try:
                            wallet.authorize_job(
                                channel,
                                1,
                                min(now + 20, deadline),
                                job_id=dup_job,
                            )
                        except (ValueError, InsufficientChannelCapacityError):
                            pass
                        else:
                            raise AssertionError("BuyerWallet accepted duplicate job_id")

                elif op == "restart":
                    # Simulate SQLite WAL process restart for both Provider and Buyer
                    journal.close()
                    wallet.close()
                    journal = AdmissionJournal(journal_db)
                    wallet = BuyerWallet(wallet_db, buyer_sk, reader_sk, allow_insecure_http=True)

                _assert_invariants()

            # Final restart verification to ensure SQLite WAL durability
            journal.close()
            wallet.close()
            journal = AdmissionJournal(journal_db)
            wallet = BuyerWallet(wallet_db, buyer_sk, reader_sk, allow_insecure_http=True)
            _assert_invariants()
        finally:
            wallet.close()
            journal.close()


# ===========================================================================
# 3. End-to-End Fault-Injection Chaos Test (with Anvil + TLS + SPKI Pinning)
# ===========================================================================


def _load_artifact(contract_name: str) -> dict[str, Any]:
    path = CONTRACTS_OUT / f"{contract_name}.sol" / f"{contract_name}.json"
    if not path.exists():
        raise FileNotFoundError(
            f"Compiled Foundry artifact not found at {path}. "
            f"Run `forge build` in {PROTOCOL_ROOT / 'contracts'} first."
        )
    return json.loads(path.read_text(encoding="utf-8"))


@contextmanager
def _local_anvil() -> Iterator[tuple[Web3, str]]:
    if shutil.which("anvil") is None:
        raise RuntimeError("`anvil` binary not found in PATH")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    rpc_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            "anvil",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--hardfork",
            "cancun",
            "--chain-id",
            "31337",
            "--mnemonic-random",
            "12",
            "--no-cors",
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
        for _ in range(100):
            if proc.poll() is not None:
                stderr = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
                raise RuntimeError(f"local Anvil failed to start: {stderr}")
            if w3.is_connected():
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("timed out waiting for local Anvil RPC")
        assert w3.eth.chain_id == 31337
        yield w3, rpc_url
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _deploy(
    w3: Web3,
    deployer: str,
    contract_name: str,
    *ctor_args: Any,
) -> tuple[Any, list[dict[str, Any]]]:
    artifact = _load_artifact(contract_name)
    abi = artifact["abi"]
    bytecode = artifact["bytecode"]["object"]
    factory = w3.eth.contract(abi=abi, bytecode=bytecode)
    tx_hash = factory.constructor(*ctor_args).transact({"from": deployer, "gas": 6_000_000})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    assert receipt["status"] == 1, f"failed to deploy {contract_name}"
    return w3.eth.contract(address=receipt["contractAddress"], abi=abi), abi


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    bearer: str,
    idempotency_key: str,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8")
    req = Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {bearer}",
            "Idempotency-Key": idempotency_key,
        },
        method="POST",
    )
    with urlopen(req, timeout=timeout) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        data = json.loads(resp.read().decode("utf-8"))
        return resp.status, headers, data


class TestEndToEndFaultInjectionChaos(unittest.TestCase):
    def test_dropped_response_idempotent_retry_spki_keeper_and_recovery(self) -> None:
        with _local_anvil() as (w3, _rpc_url), tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            deployer = w3.eth.accounts[0]
            provider_addr = w3.eth.accounts[1]
            keeper_addr = w3.eth.accounts[2]

            # 1. Deploy MockUSDC and DeliveryChannel.
            usdc, _ = _deploy(w3, deployer, "MockUSDC")
            channel_contract, delivery_abi = _deploy(w3, deployer, "DeliveryChannel", usdc.address)

            # 2. Fund buyer with ETH + MockUSDC.
            buyer_sk = SigningKey()
            buyer_addr = address_from_privkey(buyer_sk)
            buyer_reader_sk = X25519PrivateKey.generate()
            deposit_amount = 10_000

            w3.eth.wait_for_transaction_receipt(
                w3.eth.send_transaction({"from": deployer, "to": buyer_addr, "value": 10**18})
            )
            w3.eth.wait_for_transaction_receipt(
                usdc.functions.mint(buyer_addr, deposit_amount).transact({"from": deployer})
            )

            # 3. Start TLS-enabled ProviderServer with ephemeral SPKI-pinned cert.
            meter_signer = LocalDevSigner(model_id=MODEL_ID)
            provider_journal = AdmissionJournal(tmp / "provider.db")
            verifier = Web3ChannelVerifier(w3, channel_contract.address, confirmations=1)
            outbox_token = "timp-chaos-outbox-" + secrets.token_hex(8)
            provider_service = ProviderService(
                ProviderConfig(
                    provider_address=provider_addr,
                    chain_id=w3.eth.chain_id,
                    contract_address=channel_contract.address,
                    model_id=MODEL_ID,
                    rates=RATES,
                    min_margin_seconds=30,
                    outbox_bearer_token=outbox_token,
                ),
                signer=meter_signer,
                journal=provider_journal,
                backend=DeterministicDevBackend(model_id=MODEL_ID, reasoning_ratio=0.2),
                verifier=verifier,
            )
            provider_server = ProviderServer(
                ("127.0.0.1", 0),
                provider_service,
                tls_enabled=True,
            )
            self.assertTrue(provider_server.tls_enabled)
            self.assertIsNotNone(provider_server.tls_pubkey_sha256)
            assert provider_server.tls_pubkey_sha256 is not None
            provider_spki = provider_server.tls_pubkey_sha256

            provider_thread = threading.Thread(target=provider_server.serve_forever, daemon=True)
            provider_thread.start()

            # 4. Open channel via BuyerWallet over HTTPS with dev attestation pinning.
            buyer_wallet = BuyerWallet(
                tmp / "buyer.db",
                buyer_sk,
                buyer_reader_sk,
                allow_unverified_dev_attestation=True,
            )
            latest_ts = int(w3.eth.get_block("latest")["timestamp"])
            deadline = max(int(time.time()), latest_ts) + 3600

            ch_id = buyer_wallet.open_channel(
                w3,
                channel_contract.address,
                provider_server.base_url,
                provider_addr,
                meter_signer.address,
                RATES,
                deposit_amount,
                deadline,
                model=MODEL_ID,
                token_address=usdc.address,
            )
            # Mine 1 block so confirmations=1 sees the funded channel.
            w3.provider.make_request("evm_mine", [])

            # 5. Fault-injecting provider_caller:
            #    Lets the first HTTPS /v1/infer commit on ProviderServer, captures the
            #    committed envelope/plaintext, then drops the HTTP response before returning
            #    to BuyerProxyServer!
            fault_state: dict[str, Any] = {
                "drop_next": True,
                "seen_jobs": [],
                "dropped_envelope": None,
            }

            def _fault_injecting_caller(
                provider_url: str,
                payload: dict[str, Any],
                *,
                timeout: float = 30.0,
            ) -> dict[str, Any]:
                fault_state["seen_jobs"].append(payload["voucher"]["job"])
                resp = default_provider_infer(
                    provider_url,
                    payload,
                    timeout=timeout,
                    expected_spki_sha256=provider_spki,
                    expected_meter_addr=meter_signer.address,
                    allow_unverified_dev_attestation=True,
                )
                if fault_state["drop_next"]:
                    fault_state["drop_next"] = False
                    fault_state["dropped_envelope"] = envelope_from_dict(
                        resp["envelope"] if isinstance(resp.get("envelope"), dict) else resp
                    )
                    raise ConnectionError("simulated dropped HTTP response after provider commit")
                return resp

            api_key = "timp-chaos-api-" + secrets.token_hex(8)
            buyer_proxy = BuyerProxyServer(
                ("127.0.0.1", 0),
                buyer_wallet,
                api_key,
                default_max_tokens=24,
                voucher_ttl=600,
                provider_caller=_fault_injecting_caller,
                allow_unverified_dev_attestation=True,
                reconcile_rpc=w3,
                reconcile_chain_id=w3.eth.chain_id,
                reconcile_confirmations=1,
                reconcile_on_startup=False,
            )
            buyer_proxy.start_background()

            try:
                dropped_idem_key = f"chaos-drop-{secrets.token_hex(6)}"
                dropped_body = {
                    "model": MODEL_ID,
                    "messages": [{"role": "user", "content": "Chaos test: drop after commit"}],
                    "max_completion_tokens": 24,
                    "temperature": 0,
                }

                # First attempt: provider commits, then HTTP response is dropped -> buyer gets 502.
                with self.assertRaises(HTTPError) as ctx_drop:
                    _http_post_json(
                        f"{buyer_proxy.base_url}/v1/chat/completions",
                        dropped_body,
                        bearer=api_key,
                        idempotency_key=dropped_idem_key,
                    )
                self.assertEqual(ctx_drop.exception.code, 502)

                self.assertIsNotNone(fault_state["dropped_envelope"])
                dropped_env: ClaimEnvelope = fault_state["dropped_envelope"]
                dropped_job = dropped_env.receipt.job
                expected_dropped_plaintext = decrypt_delivery(
                    dropped_env.encrypted,
                    dropped_env.release_key,
                    ch_id,
                    dropped_job,
                    buyer_reader_sk,
                )
                cap_after_drop = buyer_wallet.channel_capacity(ch_id)
                self.assertEqual(len(provider_journal.get_outbox(include_settled=False)), 1)

                # Retry with the EXACT SAME Idempotency-Key before settlement:
                # - BuyerProxyServer reuses the original job_id/voucher (no extra capacity reserved).
                # - ProviderServer rejects duplicate_job (no double-charge, still only 1 outbox row).
                with self.assertRaises(HTTPError) as ctx_retry:
                    _http_post_json(
                        f"{buyer_proxy.base_url}/v1/chat/completions",
                        dropped_body,
                        bearer=api_key,
                        idempotency_key=dropped_idem_key,
                    )
                self.assertEqual(ctx_retry.exception.code, 502)
                self.assertEqual(len(fault_state["seen_jobs"]), 2)
                self.assertEqual(
                    fault_state["seen_jobs"][0],
                    fault_state["seen_jobs"][1],
                    "retry with same Idempotency-Key must reuse the exact same voucher job_id",
                )
                self.assertEqual(
                    buyer_wallet.channel_capacity(ch_id),
                    cap_after_drop,
                    "retry must NOT double-reserve or double-charge buyer capacity",
                )
                self.assertEqual(
                    len(provider_journal.get_outbox(include_settled=False)),
                    1,
                    "provider outbox must NOT contain duplicate entries for retried job",
                )

                # Send a second normal request to verify mixed batch settlement.
                normal_status, normal_hdrs, normal_resp = _http_post_json(
                    f"{buyer_proxy.base_url}/v1/chat/completions",
                    {
                        "model": MODEL_ID,
                        "messages": [{"role": "user", "content": "Chaos test: healthy companion job"}],
                        "max_completion_tokens": 24,
                        "temperature": 0,
                    },
                    bearer=api_key,
                    idempotency_key=f"chaos-ok-{secrets.token_hex(6)}",
                )
                self.assertEqual(normal_status, 200)
                normal_job = bytes.fromhex(normal_hdrs["x-timp-job"][2:])
                normal_content = normal_resp["choices"][0]["message"]["content"]

                # 6. SPKI-pinned KeeperService polls HTTPS outbox and settles via settleMany
                #    alongside a deliberately corrupted row.
                wrong_pin_keeper = KeeperService(
                    w3,
                    channel_contract,
                    sender=keeper_addr,
                    provider_urls=[provider_server.base_url],
                    auth_headers={"Authorization": f"Bearer {outbox_token}"},
                    allowed_identities_by_origin={
                        provider_server.base_url: [(provider_addr, meter_signer.address)],
                    },
                    origin_tls_pins={provider_server.base_url: _flip_bit(provider_spki, 0)},
                    confirmations=1,
                )
                with self.assertRaises(Exception):
                    wrong_pin_keeper.poll_outbox(provider_server.base_url)

                keeper = KeeperService(
                    w3,
                    channel_contract,
                    sender=keeper_addr,
                    provider_urls=[provider_server.base_url],
                    max_batch=8,
                    deadline_margin_sec=10,
                    auth_headers={"Authorization": f"Bearer {outbox_token}"},
                    allowed_identities_by_origin={
                        provider_server.base_url: [(provider_addr, meter_signer.address)],
                    },
                    origin_tls_pins={provider_server.base_url: provider_spki},
                    confirmations=1,
                )
                polled = keeper.poll_outbox(provider_server.base_url)
                self.assertEqual(len(polled), 2)
                self.assertEqual({env.receipt.job for env in polled}, {dropped_job, normal_job})

                # Construct a deliberately corrupted envelope (bad release_key)
                bad_job = secrets.token_bytes(32)
                corrupted = ClaimEnvelope(
                    channel=dropped_env.channel,
                    ceiling=dropped_env.ceiling,
                    valid_until=dropped_env.valid_until,
                    voucher_sig=dropped_env.voucher_sig,
                    receipt=FinalReceipt(
                        job=bad_job,
                        counters=dropped_env.receipt.counters,
                        package_hash=dropped_env.receipt.package_hash,
                        release_hash=dropped_env.receipt.release_hash,
                    ),
                    witness_sig=dropped_env.witness_sig,
                    encrypted=dropped_env.encrypted,
                    release_key=bytes(32),
                )

                report = keeper.settle_envelopes(
                    [*polled, corrupted],
                    provider_url=provider_server.base_url,
                )
                self.assertEqual(len(report.tx_hashes), 1)
                self.assertEqual(report.settled_count, 2)
                self.assertEqual(report.skipped_count, 1)
                self.assertEqual(report.skipped[0].job, bad_job)

                self.assertTrue(channel_contract.functions.paidJob(ch_id, dropped_job).call())
                self.assertTrue(channel_contract.functions.paidJob(ch_id, normal_job).call())
                self.assertFalse(channel_contract.functions.paidJob(ch_id, bad_job).call())

                # Mine 1 block for confirmations=1 and finalize settlement acks.
                w3.provider.make_request("evm_mine", [])
                finalized = keeper.reconcile_pending()
                self.assertEqual(len(finalized), 2)
                self.assertEqual(keeper.poll_outbox(provider_server.base_url), [])

                # 7. RecoveryReader recovers exact plaintext from canonical RecoveryData logs.
                recovery_reader = RecoveryReader(
                    w3,
                    channel_contract.address,
                    confirmations=1,
                    abi=delivery_abi,
                )
                recovered_dropped = recovery_reader.recover(ch_id, dropped_job, buyer_reader_sk)
                self.assertEqual(recovered_dropped.plaintext, expected_dropped_plaintext)

                recovered_normal = recovery_reader.recover(ch_id, normal_job, buyer_reader_sk)
                self.assertEqual(
                    json.loads(recovered_normal.plaintext.decode("utf-8"))["content"],
                    normal_content,
                )

                # Unrelated reader key must fail recovery decryption.
                with self.assertRaises(RecoveryError):
                    recovery_reader.recover(ch_id, dropped_job, X25519PrivateKey.generate())

                # Post-settlement idempotent retry on BuyerProxyServer recovers from on-chain
                # RecoveryData and serves 200 OK without calling the provider again.
                calls_before_post_settle = len(fault_state["seen_jobs"])
                rec_status, rec_hdrs, rec_body = _http_post_json(
                    f"{buyer_proxy.base_url}/v1/chat/completions",
                    dropped_body,
                    bearer=api_key,
                    idempotency_key=dropped_idem_key,
                )
                self.assertEqual(rec_status, 200)
                self.assertEqual(rec_hdrs["x-timp-job"], "0x" + dropped_job.hex())
                self.assertEqual(
                    rec_body["choices"][0]["message"]["content"],
                    json.loads(expected_dropped_plaintext.decode("utf-8"))["content"],
                )
                self.assertEqual(
                    len(fault_state["seen_jobs"]),
                    calls_before_post_settle,
                    "post-settlement idempotent retry must recover on-chain without calling provider",
                )
            finally:
                buyer_proxy.stop()
                provider_server.shutdown()
                provider_server.server_close()
                provider_thread.join(timeout=5.0)
                buyer_wallet.close()
                provider_journal.close()


if __name__ == "__main__":
    unittest.main()
