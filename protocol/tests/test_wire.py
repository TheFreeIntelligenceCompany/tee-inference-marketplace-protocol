"""Unit tests for TIMP v1 wire types, EIP-712 digests, signatures, encryption, and pricing."""

from __future__ import annotations

import secrets
import unittest

from coincurve import PrivateKey as SigningKey
from eth_abi import encode as abi_encode
from eth_utils import keccak
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as X25519PrivateKey

from timp.wire import (
    DOMAIN_NAME,
    DOMAIN_TYPEHASH,
    DOMAIN_VERSION,
    ERC20_PERMIT_TYPEHASH,
    HALF_ORDER,
    MAX_PACKAGE,
    MIN_PACKAGE,
    OPEN_CHANNEL_TYPEHASH,
    RATE_DENOMINATOR,
    RECEIPT_TYPEHASH,
    VOUCHER_TYPEHASH,
    WITHDRAW_TO_TYPEHASH,
    ChannelTerms,
    ClaimEnvelope,
    FinalReceipt,
    JobVoucher,
    MeterCounts,
    address_from_privkey,
    channel_id,
    compute_charge,
    decrypt_delivery,
    delivery_aad,
    domain_separator,
    encrypt_delivery,
    envelope_from_dict,
    envelope_to_dict,
    erc20_domain_separator,
    erc20_permit_digest,
    open_channel_digest,
    receipt_digest,
    recover_signer,
    request_id,
    sign_digest,
    sign_erc20_permit,
    sign_open_channel_request,
    sign_receipt,
    sign_voucher,
    sign_withdraw_to_request,
    terms_from_dict,
    terms_to_dict,
    typed_digest,
    verify_erc20_permit,
    verify_open_channel_request,
    verify_receipt,
    verify_voucher,
    verify_withdraw_to_request,
    voucher_digest,
    voucher_from_dict,
    voucher_to_dict,
    withdraw_to_digest,
)

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


class TestEIP712AndSignatures(unittest.TestCase):
    def setUp(self) -> None:
        self.chain_id = 31337
        self.contract = "0x1111111111111111111111111111111111111111"
        self.buyer_sk = SigningKey()
        self.buyer = address_from_privkey(self.buyer_sk)
        self.provider_sk = SigningKey()
        self.provider = address_from_privkey(self.provider_sk)
        self.meter_sk = SigningKey()
        self.meter = address_from_privkey(self.meter_sk)
        self.reader_sk = X25519PrivateKey.generate()
        self.terms = ChannelTerms(
            provider=self.provider,
            meter=self.meter,
            reader=bytes(self.reader_sk.public_key),
            deadline=1_800_000_000,
            rates=(3_000_000, 1_000_000, 2_000_000, 4_000_000),
        )
        self.salt = secrets.token_bytes(32)
        self.channel = channel_id(
            self.chain_id, self.contract, self.buyer, self.salt, self.terms, 10_000
        )
        self.sep = domain_separator(self.chain_id, self.contract)
        self.job = request_id(secrets.token_bytes(32), b"policy-v1", b"hello world")

    def test_domain_separator_matches_eip712_spec(self) -> None:
        expected = keccak(
            abi_encode(
                ["bytes32", "bytes32", "bytes32", "uint256", "address"],
                [
                    DOMAIN_TYPEHASH,
                    keccak(text=DOMAIN_NAME),
                    keccak(text=DOMAIN_VERSION),
                    self.chain_id,
                    self.contract,
                ],
            )
        )
        self.assertEqual(self.sep, expected)
        self.assertNotEqual(self.sep, domain_separator(self.chain_id + 1, self.contract))

    def test_voucher_digest_and_signature_roundtrip(self) -> None:
        voucher = JobVoucher(
            channel=self.channel,
            job=self.job,
            ceiling=500,
            valid_until=self.terms.deadline,
        )
        expected_struct = keccak(
            abi_encode(
                ["bytes32", "bytes32", "bytes32", "uint128", "uint64"],
                [VOUCHER_TYPEHASH, self.channel, self.job, 500, self.terms.deadline],
            )
        )
        self.assertEqual(voucher_digest(self.sep, voucher), typed_digest(self.sep, expected_struct))

        sig = sign_voucher(self.buyer_sk, self.sep, voucher)
        self.assertEqual(len(sig), 65)
        self.assertIn(sig[64], (27, 28))
        self.assertLessEqual(int.from_bytes(sig[32:64], "big"), HALF_ORDER)

        self.assertTrue(verify_voucher(self.sep, voucher, sig, self.buyer))
        self.assertFalse(verify_voucher(self.sep, voucher, sig, self.provider))
        self.assertFalse(
            verify_voucher(domain_separator(self.chain_id + 1, self.contract), voucher, sig, self.buyer)
        )

    def test_receipt_digest_and_signature_roundtrip(self) -> None:
        counts = MeterCounts(uncached=100, cached=20, visible=50, reasoning=10)
        pkg_hash = keccak(b"encrypted-package")
        rel_hash = keccak(secrets.token_bytes(32))
        receipt = FinalReceipt(
            job=self.job,
            counters=counts,
            package_hash=pkg_hash,
            release_hash=rel_hash,
        )
        expected_struct = keccak(
            abi_encode(
                ["bytes32", "bytes32", "bytes32", "uint32", "uint32", "uint32", "uint32", "bytes32", "bytes32"],
                [
                    RECEIPT_TYPEHASH,
                    self.channel,
                    self.job,
                    100,
                    20,
                    50,
                    10,
                    pkg_hash,
                    rel_hash,
                ],
            )
        )
        self.assertEqual(
            receipt_digest(self.sep, self.channel, receipt),
            typed_digest(self.sep, expected_struct),
        )

        sig = sign_receipt(self.meter_sk, self.sep, self.channel, receipt)
        self.assertTrue(verify_receipt(self.sep, self.channel, receipt, sig, self.meter))
        self.assertFalse(verify_receipt(self.sep, self.channel, receipt, sig, self.buyer))

    def test_low_s_malleability_and_bad_v_rejected(self) -> None:
        digest = keccak(b"malleability-check")
        sig = sign_digest(self.buyer_sk, digest)
        self.assertEqual(recover_signer(digest, sig), self.buyer)

        # Flip s -> N - s and flip v (27 <-> 28): valid ECDSA malleated sig, MUST be rejected.
        r_bytes = sig[:32]
        s_val = int.from_bytes(sig[32:64], "big")
        high_s = (SECP256K1_N - s_val).to_bytes(32, "big")
        flipped_v = bytes([28 if sig[64] == 27 else 27])
        malleated = r_bytes + high_s + flipped_v
        with self.assertRaises(ValueError):
            recover_signer(digest, malleated)

        # Invalid v (e.g., 0 or 1 instead of 27/28)
        with self.assertRaises(ValueError):
            recover_signer(digest, sig[:64] + bytes([0]))

        # Zero s
        with self.assertRaises(ValueError):
            recover_signer(digest, r_bytes + bytes(32) + bytes([27]))

        # Wrong length
        with self.assertRaises(ValueError):
            recover_signer(digest, sig[:64])

    def test_channel_id_and_request_id_determinism(self) -> None:
        ch1 = channel_id(self.chain_id, self.contract, self.buyer, self.salt, self.terms, 10_000)
        ch2 = channel_id(self.chain_id, self.contract, self.buyer, self.salt, self.terms, 10_000)
        ch_diff_deposit = channel_id(
            self.chain_id, self.contract, self.buyer, self.salt, self.terms, 10_001
        )
        self.assertEqual(ch1, ch2)
        self.assertNotEqual(ch1, ch_diff_deposit)

        salt = secrets.token_bytes(32)
        r1 = request_id(salt, b"pol", b"prompt")
        r2 = request_id(salt, b"pol", b"prompt")
        r3 = request_id(salt, b"pol", b"prompt2")
        self.assertEqual(r1, r2)
        self.assertNotEqual(r1, r3)

    def test_gasless_open_channel_withdraw_and_erc20_permit_roundtrip(self) -> None:
        sig_deadline = 1_800_000_500
        deposit = 50_000
        open_sig = sign_open_channel_request(
            self.buyer_sk,
            self.sep,
            self.buyer,
            self.salt,
            self.terms,
            deposit,
            0,
            sig_deadline,
        )
        expected_open_struct = keccak(
            abi_encode(
                [
                    "bytes32",
                    "address",
                    "bytes32",
                    "address",
                    "address",
                    "bytes32",
                    "uint64",
                    "uint32",
                    "uint32",
                    "uint32",
                    "uint32",
                    "uint8",
                    "uint128",
                    "uint256",
                    "uint256",
                ],
                [
                    OPEN_CHANNEL_TYPEHASH,
                    self.buyer,
                    self.salt,
                    self.terms.provider,
                    self.terms.meter,
                    self.terms.reader,
                    self.terms.deadline,
                    *self.terms.rates,
                    self.terms.auth_mode,
                    deposit,
                    0,
                    sig_deadline,
                ],
            )
        )
        self.assertEqual(
            open_channel_digest(self.sep, self.buyer, self.salt, self.terms, deposit, 0, sig_deadline),
            typed_digest(self.sep, expected_open_struct),
        )
        self.assertTrue(
            verify_open_channel_request(
                self.sep, self.buyer, self.salt, self.terms, deposit, 0, sig_deadline, open_sig
            )
        )
        self.assertFalse(
            verify_open_channel_request(
                self.sep, self.buyer, self.salt, self.terms, deposit + 1, 0, sig_deadline, open_sig
            )
        )
        self.assertFalse(
            verify_open_channel_request(
                self.sep, self.buyer, self.salt, self.terms, deposit, 1, sig_deadline, open_sig
            )
        )

        # WithdrawToWithSig
        recipient = "0x3333333333333333333333333333333333333333"
        w_sig = sign_withdraw_to_request(
            self.buyer_sk, self.sep, self.buyer, recipient, 0, sig_deadline
        )
        expected_w_struct = keccak(
            abi_encode(
                ["bytes32", "address", "address", "uint256", "uint256"],
                [WITHDRAW_TO_TYPEHASH, self.buyer, recipient, 0, sig_deadline],
            )
        )
        self.assertEqual(
            withdraw_to_digest(self.sep, self.buyer, recipient, 0, sig_deadline),
            typed_digest(self.sep, expected_w_struct),
        )
        self.assertTrue(
            verify_withdraw_to_request(self.sep, self.buyer, recipient, 0, sig_deadline, w_sig)
        )
        self.assertFalse(
            verify_withdraw_to_request(
                self.sep, self.buyer, self.provider, 0, sig_deadline, w_sig
            )
        )

        # EIP-2612 ERC20 Permit
        token_addr = "0x2222222222222222222222222222222222222222"
        token_sep = erc20_domain_separator("Mock USD Coin", "2", self.chain_id, token_addr)
        v, r, s = sign_erc20_permit(
            self.buyer_sk, token_sep, self.buyer, self.contract, deposit, 0, sig_deadline
        )
        expected_permit_struct = keccak(
            abi_encode(
                ["bytes32", "address", "address", "uint256", "uint256", "uint256"],
                [ERC20_PERMIT_TYPEHASH, self.buyer, self.contract, deposit, 0, sig_deadline],
            )
        )
        self.assertEqual(
            erc20_permit_digest(token_sep, self.buyer, self.contract, deposit, 0, sig_deadline),
            typed_digest(token_sep, expected_permit_struct),
        )
        self.assertTrue(
            verify_erc20_permit(
                token_sep, self.buyer, self.contract, deposit, 0, sig_deadline, v, r, s
            )
        )
        self.assertFalse(
            verify_erc20_permit(
                token_sep, self.buyer, self.contract, deposit + 1, 0, sig_deadline, v, r, s
            )
        )


class TestDeliveryEncryption(unittest.TestCase):
    def setUp(self) -> None:
        self.channel = secrets.token_bytes(32)
        self.job = secrets.token_bytes(32)
        self.buyer_x25519 = X25519PrivateKey.generate()
        self.other_x25519 = X25519PrivateKey.generate()
        self.plaintext = b'{"choices":[{"message":{"content":"hello confidential world"}}]}'

    def test_encrypt_decrypt_roundtrip(self) -> None:
        encrypted, release_key = encrypt_delivery(
            self.channel, self.job, self.buyer_x25519.public_key, self.plaintext
        )
        self.assertEqual(len(release_key), 32)
        self.assertGreaterEqual(len(encrypted), MIN_PACKAGE)
        self.assertLessEqual(len(encrypted), MAX_PACKAGE)
        self.assertNotIn(self.plaintext, encrypted)

        recovered = decrypt_delivery(
            encrypted, release_key, self.channel, self.job, self.buyer_x25519
        )
        self.assertEqual(recovered, self.plaintext)

        # Also works when passing raw 32-byte keys
        recovered_raw = decrypt_delivery(
            encrypted, release_key, self.channel, self.job, bytes(self.buyer_x25519)
        )
        self.assertEqual(recovered_raw, self.plaintext)

    def test_tamper_rejection_wrong_channel(self) -> None:
        encrypted, release_key = encrypt_delivery(
            self.channel, self.job, self.buyer_x25519.public_key, self.plaintext
        )
        wrong_channel = secrets.token_bytes(32)
        with self.assertRaises((CryptoError, ValueError)):
            decrypt_delivery(encrypted, release_key, wrong_channel, self.job, self.buyer_x25519)

    def test_tamper_rejection_wrong_job(self) -> None:
        encrypted, release_key = encrypt_delivery(
            self.channel, self.job, self.buyer_x25519.public_key, self.plaintext
        )
        wrong_job = secrets.token_bytes(32)
        with self.assertRaises((CryptoError, ValueError)):
            decrypt_delivery(encrypted, release_key, self.channel, wrong_job, self.buyer_x25519)

    def test_tamper_rejection_wrong_reader(self) -> None:
        encrypted, release_key = encrypt_delivery(
            self.channel, self.job, self.buyer_x25519.public_key, self.plaintext
        )
        with self.assertRaises((CryptoError, ValueError)):
            decrypt_delivery(encrypted, release_key, self.channel, self.job, self.other_x25519)

    def test_tamper_rejection_wrong_release_key(self) -> None:
        encrypted, _ = encrypt_delivery(
            self.channel, self.job, self.buyer_x25519.public_key, self.plaintext
        )
        wrong_key = secrets.token_bytes(32)
        with self.assertRaises((CryptoError, ValueError)):
            decrypt_delivery(encrypted, wrong_key, self.channel, self.job, self.buyer_x25519)

    def test_tamper_rejection_corrupted_ciphertext_or_nonce(self) -> None:
        encrypted, release_key = encrypt_delivery(
            self.channel, self.job, self.buyer_x25519.public_key, self.plaintext
        )
        # Flip a byte in the ciphertext body
        tampered_ct = bytearray(encrypted)
        tampered_ct[-1] ^= 0x01
        with self.assertRaises((CryptoError, ValueError)):
            decrypt_delivery(
                bytes(tampered_ct), release_key, self.channel, self.job, self.buyer_x25519
            )

        # Flip a byte in the 24-byte nonce
        tampered_nonce = bytearray(encrypted)
        tampered_nonce[0] ^= 0x80
        with self.assertRaises((CryptoError, ValueError)):
            decrypt_delivery(
                bytes(tampered_nonce), release_key, self.channel, self.job, self.buyer_x25519
            )

    def test_delivery_aad_format(self) -> None:
        aad = delivery_aad(self.channel, self.job, self.buyer_x25519.public_key)
        self.assertTrue(aad.startswith(b"InferenceDeliveryV1/"))
        self.assertEqual(len(aad), len(b"InferenceDeliveryV1/") + 32 + 32 + 32)


class TestPricingAndSerialization(unittest.TestCase):
    def test_pricing_floor_once(self) -> None:
        # Each term individually is < 1_000_000, but their sum is 1_999_999 -> floor once gives 1
        rates = (500_000, 500_000, 500_000, 499_999)
        counts = MeterCounts(1, 1, 1, 1)
        self.assertEqual(compute_charge(counts, rates), 1)

        # Exact boundary: 2_000_000 -> 2
        rates2 = (500_000, 500_000, 500_000, 500_000)
        self.assertEqual(compute_charge(counts, rates2), 2)

        # Sub-unit total floors to 0
        self.assertEqual(compute_charge((1, 0, 0, 0), (RATE_DENOMINATOR - 1, 0, 0, 0)), 0)

        # Matches integration/proxy_settlement/exercise.py:
        # rates = [3_000_000, 1_000_000, 2_000_000, 4_000_000]
        # counts = [3, 0, 4, 1] -> (9 + 0 + 8 + 4) = 21
        self.assertEqual(
            compute_charge(MeterCounts(3, 0, 4, 1), (3_000_000, 1_000_000, 2_000_000, 4_000_000)),
            21,
        )

    def test_json_roundtrip_helpers(self) -> None:
        buyer_sk = SigningKey()
        meter_sk = SigningKey()
        reader_sk = X25519PrivateKey.generate()
        terms = ChannelTerms(
            provider=address_from_privkey(SigningKey()),
            meter=address_from_privkey(meter_sk),
            reader=bytes(reader_sk.public_key),
            deadline=1_900_000_000,
            rates=(3_000_000, 1_000_000, 2_000_000, 4_000_000),
        )
        self.assertEqual(terms_from_dict(terms_to_dict(terms)), terms)

        ch = secrets.token_bytes(32)
        job = secrets.token_bytes(32)
        voucher = JobVoucher(channel=ch, job=job, ceiling=100, valid_until=1_900_000_000)
        self.assertEqual(voucher_from_dict(voucher_to_dict(voucher)), voucher)

        sep = domain_separator(31337, "0x2222222222222222222222222222222222222222")
        encrypted, release_key = encrypt_delivery(ch, job, reader_sk.public_key, b"payload")
        receipt = FinalReceipt(
            job=job,
            counters=MeterCounts(2, 0, 4, 1),
            package_hash=keccak(encrypted),
            release_hash=keccak(release_key),
        )
        env = ClaimEnvelope(
            channel=ch,
            ceiling=100,
            valid_until=1_900_000_000,
            voucher_sig=sign_voucher(buyer_sk, sep, voucher),
            receipt=receipt,
            witness_sig=sign_receipt(meter_sk, sep, ch, receipt),
            encrypted=encrypted,
            release_key=release_key,
        )
        self.assertEqual(envelope_from_dict(envelope_to_dict(env)), env)
        self.assertEqual(env.voucher, voucher)

    def test_validation_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            JobVoucher(channel=secrets.token_bytes(32), job=bytes(32), ceiling=10, valid_until=100)
        with self.assertRaises(ValueError):
            MeterCounts(-1, 0, 0, 0)
        with self.assertRaises(ValueError):
            ClaimEnvelope(
                channel=secrets.token_bytes(32),
                ceiling=10,
                valid_until=100,
                voucher_sig=bytes(65),
                receipt=FinalReceipt(
                    job=secrets.token_bytes(32),
                    counters=MeterCounts(1, 0, 1, 0),
                    package_hash=bytes(32),
                    release_hash=bytes(32),
                ),
                witness_sig=bytes(65),
                encrypted=b"too-short",
                release_key=bytes(32),
            )


if __name__ == "__main__":
    unittest.main()
