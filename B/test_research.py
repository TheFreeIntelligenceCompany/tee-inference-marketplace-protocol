"""Boundary checks on inert, generated local fixtures."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest

from eth_utils import keccak, to_checksum_address
from nacl.exceptions import CryptoError
from nacl.public import SealedBox

from admission import ReservationJournal, validate_funding
from exchange import (MAX_PACKAGE, PrivateKey, SigningKey, checkpoint, context, domain, request_id,
                      sign, unseal, unwrap, voucher_digest)
from stream import Authorizations, run


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.reader, self.slot, self.job = PrivateKey.generate(), secrets.token_bytes(32), secrets.token_bytes(32)
        self.plain = b"the buyer-only fixture response"
        self.r, self.enc, self.release = checkpoint(self.slot, self.job, self.reader.public_key, self.plain,
                                                    (10,4,8,0), True)

    def test_public_release_still_requires_reader(self):
        aad = context(self.slot, self.job, self.reader.public_key)  # an observer can reconstruct this exactly
        inner = unwrap(self.enc[24:], aad, self.enc[:24], self.release)
        self.assertNotIn(self.plain, inner)
        with self.assertRaises(CryptoError):
            SealedBox(PrivateKey.generate()).decrypt(inner)
        self.assertEqual(unseal(self.slot, self.job, self.reader, self.enc, self.release), self.plain)

    def test_context_key_ciphertext_mismatch(self):
        for slot, job, data, key in [(bytes(32), self.job, self.enc, self.release),
                                     (self.slot, bytes(32), self.enc, self.release),
                                     (self.slot, self.job, self.enc[:-1], self.release),
                                     (self.slot, self.job, self.enc, bytes(32))]:
            with self.assertRaises(CryptoError):
                unseal(slot, job, self.reader, data, key)

    def test_boundaries_and_fresh_ciphertext(self):
        _, enc2, rel2 = checkpoint(self.slot, self.job, self.reader.public_key, self.plain, (10,4,8,0), True)
        self.assertNotEqual(enc2, self.enc)
        self.assertNotEqual(rel2, self.release)
        self.assertEqual(keccak(self.enc), self.r.package_hash)
        self.assertEqual(keccak(self.release), self.r.release_hash)
        with self.assertRaises(ValueError):
            checkpoint(self.slot, self.job, self.reader.public_key, bytes(MAX_PACKAGE-203), (0,0,0,0), True)

    def test_private_request_commitment(self):
        policy, prompt = b"model fixture", b"low entropy prompt"
        s1, s2 = secrets.token_bytes(32), secrets.token_bytes(32)
        self.assertNotEqual(request_id(s1, policy, prompt), request_id(s2, policy, prompt))
        self.assertNotEqual(request_id(s1, policy, prompt), request_id(s1, policy+b"a", prompt))

    def test_exposed_release_remains_readable_without_finality(self):
        # An information-flow check. A reader's local decryption has no chain-finality input.
        for canonical_payment in (False, True):
            self.assertEqual(unseal(self.slot, self.job, self.reader, self.enc, self.release), self.plain,
                             msg=f"public material with canonical payment={canonical_payment}")


class VoucherTests(unittest.TestCase):
    def test_signature_replay_and_request_binding(self):
        slot, job = keccak(text="slot"), keccak(text="job")
        key = SigningKey()
        wallet = Authorizations("cumulative", 50, 40, key, slot, job, domain(31337, "0x"+"01"*20))
        sig = sign(key, wallet.digest(0, 8))
        wallet.accept(0, 8, sig)
        with self.assertRaisesRegex(ValueError, "stale"):
            wallet.accept(0, 8, sig)
        with self.assertRaisesRegex(ValueError, "over budget"):
            wallet.accept(8, 48, sign(key, wallet.digest(8, 48)))
        with self.assertRaisesRegex(ValueError, "wrong payer"):
            wallet.accept(8, 16, sign(SigningKey(), wallet.digest(8, 16)))
        other = Authorizations("cumulative", 50, 40, key, slot, bytes(32), wallet.separator)
        with self.assertRaisesRegex(ValueError, "wrong payer"):
            other.accept(0, 8, sig)

    def test_overlapping_intervals(self):
        wallet = Authorizations("per-chunk", 50, 40, SigningKey(), bytes(32), bytes(32),
                                domain(31337, "0x"+"01"*20))
        wallet.before_chunk(0, 8)
        with self.assertRaisesRegex(ValueError, "gap or overlap"):
            wallet.accept(6, 16, sign(wallet.buyer, wallet.digest(6, 16)))

    def test_actual_stream_evidence(self):
        independent, latest, rolling = [run(s, 1000) for s in ("per-chunk", "cumulative", "rolling")]
        self.assertEqual(independent.retained_signatures, 500)
        self.assertEqual(latest.retained_signatures, 1)
        self.assertLess(rolling.signatures, latest.signatures)
        self.assertLessEqual(rolling.peak_authorized_ahead_tokens, 250)


class SlotTests(unittest.TestCase):
    def test_provider_validates_terms_funding_deadline_and_authority(self):
        key = SigningKey()
        buyer = to_checksum_address(keccak(key.public_key.format(compressed=False)[1:])[-20:])
        slot, job, separator = keccak(text="slot"), keccak(text="job"), keccak(text="domain")
        expected = ("provider", "meter", b"reader", (3,1,2,4))
        terms = (*expected[:3], 100, expected[3])
        state = (terms, buyer, 1500, 0, bytes(32), [0]*4, False)
        sig = sign(key, voucher_digest(separator, slot, job, 1200))
        validate_funding(slot, job, 1200, sig, separator, state, expected, 20, 30)
        for budget, auth, required, now in [
                (1600, sig, expected, 20), (1200, sig, expected, 70),
                (1200, sig, ("other", *expected[1:]), 20),
                (1200, sign(SigningKey(), voucher_digest(separator, slot, job, 1200)), expected, 20)]:
            with self.assertRaises(ValueError):
                validate_funding(slot, job, budget, auth, separator, state, required, now, 30)

    def test_two_simultaneous_jobs_share_one_slot(self):
        with TemporaryDirectory() as td:
            path = Path(td) / "admission.sqlite"
            ReservationJournal(path).close()
            start = Barrier(2)
            slot = secrets.token_bytes(32)
            jobs = [secrets.token_bytes(32), secrets.token_bytes(32)]

            def compete(job):
                journal = ReservationJournal(path)
                try:
                    start.wait()
                    return journal.reserve(slot, job)
                finally:
                    journal.close()

            with ThreadPoolExecutor(max_workers=2) as workers:
                outcomes = list(workers.map(compete, jobs))
            self.assertEqual(sum(outcomes), 1)
            restarted = ReservationJournal(path)
            try:
                self.assertTrue(restarted.reserve(slot, jobs[outcomes.index(True)]))
                self.assertFalse(restarted.reserve(slot, jobs[outcomes.index(False)]))
            finally:
                restarted.close()


if __name__ == "__main__":
    unittest.main()
