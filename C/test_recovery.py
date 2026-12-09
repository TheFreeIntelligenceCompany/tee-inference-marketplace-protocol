import json
import multiprocessing
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from economics import simulate
from recovery import Journal, Refused


def die_while_publishing(path, key):
    Journal(path).checkpoint(1, 0, 1, key, b"hi", fault=lambda: os._exit(29))


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "external.sqlite"
        self.ledger = Journal(self.path)
        self.request = self.ledger.open(64, 10)
        self.key = AESGCM.generate_key(256)
        self.epoch = self.ledger.migrate()

    def checkpoint(self, prev=0, chunk=b"hi", epoch=None, now=1):
        return self.ledger.checkpoint(self.epoch if epoch is None else epoch, prev, now, self.key, chunk)

    def read(self, seq, key=None):
        t = self.ledger.transcript(seq)
        return self.ledger.decode(bytes.fromhex(t['request']), seq, key or self.key,
                                  bytes.fromhex(t['ciphertext']), bytes.fromhex(t['release']))

    def test_buyer_disappears_after_initial_authorization(self):
        self.checkpoint()
        self.assertEqual(self.ledger.claim(8), 2)
        self.assertEqual(self.ledger.claim(9), 0)
        self.ledger.timeout(10)
        self.assertEqual(self.read(2), b'hi')
        self.assertEqual(self.ledger.state()['refund'], 62)

    def test_provider_disappears_before_checkpoint(self):
        self.ledger.timeout(10)
        self.assertEqual(self.ledger.state()['refund'], 64)

    def test_provider_disappears_after_checkpoint(self):
        self.checkpoint()
        keeper = Journal(self.path)
        self.assertEqual(keeper.claim(9), 2)
        keeper.timeout(10)
        self.assertEqual(self.read(2), b'hi')

    def test_missed_claim_deadline(self):
        self.checkpoint()
        with self.assertRaises(Refused):
            self.ledger.claim(10)
        self.ledger.timeout(11)
        with self.assertRaises(Refused):
            self.ledger.transcript(2)
        self.assertEqual(self.ledger.state()['refund'], 64)

    def test_crash_mid_write_then_restart(self):
        process = multiprocessing.get_context('spawn').Process(target=die_while_publishing, args=(self.path,self.key))
        process.start()
        process.join(10)
        self.assertEqual(process.exitcode, 29)
        self.assertEqual(self.ledger.state()['seq'], 0)
        self.assertEqual(self.checkpoint(), 2)

    def test_clone_conflicts_and_migration_fence(self):
        def attempt(text):
            try:
                return self.checkpoint(chunk=text)
            except Refused:
                return 0
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(attempt,[b'aa',b'bb'])), [0,2])
        new_epoch = self.ledger.migrate()
        with self.assertRaises(Refused):
            self.checkpoint(2)
        self.checkpoint(2, epoch=new_epoch)
        self.assertEqual(self.ledger.claim(2), 4)
        self.assertIn(self.read(4), [b'aahi',b'bbhi'])

    def test_cancel_serializes_with_publication(self):
        def work():
            try:
                return self.checkpoint()
            except Refused:
                return 0
        with ThreadPoolExecutor(max_workers=2) as pool:
            checkpoint = pool.submit(work)
            cancellation = pool.submit(self.ledger.cancel)
            self.assertEqual(checkpoint.result(), cancellation.result())
        with self.assertRaises(Refused):
            self.checkpoint(self.ledger.state()['seq'])
        self.assertEqual(self.ledger.claim(3), self.ledger.state()['seq'])

    def test_authorization_and_clock_bounds(self):
        for kwargs in [dict(chunk=b'x'*65),dict(chunk=b''),dict(now=10)]:
            with self.assertRaises(Refused):
                self.checkpoint(**kwargs)
        with self.assertRaises(Refused):
            self.ledger.timeout(9)

    def test_public_transcript_and_buyer_binding(self):
        self.checkpoint(chunk=b'sensitive output')
        self.ledger.claim(9)
        public = self.ledger.transcript(16)
        self.assertEqual(set(public), {'request','seq','ciphertext','release','digest'})
        self.assertNotIn(b'sensitive output'.hex(), json.dumps(public))
        with self.assertRaises(InvalidTag):
            self.read(16, AESGCM.generate_key(256))
        with self.assertRaises(InvalidTag):
            self.ledger.decode(os.urandom(32),16,self.key,bytes.fromhex(public['ciphertext']),bytes.fromhex(public['release']))

    def test_local_snapshot_rewind_is_insufficient(self):
        self.checkpoint()
        old_offset = self.ledger.state()['seq']
        self.checkpoint(old_offset,b'next')
        with self.assertRaises(Refused):
            self.checkpoint(old_offset,b'stale')
        self.assertEqual(self.ledger.claim(3), 6)

    def test_admission_bounds_and_sybil_limit(self):
        base, guarded, many = simulate(False), simulate(True), simulate(True, identities=8)
        self.assertGreater(guarded['honest_served'],base['honest_served'])
        self.assertEqual(many['honest_served'], 0)
        self.assertLess(guarded['bad_offers_selected'], base['bad_offers_selected'])
        self.assertEqual(guarded['honest_disputes'],100)
