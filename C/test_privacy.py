import os
import unittest
from cryptography.exceptions import InvalidTag
from private_state import restore, spill


class PrivateStateTests(unittest.TestCase):
    def test_prompt_and_cache_are_session_scoped(self):
        for kind in ('prompt','kv'):
            key, request, plaintext = os.urandom(32), os.urandom(32), b'sensitive private state'
            encrypted = spill(key, request, kind, 1, plaintext)
            self.assertNotIn(plaintext, encrypted)
            self.assertNotEqual(encrypted, spill(key, request, kind, 1, plaintext))
            self.assertEqual(restore(key, request, kind, 1, encrypted), plaintext)
            for wrong in [(os.urandom(32),request,kind,1),(key,os.urandom(32),kind,1),
                          (key,request,'kv' if kind == 'prompt' else 'prompt',1),(key,request,kind,0)]:
                with self.assertRaises(InvalidTag):
                    restore(*wrong,encrypted)
