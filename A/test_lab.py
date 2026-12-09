import copy
import json
from pathlib import Path
import shutil
import tempfile
import time
import unittest

from cryptography.exceptions import InvalidSignature
import dcap_qvl
import hardware
from lab import (FILES, MODEL, Engine, FixtureVerifier, Loaded, Ed25519PrivateKey,
                 identity, issue, pub, signed, snapshot, verify_usage)


class AttestedFixture(unittest.TestCase):
    def setUp(self):
        self.cpu, self.gpu, self.key = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.mid = identity(snapshot(MODEL))
        self.model = Loaded(MODEL, self.mid)
        self.topology = ("rank-0", "rank-1", "switch-0")
        self.verifier = FixtureVerifier(pub(self.cpu), pub(self.gpu), self.topology, self.mid)

    def evidence(self, **kw):
        args = dict(cpu=self.cpu, gpu=self.gpu, key=self.key, model_id=self.mid,
                    challenge="buyer-1", topology=self.topology, now=100)
        return issue(**{**args, **kw})

    def accept(self, bundle=None, challenge="buyer-1", now=100):
        return self.verifier.verify(self.evidence() if bundle is None else bundle, challenge, now)

    def test_a1_authenticated_independent_roots(self):
        self.assertEqual(self.accept().session_key, pub(self.key))

    def test_a1_reject_other_cpu_and_gpu_roots(self):
        wrong = Ed25519PrivateKey.generate()
        for name in ("cpu", "gpu"):
            with self.subTest(root=name), self.assertRaises(InvalidSignature):
                self.accept(self.evidence(**{name: wrong}))

    def test_a1_nonce_replay_and_cross_context(self):
        self.assertRaisesRegex(ValueError, "nonce", self.accept, self.evidence(challenge="other"))
        self.accept()
        self.assertRaisesRegex(ValueError, "spent", self.accept)

    def test_a2_model_substitution(self):
        for name in FILES:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "model"
                shutil.copytree(MODEL, root)
                (root / name).write_bytes(b"[]")
                self.assertRaisesRegex(ValueError, "commitment", Loaded, root, self.mid)

    def test_a2_load_then_replace_keeps_checked_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "model"
            shutil.copytree(MODEL, root)
            model = Loaded(root, self.mid)
            (root / "weights.json").write_text("[[1]]")
            self.assertEqual(model.step(0, 1), 1)

    def test_a3_ranked_vocabulary_projection(self):
        for rank_count in (1, 2, 3, 4):
            self.assertEqual([self.model.step(i, rank_count) for i in range(4)], [1, 2, 3, 0])

    def test_a3_partial_duplicate_or_reordered_inventory(self):
        for topology in (self.topology[:1], self.topology[:-1], self.topology[::-1],
                         (self.topology[0], self.topology[0], self.topology[2])):
            with self.subTest(topology=topology), self.assertRaisesRegex(ValueError, "inventory"):
                self.accept(self.evidence(topology=topology))

    def test_a3_rebound_devices(self):
        body, _, quote = self.evidence()
        foreign = self.evidence(challenge="outsider")[1]
        self.assertRaisesRegex(ValueError, "binding", self.accept, (body, foreign, quote))

    def test_a4_meter_cache_and_generation(self):
        lease = self.accept()
        engine = Engine(self.model, self.key, 2)
        for i, (tenant, hits) in enumerate((("a", 0), ("a", 2), ("b", 0))):
            visible, receipt = engine.run("red blue", tenant=tenant, request=str(i), limit=5, reasoning=2)
            body = verify_usage(lease, receipt, visible, str(i), 2, 5)
            self.assertEqual((body["input"], body["cached"], body["output"], body["reasoning"]),
                             (2, hits, 3, 2))

    def test_a4_reject_fabricated_counts_and_substitution(self):
        lease = self.accept()
        visible, receipt = Engine(self.model, self.key).run("red", tenant="a", request="1", limit=4)
        for field in ("input", "cached", "reasoning", "output"):
            modified = copy.deepcopy(receipt)
            modified["body"][field] += 1
            with self.subTest(field=field), self.assertRaises(InvalidSignature):
                verify_usage(lease, modified, visible, "1", 1, 4)
        for output, rid in ((visible, "2"), (visible[::-1], "1")):
            with self.assertRaises(ValueError):
                verify_usage(lease, receipt, output, rid, 1, 4)
        for k, n in (("input", 0), ("cached", 2), ("output", -1), ("reasoning", 1)):
            inflated = signed(self.key, "fixture/usage/v1", {**receipt["body"], k: n})
            with self.subTest(field=k), self.assertRaises(ValueError):
                verify_usage(lease, inflated, visible, "1", 1, 4)

    def test_a4_limit_compromised_runtime_can_lie_about_private_cache(self):
        lease = self.accept()
        visible, receipt = Engine(self.model, self.key).run("red", tenant="a", request="1", limit=4)
        dishonest = signed(self.key, "fixture/usage/v1", {**receipt["body"], "cached": 1})
        self.assertEqual(verify_usage(lease, dishonest, visible, "1", 1, 4)["cached"], 1)

    def test_a6_expiry_and_firmware_revocation(self):
        self.assertRaisesRegex(ValueError, "window", self.accept, None, "buyer-1", 220)
        lease = self.accept()
        self.verifier.check_lease(lease, 219)
        self.assertRaisesRegex(ValueError, "inactive", self.verifier.check_lease, lease, 220)
        self.verifier.revoked_firmware.add("fixture-r1")
        self.assertRaisesRegex(ValueError, "inactive", self.verifier.check_lease, lease, 101)
        self.assertRaisesRegex(ValueError, "firmware", self.accept,
                               self.evidence(challenge="new"), "new")

    def test_a6_restart_key_rotation_rollback_upgrade(self):
        lease = self.accept()
        self.verifier.revoked_keys.add(pub(self.key))
        self.assertRaisesRegex(ValueError, "inactive", self.verifier.check_lease, lease, 101)
        self.assertRaisesRegex(ValueError, "revoked key", self.accept,
                               self.evidence(challenge="two"), "two")
        new = Ed25519PrivateKey.generate()
        self.verifier.minimum_generation = 2
        self.assertRaisesRegex(ValueError, "unexpected generation", self.accept,
                               self.evidence(challenge="two", key=new), "two")
        self.assertRaisesRegex(ValueError, "model pin", self.accept,
                               self.evidence(challenge="two", key=new, generation=2, model_id="upgrade"), "two")
        self.verifier.model_id = "upgrade"
        new_lease = self.accept(self.evidence(challenge="two", key=new, generation=2, model_id="upgrade"), "two")
        self.verifier.check_lease(new_lease, 101)

    def test_a6_unapproved_future_epoch_or_competing_key(self):
        self.accept()
        other = Ed25519PrivateKey.generate()
        for gen in (1, 3):
            with self.subTest(gen=gen), self.assertRaises(ValueError):
                self.accept(self.evidence(challenge="new", key=other, generation=gen), "new")

    def test_a6_guest_snapshot_cannot_restore_external_spent_challenge(self):
        snapshot_before_admission = copy.deepcopy(self.evidence())
        self.accept()
        self.assertRaisesRegex(ValueError, "spent", self.accept, snapshot_before_admission)


class VendorEvidence(unittest.TestCase):
    def test_a1_historical_dcap(self):
        self.assertFalse(hardware.archive()["live_inference_verified"])

    def test_a1_dcap_rejects_modified_quote(self):
        collateral = dcap_qvl.QuoteCollateralV3.from_json(
            (hardware.ARCHIVE / "tdx_quote_collateral.json").read_text())
        quote = bytearray((hardware.ARCHIVE / "tdx_quote").read_bytes())
        quote[70] ^= 1
        with self.assertRaises(Exception):
            hardware.tdx_quote(bytes(quote), collateral, hardware.ARCHIVE_TIME)

    def test_a6_archived_collateral_expires(self):
        collateral = dcap_qvl.QuoteCollateralV3.from_json(
            (hardware.ARCHIVE / "tdx_quote_collateral.json").read_text())
        with self.assertRaises(Exception):
            hardware.tdx_quote((hardware.ARCHIVE / "tdx_quote").read_bytes(), collateral, 1800000000)

    def test_a1_hardware_challenge_requires_buyer_state(self):
        db = hardware.state_db(":memory:")
        with self.assertRaisesRegex(ValueError, "challenge"):
            hardware.verify_live({"binding": {"nonce": "unknown"}}, {}, db)
        token = hardware.challenge(db)
        db.execute("UPDATE challenges SET issued=?", (int(time.time()) - 301,))
        with self.assertRaisesRegex(ValueError, "challenge"):
            hardware.verify_live({"binding": {"nonce": token}}, {}, db)

    def test_a1_gpu_policy_rejects_inert_firmware_and_debug_variants(self):
        nonce = "ab" * 32
        policy = {"gpu_ueid": "1", "gpu_hwmodel": "test", "gpu_driver": "r1", "gpu_vbios": "v1"}
        gpu = {"x-nvidia-device-type": "gpu", "secboot": True, "dbgstat": "disabled",
               "measres": "success", "eat_nonce": nonce, "ueid": "1", "hwmodel": "test",
               "x-nvidia-gpu-driver-version": "r1", "x-nvidia-gpu-vbios-version": "v1"}
        for field in ("attestation-report-nonce-match", "attestation-report-signature-verified",
                      "attestation-report-cert-chain-fwid-match", "driver-rim-signature-verified",
                      "vbios-rim-signature-verified"):
            gpu["x-nvidia-gpu-" + field] = True
        for key in ("attestation-report", "vbios-rim", "driver-rim"):
            gpu["x-nvidia-gpu-" + key + "-cert-chain"] = {
                "x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "good"}
        hardware.appraise_gpu([gpu], nonce, policy)
        for k, v in (("dbgstat", "enabled"), ("eat_nonce", "wrong"), ("measres", "fail"),
                     ("x-nvidia-gpu-vbios-version", "old"), ("x-nvidia-attestation-warning", True)):
            with self.subTest(field=k), self.assertRaises(ValueError):
                hardware.appraise_gpu([{**gpu, k: v}], nonce, policy)
        gpu["x-nvidia-gpu-vbios-rim-cert-chain"]["x-nvidia-cert-ocsp-status"] = "revoked"
        self.assertRaisesRegex(ValueError, "collateral", hardware.appraise_gpu, [gpu], nonce, policy)


if __name__ == "__main__":
    unittest.main()
