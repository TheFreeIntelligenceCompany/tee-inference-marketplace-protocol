"""Focused offline-stager failure tests and an opt-in real artifact check."""

import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

import build_private_layer as builder
import stage_private_layer as staging


LOCK_PATH = Path(__file__).with_name("build_private_layer.lock.json")


class StagePrivateLayerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        self.destination = self.root / "layer"
        self.lock = builder._read_lock(LOCK_PATH)
        self.names = sorted(record["filename"] for record in self.lock["verified_artifacts"])

    def _write_placeholders(self):
        for name in self.names:
            (self.artifacts / name).write_bytes(b"tampered placeholder")

    def test_missing_artifact_fails_without_creating_output(self):
        with self.assertRaises(staging.StageError):
            staging.stage(self.artifacts, self.destination, LOCK_PATH)
        self.assertFalse(self.destination.exists())

    def test_changed_artifact_fails_before_creating_output(self):
        self._write_placeholders()
        with self.assertRaisesRegex(staging.StageError, "SHA-256 mismatch"):
            staging.stage(self.artifacts, self.destination, LOCK_PATH)
        self.assertFalse(self.destination.exists())

    def test_unexpected_artifact_is_rejected(self):
        self._write_placeholders()
        (self.artifacts / "unexpected.whl").write_bytes(b"extra")
        with self.assertRaisesRegex(staging.StageError, "exactly the 21 locked files"):
            staging.stage(self.artifacts, self.destination, LOCK_PATH)
        self.assertFalse(self.destination.exists())

    def test_symlink_artifact_is_rejected(self):
        self._write_placeholders()
        name = self.names[0]
        (self.artifacts / name).unlink()
        target = self.root / "outside-artifact"
        target.write_bytes(b"not an artifact")
        (self.artifacts / name).symlink_to(target)
        with self.assertRaisesRegex(staging.StageError, "not a regular file"):
            staging.stage(self.artifacts, self.destination, LOCK_PATH)
        self.assertFalse(self.destination.exists())

    def test_lock_artifact_path_traversal_is_rejected(self):
        records = [dict(record) for record in self.lock["verified_artifacts"]]
        records[0]["filename"] = "../outside.whl"
        with self.assertRaisesRegex(staging.StageError, "artifact filename"):
            staging._artifact_inputs(self.artifacts, {"verified_artifacts": records})

    def test_existing_destination_is_preserved(self):
        self.destination.mkdir()
        marker = self.destination / "owner-data"
        marker.write_text("keep")
        with self.assertRaisesRegex(staging.StageError, "destination already exists"):
            staging.stage(self.artifacts, self.destination, LOCK_PATH)
        self.assertEqual(marker.read_text(), "keep")

    @unittest.skipUnless(os.environ.get("STAGE_PRIVATE_LAYER_ARTIFACTS"), "real artifact check requires Studio inputs")
    def test_official_artifacts_reproduce_all_locked_dependency_files(self):
        artifact_dir = Path(os.environ["STAGE_PRIVATE_LAYER_ARTIFACTS"])
        count = staging.stage(artifact_dir, self.destination, LOCK_PATH)
        self.assertEqual(count, 950)
        for entry in self.lock["files"]:
            path = self.destination / entry["source_path"].removeprefix("layer/")
            self.assertTrue(path.is_file(), entry["source_path"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), entry["sha256"])
            self.assertEqual(f"{stat.S_IMODE(path.stat().st_mode):04o}", entry["source_mode"])


if __name__ == "__main__":
    unittest.main()
