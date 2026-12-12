"""Integrity tests for the synthetic T06 model-inventory fixture.

Standard library only. Checks that every file in the synthetic pinned
HF-style repo tree still matches the documented byte size, SHA-256 and
Git blob identifier recorded in ``expected_inventory.json``, that the
Git LFS pointer samples match the synthetic shard stand-ins they claim
to describe, and that the shard stand-ins carry their never-load marker.

Also exercises the planned negative: mutating a single byte of one
fixture file in a throwaway copy must change both digests, which is the
signal a manifest generator relies on to reject a changed artifact.

This test verifies fixture data only. It implements no manifest logic,
no schema decision and no trusted-identity behavior.

Run from this directory:

    python3 -m unittest test_fixture_integrity -v

or from the repository root:

    python3 -m unittest discover -s protocol/conformance/model_inventory -v
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPECTED_PATH = HERE / "expected_inventory.json"
FIXTURES = HERE / "fixtures"
NEVER_LOAD_MARKER = b"DO NOT LOAD"


def git_blob_sha1(data: bytes) -> str:
    """Git blob object id: SHA-1 of ``blob <len>\\0<content>``."""
    header = b"blob " + str(len(data)).encode("ascii") + b"\x00"
    return hashlib.sha1(header + data).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_lfs_pointer(text: str) -> dict:
    """Parse a Git LFS pointer file into {version, oid_algo, oid, size}."""
    fields = {}
    for line in text.splitlines():
        if line.startswith("version "):
            fields["version"] = line[len("version "):]
        elif line.startswith("oid "):
            algo, _, value = line[len("oid "):].partition(":")
            fields["oid_algo"] = algo
            fields["oid"] = value
        elif line.startswith("size "):
            fields["size"] = int(line[len("size "):])
    return fields


class FixtureIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
        cls.repo_root = FIXTURES / cls.expected["repo_tree"]["relative_root"]

    def test_expected_inventory_is_synthetic_only(self):
        self.assertTrue(self.expected["synthetic"])
        self.assertIn("synthetic", self.expected["repository"]["id"])
        # The pinned revision is a documented stand-in, not a real commit.
        self.assertRegex(
            self.expected["repository"]["pinned_revision"], r"^[0-9a-f]{40}$"
        )
        self.assertNotIn("manifest_id", self.expected)

    def test_repo_tree_files_match_documented_metadata(self):
        for entry in self.expected["files"]:
            with self.subTest(path=entry["path"]):
                data = (self.repo_root / entry["path"]).read_bytes()
                self.assertEqual(len(data), entry["size_bytes"])
                self.assertEqual(sha256_hex(data), entry["sha256"])
                self.assertEqual(git_blob_sha1(data), entry["git_blob_sha1"])
                self.assertEqual(len(entry["git_blob_sha1"]), 40)
                self.assertEqual(len(entry["sha256"]), 64)

    def test_repo_tree_has_no_undocumented_files(self):
        documented = {e["path"] for e in self.expected["files"]}
        on_disk = {
            str(p.relative_to(self.repo_root))
            for p in self.repo_root.rglob("*")
            if p.is_file()
        }
        self.assertEqual(on_disk, documented)

    def test_required_roles_cover_required_artifacts(self):
        roles = {e["role"] for e in self.expected["files"]}
        required = set(self.expected["required_roles"])
        self.assertTrue(required.issubset(roles), required - roles)

    def test_shard_standins_are_text_and_marked_never_load(self):
        for entry in self.expected["files"]:
            if entry["role"] != "weight_shard":
                continue
            with self.subTest(path=entry["path"]):
                self.assertTrue(entry["path"].endswith(".txt"))
                data = (self.repo_root / entry["path"]).read_bytes()
                data.decode("utf-8")  # must be plain text, not binary
                self.assertIn(NEVER_LOAD_MARKER, data)

    def test_shard_index_is_self_consistent(self):
        index_entries = [
            e for e in self.expected["files"] if e["role"] == "weight_shard_index"
        ]
        self.assertEqual(len(index_entries), 1)
        index = json.loads(
            (self.repo_root / index_entries[0]["path"]).read_text(encoding="utf-8")
        )
        shard_sizes = {
            e["path"]: e["size_bytes"]
            for e in self.expected["files"]
            if e["role"] == "weight_shard"
        }
        # Every weight_map target is a documented, present shard stand-in.
        for target in index["weight_map"].values():
            self.assertIn(target, shard_sizes)
        self.assertEqual(
            index["metadata"]["total_size"], sum(shard_sizes.values())
        )

    def test_lfs_pointer_samples_match_shard_content(self):
        for pointer in self.expected["lfs_pointer_samples"]:
            with self.subTest(pointer=pointer["path"]):
                pointer_path = FIXTURES / pointer["path"]
                raw = pointer_path.read_bytes()
                self.assertEqual(len(raw), pointer["size_bytes"])
                self.assertEqual(sha256_hex(raw), pointer["sha256"])
                self.assertEqual(git_blob_sha1(raw), pointer["git_blob_sha1"])

                fields = parse_lfs_pointer(raw.decode("utf-8"))
                self.assertEqual(
                    fields["version"], "https://git-lfs.github.com/spec/v1"
                )
                self.assertEqual(fields["oid_algo"], "sha256")

                shard = (self.repo_root / pointer["repo_path"]).read_bytes()
                self.assertEqual(fields["oid"], sha256_hex(shard))
                self.assertEqual(fields["oid"], pointer["declared_oid_sha256"])
                self.assertEqual(fields["size"], len(shard))
                self.assertEqual(fields["size"], pointer["declared_size"])

    def test_planned_negative_single_byte_mutation_changes_digests(self):
        """Change one file, check the digest: both ids must differ."""
        for target in self.expected["planned_negatives"]:
            with self.subTest(path=target["path"]):
                source = self.repo_root / target["path"]
                expected_entry = next(
                    e for e in self.expected["files"] if e["path"] == target["path"]
                )
                with tempfile.TemporaryDirectory() as tmp:
                    mutated = Path(tmp) / source.name
                    shutil.copyfile(source, mutated)
                    data = bytearray(mutated.read_bytes())
                    if source.name == "generation_config.json":
                        before = json.loads(data)
                        self.assertEqual(before["max_new_tokens"], 8)
                        data = data.replace(b'"max_new_tokens": 8', b'"max_new_tokens": 9')
                        self.assertEqual(json.loads(data), {**before, "max_new_tokens": 9})
                    else:
                        data[0] ^= 0x01
                    mutated.write_bytes(bytes(data))

                    self.assertNotEqual(
                        sha256_hex(bytes(data)), expected_entry["sha256"]
                    )
                    self.assertNotEqual(
                        git_blob_sha1(bytes(data)),
                        expected_entry["git_blob_sha1"],
                    )
                    self.assertEqual(len(data), expected_entry["size_bytes"])


if __name__ == "__main__":
    unittest.main()
