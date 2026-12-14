"""Host-independent synthetic tests for the private workload layer builder."""

import hashlib
import json
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest

import build_private_layer as builder


DEPENDENCIES = {
    "layer/opt/nvat/bin/nvattest": (b"synthetic executable", "0755"),
    "layer/opt/nvat/lib/libnvattest.so": (b"synthetic shared library", "0644"),
    "layer/opt/timp/libs/cryptography/__init__.py": (b"synthetic package", "0644"),
    "layer/opt/timp/libs/cryptography-46.0.5.dist-info/METADATA": (b"Name: cryptography\nVersion: 46.0.5\n", "0644"),
    "layer/opt/timp/libs/libseccomp.so.2": (b"synthetic seccomp library", "0644"),
}


class PrivateLayerBuilderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        self.root = self.workspace / "stage"
        self.root.mkdir()
        self.lock = self.workspace / "lock.json"
        self._write_inputs_and_lock()

    def _write_inputs_and_lock(self):
        entries = []
        for source, destination in builder.SOURCE_ALLOWLIST.items():
            path = self.root / source
            path.parent.mkdir(parents=True, exist_ok=True)
            content = f"synthetic source: {source}\n".encode()
            path.write_bytes(content)
            path.chmod(0o644)

        for source, (content, mode) in DEPENDENCIES.items():
            path = self.root / source
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(int(mode, 8))
            archive_path = builder.DEPENDENCY_DEST_OVERRIDES.get(
                source, source.removeprefix("layer/")
            )
            entries.append(self._lock_entry(source, archive_path, content, mode))

        entries.sort(key=lambda item: item["archive_path"])
        artifacts = []
        for name, version in builder.PYTHON_DEPENDENCIES.items():
            if name == "cryptography":
                filename = builder.CRYPTOGRAPHY_WHEEL
                digest = builder.CRYPTOGRAPHY_WHEEL_SHA256
                url = builder.CRYPTOGRAPHY_WHEEL_URL
                python_abi = "cp312 via cp311-abi3"
            else:
                filename = f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
                digest = hashlib.sha256(filename.encode()).hexdigest()
                url = f"https://files.pythonhosted.org/fixture/{filename}"
                python_abi = "cp312"
            artifacts.append({
                "kind": "pypi-wheel",
                "name": name,
                "version": version,
                "filename": filename,
                "sha256": digest,
                "url": url,
                "python_abi": python_abi,
            })
        artifacts.extend([
            {
                "kind": "nvidia-nvat-archive",
                "name": "NVAT",
                "version": "2.1.0.1795211591",
                "filename": builder.NVAT_ARCHIVE_NAME,
                "sha256": builder.NVAT_ARCHIVE_SHA256,
                "url": builder.NVAT_ARCHIVE_URL,
                "manifest_url": builder.NVAT_MANIFEST_URL,
            },
            {
                "kind": "ubuntu-deb",
                "name": "libseccomp2",
                "version": "2.5.5-1ubuntu3.1",
                "architecture": "amd64",
                "filename": builder.LIBSECCOMP_DEB_NAME,
                "sha256": builder.LIBSECCOMP_DEB_SHA256,
                "url": builder.LIBSECCOMP_DEB_URL,
            },
        ])
        artifacts.sort(key=lambda item: (item["kind"], item["name"]))
        document = {
            "format": 1,
            "base_image": builder.BASE_IMAGE,
            "platform": "linux/amd64",
            "python_abi": "cp312",
            "verified_artifacts": artifacts,
            "files": entries,
        }
        self.lock.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")

    @staticmethod
    def _lock_entry(source, archive_path, content, mode):
        archive_mode = "0555" if archive_path == "opt/nvat/bin/nvattest" else "0444"
        return {
            "source_path": source,
            "archive_path": archive_path,
            "sha256": hashlib.sha256(content).hexdigest(),
            "source_mode": mode,
            "archive_mode": archive_mode,
        }

    def test_archive_is_sorted_normalized_and_reproducible(self):
        first = self.workspace / "first.tar"
        second = self.workspace / "second.tar"

        first_digest = builder.build(self.root, first, self.lock)
        second_digest = builder.build(self.root, second, self.lock)

        self.assertEqual(first_digest, second_digest)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with tarfile.open(first, "r:") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            self.assertEqual(names, sorted(names))
            self.assertIn("opt/timp/private_funding.py", names)
            self.assertTrue(all(member.uid == 0 and member.gid == 0 for member in members))
            self.assertTrue(all(member.mtime == 0 for member in members))
            self.assertTrue(all(member.type == tarfile.REGTYPE for member in members))
            self.assertTrue(all(member.uname == "" and member.gname == "" for member in members))
            self.assertEqual(
                next(member for member in members if member.name == "opt/nvat/bin/nvattest").mode,
                0o555,
            )
            self.assertTrue(
                all(member.mode == 0o444 for member in members if member.name != "opt/nvat/bin/nvattest")
            )
            self.assertFalse(any("buyer" in name or "relay" in name for name in names))

    def test_tampered_dependency_is_rejected(self):
        target = self.root / "layer/opt/timp/libs/cryptography/__init__.py"
        target.write_bytes(b"tampered")
        output = self.workspace / "tampered.tar"

        with self.assertRaises(builder.BuildError):
            builder.build(self.root, output, self.lock)
        self.assertFalse(output.exists())

    def test_unexpected_dependency_file_is_rejected(self):
        (self.root / "layer/opt/timp/libs/unexpected.py").write_bytes(b"extra")

        with self.assertRaises(builder.BuildError):
            builder.build(self.root, self.workspace / "unexpected.tar", self.lock)

    def test_dependency_symlink_is_rejected(self):
        target = self.root / "layer/opt/timp/libs/cryptography/__init__.py"
        link = self.root / "layer/opt/timp/libs/cryptography/linked.py"
        link.symlink_to(target.name)

        with self.assertRaises(builder.BuildError):
            builder.build(self.root, self.workspace / "symlink.tar", self.lock)

    def test_dependency_mode_change_is_rejected(self):
        target = self.root / "layer/opt/nvat/bin/nvattest"
        target.chmod(stat.S_IMODE(target.stat().st_mode) ^ 0o100)

        with self.assertRaises(builder.BuildError):
            builder.build(self.root, self.workspace / "mode.tar", self.lock)


if __name__ == "__main__":
    unittest.main()
