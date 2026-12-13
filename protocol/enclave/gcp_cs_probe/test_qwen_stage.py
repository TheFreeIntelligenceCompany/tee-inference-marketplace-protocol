"""Offline tests for the measured Qwen boot staging helper."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "timp"))
sys.path.insert(0, str(ROOT / "enclave"))
sys.path.insert(0, str(ROOT / "enclave" / "gcp_cs_probe"))

import qwen_stage
from model_manifest import derive_model_identity, verify_snapshot


REVISION = "a" * 40


def _synthetic_candidate(root: Path) -> dict[str, object]:
    files: list[tuple[str, str, bytes]] = [
        ("config.json", "architecture", b"{}"),
        ("template.jinja", "chat-template", b"hello"),
        ("tokenizer.json", "tokenizer", b"{}"),
        ("weights.safetensors", "weights", b"weights"),
    ]
    for name, _, content in files:
        (root / name).write_bytes(content)
    return derive_model_identity(
        root,
        revision=REVISION,
        quantization="none",
        synthetic_files=[{"path": name, "role": role} for name, role, _ in files],
        synthetic=True,
    )


class DownloadValidationTests(unittest.TestCase):
    def test_only_the_hardcoded_qwen_candidate_is_accepted(self) -> None:
        candidate_path = ROOT / "conformance" / "qwen-7b-candidate.json"
        candidate = json.loads(candidate_path.read_text(encoding="utf-8"))
        self.assertEqual(qwen_stage._verify_candidate(candidate)["model_id"], qwen_stage.MODEL_ID)
        changed = dict(candidate)
        changed["revision"] = "b" * 40
        with self.assertRaises(qwen_stage.StageError):
            qwen_stage._verify_candidate(changed)

    def test_rejects_wrong_length_and_digest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(b"bad")
            descriptor = {"path": "artifact", "size": 4, "digest": "sha256:" + hashlib.sha256(b"good").hexdigest()}
            with self.assertRaises(qwen_stage.StageError):
                qwen_stage._verify_download(path, descriptor)
            path.write_bytes(b"nope")
            with self.assertRaises(qwen_stage.StageError):
                qwen_stage._verify_download(path, descriptor)

    def test_rejects_symlink_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.write_bytes(b"x")
            link = root / "link"
            link.symlink_to(target)
            descriptor = {"path": "link", "size": 1, "digest": "sha256:" + hashlib.sha256(b"x").hexdigest()}
            with self.assertRaises(qwen_stage.StageError):
                qwen_stage._verify_download(link, descriptor)

    def test_redirect_must_be_https_and_trusted_host(self) -> None:
        handler = qwen_stage._TrustedRedirectHandler()
        request = qwen_stage.urllib.request.Request("https://huggingface.co/x")
        for host in ("us.aws.cdn.hf.co", "us.gcp.cdn.hf.co", "transfer.xethub.hf.co"):
            approved = f"https://{host}/x"
            self.assertEqual(handler.redirect_request(request, mock.Mock(), 302, "Found", {}, approved).full_url, approved)
        for target in ("http://huggingface.co/x", "https://attacker.invalid/x",
                       "https://huggingface.co.evil/x", "https://us.aws.cdn.hf.co.invalid/x",
                       "https://us.gcp.cdn.hf.co.invalid/x", "https://fake.cdn.hf.co/x"):
            with self.subTest(target=target), self.assertRaises(qwen_stage.StageError):
                handler.redirect_request(request, mock.Mock(), 302, "Found", {}, target)

    def test_failed_download_removes_partial_stage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            candidate_root = parent / "candidate"
            candidate_root.mkdir()
            candidate = _synthetic_candidate(candidate_root)
            with mock.patch.object(qwen_stage, "_download_file", side_effect=qwen_stage.StageError("download failed")):
                with self.assertRaises(qwen_stage.StageError):
                    qwen_stage._stage_candidate(candidate, parent / "stages", downloader=qwen_stage._download_file)
            self.assertEqual(list((parent / "stages").glob("*")), [])


class SyntheticStageTests(unittest.TestCase):
    def test_stages_verified_candidate_read_only_and_detects_later_change(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            source = parent / "source"
            source.mkdir()
            candidate = _synthetic_candidate(source)

            def copy_fixture(_url: str, destination: Path, descriptor: dict[str, object]) -> None:
                relative = str(descriptor["path"])
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes((source / relative).read_bytes())
                qwen_stage._verify_download(destination, descriptor)

            stage = qwen_stage._stage_candidate(
                candidate,
                parent / "stages",
                downloader=copy_fixture,
                expected_model_id=str(candidate["model_id"]),
                allow_synthetic=True,
            )
            self.assertTrue(stage.is_absolute())
            self.assertEqual(verify_snapshot(stage, candidate, allow_synthetic=True), candidate["model_id"])
            self.assertEqual(stage.stat().st_mode & 0o777, 0o555)
            for item in stage.rglob("*"):
                self.assertFalse(item.is_symlink())
                self.assertEqual(item.stat().st_mode & 0o222, 0)
            (stage / "weights.safetensors").chmod(0o644)
            (stage / "weights.safetensors").write_bytes(b"changed")
            with self.assertRaises((OSError, ValueError)):
                verify_snapshot(stage, candidate, allow_synthetic=True)


if __name__ == "__main__":
    unittest.main()
