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
_original_paths = sys.path[:]
try:
    sys.path[:0] = [
        str(ROOT / "timp"),
        str(ROOT / "enclave"),
        str(ROOT / "enclave" / "gcp_cs_probe"),
    ]
    import qwen_stage
    from model_manifest import derive_model_identity, verify_snapshot
finally:
    sys.path[:] = _original_paths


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

    def test_download_file_uses_shared_stream_verifier_for_good_download(self) -> None:
        payload = b"synthetic pinned weights\n" * 97
        url = "https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/resolve/pinned/weights.bin"
        descriptor = {
            "path": "weights.bin",
            "role": "weights",
            "size": len(payload),
            "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
        }
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "weights.bin"
            response = _InMemoryResponse(payload, url)
            opener = _SingleResponseOpener(response)
            stream_verifier = qwen_stage._verify_download_stream
            with (
                mock.patch.object(qwen_stage, "_new_opener", return_value=opener),
                mock.patch.object(qwen_stage, "_verify_download_stream", wraps=stream_verifier) as verify,
            ):
                qwen_stage._download_file(url, destination, descriptor)

            self.assertEqual(destination.read_bytes(), payload)
            self.assertEqual(response.delivered, payload)
            self.assertEqual(response.bytes_returned, len(payload))
            self.assertEqual(opener.open_calls, 1)
            self.assertEqual(verify.call_count, 1)
            self.assertEqual(verify.call_args.args[0], response)
            self.assertEqual(verify.call_args.kwargs["output"].closed, True)

    def test_download_file_rejects_one_bit_corruption_and_removes_partial(self) -> None:
        payload = b"synthetic pinned weights\n" * 97
        url = "https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/resolve/pinned/weights.bin"
        descriptor = {
            "path": "weights.bin",
            "role": "weights",
            "size": len(payload),
            "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
        }
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            destination = parent / "weights.bin"
            response = _InMemoryResponse(payload, url, flip_first_bit=True)
            opener = _SingleResponseOpener(response)
            stream_verifier = qwen_stage._verify_download_stream
            with (
                mock.patch.object(qwen_stage, "_new_opener", return_value=opener),
                mock.patch.object(qwen_stage, "_verify_download_stream", wraps=stream_verifier) as verify,
                self.assertRaisesRegex(qwen_stage.StageError, "unable to fetch approved model artifact"),
            ):
                qwen_stage._download_file(url, destination, descriptor)

            expected_altered = bytes((payload[0] ^ 1,)) + payload[1:]
            self.assertEqual(response.delivered, expected_altered)
            self.assertEqual(response.bytes_returned, len(payload))
            self.assertEqual(opener.open_calls, 1)
            self.assertEqual(verify.call_count, 1)
            self.assertFalse(destination.exists())
            self.assertEqual(list(parent.glob(".timp-download-*")), [])


class _InMemoryResponse:
    def __init__(self, payload: bytes, url: str, *, flip_first_bit: bool = False) -> None:
        self._payload = payload
        self._url = url
        self._offset = 0
        self._flip = flip_first_bit
        self._flipped = False
        self.delivered = bytearray()
        self.bytes_returned = 0
        self.closed = False

    def geturl(self) -> str:
        return self._url

    def read(self, size: int = -1) -> bytes:
        if self._offset >= len(self._payload):
            return b""
        end = len(self._payload) if size < 0 else min(len(self._payload), self._offset + size)
        block = self._payload[self._offset:end]
        self._offset = end
        if self._flip and not self._flipped:
            block = bytes((block[0] ^ 1,)) + block[1:]
            self._flipped = True
        self.delivered.extend(block)
        self.bytes_returned += len(block)
        return block

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        self.closed = True


class _SingleResponseOpener:
    def __init__(self, response: _InMemoryResponse) -> None:
        self.response = response
        self.open_calls = 0

    def open(self, request, *, timeout: float):
        self.open_calls += 1
        if self.open_calls != 1:
            raise AssertionError("deterministic artifact verification failure was retried")
        if request.full_url != self.response.geturl() or timeout != qwen_stage.DOWNLOAD_TIMEOUT_SECONDS:
            raise AssertionError("unexpected synthetic download request")
        return self.response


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
