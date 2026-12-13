from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
with mock.patch.object(sys, "path", [str(ROOT/"timp"), str(ROOT/"enclave"), *sys.path]):
    import private_model_controls as controls
    import qwen_stage
    import verified_loader
    from model_manifest import derive_model_identity


REVISION = "a" * 40


def _write_snapshot(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    files = {
        "config.json": b'{"model_type":"qwen2"}\n',
        "tokenizer.json": b'{"version":"1.0"}\n',
        "tokenizer_config.json": b'{"chat_template":"{{ assistant }}"}\n',
        "generation_config.json": b'{"temperature":0.7,"do_sample":true}\n',
        "model.safetensors.index.json": json.dumps({
            "metadata": {}, "weight_map": {"weight": "model.safetensors"},
        }).encode(),
        "model.safetensors": b"synthetic weights for qualification fixture\n",
    }
    for name, content in files.items():
        (root / name).write_bytes(content)


class PrivateModelControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="timp-private-model-controls-test-")
        self.work = Path(self.temp.name)
        self.snapshot = self.work / "snapshot"
        _write_snapshot(self.snapshot)
        self.candidate = derive_model_identity(
            self.snapshot, revision=REVISION, quantization="none",
        )
        self.tmpdir = self.work / "private-tmp"
        self.tmpdir.mkdir(mode=0o700)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _run_controls(self) -> list[str]:
        model_id = str(self.candidate["model_id"])
        with (
            mock.patch.object(qwen_stage, "MODEL_ID", model_id),
            mock.patch.object(qwen_stage, "MODEL_REVISION", REVISION),
            mock.patch.object(verified_loader, "EXPECTED_MODEL_ID", model_id),
            mock.patch.object(verified_loader, "EXPECTED_REVISION", REVISION),
        ):
            return controls._run_content_controls(self.snapshot, self.candidate, self.tmpdir)

    def test_each_model_negative_control_is_rejected_without_changing_snapshot(self) -> None:
        before = {path.relative_to(self.snapshot): path.read_bytes()
                  for path in self.snapshot.rglob("*") if path.is_file()}
        cases = self._run_controls()
        after = {path.relative_to(self.snapshot): path.read_bytes()
                 for path in self.snapshot.rglob("*") if path.is_file()}
        self.assertEqual(cases, ["M02", "M03", "M04", "M05", "M06", "M07", "M10"])
        self.assertEqual(after, before)
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    def test_control_fails_closed_if_mutated_tokenizer_is_accepted(self) -> None:
        model_id = str(self.candidate["model_id"])
        before = {path.relative_to(self.snapshot): path.read_bytes()
                  for path in self.snapshot.rglob("*") if path.is_file()}
        with (
            mock.patch.object(qwen_stage, "MODEL_ID", model_id),
            mock.patch.object(qwen_stage, "MODEL_REVISION", REVISION),
            mock.patch.object(verified_loader, "EXPECTED_MODEL_ID", model_id),
            mock.patch.object(verified_loader, "EXPECTED_REVISION", REVISION),
            mock.patch.object(qwen_stage, "_verify_download", return_value=None),
        ):
            with self.assertRaisesRegex(controls.ModelControlError, "M03 negative artifact control was accepted"):
                controls._run_content_controls(self.snapshot, self.candidate, self.tmpdir)
        after = {path.relative_to(self.snapshot): path.read_bytes()
                 for path in self.snapshot.rglob("*") if path.is_file()}
        self.assertEqual(after, before)


if __name__ == "__main__":
    unittest.main()
