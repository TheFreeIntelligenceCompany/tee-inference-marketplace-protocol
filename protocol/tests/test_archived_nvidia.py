"""Opt-in replay of one historical public NVIDIA GPU report.

This diagnostic requires the official ``nvattest`` CLI and access to NVIDIA's
public RIM and OCSP services. The report is archived, so its current collateral
verdict may differ from its original verification. The profile is derived
transiently from NVIDIA's appraisal of the same archived report; it is not an
independently approved buyer policy, and this test is not hardware qualification.
"""

from __future__ import annotations

import gzip
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Mapping
from typing import Any


def _load_verification_module() -> Any:
    protocol_dir = Path(__file__).resolve().parents[1]
    module_path = protocol_dir / "timp" / "gpu_verification.py"
    spec = importlib.util.spec_from_file_location("timp_gpu_verification_under_test", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load the GPU verification module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(
    os.environ.get("TIMP_TEST_ARCHIVED_NV") == "1",
    "set TIMP_TEST_ARCHIVED_NV=1 to run the NVIDIA collateral replay",
)
class ArchivedNvidiaVerifierTest(unittest.TestCase):
    def test_archived_device_evidence_and_nonce_binding(self) -> None:
        module = _load_verification_module()
        nvattest_bin = shutil.which("nvattest")
        self.assertIsNotNone(nvattest_bin, "nvattest must be installed in the isolated Linux test image")

        repository_root = Path(__file__).resolve().parents[2]
        with gzip.open(repository_root / "hardware" / "public-sample.json.gz", "rt", encoding="utf-8") as source:
            archive = json.load(source)
        with open(repository_root / "hardware" / "public-result.json", encoding="utf-8") as source:
            public_result = json.load(source)

        device = archive["gpu-0.json"][0]
        recorded_nonce = bytes.fromhex(public_result["nonce"].removeprefix("0x"))
        self.assertEqual(len(recorded_nonce), 32)
        self.assertEqual(device["nonce"].lower().removeprefix("0x"), recorded_nonce.hex())

        raw_evidence = [device]
        claims = module._appraise_with_nvattest(
            raw_evidence,
            recorded_nonce,
            nvattest_bin=nvattest_bin,
        )
        self.assertEqual(len(claims), 1)
        claim = claims[0]
        self.assertIsInstance(claim, Mapping)
        diagnostic_policy = {
            "ueid": claim.get("ueid"),
            "hwmodel": claim.get("hwmodel"),
            "driver_version": claim.get("x-nvidia-gpu-driver-version"),
            "vbios_version": claim.get("x-nvidia-gpu-vbios-version"),
        }
        self.assertTrue(
            all(isinstance(value, str) and value.strip() for value in diagnostic_policy.values()),
            "NVIDIA appraisal did not provide all diagnostic policy fields",
        )
        collected = {"result_code": 0, "evidences": raw_evidence}

        module.verify_collected_gpu_evidence(
            collected,
            recorded_nonce,
            diagnostic_policy,
            nvattest_bin=nvattest_bin,
        )

        changed_nonce = bytes([recorded_nonce[0] ^ 1]) + recorded_nonce[1:]
        with tempfile.TemporaryDirectory(prefix="timp-archived-nvidia-test-") as directory:
            evidence_file = Path(directory) / "one-gpu.json"
            evidence_file.write_text(
                json.dumps(raw_evidence, separators=(",", ":")),
                encoding="utf-8",
            )
            negative = subprocess.run(
                [
                    nvattest_bin,
                    "attest",
                    "--device",
                    "gpu",
                    "--verifier",
                    "local",
                    "--gpu-evidence-source",
                    "file",
                    "--gpu-evidence-file",
                    str(evidence_file),
                    "--nonce",
                    changed_nonce.hex(),
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
        self.assertNotEqual(negative.returncode, 0)
        negative_result = json.loads(negative.stdout)
        self.assertIsInstance(negative_result, Mapping)
        self.assertEqual(
            negative_result.get("result_code"),
            504,
            "only NVIDIA's nonce-mismatch result counts; network and collateral errors must fail the test",
        )

        with self.assertRaises(RuntimeError):
            module.verify_collected_gpu_evidence(
                collected,
                changed_nonce,
                diagnostic_policy,
                nvattest_bin=nvattest_bin,
            )


if __name__ == "__main__":
    unittest.main()
