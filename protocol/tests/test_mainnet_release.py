"""The mainnet pin script must reach every client, and clients must refuse until it has run."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from timp.buyer import make_dcap_tdx_attestation_verifier

ROOT = Path(__file__).resolve().parents[2]
REGISTERS = ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
TARGETS = (
    "demo/timp-web3-chat.js",
    "demo/index.html",
    "demo/setup.sh",
    "skills/timp/scripts/setup.sh",
    "skills/timp/SKILL.md",
    "macos/Sources/TIMPPrivateChat/Config.swift",
    "demo-faucet-vercel/api/relay.js",
    "protocol/timp/sdk.py",
)


def _apply(root: Path, config: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    script = ROOT / "protocol/scripts/apply_mainnet_pins.py"
    return subprocess.run(
        [sys.executable, str(script), "--config", str(config), "--repo-root", str(root), *extra],
        capture_output=True,
        text=True,
    )


@pytest.mark.skipif(not (ROOT / "demo").is_dir(), reason="client package has no demo/")
def test_apply_writes_all_five_registers_to_every_client(tmp_path: Path) -> None:
    for rel in TARGETS:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    template = json.loads(
        (ROOT / "protocol/deployments/base-mainnet-release.template.json").read_text("utf-8")
    )
    config = tmp_path / "release.json"
    config.write_text(json.dumps(template), "utf-8")
    assert _apply(tmp_path, config).returncode != 0, "an unfilled template must be refused"

    # Two rounds, so the second one has to replace the values written by the first.
    for offset in (1, 6):
        pins = {f"pinned_{r}": f"{offset + i:x}" * 96 for i, r in enumerate(REGISTERS)}
        spki = "0x" + "ab" * 32
        host = f"{offset}" * 40 + "-8788s.dstack-pha1-use1.phala.network"
        config.write_text(
            json.dumps({**template, **pins, "pinned_tls_spki_sha256": spki, "enclave_url": f"https://{host}"}),
            "utf-8",
        )
        done = _apply(tmp_path, config)
        assert done.returncode == 0, done.stderr
        for rel in TARGETS:
            text = (tmp_path / rel).read_text("utf-8")
            assert host in text, rel
            if rel.endswith("relay.js"):
                assert spki in text
                continue
            for name, value in pins.items():
                assert value in text, (rel, name)
        assert _apply(tmp_path, config, "--check").returncode == 0


def test_verifier_reports_the_policy_it_enforces() -> None:
    verifier = make_dcap_tdx_attestation_verifier(
        expected_measurements={"MRTD": "aa" * 48, "rtmr3": ["bb" * 48]}
    )
    assert verifier.expected_measurements == {"mrtd": ["aa" * 48], "rtmr3": ["bb" * 48]}
