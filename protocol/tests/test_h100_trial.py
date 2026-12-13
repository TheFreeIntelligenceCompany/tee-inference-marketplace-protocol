"""Static checks for the offline engine trial. No GPU or daemon is required."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

TRIAL = Path(__file__).resolve().parents[1] / "enclave" / "h100_trial.py"
IMAGE = "ghcr.io/example/engine@sha256:" + "be" * 32


def run_trial(*args):
    return subprocess.run(
        [sys.executable, str(TRIAL), *args], capture_output=True,
        env={"VLLM_IMAGE": "ignored:latest", "HF_TOKEN": "synthetic-canary"},
    )


def test_isolated_trial_is_fixed_and_independently_comparable(tmp_path):
    rendered = run_trial(IMAGE)
    assert rendered.returncode == 0, rendered.stderr
    assert b"synthetic-canary" not in rendered.stdout
    assert b"$" not in rendered.stdout
    doc = json.loads(rendered.stdout)
    assert list(doc["services"]) == ["engine"]
    engine = doc["services"]["engine"]
    assert engine["image"] == IMAGE
    assert engine["network_mode"] == "none"
    assert engine["pull_policy"] == "never"
    assert engine["read_only"] and not engine.get("privileged")
    assert not set(engine).intersection({"environment", "env_file", "ports", "command", "build"})
    assert engine["cap_drop"] == ["ALL"]
    assert set(engine["cap_add"]) == {"SETGID", "SETUID"}
    assert engine["ipc"] == "private"
    assert engine["tmpfs"] == [
        "/tmp:rw,nosuid,nodev,noexec,size=2g,mode=1777",
        "/run/timp-compiler:rw,nosuid,nodev,exec,size=2g,mode=0700,uid=10001,gid=10001",
    ]
    assert engine["ulimits"]["core"] == 0
    assert engine["logging"]["driver"] == "none"
    assert len(engine["volumes"]) == 1
    mount = engine["volumes"][0]
    assert mount["target"] == "/model-snapshot" and mount["read_only"]
    assert not mount["bind"]["create_host_path"]
    assert engine["deploy"]["resources"]["reservations"]["devices"] == [
        {"driver": "nvidia", "capabilities": ["gpu"], "device_ids": ["0"]}
    ]
    candidate = tmp_path / "trial.json"
    candidate.write_bytes(rendered.stdout)
    checked = run_trial(IMAGE, "--check", str(candidate))
    assert checked.returncode == 0 and checked.stdout.startswith(b"sha256:")
    assert run_trial(IMAGE.replace("be", "af"), "--check", str(candidate)).returncode == 1
    for change in (
        {"network_mode": "host"}, {"environment": {"HF_TOKEN": "synthetic-canary"}},
        {"cap_add": ["SYS_ADMIN"]}, {"image": "engine:latest"},
        {"volumes": []}, {"command": ["--enable-prefix-caching"]},
    ):
        original = json.loads(rendered.stdout)
        original["services"]["engine"].update(change)
        candidate.write_text(json.dumps(original, sort_keys=True, separators=(",", ":")) + "\n")
        rejected = run_trial(IMAGE, "--check", str(candidate))
        assert rejected.returncode == 1
        assert b"synthetic-canary" not in rejected.stderr + rejected.stdout


@pytest.mark.parametrize("bad_image", [
    "vllm/vllm-openai:latest", "registry/image@sha256:abc", IMAGE + "\n",
    IMAGE.replace("example", "${UNTRUSTED}"), "https://user:pass@" + IMAGE,
])
def test_rejects_unpinned_or_interpolated_image(bad_image):
    result = run_trial(bad_image)
    assert result.returncode == 2 and not result.stdout
