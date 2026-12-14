"""Opt-in offline test of the measured private worker release identity.

This test rebuilds the approved worker layer and image, then changes one
allowlisted fixed-service hostname in a disposable copy. It checks release
identity binding only; it does not qualify or prove network enforcement.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

import pytest

import private_client
import private_reference
import private_release


pytestmark = pytest.mark.skipif(
    os.environ.get("TIMP_TEST_POLICY_IMAGE") != "1",
    reason="requires the explicit offline release-input opt-in",
)

_REVISION = "76196da6c8a5aaf9ece9c776cf8c060e4d1894e5"
_SOURCE_PATH = "protocol/enclave/gcp_cs_probe/private_fixed_services.py"
_ARCHIVE_PATH = "opt/timp/private_fixed_services.py"
_OLD_HOST = b'FUNDING_HOST = "sepolia.base.org"'
_TEST_HOST = b'FUNDING_HOST = "example.invalid"'
_DIGEST_MISMATCH = re.compile(
    rb"image digest mismatch, reconstructed (sha256:[0-9a-f]{64})\Z"
)


def _inputs() -> tuple[Path, Path, Path]:
    value = os.environ.get("TIMP_POLICY_INPUTS")
    if not value:
        pytest.fail("TIMP_POLICY_INPUTS must name the offline input directory")
    root = Path(value)
    if not root.is_dir() or root.is_symlink():
        pytest.fail("offline input directory is unavailable")
    artifacts = root / "dependencies"
    manifest = root / "qwen.base.json"
    config = root / "qwen.base.config"
    return artifacts, manifest, config


def _write_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def _extract_small(archive: tarfile.TarFile, member: tarfile.TarInfo,
                   limit: int = 1024 * 1024) -> bytes:
    if member.size > limit or not member.isfile():
        pytest.fail("expected worker source archive member is invalid")
    source = archive.extractfile(member)
    if source is None:
        pytest.fail("worker source archive member cannot be read")
    with source:
        data = source.read(limit + 1)
    if len(data) != member.size:
        pytest.fail("worker source archive member size changed")
    return data


def _streams_equal(left, right) -> bool:
    while True:
        a = left.read(1024 * 1024)
        b = right.read(1024 * 1024)
        if a != b:
            return False
        if not a:
            return True


def _require_only_policy_source_changed(baseline_tar: Path, variant_tar: Path) -> None:
    with tarfile.open(baseline_tar, "r:") as old, tarfile.open(variant_tar, "r:") as new:
        old_members, new_members = old.getmembers(), new.getmembers()
        old_by_name = {member.name: member for member in old_members}
        new_by_name = {member.name: member for member in new_members}
        if len(old_by_name) != len(old_members) or len(new_by_name) != len(new_members):
            pytest.fail("worker layer contains duplicate member names")
        if old_by_name.keys() != new_by_name.keys():
            pytest.fail("worker layer member sets differ")

        changed = []
        for name in sorted(old_by_name):
            before, after = old_by_name[name], new_by_name[name]
            if not before.isfile() or not after.isfile():
                pytest.fail("worker layer contains a non-regular member")
            if name == _ARCHIVE_PATH:
                before_data = _extract_small(old, before)
                after_data = _extract_small(new, after)
                if (before.mode != after.mode or before_data.count(_OLD_HOST) != 1
                        or after_data != before_data.replace(_OLD_HOST, _TEST_HOST, 1)):
                    pytest.fail("fixed-service test variant changed unexpected source bytes")
                changed.append(name)
                continue
            if before.size != after.size or before.mode != after.mode:
                changed.append(name)
                continue
            left, right = old.extractfile(before), new.extractfile(after)
            if left is None or right is None:
                pytest.fail("worker layer member cannot be read")
            with left, right:
                if not _streams_equal(left, right):
                    changed.append(name)
        if changed != [_ARCHIVE_PATH]:
            pytest.fail("worker layer differs outside the fixed-service source")


def _copy_go_verifier(work_dir: Path) -> Path:
    raw = private_reference._read_regular(private_reference._GO_VERIFIER_PATH, 2 * 1024 * 1024)
    if hashlib.sha256(raw).hexdigest() != private_reference.GO_VERIFIER_SHA256:
        pytest.fail("trusted image verifier source digest differs")
    path = work_dir / "main.go"
    _write_new(path, raw)
    return path


def _go_environment(work_dir: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", ""),
        "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
        "GOTOOLCHAIN": "go1.26.4",
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOENV": "off",
        "GOWORK": "off",
        "GOCACHE": str(work_dir / "go-cache"),
    }


def _run_image_verifier(verifier: Path, manifest: Path, config: Path,
                        layer: Path, expected: str, work_dir: Path,
                        env: dict[str, str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(verifier), str(manifest), str(config), str(layer), expected],
        cwd=work_dir, env=env, capture_output=True, check=False, shell=False,
        timeout=900,
    )


def _build_layer(repo_root: Path, artifacts: Path, parent: Path,
                 name: str) -> tuple[str, Path, Path]:
    root = parent / f"{name}-root"
    root.mkdir(mode=0o700)
    private_reference._copy_allowlisted_sources(repo_root, root)
    if name == "variant":
        target = root / _SOURCE_PATH
        original = target.read_bytes()
        if original.count(_OLD_HOST) != 1:
            pytest.fail("pinned fixed-service hostname source is not unique")
        target.write_bytes(original.replace(_OLD_HOST, _TEST_HOST, 1))
    tar_path = parent / f"{name}-worker-layer.tar"
    digest = private_reference._stage_and_build(repo_root, artifacts, root, tar_path)
    return digest, root, tar_path


def test_measured_policy_change_changes_layer_and_rejects_buyer_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifacts, manifest_path, config_path = _inputs()
    repo_root = Path(__file__).resolve().parents[2].parent
    plan = private_reference._validate_plan(private_release.release_plan())
    if plan.get("source_revision") != _REVISION:
        pytest.fail("local release plan does not name the approved worker revision")
    expected_runtime = plan["expected_runtime"]
    expected_layer = "sha256:" + plan["layer_sha256"]

    manifest = private_reference._read_regular(manifest_path, 4 * 1024 * 1024)
    config = private_reference._read_regular(config_path, 32 * 1024 * 1024)
    with tempfile.TemporaryDirectory(prefix="timp-policy-image-", dir=tmp_path) as raw_temp:
        work_dir = Path(raw_temp)
        baseline_layer, _baseline_root, baseline_tar = _build_layer(
            repo_root, artifacts, work_dir, "baseline",
        )
        if baseline_layer != expected_layer:
            pytest.fail("rebuilt worker layer does not match the approved release")

        variant_layer, _variant_root, variant_tar = _build_layer(
            repo_root, artifacts, work_dir, "variant",
        )
        if variant_layer == baseline_layer:
            pytest.fail("measured fixed-service source change did not change the layer")
        _require_only_policy_source_changed(baseline_tar, variant_tar)

        verifier = _copy_go_verifier(work_dir)
        verifier_env = _go_environment(work_dir)
        (work_dir / "go-cache").mkdir(mode=0o700)
        version = subprocess.run(
            ["go", "version"], cwd=work_dir, env=verifier_env,
            capture_output=True, check=False, shell=False, timeout=30,
        )
        if (version.returncode != 0 or type(version.stdout) is not bytes
                or not version.stdout.startswith(b"go version go1.26.4 ")):
            pytest.fail("pinned local Go 1.26.4 toolchain is unavailable")

        verifier_binary = work_dir / "image-digest"
        compiled = subprocess.run(
            ["go", "build", "-o", str(verifier_binary), str(verifier)],
            cwd=work_dir, env=verifier_env, capture_output=True,
            check=False, shell=False, timeout=900,
        )
        if (compiled.returncode != 0 or not verifier_binary.is_file()
                or verifier_binary.is_symlink()):
            pytest.fail("trusted image verifier could not be built offline")

        manifest_copy, config_copy = work_dir / "qwen.base.json", work_dir / "qwen.base.config"
        _write_new(manifest_copy, manifest)
        _write_new(config_copy, config)
        baseline_result = _run_image_verifier(
            verifier_binary, manifest_copy, config_copy, baseline_tar, expected_runtime,
            work_dir, verifier_env,
        )
        if (baseline_result.returncode != 0
                or baseline_result.stdout != (expected_runtime + "\n").encode("ascii")):
            pytest.fail("rebuilt baseline image does not match the approved release")

        mismatch = _run_image_verifier(
            verifier_binary, manifest_copy, config_copy, variant_tar, expected_runtime,
            work_dir, verifier_env,
        )
        if mismatch.returncode == 0 or mismatch.stdout:
            pytest.fail("original image pin unexpectedly accepted the policy variant")
        lines = mismatch.stderr.splitlines()
        digest_lines = [_DIGEST_MISMATCH.fullmatch(line) for line in lines]
        matches = [line for line in digest_lines if line is not None]
        if len(matches) != 1 or not lines or digest_lines[-1] is None:
            pytest.fail("pinned verifier did not report a reconstructed variant digest")
        variant_runtime = matches[0].group(1).decode("ascii")
        if variant_runtime == expected_runtime:
            pytest.fail("variant verifier mismatch did not identify a distinct image")

        variant_result = _run_image_verifier(
            verifier_binary, manifest_copy, config_copy, variant_tar, variant_runtime,
            work_dir, verifier_env,
        )
        if (variant_result.returncode != 0
                or variant_result.stdout != (variant_runtime + "\n").encode("ascii")):
            pytest.fail("pinned verifier could not confirm the reconstructed variant digest")

    challenge_calls = []

    def no_challenge(*_args, **_kwargs):
        challenge_calls.append(True)
        pytest.fail("buyer generated a challenge for an unapproved image")

    class UnusedPeer:
        def getpeercert(self, *_args, **_kwargs):
            pytest.fail("buyer contacted the peer for an unapproved image")

    monkeypatch.setattr(private_client.secrets, "token_bytes", no_challenge)
    monkeypatch.setattr(private_client, "send", no_challenge)
    with pytest.raises(ValueError, match="runtime outside the approved buyer release"):
        private_client.prove(UnusedPeer(), variant_runtime, 128)
    if challenge_calls:
        pytest.fail("buyer created a challenge before rejecting the image")

    print(json.dumps({
        "approved_baseline_layer": baseline_layer,
        "approved_baseline_image": expected_runtime,
        "variant_layer": variant_layer,
        "variant_image": variant_runtime,
        "changed_archive_members": 1,
        "baseline_layer_matches_release": True,
        "baseline_image_matches_release": True,
        "variant_layer_differs": True,
        "original_image_pin_rejects_variant": True,
        "buyer_rejects_variant_before_challenge": True,
    }, sort_keys=True, separators=(",", ":")))
