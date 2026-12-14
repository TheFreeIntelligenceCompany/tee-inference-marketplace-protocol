"""Buyer-local reconstruction of the pinned private Qwen reference release.

This is an offline preflight only. It does not approve a live attestation,
authorize a purchase, or establish runtime behavior.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any

import build_private_layer
import private_attestation
import private_engine
import private_release
import qwen_link
import stage_private_layer
from qwen_buyer import MODEL as BUYER_MODEL


_PROTOCOL_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _PROTOCOL_ROOT.parent
if str(_PROTOCOL_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROTOCOL_ROOT))
from timp.hf_manifest import derive_git_model_identity


PLAN_SOURCE_REVISION = "76196da6c8a5aaf9ece9c776cf8c060e4d1894e5"
GO_VERIFIER_SHA256 = "ee18d37bb36cd64bb92b7563b4bec450458b02fcaf777b12b807afb5d8fe9c09"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_RUNTIME = re.compile(r"sha256:[0-9a-f]{64}\Z", re.ASCII)
_MAX_BASE_MANIFEST = 4 * 1024 * 1024
_MAX_BASE_CONFIG = 32 * 1024 * 1024
_MAX_SOURCE_FILE = 64 * 1024 * 1024
_MAX_SOURCE_TOTAL = 512 * 1024 * 1024
_MAX_CANDIDATE = 8 * 1024 * 1024

_CANDIDATE_PATH = _PROTOCOL_ROOT / "conformance" / "qwen-7b-candidate.json"
_GO_VERIFIER_PATH = _PROTOCOL_ROOT / "enclave" / "gcp_cs_probe" / "image_digest" / "main.go"


def _fail() -> None:
    raise ValueError("buyer reference preflight failed") from None


def _read_regular(path: Path, limit: int) -> bytes:
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            _fail()
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                    or not stat.S_ISREG(opened.st_mode)):
                _fail()
            data = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            if (len(data) > limit or after.st_size != opened.st_size
                    or after.st_mtime_ns != opened.st_mtime_ns):
                _fail()
            return data
    except Exception:
        _fail()


def _json_object(raw: bytes) -> Any:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError
            result[key] = value
        return result
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()))
    except Exception:
        _fail()


def _validate_plan(plan: object) -> dict[str, Any]:
    if (type(plan) is not dict
            or plan.get("source_revision") != PLAN_SOURCE_REVISION
            or type(plan.get("expected_runtime")) is not str
            or _RUNTIME.fullmatch(plan["expected_runtime"]) is None
            or type(plan.get("model_manifest")) is not str
            or _RUNTIME.fullmatch(plan["model_manifest"]) is None
            or type(plan.get("layer_sha256")) is not str
            or _SHA256.fullmatch(plan["layer_sha256"]) is None
            or type(plan.get("profiles")) is not dict):
        _fail()
    return plan


def _copy_allowlisted_sources(repo_root: Path, destination: Path) -> int:
    source_map = build_private_layer.SOURCE_ALLOWLIST
    if type(source_map) is not dict or not source_map:
        _fail()
    total_bytes = 0
    seen_destinations = set()
    for source, archive_path in sorted(source_map.items()):
        if (type(source) is not str or type(archive_path) is not str
                or "\\" in source or "\\" in archive_path
                or PurePosixPath(source).is_absolute() or PurePosixPath(archive_path).is_absolute()
                or any(part in ("", ".", "..") for part in PurePosixPath(source).parts)
                or any(part in ("", ".", "..") for part in PurePosixPath(archive_path).parts)
                or archive_path in seen_destinations):
            _fail()
        seen_destinations.add(archive_path)
        try:
            _, stream = build_private_layer._secure_source(repo_root, source)
            with stream:
                source_info = os.fstat(stream.fileno())
                mode = stat.S_IMODE(source_info.st_mode)
                if not stat.S_ISREG(source_info.st_mode) or source_info.st_size > _MAX_SOURCE_FILE:
                    _fail()
                target = destination.joinpath(*PurePosixPath(source).parts)
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
                digest_size = 0
                with os.fdopen(fd, "wb") as output:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest_size += len(chunk)
                        total_bytes += len(chunk)
                        if (digest_size > _MAX_SOURCE_FILE or total_bytes > _MAX_SOURCE_TOTAL):
                            _fail()
                        output.write(chunk)
                os.chmod(target, mode)
                if target.stat().st_size != source_info.st_size:
                    _fail()
        except Exception:
            _fail()
    return len(source_map)


def _derive_model(hf_repository: Path, plan: dict[str, Any]) -> tuple[str, str]:
    try:
        status = Path(hf_repository).lstat()
        if not stat.S_ISDIR(status.st_mode):
            _fail()
        candidate = _json_object(_read_regular(_CANDIDATE_PATH, _MAX_CANDIDATE))
        model_id = candidate.get("model_id") if type(candidate) is dict else None
        revision = candidate.get("revision") if type(candidate) is dict else None
        identity = candidate.get("identity") if type(candidate) is dict else None
        if (type(model_id) is not str or model_id != plan["model_manifest"]
                or BUYER_MODEL != model_id
                or type(revision) is not str or revision != private_engine.MODEL_REVISION
                or type(identity) is not dict or identity.get("quantization") != "none"
                or candidate.get("synthetic") is not False):
            _fail()
        derived = derive_git_model_identity(
            Path(hf_repository), revision=revision, quantization="none",
            expected_model_id=model_id,
        )
        if type(derived) is not dict or derived != candidate:
            _fail()
        return model_id, revision
    except Exception:
        _fail()


def _primary_settings(plan: dict[str, Any]) -> tuple[dict[str, Any], str, str]:
    try:
        profile = private_engine.profile(128, batch_size=1)
        if (profile.get("sampling", {}).get("max_tokens") != 128
                or profile.get("runtime", {}).get("max_num_seqs") != 1
                or "batch_policy" in profile.get("runtime", {})):
            _fail()
        profile_digest = "sha256:" + hashlib.sha256(qwen_link.encode(profile)).hexdigest()
        policy = {"profile": profile, "isolation": private_attestation.ISOLATION,
                  "privacy": private_attestation.PRIVACY}
        policy_digest = "sha256:" + hashlib.sha256(qwen_link.encode(policy)).hexdigest()
        expected = plan["profiles"]["128x1"]
        if (type(expected) is not dict or expected.get("qualifies_primary_profile") is not True
                or profile_digest != expected.get("profile_sha256")
                or policy_digest != expected.get("static_policy_sha256")):
            _fail()
        return profile, profile_digest, policy_digest
    except Exception:
        _fail()


def _write_new(path: Path, data: bytes) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    except Exception:
        _fail()


def _run_image_digest(base_manifest: bytes, base_config: bytes, layer_tar: Path,
                      expected_runtime: str, work_dir: Path) -> str:
    try:
        verifier_info = _GO_VERIFIER_PATH.lstat()
        if not stat.S_ISREG(verifier_info.st_mode):
            _fail()
        verifier = _read_regular(_GO_VERIFIER_PATH, 2 * 1024 * 1024)
        if hashlib.sha256(verifier).hexdigest() != GO_VERIFIER_SHA256:
            _fail()
        verifier_path = work_dir / "main.go"
        _write_new(verifier_path, verifier)
        manifest_path = work_dir / "pinned-base-manifest.json"
        config_path = work_dir / "pinned-base-config.json"
        _write_new(manifest_path, base_manifest)
        _write_new(config_path, base_config)
        cache = work_dir / "go-cache"
        cache.mkdir(mode=0o700)
        env = {"PATH": os.environ.get("PATH", ""),
               "TMPDIR": os.environ.get("TMPDIR", "/tmp")}
        env.update({"GOTOOLCHAIN": "go1.26.4", "GOPROXY": "off",
                    "GOSUMDB": "off", "GOENV": "off", "GOWORK": "off",
                    "GOCACHE": str(cache)})
        version = subprocess.run(["go", "version"], cwd=work_dir, env=env,
                                 capture_output=True, check=False, timeout=30)
        if (version.returncode != 0 or type(version.stdout) is not bytes
                or not version.stdout.startswith(b"go version go1.26.4 ")):
            _fail()
        result = subprocess.run(
            ["go", "run", str(verifier_path), str(manifest_path), str(config_path),
             str(layer_tar), expected_runtime],
            cwd=work_dir, env=env, capture_output=True, check=False, shell=False,
            timeout=900,
        )
        if (result.returncode != 0 or result.stdout != (expected_runtime + "\n").encode("ascii")):
            _fail()
        return expected_runtime
    except Exception:
        _fail()


def _stage_and_build(repo_root: Path, artifacts: Path, root: Path,
                     tar_path: Path) -> str:
    try:
        lock = repo_root / "protocol" / "enclave" / "gcp_cs_probe" / "build_private_layer.lock.json"
        stage_private_layer.stage(artifacts, root / "layer", lock)
        digest = build_private_layer.build(root, tar_path, lock)
        if type(digest) is not str or _SHA256.fullmatch(digest) is None:
            _fail()
        return "sha256:" + digest
    except Exception:
        _fail()


def preflight(hf_repository: Path, artifacts: Path,
              base_manifest: Path, base_config: Path) -> dict[str, str]:
    """Rebuild the exact layer, model identity, image and primary policy offline."""
    try:
        repo_root = _REPO_ROOT
        plan = _validate_plan(private_release.release_plan())
        model_id, model_revision = _derive_model(Path(hf_repository), plan)
        profile, profile_digest, policy_digest = _primary_settings(plan)
        base_manifest_bytes = _read_regular(Path(base_manifest), _MAX_BASE_MANIFEST)
        base_config_bytes = _read_regular(Path(base_config), _MAX_BASE_CONFIG)
        with tempfile.TemporaryDirectory(prefix="timp-reference-") as temporary:
            work_dir = Path(temporary)
            root = work_dir / "release-root"
            root.mkdir(mode=0o700)
            _copy_allowlisted_sources(repo_root, root)
            tar_path = work_dir / "private-layer.tar"
            layer_digest = _stage_and_build(repo_root, Path(artifacts), root, tar_path)
            expected_layer = "sha256:" + plan["layer_sha256"]
            if layer_digest != expected_layer:
                _fail()
            runtime = _run_image_digest(
                base_manifest_bytes, base_config_bytes, tar_path,
                plan["expected_runtime"], work_dir,
            )
        if runtime != plan["expected_runtime"]:
            _fail()
        private_release.require_release(runtime, model_id, profile)
        return {
            "worker_revision": plan["source_revision"],
            "layer_sha256": layer_digest,
            "runtime": runtime,
            "model_id": model_id,
            "model_revision": model_revision,
            "profile_sha256": profile_digest,
            "static_policy_sha256": policy_digest,
        }
    except Exception:
        _fail()


class _Arguments(argparse.ArgumentParser):
    def error(self, _message):
        raise ValueError("invalid buyer reference arguments")


def main(argv: list[str] | None = None, *, stdout=None, stderr=None) -> int:
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    parser = _Arguments(description=__doc__, allow_abbrev=False)
    parser.add_argument("--hf-repository", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--base-manifest", type=Path, required=True)
    parser.add_argument("--base-config", type=Path, required=True)
    parser.add_argument("--runtime-only", action="store_true")
    try:
        args = parser.parse_args(argv)
        result = preflight(args.hf_repository, args.artifacts, args.base_manifest, args.base_config)
        output = result["runtime"] if args.runtime_only else json.dumps(
            result, sort_keys=True, separators=(",", ":"), allow_nan=False,
        )
        stdout.write(output + "\n")
        return 0
    except Exception:
        stderr.write("buyer reference preflight failed\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
