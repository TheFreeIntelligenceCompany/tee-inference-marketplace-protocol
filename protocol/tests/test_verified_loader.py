"""Linux launcher checks using only standard-library unittest support."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_PROTOCOL = Path(__file__).resolve().parents[1]
_MODEL_MODULE_PATH = str(_PROTOCOL / "timp")
_LOADER_MODULE_PATH = str(_PROTOCOL / "enclave")
_IN_CONTAINER_PROOF = os.environ.get("TIMP_TEST_LOADER_CONTAINER") == "1"
sys.path.insert(0, _MODEL_MODULE_PATH)
sys.path.insert(0, _LOADER_MODULE_PATH)
from model_manifest import derive_model_identity  # noqa: E402
import verified_loader as loader  # noqa: E402
sys.path.remove(_LOADER_MODULE_PATH)
sys.path.remove(_MODEL_MODULE_PATH)


def _write_snapshot(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    files = {
        "config.json": b'{"model_type":"timp-fixture"}\n',
        "tokenizer.json": b'{"version":"1.0"}\n',
        "tokenizer_config.json": b'{"chat_template":"{{ messages }}"}\n',
        "generation_config.json": b'{"do_sample":false,"max_new_tokens":4}\n',
        "model.safetensors.index.json": json.dumps({
            "metadata": {}, "weight_map": {"weight": "model.safetensors"},
        }).encode(),
        "model.safetensors": b"synthetic model weights only\n",
    }
    for name, content in files.items():
        (root / name).write_bytes(content)


def _candidate(root: Path) -> dict:
    return derive_model_identity(root, revision="a" * 40, quantization="none")


def _has_drop_capabilities() -> bool:
    if sys.platform != "linux" or os.geteuid() != 0:
        return False
    try:
        status = Path("/proc/self/status").read_text()
        effective = int(next(line.split()[1] for line in status.splitlines() if line.startswith("CapEff:")), 16)
    except (OSError, StopIteration, ValueError):
        return False
    needed = (1 << 6) | (1 << 7)
    return effective & needed == needed


def _has_tmpfs_devshm() -> bool:
    return sys.platform == "linux" and Path("/dev/shm").is_dir() and loader._mount_type(Path("/dev/shm")) == "tmpfs"


class VerifiedLoaderLinuxTests(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp(prefix="timp-loader-test-"))
        self.source = self.work / "source"
        _write_snapshot(self.source)
        self.candidate = _candidate(self.source)

    def tearDown(self) -> None:
        shutil.rmtree(self.work, ignore_errors=True)

    def test_stages_only_verified_files_and_seals_them_read_only(self) -> None:
        if not _IN_CONTAINER_PROOF or not _has_tmpfs_devshm() or os.geteuid() != 0:
            self.skipTest("staging proof requires container root and tmpfs /dev/shm")
        stage = loader._stage_verified_snapshot(
            self.source, self.candidate, self.candidate["model_id"], Path("/dev/shm"),
        )
        try:
            self.assertEqual(loader.verify_staged_candidate(stage, self.candidate, self.candidate["model_id"]),
                             self.candidate["model_id"])
            self.assertEqual(sorted(p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()),
                             sorted(entry["path"] for entry in self.candidate["identity"]["files"]))
            self.assertEqual(stage.stat().st_uid, 0)
            self.assertEqual(stage.stat().st_mode & 0o222, 0)
            self.assertTrue(all(path.stat().st_uid == 0 and path.stat().st_mode & 0o222 == 0
                                for path in stage.rglob("*") if path.is_file()))
            self.assertTrue(all(path.stat().st_mode & 0o222 == 0
                                for path in stage.rglob("*") if path.is_dir()))
            (self.source / "model.safetensors").write_bytes(b"source changed after staging")
            self.assertEqual((stage / "model.safetensors").read_bytes(), b"synthetic model weights only\n")
            self.assertEqual(loader.verify_staged_candidate(stage, self.candidate, self.candidate["model_id"]),
                             self.candidate["model_id"])
        finally:
            loader._discard_stage(stage)

    def test_rejects_unprotected_destination_symlinks_and_partial_copy(self) -> None:
        if not _IN_CONTAINER_PROOF or not _has_tmpfs_devshm() or os.geteuid() != 0:
            self.skipTest("staging proof requires container root and tmpfs /dev/shm")
        with self.assertRaisesRegex(loader.LoaderError, "tmpfs"):
            loader._stage_verified_snapshot(
                self.source, self.candidate, self.candidate["model_id"], Path("/proc"),
            )
        (self.source / "model.safetensors").unlink()
        (self.source / "model.safetensors").symlink_to("missing-weight")
        with self.assertRaisesRegex(loader.LoaderError, "symlink"):
            loader._stage_verified_snapshot(
                self.source, self.candidate, self.candidate["model_id"], Path("/dev/shm"),
            )
        (self.source / "model.safetensors").unlink()
        (self.source / "model.safetensors").write_bytes(b"changed after candidate pin")
        before = {p.name for p in Path("/dev/shm").iterdir() if p.name.startswith("timp-qwen-")}
        with self.assertRaisesRegex(loader.LoaderError, "mismatch"):
            loader._stage_verified_snapshot(
                self.source, self.candidate, self.candidate["model_id"], Path("/dev/shm"),
            )
        after = {p.name for p in Path("/dev/shm").iterdir() if p.name.startswith("timp-qwen-")}
        self.assertEqual(after, before)
        (self.source / "model.safetensors").unlink()
        os.mkfifo(self.source / "model.safetensors")
        with self.assertRaisesRegex(loader.LoaderError, "regular file"):
            loader._stage_verified_snapshot(
                self.source, self.candidate, self.candidate["model_id"], Path("/dev/shm"),
            )

    def test_vllm_argv_and_environment_are_fixed(self) -> None:
        argv, env = loader._engine_invocation(Path("/dev/shm/timp-qwen-fixture"))
        self.assertEqual(argv[:3], [sys.executable, "-m", "vllm.entrypoints.openai.api_server"])
        self.assertEqual(argv[argv.index("--model") + 1], "/dev/shm/timp-qwen-fixture")
        self.assertEqual(argv[argv.index("--host") + 1], "127.0.0.1")
        self.assertEqual(argv[argv.index("--generation-config") + 1], "vllm")
        self.assertIn("--no-enable-prefix-caching", argv)
        self.assertIn("--enable-prompt-tokens-details", argv)
        self.assertIn("--disable-log-requests", argv)
        self.assertNotIn("--trust-remote-code", argv)
        self.assertEqual(env["HF_HUB_OFFLINE"], "1")
        self.assertEqual(env["TRANSFORMERS_OFFLINE"], "1")
        self.assertEqual(env["VLLM_NO_USAGE_STATS"], "1")
        self.assertNotIn("HF_TOKEN", env)
        self.assertEqual(env["TRITON_CACHE_DIR"], "/run/timp-compiler/triton")
        self.assertEqual(env["TORCHINDUCTOR_CACHE_DIR"], "/run/timp-compiler/inductor")
        self.assertEqual(env["VLLM_CACHE_ROOT"], "/run/timp-compiler/vllm")

    @unittest.skipUnless(_IN_CONTAINER_PROOF and sys.platform == "linux", "read-only source mount proof requires opt-in container")
    def test_read_only_source_mount_is_required(self) -> None:
        loader._require_source_mount(Path("/model-snapshot"))
        for invalid in (Path("/tmp"), self.source, Path("/model-snapshot/model")):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(loader.LoaderError, "exact read-only"):
                loader._require_source_mount(invalid)

    @unittest.skipUnless(_IN_CONTAINER_PROOF and _has_drop_capabilities(), "privilege drop requires opt-in container root with SETUID and SETGID")
    def test_privilege_drop_clears_ids_capabilities_and_environment_before_exec(self) -> None:
        code = r'''
import json
import os
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
sys.path.insert(0, sys.argv[3])
from verified_loader import _drop_privileges_and_exec
class Captured(Exception): pass
def capture(path, argv, env):
    status = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith(("CapEff:", "CapPrm:", "CapInh:", "NoNewPrivs:")):
            key, value = line.split(":", 1)
            status[key] = value.strip()
    try:
        (Path(sys.argv[1]) / "model.safetensors").write_bytes(b"should be denied")
        write_denied = False
    except OSError:
        write_denied = True
    # Exercise the kernel's actual native-library mount permissions after
    # the privilege drop. Only copy the Python image's own math extension.
    import ctypes, math, shutil
    for name in ("TRITON_CACHE_DIR", "TORCHINDUCTOR_CACHE_DIR", "VLLM_CACHE_ROOT"):
        directory = Path(env[name])
        directory.mkdir(mode=0o700)
        library = shutil.copyfile(math.__file__, directory / "math.so")
        ctypes.CDLL(str(library))
    print(json.dumps({"uid": os.getresuid(), "gid": os.getresgid(),
                      "groups": os.getgroups(), "status": status, "write_denied": write_denied,
                      "argv": argv, "env_keys": sorted(env)}), flush=True)
    raise Captured()
try:
    _drop_privileges_and_exec(Path(sys.argv[1]), execve=capture)
except Captured:
    pass
'''
        if not _has_tmpfs_devshm() or os.geteuid() != 0:
            self.skipTest("privilege drop proof requires Linux container root and tmpfs /dev/shm")
        stage = loader._stage_verified_snapshot(
            self.source, self.candidate, self.candidate["model_id"], Path("/dev/shm"),
        )
        try:
            result = subprocess.run([sys.executable, "-c", code, str(stage), _LOADER_MODULE_PATH,
                                     _MODEL_MODULE_PATH],
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        finally:
            loader._discard_stage(stage)
        proof = json.loads(result.stdout)
        self.assertEqual(proof["uid"], [loader.INFERENCE_UID] * 3)
        self.assertEqual(proof["gid"], [loader.INFERENCE_GID] * 3)
        self.assertEqual(proof["groups"], [])
        self.assertEqual(proof["status"]["CapEff"], "0000000000000000")
        self.assertEqual(proof["status"]["CapPrm"], "0000000000000000")
        self.assertEqual(proof["status"]["CapInh"], "0000000000000000")
        self.assertEqual(proof["status"]["NoNewPrivs"], "1")
        self.assertTrue(proof["write_denied"])
        self.assertEqual(proof["env_keys"], sorted(loader._engine_invocation(Path("/x"))[1]))

    @unittest.skipUnless(_IN_CONTAINER_PROOF and sys.platform == "linux", "runtime preflight requires opt-in Linux container")
    def test_runtime_preflight_accepts_test_container(self) -> None:
        loader._require_container_preflight(Path("/dev/shm"))


if __name__ == "__main__":
    unittest.main()
