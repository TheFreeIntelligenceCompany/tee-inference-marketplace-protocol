"""T10 single-model verified loader prototype for a measured Linux guest.

Prerequisites: the guest and launch configuration must be measured and
approved; `/model-snapshot` must be a read-only mount; the independently
trusted candidate and this launcher must be read-only; `/dev/shm` must be a
private tmpfs with no other writers; and egress must be restricted by the
measured container/network configuration. This verifies copied model bytes
before vLLM opens them. It does not measure the runtime, verify hardware, or
prove which GPU executes inference.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import resource
import shutil
import stat
import socket
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from model_manifest import model_id, verify_snapshot


EXPECTED_MODEL_ID = "sha256:4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7"
EXPECTED_REVISION = "a09a35458c702b33eeacc393d103063234e8bc28"
SOURCE_PATH = Path("/model-snapshot")
CANDIDATE_PATH = Path("/opt/timp/qwen-7b-candidate.json")

_MODEL_PROFILES: dict[str, dict[str, Any]] = {
    "qwen2.5-7b": {
        "model_id": EXPECTED_MODEL_ID,
        "revision": EXPECTED_REVISION,
        "quantization": "none",
        "candidate_path": CANDIDATE_PATH,
        "served_model_name": "Qwen/Qwen2.5-7B-Instruct",
        "extra_args": [],
    },
    "qwen4-35b-a3b-fp8": {
        "model_id": "sha256:f9ea3109d2daa9c4e9d50a9fbf685f18b5b503dbb449958a3ad59d5c91ed1982",
        "revision": "96ea0a8503cae69ab63ba4710bce595e50d2998e",
        "quantization": "fp8",
        "candidate_path": Path("/opt/timp/qwen4-35b-a3b-fp8-candidate.json"),
        "served_model_name": "Qwen/Qwen4-35B-A3B-FP8",
        "extra_args": [
            "--trust-remote-code",
            "--tensor-parallel-size", "1",
            "--max-model-len", "131072",
            "--attention-config.indexer_kv_dtype", "fp8",
            "--enable-auto-tool-choice",
            "--tool-call-parser", "qwen4",
            "--reasoning-parser", "qwen4",
        ],
    },
    "qwen4-35b-a3b-fp8-uncensored": {
        "model_id": "sha256:4cfe1d14ea10e300d0cc1a949adc3f3863d060a35c8625d1fbfc83344d1dd5b0",
        "revision": "48d7937b3545e93f8289e683b8aca0e83b1a2456",
        "quantization": "fp8",
        "candidate_path": Path("/opt/timp/qwen4-35b-a3b-fp8-uncensored-candidate.json"),
        "served_model_name": "Jaython/Qwen4-35B-A3B-FP8-Uncensored",
        "extra_args": [
            "--trust-remote-code",
            "--tensor-parallel-size", "1",
            "--max-model-len", "131072",
            "--attention-config.indexer_kv_dtype", "fp8",
            "--enable-auto-tool-choice",
            "--tool-call-parser", "qwen4",
            "--reasoning-parser", "qwen4",
        ],
    },
    "deepseek-r1-32b-abliterated": {
        "model_id": "sha256:6470ea5ec3f57b85af58de4e53a3d0e9860272f5b7ed37399f71fb4dc350ce77",
        "revision": "939b7e288235a393e2aac8a16ddc3d48f9406f03",
        "quantization": "none",
        "candidate_path": Path("/opt/timp/deepseek-r1-32b-abliterated-candidate.json"),
        "served_model_name": "huihui-ai/DeepSeek-R1-Distill-Qwen-32B-abliterated",
        "extra_args": [
            "--tensor-parallel-size", "1",
            "--max-model-len", "65536",
            "--quantization", "fp8",
            "--reasoning-parser", "deepseek_r1",
        ],
    },
}


def _active_profile() -> dict[str, Any]:
    name = os.environ.get("TIMP_MODEL_PROFILE", "qwen2.5-7b").strip() or "qwen2.5-7b"
    profile = _MODEL_PROFILES.get(name)
    if profile is None:
        raise LoaderError(f"unsupported TIMP_MODEL_PROFILE: {name}")
    return profile
STAGING_PARENT = Path("/dev/shm")
COMPILER_CACHE = Path("/run/timp-compiler")
INFERENCE_UID = 10001
INFERENCE_GID = 10001
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PATH_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*")
_CAP_SETGID = 1 << 6
_CAP_SETUID = 1 << 7
_PR_SET_NO_NEW_PRIVS = 38
_ALLOWED_CAPABILITIES = _CAP_SETUID | _CAP_SETGID


class LoaderError(RuntimeError):
    """A fail-closed launcher precondition or verification error."""


def _unescape_mount_path(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def _mount_record(path: Path) -> tuple[Path, str, set[str]]:
    if not path.exists():
        raise LoaderError(f"mount path does not exist: {path}")
    resolved = path.resolve(strict=True)
    candidates: list[tuple[int, Path, str, set[str]]] = []
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise LoaderError("cannot inspect Linux mount table") from exc
    for line in lines:
        fields, separator, filesystem = line.partition(" - ")
        if not separator:
            continue
        before = fields.split()
        after = filesystem.split()
        if len(before) < 6 or not after:
            continue
        mountpoint = Path(_unescape_mount_path(before[4]))
        try:
            resolved.relative_to(mountpoint)
        except ValueError:
            continue
        candidates.append((len(mountpoint.parts), mountpoint, after[0], set(before[5].split(","))))
    if not candidates:
        raise LoaderError(f"no mount record for {path}")
    _, mountpoint, filesystem, options = max(candidates, key=lambda entry: entry[0])
    return mountpoint, filesystem, options


def _mount_type(path: Path) -> str | None:
    try:
        return _mount_record(path)[1]
    except LoaderError:
        return None


def _read_only_mount(path: Path) -> bool:
    try:
        return "ro" in _mount_record(path)[2]
    except LoaderError:
        return False


def _require_source_mount(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        raise LoaderError("model source must be a real directory")
    try:
        mountpoint, _, options = _mount_record(path)
    except LoaderError as exc:
        raise LoaderError("cannot verify read-only model source mount") from exc
    if mountpoint != path or "ro" not in options:
        raise LoaderError("model source must be an exact read-only mount")


def _require_tmpfs(path: Path) -> Path:
    if path.is_symlink() or not path.is_dir():
        raise LoaderError("staging parent must be a real directory on tmpfs")
    try:
        _, filesystem, options = _mount_record(path)
    except LoaderError as exc:
        raise LoaderError("cannot verify staging tmpfs mount") from exc
    if filesystem != "tmpfs" or "rw" not in options:
        raise LoaderError("staging parent must be writable tmpfs")
    return path.resolve(strict=True)


def _require_private_staging_parent(path: Path) -> None:
    path = _require_tmpfs(path)
    status = path.stat()
    if status.st_uid != 0 or status.st_mode & stat.S_ISVTX == 0:
        raise LoaderError("tmpfs staging parent must be root-owned with the sticky bit")
    if status.st_mode & 0o022 != 0o022:
        raise LoaderError("tmpfs staging parent must permit safe private directory creation")


def _require_no_swap() -> None:
    try:
        rows = Path("/proc/swaps").read_text(encoding="ascii").splitlines()
    except OSError as exc:
        raise LoaderError("cannot inspect active swap devices") from exc
    if len(rows) > 1 and any(row.strip() for row in rows[1:]):
        raise LoaderError("active swap is not allowed for this loader profile")


def _require_core_dumps_disabled() -> None:
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    except (AttributeError, OSError, ValueError) as exc:
        raise LoaderError("cannot inspect core dump limits") from exc
    if soft != 0 or hard != 0:
        raise LoaderError("core dumps must be disabled by the container limits")


def _require_loopback_only() -> None:
    if os.environ.get("TIMP_ALLOW_SHARED_NETNS") == "1":
        return
    try:
        interfaces = {name for _, name in socket.if_nameindex()}
    except OSError as exc:
        raise LoaderError("cannot inspect container network interfaces") from exc
    if interfaces != {"lo"}:
        raise LoaderError("container must have only the loopback network interface")


def _require_scratch_mounts() -> None:
    for path in (Path("/tmp"), COMPILER_CACHE):
        mountpoint, filesystem, options = _mount_record(path)
        if (path.is_symlink() or mountpoint != path or filesystem != "tmpfs"
                or not {"rw", "nodev", "nosuid"} <= options):
            raise LoaderError(f"expected a dedicated scratch mount at {path}")
        if ("noexec" in options) != (path != COMPILER_CACHE):
            raise LoaderError(f"unexpected execution permissions at {path}")
    info = COMPILER_CACHE.stat()
    if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (INFERENCE_UID, INFERENCE_GID, 0o700):
        raise LoaderError("compiler cache must be private to the engine user")


def _require_container_preflight(staging_parent: Path) -> None:
    if sys.platform != "linux" or os.name != "posix":
        raise LoaderError("verified loader requires Linux")
    _require_drop_capabilities()
    _require_no_swap()
    _require_core_dumps_disabled()
    _require_loopback_only()
    _require_scratch_mounts()
    _require_private_staging_parent(staging_parent)


def _validate_candidate(
    candidate: Any,
    expected_model_id: str,
    *,
    require_qwen_pin: bool = False,
) -> dict[str, Any]:
    if not isinstance(candidate, dict) or set(candidate) != {
        "revision", "identity", "model_id", "generation_defaults", "synthetic",
    }:
        raise LoaderError("invalid trusted model candidate")
    if (candidate.get("synthetic") is not False
        or candidate.get("model_id") != expected_model_id
        or not _SHA256_RE.fullmatch(expected_model_id)
        or not isinstance(candidate.get("generation_defaults"), dict)):
        raise LoaderError("candidate does not match the expected model ID")
    profile = _active_profile()
    if require_qwen_pin and (candidate.get("model_id") != profile["model_id"]
                             or expected_model_id != profile["model_id"]
                             or candidate.get("revision") != profile["revision"]):
        raise LoaderError("candidate does not match the pinned Qwen model")
    try:
        if model_id(candidate.get("identity")) != expected_model_id:
            raise LoaderError("candidate identity does not match the pinned model ID")
    except (TypeError, ValueError) as exc:
        raise LoaderError("invalid trusted model candidate identity") from exc
    if (not isinstance(candidate.get("identity"), dict)
        or candidate["identity"].get("version") != 1
        or candidate["identity"].get("quantization") != profile["quantization"]):
        raise LoaderError("candidate has unsupported identity version or quantization")
    return candidate


def _load_candidate(path: Path = CANDIDATE_PATH) -> dict[str, Any]:
    try:
        status = path.lstat()
    except OSError as exc:
        raise LoaderError("trusted candidate file is missing") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode) or status.st_uid != 0:
        raise LoaderError("trusted candidate file must be root-owned and read-only")
    if not _read_only_mount(path):
        raise LoaderError("trusted candidate must be on a read-only mount")
    try:
        with path.open("rb") as stream:
            candidate = json.loads(stream.read().decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise LoaderError("trusted candidate file is invalid") from exc
    return _validate_candidate(candidate, _active_profile()["model_id"], require_qwen_pin=True)


def _safe_relative_path(value: Any) -> tuple[str, ...]:
    if not isinstance(value, str) or not _PATH_RE.fullmatch(value) or "\\" in value:
        raise LoaderError("candidate contains an invalid artifact path")
    parts = PurePosixPath(value).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise LoaderError("candidate contains an invalid artifact path")
    return parts


def verify_staged_candidate(stage: Path, candidate: dict[str, Any], expected_model_id: str) -> str:
    candidate = _validate_candidate(candidate, expected_model_id)
    try:
        actual_id = verify_snapshot(stage, candidate, allow_synthetic=False)
    except (OSError, TypeError, ValueError) as exc:
        raise LoaderError(f"staged model identity mismatch: {exc}") from exc
    if actual_id != expected_model_id:
        raise LoaderError("staged model ID mismatch")
    return actual_id


def _open_source_file(root: Path, relative: str, expected_size: int) -> int:
    parts = _safe_relative_path(relative)
    current = root
    for part in parts[:-1]:
        current = current / part
        try:
            mode = current.lstat().st_mode
        except OSError as exc:
            raise LoaderError(f"source artifact is missing: {relative}") from exc
        if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
            raise LoaderError(f"source artifact path contains a symlink or non-directory: {relative}")
    source = current / parts[-1]
    try:
        before = source.lstat()
    except OSError as exc:
        raise LoaderError(f"source artifact is missing: {relative}") from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise LoaderError(f"source artifact is not a regular file (symlink or special file): {relative}")
    if before.st_size != expected_size:
        raise LoaderError(f"source artifact size mismatch before copy: {relative}")
    try:
        descriptor = os.open(source, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise LoaderError(f"cannot open source artifact: {relative}") from exc
    status = os.fstat(descriptor)
    if not stat.S_ISREG(status.st_mode) or status.st_size != expected_size:
        os.close(descriptor)
        raise LoaderError(f"source artifact is not a regular file or has a size mismatch: {relative}")
    return descriptor


def _copy_entry(source_root: Path, stage: Path, entry: dict[str, Any]) -> None:
    relative = entry["path"]
    parts = _safe_relative_path(relative)
    expected_digest = entry.get("digest")
    expected_size = entry.get("size")
    if (not isinstance(expected_digest, str) or not _SHA256_RE.fullmatch(expected_digest)
        or not isinstance(expected_size, int) or isinstance(expected_size, bool) or expected_size < 0):
        raise LoaderError(f"candidate has an invalid descriptor for {relative}")
    destination = stage.joinpath(*parts)
    parent = destination.parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    current = stage
    for part in parts[:-1]:
        current = current / part
        if current.is_symlink() or not current.is_dir() or current.stat().st_uid != 0:
            raise LoaderError("staging directory ownership changed")

    source_fd = _open_source_file(source_root, relative, expected_size)
    source_before = os.fstat(source_fd)
    try:
        destination_fd = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError as exc:
        os.close(source_fd)
        raise LoaderError(f"cannot exclusively create staged artifact: {relative}") from exc

    digest = hashlib.sha256()
    size = 0
    try:
        with os.fdopen(source_fd, "rb") as source, os.fdopen(destination_fd, "wb") as target:
            while part := source.read(1024 * 1024):
                if size + len(part) > expected_size:
                    raise LoaderError(f"source artifact grew during copy: {relative}")
                target.write(part)
                digest.update(part)
                size += len(part)
            target.flush()
            os.fsync(target.fileno())
            source_after = os.fstat(source.fileno())
        if (source_before.st_dev, source_before.st_ino, source_before.st_size, source_before.st_mtime_ns) != (
            source_after.st_dev, source_after.st_ino, source_after.st_size, source_after.st_mtime_ns
        ):
            raise LoaderError(f"source artifact changed during copy: {relative}")
        if size != expected_size or "sha256:" + digest.hexdigest() != expected_digest:
            raise LoaderError(f"copied artifact digest or size mismatch: {relative}")
    except OSError as exc:
        raise LoaderError(f"failed while copying model artifact: {relative}") from exc


def _seal_stage(stage: Path) -> None:
    if stage.lstat().st_uid != 0:
        raise LoaderError("staging directory must be owned by root")
    for path in sorted(stage.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if path.is_symlink():
            raise LoaderError("staged model contains a symlink")
        status = path.lstat()
        if status.st_uid != 0:
            raise LoaderError("staged model contains a non-root-owned artifact")
        os.chmod(path, 0o555 if stat.S_ISDIR(status.st_mode) else 0o444)
    os.chmod(stage, 0o555)


def _discard_stage(stage: Path) -> None:
    if not stage.exists() or stage.is_symlink():
        return
    for path in sorted(stage.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if path.is_symlink():
            path.unlink()
        elif path.is_dir():
            os.chmod(path, 0o700)
        else:
            os.chmod(path, 0o600)
    os.chmod(stage, 0o700)
    shutil.rmtree(stage)


def _stage_verified_snapshot(
    source: Path,
    candidate: dict[str, Any],
    expected_model_id: str,
    staging_parent: Path = STAGING_PARENT,
) -> Path:
    if os.name != "posix" or sys.platform != "linux" or os.geteuid() != 0:
        raise LoaderError("verified staging requires Linux container root")
    candidate = _validate_candidate(candidate, expected_model_id)
    if source.is_symlink() or not source.is_dir():
        raise LoaderError("model source must be a real directory")
    source = source.resolve(strict=True)
    staging_parent = _require_tmpfs(staging_parent)
    stage = Path(tempfile.mkdtemp(prefix="timp-qwen-", dir=staging_parent))
    try:
        if stage.lstat().st_uid != 0 or stat.S_IMODE(stage.lstat().st_mode) != 0o700:
            raise LoaderError("new staging directory is not private and root-owned")
        entries = candidate["identity"].get("files")
        if not isinstance(entries, list) or not entries:
            raise LoaderError("candidate has no approved artifacts")
        paths = [entry.get("path") if isinstance(entry, dict) else None for entry in entries]
        if len(paths) != len(set(paths)):
            raise LoaderError("candidate contains duplicate artifact paths")
        if {entry.get("role") for entry in entries if isinstance(entry, dict)} != {
            "architecture", "chat-template", "tokenizer", "weights",
        }:
            raise LoaderError("candidate does not cover all model roles")
        for entry in entries:
            if not isinstance(entry, dict):
                raise LoaderError("candidate contains an invalid artifact descriptor")
            _safe_relative_path(entry.get("path"))
            _copy_entry(source, stage, entry)
        verify_staged_candidate(stage, candidate, expected_model_id)
        _seal_stage(stage)
        return stage
    except BaseException:
        _discard_stage(stage)
        raise


def _engine_invocation(model_path: Path) -> tuple[list[str], dict[str, str]]:
    profile = _active_profile()
    prefix_caching_flag = (
        "--enable-prefix-caching"
        if os.environ.get("TIMP_PREFIX_CACHING_ENABLED", "0").strip() == "1"
        else "--no-enable-prefix-caching"
    )
    port = os.environ.get("TIMP_VLLM_PORT", "8000").strip() or "8000"
    gpu_mem = os.environ.get("TIMP_GPU_MEMORY_UTILIZATION", "").strip()
    argv = [
        sys.executable,
        "-m", "vllm.entrypoints.openai.api_server",
        "--model", str(model_path),
        "--served-model-name", profile["served_model_name"],
        "--host", "127.0.0.1",
        "--port", port,
        "--generation-config", "vllm",
        "--disable-log-requests",
        prefix_caching_flag,
        # Without this vLLM names no cached tokens, and every cache hit is billed as new input.
        "--enable-prompt-tokens-details",
        *profile["extra_args"],
    ]
    if gpu_mem:
        argv.extend(["--gpu-memory-utilization", gpu_mem])
    env = {
        "PATH": "/usr/local/nvidia/bin:/usr/local/cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "TRITON_CACHE_DIR": str(COMPILER_CACHE / "triton"),
        "TORCHINDUCTOR_CACHE_DIR": str(COMPILER_CACHE / "inductor"),
        "VLLM_CACHE_ROOT": str(COMPILER_CACHE / "vllm"),
        "HF_HOME": "/tmp/hf-home",
        "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1",
        "HF_DATASETS_OFFLINE": "1",
        "VLLM_NO_USAGE_STATS": "1",
        "TOKENIZERS_PARALLELISM": "false",
        "PYTHONNOUSERSITE": "1",
        "CUDA_VISIBLE_DEVICES": "0",
        "LD_LIBRARY_PATH": "/usr/local/nvidia/lib:/usr/local/nvidia/lib64",
    }
    return argv, env


def _capabilities() -> tuple[int, int, int, int]:
    try:
        fields = {}
        for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
            if line.startswith(("CapEff:", "CapPrm:", "CapInh:", "NoNewPrivs:")):
                key, value = line.split(":", 1)
                fields[key] = value.strip()
        return tuple(int(fields[key], 16 if key != "NoNewPrivs" else 10)
                     for key in ("CapEff", "CapPrm", "CapInh", "NoNewPrivs"))  # type: ignore[return-value]
    except (KeyError, OSError, ValueError) as exc:
        raise LoaderError("cannot verify Linux process capabilities") from exc


def _require_drop_capabilities() -> None:
    effective, permitted, inheritable, _ = _capabilities()
    if (effective != _ALLOWED_CAPABILITIES or permitted != _ALLOWED_CAPABILITIES or inheritable != 0):
        raise LoaderError("launcher requires exactly the SETUID and SETGID container capabilities")


def _drop_privileges_and_exec(
    model_path: Path,
    *,
    execve: Callable[[str, list[str], dict[str, str]], Any] | None = None,
) -> None:
    if os.geteuid() != 0:
        raise LoaderError("launcher must start as container root")
    _require_drop_capabilities()
    argv, env = _engine_invocation(model_path)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise LoaderError("cannot set no_new_privs before privilege drop")
    try:
        os.setgroups([])
        os.setresgid(INFERENCE_GID, INFERENCE_GID, INFERENCE_GID)
        os.setresuid(INFERENCE_UID, INFERENCE_UID, INFERENCE_UID)
    except OSError as exc:
        raise LoaderError("cannot permanently drop launcher privileges") from exc
    if os.getresuid() != (INFERENCE_UID,) * 3 or os.getresgid() != (INFERENCE_GID,) * 3 or os.getgroups():
        raise LoaderError("launcher identity did not fully drop")
    effective, permitted, inheritable, no_new_privs = _capabilities()
    if effective or permitted or inheritable or no_new_privs != 1:
        raise LoaderError("launcher retained capabilities or failed no_new_privs")
    execute = os.execve if execve is None else execve
    execute(sys.executable, argv, env)
    raise LoaderError("inference exec unexpectedly returned")


def main() -> int:
    stage: Path | None = None
    try:
        if len(sys.argv) != 1:
            raise LoaderError("this launcher does not accept command-line overrides")
        if os.name != "posix" or sys.platform != "linux" or os.geteuid() != 0:
            raise LoaderError("launcher requires a Linux container running as root")
        _require_container_preflight(STAGING_PARENT)
        if not _read_only_mount(Path(__file__)):
            raise LoaderError("launcher code must be on a read-only mount")
        source = SOURCE_PATH
        _require_source_mount(source)
        profile = _active_profile()
        candidate = _load_candidate(profile["candidate_path"])
        stage = _stage_verified_snapshot(source, candidate, profile["model_id"], STAGING_PARENT)
        _drop_privileges_and_exec(stage)
    except (LoaderError, OSError, ValueError) as exc:
        print(f"verified-loader: {exc}", file=sys.stderr)
        if stage is not None and os.geteuid() == 0:
            _discard_stage(stage)
        return 1
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
