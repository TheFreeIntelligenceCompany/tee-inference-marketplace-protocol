"""Download and verify the pinned Qwen snapshot during measured boot."""

from __future__ import annotations

import concurrent.futures
import ctypes
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import shutil
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable


# The measured image sets PYTHONPATH=/opt/timp so its pinned verifier modules
# are importable without changing process state when this module is imported.
from model_manifest import verify_snapshot
import verified_loader


MODEL_ID = "sha256:4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7"
MODEL_REVISION = "a09a35458c702b33eeacc393d103063234e8bc28"
MODEL_REPOSITORY = "Qwen/Qwen2.5-7B-Instruct"
CANDIDATE_PATH = Path("/opt/timp/qwen-7b-candidate.json")
STAGING_PARENT = Path("/tmp")
INFERENCE_UID = 10001
INFERENCE_GID = 10001
DOWNLOAD_TIMEOUT_SECONDS = 60
DOWNLOAD_ATTEMPTS = 3
DOWNLOAD_WORKERS = 4
MAX_REDIRECTS = 5
# Hugging Face can select a different US edge based on the source network.
# https://huggingface.co/docs/hub/models-downloading
TRUSTED_DOWNLOAD_HOSTS = frozenset({
    "huggingface.co",
    "us.aws.cdn.hf.co",
    "us.gcp.cdn.hf.co",
    "transfer.xethub.hf.co",
    "cdn-lfs.huggingface.co",
    "cdn-lfs-us-1.huggingface.co",
    "cdn-lfs-us-1.hf.co",
    "cdn-lfs.hf.co",
    "cas-bridge.xethub.hf.co",
    "cas-server.xethub.hf.co",
})
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PATH_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*")
_PR_SET_NO_NEW_PRIVS = 38


class StageError(RuntimeError):
    """A sanitized, fail-closed staging failure."""


def _safe_relative_path(value: Any) -> tuple[str, ...]:
    if not isinstance(value, str) or not _PATH_RE.fullmatch(value) or "\\" in value:
        raise StageError("invalid approved artifact path")
    parts = PurePosixPath(value).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise StageError("invalid approved artifact path")
    return parts


def _validate_https_url(value: str) -> None:
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except (TypeError, ValueError):
        raise StageError("download endpoint is not trusted") from None
    if (parsed.scheme != "https" or parsed.hostname not in TRUSTED_DOWNLOAD_HOSTS
            or parsed.username is not None or parsed.password is not None
            or port not in (None, 443)):
        raise StageError("download endpoint is not trusted")


class _TrustedRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS
    max_repeats = MAX_REDIRECTS

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        _validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _new_opener() -> urllib.request.OpenerDirector:
    # An empty proxy map deliberately ignores HTTP(S)_PROXY and related variables.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _TrustedRedirectHandler(),
    )


def _verify_download(path: Path, descriptor: dict[str, Any]) -> None:
    try:
        size = descriptor.get("size")
        digest = descriptor.get("digest")
        if (not isinstance(size, int) or isinstance(size, bool) or size < 0
                or not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest)):
            raise StageError("invalid approved artifact descriptor")
        status = path.lstat()
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
            raise StageError("downloaded artifact is not a regular file")
        if status.st_size != size:
            raise StageError("downloaded artifact length mismatch")
        hasher = hashlib.sha256()
        with path.open("rb") as stream:
            while block := stream.read(1024 * 1024):
                hasher.update(block)
        if "sha256:" + hasher.hexdigest() != digest:
            raise StageError("downloaded artifact digest mismatch")
    except OSError:
        raise StageError("cannot inspect downloaded artifact") from None


def _download_file(url: str, destination: Path, descriptor: dict[str, Any]) -> None:
    _validate_https_url(url)
    expected_size = descriptor.get("size")
    if not isinstance(expected_size, int) or isinstance(expected_size, bool) or expected_size < 0:
        raise StageError("invalid approved artifact descriptor")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    failure: StageError | None = None
    for _ in range(DOWNLOAD_ATTEMPTS):
        partial: Path | None = None
        try:
            fd, temp_name = tempfile.mkstemp(prefix=".timp-download-", dir=destination.parent)
            partial = Path(temp_name)
            request = urllib.request.Request(url, headers={"User-Agent": "TIMP-measured-stage/1"})
            with os.fdopen(fd, "wb") as output, _new_opener().open(
                request, timeout=DOWNLOAD_TIMEOUT_SECONDS
            ) as response:
                final_url = response.geturl()
                _validate_https_url(final_url)
                received = 0
                hasher = hashlib.sha256()
                while block := response.read(1024 * 1024):
                    received += len(block)
                    if received > expected_size:
                        raise StageError("downloaded artifact exceeded approved length")
                    output.write(block)
                    hasher.update(block)
                output.flush()
                os.fsync(output.fileno())
            if received != expected_size:
                raise StageError("downloaded artifact length mismatch")
            if "sha256:" + hasher.hexdigest() != descriptor.get("digest"):
                raise StageError("downloaded artifact digest mismatch")
            os.chmod(partial, 0o600)
            os.replace(partial, destination)
            partial = None
            return
        except StageError as exc:
            failure = exc
        except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
            # Never log the signed redirect URL, request headers, or response body.
            status = exc.code if isinstance(exc, urllib.error.HTTPError) else 0
            failure = StageError(f"download failed {type(exc).__name__} {status}")
        finally:
            if partial is not None:
                try:
                    partial.unlink(missing_ok=True)
                except OSError:
                    pass
        # Digest/length/path validation failures are deterministic, so retrying
        # them cannot recover and would only repeat an untrusted response.
        if failure is not None and failure.args[0] in {
            "downloaded artifact exceeded approved length",
            "downloaded artifact length mismatch",
            "downloaded artifact digest mismatch",
        }:
            break
    print("stage: artifact_failed", descriptor["role"], str(failure), flush=True)
    raise StageError("unable to fetch approved model artifact") from None


def _verify_candidate(candidate: Any) -> dict[str, Any]:
    try:
        approved = verified_loader._validate_candidate(candidate, MODEL_ID, require_qwen_pin=True)
    except (verified_loader.LoaderError, TypeError, ValueError):
        raise StageError("trusted model candidate does not match the pinned Qwen model") from None
    if approved.get("revision") != MODEL_REVISION or approved.get("synthetic") is not False:
        raise StageError("trusted model candidate does not match the pinned Qwen model")
    files = approved.get("identity", {}).get("files")
    if not isinstance(files, list) or not files:
        raise StageError("trusted model candidate has no artifacts")
    paths: list[str] = []
    for item in files:
        if not isinstance(item, dict):
            raise StageError("trusted model candidate has an invalid artifact")
        parts = _safe_relative_path(item.get("path"))
        paths.append("/".join(parts))
        size, digest = item.get("size"), item.get("digest")
        if (not isinstance(size, int) or isinstance(size, bool) or size < 0
                or not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest)):
            raise StageError("trusted model candidate has an invalid artifact")
    if len(paths) != len(set(paths)):
        raise StageError("trusted model candidate has duplicate artifacts")
    return approved


def _load_candidate() -> dict[str, Any]:
    path = CANDIDATE_PATH
    descriptor = -1
    try:
        status = path.lstat()
        if (stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode)
                or status.st_uid != 0 or status.st_mode & 0o222):
            raise StageError("trusted model candidate file is not immutable")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        opened = os.fstat(descriptor)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != 0 or opened.st_mode & 0o222
                or opened.st_size > 1024 * 1024):
            raise StageError("trusted model candidate file is not immutable")
        chunks: list[bytes] = []
        remaining = opened.st_size + 1
        while remaining:
            part = os.read(descriptor, remaining)
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
        if (len(raw) != opened.st_size
                or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
            raise StageError("trusted model candidate file changed while reading")
        candidate = json.loads(raw.decode("utf-8"))
    except StageError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise StageError("trusted model candidate file is unavailable") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    return _verify_candidate(candidate)


def _download_url(relative: str) -> str:
    parts = _safe_relative_path(relative)
    quoted = "/".join(urllib.parse.quote(part, safe="-._~") for part in parts)
    return f"https://huggingface.co/{MODEL_REPOSITORY}/resolve/{MODEL_REVISION}/{quoted}"


def _seal_stage(stage: Path) -> None:
    try:
        owner = os.geteuid()
        if stage.is_symlink() or stage.stat().st_uid != owner:
            raise StageError("staging directory ownership check failed")
        for path in sorted(stage.rglob("*"), key=lambda entry: len(entry.parts), reverse=True):
            status = path.lstat()
            if stat.S_ISLNK(status.st_mode) or status.st_uid != owner:
                raise StageError("staged snapshot contains an unsafe artifact")
            os.chmod(path, 0o555 if stat.S_ISDIR(status.st_mode) else 0o444)
        os.chmod(stage, 0o555)
    except OSError:
        raise StageError("cannot seal verified model snapshot") from None


def _discard_stage(stage: Path) -> None:
    try:
        if not stage.exists() or stage.is_symlink():
            return
        for path in sorted(stage.rglob("*"), key=lambda entry: len(entry.parts), reverse=True):
            if path.is_symlink():
                path.unlink()
            elif path.is_dir():
                os.chmod(path, 0o700)
            else:
                os.chmod(path, 0o600)
        os.chmod(stage, 0o700)
        shutil.rmtree(stage)
    except OSError:
        # Best effort only: the directory is freshly created, private and root-owned.
        pass


def _stage_candidate(
    candidate: dict[str, Any],
    staging_parent: Path,
    *,
    downloader: Callable[[str, Path, dict[str, Any]], None] | None = None,
    expected_model_id: str | None = None,
    allow_synthetic: bool = False,
) -> Path:
    stage: Path | None = None
    fetch = _download_file if downloader is None else downloader
    try:
        staging_parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if staging_parent.is_symlink() or not staging_parent.is_dir():
            raise StageError("staging parent is unsafe")
        stage = Path(tempfile.mkdtemp(prefix="timp-qwen-", dir=staging_parent))
        os.chmod(stage, 0o700)
        files = candidate["identity"]["files"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=DOWNLOAD_WORKERS) as pool:
            futures = []
            for item in files:
                relative = "/".join(_safe_relative_path(item["path"]))
                destination = stage.joinpath(*_safe_relative_path(relative))
                url = _download_url(relative)
                futures.append(pool.submit(fetch, url, destination, item))
            for future in futures:
                future.result()
        computed_id = expected_model_id or candidate.get("model_id")
        if computed_id != candidate.get("model_id"):
            raise StageError("staged snapshot has the wrong model ID")
        try:
            actual_id = verify_snapshot(stage, candidate, allow_synthetic=allow_synthetic)
        except (OSError, TypeError, ValueError):
            raise StageError("staged snapshot identity verification failed") from None
        if actual_id != computed_id:
            raise StageError("staged snapshot has the wrong model ID")
        _seal_stage(stage)
        return stage.resolve(strict=True)
    except BaseException:
        if stage is not None:
            _discard_stage(stage)
        raise


def _tmp_parent() -> Path:
    parent = STAGING_PARENT
    try:
        status = parent.lstat()
    except OSError:
        raise StageError("private staging parent is unavailable") from None
    if (stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode)
            or status.st_uid != 0 or not status.st_mode & stat.S_ISVTX):
        raise StageError("private staging parent is unsafe")
    return parent


def _create_private_tmpdir(parent: Path) -> Path:
    path: Path | None = None
    try:
        path = Path(tempfile.mkdtemp(prefix="timp-qwen-tmp-", dir=parent))
        os.chown(path, INFERENCE_UID, INFERENCE_GID)
        os.chmod(path, 0o700)
        for name in ("hf-home", "vllm", "triton", "inductor"):
            child = path / name
            child.mkdir(mode=0o700)
            os.chown(child, INFERENCE_UID, INFERENCE_GID)
        return path
    except OSError:
        if path is not None:
            try:
                os.chmod(path, 0o700)
                shutil.rmtree(path)
            except OSError:
                pass
        raise StageError("cannot prepare private inference temporary directory") from None


def _gpu_supplementary_groups() -> list[int]:
    """Return only the video group when device-node modes require it."""
    devices = [Path("/dev/nvidiactl"), Path("/dev/nvidia0")]
    devices.extend(path for path in (Path("/dev/nvidia-uvm"), Path("/dev/nvidia-uvm-tools"))
                   if path.exists())
    existing: list[os.stat_result] = []
    for device in devices:
        try:
            status = device.stat()
        except FileNotFoundError:
            continue
        except OSError:
            raise StageError("cannot inspect GPU device permissions") from None
        if not stat.S_ISCHR(status.st_mode):
            raise StageError("GPU device node is not a character device")
        existing.append(status)
    if len(existing) < 2:
        raise StageError("required GPU device nodes are unavailable")

    def user_can_rw(status: os.stat_result, groups: set[int]) -> bool:
        mode = stat.S_IMODE(status.st_mode)
        if status.st_uid == INFERENCE_UID:
            return mode & 0o600 == 0o600
        if status.st_gid == INFERENCE_GID or status.st_gid in groups:
            return mode & 0o060 == 0o060
        return mode & 0o006 == 0o006

    if all(user_can_rw(status, set()) for status in existing):
        return []
    try:
        import grp
        video_gid = grp.getgrnam("video").gr_gid
    except (ImportError, KeyError):
        raise StageError("GPU devices require an unavailable video group") from None
    if not all(user_can_rw(status, {video_gid}) for status in existing):
        raise StageError("GPU devices are not accessible to the inference user")
    return [video_gid]


def _drop_privileges() -> None:
    if os.geteuid() != 0:
        raise StageError("measured staging must run as root")
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise StageError("cannot set no_new_privs")
        supplementary = _gpu_supplementary_groups()
        os.setgroups(supplementary)
        os.setresgid(INFERENCE_GID, INFERENCE_GID, INFERENCE_GID)
        os.setresuid(INFERENCE_UID, INFERENCE_UID, INFERENCE_UID)
    except StageError:
        raise
    except OSError:
        raise StageError("cannot permanently drop staging privileges") from None
    if (os.getresuid() != (INFERENCE_UID,) * 3 or os.getresgid() != (INFERENCE_GID,) * 3
            or os.getgroups() != supplementary):
        raise StageError("staging process did not drop privileges")
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
        status = Path("/proc/self/status").read_text(encoding="ascii")
        no_new_privs = next(line.split(":", 1)[1].strip() for line in status.splitlines()
                            if line.startswith("NoNewPrivs:"))
    except (OSError, StopIteration):
        raise StageError("cannot verify restricted staging process") from None
    if soft != 0 or hard != 0 or no_new_privs != "1":
        raise StageError("staging process restrictions are incomplete")


def stage_model() -> str:
    """Stage the pinned model and return its immutable path as the inference user."""
    stage: Path | None = None
    temp_path: Path | None = None
    try:
        if os.name != "posix" or sys.platform != "linux" or os.geteuid() != 0:
            raise StageError("measured staging requires Linux root")
        parent = _tmp_parent()
        candidate = _load_candidate()
        print("stage: candidate_verified 1", flush=True)
        stage = _stage_candidate(candidate, parent, expected_model_id=MODEL_ID)
        temp_path = _create_private_tmpdir(parent)
        # Do not allow an inherited proxy, cache or token variable to affect boot.
        os.environ.clear()
        os.environ.update({
            "PATH": "/opt/nvat/bin:/usr/local/nvidia/bin:/usr/local/cuda/bin:/usr/local/bin:/usr/bin:/bin",
            "LD_LIBRARY_PATH": "/opt/nvat/lib:/usr/local/nvidia/lib64:/usr/local/nvidia/lib:/usr/local/cuda/lib64:/usr/local/cuda/targets/x86_64-linux/lib",
            "HOME": str(temp_path),
            "TMPDIR": str(temp_path),
            "HF_HOME": str(temp_path / "hf-home"),
            "VLLM_CACHE_ROOT": str(temp_path / "vllm"),
            "TRITON_CACHE_DIR": str(temp_path / "triton"),
            "TORCHINDUCTOR_CACHE_DIR": str(temp_path / "inductor"),
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
            "HF_DATASETS_OFFLINE": "1",
            "PYTHONNOUSERSITE": "1",
            "MODEL_ID": MODEL_ID,
        })
        # tempfile caches its first directory lookup; bind it to the private
        # writable directory before importing or running model components.
        tempfile.tempdir = str(temp_path)
        print("stage: artifacts_verified 1", flush=True)
        _drop_privileges()
        if (temp_path.stat().st_uid != INFERENCE_UID
                or stat.S_IMODE(temp_path.stat().st_mode) != 0o700
                or not os.access(temp_path, os.W_OK | os.X_OK, effective_ids=True)):
            raise StageError("private inference temporary directory is not writable")
        print("stage: privileges_dropped 1", flush=True)
        return str(stage)
    except BaseException:
        print("stage: failed", flush=True)
        if os.geteuid() == 0:
            if stage is not None:
                _discard_stage(stage)
            if temp_path is not None:
                try:
                    os.chmod(temp_path, 0o700)
                    shutil.rmtree(temp_path)
                except OSError:
                    pass
        raise


__all__ = ["MODEL_ID", "StageError", "stage_model"]
