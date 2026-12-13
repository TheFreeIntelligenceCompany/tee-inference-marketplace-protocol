"""Fail-closed negative model controls for the pinned Qwen boot snapshot.

Call ``run(path)`` immediately after ``qwen_stage.stage_model()`` returns. The
live pass rehashes the first staged weight shard while testing a one-bit
mutation in memory. It copies only small tokenizer, template and default
artifacts into private temporary folders. The staged weights remain immutable.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tempfile
from typing import Any, Callable

import qwen_stage


class ModelControlError(RuntimeError):
    """A sanitized negative model-control failure."""


_SMALL_ARTIFACT_LIMIT = 16 * 1024 * 1024
_WEIGHT_STREAM_BLOCK = 1024 * 1024
_TEMPERATURE_RE = re.compile(rb'("temperature"\s*:\s*)(-?\d+(?:\.\d+)?)(?=[,}])')


def _private_tmpdir() -> Path:
    # qwen_stage clears the environment, sets its private home directory, and
    # binds tempfile.tempdir directly; TMPDIR may therefore be absent even
    # though a private temporary root is available in this process.
    raw = os.environ.get("TMPDIR") or tempfile.gettempdir()
    if not raw:
        raise ModelControlError("private TMPDIR is unavailable")
    path = Path(raw)
    try:
        status = path.lstat()
    except OSError:
        raise ModelControlError("private TMPDIR is unavailable") from None
    if (
        stat.S_ISLNK(status.st_mode)
        or not stat.S_ISDIR(status.st_mode)
        or status.st_uid != os.geteuid()
        or stat.S_IMODE(status.st_mode) != 0o700
        or not os.access(path, os.W_OK | os.X_OK, effective_ids=True)
    ):
        raise ModelControlError("private TMPDIR is not owned and writable by the inference user")
    return path.resolve(strict=True)


def _check_immutable_snapshot(path_value: str | os.PathLike[str], candidate: dict[str, Any]) -> Path:
    path = Path(path_value)
    if not path.is_absolute() or path.is_symlink():
        raise ModelControlError("model snapshot path is not an absolute real directory")
    try:
        root = path.resolve(strict=True)
        root_status = root.lstat()
        parent = root.parent.resolve(strict=True)
        parent_status = parent.stat()
    except OSError:
        raise ModelControlError("model snapshot is unavailable") from None
    if root != path or not stat.S_ISDIR(root_status.st_mode):
        raise ModelControlError("model snapshot path is not canonical")
    try:
        expected_parent = qwen_stage.STAGING_PARENT.resolve(strict=True)
    except OSError:
        raise ModelControlError("model snapshot staging parent is unavailable") from None
    if parent != expected_parent:
        raise ModelControlError("model snapshot is outside the approved staging parent")
    if (
        root_status.st_uid != 0
        or root_status.st_mode & 0o222
        or os.access(root, os.W_OK, effective_ids=True)
    ):
        raise ModelControlError("model snapshot root is writable or not root-owned")
    if parent_status.st_uid != 0 or not parent_status.st_mode & stat.S_ISVTX:
        raise ModelControlError("model snapshot parent is not root-owned sticky storage")

    files = candidate.get("identity", {}).get("files")
    if not isinstance(files, list) or not files:
        raise ModelControlError("pinned candidate has no artifact inventory")
    expected: dict[str, int] = {}
    expected_dirs: set[str] = set()
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise ModelControlError("pinned candidate artifact inventory is invalid")
        relative = item["path"]
        try:
            parts = qwen_stage._safe_relative_path(relative)
        except qwen_stage.StageError:
            raise ModelControlError("pinned candidate artifact path is invalid") from None
        if type(item.get("size")) is not int or item["size"] < 0 or relative in expected:
            raise ModelControlError("pinned candidate artifact inventory is invalid")
        expected[relative] = item["size"]
        for index in range(1, len(parts)):
            expected_dirs.add(PurePosixPath(*parts[:index]).as_posix())

    actual_files: set[str] = set()
    actual_dirs: set[str] = set()
    for entry in root.rglob("*"):
        relative = entry.relative_to(root).as_posix()
        try:
            status = entry.lstat()
        except OSError:
            raise ModelControlError("cannot inspect immutable model snapshot") from None
        if stat.S_ISLNK(status.st_mode):
            raise ModelControlError("model snapshot contains a symlink")
        if status.st_uid != 0 or status.st_mode & 0o222:
            raise ModelControlError("model snapshot contains a writable or non-root-owned path")
        if stat.S_ISDIR(status.st_mode):
            actual_dirs.add(relative)
            if os.access(entry, os.W_OK, effective_ids=True):
                raise ModelControlError("model snapshot directory is replaceable by the inference user")
        elif stat.S_ISREG(status.st_mode):
            actual_files.add(relative)
            if os.access(entry, os.W_OK, effective_ids=True):
                raise ModelControlError("model snapshot artifact is writable by the inference user")
            if relative not in expected or status.st_size != expected[relative]:
                raise ModelControlError("model snapshot artifact inventory differs from the pinned candidate")
        else:
            raise ModelControlError("model snapshot contains a non-regular artifact")
    if actual_files != set(expected) or actual_dirs != expected_dirs:
        raise ModelControlError("model snapshot inventory differs from the pinned candidate")
    return root


def _check_immutable_candidate() -> None:
    path = qwen_stage.CANDIDATE_PATH
    try:
        status = path.lstat()
        parent = path.parent.stat()
    except OSError:
        raise ModelControlError("pinned candidate path is unavailable") from None
    if (
        stat.S_ISLNK(status.st_mode)
        or not stat.S_ISREG(status.st_mode)
        or status.st_uid != 0
        or status.st_mode & 0o222
        or os.access(path, os.W_OK, effective_ids=True)
        or not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != 0
        or os.access(path.parent, os.W_OK, effective_ids=True)
    ):
        raise ModelControlError("pinned candidate is writable or replaceable by the inference user")


def _expect_candidate_rejection(candidate: dict[str, Any], case_id: str) -> None:
    try:
        qwen_stage._verify_candidate(candidate)
    except qwen_stage.StageError as exc:
        if str(exc) != "trusted model candidate does not match the pinned Qwen model":
            raise ModelControlError(f"{case_id} candidate gate rejected for an unexpected reason") from None
        return
    raise ModelControlError(f"{case_id} negative candidate control was accepted")


def _descriptor(candidate: dict[str, Any], *, path: str | None = None, role: str | None = None) -> dict[str, Any]:
    matches = [
        item for item in candidate["identity"]["files"]
        if (path is None or item.get("path") == path) and (role is None or item.get("role") == role)
    ]
    if not matches:
        raise ModelControlError("pinned candidate lacks a required model artifact")
    return matches[0]


def _mutate_json_string(raw: bytes, key: str) -> bytes:
    """Change one ASCII letter inside a named JSON string without resizing it."""
    marker = json.dumps(key, ensure_ascii=True).encode("ascii")
    key_pos = raw.find(marker)
    if key_pos < 0:
        raise ModelControlError("artifact lacks the expected control field")
    colon = raw.find(b":", key_pos + len(marker))
    quote = raw.find(b'"', colon + 1)
    if colon < 0 or quote < 0:
        raise ModelControlError("artifact control field is malformed")
    index = quote + 1
    while index < len(raw):
        value = raw[index]
        if value == ord('"'):
            break
        if value == ord("\\"):
            index += 2
            continue
        if (ord("a") <= value <= ord("z") or ord("A") <= value <= ord("Z")
                or ord("0") <= value <= ord("9")):
            replacement = ord("b") if value == ord("a") else ord("a")
            if ord("0") <= value <= ord("9"):
                replacement = ord("1") if value == ord("0") else ord("0")
            return raw[:index] + bytes((replacement,)) + raw[index + 1:]
        index += 1
    raise ModelControlError("artifact control field has no mutable text")


def _mutate_temperature(raw: bytes) -> bytes:
    match = _TEMPERATURE_RE.search(raw)
    if match is None:
        raise ModelControlError("generation defaults lack a numeric temperature")
    value = match.group(2)
    replacement = b"0.8" if value != b"0.8" else b"0.7"
    if len(replacement) != len(value):
        raise ModelControlError("generation temperature cannot be changed at fixed length")
    return raw[:match.start(2)] + replacement + raw[match.end(2):]


def _expect_download_rejection(
    source: Path,
    descriptor: dict[str, Any],
    tmpdir: Path,
    case_id: str,
    mutate: Callable[[bytes], bytes],
) -> None:
    size = descriptor.get("size")
    if type(size) is not int or size < 0 or size > _SMALL_ARTIFACT_LIMIT:
        raise ModelControlError(f"{case_id} target is outside the small-artifact test budget")
    try:
        source_status = source.lstat()
        if not stat.S_ISREG(source_status.st_mode) or source_status.st_size != size:
            raise ModelControlError(f"{case_id} source artifact does not match the approved inventory")
        original = source.read_bytes()
    except OSError:
        raise ModelControlError(f"{case_id} source artifact is unavailable") from None
    altered = mutate(original)
    if len(altered) != len(original) or altered == original:
        raise ModelControlError(f"{case_id} mutation did not preserve the single-file test bound")

    # Each case gets a new private directory. The live snapshot remains untouched.
    with tempfile.TemporaryDirectory(prefix=f"timp-{case_id.lower()}-", dir=tmpdir) as folder:
        copy_path = Path(folder) / source.name
        try:
            copy_path.write_bytes(altered)
            qwen_stage._verify_download(copy_path, descriptor)
        except qwen_stage.StageError as exc:
            if str(exc) != "downloaded artifact digest mismatch":
                raise ModelControlError(f"{case_id} artifact gate rejected for an unexpected reason") from None
            return
        except OSError:
            raise ModelControlError(f"{case_id} temporary artifact could not be checked") from None
        raise ModelControlError(f"{case_id} negative artifact control was accepted")


def _candidate_digest_case(candidate: dict[str, Any], case_id: str) -> None:
    changed = copy.deepcopy(candidate)
    weight = _descriptor(changed, role="weights")
    digest = weight.get("digest")
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        raise ModelControlError("pinned weight descriptor is invalid")
    replacement = "0" if digest[-1] != "0" else "1"
    weight["digest"] = digest[:-1] + replacement
    _expect_candidate_rejection(changed, case_id)


def _candidate_quantization_case(candidate: dict[str, Any]) -> None:
    changed = copy.deepcopy(candidate)
    changed["identity"]["quantization"] = "awq"
    _expect_candidate_rejection(changed, "M05")


def _candidate_adapter_case(candidate: dict[str, Any]) -> None:
    changed = copy.deepcopy(candidate)
    changed["identity"]["files"].append({
        "path": "adapter_model.safetensors",
        "role": "adapter",
        "size": 0,
        "digest": "sha256:" + hashlib.sha256(b"").hexdigest(),
    })
    _expect_candidate_rejection(changed, "M06")


def _candidate_replacement_case(candidate: dict[str, Any]) -> None:
    changed = copy.deepcopy(candidate)
    changed["model_id"] = "sha256:" + "0" * 64
    _expect_candidate_rejection(changed, "M10")


class _HashingBitFlipStream:
    """Hash source bytes while yielding a one-bit mutation in bounded chunks."""

    def __init__(self, source: Any) -> None:
        self.source = source
        self.hasher = hashlib.sha256()
        self.bytes_read = 0
        self.flipped = False

    def read(self, size: int = -1) -> bytes:
        if type(size) is not int or not 0 < size <= _WEIGHT_STREAM_BLOCK:
            raise ModelControlError("M02 weight verifier requested an unsafe read size")
        block = self.source.read(size)
        if not block:
            return block
        self.bytes_read += len(block)
        self.hasher.update(block)
        if not self.flipped:
            self.flipped = True
            return bytes((block[0] ^ 1,)) + block[1:]
        return block


def _weight_shard_stream_case(snapshot: Path, candidate: dict[str, Any]) -> None:
    """Verify one real shard and require the shared stream verifier to reject its mutation."""
    descriptor = _descriptor(candidate, role="weights")
    try:
        expected_size, expected_digest = qwen_stage._artifact_descriptor(descriptor)
        relative = qwen_stage._safe_relative_path(descriptor.get("path"))
    except (qwen_stage.StageError, TypeError, ValueError):
        raise ModelControlError("M02 pinned weight shard descriptor is invalid") from None
    source_path = snapshot.joinpath(*relative)
    try:
        path_status = source_path.lstat()
        if stat.S_ISLNK(path_status.st_mode) or not stat.S_ISREG(path_status.st_mode):
            raise ModelControlError("M02 staged weight shard is not a regular file")
        if path_status.st_size != expected_size:
            raise ModelControlError("M02 source weight shard length mismatch")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(source_path, flags)
        with os.fdopen(fd, "rb", buffering=0) as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode) or opened.st_size != expected_size:
                raise ModelControlError("M02 staged weight shard changed before verification")
            altered = _HashingBitFlipStream(source)
            rejection: str | None = None
            try:
                qwen_stage._verify_download_stream(altered, descriptor)
            except qwen_stage.StageError as exc:
                rejection = str(exc)
            except ModelControlError:
                raise
            except Exception:
                raise ModelControlError("M02 weight stream verifier failed") from None
    except ModelControlError:
        raise
    except OSError:
        raise ModelControlError("M02 staged weight shard is unavailable") from None

    if altered.bytes_read != expected_size or not altered.flipped:
        raise ModelControlError("M02 source weight shard length mismatch")
    if "sha256:" + altered.hasher.hexdigest() != expected_digest:
        raise ModelControlError("M02 source weight shard digest mismatch")
    if rejection is None:
        raise ModelControlError("M02 corrupted weight stream was accepted")
    if rejection != "downloaded artifact digest mismatch":
        raise ModelControlError("M02 corrupted weight stream was rejected unexpectedly")


def _run_content_controls(snapshot: Path, candidate: dict[str, Any], tmpdir: Path) -> list[str]:
    controls: list[str] = []

    # Changing the expected digest for one actual pinned weight shard must not
    # replace the Qwen identity. Also hash the original first staged shard and
    # require the shared bounded stream verifier to reject a one-bit mutation.
    _candidate_digest_case(candidate, "M02")
    _weight_shard_stream_case(snapshot, candidate)
    controls.append("M02")

    tokenizer = _descriptor(candidate, path="tokenizer.json")
    _expect_download_rejection(
        snapshot / tokenizer["path"], tokenizer, tmpdir, "M03",
        lambda raw: _mutate_json_string(raw, "version"),
    )
    controls.append("M03")

    template = next((item for item in candidate["identity"]["files"]
                     if item.get("role") == "chat-template"), None)
    if template is None:
        raise ModelControlError("pinned candidate lacks a chat-template artifact")
    _expect_download_rejection(
        snapshot / template["path"], template, tmpdir, "M04",
        lambda raw: _mutate_json_string(raw, "chat_template"),
    )
    controls.append("M04")

    _candidate_quantization_case(candidate)
    controls.append("M05")

    _candidate_adapter_case(candidate)
    controls.append("M06")

    defaults = _descriptor(candidate, path="generation_config.json")
    _expect_download_rejection(
        snapshot / defaults["path"], defaults, tmpdir, "M07", _mutate_temperature,
    )
    controls.append("M07")

    _candidate_replacement_case(candidate)
    controls.append("M10")
    return controls


def run(path: str) -> list[str]:
    """Run M02-M07 and M10 negative controls against the staged Qwen snapshot.

    Returns only case IDs whose expected pinned-verifier rejection was observed.
    Raises a sanitized ModelControlError on any unexpected acceptance or setup
    problem. Must run as UID 10001 immediately after ``stage_model()``.
    """
    if sys.platform != "linux" or os.geteuid() != qwen_stage.INFERENCE_UID:
        raise ModelControlError("model controls require Linux inference UID 10001")
    tmpdir = _private_tmpdir()
    try:
        _check_immutable_candidate()
        candidate = qwen_stage._load_candidate()
        approved = qwen_stage._verify_candidate(candidate)
    except qwen_stage.StageError:
        raise ModelControlError("pinned Qwen candidate verification failed") from None
    snapshot = _check_immutable_snapshot(path, approved)
    return _run_content_controls(snapshot, approved, tmpdir)
