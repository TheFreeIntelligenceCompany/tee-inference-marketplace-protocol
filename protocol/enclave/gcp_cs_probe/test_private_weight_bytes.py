"""Opt-in M02 regression against the pinned public Qwen first weight shard.

Set ``TIMP_RUN_LIVE_M02=1`` and ``TIMP_QWEN_SNAPSHOT`` to an existing snapshot
directory to enable the streamed proof. The verifier receives an in-memory
single-bit mutation while the test hashes the unmodified bytes from the same
single read. No model bytes are written to disk.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
from typing import BinaryIO
import urllib.error
import urllib.request

import pytest


_SOURCE_ROOT = Path(__file__).resolve().parents[2]
# Only the standalone loader needs these module paths. Leaving timp/ on
# sys.path would shadow the enclave package during test collection.
_original_paths = sys.path[:]
try:
    sys.path[:0] = [str(_SOURCE_ROOT / "timp"), str(_SOURCE_ROOT / "enclave")]
    import qwen_stage
finally:
    sys.path[:] = _original_paths

_CANDIDATE_PATH = _SOURCE_ROOT / "conformance" / "qwen-7b-candidate.json"
_EXPECTED_M02 = "downloaded artifact digest mismatch"


class _OneBitFlipReader:
    """Hash source bytes while returning a stream with exactly one bit flipped."""

    def __init__(self, source: BinaryIO):
        self._source = source
        self.original_hash = hashlib.sha256()
        self.bytes_read = 0
        self.flip_count = 0
        self.original_first_byte: int | None = None
        self.changed_first_byte: int | None = None

    def read(self, size: int = -1) -> bytes:
        block = self._source.read(size)
        if not block:
            return block
        self.original_hash.update(block)
        self.bytes_read += len(block)
        if self.flip_count == 0:
            self.original_first_byte = block[0]
            changed = bytes((block[0] ^ 0x01,)) + block[1:]
            self.changed_first_byte = changed[0]
            self.flip_count = 1
            return changed
        return block

    def __enter__(self) -> "_OneBitFlipReader":
        return self

    def __exit__(self, *_exc: object) -> None:
        self._source.close()


class _StreamedArtifact:
    """Path-shaped read-only adapter consumed by qwen_stage._verify_download."""

    def __init__(self, size: int, open_stream):
        self._size = size
        self._open_stream = open_stream
        self.reader: _OneBitFlipReader | None = None

    def lstat(self):
        return SimpleNamespace(st_mode=stat.S_IFREG | 0o444, st_size=self._size)

    def open(self, mode: str = "r") -> _OneBitFlipReader:
        if mode != "rb":
            raise AssertionError("weight verifier requested a non-binary read")
        self.reader = _OneBitFlipReader(self._open_stream())
        return self.reader


def _candidate_and_shard() -> tuple[dict, dict]:
    try:
        candidate = json.loads(_CANDIDATE_PATH.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        pytest.fail("pinned public Qwen candidate metadata is unavailable", pytrace=False)
    try:
        verified = qwen_stage._verify_candidate(candidate)
    except qwen_stage.StageError:
        pytest.fail("pinned public Qwen candidate metadata failed verification", pytrace=False)
    shards = sorted(
        (item for item in verified["identity"]["files"]
         if item.get("role") == "weights"
         and isinstance(item.get("path"), str)
         and item["path"].endswith(".safetensors")),
        key=lambda item: item["path"],
    )
    if not shards or shards[0]["path"] != "model-00001-of-00004.safetensors":
        pytest.fail("pinned candidate has no expected first Qwen weight shard", pytrace=False)
    return verified, shards[0]


def _remote_stream(shard_path: str):
    """Open the one fixed public artifact URL with qwen_stage's host allowlist."""
    url = qwen_stage._download_url(shard_path)
    qwen_stage._validate_https_url(url)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "TIMP-public-M02-qualification/1"},
    )
    response = qwen_stage._new_opener().open(
        request, timeout=qwen_stage.DOWNLOAD_TIMEOUT_SECONDS
    )
    try:
        qwen_stage._validate_https_url(response.geturl())
    except qwen_stage.StageError:
        response.close()
        raise
    return response


def _expected_download_rejection(streamed: _StreamedArtifact, descriptor: dict) -> None:
    try:
        qwen_stage._verify_download(streamed, descriptor)
    except qwen_stage.StageError as exc:
        if str(exc) != _EXPECTED_M02:
            pytest.fail("M02 verifier rejected the altered stream for an unexpected reason", pytrace=False)
    else:
        pytest.fail("M02 verifier accepted the altered weight shard", pytrace=False)


def _assert_single_bit_change(streamed: _StreamedArtifact, descriptor: dict) -> None:
    reader = streamed.reader
    assert reader is not None
    expected_digest = descriptor["digest"]
    assert reader.bytes_read == descriptor["size"]
    assert reader.original_hash.hexdigest() == expected_digest.removeprefix("sha256:")
    assert reader.flip_count == 1
    assert reader.original_first_byte is not None and reader.changed_first_byte is not None
    assert (reader.original_first_byte ^ reader.changed_first_byte).bit_count() == 1


def _small_artifacts_present(snapshot: Path, candidate: dict) -> bool:
    required = {"tokenizer.json", "generation_config.json"}
    template = next((item["path"] for item in candidate["identity"]["files"]
                     if item.get("role") == "chat-template"), None)
    if template is None:
        return False
    required.add(template)
    return all((snapshot / item).is_file() for item in required)


@pytest.mark.skipif(
    os.environ.get("TIMP_RUN_LIVE_M02") != "1",
    reason="set TIMP_RUN_LIVE_M02=1 to stream the public multi-gigabyte Qwen shard once",
)
def test_m02_real_first_weight_shard_rejects_exactly_one_flipped_bit():
    snapshot_value = os.environ.get("TIMP_QWEN_SNAPSHOT")
    if not snapshot_value:
        pytest.fail("TIMP_QWEN_SNAPSHOT must name the approved Qwen snapshot directory", pytrace=False)
    snapshot = Path(snapshot_value).expanduser()
    if not snapshot.is_dir() or snapshot.is_symlink():
        pytest.fail("approved Qwen snapshot directory is unavailable", pytrace=False)

    candidate, descriptor = _candidate_and_shard()
    local_shard = snapshot / descriptor["path"]
    if local_shard.is_file():
        status = local_shard.lstat()
        if not stat.S_ISREG(status.st_mode) or status.st_size != descriptor["size"]:
            pytest.fail("local approved weight shard does not match the pinned size", pytrace=False)
        stream = _StreamedArtifact(descriptor["size"], lambda: local_shard.open("rb"))
    else:
        # The worktree can contain only the public git/LFS metadata. In that
        # case use the single explicitly approved public URL and keep all model
        # bytes in the streaming buffers; no shard copy or download file exists.
        stream = _StreamedArtifact(
            descriptor["size"],
            lambda: _remote_stream(descriptor["path"]),
        )
    try:
        _expected_download_rejection(stream, descriptor)
    except (urllib.error.URLError, TimeoutError, OSError):
        pytest.fail("the one public Qwen shard stream failed; transport details redacted", pytrace=False)
    _assert_single_bit_change(stream, descriptor)

    if _small_artifacts_present(snapshot, candidate):
        # This optional pass checks all published model-control cases without
        # scanning the large weight files. It copies only the small tokenizer,
        # template, and generation-default artifacts into a fresh private dir.
        import private_model_controls

        with tempfile.TemporaryDirectory(prefix="timp-m02-controls-") as temp_root:
            os.chmod(temp_root, 0o700)
            observed = private_model_controls._run_content_controls(
                snapshot, candidate, Path(temp_root)
            )
        assert observed == ["M02", "M03", "M04", "M05", "M06", "M07", "M10"]
