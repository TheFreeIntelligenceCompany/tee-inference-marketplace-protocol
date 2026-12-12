"""Derive D1 model identities from pinned Hugging Face Git objects offline.

Weight files are never checked out or downloaded. Their committed Git LFS
pointers supply the SHA-256 and byte size of the content addressed by the
commit. The caller must still use an immutable verified source for loading.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from .model_manifest import _DIGEST_RE, _ROLES, _QUANTIZATION_RE, model_id


_REVISION_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_LFS_POINTER_RE = re.compile(
    rb"version https://git-lfs\.github\.com/spec/v1\n"
    rb"oid sha256:([0-9a-f]{64})\n"
    rb"size (0|[1-9][0-9]*)\n"
)
_PATH_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*")
_MAX_SMALL_BLOB = 64 * 1024 * 1024
_MAX_SAFE_INTEGER = 2**53 - 1
_KNOWN_NON_MODEL = {"readme.md", "license", "license.txt", "notice", "notice.txt", ".gitattributes", ".gitignore"}
_TOKENIZER_FILES = {
    "tokenizer.json", "tokenizer.model", "vocab.json", "merges.txt",
    "special_tokens_map.json", "added_tokens.json",
}


def _non_model_metadata(path: str) -> bool:
    return "/" not in path and path.lower() in _KNOWN_NON_MODEL


class _GitObjects:
    def __init__(self, repository: str | Path):
        self.repository = Path(repository).resolve(strict=True)
        if not self.repository.is_dir():
            raise ValueError("Git object repository must be a directory")
        self.env = {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
        }

    def run(self, *args: str, binary: bool = False) -> bytes | str:
        try:
            result = subprocess.run(
                ["git", "-C", str(self.repository), *args],
                check=True,
                capture_output=True,
                timeout=120,
                env={**os.environ, **self.env},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("cannot read pinned Git objects") from exc
        return result.stdout if binary else result.stdout.decode("ascii", errors="strict").strip()

    def pinned_commit(self, revision: str) -> str:
        if not isinstance(revision, str) or not _REVISION_RE.fullmatch(revision):
            raise ValueError("revision must be a full commit revision")
        resolved = self.run("rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}")
        if resolved != revision:
            raise ValueError("revision is not the exact pinned commit")
        return revision

    def tree(self, revision: str) -> dict[str, tuple[str, str]]:
        raw = self.run("ls-tree", "-r", "-z", "--full-tree", revision, binary=True)
        assert isinstance(raw, bytes)
        result: dict[str, tuple[str, str]] = {}
        for record in raw.split(b"\0"):
            if not record:
                continue
            header, separator, path_bytes = record.partition(b"\t")
            if not separator:
                raise ValueError("invalid Git tree entry")
            try:
                mode, kind, oid = header.decode("ascii").split(" ")
                path = path_bytes.decode("utf-8", errors="strict")
            except (UnicodeError, ValueError) as exc:
                raise ValueError("invalid Git tree entry") from exc
            if mode != "100644" or kind != "blob":
                raise ValueError("unsupported Git tree mode; symlinks and executable files are rejected")
            if (not _PATH_RE.fullmatch(path) and not _non_model_metadata(path)) or path in result:
                raise ValueError("invalid or duplicate Git model path")
            result[path] = (oid, mode)
        return result

    def blob_size(self, oid: str) -> int:
        value = self.run("cat-file", "-s", oid)
        try:
            size = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid Git blob size") from exc
        if size < 0:
            raise ValueError("invalid Git blob size")
        return size

    def blob(self, oid: str, *, limit: int = _MAX_SMALL_BLOB) -> bytes:
        size = self.blob_size(oid)
        if size > limit:
            raise ValueError("ordinary model artifact exceeds the bounded Git blob size")
        result = self.run("cat-file", "blob", oid, binary=True)
        assert isinstance(result, bytes)
        if len(result) != size:
            raise ValueError("Git blob size changed while reading")
        return result


def _path(path: str, tree: dict[str, tuple[str, str]]) -> str:
    if not isinstance(path, str) or not _PATH_RE.fullmatch(path) or path not in tree:
        raise ValueError(f"missing or invalid model artifact: {path}")
    return path


def _json_blob(git: _GitObjects, tree: dict[str, tuple[str, str]], path: str) -> Any:
    content = git.blob(tree[_path(path, tree)][0])
    if content.startswith(b"version https://git-lfs.github.com/spec/v1"):
        raise ValueError(f"unexpected non-shard LFS pointer: {path}")
    try:
        return json.loads(content.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON in {path}") from exc


def _lfs_descriptor(git: _GitObjects, path: str, role: str, oid: str) -> dict[str, Any]:
    pointer_bytes = git.blob(oid, limit=1024)
    match = _LFS_POINTER_RE.fullmatch(pointer_bytes)
    if not match:
        raise ValueError(f"invalid or missing canonical LFS pointer for {path}")
    digest = match.group(1).decode("ascii")
    size = int(match.group(2))
    if size > _MAX_SAFE_INTEGER:
        raise ValueError(f"LFS object size exceeds canonical integer range: {path}")
    return {"path": path, "role": role, "size": size, "digest": "sha256:" + digest}


def derive_git_model_identity(
    repository: str | Path,
    *,
    revision: str,
    quantization: str,
    expected_model_id: str | None = None,
) -> dict[str, Any]:
    """Derive D1 identity from local Git objects without checkout or network."""
    if not isinstance(quantization, str) or (quantization != "none" and not _QUANTIZATION_RE.fullmatch(quantization)):
        raise ValueError("invalid quantization")
    git = _GitObjects(repository)
    revision = git.pinned_commit(revision)
    tree = git.tree(revision)

    config = _json_blob(git, tree, "config.json")
    tokenizer_config = _json_blob(git, tree, "tokenizer_config.json")
    generation_defaults = _json_blob(git, tree, "generation_config.json")
    index = _json_blob(git, tree, "model.safetensors.index.json")
    if not isinstance(config, dict) or not config:
        raise ValueError("missing architecture configuration")
    if not isinstance(tokenizer_config, dict):
        raise ValueError("invalid tokenizer configuration")
    if not isinstance(generation_defaults, dict) or not generation_defaults:
        raise ValueError("missing generation defaults")
    if not isinstance(index, dict) or not isinstance(index.get("weight_map"), dict) or not index["weight_map"]:
        raise ValueError("missing or invalid model index")

    quant_config = config.get("quantization_config")
    if "quantization_config.json" in tree:
        quant_config = _json_blob(git, tree, "quantization_config.json")
    if quant_config is None:
        quant_config = {}
    if not isinstance(quant_config, dict):
        raise ValueError("invalid quantization metadata")
    quant_method = quant_config.get("quant_method")
    if (quantization == "none" and quant_method is not None) or (quantization != "none" and quant_method != quantization):
        raise ValueError("quantization choice does not match snapshot metadata")

    tokenizer_paths = sorted(path for path in tree if path in _TOKENIZER_FILES)
    if not any(path in tokenizer_paths for path in ("tokenizer.json", "tokenizer.model")) and not {
        "vocab.json", "merges.txt"
    }.issubset(tokenizer_paths):
        raise ValueError("missing tokenizer artifacts")
    template = tokenizer_config.get("chat_template")
    template_file = "chat_template.jinja" in tree
    if not ((isinstance(template, str) and template.strip()) or template_file):
        raise ValueError("missing chat template")

    shards: set[str] = set()
    for shard in index["weight_map"].values():
        shards.add(_path(shard, tree))
    if not shards or any(not path.endswith(".safetensors") for path in shards):
        raise ValueError("model index must cover safetensors shards")
    if {path for path in tree if path.endswith(".safetensors")} != shards:
        raise ValueError("model index does not cover the complete shard set")

    allowed = {
        "config.json", "tokenizer_config.json", "generation_config.json", "model.safetensors.index.json",
        "quantization_config.json", "chat_template.jinja", *_TOKENIZER_FILES, *shards,
    }
    extras = [path for path in tree if path not in allowed
              and path.rsplit("/", 1)[-1].lower() not in _KNOWN_NON_MODEL]
    if extras:
        raise ValueError("unrecognized snapshot artifacts: " + ", ".join(sorted(extras)))

    ordinary_paths: list[tuple[str, str]] = [
        ("config.json", "architecture"),
        ("generation_config.json", "architecture"),
        ("model.safetensors.index.json", "weights"),
    ]
    ordinary_paths.extend((path, "tokenizer") for path in tokenizer_paths)
    if "quantization_config.json" in tree:
        ordinary_paths.append(("quantization_config.json", "architecture"))
    if template_file:
        ordinary_paths.extend((("chat_template.jinja", "chat-template"), ("tokenizer_config.json", "tokenizer")))
    else:
        ordinary_paths.append(("tokenizer_config.json", "chat-template"))

    files: list[dict[str, Any]] = []
    for path, role in ordinary_paths:
        oid = tree[_path(path, tree)][0]
        content = git.blob(oid)
        if content.startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise ValueError(f"unexpected non-shard LFS pointer: {path}")
        files.append({"path": path, "role": role, "size": len(content),
                      "digest": "sha256:" + hashlib.sha256(content).hexdigest()})
    files.extend(_lfs_descriptor(git, path, "weights", tree[path][0]) for path in sorted(shards))
    files.sort(key=lambda file: file["path"])
    if {entry["role"] for entry in files} != _ROLES:
        raise ValueError("missing required model artifact role")

    identity = {"version": 1, "quantization": quantization, "files": files}
    computed_id = model_id(identity)
    if expected_model_id is not None:
        if not isinstance(expected_model_id, str) or not _DIGEST_RE.fullmatch(expected_model_id) or computed_id != expected_model_id:
            raise ValueError("expected model ID mismatch")
    return {"revision": revision, "identity": identity, "model_id": computed_id,
            "generation_defaults": generation_defaults, "synthetic": False}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path, help="local Git repository with the pinned commit object")
    parser.add_argument("--revision", required=True, help="full 40- or 64-character commit object ID")
    parser.add_argument("--quantization", required=True)
    parser.add_argument("--expected-model-id")
    args = parser.parse_args(argv)
    try:
        result = derive_git_model_identity(args.repository, revision=args.revision,
                                           quantization=args.quantization,
                                           expected_model_id=args.expected_model_id)
    except (OSError, ValueError) as exc:
        print(f"model manifest error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
