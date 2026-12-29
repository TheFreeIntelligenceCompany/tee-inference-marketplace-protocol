"""Offline, D1-compatible identities for pinned local model snapshots.

The identity commits to artifact bytes, roles, paths, sizes, and quantization.
Revision and parsed generation defaults are returned as verification metadata;
generation_config.json is also hashed as an architecture-role artifact. The
caller must mount this snapshot read-only and
immutably for the entire interval in which vLLM opens and loads it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Iterable


_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
_QUANTIZATION_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_KEY_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")
_ROLES = {"architecture", "chat-template", "tokenizer", "weights"}
_NON_MODEL_METADATA = {
    "readme.md", "readme-tokenizer.md", "license", "license.txt", "notice", "notice.txt", ".gitattributes", ".gitignore",
}


def is_known_non_model_metadata(path: str) -> bool:
    """Return whether a known, root-level repository metadata file is ignorable."""
    return "/" not in path and path.lower() in _NON_MODEL_METADATA


def validate_quantization_metadata(
    config: dict[str, Any],
    sidecar: Any,
    *,
    sidecar_present: bool,
    quantization: str,
) -> None:
    """Validate the selected quantization against all declared metadata."""
    declarations: list[tuple[str, Any]] = []
    if "quantization_config" in config:
        declarations.append(("embedded", config["quantization_config"]))
    if sidecar_present:
        declarations.append(("sidecar", sidecar))
    methods: list[tuple[str, str]] = []
    for source, declaration in declarations:
        if not isinstance(declaration, dict) or not declaration:
            raise ValueError(f"{source} quantization metadata must be a non-empty object")
        method = declaration.get("quant_method")
        if (not isinstance(method, str) or not method
            or method == "none" or not _QUANTIZATION_RE.fullmatch(method)):
            raise ValueError(f"{source} quantization metadata must declare a valid quant_method")
        methods.append((source, method))
    if len(declarations) == 2 and declarations[0][1] != declarations[1][1]:
        raise ValueError("competing quantization metadata")
    declared_method = methods[0][1] if methods else None
    if ((quantization == "none" and declared_method is not None)
        or (quantization != "none" and declared_method != quantization)):
        raise ValueError("quantization choice does not match snapshot metadata")


def canonical_json(value: Any) -> bytes:
    """Encode the D1 canonical JSON subset (ASCII keys, scalar strings, ints)."""
    def validate(item: Any) -> None:
        if isinstance(item, str):
            if any(0xD800 <= ord(char) <= 0xDFFF for char in item):
                raise ValueError("invalid Unicode scalar value")
        elif item is None or isinstance(item, bool):
            return
        elif isinstance(item, int):
            if not -(2**53 - 1) <= item <= 2**53 - 1:
                raise ValueError("canonical integers must be safe integers")
        elif isinstance(item, list):
            for child in item:
                validate(child)
        elif isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
                    raise ValueError("unsupported canonical object key")
                validate(child)
        else:
            raise ValueError("unsupported canonical value")

    validate(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def model_id(identity: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(b"market.model.v1\0" + canonical_json(identity)).hexdigest()


def _safe_file(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise ValueError("invalid model path")
    path = PurePosixPath(relative)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError("invalid model path")
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*", relative):
        raise ValueError("invalid model path")
    current = root
    for part in path.parts:
        current = current / part
        try:
            mode = current.lstat().st_mode
        except OSError as exc:
            raise ValueError(f"missing model file: {relative}") from exc
        if stat.S_ISLNK(mode):
            raise ValueError("model files must be regular and cannot use symlinks")
    if not stat.S_ISREG(current.lstat().st_mode):
        raise ValueError("model files must be regular and cannot use symlinks")
    return current


def _descriptor(root: Path, relative: str, role: str) -> dict[str, Any]:
    if role not in _ROLES:
        raise ValueError("invalid model file role")
    path = _safe_file(root, relative)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    before = os.fstat(descriptor)
    if not stat.S_ISREG(before.st_mode):
        os.close(descriptor)
        raise ValueError("model files must be regular and cannot use symlinks")
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(descriptor, "rb") as stream:
        while part := stream.read(1024 * 1024):
            digest.update(part)
            size += len(part)
        after = os.fstat(stream.fileno())
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
    ) or size != after.st_size:
        raise ValueError(f"model file changed while hashing: {relative}")
    return {"path": relative, "role": role, "size": size, "digest": "sha256:" + digest.hexdigest()}


def _read_json(root: Path, relative: str) -> Any:
    path = _safe_file(root, relative)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON in {relative}") from exc


def _real_artifacts(root: Path, quantization: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    config = _read_json(root, "config.json")
    tokenizer_config = _read_json(root, "tokenizer_config.json")
    defaults = _read_json(root, "generation_config.json")
    index = _read_json(root, "model.safetensors.index.json")
    if not isinstance(config, dict) or not config:
        raise ValueError("missing architecture configuration")
    template = tokenizer_config.get("chat_template") if isinstance(tokenizer_config, dict) else None
    compat_template = root / "tokenizer-compat" / "chat_template.jinja"
    if (not isinstance(tokenizer_config, dict)
        or not ((isinstance(template, str) and template.strip())
                or (root / "chat_template.jinja").is_file()
                or compat_template.is_file())):
        raise ValueError("missing chat template")
    if not isinstance(defaults, dict) or not defaults:
        raise ValueError("missing generation defaults")
    if not isinstance(index, dict) or not isinstance(index.get("weight_map"), dict) or not index["weight_map"]:
        raise ValueError("missing or invalid model index")
    sidecar_present = (root / "quantization_config.json").exists()
    sidecar = _read_json(root, "quantization_config.json") if sidecar_present else None
    validate_quantization_metadata(config, sidecar, sidecar_present=sidecar_present, quantization=quantization)

    tokenizer_paths = [name for name in (
        "tokenizer.json", "tokenizer.model", "tiktoken.model", "vocab.json", "merges.txt",
        "special_tokens_map.json", "added_tokens.json",
        "tokenization_qwen4.py", "encoding_qwen4.py",
        "tokenizer-compat/tokenizer.json", "tokenizer-compat/vocab.json",
        "tokenizer-compat/merges.txt", "tokenizer-compat/tokenizer_config.json",
    ) if (root / name).exists()]
    if not any(name in tokenizer_paths for name in ("tokenizer.json", "tokenizer.model", "tiktoken.model")) and not {
        "vocab.json", "merges.txt"
    }.issubset(tokenizer_paths):
        raise ValueError("missing tokenizer artifacts")
    if not tokenizer_config.get("chat_template") and not (root / "chat_template.jinja").is_file() and not compat_template.is_file():
        raise ValueError("missing chat template")

    shard_names: set[str] = set()
    for shard in index["weight_map"].values():
        if not isinstance(shard, str):
            raise ValueError("invalid model index shard path")
        _safe_file(root, shard)
        shard_names.add(shard)
    if not shard_names:
        raise ValueError("model index has no shards")
    indexed = {p.relative_to(root).as_posix() for p in root.rglob("*.safetensors")}
    if indexed != shard_names:
        raise ValueError("model index does not cover the complete shard set")

    paths: list[tuple[str, str]] = [
        ("config.json", "architecture"),
        ("generation_config.json", "architecture"),
        ("model.safetensors.index.json", "weights"),
    ]
    for opt_arch in (
        "configuration.json",
        "preprocessor_config.json",
        "processor_config.json",
        "video_preprocessor_config.json",
        "processing_qwen4.py",
        "qwen4_detector.py",
    ):
        if (root / opt_arch).exists():
            paths.append((opt_arch, "architecture"))
    paths.extend((name, "tokenizer") for name in tokenizer_paths)
    paths.extend((name, "weights") for name in shard_names)
    if (root / "quantization_config.json").exists():
        paths.append(("quantization_config.json", "architecture"))
    if (root / "chat_template.jinja").exists():
        paths.append(("chat_template.jinja", "chat-template"))
        paths.append(("tokenizer_config.json", "tokenizer"))
    elif compat_template.is_file():
        paths.append(("tokenizer-compat/chat_template.jinja", "chat-template"))
        paths.append(("tokenizer_config.json", "tokenizer"))
    elif isinstance(tokenizer_config.get("chat_template"), str) and tokenizer_config["chat_template"].strip():
        paths.append(("tokenizer_config.json", "chat-template"))
    if not any(role == "chat-template" for _, role in paths):
        raise ValueError("missing chat template")

    allowed = {name for name, _ in paths}
    allowed.update({"config.json", "generation_config.json", "model.safetensors.index.json", "tokenizer_config.json"})
    entries = list(root.rglob("*"))
    if any(path.is_symlink() for path in entries):
        raise ValueError("snapshot cannot contain symlinks")
    extras = {
        path.relative_to(root).as_posix()
        for path in entries
        if path.is_file() and path.relative_to(root).as_posix() not in allowed
        and not is_known_non_model_metadata(path.relative_to(root).as_posix())
    }
    if extras:
        raise ValueError("unrecognized snapshot artifacts: " + ", ".join(sorted(extras)))
    return [_descriptor(root, name, role) for name, role in paths], defaults


def derive_model_identity(
    snapshot: str | os.PathLike[str],
    *,
    revision: str,
    quantization: str,
    expected_model_id: str | None = None,
    synthetic_files: Iterable[dict[str, str]] | None = None,
    synthetic: bool = False,
) -> dict[str, Any]:
    """Derive a D1 model ID from a local snapshot without network access."""
    if not isinstance(revision, str) or not _REVISION_RE.fullmatch(revision):
        raise ValueError("revision must be a full 40-character commit revision")
    if not isinstance(quantization, str) or (quantization != "none" and not _QUANTIZATION_RE.fullmatch(quantization)):
        raise ValueError("invalid quantization")
    root = Path(snapshot)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("snapshot root must be a real directory")
    root = root.resolve(strict=True)
    if synthetic:
        if synthetic_files is None:
            raise ValueError("synthetic mode requires explicit synthetic files")
        declarations = list(synthetic_files)
        if not declarations:
            raise ValueError("missing model files")
        paths: set[str] = set()
        descriptors = []
        for item in declarations:
            if not isinstance(item, dict) or set(item) != {"path", "role"}:
                raise ValueError("synthetic files require path and role")
            name, role = item["path"], item["role"]
            if name in paths:
                raise ValueError("invalid or duplicate model path")
            paths.add(name)
            descriptors.append(_descriptor(root, name, role))
        if {file["role"] for file in descriptors} != _ROLES:
            raise ValueError("synthetic mode requires every model role")
        defaults = {}
    else:
        if synthetic_files is not None:
            raise ValueError("synthetic files require explicit synthetic mode")
        descriptors, defaults = _real_artifacts(root, quantization)

    descriptors.sort(key=lambda file: file["path"])
    identity = {"version": 1, "quantization": quantization, "files": descriptors}
    computed_id = model_id(identity)
    if expected_model_id is not None:
        if (not isinstance(expected_model_id, str)
            or not _DIGEST_RE.fullmatch(expected_model_id)
            or computed_id != expected_model_id):
            raise ValueError("expected model ID mismatch")
    return {
        "revision": revision,
        "identity": identity,
        "model_id": computed_id,
        "generation_defaults": defaults,
        "synthetic": synthetic,
    }


def verify_snapshot(
    snapshot: str | os.PathLike[str],
    pinned: dict[str, Any],
    *,
    allow_synthetic: bool = False,
) -> str:
    """Re-read a pinned snapshot and reject artifact or metadata changes."""
    if not isinstance(allow_synthetic, bool):
        raise ValueError("allow_synthetic must be a boolean call-side option")
    if (not isinstance(pinned, dict)
        or not isinstance(pinned.get("revision"), str)
        or not isinstance(pinned.get("identity"), dict)
        or not isinstance(pinned.get("identity", {}).get("files"), list)
        or not isinstance(pinned.get("model_id"), str)
        or not _DIGEST_RE.fullmatch(pinned.get("model_id", ""))
        or not isinstance(pinned.get("identity", {}).get("quantization"), str)
        or pinned.get("identity", {}).get("version") != 1
        or not isinstance(pinned.get("synthetic"), bool)
        or not _REVISION_RE.fullmatch(pinned.get("revision", ""))):
        raise ValueError("invalid pinned model manifest")
    if pinned["synthetic"] and allow_synthetic is not True:
        raise ValueError("synthetic manifests require allow_synthetic=True")
    try:
        if model_id(pinned["identity"]) != pinned["model_id"]:
            raise ValueError("invalid pinned model manifest")
        files = pinned["identity"]["files"]
        if not files or any(
            not isinstance(item, dict)
            or set(item) != {"path", "role", "size", "digest"}
            or item.get("role") not in _ROLES
            or not isinstance(item.get("size"), int)
            or item["size"] < 0
            or not isinstance(item.get("digest"), str)
            or not _DIGEST_RE.fullmatch(item["digest"])
            for item in files
        ):
            raise ValueError("invalid pinned model manifest")
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("invalid pinned model manifest") from exc
    result = derive_model_identity(
        snapshot,
        revision=pinned.get("revision"),
        quantization=pinned.get("identity", {}).get("quantization"),
        expected_model_id=pinned.get("model_id"),
        synthetic=pinned.get("synthetic") is True,
        synthetic_files=[{"path": f["path"], "role": f["role"]} for f in pinned["identity"]["files"]]
        if pinned.get("synthetic") is True else None,
    )
    if result["identity"] != pinned.get("identity") or result["generation_defaults"] != pinned.get("generation_defaults"):
        raise ValueError("snapshot identity mismatch")
    return result["model_id"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--revision", required=True, help="full 40-character pinned commit revision")
    parser.add_argument("--quantization", required=True)
    parser.add_argument("--expected-model-id")
    parser.add_argument("--synthetic", action="store_true", help="enable explicit synthetic fixture mode")
    parser.add_argument("--file", action="append", default=[], metavar="PATH=ROLE")
    args = parser.parse_args(argv)
    try:
        synthetic_files = []
        for value in args.file:
            if "=" not in value:
                raise ValueError("--file must use PATH=ROLE")
            path, role = value.rsplit("=", 1)
            synthetic_files.append({"path": path, "role": role})
        result = derive_model_identity(
            args.snapshot,
            revision=args.revision,
            quantization=args.quantization,
            expected_model_id=args.expected_model_id,
            synthetic_files=synthetic_files if args.file else None,
            synthetic=args.synthetic,
        )
    except (OSError, ValueError) as exc:
        print(f"model manifest error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised as a CLI by users
    raise SystemExit(main())
