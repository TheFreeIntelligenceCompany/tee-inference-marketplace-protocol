"""Build the locked, allowlisted TIMP worker layer for the pinned vLLM image."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
import tempfile
from typing import Any, Optional


BASE_IMAGE = (
    "vllm/vllm-openai:v0.8.5@sha256:"
    "6cf9808ca8810fc6c3fd0451c2e7784fb224590d81f7db338e7eaf3c02a33d33"
)
FORMAT_VERSION = 1
PLATFORM = "linux/amd64"
PYTHON_ABI = "cp312"
CRYPTOGRAPHY_VERSION = "46.0.5"
CRYPTOGRAPHY_WHEEL = (
    "cryptography-46.0.5-cp311-abi3-manylinux_2_34_x86_64.whl"
)
CRYPTOGRAPHY_WHEEL_SHA256 = (
    "4c3341037c136030cb46e4b1e17b7418ea4cbd9dd207e4a6f3b2b24e0d4ac731"
)
CRYPTOGRAPHY_WHEEL_URL = (
    "https://files.pythonhosted.org/packages/6d/1a/"
    "c1ba8fead184d6e3d5afcf03d569acac5ad063f3ac9fb7258af158f7e378/"
    "cryptography-46.0.5-cp311-abi3-manylinux_2_34_x86_64.whl"
)
NVAT_ARCHIVE_SHA256 = "d0ba170ab0c1df8ca6fb79090a8f0ba4875744d8dbc82bca05ef1b2d52f99030"
NVAT_ARCHIVE_NAME = "libnvat-linux-x86_64-2.1.0.1795211591-archive.tar.xz"
NVAT_ARCHIVE_URL = (
    "https://developer.download.nvidia.com/compute/nvat/redist/libnvat/"
    "linux-x86_64/libnvat-linux-x86_64-2.1.0.1795211591-archive.tar.xz"
)
NVAT_MANIFEST_URL = "https://developer.download.nvidia.com/compute/nvat/redist/redistrib_2.1.0.json"
LIBSECCOMP_DEB_SHA256 = "33fc96f1e008d27c042a3db9bcd16f7f4d49e866f7a3141b758a799328dbdc3f"
LIBSECCOMP_DEB_NAME = "libseccomp2_2.5.5-1ubuntu3.1_amd64.deb"
LIBSECCOMP_DEB_URL = (
    "https://archive.ubuntu.com/ubuntu/pool/main/libs/libseccomp/"
    "libseccomp2_2.5.5-1ubuntu3.1_amd64.deb"
)
PYTHON_DEPENDENCIES = {
    "annotated-types": "0.8.0", "cffi": "2.1.1", "coincurve": "21.0.0",
    "cryptography": "46.0.5", "cytoolz": "1.2.0", "eth-abi": "5.2.0",
    "eth-hash": "0.7.1", "eth-typing": "6.0.0", "eth-utils": "5.3.1",
    "parsimonious": "0.10.0", "pycparser": "3.12", "pycryptodome": "3.24.1",
    "pydantic": "2.14.4", "pydantic-core": "2.50.5", "pynacl": "1.6.2",
    "regex": "2026.12.10", "toolz": "1.2.0", "typing-extensions": "4.16.0",
    "typing-inspection": "0.4.5",
}
DEPENDENCY_ROOTS = (
    "layer/opt/nvat/bin",
    "layer/opt/nvat/lib",
    "layer/opt/timp/libs",
)
DEPENDENCY_SENTINELS = {"layer/opt/timp/libs/.lock"}
DEPENDENCY_DEST_OVERRIDES = {
    "layer/opt/timp/libs/libseccomp.so.2": "opt/timp/libseccomp.so.2",
}
REQUIRED_DEPENDENCIES = {
    "layer/opt/nvat/bin/nvattest",
    "layer/opt/timp/libs/libseccomp.so.2",
    "layer/opt/timp/libs/cryptography-46.0.5.dist-info/METADATA",
}
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_MODE_RE = re.compile(r"0[0-7]{3}\Z")


def _source_map() -> dict[str, str]:
    files = {
        "protocol/conformance/qwen-7b-candidate.json": "opt/timp/qwen-7b-candidate.json",
        "protocol/enclave/verified_loader.py": "opt/timp/verified_loader.py",
        "protocol/timp/model_manifest.py": "opt/timp/model_manifest.py",
        "protocol/timp/wire.py": "opt/timp/timp/wire.py",
        "protocol/timp/execution_evidence.py": "opt/timp/timp/execution_evidence.py",
        "protocol/timp/gpu_verification.py": "opt/timp/timp/gpu_verification.py",
    }
    qwen_modules = (
        "qwen_worker",
        "qwen_link",
        "qwen_gpu",
        "qwen_engine",
        "qwen_stage",
        "qwen_receipt",
    )
    private_modules = (
        "private_worker",
        "private_broker",
        "private_fixed_services",
        "private_funding",
        "private_service_filter",
        "private_serving_filter",
        "private_scratch",
        "private_compute",
        "private_transport",
        "private_attestation",
        "private_isolation",
        "private_engine",
        "private_receipt",
        "private_model_controls",
        "private_boot",
        "private_lifecycle_controls",
    )
    for name in (*qwen_modules, *private_modules):
        path = f"protocol/enclave/gcp_cs_probe/{name}.py"
        files[path] = f"opt/timp/{name}.py"
    return files


SOURCE_ALLOWLIST = _source_map()


class BuildError(ValueError):
    """Raised when the staged input does not match the verified lock."""


def _safe_relative(value: Any, field: str) -> str:
    if not isinstance(value, str) or "\\" in value:
        raise BuildError(f"invalid {field}")
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise BuildError(f"invalid {field}")
    if path.as_posix() != value:
        raise BuildError(f"non-normalized {field}")
    return value


def _read_lock(lock_path: Path) -> dict[str, Any]:
    try:
        status = lock_path.lstat()
        if not stat.S_ISREG(status.st_mode):
            raise BuildError("lock must be a regular file")
        raw = lock_path.read_text(encoding="utf-8")
        lock = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BuildError("cannot read lock") from exc
    if not isinstance(lock, dict) or set(lock) != {
        "format", "base_image", "platform", "python_abi", "verified_artifacts", "files",
    }:
        raise BuildError("invalid lock fields")
    if (lock["format"] != FORMAT_VERSION or lock["base_image"] != BASE_IMAGE
            or lock["platform"] != PLATFORM or lock["python_abi"] != PYTHON_ABI):
        raise BuildError("lock does not pin the required base and runtime")
    artifacts = lock["verified_artifacts"]
    if not isinstance(artifacts, list) or not artifacts:
        raise BuildError("verified artifact records must be a non-empty list")
    wheels: dict[str, dict[str, Any]] = {}
    nvat_records = []
    seccomp_records = []
    for item in artifacts:
        if not isinstance(item, dict):
            raise BuildError("invalid verified artifact record")
        if item.get("kind") == "pypi-wheel":
            if set(item) != {"kind", "name", "version", "filename", "sha256", "url", "python_abi"}:
                raise BuildError("invalid PyPI wheel fields")
            name = item.get("name")
            if name in wheels:
                raise BuildError("duplicate PyPI wheel")
            if (name not in PYTHON_DEPENDENCIES
                    or item.get("version") != PYTHON_DEPENDENCIES[name]
                    or not isinstance(item.get("filename"), str)
                    or not item["filename"].endswith(".whl")
                    or not isinstance(item.get("sha256"), str)
                    or not _SHA256_RE.fullmatch(item["sha256"])
                    or not isinstance(item.get("url"), str)
                    or not item["url"].startswith("https://files.pythonhosted.org/")
                    or not isinstance(item.get("python_abi"), str)):
                raise BuildError(f"invalid pinned PyPI wheel: {name}")
            wheels[name] = item
        elif item.get("kind") == "nvidia-nvat-archive":
            nvat_records.append(item)
        elif item.get("kind") == "ubuntu-deb":
            seccomp_records.append(item)
        else:
            raise BuildError("unrecognized verified artifact kind")
    if set(wheels) != set(PYTHON_DEPENDENCIES):
        raise BuildError("lock must pin every Python dependency")
    crypto = wheels["cryptography"]
    if (crypto.get("version") != CRYPTOGRAPHY_VERSION
            or crypto.get("filename") != CRYPTOGRAPHY_WHEEL
            or crypto.get("sha256") != CRYPTOGRAPHY_WHEEL_SHA256
            or crypto.get("url") != CRYPTOGRAPHY_WHEEL_URL
            or crypto.get("python_abi") != "cp312 via cp311-abi3"):
        raise BuildError("cryptography artifact is not the verified Linux amd64 wheel")
    if len(nvat_records) != 1:
        raise BuildError("NVAT archive artifact is missing or duplicated")
    nvat = nvat_records[0]
    if (set(nvat) != {"kind", "name", "version", "filename", "sha256", "url", "manifest_url"}
            or nvat.get("name") != "NVAT"
            or nvat.get("version") != "2.1.0.1795211591"
            or nvat.get("filename") != NVAT_ARCHIVE_NAME
            or nvat.get("sha256") != NVAT_ARCHIVE_SHA256
            or nvat.get("url") != NVAT_ARCHIVE_URL
            or nvat.get("manifest_url") != NVAT_MANIFEST_URL):
        raise BuildError("NVAT artifact is not the verified Linux x86_64 archive")
    if len(seccomp_records) != 1:
        raise BuildError("libseccomp artifact is missing or duplicated")
    seccomp = seccomp_records[0]
    if (set(seccomp) != {"kind", "name", "version", "architecture", "filename", "sha256", "url"}
            or seccomp.get("name") != "libseccomp2"
            or seccomp.get("version") != "2.5.5-1ubuntu3.1"
            or seccomp.get("architecture") != "amd64"
            or seccomp.get("filename") != LIBSECCOMP_DEB_NAME
            or seccomp.get("sha256") != LIBSECCOMP_DEB_SHA256
            or seccomp.get("url") != LIBSECCOMP_DEB_URL):
        raise BuildError("libseccomp artifact is not the verified Ubuntu amd64 package")
    if not isinstance(lock["files"], list) or not lock["files"]:
        raise BuildError("lock file list is empty")
    return lock


def _locked_entries(root: Path, lock: dict[str, Any]) -> list[dict[str, Any]]:
    entries = lock["files"]
    sources: set[str] = set()
    destinations: set[str] = set()
    by_source: dict[str, dict[str, Any]] = {}
    for item in entries:
        if not isinstance(item, dict) or set(item) != {
            "source_path", "archive_path", "sha256", "source_mode", "archive_mode",
        }:
            raise BuildError("invalid file lock entry")
        source = _safe_relative(item["source_path"], "source path")
        archive = _safe_relative(item["archive_path"], "archive path")
        if source in sources or archive in destinations:
            raise BuildError("duplicate file lock path")
        sources.add(source)
        destinations.add(archive)
        by_source[source] = item
        if not isinstance(item["sha256"], str) or not _SHA256_RE.fullmatch(item["sha256"]):
            raise BuildError(f"invalid SHA-256 for {source}")
        if not isinstance(item["source_mode"], str) or not _MODE_RE.fullmatch(item["source_mode"]):
            raise BuildError(f"invalid source mode for {source}")
        expected_archive_mode = "0555" if archive == "opt/nvat/bin/nvattest" else "0444"
        if item["archive_mode"] != expected_archive_mode:
            raise BuildError(f"invalid normalized mode for {source}")
        if source.startswith("layer/"):
            if not any(source.startswith(prefix + "/") for prefix in DEPENDENCY_ROOTS):
                raise BuildError(f"dependency source is outside fixed roots: {source}")
            expected_archive = DEPENDENCY_DEST_OVERRIDES.get(
                source, source.removeprefix("layer/")
            )
            if archive != expected_archive:
                raise BuildError(f"dependency archive path must preserve its layer path: {source}")
        else:
            raise BuildError(f"lock may only pin dependency files: {source}")
    if not REQUIRED_DEPENDENCIES <= sources:
        missing = sorted(REQUIRED_DEPENDENCIES - sources)
        raise BuildError(f"lock omits required dependency: {missing[0]}")
    if entries != sorted(entries, key=lambda item: item["archive_path"]):
        raise BuildError("lock entries must be sorted by archive path")

    _verify_dependency_tree(root, sources)
    return entries


def _verify_dependency_tree(root: Path, expected: set[str]) -> None:
    for relative_root in DEPENDENCY_ROOTS:
        directory = root / relative_root
        try:
            status = directory.lstat()
        except OSError as exc:
            raise BuildError(f"missing dependency root: {relative_root}") from exc
        if not stat.S_ISDIR(status.st_mode):
            raise BuildError(f"dependency root is not a directory: {relative_root}")

    found: set[str] = set()
    expected_dirs = {
        parent.as_posix()
        for source in expected
        for parent in PurePosixPath(source).parents
        if parent.as_posix() not in (".", "layer")
    }
    for relative_root in DEPENDENCY_ROOTS:
        for current, dirs, files in os.walk(root / relative_root, followlinks=False):
            current_rel = Path(current).relative_to(root).as_posix()
            for name in list(dirs):
                path = Path(current) / name
                relative = f"{current_rel}/{name}"
                try:
                    status = path.lstat()
                except OSError as exc:
                    raise BuildError(f"cannot inspect dependency entry: {relative}") from exc
                if not stat.S_ISDIR(status.st_mode):
                    raise BuildError(f"dependency directory is not a real directory: {relative}")
                if relative not in expected_dirs:
                    raise BuildError(f"unexpected dependency directory: {relative}")
            for name in files:
                relative = f"{current_rel}/{name}"
                if relative in DEPENDENCY_SENTINELS:
                    path = root / relative
                    status = path.lstat()
                    if not stat.S_ISREG(status.st_mode) or status.st_size != 0:
                        raise BuildError("the known empty dependency marker is invalid")
                    continue
                path = root / relative
                try:
                    status = path.lstat()
                except OSError as exc:
                    raise BuildError(f"cannot inspect dependency entry: {relative}") from exc
                if not stat.S_ISREG(status.st_mode):
                    raise BuildError(f"dependency entry is not a regular file: {relative}")
                if relative not in expected:
                    raise BuildError(f"unexpected dependency file: {relative}")
                found.add(relative)
    if found != expected:
        missing = sorted(expected - found)
        if missing:
            raise BuildError(f"missing locked dependency: {missing[0]}")
        raise BuildError("dependency tree differs from lock")


def _secure_source(root: Path, relative: str):
    path = root
    try:
        root_status = root.lstat()
    except OSError as exc:
        raise BuildError("staging root is missing") from exc
    if not stat.S_ISDIR(root_status.st_mode):
        raise BuildError("staging root must be a real directory")
    for part in PurePosixPath(relative).parts:
        path = path / part
        try:
            status = path.lstat()
        except OSError as exc:
            raise BuildError(f"missing locked source: {relative}") from exc
        if path != root / relative and not stat.S_ISDIR(status.st_mode):
            raise BuildError(f"source parent is not a real directory: {relative}")
        if path == root / relative and not stat.S_ISREG(status.st_mode):
            raise BuildError(f"source is not a regular file: {relative}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        stream = os.fdopen(fd, "rb")
    except OSError as exc:
        raise BuildError(f"cannot open locked source: {relative}") from exc
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise BuildError(f"source is not a regular file: {relative}")
    return path, stream


def _validate_entries(root: Path, entries: list[dict[str, Any]]) -> None:
    for item in entries:
        source = item["source_path"]
        _, stream = _secure_source(root, source)
        with stream:
            info = os.fstat(stream.fileno())
            if f"{stat.S_IMODE(info.st_mode):04o}" != item["source_mode"]:
                raise BuildError(f"source mode differs from lock: {source}")
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            if digest.hexdigest() != item["sha256"]:
                raise BuildError(f"source digest differs from lock: {source}")


def _source_entries(root: Path) -> list[dict[str, Any]]:
    entries = []
    destinations = set()
    for source, archive in SOURCE_ALLOWLIST.items():
        path, stream = _secure_source(root, source)
        with stream:
            info = os.fstat(stream.fileno())
            mode = f"{stat.S_IMODE(info.st_mode):04o}"
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            item = {
                "source_path": source,
                "archive_path": archive,
                "sha256": digest.hexdigest(),
                "source_mode": mode,
                "archive_mode": "0444",
            }
            if archive in destinations:
                raise BuildError(f"duplicate source destination: {archive}")
            destinations.add(archive)
            entries.append(item)
    return entries


def _tar_info(item: dict[str, Any], size: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(item["archive_path"])
    info.size = size
    info.mode = int(item["archive_mode"], 8)
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.type = tarfile.REGTYPE
    info.linkname = ""
    info.devmajor = 0
    info.devminor = 0
    info.pax_headers = {}
    return info


def build(root: Path, output: Path, lock_path: Path) -> str:
    root = Path(root).absolute()
    output = Path(output).absolute()
    lock = _read_lock(Path(lock_path))
    dependency_entries = _locked_entries(root, lock)
    _validate_entries(root, dependency_entries)
    source_entries = _source_entries(root)
    entries = sorted(dependency_entries + source_entries, key=lambda item: item["archive_path"])
    if len({item["archive_path"] for item in entries}) != len(entries):
        raise BuildError("source and dependency archive paths collide")
    try:
        output.relative_to(root)
    except ValueError:
        pass
    else:
        raise BuildError("output must be outside the staged input tree")
    if output.exists() or output.is_symlink():
        raise BuildError("output already exists")
    if not output.parent.is_dir():
        raise BuildError("output parent directory does not exist")

    created = False
    try:
        with tarfile.open(output, mode="x", format=tarfile.GNU_FORMAT) as archive:
            created = True
            for item in entries:
                path, stream = _secure_source(root, item["source_path"])
                with stream, tempfile.SpooledTemporaryFile(
                    max_size=8 * 1024 * 1024, mode="w+b"
                ) as content:
                    info = os.fstat(stream.fileno())
                    if f"{stat.S_IMODE(info.st_mode):04o}" != item["source_mode"]:
                        raise BuildError(f"source mode changed during build: {item['source_path']}")
                    digest = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                        content.write(chunk)
                    if digest.hexdigest() != item["sha256"]:
                        raise BuildError(f"source digest changed during build: {item['source_path']}")
                    if os.fstat(stream.fileno()).st_size != info.st_size:
                        raise BuildError(f"source changed during build: {item['source_path']}")
                    content.seek(0)
                    archive.addfile(_tar_info(item, info.st_size), content)
        output_digest = hashlib.sha256()
        with output.open("rb") as archive_file:
            for chunk in iter(lambda: archive_file.read(1024 * 1024), b""):
                output_digest.update(chunk)
        digest = output_digest.hexdigest()
    except Exception:
        if created:
            output.unlink(missing_ok=True)
        raise
    return digest


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new tar path outside the staged root")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="staging root with protocol/ and layer/")
    parser.add_argument(
        "--lock", type=Path,
        default=Path(__file__).with_name("build_private_layer.lock.json"),
        help="verified file manifest",
    )
    args = parser.parse_args(argv)
    try:
        digest = build(args.root, args.output, args.lock)
    except (BuildError, OSError, tarfile.TarError) as exc:
        print(f"build_private_layer: {exc}", file=sys.stderr)
        return 1
    print(f"sha256:{digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
