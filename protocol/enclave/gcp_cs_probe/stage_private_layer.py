"""Recreate the locked dependency layer from its verified offline artifacts."""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Optional
import zipfile

import build_private_layer as builder


class StageError(ValueError):
    """Raised when offline artifacts cannot reproduce the verified layer."""


# This console script is generated from cffi's entry point by the original uv
# install. The script itself is intentionally excluded from the image layer,
# but uv records it in cffi's RECORD file. Keep its locked row to regenerate
# that metadata without installing or running package code.
GENERATED_RECORD_ROWS = {
    "cffi-2.1.1.dist-info/RECORD": (
        ("bin/cffi-gen-src", "sha256=RHYzrN_AQ3r6ET2FA05oV9-K3A-2eaMed9R4yjUVLbI", "337"),
    ),
}
INSTALLER_BYTES = b"uv"
_SHA256_RE = builder._SHA256_RE


def _read_lock(lock_path: Path) -> dict:
    try:
        return builder._read_lock(lock_path)
    except (builder.BuildError, OSError) as exc:
        raise StageError("verified dependency lock is invalid") from exc


def _artifact_inputs(directory: Path, lock: dict) -> dict[str, bytes]:
    try:
        directory_status = directory.lstat()
    except OSError as exc:
        raise StageError("artifact directory is missing") from exc
    if not stat.S_ISDIR(directory_status.st_mode):
        raise StageError("artifact input must be a real directory")

    records = lock["verified_artifacts"]
    expected = {record["filename"]: record["sha256"] for record in records}
    if len(expected) != 21:
        raise StageError("lock must identify exactly 21 original artifacts")
    for name in expected:
        if _safe_member_path(name, "artifact filename") != name or "/" in name:
            raise StageError("artifact filenames must be simple path components")
    try:
        names = {entry.name for entry in directory.iterdir()}
    except OSError as exc:
        raise StageError("cannot inspect artifact directory") from exc
    if names != set(expected):
        raise StageError("artifact directory must contain exactly the 21 locked files")

    # Read the complete inputs first. Parsing starts only after all hashes pass,
    # so paths cannot be swapped between verification and archive use.
    verified: dict[str, bytes] = {}
    for name, expected_digest in sorted(expected.items()):
        path = directory / name
        try:
            status = path.lstat()
            if not stat.S_ISREG(status.st_mode):
                raise StageError(f"artifact is not a regular file: {name}")
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if (not stat.S_ISREG(opened.st_mode)
                        or (opened.st_dev, opened.st_ino) != (status.st_dev, status.st_ino)):
                    raise StageError(f"artifact changed while opening: {name}")
                data = stream.read()
        except StageError:
            raise
        except OSError as exc:
            raise StageError(f"cannot read artifact: {name}") from exc
        if hashlib.sha256(data).hexdigest() != expected_digest:
            raise StageError(f"artifact SHA-256 mismatch: {name}")
        verified[name] = data
    return verified


def _safe_member_path(value: str, label: str) -> str:
    if not isinstance(value, str) or "\\" in value:
        raise StageError(f"invalid {label}")
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise StageError(f"invalid {label}")
    normalized = path.as_posix()
    if normalized != value:
        raise StageError(f"non-normalized {label}")
    return normalized


def _add_file(files: dict[str, bytes], relative: str, content: bytes) -> None:
    relative = _safe_member_path(relative, "staged path")
    if relative in files:
        raise StageError(f"duplicate staged file: {relative}")
    files[relative] = content


def _wheel_path(name: str) -> Optional[str]:
    path = _safe_member_path(name, "wheel member")
    parts = PurePosixPath(path).parts
    if len(parts) > 1 and parts[0].endswith(".data"):
        category = parts[1]
        if category in ("purelib", "platlib"):
            if len(parts) < 3:
                raise StageError("empty wheel installation path")
            return "/".join(parts[2:])
        if category == "scripts":
            if len(parts) < 3:
                raise StageError("empty wheel script path")
            return "bin/" + "/".join(parts[2:])
        raise StageError("unsupported wheel data directory")
    return path


def _record_bytes(wheel_name: str, wheel_record: bytes, package_files: dict[str, bytes],
                  dist_info: str) -> bytes:
    if wheel_name.startswith("cryptography-"):
        # The cryptography wheel was unpacked directly; its original RECORD is
        # byte-identical to the locked file and has no uv install markers.
        return wheel_record

    rows: list[tuple[str, str, str]] = []
    for path, content in package_files.items():
        encoded = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode("ascii")
        rows.append((path, "sha256=" + encoded, str(len(content))))

    for row in GENERATED_RECORD_ROWS.get(dist_info + "/RECORD", ()):
        rows.append(row)
    rows.append((dist_info + "/RECORD", "", ""))
    rows.sort(key=lambda row: row[0])

    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerows(rows)
    return output.getvalue().encode("utf-8")


def _wheel_files(data: bytes, wheel_name: str, expected: set[str]) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
            members = archive.infolist()
            names = [member.filename for member in members]
            if len(names) != len(set(names)):
                raise StageError(f"duplicate member in wheel: {wheel_name}")
            record_names = [name for name in names if name.endswith(".dist-info/RECORD")]
            if len(record_names) != 1:
                raise StageError(f"wheel must contain exactly one RECORD: {wheel_name}")
            record_path = record_names[0]
            dist_info = record_path.rsplit("/", 1)[0]
            wheel_record = archive.read(record_path)

            for member in members:
                if member.is_dir():
                    directory_name = member.filename.rstrip("/")
                    if directory_name:
                        _safe_member_path(directory_name, "wheel directory")
                    continue
                if member.flag_bits & 0x1:
                    raise StageError(f"encrypted wheel member: {wheel_name}")
                raw_mode = (member.external_attr >> 16) & 0xFFFF
                if stat.S_IFMT(raw_mode) not in (0, stat.S_IFREG):
                    raise StageError(f"non-regular wheel member: {member.filename}")
                installed = _wheel_path(member.filename)
                if installed is None:
                    continue
                if installed == dist_info + "/RECORD":
                    continue
                if installed in (dist_info + "/INSTALLER", dist_info + "/REQUESTED"):
                    continue
                source = "layer/opt/timp/libs/" + installed
                if source not in expected:
                    raise StageError(f"wheel contains an unpinned file: {source}")
                files[installed] = archive.read(member)

            if wheel_name.startswith("cryptography-"):
                files[dist_info + "/RECORD"] = wheel_record
            else:
                files[dist_info + "/INSTALLER"] = INSTALLER_BYTES
                files[dist_info + "/REQUESTED"] = b""
                files[dist_info + "/RECORD"] = _record_bytes(
                    wheel_name, wheel_record, files, dist_info
                )
    except (OSError, zipfile.BadZipFile, RuntimeError, UnicodeError, csv.Error) as exc:
        if isinstance(exc, StageError):
            raise
        raise StageError(f"cannot read wheel: {wheel_name}") from exc
    return files


def _nvat_files(data: bytes, expected: set[str], archive_name: str) -> dict[str, bytes]:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as archive:
            members = archive.getmembers()
            by_name = {}
            for member in members:
                name = _safe_member_path(member.name, "NVAT archive path")
                if name in by_name:
                    raise StageError(f"duplicate NVAT member: {name}")
                if not (member.isdir() or member.isfile() or member.issym()):
                    raise StageError(f"unsupported NVAT member type: {name}")
                by_name[name] = member

            root_name = archive_name.removesuffix(".tar.xz")
            aliases = {
                "layer/opt/nvat/bin/nvattest": root_name + "/bin/nvattest",
                "layer/opt/nvat/lib/libnvat.so": root_name + "/lib/libnvat.so",
                "layer/opt/nvat/lib/libnvat.so.2": root_name + "/lib/libnvat.so.2",
                "layer/opt/nvat/lib/libnvat.so.2.1.0": root_name + "/lib/libnvat.so.2.1.0",
            }
            if not set(aliases) <= expected:
                raise StageError("lock omits an NVAT runtime file")

            def resolve(member_name: str, seen: set[str]) -> tarfile.TarInfo:
                if member_name in seen or len(seen) > 8:
                    raise StageError("NVAT symlink loop")
                seen.add(member_name)
                member = by_name.get(member_name)
                if member is None:
                    raise StageError("NVAT symlink target is absent")
                if member.isfile():
                    return member
                if not member.issym() or member.linkname.startswith("/") or "\\" in member.linkname:
                    raise StageError("invalid NVAT symlink")
                target = _safe_member_path(
                    str(PurePosixPath(member_name).parent / member.linkname), "NVAT symlink target"
                )
                return resolve(target, seen)

            result = {}
            for source, member_name in aliases.items():
                target = resolve(member_name, set())
                stream = archive.extractfile(target)
                if stream is None:
                    raise StageError("NVAT runtime file cannot be read")
                result[source] = stream.read()
            return result
    except (tarfile.TarError, OSError, EOFError) as exc:
        if isinstance(exc, StageError):
            raise
        raise StageError("cannot read NVIDIA NVAT archive") from exc


def _ar_data_tar(deb: bytes) -> bytes:
    if not deb.startswith(b"!<arch>\n"):
        raise StageError("invalid Debian package")
    position = 8
    members: dict[str, bytes] = {}
    while position < len(deb):
        header = deb[position:position + 60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise StageError("invalid Debian archive header")
        try:
            name = header[:16].decode("ascii").strip().rstrip("/")
            size = int(header[48:58].decode("ascii").strip())
        except (UnicodeError, ValueError) as exc:
            raise StageError("invalid Debian archive member") from exc
        position += 60
        end = position + size
        if size < 0 or end > len(deb) or name in members:
            raise StageError("invalid Debian archive bounds")
        members[name] = deb[position:end]
        position = end + (size % 2)
    if position != len(deb) or "data.tar.zst" not in members:
        raise StageError("Debian package has no zstd data archive")
    return members["data.tar.zst"]


def _decompress_zstd(data: bytes) -> bytes:
    executable = shutil.which("zstd")
    if executable is None:
        raise StageError("the preinstalled zstd command is required to read Ubuntu's package")
    try:
        result = subprocess.run(
            [executable, "-q", "-d", "-c"], input=data,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
    except OSError as exc:
        raise StageError("cannot run the preinstalled zstd decompressor") from exc
    if result.returncode != 0:
        raise StageError("Ubuntu package data archive did not decompress")
    return result.stdout


def _seccomp_file(deb: bytes) -> bytes:
    data_tar = _decompress_zstd(_ar_data_tar(deb))
    expected_name = "./usr/lib/x86_64-linux-gnu/libseccomp.so.2.5.5"
    try:
        with tarfile.open(fileobj=io.BytesIO(data_tar), mode="r:") as archive:
            matches = [member for member in archive.getmembers() if member.name == expected_name]
            if len(matches) != 1 or not matches[0].isfile():
                raise StageError("Ubuntu package lacks the pinned AMD64 libseccomp file")
            stream = archive.extractfile(matches[0])
            if stream is None:
                raise StageError("Ubuntu libseccomp file cannot be read")
            return stream.read()
    except (tarfile.TarError, OSError) as exc:
        if isinstance(exc, StageError):
            raise
        raise StageError("cannot read Ubuntu package data archive") from exc


def _reconstruct(artifacts: dict[str, bytes], lock: dict) -> dict[str, bytes]:
    expected = {item["source_path"] for item in lock["files"]}
    result: dict[str, bytes] = {}
    wheel_records = [record for record in lock["verified_artifacts"] if record["kind"] == "pypi-wheel"]
    for record in wheel_records:
        for path, content in _wheel_files(artifacts[record["filename"]], record["filename"], expected).items():
            _add_file(result, "layer/opt/timp/libs/" + path, content)

    nvat = next(record for record in lock["verified_artifacts"] if record["kind"] == "nvidia-nvat-archive")
    for path, content in _nvat_files(artifacts[nvat["filename"]], expected, nvat["filename"]).items():
        _add_file(result, path, content)

    deb = next(record for record in lock["verified_artifacts"] if record["kind"] == "ubuntu-deb")
    _add_file(result, "layer/opt/timp/libs/libseccomp.so.2", _seccomp_file(artifacts[deb["filename"]]))

    if set(result) != expected:
        missing = sorted(expected - set(result))
        extra = sorted(set(result) - expected)
        raise StageError(f"reconstructed file set differs from lock: missing={missing[:1]} extra={extra[:1]}")
    for entry in lock["files"]:
        content = result[entry["source_path"]]
        if hashlib.sha256(content).hexdigest() != entry["sha256"]:
            raise StageError(f"reconstructed file digest differs from lock: {entry['source_path']}")
    return result


def stage(artifact_dir: Path, destination: Path, lock_path: Path) -> int:
    destination = Path(destination).absolute()
    if destination.exists() or destination.is_symlink():
        raise StageError("destination already exists")
    if not destination.parent.is_dir():
        raise StageError("destination parent directory does not exist")
    if destination.parent.is_symlink():
        raise StageError("destination parent must be a real directory")

    lock = _read_lock(lock_path)
    artifacts = _artifact_inputs(Path(artifact_dir), lock)
    files = _reconstruct(artifacts, lock)

    try:
        temp_path = Path(tempfile.mkdtemp(prefix=".private-layer-", dir=destination.parent))
    except OSError as exc:
        raise StageError("cannot create temporary staging directory") from exc
    destination_created = False
    try:
        by_source = {entry["source_path"]: entry for entry in lock["files"]}
        for source, content in sorted(files.items()):
            entry = by_source[source]
            relative = builder._safe_relative(source.removeprefix("layer/"), "staged path")
            target = temp_path.joinpath(*PurePosixPath(relative).parts)
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, int(entry["source_mode"], 8))
            with os.fdopen(fd, "wb") as output:
                output.write(content)
            os.chmod(target, int(entry["source_mode"], 8))
        try:
            destination.mkdir()
        except FileExistsError as exc:
            raise StageError("destination appeared during staging") from exc
        destination_created = True
        os.rename(temp_path / "opt", destination / "opt")
        destination_created = False
        shutil.rmtree(temp_path, ignore_errors=True)
        temp_path = None
    except Exception:
        if temp_path is not None:
            shutil.rmtree(temp_path)
        if destination_created:
            try:
                destination.rmdir()
            except OSError:
                pass
        raise
    return len(files)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True, help="directory containing exactly the 21 locked files")
    parser.add_argument("--destination", type=Path, required=True, help="new directory that will contain opt/")
    parser.add_argument(
        "--lock", type=Path,
        default=Path(__file__).with_name("build_private_layer.lock.json"),
        help="verified dependency lock",
    )
    args = parser.parse_args(argv)
    try:
        count = stage(args.artifacts, args.destination, args.lock)
    except (StageError, OSError, subprocess.SubprocessError, tarfile.TarError) as exc:
        print(f"stage_private_layer: {exc}", file=sys.stderr)
        return 1
    print(f"staged {count} locked dependency files at {args.destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
