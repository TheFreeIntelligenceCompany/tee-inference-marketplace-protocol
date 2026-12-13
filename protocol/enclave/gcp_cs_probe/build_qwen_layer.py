"""Assemble an allowlisted amd64 workload overlay, never the buyer directory.

Run on the Studio from a clean staging directory with the sources under
protocol/, the pinned NVAT under layer/opt/nvat, and wheels under
layer/opt/timp/libs (see QWEN_DEMO.md). No network or registry writes.
"""
from pathlib import Path
import hashlib
import sys
import tarfile

PROTOCOL = Path(__file__).resolve().parents[2]
PROBE = Path(__file__).resolve().parent
MODULES = ("qwen_worker", "qwen_link", "qwen_gpu", "qwen_engine", "qwen_stage", "qwen_receipt")


def sources():
    yield PROTOCOL/"conformance/qwen-7b-candidate.json", "opt/timp/qwen-7b-candidate.json"
    yield PROTOCOL/"enclave/verified_loader.py", "opt/timp/verified_loader.py"
    yield PROTOCOL/"timp/model_manifest.py", "opt/timp/model_manifest.py"
    for name in ("wire", "execution_evidence", "gpu_verification"):
        yield PROTOCOL/f"timp/{name}.py", f"opt/timp/timp/{name}.py"
    for name in MODULES:
        yield PROBE/f"{name}.py", f"opt/timp/{name}.py"
    for path in ("opt/nvat/bin", "opt/nvat/lib", "opt/timp/libs"):
        root = Path("layer")/path
        if not root.is_dir() or root.is_symlink():
            raise ValueError("missing pinned dependencies")
        for src in sorted(root.rglob("*")):
            if src.is_dir() or src.name == ".lock" or "__pycache__" in src.parts:
                continue
            if not src.is_file() or not src.resolve().is_relative_to(root.resolve()):
                raise ValueError("unexpected dependency entry")
            yield src.resolve(), str(src.relative_to("layer"))


def build(out):
    with tarfile.open(out, "x", format=tarfile.GNU_FORMAT) as archive:
        for src, dst in sources():
            entry = tarfile.TarInfo(dst)
            entry.size = src.stat().st_size
            entry.mode = 0o555 if "/bin/" in dst else 0o444
            with src.open("rb") as f:
                if dst == "opt/nvat/bin/nvattest":
                    header = f.read(20)
                    if header[:4] != b"\x7fELF" or header[18:20] != b"\x3e\x00":
                        raise ValueError("NVAT must be Linux x86_64")
                    f.seek(0)
                archive.addfile(entry, f)
    print("sha256:" + hashlib.sha256(Path(out).read_bytes()).hexdigest())


if __name__ == "__main__":
    build(sys.argv[1])
