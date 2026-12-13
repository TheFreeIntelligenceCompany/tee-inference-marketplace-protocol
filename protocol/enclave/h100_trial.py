"""Render or compare the exact Compose input for an isolated, synthetic H100 trial.

The operator and buyer must separately approve the final image digest. Equality
here checks proposed deployment bytes only. A verified guest must also measure
and enforce those bytes, including the device and effective runtime settings.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


# Limit references to an explicit registry and path with no tag, interpolation,
# credentials, port, or whitespace. The final image includes the launcher.
IMAGE = re.compile(
    r"[a-z0-9]+(?:[.-][a-z0-9]+)*\.[a-z]{2,}"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+@sha256:[0-9a-f]{64}"
)


def render(image: str) -> bytes:
    if not IMAGE.fullmatch(image):
        raise ValueError("provide a qualified registry path and a lowercase SHA-256 image digest")
    engine = {
        "image": image,
        "platform": "linux/amd64",
        "pull_policy": "never",
        "network_mode": "none",
        "ipc": "private",
        "shm_size": "20g",
        "tmpfs": [
            "/tmp:rw,nosuid,nodev,noexec,size=2g,mode=1777",
            "/run/timp-compiler:rw,nosuid,nodev,exec,size=2g,mode=0700,uid=10001,gid=10001",
        ],
        "read_only": True,
        "cap_drop": ["ALL"],
        "cap_add": ["SETUID", "SETGID"],
        "security_opt": ["no-new-privileges:true"],
        "ulimits": {"core": 0},
        "logging": {"driver": "none"},
        "restart": "no",
        "volumes": [{
            "type": "bind",
            "source": "/var/lib/timp/qwen-7b",
            "target": "/model-snapshot",
            "read_only": True,
            "bind": {"create_host_path": False},
        }],
        "deploy": {"resources": {"reservations": {"devices": [
            {"driver": "nvidia", "capabilities": ["gpu"], "device_ids": ["0"]}
        ]}}},
    }
    profile = {"name": "timp-h100-trial", "services": {"engine": engine}}
    return (json.dumps(profile, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="independently pinned final engine image")
    parser.add_argument("--check", type=Path, help="compare exact Compose input and print its SHA-256")
    args = parser.parse_args()
    try:
        profile = render(args.image)
    except ValueError as exc:
        parser.error(str(exc))
    if args.check is None:
        sys.stdout.buffer.write(profile)
        return 0
    try:
        with args.check.open("rb") as source:
            matches = source.read(len(profile) + 1) == profile
    except OSError:
        print("could not read trial profile", file=sys.stderr)
        return 1
    if not matches:
        print("trial profile differs from approved input", file=sys.stderr)
        return 1
    print("sha256:" + hashlib.sha256(profile).hexdigest())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
